package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const version = "0.1.0"

var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type Command struct {
	ID         string           `json:"id"`
	RunID      string           `json:"runId"`
	Action     string           `json:"action"`
	StepID     string           `json:"stepId"`
	Attempt    int              `json:"attempt"`
	Targets    []string         `json:"targets"`
	Interfaces []map[string]any `json:"interfaces"`
	ExpiresAt  time.Time        `json:"expiresAt"`
}
type Result struct {
	CommandID  string           `json:"commandId"`
	ObservedAt time.Time        `json:"observedAt"`
	Outcome    string           `json:"outcome"`
	Rows       []map[string]any `json:"rows"`
	Omitted    int              `json:"omitted"`
	ErrorCode  string           `json:"errorCode"`
}
type Registration struct {
	EnrollmentSecret string   `json:"enrollmentSecret"`
	AgentSecret      string   `json:"agentSecret"`
	Hostname         string   `json:"hostname"`
	Version          string   `json:"version"`
	Platform         string   `json:"platform"`
	Capabilities     []string `json:"capabilities"`
}
type Profile struct {
	Server       string       `json:"server"`
	ID           string       `json:"id"`
	Registration Registration `json:"registration"`
	Registered   bool         `json:"registered"`
	Targets      []string     `json:"targets"`
}
type API struct {
	Base  string
	ID    string
	Token string
	HTTP  *http.Client
}
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("server returned HTTP %d", e.Code) }
func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validateServer(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!(u.Scheme == "https" || u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
		return "", errors.New("use HTTPS, or http://127.0.0.1 for local development")
	}
	return strings.TrimRight(u.String(), "/"), nil
}
func newAPI(p Profile) (*API, error) {
	base, err := validateServer(p.Server)
	if err != nil {
		return nil, err
	}
	if !uuidPattern.MatchString(p.ID) {
		return nil, errors.New("invalid agent identity")
	}
	return &API{base, p.ID, p.Registration.AgentSecret, &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
	}}, nil
}
func (a *API) post(ctx context.Context, action string, value any, reply any, authenticated bool) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errors.New("request encoding failed")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.Base+"/agent-protocol/v1/agents/"+a.ID+"/"+action, bytes.NewReader(data))
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	res, err := a.HTTP.Do(req)
	if err != nil {
		return errors.New("server connection unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return &StatusError{res.StatusCode}
	}
	data, err = io.ReadAll(io.LimitReader(res.Body, 512*1024+1))
	if err != nil || len(data) > 512*1024 {
		return errors.New("invalid response size")
	}
	if reply != nil && json.Unmarshal(data, reply) != nil {
		return errors.New("invalid server response")
	}
	return nil
}
func (c Command) validate(allowed []string) error {
	if !uuidPattern.MatchString(c.ID) || !uuidPattern.MatchString(c.RunID) || c.Action != "windows-inventory-v1" ||
		c.Attempt < 1 || c.Attempt > 3 || len(c.Targets) < 1 || len(c.Targets) > 64 || len(c.Interfaces) > 500 {
		return errors.New("unsupported command")
	}
	if c.StepID != "discovery" && c.StepID != "services" && c.StepID != "connections" {
		return errors.New("unsupported step")
	}
	scope := map[string]bool{}
	for _, target := range allowed {
		scope[target] = true
	}
	for _, target := range c.Targets {
		ip, err := netip.ParseAddr(target)
		if err != nil || !ip.Is4() || !scope[target] {
			return errors.New("command exceeds enrolled scope")
		}
	}
	if c.ExpiresAt.IsZero() || time.Until(c.ExpiresAt) > 90*time.Second {
		return errors.New("invalid command expiry")
	}
	return nil
}
