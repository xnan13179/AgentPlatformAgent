// Package common is the versioned JSON boundary between Python orchestration and Go SDK workers.
package common

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
)

type Request struct {
	TemplateIDs []string `json:"templateIds,omitempty"`
	Scheme      string   `json:"scheme,omitempty"`
	Scope       string   `json:"scope"`
	Target      string   `json:"target"`
	Ports       []int    `json:"ports"`
	Timeout     float64  `json:"timeout"`
}

func (r Request) Validate() error {
	prefix, err := netip.ParsePrefix(r.Scope)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 24 {
		return errors.New("IPv4 scope must contain at most 256 addresses")
	}
	addr := prefix.Masked().Addr()
	if !addr.IsGlobalUnicast() && !addr.IsLoopback() {
		return errors.New("scope must be a concrete unicast network")
	}
	if len(r.Ports) < 1 || len(r.Ports) > 1024 || r.Timeout < 0.1 || r.Timeout > 2 {
		return errors.New("invalid limits")
	}
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return errors.New("invalid port")
		}
	}
	if r.Target != "" {
		target, err := netip.ParseAddr(r.Target)
		if err != nil || !prefix.Contains(target) {
			return errors.New("target outside approved scope")
		}
	}
	return nil
}

func Read() (Request, error) {
	var r Request
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 65536))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, err
	}
	return r, r.Validate()
}

func Write(value any) error { return json.NewEncoder(os.Stdout).Encode(value) }
