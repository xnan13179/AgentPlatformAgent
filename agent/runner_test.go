package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureID = "11111111-1111-4111-8111-111111111111"
const commandID = "22222222-2222-4222-8222-222222222222"

func commandFixture() Command {
	return Command{commandID, fixtureID, "windows-inventory-v1", "discovery", 1, []string{"192.0.2.10", "192.0.2.1"}, []map[string]any{}, time.Now().UTC().Add(time.Minute)}
}
func rowsFixture() []map[string]any {
	return []map[string]any{{"interface": float64(7), "ip": "192.0.2.10", "prefix": float64(24), "name": "fixture", "mac": "02:11:22:33:44:10", "state": "Preferred"}}
}
func testStorage(t *testing.T) Storage {
	t.Helper()
	copyBytes := func(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
	return Storage{t.TempDir(), copyBytes, copyBytes}
}

func TestResponseLossSpoolRetryAndServerReceipt(t *testing.T) {
	command := commandFixture()
	polls, reads, posts := 0, 0, 0
	var firstBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("missing agent identity")
			w.WriteHeader(401)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/poll") {
			polls++
			json.NewEncoder(w).Encode(map[string]any{"command": command})
			return
		}
		data, _ := io.ReadAll(r.Body)
		posts++
		if firstBody == "" {
			firstBody = string(data)
		} else if firstBody != string(data) {
			t.Error("replay changed result body")
		}
		if posts == 1 {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"accepted": true, "replayed": true})
	}))
	defer server.Close()
	api := &API{server.URL, fixtureID, "fixture-token", server.Client()}
	storage := testStorage(t)
	collect := func(context.Context, string) ([]map[string]any, error) { reads++; return rowsFixture(), nil }
	r := Runner{api, storage, command.Targets, collect}
	if r.once(context.Background()) == nil {
		t.Fatal("lost acknowledgement must remain pending")
	}
	var p Pending
	if e := storage.load("pending.bin", &p); e != nil || p.Result == nil {
		t.Fatal("result not durably saved", e)
	}
	// New runner represents a restarted process; it uploads the saved result before polling.
	restarted := Runner{api, storage, command.Targets, func(context.Context, string) ([]map[string]any, error) {
		t.Fatal("must not repeat collection")
		return nil, nil
	}}
	if e := restarted.once(context.Background()); e != nil {
		t.Fatal(e)
	}
	if polls != 1 || reads != 1 || posts != 2 {
		t.Fatalf("unexpected counts %d/%d/%d", polls, reads, posts)
	}
	if _, e := os.Stat(filepath.Join(storage.Dir, "pending.bin")); !os.IsNotExist(e) {
		t.Fatal("acknowledged spool still active")
	}
}

func TestInterruptedClaimReportsFailureWithoutRerunning(t *testing.T) {
	command := commandFixture()
	storage := testStorage(t)
	if e := storage.save("pending.bin", Pending{Command: command}); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/results") {
			t.Error("must send interrupted result first")
		}
		var result Result
		json.NewDecoder(r.Body).Decode(&result)
		if result.ErrorCode != "interrupted" || result.Outcome != "failed" || len(result.Rows) != 0 {
			t.Error("invalid interruption result")
		}
		json.NewEncoder(w).Encode(map[string]any{"accepted": true})
	}))
	defer server.Close()
	runner := Runner{&API{server.URL, fixtureID, "fixture", server.Client()}, storage, command.Targets, func(context.Context, string) ([]map[string]any, error) {
		t.Fatal("collector must not run")
		return nil, nil
	}}
	if e := runner.once(context.Background()); e != nil {
		t.Fatal(e)
	}
}

func TestConflictRetriedGoneArchivedAndRevocationRetained(t *testing.T) {
	for _, code := range []int{409, 410, 422, 401} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			command := commandFixture()
			storage := testStorage(t)
			p := Pending{Command: command, Result: failed(command, "timeout")}
			storage.save("pending.bin", p)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
			defer server.Close()
			runner := Runner{API: &API{server.URL, fixtureID, "fixture", server.Client()}, Storage: storage}
			err := runner.once(context.Background())
			_, pending := os.Stat(filepath.Join(storage.Dir, "pending.bin"))
			if code == 410 || code == 422 {
				if err != nil || !os.IsNotExist(pending) {
					t.Fatal("terminal response was not archived", err)
				}
				var archive Pending
				if e := storage.load("receipt-"+command.ID+".bin", &archive); e != nil || archive.Disposition == "" {
					t.Fatal("missing rejection receipt")
				}
			} else if err == nil || pending != nil {
				t.Fatal("retryable conflict/revocation must retain pending result")
			}
		})
	}
}

func TestEndpointFiltersScopeAndUnknownFields(t *testing.T) {
	c := commandFixture()
	rows := rowsFixture()
	rows[0]["secret"] = "must not leave endpoint"
	rows = append(rows, map[string]any{"interface": float64(8), "ip": "198.51.100.2", "prefix": float64(24), "name": "outside", "mac": "02:11:22:33:44:11", "state": "Preferred"})
	clean, omitted := filterRows(c, rows)
	if len(clean) != 1 || omitted != 1 || clean[0]["secret"] != nil {
		t.Fatal("endpoint scope filter failed")
	}
	c.Interfaces = []map[string]any{{"interface": float64(7), "ip": "192.0.2.10"}}
	c.StepID = "services"
	clean, omitted = filterRows(c, []map[string]any{{"interface": float64(7), "destination": "0.0.0.0/0", "nextHop": "198.51.100.1", "metric": float64(1)}})
	if len(clean) != 0 || omitted != 1 {
		t.Fatal("out-of-scope next hop leaked")
	}
	c.StepID = "connections"
	rows = []map[string]any{{"interface": float64(7), "ip": "192.0.2.1", "mac": "02:11:22:33:44:01", "state": "Stale"}}
	clean, omitted = filterRows(c, rows)
	if len(clean) != 1 || omitted != 0 {
		t.Fatal("valid cached neighbor lost")
	}
	c.Interfaces = append(c.Interfaces, c.Interfaces[0])
	clean, omitted = filterRows(c, rows)
	if len(clean) != 0 {
		t.Fatal("ambiguous observer accepted")
	}
}

func TestTransportAndCapabilityRestrictions(t *testing.T) {
	for _, raw := range []string{"http://192.0.2.1", "https://user:pass@example.invalid", "https://example.invalid/?token=x", "https://example.invalid/#x"} {
		if _, e := validateServer(raw); e == nil {
			t.Fatal("unsafe server accepted")
		}
	}
	for _, raw := range []string{"https://example.invalid", "http://127.0.0.1:8000"} {
		if _, e := validateServer(raw); e != nil {
			t.Fatal(e)
		}
	}
	command := commandFixture()
	if e := command.validate(command.Targets); e != nil {
		t.Fatal(e)
	}
	command.Action = "shell"
	if command.validate(command.Targets) == nil {
		t.Fatal("arbitrary command accepted")
	}
	command = commandFixture()
	if command.validate([]string{"192.0.2.1"}) == nil {
		t.Fatal("scope expansion accepted")
	}
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("followed redirect") }))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, 307) }))
	defer redirect.Close()
	api, e := newAPI(Profile{Server: redirect.URL, ID: fixtureID})
	if e != nil {
		t.Fatal(e)
	}
	if api.post(context.Background(), "poll", struct{}{}, nil, true) == nil {
		t.Fatal("redirect should fail")
	}

	untrusted := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("an untrusted TLS certificate reached the protocol handler")
	}))
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrusted.StartTLS()
	defer untrusted.Close()
	api, e = newAPI(Profile{Server: untrusted.URL, ID: fixtureID})
	if e != nil {
		t.Fatal(e)
	}
	if api.post(context.Background(), "poll", struct{}{}, nil, true) == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
}

func TestStateWriteFailureStopsCollectionAndReadErrorsAreSanitized(t *testing.T) {
	command := commandFixture()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"command": command})
	}))
	defer server.Close()
	storage := testStorage(t)
	storage.Seal = func([]byte) ([]byte, error) { return nil, errors.New("test unavailable") }
	runner := Runner{&API{server.URL, fixtureID, "fixture", server.Client()}, storage, command.Targets, func(context.Context, string) ([]map[string]any, error) {
		t.Fatal("must save claim before execution")
		return nil, nil
	}}
	if runner.once(context.Background()) == nil {
		t.Fatal("encryption failure ignored")
	}
	buffer := boundedBuffer{limit: 3}
	if _, e := buffer.Write([]byte("1234")); e == nil || buffer.Len() != 0 {
		t.Fatal("output bound failed")
	}
}
