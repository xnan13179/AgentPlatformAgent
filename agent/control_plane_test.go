package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type loseAck struct {
	base http.RoundTripper
	lost bool
}

func (l *loseAck) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := l.base.RoundTrip(req)
	if err == nil && res.StatusCode == 200 && strings.HasSuffix(req.URL.Path, "/results") && !l.lost {
		l.lost = true
		res.Body.Close()
		return nil, errors.New("synthetic response loss after commit")
	}
	return res, err
}

// Runs the actual FastAPI process, but injects synthetic Windows tables into the Go runner.
// Both CI platforms exercise this test; no network probing or real OS reads occur.
func TestPythonControlPlaneRestartAndGoAgent(t *testing.T) {
	root, e := filepath.Abs("..")
	if e != nil {
		t.Fatal(e)
	}
	python := os.Getenv("HONEYAGENT_TEST_PYTHON")
	if python == "" {
		python = "python"
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	admin, _ := randomSecret()
	secret, _ := randomSecret()
	enrollment, _ := randomSecret()
	database := "sqlite:///" + filepath.ToSlash(filepath.Join(t.TempDir(), "control.db"))
	start := func() *exec.Cmd {
		cmd := exec.Command(python, "-m", "uvicorn", "honeyagent.app:create_app", "--factory", "--host", "127.0.0.1", "--port", strconv.Itoa(port), "--no-access-log")
		cmd.Dir = root
		for _, entry := range os.Environ() {
			key := strings.SplitN(entry, "=", 2)[0]
			if key != "HONEYAGENT_ENV_FILE" && key != "HONEYAGENT_DEV_TOKEN" && key != "DATABASE_URL" && key != "HONEYAGENT_ALLOWED_CIDRS" {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, "HONEYAGENT_ENV_FILE=", "HONEYAGENT_DEV_TOKEN="+admin, "DATABASE_URL="+database, "HONEYAGENT_ALLOWED_CIDRS=192.0.2.0/24")
		if err := cmd.Start(); err != nil {
			t.Fatal("start test API:", err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			res, err := http.Get(base + "/health")
			if err == nil {
				res.Body.Close()
				if res.StatusCode == 200 {
					return cmd
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("test API did not become ready")
		return nil
	}
	process := start()
	operator := func(method, path string, body any) map[string]any {
		t.Helper()
		data, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, base+path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+admin)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, _ = io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("operator request failed: %d", res.StatusCode)
		}
		var decoded map[string]any
		if json.Unmarshal(data, &decoded) != nil {
			t.Fatal("invalid API reply")
		}
		return decoded
	}
	operator("POST", "/api/v1/agents", map[string]any{"requestId": fixtureID, "name": "Go process fixture", "targets": []string{"192.0.2.10", "192.0.2.1"}, "enrollmentSecret": enrollment})
	profile := Profile{Server: base, ID: fixtureID, Registration: Registration{enrollment, secret, "synthetic-go-host", version, "windows", []string{"windows-inventory-v1"}}}
	api, e := newAPI(profile)
	if e != nil {
		t.Fatal(e)
	}
	if e = api.post(context.Background(), "register", profile.Registration, nil, false); e != nil {
		t.Fatal(e)
	}
	operator("POST", "/api/v1/agent-inventories", map[string]any{"requestId": commandID, "conversationId": fixtureID, "title": "Go integration", "agentId": fixtureID, "targets": []string{"192.0.2.10", "192.0.2.1"}})
	count := 0
	collector := func(_ context.Context, stage string) ([]map[string]any, error) {
		count++
		switch stage {
		case "discovery":
			return rowsFixture(), nil
		case "services":
			return []map[string]any{{"interface": float64(7), "destination": "0.0.0.0/0", "nextHop": "192.0.2.1", "metric": float64(25)}}, nil
		default:
			return []map[string]any{{"interface": float64(7), "ip": "192.0.2.1", "mac": "02:11:22:33:44:01", "state": "Stale"}}, nil
		}
	}
	api.HTTP.Transport = &loseAck{base: api.HTTP.Transport}
	store := testStorage(t)
	runner := Runner{api, store, []string{"192.0.2.10", "192.0.2.1"}, collector}
	if runner.once(context.Background()) == nil {
		t.Fatal("fixture must lose acknowledgement")
	}
	saved := operator("GET", "/api/v1/runs/"+commandID, nil)
	if saved["inventory"].(map[string]any)["processed"] != float64(1) {
		t.Fatal("server did not save before acknowledgement")
	}
	process.Process.Kill()
	process.Wait()
	process = start()
	api, _ = newAPI(profile)
	restarted := Runner{api, store, runner.Targets, collector}
	for i := 0; i < 3; i++ {
		if e = restarted.once(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	final := operator("GET", "/api/v1/runs/"+commandID, nil)
	inventory := final["inventory"].(map[string]any)
	if inventory["status"] != "completed" || inventory["processed"] != float64(3) || count != 3 {
		t.Fatalf("unexpected completion: %v / reads=%d", inventory["status"], count)
	}
	topology := final["topology"].(map[string]any)
	if len(topology["batches"].([]any)) != 3 {
		t.Fatal("duplicate or missing batch")
	}
	raw := topology["raw"].(map[string]any)
	if len(raw["neighbors"].([]any)) != 0 || len(raw["assets"].([]any)) != 2 {
		t.Fatal("incorrect graph evidence")
	}
	operator("POST", "/api/v1/agents/"+fixtureID+"/revoke", nil)
	e = restarted.once(context.Background())
	var status *StatusError
	if !errors.As(e, &status) || status.Code != 401 {
		t.Fatal("revoked Agent was not rejected")
	}
}
