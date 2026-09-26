package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

//go:embed queries.json
var queryJSON []byte

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, errors.New("output limit exceeded")
	}
	return b.Buffer.Write(p)
}

type collectError string

func (e collectError) Error() string { return string(e) }

func readWindows(ctx context.Context, stage string) ([]map[string]any, error) {
	if runtime.GOOS != "windows" {
		return nil, collectError("unsupported")
	}
	var queries map[string]string
	if json.Unmarshal(queryJSON, &queries) != nil || queries[stage] == "" {
		return nil, collectError("unsupported")
	}
	script := "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false); $rows=@(& {" + queries[stage] + "}); ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress"
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	cmd := exec.CommandContext(ctx, filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	hideProcess(cmd.SysProcAttr)
	// Child commands receive only Windows runtime essentials, never server/model credentials.
	for _, key := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "PSModulePath"} {
		if value := os.Getenv(key); value != "" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	out := &boundedBuffer{limit: 256 * 1024}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, collectError("timeout")
	}
	if err != nil {
		return nil, collectError("read_failed")
	}
	var rows []map[string]any
	raw := bytes.TrimPrefix(out.Bytes(), []byte{0xef, 0xbb, 0xbf})
	if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 500 {
		return nil, collectError("invalid_output")
	}
	return rows, nil
}
func number(value any) (int, bool) {
	v, ok := value.(float64)
	return int(v), ok && !math.IsNaN(v) && !math.IsInf(v, 0) && v == math.Trunc(v) && v > 0 && v <= math.MaxInt32
}
func ipv4(value any) (string, bool) {
	s, ok := value.(string)
	if !ok {
		return "", false
	}
	ip, e := netip.ParseAddr(s)
	return s, e == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() && s != "255.255.255.255"
}
func validMAC(value any) bool {
	s, ok := value.(string)
	if !ok {
		return false
	}
	m, e := net.ParseMAC(s)
	return e == nil && len(m) == 6 && m[0]&1 == 0 && !bytes.Equal(m, make([]byte, 6))
}

// Strip non-scoped rows and unexpected fields on the endpoint before transport.
// The server independently normalizes and validates all received evidence again.
func filterRows(c Command, rows []map[string]any) ([]map[string]any, int) {
	scope := map[string]bool{}
	for _, ip := range c.Targets {
		scope[ip] = true
	}
	interfaces := map[int]int{}
	local := map[string]bool{}
	for _, r := range c.Interfaces {
		ip, _ := r["ip"].(string)
		iface, ok := number(r["interface"])
		if ok && scope[ip] {
			interfaces[iface]++
			local[ip] = true
		}
	}
	result := []map[string]any{}
	for _, r := range rows {
		iface, ok := number(r["interface"])
		if !ok {
			continue
		}
		var keys []string
		if c.StepID == "discovery" {
			ip, valid := ipv4(r["ip"])
			prefix, pok := r["prefix"].(float64)
			name, nok := r["name"].(string)
			if !valid || !scope[ip] || r["state"] != "Preferred" || !pok || prefix < 0 || prefix > 32 || prefix != math.Trunc(prefix) || !nok || len([]rune(name)) > 80 || !validMAC(r["mac"]) {
				continue
			}
			keys = []string{"interface", "ip", "prefix", "name", "mac", "state"}
		} else {
			if interfaces[iface] != 1 {
				continue
			}
			if c.StepID == "services" {
				next, ok := r["nextHop"].(string)
				dest, dok := r["destination"].(string)
				prefix, err := netip.ParsePrefix(dest)
				metric, mok := r["metric"].(float64)
				if !ok || next != "0.0.0.0" && !scope[next] || !dok || err != nil || !prefix.Addr().Is4() || !mok || metric < 0 || metric > math.MaxUint32 || metric != math.Trunc(metric) {
					continue
				}
				keys = []string{"interface", "destination", "nextHop", "metric"}
			} else {
				ip, valid := ipv4(r["ip"])
				state, _ := r["state"].(string)
				if !valid || !scope[ip] || local[ip] || !validMAC(r["mac"]) || !strings.Contains("|Reachable|Stale|Delay|Probe|Permanent|", "|"+state+"|") || state == "" {
					continue
				}
				keys = []string{"interface", "ip", "mac", "state"}
			}
		}
		clean := map[string]any{}
		for _, key := range keys {
			clean[key] = r[key]
		}
		result = append(result, clean)
	}
	return result, len(rows) - len(result)
}
