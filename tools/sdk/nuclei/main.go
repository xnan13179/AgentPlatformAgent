package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"os"
	"path/filepath"
	"sync"
	"time"
	"tracegrid.local/tools/common"
)

//go:embed baseline.yaml
var baseline []byte

func execute(validate bool) error {
	var r common.Request
	var err error
	if !validate {
		r, err = common.Read()
		if err != nil {
			return err
		}
		if r.Target == "" || len(r.Ports) != 1 {
			return fmt.Errorf("one observed target/port required")
		}
	}
	directory, err := os.MkdirTemp("", "tracegrid-sdk-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	template := filepath.Join(directory, "baseline.yaml")
	if err := os.WriteFile(template, baseline, 0600); err != nil {
		return err
	}
	opts := types.DefaultOptions()
	opts.Templates = []string{template}
	opts.NoInteractsh = true
	opts.DisableRedirects = true
	opts.EnableCloudUpload = false
	opts.OmitRawRequests = true
	opts.OmitTemplate = true
	opts.Timeout = 2
	opts.Retries = 0
	opts.ResponseReadSize = 65536
	opts.BulkSize = 1
	opts.TemplateThreads = 1
	opts.RateLimit = 10
	opts.Silent = true
	opts.NoColor = true
	opts.MetricsPort = 0
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	engine, err := nuclei.NewNucleiEngineCtx(ctx, nuclei.WithOptions(opts), nuclei.DisableUpdateCheck(), nuclei.WithTemplateUpdateCallback(true, nil))
	if err != nil {
		return err
	}
	defer engine.Close()
	if err := engine.LoadAllTemplates(); err != nil {
		return err
	}
	if len(engine.GetTemplates()) != 1 {
		return fmt.Errorf("project template not loaded")
	}
	if validate {
		return common.Write(map[string]any{"valid": true, "templates": 1, "scanned": false})
	}
	scheme := "http"
	if r.Ports[0] == 443 || r.Ports[0] == 8443 {
		scheme = "https"
	}
	engine.LoadTargets([]string{fmt.Sprintf("%s://%s:%d", scheme, r.Target, r.Ports[0])}, false)
	matches := []map[string]any{}
	var mutex sync.Mutex
	err = engine.ExecuteWithCallback(func(event *output.ResultEvent) {
		if event.TemplateID != "tracegrid-http-baseline" {
			return
		}
		mutex.Lock()
		defer mutex.Unlock()
		matches = append(matches, map[string]any{"templateId": event.TemplateID, "title": "HTTP response baseline", "severity": "info", "target": r.Target, "port": r.Ports[0]})
	})
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return common.Write(map[string]any{"available": true, "status": "completed", "target": r.Target, "port": r.Ports[0],
		"profile": "nuclei-sdk-head-baseline", "templateSha256": fmt.Sprintf("%x", sha256.Sum256(baseline)), "matches": matches,
		"coverage": "HEAD response configuration rule only; no match does not establish compliance"})
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("tracegrid-nuclei-sdk v1 / nuclei v3.11.1")
		return
	}
	validate := len(os.Args) == 2 && os.Args[1] == "--validate"
	if err := execute(validate); err != nil {
		fmt.Fprintln(os.Stderr, "SDK operation failed:", err)
		os.Exit(1)
	}
}
