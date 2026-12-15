package main

import (
	"context"
	"fmt"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"tracegrid.local/tools/common"
)

func execute() error {
	r, err := common.Read()
	if err != nil {
		return err
	}
	prefix, _ := netip.ParsePrefix(r.Scope)
	var ports []string
	allowed := map[int]bool{}
	for _, p := range r.Ports {
		ports = append(ports, strconv.Itoa(p))
		allowed[p] = true
	}
	var mutex sync.Mutex
	hosts := map[string]map[int]bool{}
	options := &runner.Options{Host: []string{r.Scope}, Ports: strings.Join(ports, ","), ScanType: "c",
		Rate: 30, Retries: 1, Timeout: time.Duration(r.Timeout*1000) * time.Millisecond, Threads: 5,
		IPVersion: []string{"4"}, DisableUpdateCheck: true, DisableStdin: true, DisableStdout: true,
		Silent: true, NoColor: true, WarmUpTime: 1,
		OnResult: func(h *result.HostResult) {
			address, err := netip.ParseAddr(h.IP)
			if err != nil || !prefix.Contains(address) {
				return
			}
			mutex.Lock()
			defer mutex.Unlock()
			for _, p := range h.Ports {
				if allowed[p.Port] {
					if hosts[h.IP] == nil {
						hosts[h.IP] = map[int]bool{}
					}
					hosts[h.IP][p.Port] = true
				}
			}
		},
	}
	worker, err := runner.NewRunner(options)
	if err != nil {
		return err
	}
	defer worker.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 175*time.Second)
	defer cancel()
	if err = worker.RunEnumeration(ctx); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	output := []map[string]any{}
	for ip, found := range hosts {
		services := []map[string]any{}
		for p := range found {
			services = append(services, map[string]any{"port": p, "status": "open"})
		}
		output = append(output, map[string]any{"ip": ip, "services": services})
	}
	return common.Write(map[string]any{"available": true, "status": "completed", "profile": "naabu-sdk-connect", "hosts": output})
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("tracegrid-naabu-sdk v2 / naabu v2.7.0 / scoped-public-ipv4 / tcp-port-budget-1024")
		return
	}
	if err := execute(); err != nil {
		fmt.Fprintln(os.Stderr, "SDK operation failed:", err)
		os.Exit(1)
	}
}
