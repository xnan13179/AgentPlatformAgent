package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: honeyagent-agent enroll|run [--data-dir PATH] [--server URL --id AGENT-ID]")
	}
	if runtime.GOOS != "windows" {
		return errors.New("this release collects Windows network tables only")
	}
	action := os.Args[1]
	if action != "enroll" && action != "run" {
		return errors.New("unknown action")
	}
	defaultDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	dir := flags.String("data-dir", filepath.Join(defaultDir, "HoneyAgent", "Agent"), "protected local state directory")
	server := flags.String("server", "", "HTTPS server address")
	id := flags.String("id", "", "Agent identity from the client")
	if err = flags.Parse(os.Args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if err = os.MkdirAll(*dir, 0700); err != nil {
		return err
	}
	unlock, err := acquireLock(filepath.Join(*dir, "agent.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	storage := newStorage(*dir)
	var profile Profile
	loadErr := storage.load("profile.bin", &profile)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if action == "enroll" {
		if loadErr != nil && !os.IsNotExist(loadErr) {
			return loadErr
		}
		if os.IsNotExist(loadErr) {
			base, e := validateServer(*server)
			if e != nil {
				return e
			}
			if !uuidPattern.MatchString(*id) {
				return errors.New("invalid Agent ID")
			}
			fmt.Println("Paste the 15-minute enrollment code (input hidden), then press Enter:")
			enrollment, e := readSecret()
			if e != nil {
				return errors.New("cannot read enrollment code")
			}
			if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(enrollment) {
				return errors.New("invalid enrollment code")
			}
			secret, e := randomSecret()
			if e != nil {
				return e
			}
			host, e := os.Hostname()
			if e != nil {
				return e
			}
			profile = Profile{Server: base, ID: *id, Registration: Registration{enrollment, secret, host, version, "windows", []string{"windows-inventory-v1"}}}
			// Save before registration so a lost response can reuse exactly the same identity.
			if e = storage.save("profile.bin", profile); e != nil {
				return e
			}
		} else if (*server != "" && *server != profile.Server) || (*id != "" && *id != profile.ID) {
			return errors.New("directory already belongs to another Agent identity")
		}
		if profile.Registered {
			fmt.Println("Agent already enrolled; start with run.")
			return nil
		}
		api, e := newAPI(profile)
		if e != nil {
			return e
		}
		var reply struct {
			ID      string   `json:"id"`
			Targets []string `json:"targets"`
			Status  string   `json:"status"`
		}
		if e = api.post(ctx, "register", profile.Registration, &reply, false); e != nil {
			return fmt.Errorf("enrollment not confirmed; rerun enroll with the same data directory: %w", e)
		}
		if reply.ID != profile.ID || reply.Status != "online" || len(reply.Targets) == 0 || len(reply.Targets) > 64 {
			return errors.New("invalid enrollment response")
		}
		profile.Registered = true
		profile.Targets = reply.Targets
		profile.Registration.EnrollmentSecret = ""
		if e = storage.save("profile.bin", profile); e != nil {
			return e
		}
		fmt.Println("Agent enrolled. Start with: honeyagent-agent run [--data-dir PATH]")
		return nil
	}
	if loadErr != nil {
		return errors.New("profile unavailable; enroll this Agent first")
	}
	if !profile.Registered {
		return errors.New("registration was interrupted; rerun enroll with the same data directory")
	}
	api, err := newAPI(profile)
	if err != nil {
		return err
	}
	runner := Runner{api, storage, profile.Targets, readWindows}
	fmt.Println("HoneyAgent Windows Agent 0.1.0 running; Ctrl+C stops it. Read-only inventory capability enabled.")
	heartbeatCtx, heartbeatStop := context.WithCancel(ctx)
	defer heartbeatStop()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				_ = api.post(heartbeatCtx, "heartbeat", struct{}{}, nil, true)
			}
		}
	}()
	delay := time.Second
	for ctx.Err() == nil {
		err = runner.once(ctx)
		if err != nil {
			var status *StatusError
			if errors.As(err, &status) && status.Code == 401 {
				return errors.New("Agent identity rejected; pending results retained locally")
			}
			fmt.Fprintln(os.Stderr, "Iteration not confirmed; saved state retained:", err)
			delay = min(delay*2, 30*time.Second)
		} else {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}
