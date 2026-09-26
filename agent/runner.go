package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Runner struct {
	API     *API
	Storage Storage
	Targets []string
	Collect func(context.Context, string) ([]map[string]any, error)
}

func failed(c Command, code string) *Result {
	return &Result{c.ID, time.Now().UTC(), "failed", []map[string]any{}, 0, code}
}

func (r *Runner) flush(ctx context.Context, p Pending) error {
	if p.Result == nil {
		// A saved claim without a result means execution may have started. Never re-run it silently.
		p.Result = failed(p.Command, "interrupted")
		if err := r.Storage.save("pending.bin", p); err != nil {
			return err
		}
	}
	var ack struct {
		Accepted bool `json:"accepted"`
		Replayed bool `json:"replayed"`
	}
	err := r.API.post(ctx, "results", p.Result, &ack, true)
	if err != nil {
		var status *StatusError
		if errors.As(err, &status) && (status.Code == 410 || status.Code == 422) {
			return r.Storage.archive(p, "rejected; "+status.Error())
		}
		return err
	}
	if !ack.Accepted {
		return errors.New("server did not acknowledge result")
	}
	return os.Remove(filepath.Join(r.Storage.Dir, "pending.bin"))
}
func (r *Runner) once(ctx context.Context) error {
	var pending Pending
	err := r.Storage.load("pending.bin", &pending)
	if err == nil {
		return r.flush(ctx, pending)
	}
	if !os.IsNotExist(err) {
		return err
	}
	var reply struct {
		Command *Command `json:"command"`
	}
	if err = r.API.post(ctx, "poll", struct{}{}, &reply, true); err != nil {
		return err
	}
	if reply.Command == nil {
		return nil
	}
	c := *reply.Command
	if err = c.validate(r.Targets); err != nil {
		return err
	}
	pending = Pending{Command: c}
	if err = r.Storage.save("pending.bin", pending); err != nil {
		return err
	}
	if time.Until(c.ExpiresAt) < 15*time.Second {
		pending.Result = failed(c, "interrupted")
	} else {
		at := time.Now().UTC()
		rows, readErr := r.Collect(ctx, c.StepID)
		if readErr != nil {
			code := "read_failed"
			var known collectError
			if errors.As(readErr, &known) {
				switch string(known) {
				case "timeout", "unsupported", "invalid_output":
					code = string(known)
				}
			}
			pending.Result = failed(c, code)
		} else if rows == nil || len(rows) > 500 {
			pending.Result = failed(c, "invalid_output")
		} else {
			clean, omitted := filterRows(c, rows)
			pending.Result = &Result{c.ID, at, "completed", clean, omitted, ""}
		}
	}
	if err = r.Storage.save("pending.bin", pending); err != nil {
		return err
	}
	return r.flush(ctx, pending)
}
