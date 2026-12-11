//go:build darwin

package syslock

import (
	"context"
	"os/exec"
	"time"
)

const darwinPollInterval = 2 * time.Second

func watchPlatform(ctx context.Context, opts Options, trigger func(Reason)) {
	if !opts.LockOnScreenLock {
		<-ctx.Done()
		return
	}

	interval := darwinPollInterval
	if opts.ClockCheckInterval > 0 && opts.ClockCheckInterval < interval {
		interval = opts.ClockCheckInterval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	wasLocked := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			out, err := exec.CommandContext(ctx, "ioreg", "-n", "Root", "-d1").Output()
			if err != nil {
				continue
			}
			locked := parseDarwinScreenLocked(out)
			if locked && !wasLocked {
				trigger(ReasonScreenLock)
			}
			wasLocked = locked
		}
	}
}
