// Package syslock watches OS screen-lock events, suspend/sleep notifications,
// system clock jumps (wake from sleep), and SIGUSR1 lock signals so a daemon can
// immediately destroy decrypted key material in memory.
package syslock

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Reason identifies why syslock requested a vault lock.
type Reason string

const (
	ReasonScreenLock  Reason = "screen_lock"
	ReasonSleep       Reason = "sleep"
	ReasonSleepResume Reason = "sleep_resume"
	ReasonSignalUSR1  Reason = "signal_usr1"
)

const (
	defaultClockCheckInterval = 5 * time.Second
	defaultSleepJumpThreshold = 15 * time.Second
)

// Options configures which OS lock triggers Start should monitor.
type Options struct {
	LockOnScreenLock   bool
	LockOnSleep        bool
	LockOnSignalUSR1   bool
	Logger             *slog.Logger
	OnLock             func(reason Reason)
	ClockCheckInterval time.Duration
	SleepJumpThreshold time.Duration
	SampleClock        func() (wall time.Time, mono time.Duration)
}

// Start launches enabled OS lock watchers in the background and returns a
// channel that closes once all watcher goroutines have stopped after ctx is
// canceled.
func Start(ctx context.Context, opts Options) <-chan struct{} {
	if opts.ClockCheckInterval <= 0 {
		opts.ClockCheckInterval = defaultClockCheckInterval
	}
	if opts.SleepJumpThreshold <= 0 {
		opts.SleepJumpThreshold = defaultSleepJumpThreshold
	}
	if opts.SampleClock == nil {
		boot := time.Now()
		opts.SampleClock = func() (time.Time, time.Duration) {
			now := time.Now()
			return now.Round(0), now.Sub(boot)
		}
	}

	trigger := func(reason Reason) {
		if opts.Logger != nil {
			opts.Logger.Info("system lock trigger received", "reason", reason)
		}
		if opts.OnLock != nil {
			opts.OnLock(reason)
		}
	}

	done := make(chan struct{})
	var wg sync.WaitGroup

	if opts.LockOnSleep {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watchClockJump(ctx, opts, trigger)
		}()
	}

	if opts.LockOnSignalUSR1 {
		stopSig := startSignalWatcher(ctx, &wg, trigger)
		_ = stopSig
	}

	if opts.LockOnScreenLock || opts.LockOnSleep {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watchPlatform(ctx, opts, trigger)
		}()
	}

	go func() {
		wg.Wait()
		close(done)
	}()

	return done
}

func watchClockJump(ctx context.Context, opts Options, trigger func(Reason)) {
	ticker := time.NewTicker(opts.ClockCheckInterval)
	defer ticker.Stop()

	prevWall, prevMono := opts.SampleClock()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			wall, mono := opts.SampleClock()
			wallDelta := wall.Sub(prevWall)
			monoDelta := mono - prevMono
			if wallDelta-monoDelta >= opts.SleepJumpThreshold {
				trigger(ReasonSleepResume)
			}
			prevWall = wall
			prevMono = mono
		}
	}
}
