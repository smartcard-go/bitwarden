package syslock

import (
	"context"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestWatchClockJumpDetectsSleepResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		type sample struct {
			wall time.Time
			mono time.Duration
		}
		base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		samples := []sample{
			{wall: base, mono: 0},
			// Normal tick + small NTP forward adjustment (+200ms): no lock.
			{wall: base.Add(5*time.Second + 200*time.Millisecond), mono: 5 * time.Second},
			// Backward NTP clock step (-30s): no lock.
			{wall: base.Add(-20 * time.Second), mono: 10 * time.Second},
			// System suspend/resume (+45s wall jump over 5s monotonic tick): trigger lock!
			{wall: base.Add(25 * time.Second), mono: 15 * time.Second},
			// Subsequent normal tick: no extra trigger.
			{wall: base.Add(30 * time.Second), mono: 20 * time.Second},
		}

		var idx int
		var mu sync.Mutex
		var reasons []Reason

		done := make(chan struct{})
		go func() {
			defer close(done)
			watchClockJump(ctx, Options{
				ClockCheckInterval: 5 * time.Second,
				SleepJumpThreshold: 15 * time.Second,
				SampleClock: func() (time.Time, time.Duration) {
					s := samples[idx]
					if idx+1 < len(samples) {
						idx++
					}
					return s.wall, s.mono
				},
			}, func(r Reason) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			})
		}()

		for range 4 {
			time.Sleep(5 * time.Second)
			synctest.Wait()
		}
		cancel()
		<-done

		mu.Lock()
		defer mu.Unlock()
		if len(reasons) != 1 || reasons[0] != ReasonSleepResume {
			t.Fatalf("reasons = %v, want [%s]", reasons, ReasonSleepResume)
		}
	})
}

func TestStartSIGUSR1AndShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	got := make(chan Reason, 4)
	done := Start(ctx, Options{
		LockOnScreenLock: true,
		LockOnSleep:      true,
		LockOnSignalUSR1: true,
		OnLock: func(r Reason) {
			got <- r
		},
	})

	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("Kill(SIGUSR1): %v", err)
	}

	select {
	case r := <-got:
		if r != ReasonSignalUSR1 {
			t.Fatalf("got reason %q, want %q", r, ReasonSignalUSR1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SIGUSR1 lock trigger")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for syslock watchers to exit")
	}
}

func TestParseDarwinScreenLocked(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{
			name: "yes",
			output: `+-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
  {
    "IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes,"CGSSessionScreenIsLocked"=Yes})
    "CGSSessionScreenIsLocked" = Yes
  }`,
			want: true,
		},
		{
			name: "numeric 1",
			output: `
    "CGSSessionScreenIsLocked" = 1
`,
			want: true,
		},
		{
			name: "unlocked no",
			output: `
    "CGSSessionScreenIsLocked" = No
`,
			want: false,
		},
		{
			name: "absent",
			output: `
    "IOConsoleLocked" = No
`,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseDarwinScreenLocked([]byte(tc.output)); got != tc.want {
				t.Fatalf("parseDarwinScreenLocked() = %v, want %v", got, tc.want)
			}
		})
	}
}
