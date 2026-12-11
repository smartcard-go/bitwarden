//go:build unix

package syslock

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

func startSignalWatcher(ctx context.Context, wg *sync.WaitGroup, trigger func(Reason)) func() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGUSR1)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				trigger(ReasonSignalUSR1)
			}
		}
	}()

	return func() { signal.Stop(ch) }
}
