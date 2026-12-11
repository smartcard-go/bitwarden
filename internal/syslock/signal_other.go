//go:build !unix

package syslock

import (
	"context"
	"sync"
)

func startSignalWatcher(_ context.Context, _ *sync.WaitGroup, _ func(Reason)) func() {
	return func() {}
}
