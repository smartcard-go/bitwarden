//go:build !linux && !darwin

package syslock

import "context"

func watchPlatform(ctx context.Context, _ Options, _ func(Reason)) {
	<-ctx.Done()
}
