//go:build linux

package memsec

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// HardenProcess disables core dumps and ptrace attachment for the current process.
func HardenProcess() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("memsec: prctl PR_SET_DUMPABLE: %w", err)
	}
	rlim := &unix.Rlimit{Cur: 0, Max: 0}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, rlim); err != nil {
		return fmt.Errorf("memsec: setrlimit RLIMIT_CORE: %w", err)
	}
	return nil
}
