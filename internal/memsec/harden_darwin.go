//go:build darwin

package memsec

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// HardenProcess disables core dumps for the current process.
func HardenProcess() error {
	rlim := &unix.Rlimit{Cur: 0, Max: 0}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, rlim); err != nil {
		return fmt.Errorf("memsec: setrlimit RLIMIT_CORE: %w", err)
	}
	return nil
}
