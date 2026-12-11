//go:build !linux && !darwin

package memsec

// HardenProcess is a no-op on unsupported platforms.
func HardenProcess() error {
	return nil
}
