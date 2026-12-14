//go:build !linux

// Package sandbox provides OS-level self-sandboxing hooks for bitwarden-server.
package sandbox

// Options configures the filesystem and IPC paths allowed after sandboxing.
type Options struct {
	SocketPath     string
	SSHAgentSocket string
}

// Apply is a no-op on non-Linux platforms where Landlock is unavailable.
func Apply(_ Options) (bool, error) {
	return false, nil
}
