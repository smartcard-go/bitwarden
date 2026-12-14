// Package state manages persistent non-secret local state such as the device
// identifier UUID. Secret material is never persisted to disk.
package state

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"uuid"
)

// DefaultStateDir returns the directory for non-secret local state.
func DefaultStateDir() string {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "bitwarden")
	}
	if runtime.GOOS == "darwin" {
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			return filepath.Join(cfg, "bitwarden")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state", "bitwarden")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("bitwarden-state-%d", os.Getuid()))
}

// LoadOrCreateDeviceID loads a persistent RFC 9562 UUID from <stateDir>/device_id
// or generates and stores a new one with 0600 permissions using Go 1.27 uuid.
func LoadOrCreateDeviceID(stateDir string) (string, error) {
	if stateDir == "" {
		stateDir = DefaultStateDir()
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", fmt.Errorf("state: create state dir: %w", err)
	}
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return "", fmt.Errorf("state: open state dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	if b, err := root.ReadFile("device_id"); err == nil {
		raw := strings.TrimSpace(string(b))
		if id, perr := uuid.Parse(raw); perr == nil {
			return id.String(), nil
		}
	}

	id := uuid.New().String()
	if err := root.WriteFile("device_id", []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("state: write device_id: %w", err)
	}
	return id, nil
}
