//go:build linux

// Package sandbox applies OS-level self-sandboxing (Linux Landlock) to restrict
// bitwarden-server's filesystem and UNIX-socket access to only required paths.
package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/landlock-lsm/go-landlock/landlock"
)

// Options configures the filesystem and IPC paths allowed after sandboxing.
type Options struct {
	SocketPath     string
	SSHAgentSocket string
}

// Apply restricts the current Linux process using Landlock (best-effort up to ABI V11).
// Returns (true, nil) when enforcement succeeds.
func Apply(opts Options) (bool, error) {
	seen := make(map[string]struct{})
	var sockDirs []string
	addSockDir := func(sockPath string) error {
		trimmed := strings.TrimSpace(sockPath)
		if trimmed == "" {
			return nil
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return fmt.Errorf("sandbox: resolve socket dir for %q: %w", trimmed, err)
		}
		dir := filepath.Dir(abs)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("sandbox: prepare socket dir %s: %w", dir, err)
		}
		if _, ok := seen[dir]; !ok {
			seen[dir] = struct{}{}
			sockDirs = append(sockDirs, dir)
		}
		return nil
	}

	if err := addSockDir(opts.SocketPath); err != nil {
		return false, err
	}
	if err := addSockDir(opts.SSHAgentSocket); err != nil {
		return false, err
	}

	var rules []landlock.Rule
	if len(sockDirs) > 0 {
		rules = append(rules, landlock.RWDirs(sockDirs...).WithResolveUnix())
	}

	// FIDO2 USB HID + PC/SC NFC devices and runtime loader libraries.
	rules = append(rules,
		landlock.RODirs("/sys/class/hidraw", "/sys/devices").IgnoreIfMissing(),
		landlock.RWFiles("/dev").WithIoctlDev().IgnoreIfMissing(),
		landlock.RODirs("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/etc/ld.so.conf.d").IgnoreIfMissing(),
		landlock.ROFiles("/etc/ld.so.cache", "/etc/ld.so.conf").IgnoreIfMissing(),
		landlock.RWDirs("/run/pcscd", "/var/run/pcscd").WithResolveUnix().IgnoreIfMissing(),
	)

	// Outbound TLS 1.3 roots, DNS resolution, and local timezone metadata.
	rules = append(rules,
		landlock.RODirs("/etc/ssl", "/etc/pki", "/etc/ca-certificates", "/usr/share/ca-certificates", "/usr/share/zoneinfo").IgnoreIfMissing(),
		landlock.ROFiles("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/localtime", "/etc/services", "/etc/protocols").IgnoreIfMissing(),
	)

	// Kernel SO_PEERCRED /proc/<pid> metadata inspection.
	rules = append(rules,
		landlock.RODirs("/proc").IgnoreIfMissing(),
	)

	// D-Bus system and session sockets for OS screen-lock/sleep auto-lock monitoring.
	rules = append(rules,
		landlock.RWFiles("/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket").WithResolveUnix().IgnoreIfMissing(),
	)
	if xdgRuntime := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdgRuntime != "" {
		rules = append(rules,
			landlock.RWFiles(filepath.Join(xdgRuntime, "bus")).WithResolveUnix().IgnoreIfMissing(),
		)
	}
	if sessionBusPaths := parseDBusUnixPaths(os.Getenv("DBUS_SESSION_BUS_ADDRESS")); len(sessionBusPaths) > 0 {
		rules = append(rules,
			landlock.RWFiles(sessionBusPaths...).WithResolveUnix().IgnoreIfMissing(),
		)
	}

	if err := landlock.V11.BestEffort().RestrictPaths(rules...); err != nil {
		return false, fmt.Errorf("sandbox: restrict paths: %w", err)
	}
	return true, nil
}

func parseDBusUnixPaths(addr string) []string {
	var paths []string
	seen := make(map[string]struct{})
	for entry := range strings.SplitSeq(addr, ";") {
		if !strings.HasPrefix(entry, "unix:") {
			continue
		}
		for kv := range strings.SplitSeq(strings.TrimPrefix(entry, "unix:"), ",") {
			if p, ok := strings.CutPrefix(kv, "path="); ok {
				p = strings.TrimSpace(p)
				if p != "" {
					if _, dup := seen[p]; !dup {
						seen[p] = struct{}{}
						paths = append(paths, p)
					}
				}
			}
		}
	}
	return paths
}
