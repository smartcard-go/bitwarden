package ipc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// DefaultSocketPath returns the default Unix domain socket path for the current user.
func DefaultSocketPath() string {
	if runtime.GOOS == "darwin" {
		if dir, err := os.UserCacheDir(); err == nil && dir != "" {
			return filepath.Join(dir, "bitwarden-server", "bw.sock")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".bitwarden-server.sock")
		}
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "bitwarden-server", "bw.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("bitwarden-server-%d", os.Getuid()), "bw.sock")
}

// ListenUnix creates a private (0700) parent directory, removes any stale socket
// if no daemon is actively listening, binds a Unix stream listener, sets mode
// 0600 on the socket file, and returns the listener plus a cleanup function.
func ListenUnix(path string) (*net.UnixListener, func(), error) {
	if path == "" {
		return nil, nil, errors.New("ipc: socket path must not be empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: resolve socket path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("ipc: create socket directory: %w", err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: stat socket directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return nil, nil, fmt.Errorf("ipc: socket parent %s is not a directory", dir)
	}
	if err := checkDirOwnership(dir, dirInfo); err != nil {
		return nil, nil, err
	}

	if fi, err := os.Lstat(absPath); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("ipc: %s exists and is not a socket", absPath)
		}
		conn, dialErr := net.DialTimeout("unix", absPath, 150*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("ipc: socket %s is already active", absPath)
		}
		if err := os.Remove(absPath); err != nil {
			return nil, nil, fmt.Errorf("ipc: remove stale socket %s: %w", absPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("ipc: lstat socket %s: %w", absPath, err)
	}

	addr := &net.UnixAddr{Name: absPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: listen unix %s: %w", absPath, err)
	}
	if err := os.Chmod(absPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(absPath)
		return nil, nil, fmt.Errorf("ipc: chmod socket %s: %w", absPath, err)
	}

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = ln.Close()
			_ = os.Remove(absPath)
		})
	}
	return ln, cleanup, nil
}

// NewHTTPServer builds an *http.Server speaking HTTP/1.1 and unencrypted HTTP/2 (h2c)
// over Unix domain sockets, attaching kernel-verified PeerCred to every connection's context.
func NewHTTPServer(handler http.Handler, logger *slog.Logger) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	return &http.Server{
		Handler:           handler,
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				err := fmt.Errorf("ipc: unexpected connection type %T (want *net.UnixConn)", c)
				if logger != nil {
					logger.Warn("rejected non-unix connection", "error", err)
				}
				return WithPeer(ctx, PeerCred{}, err)
			}
			cred, err := ExtractPeer(uc)
			if err != nil && logger != nil {
				logger.Warn("failed to extract unix peer credentials", "error", err)
			}
			return WithPeer(ctx, cred, err)
		},
	}
}

// NewClientHTTP returns an *http.Client configured to talk h2c (HTTP/2 prior knowledge)
// over the Unix domain socket at socketPath, enabling both unary and bidirectional
// streaming Connect-RPC v2 calls without TLS.
func NewClientHTTP(socketPath string) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(false)
	protocols.SetUnencryptedHTTP2(true)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Protocols: protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: tr,
	}
}
