//go:build unix

package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/server"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

func TestVerifiedClientHTTPRejectsUnsafePathsAndVerifiesServer(t *testing.T) {
	base := t.TempDir()

	t.Run("missing_socket_preserves_os_ErrNotExist", func(t *testing.T) {
		dir := filepath.Join(base, "okdir")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "missing.sock")
		err := verifySocketPath(sock)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got %v", err)
		}
	})

	t.Run("rejects_insecure_parent_dir", func(t *testing.T) {
		dir := filepath.Join(base, "wide-dir")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "bw.sock")
		err := verifySocketPath(sock)
		if err == nil || !strings.Contains(err.Error(), "unsafe permissions") {
			t.Fatalf("expected unsafe permissions error for parent dir, got %v", err)
		}
	})

	t.Run("rejects_insecure_socket_mode", func(t *testing.T) {
		dir := filepath.Join(base, "sock-dir")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "wide.sock")
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		if err := os.Chmod(sock, 0o666); err != nil {
			t.Fatal(err)
		}
		verr := verifySocketPath(sock)
		if verr == nil || !strings.Contains(verr.Error(), "unsafe permissions") {
			t.Fatalf("expected unsafe permissions error for socket, got %v", verr)
		}
	})

	t.Run("rejects_symlink_socket", func(t *testing.T) {
		dir := filepath.Join(base, "sym-dir")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "real.sock")
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", target)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		if err := os.Chmod(target, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.sock")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		verr := verifySocketPath(link)
		if verr == nil || !strings.Contains(verr.Error(), "must not be a symlink") {
			t.Fatalf("expected symlink rejection error, got %v", verr)
		}
	})

	t.Run("allows_verified_server_connection", func(t *testing.T) {
		sock := filepath.Join(base, "srv", "bw.sock")
		v := vault.New(&vault.Options{DeviceID: "cli-ipc-test"})
		defer v.Logout()

		srvCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- server.ServeUnix(srvCtx, sock, server.Options{Vault: v})
		}()

		hc := newVerifiedClientHTTP(sock)
		tr := connecthttp.NewTransport(hc, "http://bitwarden.local")
		client := bitwardenv1connect.NewAuthServiceClient(connect.NewClient(tr))

		var (
			resp *bitwardenv1.StatusResponse
			err  error
		)
		for range 100 {
			resp, err = client.Status(t.Context(), &bitwardenv1.StatusRequest{})
			if err == nil {
				break
			}
			select {
			case serr := <-errCh:
				t.Fatalf("ServeUnix exited early: %v", serr)
			default:
			}
		}
		if err != nil {
			t.Fatalf("Status RPC over verified Unix socket failed: %v", err)
		}
		if resp.Status == nil || resp.Status.ServerPid <= 0 {
			t.Fatalf("unexpected Status response: %+v", resp.Status)
		}
	})
}
