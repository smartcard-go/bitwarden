// Package server wires the Connect-RPC v2 AuthService and VaultService handlers,
// peer credential and protovalidate interceptors, and UDS HTTP/2 server.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/smartcard-go/daemonkit/connectipc"
	"github.com/smartcard-go/daemonkit/ipc"

	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

// Options configures the Connect-RPC v2 server.
type Options struct {
	Vault          *vault.Vault
	Logger         *slog.Logger
	AllowedUID     *uint32
	AllowedExes    []string
	AllowInProcess bool
}

// NewConnectServer builds a Connect-RPC v2 *connect.Server with Unix peer
// credential authorization, audit logging, and protovalidate interceptors.
func NewConnectServer(opts Options) *connect.Server {
	srv := connect.NewServer(
		connectipc.NewPeerAuthInterceptor(connectipc.PeerAuthConfig{
			AllowedUID:     opts.AllowedUID,
			AllowedExes:    opts.AllowedExes,
			AllowInProcess: opts.AllowInProcess,
			Logger:         opts.Logger,
		}),
		connectipc.MustNewValidateInterceptor(),
	)
	bitwardenv1connect.RegisterAuthServiceHandler(srv, &authHandler{
		vault:  opts.Vault,
		logger: opts.Logger,
	})
	bitwardenv1connect.RegisterVaultServiceHandler(srv, &vaultHandler{
		vault:  opts.Vault,
		logger: opts.Logger,
	})
	return srv
}

// NewHandler mounts the Connect-RPC v2 server onto an *http.ServeMux.
func NewHandler(opts Options) http.Handler {
	mux := http.NewServeMux()
	connecthttp.Mount(
		mux,
		NewConnectServer(opts),
		connecthttp.WithReadMaxBytes(4<<20),
		connecthttp.WithRequireConnectProtocolHeader(),
	)
	return mux
}

// ServeUnix listens on socketPath and serves Connect-RPC v2 until ctx is canceled.
func ServeUnix(ctx context.Context, socketPath string, opts Options) error {
	ln, cleanup, err := ipc.ListenUnix(socketPath)
	if err != nil {
		return err
	}
	defer cleanup()

	httpSrv := ipc.NewHTTPServer(NewHandler(opts), opts.Logger)
	if opts.Logger != nil {
		opts.Logger.InfoContext(ctx, "bitwarden-server listening", "socket", socketPath)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		opts.Vault.Logout()
		if opts.Logger != nil {
			opts.Logger.InfoContext(shutCtx, "bitwarden-server shut down cleanly")
		}
		return nil
	case err := <-errCh:
		opts.Vault.Logout()
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("server: serve unix: %w", err)
		}
		return nil
	}
}
