package ipc_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/ipc"
	"github.com/smartcard-go/bitwarden/internal/logging"
)

type testAuthHandler struct {
	bitwardenv1connect.UnimplementedAuthServiceHandler
}

func (testAuthHandler) Status(ctx context.Context, _ *bitwardenv1.StatusRequest) (*bitwardenv1.StatusResponse, error) {
	cred, _, _ := ipc.PeerFromContext(ctx)
	return &bitwardenv1.StatusResponse{
		Status: &bitwardenv1.AuthStatus{
			State:  bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT,
			Caller: cred.ToProto(),
		},
	}, nil
}

func (testAuthHandler) LoginFidoPrf(_ context.Context, stream bitwardenv1connect.AuthServiceLoginFidoPrfServerStream) error {
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	if first.GetStart() == nil {
		return connect.NewError(connect.CodeInvalidArgument, "missing start")
	}
	if err := stream.Send(&bitwardenv1.LoginFidoPrfResponse{
		Step: &bitwardenv1.LoginFidoPrfResponse_Event{
			Event: &bitwardenv1.FidoEvent{
				Kind:    bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_INFO,
				Message: "bidi-ok",
			},
		},
	}); err != nil {
		return err
	}
	return stream.Send(&bitwardenv1.LoginFidoPrfResponse{
		Step: &bitwardenv1.LoginFidoPrfResponse_Complete{
			Complete: &bitwardenv1.AuthStatus{State: bitwardenv1.AuthState_AUTH_STATE_UNLOCKED},
		},
	})
}

func startTestUDS(t *testing.T, cfg ipc.PeerAuthConfig) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "run", "bw.sock")
	ln, cleanup, err := ipc.ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	t.Cleanup(cleanup)

	srv := connect.NewServer(ipc.NewPeerAuthInterceptor(cfg))
	bitwardenv1connect.RegisterAuthServiceHandler(srv, testAuthHandler{})
	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv)

	httpSrv := ipc.NewHTTPServer(mux, cfg.Logger)
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	})
	return sockPath
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUnixPeerCredsAndBidiH2C(t *testing.T) {
	var logBuf syncBuffer
	logger, err := logging.New(logging.Config{Level: "info", Format: "text"}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	sockPath := startTestUDS(t, ipc.PeerAuthConfig{
		AllowedExes: []string{exe},
		Logger:      logger,
	})

	client := bitwardenv1connect.NewAuthServiceClient(
		connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockPath), "http://bitwarden.local")),
	)

	resp, err := client.Status(t.Context(), &bitwardenv1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	caller := resp.GetStatus().GetCaller()
	if caller == nil {
		t.Fatal("expected Caller in Status response")
	}
	if int(caller.Uid) != os.Getuid() || int(caller.Pid) != os.Getpid() {
		t.Fatalf("unexpected caller peer: %+v (want uid=%d pid=%d)", caller, os.Getuid(), os.Getpid())
	}

	// Verify h2c bidirectional stream works over the same Unix domain socket.
	stream, err := client.LoginFidoPrf(t.Context())
	if err != nil {
		t.Fatalf("LoginFidoPrf: %v", err)
	}
	if err := stream.Send(&bitwardenv1.LoginFidoPrfRequest{
		Step: &bitwardenv1.LoginFidoPrfRequest_Start{
			Start: &bitwardenv1.FidoStart{},
		},
	}); err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	ev, err := stream.Receive()
	if err != nil || ev.GetEvent().GetMessage() != "bidi-ok" {
		t.Fatalf("first stream msg = (%+v, %v), want bidi-ok", ev, err)
	}
	done, err := stream.Receive()
	if err != nil || done.GetComplete().GetState() != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		t.Fatalf("second stream msg = (%+v, %v), want UNLOCKED", done, err)
	}
	_ = stream.Close()

	var logs string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		logs = logBuf.String()
		if strings.Contains(logs, "peer.pid=") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(logs, "peer.pid=") {
		t.Fatalf("expected peer audit log in slog output, got:\n%s", logs)
	}
}

func TestUnixPeerCredDenied(t *testing.T) {
	wrongUID := uint32(os.Getuid() + 1)
	sockPath := startTestUDS(t, ipc.PeerAuthConfig{
		AllowedUID: &wrongUID,
	})
	client := bitwardenv1connect.NewAuthServiceClient(
		connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockPath), "http://bitwarden.local")),
	)
	_, err := client.Status(t.Context(), &bitwardenv1.StatusRequest{})
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for mismatched UID, got %v", err)
	}

	sockExe := startTestUDS(t, ipc.PeerAuthConfig{
		AllowedExes: []string{"/definitely/not/this/binary"},
	})
	client2 := bitwardenv1connect.NewAuthServiceClient(
		connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockExe), "http://bitwarden.local")),
	)
	_, err = client2.Status(t.Context(), &bitwardenv1.StatusRequest{})
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for disallowed exe, got %v", err)
	}
}

func TestListenUnixHardening(t *testing.T) {
	dir := t.TempDir()
	insecureDir := filepath.Join(dir, "insecure")
	if err := os.Mkdir(insecureDir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(insecureDir, 0o755)
	if _, _, err := ipc.ListenUnix(filepath.Join(insecureDir, "bw.sock")); err == nil {
		t.Fatal("expected ListenUnix to reject group/world-readable socket directory")
	}

	// Stale socket cleanup: bind and close raw socket without removing file.
	stalePath := filepath.Join(dir, "sec", "bw.sock")
	if err := os.Mkdir(filepath.Dir(stalePath), 0o700); err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: stalePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	rawLn.SetUnlinkOnClose(false)
	_ = rawLn.Close()

	ln, cleanup, err := ipc.ListenUnix(stalePath)
	if err != nil {
		t.Fatalf("ListenUnix should recover stale socket, got: %v", err)
	}
	defer cleanup()

	// Active socket must not be overwritten.
	if _, _, err := ipc.ListenUnix(stalePath); err == nil {
		t.Fatal("expected ListenUnix to reject already-active socket")
	}
	_ = ln
}
