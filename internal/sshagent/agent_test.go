package sshagent_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/sshagent"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

func TestSSHAgentListSignAndLock(t *testing.T) {
	const email = "alice@example.com"
	const password = "ssh-test-password"
	const kdfIters = 100

	mk, err := bwcrypto.DeriveMasterKey([]byte(password), email, bwcrypto.KDFParams{Type: 0, Iterations: kdfIters})
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := bwcrypto.MasterPasswordHash(mk, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	stretched, err := bwcrypto.StretchKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	defer stretched.Clear()

	userKeyRaw := make([]byte, 64)
	_, _ = rand.Read(userKeyRaw)
	userSym, err := bwcrypto.ParseSymKey(userKeyRaw)
	if err != nil {
		t.Fatal(err)
	}
	defer userSym.Clear()

	protectedKey, err := bwcrypto.EncryptSym(userKeyRaw, stretched)
	if err != nil {
		t.Fatal(err)
	}

	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pubEd)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(privEd, "alice@workstation")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(block))
	pubAuth := string(ssh.MarshalAuthorizedKey(sshPub))
	fp := ssh.FingerprintSHA256(sshPub)

	enc := func(s string) string {
		out, err := bwcrypto.EncryptSym([]byte(s), userSym)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{Kdf: bwcrypto.KDFTypePBKDF2, KdfIterations: kdfIters})
	})
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("password") != expectedHash {
			http.Error(w, "bad pass", http.StatusBadRequest)
			return
		}
		_ = json.MarshalWrite(w, bwapi.TokenResponse{
			AccessToken: "at", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer", Key: protectedKey,
		})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{ID: "u1", Email: email},
			Ciphers: []bwapi.CipherResponse{{
				ID:   "ssh-1",
				Type: 5,
				Name: enc("GitHub Deploy Key"),
				SshKey: &bwapi.SSHKeyAPI{
					PrivateKey:     enc(privPEM),
					PublicKey:      enc(pubAuth),
					KeyFingerprint: enc(fp),
				},
			}},
		})
	})

	hs := httptest.NewServer(mux)
	defer hs.Close()

	v := vault.New(vault.Options{
		DefaultServerURL:  hs.URL,
		AllowInsecureHTTP: true,
		DeviceID:          "ssh-dev",
		HTTPClient:        hs.Client(),
	})
	defer v.Logout()

	if _, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", ""); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(t.TempDir(), "run", "agent.sock")
	ctx := t.Context()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- sshagent.ServeUnix(ctx, sockPath, sshagent.Options{Vault: v})
	}()

	// Poll briefly for socket listener to become ready.
	var conn net.Conn
	for range 100 {
		if conn, err = net.Dial("unix", sockPath); err == nil {
			break
		}
		select {
		case serr := <-serveDone:
			t.Fatalf("ServeUnix exited early: %v", serr)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	if conn == nil {
		t.Fatalf("failed to connect to sshagent socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	cli := agent.NewClient(conn)
	keys, err := cli.List()
	if err != nil {
		t.Fatalf("agent.List: %v", err)
	}
	if len(keys) != 1 || keys[0].Comment != "GitHub Deploy Key" {
		t.Fatalf("agent.List = %+v", keys)
	}

	payload := []byte("ssh-userauth-challenge-data")
	sig, err := cli.Sign(sshPub, payload)
	if err != nil {
		t.Fatalf("agent.Sign: %v", err)
	}
	if err := sshPub.Verify(payload, sig); err != nil {
		t.Fatalf("sshPub.Verify failed: %v", err)
	}

	// Read-only agent must reject mutations.
	if err := cli.RemoveAll(); err == nil {
		t.Fatal("expected read-only error on RemoveAll")
	}

	// Locking the vault must immediately hide keys and refuse signatures.
	v.Lock()
	lockedKeys, err := cli.List()
	if err != nil || len(lockedKeys) != 0 {
		t.Fatalf("expected 0 keys after lock, got (%d, %v)", len(lockedKeys), err)
	}
	if _, err := cli.Sign(sshPub, payload); err == nil || errors.Is(err, ssh.ErrNoAuth) {
		t.Fatalf("expected signing refusal after lock, got %v", err)
	}
}
