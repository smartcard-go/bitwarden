package cli_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/cli"
	"github.com/smartcard-go/bitwarden/internal/config"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/server"
	"github.com/smartcard-go/bitwarden/internal/vault"
	"github.com/smartcard-go/clikit/logging"
)

func newTestCLISetup(t *testing.T) (func(args ...string) (string, string, error), *bytes.Buffer) {
	t.Helper()

	const email = "alice@example.com"
	const password = "cli-password"
	const kdfIters = 50
	pin := []byte("123456")

	mk, _ := bwcrypto.DeriveMasterKey([]byte(password), email, bwcrypto.KDFParams{Type: 0, Iterations: kdfIters})
	hash, _ := bwcrypto.MasterPasswordHash(mk, []byte(password))
	stretched, _ := bwcrypto.StretchKey(mk)
	defer stretched.Clear()

	userKey := make([]byte, 64)
	_, _ = rand.Read(userKey)
	userSym, _ := bwcrypto.ParseSymKey(userKey)
	defer userSym.Clear()

	protectedKey, _ := bwcrypto.EncryptSym(userKey, stretched)
	encFolder, _ := bwcrypto.EncryptSym([]byte("Personal"), userSym)
	encName, _ := bwcrypto.EncryptSym([]byte("GitHub"), userSym)
	encUser, _ := bwcrypto.EncryptSym([]byte("alice"), userSym)
	encPass, _ := bwcrypto.EncryptSym([]byte("s3cr3t-gh"), userSym)
	encTOTP, _ := bwcrypto.EncryptSym([]byte("GEZDGNBVGY3TQOJQ"), userSym)

	// Virtual FIDO2 key for CLI `fido list` and `login --method fido`.
	auth := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-cli",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "CLI Test FIDO",
	}, auth.HIDHandler())

	devs, _ := ctap.Discover(t.Context(), ctap.DiscoverOptions{Transport: ctap.TransportHID})
	c, _ := ctap.OpenDescriptor(t.Context(), devs[0])
	_ = c.SetPIN(t.Context(), bytes.Clone(pin))
	tok, _ := c.GetPINToken(t.Context(), bytes.Clone(pin), ctap.PermMakeCredential|ctap.PermGetAssertion, "127.0.0.1")
	cdh := sha256.Sum256([]byte("cli-reg"))
	mc, _ := c.MakeCredential(t.Context(), ctap.MakeCredentialRequest{
		ClientDataHash: cdh[:],
		RP:             ctap.RelyingParty{ID: "127.0.0.1", Name: "CLI"},
		User:           ctap.UserEntity{ID: []byte("u1"), Name: email},
		Options:        map[string]bool{"rk": true},
		Extensions:     map[string]any{"hmac-secret": true},
		PinToken:       tok,
	})
	ad, _ := ctap.ParseAuthData(mc.AuthData)
	credIDB64 := base64.RawURLEncoding.EncodeToString(ad.CredentialID)

	salt1 := fido.PRFSaltForBitwarden()
	asserts, _ := c.GetAssertion(t.Context(), ctap.GetAssertionRequest{
		RPID:           "127.0.0.1",
		ClientDataHash: cdh[:],
		PinToken:       tok,
		HMACSecret:     &ctap.HMACSecretInput{Salt1: salt1[:]},
	})
	tok.Clear()
	_ = c.Close()

	prfRSA, _ := rsa.GenerateKey(rand.Reader, 2048)
	prfRSADER, _ := x509.MarshalPKCS8PrivateKey(prfRSA)
	prfSym, _ := bwcrypto.StretchKey(asserts[0].HMACSecret.Output1)
	asserts[0].HMACSecret.Clear()
	defer prfSym.Clear()
	encPRFPriv, _ := bwcrypto.EncryptSym(prfRSADER, prfSym)
	encPRFUser, _ := bwcrypto.EncryptRSAOAEP_SHA1(userKey, &prfRSA.PublicKey)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{Kdf: 0, KdfIterations: kdfIters})
	})
	mux.HandleFunc("GET /identity/accounts/webauthn/assertion-options", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{
			"token": "tok",
			"options": map[string]any{
				"challenge":        base64.RawURLEncoding.EncodeToString([]byte("cli-chal")),
				"rpId":             "127.0.0.1",
				"userVerification": "required",
				"allowCredentials": []map[string]any{{"type": "public-key", "id": credIDB64}},
			},
		})
	})
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.Form.Get("grant_type") {
		case "password":
			if r.Form.Get("password") != hash {
				http.Error(w, "bad pass", http.StatusBadRequest)
				return
			}
			_ = json.MarshalWrite(w, bwapi.TokenResponse{
				AccessToken: "at", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer", Key: protectedKey,
			})
		case "webauthn":
			_ = json.MarshalWrite(w, bwapi.TokenResponse{
				AccessToken: "at", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer",
				UserDecryptionOptions: &bwapi.UserDecryptionOptions{
					WebAuthnPrfOption: &bwapi.WebAuthnPrfOption{
						EncryptedPrivateKey: encPRFPriv,
						EncryptedUserKey:    encPRFUser,
						CredentialID:        credIDB64,
					},
				},
			})
		}
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{ID: "u1", Email: email},
			Folders: []bwapi.FolderResponse{{ID: "f1", Name: encFolder}},
			Ciphers: []bwapi.CipherResponse{{
				ID: "c1", FolderID: "f1", Type: 1, Name: encName,
				Login: &bwapi.LoginAPI{Username: encUser, Password: encPass, Totp: encTOTP},
			}},
		})
	})

	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	logger, _ := logging.New(logging.Config{Level: "warn", Format: "text"}, io.Discard)
	v := vault.New(vault.Options{
		DefaultServerURL: hs.URL,
		LockTimeout:      5 * time.Minute,
		DeviceID:         "cli-dev",
		HTTPClient:       hs.Client(),
		Logger:           logger,
	})
	t.Cleanup(v.Logout)

	connSrv := server.NewConnectServer(server.Options{
		Vault:          v,
		Logger:         logger,
		AllowInProcess: true,
	})
	tr := connectinprocess.New(connSrv)

	var stdinBuf bytes.Buffer
	runCLI := func(args ...string) (string, string, error) {
		var out, errOut bytes.Buffer
		app := cli.NewApp()
		app.In = &stdinBuf
		app.Out = &out
		app.Err = &errOut
		app.IsTerminal = func(io.Writer) bool { return false }
		app.DialTransport = func(config.ClientConfig) connect.Transport { return tr }
		app.Prompter.AskSecret = func(prompt string) ([]byte, error) {
			if strings.Contains(prompt, "PIN") {
				return bytes.Clone(pin), nil
			}
			return []byte(password), nil
		}
		err := app.Run(t.Context(), args)
		return out.String(), errOut.String(), err
	}
	return runCLI, &stdinBuf
}

func TestCLICommandsEndToEnd(t *testing.T) {
	runCLI, _ := newTestCLISetup(t)

	// fido list
	out, _, err := runCLI("fido", "list")
	if err != nil || !strings.Contains(out, "CLI Test FIDO") {
		t.Fatalf("fido list = (%q, %v)", out, err)
	}

	// passwordless FIDO PRF login
	out, _, err = runCLI("login", "--method", "fido", "--transport", "hid")
	if err != nil || !strings.Contains(out, "unlocked") {
		t.Fatalf("login --method fido = (%q, %v)", out, err)
	}

	// status --json
	out, _, err = runCLI("status", "--json")
	if err != nil || !strings.Contains(out, `"state": "unlocked"`) {
		t.Fatalf("status --json = (%q, %v)", out, err)
	}

	// item list, folder list
	out, _, err = runCLI("item", "list")
	if err != nil || !strings.Contains(out, "GitHub") {
		t.Fatalf("item list = (%q, %v)", out, err)
	}
	out, _, err = runCLI("folder", "list")
	if err != nil || !strings.Contains(out, "Personal") {
		t.Fatalf("folder list = (%q, %v)", out, err)
	}

	// item get masks password by default, reveals with --show-password
	out, _, err = runCLI("item", "get", "GitHub")
	if err != nil || strings.Contains(out, "s3cr3t-gh") || !strings.Contains(out, "••••••••") {
		t.Fatalf("item get should mask password: %q (%v)", out, err)
	}
	out, _, err = runCLI("item", "get", "GitHub", "--show-password")
	if err != nil || !strings.Contains(out, "s3cr3t-gh") {
		t.Fatalf("item get --show-password = (%q, %v)", out, err)
	}

	// item password --raw in non-TTY omits trailing newline
	out, _, err = runCLI("item", "password", "GitHub", "--raw")
	if err != nil || out != "s3cr3t-gh" {
		t.Fatalf("item password --raw = %q (%v), want exact 's3cr3t-gh'", out, err)
	}

	// item username & totp
	out, _, err = runCLI("item", "username", "GitHub", "--raw")
	if err != nil || out != "alice" {
		t.Fatalf("item username --raw = %q (%v)", out, err)
	}
	out, _, err = runCLI("item", "totp", "GitHub", "--raw")
	if err != nil || len(out) != 6 {
		t.Fatalf("item totp --raw = %q (%v)", out, err)
	}

	// lock -> auto unlock via FIDO PRF -> logout
	if _, _, err := runCLI("lock"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	out, _, err = runCLI("unlock", "--transport", "hid")
	if err != nil || !strings.Contains(out, "unlocked") {
		t.Fatalf("unlock = (%q, %v)", out, err)
	}
	if _, _, err := runCLI("logout"); err != nil {
		t.Fatalf("logout: %v", err)
	}
}

func TestCLILoginUsesConfiguredAuthMethodAndTransport(t *testing.T) {
	runCLI, _ := newTestCLISetup(t)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  transport: hid\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runCLI("--config", cfgPath, "config", "show", "--json")
	if err != nil {
		t.Fatalf("config show: %v", err)
	}
	if !strings.Contains(out, `"auth_method": "fido"`) || !strings.Contains(out, `"fido_transport": "hid"`) {
		t.Fatalf("config show output unexpected:\n%s", out)
	}

	// Bare `login` with no --method or --transport must use FIDO PRF from config.yaml.
	out, _, err = runCLI("--config", cfgPath, "login")
	if err != nil || !strings.Contains(out, "unlocked") {
		t.Fatalf("bare login with configured auth-method=fido = (%q, %v)", out, err)
	}

	out, _, err = runCLI("--config", cfgPath, "status", "--json")
	if err != nil || !strings.Contains(out, `"auth_method": "fido-prf"`) {
		t.Fatalf("status --json = (%q, %v), want auth_method fido-prf", out, err)
	}

	if _, _, err := runCLI("--config", cfgPath, "logout"); err != nil {
		t.Fatalf("logout: %v", err)
	}
}
