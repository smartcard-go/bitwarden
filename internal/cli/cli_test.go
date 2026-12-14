package cli_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/cli"
	"github.com/smartcard-go/bitwarden/internal/config"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/server"
	"github.com/smartcard-go/bitwarden/internal/vault"
	"github.com/smartcard-go/clikit/logging"
	"go.yaml.in/yaml/v3"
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
	encNotes, _ := bwcrypto.EncryptSym([]byte("gh notes"), userSym)
	encUser, _ := bwcrypto.EncryptSym([]byte("alice"), userSym)
	encPass, _ := bwcrypto.EncryptSym([]byte("s3cr3t-gh"), userSym)
	encTOTP, _ := bwcrypto.EncryptSym([]byte("GEZDGNBVGY3TQOJQ"), userSym)
	encURI, _ := bwcrypto.EncryptSym([]byte("https://github.com"), userSym)
	encCustomName, _ := bwcrypto.EncryptSym([]byte("API_TOKEN"), userSym)
	encCustomVal, _ := bwcrypto.EncryptSym([]byte("tok-secret-99"), userSym)
	encDupName, _ := bwcrypto.EncryptSym([]byte("DupWork"), userSym)
	encDupUser1, _ := bwcrypto.EncryptSym([]byte("dup-alice"), userSym)
	encDupUser2, _ := bwcrypto.EncryptSym([]byte("dup-bob"), userSym)
	encCardName, _ := bwcrypto.EncryptSym([]byte("Corp Card"), userSym)
	encCardNum, _ := bwcrypto.EncryptSym([]byte("42424242"), userSym)
	encCardCode, _ := bwcrypto.EncryptSym([]byte("321"), userSym)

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
			Ciphers: []bwapi.CipherResponse{
				{
					ID: "c1", FolderID: "f1", Type: 1, Name: encName, Notes: encNotes,
					Login: &bwapi.LoginAPI{
						Username: encUser,
						Password: encPass,
						Totp:     encTOTP,
						Uris:     []bwapi.LoginURIAPI{{URI: encURI}},
					},
					Fields: []bwapi.FieldAPI{
						{Name: encCustomName, Value: encCustomVal, Type: 1},
					},
				},
				{
					ID: "c2", FolderID: "f1", Type: 1, Name: encDupName,
					Login: &bwapi.LoginAPI{Username: encDupUser1},
				},
				{
					ID: "c3", Type: 1, Name: encDupName,
					Login: &bwapi.LoginAPI{Username: encDupUser2},
				},
				{
					ID: "c4", Type: 3, Name: encCardName,
					Card: &bwapi.CardAPI{Number: encCardNum, Code: encCardCode},
				},
			},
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

func TestCLIStructuredOutputYAMLAndJSON(t *testing.T) {
	runCLI, _ := newTestCLISetup(t)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  transport: hid\n  output: yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runCLI("--config", cfgPath, "config", "show")
	if err != nil {
		t.Fatalf("config show -o yaml: %v", err)
	}
	var cfgMap map[string]any
	if err := yaml.Unmarshal([]byte(out), &cfgMap); err != nil {
		t.Fatalf("yaml.Unmarshal config show: %v\n%s", err, out)
	}
	if cfgMap["output"] != "yaml" || cfgMap["auth_method"] != "fido" {
		t.Fatalf("unexpected config show YAML: %#v", cfgMap)
	}

	if _, _, err := runCLI("--config", cfgPath, "login"); err != nil {
		t.Fatalf("login: %v", err)
	}
	defer func() { _, _, _ = runCLI("--config", cfgPath, "logout") }()

	// status in YAML (inherited from config.yaml client.output: yaml)
	out, _, err = runCLI("--config", cfgPath, "status")
	if err != nil {
		t.Fatalf("status yaml: %v", err)
	}
	var stMap map[string]any
	if err := yaml.Unmarshal([]byte(out), &stMap); err != nil {
		t.Fatalf("yaml.Unmarshal status: %v\n%s", err, out)
	}
	if stMap["state"] != "unlocked" || stMap["auth_method"] != "fido-prf" {
		t.Fatalf("unexpected status YAML: %#v", stMap)
	}

	// -o json overrides client.output: yaml
	out, _, err = runCLI("--config", cfgPath, "status", "-o", "json")
	if err != nil || !strings.Contains(out, `"state": "unlocked"`) {
		t.Fatalf("status -o json = (%q, %v)", out, err)
	}

	// item list YAML
	out, _, err = runCLI("--config", cfgPath, "item", "list")
	if err != nil {
		t.Fatalf("item list yaml: %v", err)
	}
	var listItems []map[string]any
	if err := yaml.Unmarshal([]byte(out), &listItems); err != nil || len(listItems) != 4 {
		t.Fatalf("item list yaml = (%d, %v)\n%s", len(listItems), err, out)
	}

	// item get YAML
	out, _, err = runCLI("--config", cfgPath, "item", "get", "GitHub")
	if err != nil {
		t.Fatalf("item get yaml: %v", err)
	}
	var itemMap map[string]any
	if err := yaml.Unmarshal([]byte(out), &itemMap); err != nil {
		t.Fatalf("yaml.Unmarshal item get: %v\n%s", err, out)
	}
	if itemMap["name"] != "GitHub" || itemMap["notes"] != "gh notes" {
		t.Fatalf("unexpected item YAML: %#v", itemMap)
	}

	// item get -f custom field in YAML and item field selector in YAML/raw
	out, _, err = runCLI("--config", cfgPath, "item", "get", "GitHub", "-f", "API_TOKEN")
	if err != nil {
		t.Fatalf("item get -f API_TOKEN: %v", err)
	}
	var fieldMap map[string]any
	if err := yaml.Unmarshal([]byte(out), &fieldMap); err != nil {
		t.Fatalf("yaml.Unmarshal item get -f: %v\n%s", err, out)
	}
	if fieldMap["field"] != "API_TOKEN" || fieldMap["value"] != "tok-secret-99" {
		t.Fatalf("unexpected field YAML: %#v", fieldMap)
	}

	out, _, err = runCLI("--config", cfgPath, "item", "field", "Corp Card", "card.number")
	if err != nil {
		t.Fatalf("item field card.number: %v", err)
	}
	if err := yaml.Unmarshal([]byte(out), &fieldMap); err != nil {
		t.Fatalf("yaml.Unmarshal item field: %v\n%s", err, out)
	}
	if fieldMap["field"] != "card.number" || fieldMap["value"] != "42424242" {
		t.Fatalf("unexpected item field YAML: %#v", fieldMap)
	}

	out, _, err = runCLI("--config", cfgPath, "item", "field", "Corp Card", "cvv", "-o", "text", "--raw")
	if err != nil || out != "321" {
		t.Fatalf("item field cvv --raw = (%q, %v), want 321", out, err)
	}

	// folder list YAML
	out, _, err = runCLI("--config", cfgPath, "folder", "list")
	if err != nil {
		t.Fatalf("folder list yaml: %v", err)
	}
	var folders []map[string]any
	if err := yaml.Unmarshal([]byte(out), &folders); err != nil || len(folders) != 1 || folders[0]["name"] != "Personal" {
		t.Fatalf("folder list yaml = (%#v, %v)\n%s", folders, err, out)
	}
}

func TestCLICompleteDynamic(t *testing.T) {
	runCLI, _ := newTestCLISetup(t)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  transport: hid\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runCLI("--config", cfgPath, "login"); err != nil {
		t.Fatalf("login: %v", err)
	}
	defer func() { _, _, _ = runCLI("--config", cfgPath, "logout") }()

	// 1) Item name completion: unique names + duplicate-name disambiguation by ID, zero secret leakage.
	out, _, err := runCLI("--config", cfgPath, "__complete", "item", "get", "")
	if err != nil {
		t.Fatalf("__complete item get: %v", err)
	}
	for _, want := range []string{"GitHub\tlogin (alice)", "Corp Card\tcard", "c2\tDupWork", "c3\tDupWork"} {
		if !strings.Contains(out, want) {
			t.Fatalf("__complete item get missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "s3cr3t-gh") || strings.Contains(out, "tok-secret-99") {
		t.Fatalf("__complete item get leaked secret values:\n%s", out)
	}

	// 2) Case-insensitive prefix/substring item completion.
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "get", "git")
	if err != nil || !strings.Contains(out, "GitHub\tlogin (alice)") || strings.Contains(out, "Corp Card") {
		t.Fatalf("__complete item get git = (%q, %v)", out, err)
	}

	// 3) item totp completes only items configured with TOTP.
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "totp", "")
	if err != nil || !strings.Contains(out, "GitHub") || strings.Contains(out, "Corp Card") || strings.Contains(out, "DupWork") {
		t.Fatalf("__complete item totp = (%q, %v)", out, err)
	}

	// 4) item field completes populated fields + custom field names for the selected item only.
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "field", "GitHub", "")
	if err != nil {
		t.Fatalf("__complete item field GitHub: %v", err)
	}
	for _, want := range []string{"password\tLogin password", "API_TOKEN\tCustom field", "fields.API_TOKEN\tCustom field", "uri\tPrimary login URI", "notes\tItem notes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("__complete item field GitHub missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "card.number") || strings.Contains(out, "s3cr3t-gh") || strings.Contains(out, "tok-secret-99") {
		t.Fatalf("__complete item field GitHub leaked unexpected field or secret:\n%s", out)
	}

	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "field", "Corp Card", "")
	if err != nil || !strings.Contains(out, "card.number") || !strings.Contains(out, "card.code") {
		t.Fatalf("__complete item field Corp Card = (%q, %v)", out, err)
	}

	// 5) --field flag completion uses item arg when present.
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "get", "GitHub", "--field", "api")
	if err != nil || !strings.Contains(out, "API_TOKEN") {
		t.Fatalf("__complete item get GitHub --field api = (%q, %v)", out, err)
	}

	// 6) --folder and --output flag completion.
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "list", "--folder", "")
	if err != nil || !strings.Contains(out, "Personal\tf1") {
		t.Fatalf("__complete item list --folder = (%q, %v)", out, err)
	}
	out, _, err = runCLI("--config", cfgPath, "__complete", "-o", "")
	if err != nil || !strings.Contains(out, "yaml") || !strings.Contains(out, "json") {
		t.Fatalf("__complete -o = (%q, %v)", out, err)
	}

	// 7) Degrades gracefully when vault is locked without returning error or leaking items.
	if _, _, err := runCLI("--config", cfgPath, "lock"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "get", "")
	if err != nil {
		t.Fatalf("__complete item get while locked returned error: %v", err)
	}
	if strings.Contains(out, "GitHub") {
		t.Fatalf("__complete while locked should not list items:\n%s", out)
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

type fakeClipboard struct {
	mu   sync.Mutex
	text string
}

func (f *fakeClipboard) Name() string { return "fake-clipboard" }
func (f *fakeClipboard) Copy(_ context.Context, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.text = text
	return nil
}
func (f *fakeClipboard) Read(_ context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.text, nil
}

type devSetup struct {
	run  func(args ...string) (string, string, error)
	in   *bytes.Buffer
	clip *fakeClipboard
	pub  string
	priv string
}

func newFullDevCLISetup(t *testing.T) devSetup {
	t.Helper()

	const email = "alice@example.com"
	const password = "dev-password"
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
	enc := func(s string) string {
		out, _ := bwcrypto.EncryptSym([]byte(s), userSym)
		return out
	}

	pubEd, privEd, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pubEd)
	privBlock, _ := ssh.MarshalPrivateKey(privEd, "alice@work")
	privPEM := string(pem.EncodeToMemory(privBlock))
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	sshFP := ssh.FingerprintSHA256(sshPub)

	// Virtual FIDO2 key so `doctor` and FIDO paths succeed too.
	auth := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-dev",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "Dev Test FIDO",
	}, auth.HIDHandler())

	var mu sync.Mutex
	nextCipherID := 10
	nextFolderID := 10
	folders := []bwapi.FolderResponse{{ID: "f1", Name: enc("Personal")}}
	ciphers := []bwapi.CipherResponse{
		{
			ID: "c1", FolderID: "f1", Type: 1, Name: enc("GitHub"), Notes: enc("gh notes"),
			Login: &bwapi.LoginAPI{
				Username: enc("alice"),
				Password: enc("s3cr3t-gh"),
				Totp:     enc("GEZDGNBVGY3TQOJQ"),
				Uris:     []bwapi.LoginURIAPI{{URI: enc("https://github.com/smartcard-go")}},
			},
			Fields: []bwapi.FieldAPI{
				{Name: enc("API_TOKEN"), Value: enc("tok-secret-99"), Type: 1},
			},
		},
		{
			ID: "c2", FolderID: "f1", Type: 3, Name: enc("Corp Card"),
			Card: &bwapi.CardAPI{Number: enc("42424242"), Code: enc("321")},
		},
		{
			ID: "c3", FolderID: "f1", Type: 5, Name: enc("Work SSH Key"),
			SshKey: &bwapi.SSHKeyAPI{
				PrivateKey:     enc(privPEM),
				PublicKey:      enc(pubAuth),
				KeyFingerprint: enc(sshFP),
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{Kdf: 0, KdfIterations: kdfIters})
	})
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("password") != hash {
			http.Error(w, "bad pass", http.StatusBadRequest)
			return
		}
		_ = json.MarshalWrite(w, bwapi.TokenResponse{
			AccessToken: "at", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer", Key: protectedKey,
		})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{ID: "u1", Email: email},
			Folders: append([]bwapi.FolderResponse(nil), folders...),
			Ciphers: append([]bwapi.CipherResponse(nil), ciphers...),
		})
	})
	mux.HandleFunc("POST /api/folders", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.FolderRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		nextFolderID++
		resp := bwapi.FolderResponse{ID: fmt.Sprintf("f-%d", nextFolderID), Name: req.Name}
		folders = append(folders, resp)
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("DELETE /api/folders/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /api/ciphers", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.CipherRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		nextCipherID++
		var folderID, notes string
		if req.FolderID != nil {
			folderID = *req.FolderID
		}
		if req.Notes != nil {
			notes = *req.Notes
		}
		resp := bwapi.CipherResponse{
			ID:         fmt.Sprintf("c-%d", nextCipherID),
			Type:       req.Type,
			Name:       req.Name,
			FolderID:   folderID,
			Favorite:   req.Favorite,
			Notes:      notes,
			Login:      req.Login,
			SecureNote: req.SecureNote,
			Card:       req.Card,
			Identity:   req.Identity,
			SshKey:     req.SshKey,
			Fields:     req.Fields,
		}
		ciphers = append(ciphers, resp)
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req bwapi.CipherRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var folderID, notes string
		if req.FolderID != nil {
			folderID = *req.FolderID
		}
		if req.Notes != nil {
			notes = *req.Notes
		}
		_ = json.MarshalWrite(w, bwapi.CipherResponse{
			ID:         id,
			Type:       req.Type,
			Name:       req.Name,
			FolderID:   folderID,
			Favorite:   req.Favorite,
			Notes:      notes,
			Login:      req.Login,
			SecureNote: req.SecureNote,
			Card:       req.Card,
			Identity:   req.Identity,
			SshKey:     req.SshKey,
			Fields:     req.Fields,
		})
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/delete", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("DELETE /api/ciphers/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	logger, _ := logging.New(logging.Config{Level: "warn", Format: "text"}, io.Discard)
	v := vault.New(vault.Options{
		DefaultServerURL: hs.URL,
		LockTimeout:      5 * time.Minute,
		DeviceID:         "cli-full-dev",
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

	clip := &fakeClipboard{}
	var stdinBuf bytes.Buffer
	runCLI := func(args ...string) (string, string, error) {
		var out, errOut bytes.Buffer
		app := cli.NewApp()
		app.In = &stdinBuf
		app.Out = &out
		app.Err = &errOut
		app.IsTerminal = func(io.Writer) bool { return false }
		app.Clipboard = clip
		app.DialTransport = func(config.ClientConfig) connect.Transport { return tr }
		app.Prompter.AskSecret = func(prompt string) ([]byte, error) {
			if strings.Contains(prompt, "PIN") {
				return bytes.Clone(pin), nil
			}
			return []byte(password), nil
		}
		app.Prompter.AskConfirm = func(string) bool { return true }
		err := app.Run(t.Context(), args)
		return out.String(), errOut.String(), err
	}

	if _, _, err := runCLI("login", "--email", email); err != nil {
		t.Fatalf("initial login failed: %v", err)
	}

	return devSetup{
		run:  runCLI,
		in:   &stdinBuf,
		clip: clip,
		pub:  pubAuth,
		priv: privPEM,
	}
}

func TestCLIDeveloperWorkflowsAndCRUD(t *testing.T) {
	setup := newFullDevCLISetup(t)

	// 1. ParseSecretRef and `read bw://<item>/<field>`
	if _, err := cli.ParseSecretRef("not-a-uri"); err == nil {
		t.Fatal("expected error for invalid secret ref")
	}
	ref, err := cli.ParseSecretRef("bw://prod/db/password")
	if err != nil || ref.Item != "prod/db" || ref.Field != "password" {
		t.Fatalf("ParseSecretRef(slash item) = (%+v, %v)", ref, err)
	}
	out, _, err := setup.run("read", "bw://GitHub/password", "--raw")
	if err != nil || out != "s3cr3t-gh" {
		t.Fatalf("read password = (%q, %v)", out, err)
	}
	out, _, err = setup.run("read", "bw://Corp Card/card.number", "-o", "json")
	if err != nil || !strings.Contains(out, `"42424242"`) {
		t.Fatalf("read card.number -o json = (%q, %v)", out, err)
	}
	out, _, err = setup.run("read", "bw://GitHub/fields.API_TOKEN", "--raw")
	if err != nil || out != "tok-secret-99" {
		t.Fatalf("read custom field = (%q, %v)", out, err)
	}

	// 2. `--copy` with fake clipboard on `read` and `item pw`
	out, errOut, err := setup.run("item", "pw", "GitHub", "-c")
	if err != nil || out != "" || !strings.Contains(errOut, "Copied") {
		t.Fatalf("item pw -c = (out=%q, err=%q, %v)", out, errOut, err)
	}
	copied, _ := setup.clip.Read(t.Context())
	if copied != "s3cr3t-gh" {
		t.Fatalf("clipboard = %q, want s3cr3t-gh", copied)
	}
	if _, _, err := setup.run("read", "bw://GitHub/fields.API_TOKEN", "--copy"); err != nil {
		t.Fatalf("read --copy: %v", err)
	}
	copied, _ = setup.clip.Read(t.Context())
	if copied != "tok-secret-99" {
		t.Fatalf("clipboard after read --copy = %q", copied)
	}

	// 3. Aliases, FolderName column, SSH key rendering & masking, and top-level `get`
	out, _, err = setup.run("i", "ls")
	if err != nil || !strings.Contains(out, "Personal") || !strings.Contains(out, "Work SSH Key") {
		t.Fatalf("i ls = (%q, %v)", out, err)
	}
	out, _, err = setup.run("get", "GitHub", "-f", "password", "--raw")
	if err != nil || out != "s3cr3t-gh" {
		t.Fatalf("top-level get = (%q, %v)", out, err)
	}
	out, _, err = setup.run("i", "f", "Corp Card", "card.number", "--raw")
	if err != nil || out != "42424242" {
		t.Fatalf("i f = (%q, %v)", out, err)
	}
	out, _, err = setup.run("folders", "ls")
	if err != nil || !strings.Contains(out, "Personal") {
		t.Fatalf("folders ls = (%q, %v)", out, err)
	}
	out, _, err = setup.run("get", "Work SSH Key")
	if err != nil || !strings.Contains(out, "SSH Key") || !strings.Contains(out, setup.pub) || strings.Contains(out, "OPENSSH PRIVATE KEY") {
		t.Fatalf("get SSH key should show pubkey and mask privkey:\n%s (%v)", out, err)
	}
	out, _, err = setup.run("get", "Work SSH Key", "--show-password")
	if err != nil || !strings.Contains(out, "OPENSSH PRIVATE KEY") {
		t.Fatalf("get SSH key --show-password missing private key:\n%s (%v)", out, err)
	}

	// 4. `run` env injection + --env-file + stdout/stderr masking + --no-masking + non-zero exit
	envFile := filepath.Join(t.TempDir(), ".env.bw")
	if err := os.WriteFile(envFile, []byte("TOK=\"bw://GitHub/fields.API_TOKEN\"\nPLAIN=hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GH_PASS", "bw://GitHub/password")
	out, errOut, err = setup.run("run", "--env-file", envFile, "--", "/bin/sh", "-c", `printf "%s|%s|%s\n" "$GH_PASS" "$TOK" "$PLAIN"; printf "err:%s\n" "$GH_PASS" >&2`)
	if err != nil {
		t.Fatalf("run masked: %v (stderr=%q)", err, errOut)
	}
	if out != "[REDACTED]|[REDACTED]|hello\n" {
		t.Fatalf("run stdout masking = %q, want '[REDACTED]|[REDACTED]|hello\\n'", out)
	}
	if errOut != "err:[REDACTED]\n" {
		t.Fatalf("run stderr masking = %q, want 'err:[REDACTED]\\n'", errOut)
	}
	out, _, err = setup.run("run", "--env-file", envFile, "--no-masking", "--", "/bin/sh", "-c", `printf "%s|%s" "$GH_PASS" "$TOK"`)
	if err != nil || out != "s3cr3t-gh|tok-secret-99" {
		t.Fatalf("run --no-masking = (%q, %v)", out, err)
	}
	if _, _, err = setup.run("run", "--", "/bin/sh", "-c", "exit 42"); err == nil {
		t.Fatal("expected non-nil error for child exit 42")
	}

	// 5. `git-credential` helper
	setup.in.Reset()
	setup.in.WriteString("protocol=https\nhost=github.com\npath=smartcard-go/bitwarden.git\n\n")
	out, _, err = setup.run("git-credential", "get")
	if err != nil || out != "username=alice\npassword=s3cr3t-gh\n" {
		t.Fatalf("git-credential get = (%q, %v)", out, err)
	}
	setup.in.Reset()
	setup.in.WriteString("protocol=https\nhost=unmatched.example.org\n\n")
	out, _, err = setup.run("git-credential", "get")
	if err != nil || out != "" {
		t.Fatalf("git-credential unmatched = (%q, %v)", out, err)
	}
	if out, _, err = setup.run("git-credential", "store"); err != nil || out != "" {
		t.Fatalf("git-credential store = (%q, %v)", out, err)
	}

	// 6. `generate` / `gen` (does not require server)
	out, _, err = setup.run("generate", "-l", "32", "--raw")
	if err != nil || len(out) != 32 {
		t.Fatalf("generate -l 32 = (len=%d, %v)", len(out), err)
	}
	out, _, err = setup.run("gen", "--passphrase", "-w", "5", "-o", "json")
	if err != nil || !strings.Contains(out, `"mode": "passphrase"`) {
		t.Fatalf("gen --passphrase -o json = (%q, %v)", out, err)
	}
	if _, _, err = setup.run("gen", "--passphrase", "-w", "4", "-c"); err != nil {
		t.Fatalf("gen -c: %v", err)
	}

	// 7. `doctor`
	out, _, err = setup.run("doctor", "-o", "json")
	if err != nil || !strings.Contains(out, `"passed": true`) || !strings.Contains(out, `"fake-clipboard (injected)"`) {
		t.Fatalf("doctor -o json = (%q, %v)", out, err)
	}
	out, _, err = setup.run("doctor")
	if err != nil || !strings.Contains(out, "fake-clipboard") || !strings.Contains(out, "daemon") {
		t.Fatalf("doctor = (%q, %v)", out, err)
	}

	// 8. `--auto-unlock` when vault is locked must unlock transparently and keep stdout pure
	if _, _, err := setup.run("lock"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	out, errOut, err = setup.run("--auto-unlock", "read", "bw://GitHub/password", "--raw")
	if err != nil || out != "s3cr3t-gh" || !strings.Contains(errOut, "unlocking") {
		t.Fatalf("--auto-unlock read = (out=%q, errOut=%q, %v)", out, errOut, err)
	}

	// 9. CRUD round-trip: folder create -> item create --generate -> item edit -> item delete -> folder delete
	out, _, err = setup.run("folder", "create", "Production")
	if err != nil || !strings.Contains(out, "Production") {
		t.Fatalf("folder create = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "create", "Prod DB", "--folder", "Production", "--username", "pgadmin", "--generate", "--uri", "https://db.internal", "--field", "env=prod", "-o", "yaml")
	if err != nil || !strings.Contains(out, "Prod DB") || !strings.Contains(out, "Production") {
		t.Fatalf("item create = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "edit", "Prod DB", "--notes", "rotated", "--field", "env=staging", "-o", "json")
	if err != nil || !strings.Contains(out, "rotated") || !strings.Contains(out, "staging") {
		t.Fatalf("item edit = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "delete", "Prod DB")
	if err != nil || !strings.Contains(out, "Deleted") {
		t.Fatalf("item delete = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "search", "GitHub", "--folder", "Personal", "--type", "login", "-o", "json")
	if err != nil || !strings.Contains(out, `"GitHub"`) {
		t.Fatalf("item search filtered = (%q, %v)", out, err)
	}
	privFile := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(privFile, []byte(setup.priv), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err = setup.run("item", "create", "Temp SSH Key", "--type", "ssh", "--private-key-file", privFile, "-o", "json")
	if err != nil || !strings.Contains(out, setup.pub) || !strings.Contains(out, "SHA256:") {
		t.Fatalf("item create --type ssh = (%q, %v)", out, err)
	}
	if _, _, err = setup.run("item", "delete", "Temp SSH Key", "--permanent", "-y"); err != nil {
		t.Fatalf("item delete --permanent -y: %v", err)
	}
	out, _, err = setup.run("folder", "delete", "Production", "-y")
	if err != nil || !strings.Contains(out, "Deleted folder") {
		t.Fatalf("folder delete = (%q, %v)", out, err)
	}

	// 10. `__complete read bw://` and `__complete read bw://GitHub/`
	out, _, err = setup.run("__complete", "read", "bw://")
	if err != nil || !strings.Contains(out, "bw://GitHub/") || !strings.Contains(out, "bw://Work SSH Key/") {
		t.Fatalf("__complete read bw:// = (%q, %v)", out, err)
	}
	out, _, err = setup.run("__complete", "read", "bw://GitHub/")
	if err != nil || !strings.Contains(out, "bw://GitHub/password") || !strings.Contains(out, "bw://GitHub/fields.API_TOKEN") {
		t.Fatalf("__complete read bw://GitHub/ = (%q, %v)", out, err)
	}
	out, _, err = setup.run("__complete", "read", "bw://Work SSH Key/")
	if err != nil || !strings.Contains(out, "bw://Work SSH Key/ssh.public_key") {
		t.Fatalf("__complete read bw://Work SSH Key/ = (%q, %v)", out, err)
	}
}
