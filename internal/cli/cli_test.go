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

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/logging"
	"go.yaml.in/yaml/v3"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/cli"
	"github.com/smartcard-go/bitwarden/internal/config"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/server"
	"github.com/smartcard-go/bitwarden/internal/vault"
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
	encPRFUser, _ := bwcrypto.EncryptRSAOAEPSHA1(userKey, &prfRSA.PublicKey)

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
	v := vault.New(&vault.Options{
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
	out, _, err = runCLI("login", "--auth-method", "fido", "--fido-transport", "hid")
	if err != nil || !strings.Contains(out, "unlocked") {
		t.Fatalf("login --auth-method fido = (%q, %v)", out, err)
	}

	// status -o json
	out, _, err = runCLI("status", "-o", "json")
	if err != nil || !strings.Contains(out, `"state": "unlocked"`) {
		t.Fatalf("status -o json = (%q, %v)", out, err)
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

	// item get -f password / username / totp in non-TTY omits trailing newline
	out, _, err = runCLI("item", "get", "GitHub", "-f", "password")
	if err != nil || out != "s3cr3t-gh" {
		t.Fatalf("item get -f password = %q (%v), want exact 's3cr3t-gh'", out, err)
	}
	out, _, err = runCLI("item", "get", "GitHub", "-f", "username")
	if err != nil || out != "alice" {
		t.Fatalf("item get -f username = %q (%v)", out, err)
	}
	out, _, err = runCLI("item", "get", "GitHub", "-f", "totp")
	if err != nil || len(out) != 6 {
		t.Fatalf("item get -f totp = %q (%v)", out, err)
	}

	// lock -> auto unlock via active FIDO PRF method -> logout
	if _, _, err := runCLI("lock"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	out, _, err = runCLI("unlock", "--fido-transport", "hid")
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
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  fido-transport: hid\n  output: yaml\n"), 0o600); err != nil {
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

	// item get -f canonical custom field & card selectors in YAML and text
	out, _, err = runCLI("--config", cfgPath, "item", "get", "GitHub", "-f", "fields.API_TOKEN")
	if err != nil {
		t.Fatalf("item get -f fields.API_TOKEN: %v", err)
	}
	var fieldMap map[string]any
	if err := yaml.Unmarshal([]byte(out), &fieldMap); err != nil {
		t.Fatalf("yaml.Unmarshal item get -f: %v\n%s", err, out)
	}
	if fieldMap["field"] != "fields.API_TOKEN" || fieldMap["value"] != "tok-secret-99" {
		t.Fatalf("unexpected field YAML: %#v", fieldMap)
	}

	out, _, err = runCLI("--config", cfgPath, "item", "get", "Corp Card", "-f", "card.number")
	if err != nil {
		t.Fatalf("item get -f card.number: %v", err)
	}
	if err := yaml.Unmarshal([]byte(out), &fieldMap); err != nil {
		t.Fatalf("yaml.Unmarshal card.number: %v\n%s", err, out)
	}
	if fieldMap["field"] != "card.number" || fieldMap["value"] != "42424242" {
		t.Fatalf("unexpected item field YAML: %#v", fieldMap)
	}

	out, _, err = runCLI("--config", cfgPath, "item", "get", "Corp Card", "-f", "card.code", "-o", "text")
	if err != nil || out != "321" {
		t.Fatalf("item get -f card.code = (%q, %v), want 321", out, err)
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
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  fido-transport: hid\n"), 0o600); err != nil {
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

	// 3) --field completion suggests canonical fields only (fields.<name>, no duplicate bare custom field).
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "get", "GitHub", "--field", "")
	if err != nil {
		t.Fatalf("__complete item get GitHub --field: %v", err)
	}
	for _, want := range []string{"password\tLogin password", "fields.API_TOKEN\tCustom field", "uri\tPrimary login URI", "notes\tItem notes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("__complete item get GitHub --field missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\nAPI_TOKEN\t") || strings.Contains(out, "card.number") || strings.Contains(out, "s3cr3t-gh") || strings.Contains(out, "tok-secret-99") {
		t.Fatalf("__complete item get GitHub --field leaked unexpected field or secret:\n%s", out)
	}

	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "get", "Corp Card", "--field", "")
	if err != nil || !strings.Contains(out, "card.number") || !strings.Contains(out, "card.code") {
		t.Fatalf("__complete item get Corp Card --field = (%q, %v)", out, err)
	}

	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "get", "GitHub", "--field", "fields.api")
	if err != nil || !strings.Contains(out, "fields.API_TOKEN") {
		t.Fatalf("__complete item get GitHub --field fields.api = (%q, %v)", out, err)
	}

	// 4) --folder and --output flag completion.
	out, _, err = runCLI("--config", cfgPath, "__complete", "item", "list", "--folder", "")
	if err != nil || !strings.Contains(out, "Personal\tf1") {
		t.Fatalf("__complete item list --folder = (%q, %v)", out, err)
	}
	out, _, err = runCLI("--config", cfgPath, "__complete", "-o", "")
	if err != nil || !strings.Contains(out, "yaml") || !strings.Contains(out, "json") {
		t.Fatalf("__complete -o = (%q, %v)", out, err)
	}

	// 5) Degrades gracefully when vault is locked without returning error or leaking items.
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
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  fido-transport: hid\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runCLI("--config", cfgPath, "config", "show", "-o", "json")
	if err != nil {
		t.Fatalf("config show: %v", err)
	}
	if !strings.Contains(out, `"auth_method": "fido"`) || !strings.Contains(out, `"fido_transport": "hid"`) {
		t.Fatalf("config show output unexpected:\n%s", out)
	}

	// Bare `login` with no --auth-method or --fido-transport must use FIDO PRF from config.yaml.
	out, _, err = runCLI("--config", cfgPath, "login")
	if err != nil || !strings.Contains(out, "unlocked") {
		t.Fatalf("bare login with configured auth-method=fido = (%q, %v)", out, err)
	}

	out, _, err = runCLI("--config", cfgPath, "status", "-o", "json")
	if err != nil || !strings.Contains(out, `"auth_method": "fido-prf"`) {
		t.Fatalf("status -o json = (%q, %v), want auth_method fido-prf", out, err)
	}

	if _, _, err := runCLI("--config", cfgPath, "logout"); err != nil {
		t.Fatalf("logout: %v", err)
	}
}

type fakeClipboard struct {
	mu   sync.Mutex
	text string
}

func (*fakeClipboard) Name() string { return "fake-clipboard" }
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

type devAPICounts struct {
	createOrgCipher int
	updateCipher    int
	shareCipher     int
	updateCols      int
	updateFolder    int
}

type devSetup struct {
	run         func(args ...string) (string, string, error)
	in          *bytes.Buffer
	clip        *fakeClipboard
	pub         string
	priv        string
	promptCalls *int
	mu          *sync.Mutex
	counts      *devAPICounts
}

func (d devSetup) apiCounts() devAPICounts {
	d.mu.Lock()
	defer d.mu.Unlock()
	return *d.counts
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

	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	privDER, _ := x509.MarshalPKCS8PrivateKey(rsaPriv)
	wrappedPriv, _ := bwcrypto.EncryptSym(privDER, userSym)

	orgKey := make([]byte, 64)
	_, _ = rand.Read(orgKey)
	orgSym, _ := bwcrypto.ParseSymKey(orgKey)
	defer orgSym.Clear()
	wrappedOrgKey, _ := bwcrypto.EncryptRSAOAEPSHA1(orgKey, &rsaPriv.PublicKey)
	encOrg := func(s string) string {
		out, _ := bwcrypto.EncryptSym([]byte(s), orgSym)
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
	var counts devAPICounts
	nextCipherID := 10
	nextFolderID := 10
	folders := []bwapi.FolderResponse{{ID: "f1", Name: enc("Personal")}}
	collections := []bwapi.CollectionResponse{
		{ID: "col1", OrganizationID: "org1", Name: encOrg("Prod")},
		{ID: "col2", OrganizationID: "org1", Name: encOrg("Oncall")},
	}
	ciphers := []bwapi.CipherResponse{
		{
			ID: "c1", FolderID: "f1", Type: 1, Name: enc("GitHub"), Notes: enc("gh notes"),
			Login: &bwapi.LoginAPI{
				Username: enc("alice"),
				Password: enc("s3cr3t-gh"),
				Totp:     enc("GEZDGNBVGY3TQOJQ"),
				Uris:     []bwapi.LoginURIAPI{{URI: enc("https://github.com/smartcard-go")}},
				Fido2Credentials: []bwapi.Fido2CredentialAPI{{
					CredentialID: enc("gh-passkey"),
					RPID:         enc("github.com"),
					UserName:     enc("alice"),
				}},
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
			SSHKey: &bwapi.SSHKeyAPI{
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
			AccessToken: "at", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer", Key: protectedKey, PrivateKey: wrappedPriv,
		})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{
				ID:         "u1",
				Email:      email,
				PrivateKey: wrappedPriv,
				Organizations: []bwapi.ProfileOrganization{{
					ID: "org1", Name: "Engineering", Key: wrappedOrgKey, Enabled: true, Status: 2,
				}},
			},
			Collections: append([]bwapi.CollectionResponse(nil), collections...),
			Folders:     append([]bwapi.FolderResponse(nil), folders...),
			Ciphers:     append([]bwapi.CipherResponse(nil), ciphers...),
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
	mux.HandleFunc("PUT /api/folders/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req bwapi.FolderRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		counts.updateFolder++
		resp := bwapi.FolderResponse{ID: id, Name: req.Name}
		for i := range folders {
			if folders[i].ID == id {
				folders[i] = resp
				break
			}
		}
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
		resp := devCipherResponseFromReq(fmt.Sprintf("c-%d", nextCipherID), &req, nil)
		ciphers = append(ciphers, resp)
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("POST /api/ciphers/create", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.CipherCreateOrgRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		counts.createOrgCipher++
		nextCipherID++
		resp := devCipherResponseFromReq(fmt.Sprintf("c-%d", nextCipherID), req.Cipher, req.CollectionIDs)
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
		mu.Lock()
		defer mu.Unlock()
		counts.updateCipher++
		var cols []string
		for _, c := range ciphers {
			if c.ID == id {
				cols = c.CollectionIDs
				break
			}
		}
		resp := devCipherResponseFromReq(id, &req, cols)
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i] = resp
				break
			}
		}
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/share", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req bwapi.CipherShareRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		counts.shareCipher++
		resp := devCipherResponseFromReq(id, req.Cipher, req.CollectionIDs)
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i] = resp
				break
			}
		}
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/collections", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req bwapi.CipherCollectionsRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		counts.updateCols++
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i].CollectionIDs = append([]string(nil), req.CollectionIDs...)
				_ = json.MarshalWrite(w, ciphers[i])
				return
			}
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i].DeletedDate = "2026-12-14T17:00:00Z"
				break
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/restore", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i].DeletedDate = ""
				_ = json.MarshalWrite(w, ciphers[i])
				return
			}
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("DELETE /api/ciphers/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		out := ciphers[:0]
		for i := range ciphers {
			if ciphers[i].ID != id {
				out = append(out, ciphers[i])
			}
		}
		ciphers = out
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("DELETE /api/ciphers", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.BulkCipherIDsRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		dead := make(map[string]struct{}, len(req.IDs))
		for _, id := range req.IDs {
			dead[id] = struct{}{}
		}
		mu.Lock()
		defer mu.Unlock()
		out := ciphers[:0]
		for i := range ciphers {
			if _, rm := dead[ciphers[i].ID]; !rm {
				out = append(out, ciphers[i])
			}
		}
		ciphers = out
		w.WriteHeader(http.StatusOK)
	})
	registerDevAttachmentRoutes(mux, &mu, &ciphers)

	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	logger, _ := logging.New(logging.Config{Level: "warn", Format: "text"}, io.Discard)
	v := vault.New(&vault.Options{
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
	promptCalls := 0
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
			promptCalls++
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
		run:         runCLI,
		in:          &stdinBuf,
		clip:        clip,
		pub:         pubAuth,
		priv:        privPEM,
		promptCalls: &promptCalls,
		mu:          &mu,
		counts:      &counts,
	}
}

func devCipherResponseFromReq(id string, req *bwapi.CipherRequest, cols []string) bwapi.CipherResponse {
	var folderID, orgID, notes, key string
	if req.FolderID != nil {
		folderID = *req.FolderID
	}
	if req.OrganizationID != nil {
		orgID = *req.OrganizationID
	}
	if req.Notes != nil {
		notes = *req.Notes
	}
	if req.Key != nil {
		key = *req.Key
	}
	return bwapi.CipherResponse{
		ID:              id,
		OrganizationID:  orgID,
		FolderID:        folderID,
		CollectionIDs:   append([]string(nil), cols...),
		Type:            req.Type,
		Name:            req.Name,
		Notes:           notes,
		Key:             key,
		Favorite:        req.Favorite,
		Reprompt:        req.Reprompt,
		Login:           req.Login,
		SecureNote:      req.SecureNote,
		Card:            req.Card,
		Identity:        req.Identity,
		SSHKey:          req.SSHKey,
		Fields:          append([]bwapi.FieldAPI(nil), req.Fields...),
		PasswordHistory: append([]bwapi.PasswordHistoryAPI(nil), req.PasswordHistory...),
	}
}

func registerDevAttachmentRoutes(mux *http.ServeMux, mu *sync.Mutex, ciphers *[]bwapi.CipherResponse) {
	blobs := make(map[string][]byte)
	atts := make(map[string]bwapi.AttachmentAPI)
	nextID := 0

	mux.HandleFunc("POST /api/ciphers/{id}/attachment/v2", func(w http.ResponseWriter, r *http.Request) {
		cid := r.PathValue("id")
		var req bwapi.AttachmentV2Request
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		nextID++
		attID := fmt.Sprintf("att-%d", nextID)
		entry := bwapi.AttachmentAPI{
			ID:       attID,
			URL:      "/api/ciphers/" + cid + "/attachment/" + attID,
			FileName: req.FileName,
			Size:     bwapi.FlexSize(req.FileSize),
			Key:      req.Key,
		}
		atts[attID] = entry
		for i := range *ciphers {
			if (*ciphers)[i].ID == cid {
				(*ciphers)[i].Attachments = append((*ciphers)[i].Attachments, entry)
				resp := (*ciphers)[i]
				_ = json.MarshalWrite(w, bwapi.AttachmentV2Response{
					AttachmentID:   attID,
					URL:            entry.URL,
					FileUploadType: 0,
					CipherResponse: &resp,
				})
				return
			}
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("POST /api/ciphers/{id}/attachment/{attId}", func(w http.ResponseWriter, r *http.Request) {
		attID := r.PathValue("attId")
		mr, err := r.MultipartReader()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		part, err := mr.NextPart()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(part)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		blobs[attID] = data
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /api/ciphers/{id}/attachment/{attId}", func(w http.ResponseWriter, r *http.Request) {
		attID := r.PathValue("attId")
		mu.Lock()
		entry, ok := atts[attID]
		data := blobs[attID]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Accept") == "application/json" {
			_ = json.MarshalWrite(w, entry)
			return
		}
		_, _ = w.Write(data)
	})
	mux.HandleFunc("DELETE /api/ciphers/{id}/attachment/{attId}", func(w http.ResponseWriter, r *http.Request) {
		cid := r.PathValue("id")
		attID := r.PathValue("attId")
		mu.Lock()
		defer mu.Unlock()
		delete(atts, attID)
		delete(blobs, attID)
		for i := range *ciphers {
			if (*ciphers)[i].ID == cid {
				kept := (*ciphers)[i].Attachments[:0]
				for _, a := range (*ciphers)[i].Attachments {
					if a.ID != attID {
						kept = append(kept, a)
					}
				}
				(*ciphers)[i].Attachments = kept
			}
		}
		w.WriteHeader(http.StatusOK)
	})
}

func TestCLIDeveloperWorkflowsAndCRUD(t *testing.T) {
	setup := newFullDevCLISetup(t)

	// 1. Canonical single-field extraction with `item get -f` (no `read`, no `item pw`, no `--raw`).
	if _, err := cli.ParseSecretRef("not-a-uri"); err == nil {
		t.Fatal("expected error for invalid secret ref")
	}
	ref, err := cli.ParseSecretRef("bw://prod/db/password")
	if err != nil || ref.Item != "prod/db" || ref.Field != "password" {
		t.Fatalf("ParseSecretRef(slash item) = (%+v, %v)", ref, err)
	}
	out, _, err := setup.run("item", "get", "GitHub", "-f", "password")
	if err != nil || out != "s3cr3t-gh" {
		t.Fatalf("item get -f password = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "get", "Corp Card", "-f", "card.number", "-o", "json")
	if err != nil || !strings.Contains(out, `"42424242"`) {
		t.Fatalf("item get -f card.number -o json = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "get", "GitHub", "-f", "fields.API_TOKEN")
	if err != nil || out != "tok-secret-99" {
		t.Fatalf("item get -f fields.API_TOKEN = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "get", "Work SSH Key", "-f", "ssh.public_key")
	if err != nil || out != setup.pub {
		t.Fatalf("item get -f ssh.public_key = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "get", "GitHub", "-f", "folder")
	if err != nil || out != "Personal" {
		t.Fatalf("item get -f folder = (%q, %v)", out, err)
	}

	// 2. `--copy` with fake clipboard on `item get -f`.
	out, errOut, err := setup.run("item", "get", "GitHub", "-f", "password", "-c")
	if err != nil || out != "" || !strings.Contains(errOut, "Copied") {
		t.Fatalf("item get -f password -c = (out=%q, err=%q, %v)", out, errOut, err)
	}
	copied, _ := setup.clip.Read(t.Context())
	if copied != "s3cr3t-gh" {
		t.Fatalf("clipboard = %q, want s3cr3t-gh", copied)
	}

	// 3. `item list`, `item list --search`, `folder list`, and SSH key rendering/masking.
	out, _, err = setup.run("item", "list")
	if err != nil || !strings.Contains(out, "Personal") || !strings.Contains(out, "Work SSH Key") {
		t.Fatalf("item list = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "list", "--search", "GitHub", "--folder", "Personal", "--type", "login", "-o", "json")
	if err != nil || !strings.Contains(out, `"GitHub"`) || strings.Contains(out, "Work SSH Key") {
		t.Fatalf("item list --search filtered = (%q, %v)", out, err)
	}
	out, _, err = setup.run("folder", "list")
	if err != nil || !strings.Contains(out, "Personal") {
		t.Fatalf("folder list = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "get", "Work SSH Key")
	if err != nil || !strings.Contains(out, "SSH Key") || !strings.Contains(out, setup.pub) || strings.Contains(out, "OPENSSH PRIVATE KEY") {
		t.Fatalf("item get SSH key should show pubkey and mask privkey:\n%s (%v)", out, err)
	}
	out, _, err = setup.run("item", "get", "Work SSH Key", "--show-password")
	if err != nil || !strings.Contains(out, "OPENSSH PRIVATE KEY") {
		t.Fatalf("item get SSH key --show-password missing private key:\n%s (%v)", out, err)
	}

	// 4. `run` env injection + --env-file + stdout/stderr masking + --no-masking + non-zero exit.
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

	// 5. `git-credential` helper.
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

	// 6. `generate password` & `generate passphrase` (subcommands, no alias, no --raw).
	genPass, _, err := setup.run("generate", "password", "-l", "32")
	if err != nil || len(genPass) != 32 {
		t.Fatalf("generate password -l 32 = (len=%d, %v)", len(genPass), err)
	}
	out, _, err = setup.run("generate", "passphrase", "-w", "5", "-o", "json")
	if err != nil || !strings.Contains(out, `"mode": "passphrase"`) {
		t.Fatalf("generate passphrase -o json = (%q, %v)", out, err)
	}
	if _, _, err = setup.run("generate", "passphrase", "-w", "4", "-c"); err != nil {
		t.Fatalf("generate passphrase -c: %v", err)
	}

	// 7. `doctor`.
	out, _, err = setup.run("doctor", "-o", "json")
	if err != nil || !strings.Contains(out, `"passed": true`) || !strings.Contains(out, `"fake-clipboard (injected)"`) {
		t.Fatalf("doctor -o json = (%q, %v)", out, err)
	}
	out, _, err = setup.run("doctor")
	if err != nil || !strings.Contains(out, "fake-clipboard") || !strings.Contains(out, "daemon") {
		t.Fatalf("doctor = (%q, %v)", out, err)
	}

	// 8. `--auto-unlock` transparently unlocks without polluting stdout.
	if _, _, err := setup.run("lock"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	out, errOut, err = setup.run("--auto-unlock", "item", "get", "GitHub", "-f", "password")
	if err != nil || out != "s3cr3t-gh" || !strings.Contains(errOut, "unlocking") {
		t.Fatalf("--auto-unlock item get -f password = (out=%q, errOut=%q, %v)", out, errOut, err)
	}

	// 9. CRUD round-trip piping generated password via `--password -`:
	//    folder create -> item create --password - -> item edit -> item delete -> folder delete.
	out, _, err = setup.run("folder", "create", "Production")
	if err != nil || !strings.Contains(out, "Production") {
		t.Fatalf("folder create = (%q, %v)", out, err)
	}
	setup.in.Reset()
	setup.in.WriteString(genPass + "\n")
	out, _, err = setup.run("item", "create", "Prod DB", "--folder", "Production", "--username", "pgadmin", "--password", "-", "--uri", "https://db.internal", "--field", "env=prod", "-o", "yaml")
	if err != nil || !strings.Contains(out, "Prod DB") || !strings.Contains(out, genPass) {
		t.Fatalf("item create --password - = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "edit", "Prod DB", "--notes", "rotated", "--field", "env=staging", "-o", "json")
	if err != nil || !strings.Contains(out, "rotated") || !strings.Contains(out, "staging") {
		t.Fatalf("item edit = (%q, %v)", out, err)
	}
	out, _, err = setup.run("item", "delete", "Prod DB")
	if err != nil || !strings.Contains(out, "Deleted") {
		t.Fatalf("item delete = (%q, %v)", out, err)
	}
	privFile := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(privFile, []byte(setup.priv), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err = setup.run("item", "create", "Temp SSH Key", "--type", "ssh", "--private-key-file", privFile, "-o", "json")
	if err != nil || !strings.Contains(out, setup.pub) || !strings.Contains(out, `"fingerprint": "SHA256:`) {
		t.Fatalf("item create --type ssh = (%q, %v)", out, err)
	}
	if _, _, err = setup.run("item", "delete", "Temp SSH Key", "--permanent", "-y"); err != nil {
		t.Fatalf("item delete --permanent -y: %v", err)
	}
	out, _, err = setup.run("folder", "delete", "Production", "-y")
	if err != nil || !strings.Contains(out, "Deleted folder") {
		t.Fatalf("folder delete = (%q, %v)", out, err)
	}

	// 10. Removed redundant commands, aliases, and duplicate flags must fail.
	removedInvocations := [][]string{
		{"status", "--json"},
		{"read", "bw://GitHub/password"},
		{"get", "GitHub"},
		{"item", "search", "GitHub"},
		{"item", "password", "GitHub"},
		{"item", "field", "GitHub", "password"},
		{"item", "totp", "GitHub"},
		{"item", "ls"},
		{"i", "list"},
		{"folders", "list"},
		{"folder", "ls"},
		{"gen"},
		{"generate", "--raw"},
		{"item", "get", "GitHub", "-f", "password", "--raw"},
		{"login", "--method", "password"},
		{"unlock", "--method", "password"},
		{"generate", "bogus"},
		{"fido", "bogus"},
		{"config", "bogus"},
	}
	for _, args := range removedInvocations {
		if _, _, err := setup.run(args...); err == nil {
			t.Errorf("expected removed invocation %v to fail, but it succeeded", args)
		}
	}

	out, _, err = setup.run("item")
	if err != nil {
		t.Fatalf("item help returned error: %v", err)
	}
	if !strings.Contains(out, "Available Commands:") || !strings.Contains(out, "bitwarden-client item [command]") {
		t.Fatalf("expected item help output, got:\n%s", out)
	}
	if strings.Contains(out, "bitwarden-client item [flags]") {
		t.Fatalf("unexpected [flags] usage line in item help:\n%s", out)
	}

	// 11. Security checks: reject world/group-readable SSH private keys and warn on literal secret flags.
	unsafePriv := filepath.Join(t.TempDir(), "id_unsafe")
	if err := os.WriteFile(unsafePriv, []byte(setup.priv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafePriv, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setup.run("item", "create", "Unsafe SSH", "--type", "ssh", "--private-key-file", unsafePriv); err == nil || !strings.Contains(err.Error(), "unsafe permissions") {
		t.Fatalf("expected unsafe permissions error for 0644 private key, got %v", err)
	}

	// Literal --password emits argv warning on stderr, while --password - does not.
	_, errOutLit, err := setup.run("item", "create", "LitPwItem", "--username", "u", "--password", "literal-secret", "-o", "json")
	if err != nil {
		t.Fatalf("item create literal password: %v", err)
	}
	if !strings.Contains(errOutLit, "exposes secrets") {
		t.Fatalf("expected argv secret warning on stderr, got %q", errOutLit)
	}
	setup.in.Reset()
	setup.in.WriteString("piped-secret\n")
	_, errOutPipe, err := setup.run("item", "create", "PipedPwItem", "--username", "u", "--password", "-", "-o", "json")
	if err != nil {
		t.Fatalf("item create piped password: %v", err)
	}
	if strings.Contains(errOutPipe, "exposes secrets") {
		t.Fatalf("unexpected argv secret warning for --password -, got %q", errOutPipe)
	}
}

func TestCLIAutoUnlockLoggedOutAndUnlockStates(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("BITWARDEN_CONFIG", "")

	setup := newFullDevCLISetup(t)

	// Unlock when already unlocked returns status without prompting.
	before := *setup.promptCalls
	out, _, err := setup.run("unlock")
	if err != nil || !strings.Contains(out, "unlocked") {
		t.Fatalf("unlock while unlocked = (%q, %v)", out, err)
	}
	if *setup.promptCalls != before {
		t.Fatalf("unlock while unlocked prompted %d times, want 0", *setup.promptCalls-before)
	}

	// Lock, then verify `sync --auto-unlock` unlocks quietly and prints sync summary.
	if _, _, lerr := setup.run("lock"); lerr != nil {
		t.Fatalf("lock: %v", lerr)
	}
	out, errOut, err := setup.run("sync", "--auto-unlock")
	if err != nil || !strings.Contains(out, "Items") || !strings.Contains(errOut, "unlocking") {
		t.Fatalf("sync --auto-unlock (locked) = (out=%q, errOut=%q, %v)", out, errOut, err)
	}

	// Logout: `unlock` must fail before prompting; `sync` without --auto-unlock mentions the flag.
	if _, _, loErr := setup.run("logout"); loErr != nil {
		t.Fatalf("logout: %v", loErr)
	}
	before = *setup.promptCalls
	if _, _, uerr := setup.run("unlock"); uerr == nil || !strings.Contains(clierr.Reason(uerr), "not logged in") {
		t.Fatalf("expected not logged in from unlock while logged out, got %v", uerr)
	}
	if *setup.promptCalls != before {
		t.Fatalf("unlock while logged out prompted %d times, want 0", *setup.promptCalls-before)
	}
	if _, _, serr := setup.run("sync"); serr == nil || !strings.Contains(clierr.Reason(serr), "--auto-unlock") {
		t.Fatalf("expected --auto-unlock hint on logged-out sync, got %v", serr)
	}

	// Logged out + configured email: `sync --auto-unlock -o json` logs in silently to stderr and emits valid JSON.
	t.Setenv("BITWARDEN_EMAIL", "alice@example.com")
	out, errOut, err = setup.run("sync", "--auto-unlock", "-o", "json")
	if err != nil || !strings.Contains(errOut, "logging in") {
		t.Fatalf("sync --auto-unlock (logged out) = (out=%q, errOut=%q, %v)", out, errOut, err)
	}
	var syncRes struct {
		ItemCount int32 `json:"item_count"`
	}
	if jerr := json.Unmarshal([]byte(out), &syncRes); jerr != nil || syncRes.ItemCount < 3 {
		t.Fatalf("unexpected sync JSON %q (%v, count=%d)", out, jerr, syncRes.ItemCount)
	}

	// Logged out + `--auto-unlock` on item read logs in and prints only the secret.
	if _, _, loErr := setup.run("logout"); loErr != nil {
		t.Fatalf("logout #2: %v", loErr)
	}
	out, errOut, err = setup.run("item", "get", "GitHub", "-f", "password", "--auto-unlock")
	if err != nil || out != "s3cr3t-gh" || !strings.Contains(errOut, "logging in") {
		t.Fatalf("item get --auto-unlock (logged out) = (out=%q, errOut=%q, %v)", out, errOut, err)
	}
}
