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
