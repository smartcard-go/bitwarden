package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectinprocess"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/ipc"
	"github.com/smartcard-go/bitwarden/internal/logging"
	"github.com/smartcard-go/bitwarden/internal/server"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

type mockBitwardenFixture struct {
	server          *httptest.Server
	email           string
	password        string
	totpSecret      string
	fidoPIN         []byte
	credIDB64       string
	userKey         []byte
	orgID           string
	orgKey          []byte
	lastWebAuthnExt map[string]any
	require2FA      atomic.Bool
	requireWebAuthn atomic.Bool
	expireFirstSync atomic.Bool
	syncCount       atomic.Int32
}

func newMockBitwarden(t *testing.T, withCTAP bool) *mockBitwardenFixture {
	t.Helper()
	f := &mockBitwardenFixture{
		email:      "alice@example.com",
		password:   "correct-master-password",
		totpSecret: "GEZDGNBVGY3TQOJQ",
		fidoPIN:    []byte("246810"),
		orgID:      "org-1",
	}

	const kdfIters = 100
	mk, err := bwcrypto.DeriveMasterKey([]byte(f.password), f.email, bwcrypto.KDFParams{
		Type:       bwcrypto.KDFTypePBKDF2,
		Iterations: kdfIters,
	})
	if err != nil {
		t.Fatal(err)
	}
	expectedHash, err := bwcrypto.MasterPasswordHash(mk, []byte(f.password))
	if err != nil {
		t.Fatal(err)
	}
	stretched, err := bwcrypto.StretchKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	defer stretched.Clear()

	f.userKey = make([]byte, 64)
	_, _ = rand.Read(f.userKey)
	userSym, err := bwcrypto.ParseSymKey(f.userKey)
	if err != nil {
		t.Fatal(err)
	}
	defer userSym.Clear()

	f.orgKey = make([]byte, 64)
	_, _ = rand.Read(f.orgKey)
	orgSym, err := bwcrypto.ParseSymKey(f.orgKey)
	if err != nil {
		t.Fatal(err)
	}
	defer orgSym.Clear()

	acctRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	acctRSADER, err := x509.MarshalPKCS8PrivateKey(acctRSA)
	if err != nil {
		t.Fatal(err)
	}
	wrappedAcctPriv, err := bwcrypto.EncryptSym(acctRSADER, userSym)
	if err != nil {
		t.Fatal(err)
	}
	encOrgKey, err := bwcrypto.EncryptRSAOAEP_SHA1(f.orgKey, &acctRSA.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	protectedKey, err := bwcrypto.EncryptSym(f.userKey, stretched)
	if err != nil {
		t.Fatal(err)
	}

	// Per-cipher key fixture + personal & org vault items.
	perItemKeyRaw := make([]byte, 64)
	_, _ = rand.Read(perItemKeyRaw)
	perItemSym, _ := bwcrypto.ParseSymKey(perItemKeyRaw)
	defer perItemSym.Clear()
	encPerItemKey, _ := bwcrypto.EncryptSym(perItemKeyRaw, userSym)

	encFolderName, _ := bwcrypto.EncryptSym([]byte("Work"), userSym)
	encItem1Name, _ := bwcrypto.EncryptSym([]byte("GitHub"), userSym)
	encItem1User, _ := bwcrypto.EncryptSym([]byte("alice-gh"), userSym)
	encItem1Pass, _ := bwcrypto.EncryptSym([]byte("gh-secret-pass"), userSym)
	encItem1TOTP, _ := bwcrypto.EncryptSym([]byte("otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQ&digits=6&period=30"), userSym)
	encItem1URI, _ := bwcrypto.EncryptSym([]byte("https://github.com"), userSym)
	encItem1Note, _ := bwcrypto.EncryptSym([]byte("personal dev account"), userSym)
	encFieldName, _ := bwcrypto.EncryptSym([]byte("recovery"), userSym)
	encFieldVal, _ := bwcrypto.EncryptSym([]byte("backup-code-42"), userSym)

	// Per-cipher-key item in Work folder.
	encItem2Name, _ := bwcrypto.EncryptSym([]byte("PerKey Bank"), perItemSym)
	encItem2User, _ := bwcrypto.EncryptSym([]byte("alice-bank"), perItemSym)
	encItem2Pass, _ := bwcrypto.EncryptSym([]byte("bank-pin-999"), perItemSym)

	// Organization item encrypted with orgKey.
	encOrgItemName, _ := bwcrypto.EncryptSym([]byte("Prod AWS"), orgSym)
	encOrgItemPass, _ := bwcrypto.EncryptSym([]byte("aws-org-secret"), orgSym)

	var (
		encPRFPriv string
		encPRFUser string
	)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{
			Kdf:           bwcrypto.KDFTypePBKDF2,
			KdfIterations: kdfIters,
		})
	})

	mux.HandleFunc("GET /identity/accounts/webauthn/assertion-options", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{
			"token": "webauthn-state-token",
			"options": map[string]any{
				"challenge":        base64.RawURLEncoding.EncodeToString([]byte("login-challenge-1")),
				"rpId":             "mock.bitwarden.test",
				"userVerification": "required",
				"allowCredentials": []map[string]any{{
					"type": "public-key",
					"id":   f.credIDB64,
				}},
			},
		})
	})

	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch r.Form.Get("grant_type") {
		case "refresh_token":
			if r.Form.Get("refresh_token") != "refresh-tok-1" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.MarshalWrite(w, bwapi.TokenResponse{
				AccessToken:  "access-tok-2",
				RefreshToken: "refresh-tok-1",
				ExpiresIn:    3600,
				TokenType:    "Bearer",
			})
		case "password":
			if r.Form.Get("password") != expectedHash {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.MarshalWrite(w, map[string]any{"error_description": "invalid username or password"})
				return
			}
			if f.require2FA.Load() {
				prov := r.Form.Get("twoFactorProvider")
				tok := r.Form.Get("twoFactorToken")
				if prov == "" {
					w.WriteHeader(http.StatusBadRequest)
					if f.requireWebAuthn.Load() {
						_ = json.MarshalWrite(w, map[string]any{
							"error":              "invalid_grant",
							"error_description":  "Two factor required",
							"TwoFactorProviders": []int{bwapi.TwoFactorWebAuthn},
							"TwoFactorProviders2": map[string]any{
								"7": map[string]any{
									"challenge":        base64.RawURLEncoding.EncodeToString([]byte("2fa-challenge-xyz")),
									"rpId":             "mock.bitwarden.test",
									"userVerification": "preferred",
									"allowCredentials": []map[string]any{{
										"type": "public-key",
										"id":   f.credIDB64,
									}},
								},
							},
						})
						return
					}
					_ = json.MarshalWrite(w, map[string]any{
						"error":              "invalid_grant",
						"error_description":  "Two factor required",
						"TwoFactorProviders": []int{bwapi.TwoFactorAuthenticator},
						"TwoFactorProviders2": map[string]any{
							"0": map[string]any{},
						},
					})
					return
				}
				if prov == "0" && tok != "654321" {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.MarshalWrite(w, map[string]any{"error_description": "invalid 2FA code"})
					return
				}
				if prov == "7" {
					var p bwapi.WebAuthnTwoFactorPayload
					if err := json.Unmarshal([]byte(tok), &p); err != nil || p.Response.Signature == "" {
						w.WriteHeader(http.StatusBadRequest)
						_ = json.MarshalWrite(w, map[string]any{"error_description": "invalid webauthn 2fa"})
						return
					}
				}
			}

			expires := 3600
			if f.expireFirstSync.Load() {
				expires = 1
			}
			_ = json.MarshalWrite(w, bwapi.TokenResponse{
				AccessToken:  "access-tok-1",
				RefreshToken: "refresh-tok-1",
				ExpiresIn:    expires,
				TokenType:    "Bearer",
				PrivateKey:   wrappedAcctPriv,
				UserDecryptionOptions: &bwapi.UserDecryptionOptions{
					HasMasterPassword: true,
					MasterPasswordUnlock: &bwapi.MasterPasswordUnlock{
						MasterKeyEncryptedUserKey: protectedKey,
					},
				},
			})

		case "webauthn":
			var devResp bwapi.WebAuthnLoginAssertionPayload
			if err := json.Unmarshal([]byte(r.Form.Get("deviceResponse")), &devResp); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			f.lastWebAuthnExt = devResp.Extensions
			if len(devResp.Extensions) != 0 {
				http.Error(w, "PRF leaked to server!", http.StatusBadRequest)
				return
			}
			_ = json.MarshalWrite(w, bwapi.TokenResponse{
				AccessToken:  "access-tok-1",
				RefreshToken: "refresh-tok-1",
				ExpiresIn:    3600,
				TokenType:    "Bearer",
				AccountKeys: &bwapi.AccountKeys{
					PublicKeyEncryptionKeyPair: &bwapi.PublicKeyEncryptionKeyPair{
						WrappedPrivateKey: wrappedAcctPriv,
					},
				},
				UserDecryptionOptions: &bwapi.UserDecryptionOptions{
					WebAuthnPrfOption: &bwapi.WebAuthnPrfOption{
						EncryptedPrivateKey: encPRFPriv,
						EncryptedUserKey:    encPRFUser,
						CredentialID:        f.credIDB64,
					},
				},
			})
		}
	})

	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, r *http.Request) {
		f.syncCount.Add(1)
		if f.expireFirstSync.Load() && r.Header.Get("Authorization") != "Bearer access-tok-2" {
			http.Error(w, "expired", http.StatusUnauthorized)
			return
		}
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{
				ID:         "user-uuid",
				Email:      f.email,
				PrivateKey: wrappedAcctPriv,
				Organizations: []bwapi.ProfileOrganization{{
					ID:      f.orgID,
					Name:    "Acme Corp",
					Key:     encOrgKey,
					Enabled: true,
				}},
			},
			Folders: []bwapi.FolderResponse{{
				ID:   "folder-work",
				Name: encFolderName,
			}},
			Ciphers: []bwapi.CipherResponse{
				{
					ID:           "cipher-gh",
					Type:         1,
					Name:         encItem1Name,
					Notes:        encItem1Note,
					Favorite:     true,
					RevisionDate: "2026-12-01T00:00:00Z",
					Login: &bwapi.LoginAPI{
						Username: encItem1User,
						Password: encItem1Pass,
						Totp:     encItem1TOTP,
						Uris:     []bwapi.LoginURIAPI{{URI: encItem1URI}},
					},
					Fields: []bwapi.FieldAPI{{
						Name:  encFieldName,
						Value: encFieldVal,
						Type:  1,
					}},
				},
				{
					ID:       "cipher-bank",
					FolderID: "folder-work",
					Type:     1,
					Name:     encItem2Name,
					Key:      encPerItemKey,
					Login: &bwapi.LoginAPI{
						Username: encItem2User,
						Password: encItem2Pass,
					},
				},
				{
					ID:             "cipher-org",
					OrganizationID: f.orgID,
					Type:           1,
					Name:           encOrgItemName,
					Login: &bwapi.LoginAPI{
						Password: encOrgItemPass,
					},
				},
				{
					ID:          "cipher-deleted",
					Type:        1,
					Name:        encItem1Name,
					DeletedDate: "2026-11-01T00:00:00Z",
				},
			},
		})
	})

	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)

	if withCTAP {
		ctx := t.Context()
		auth := ctaptest.New()
		hidSvc := hidtest.Use(t)
		hidSvc.AddDevice(hid.DeviceInfo{
			Path:      "/dev/hidraw-bw0",
			VendorID:  0x1050,
			ProductID: 0x0407,
			UsagePage: hid.UsagePageFIDO,
			Usage:     hid.UsageFIDO,
			Product:   "Bitwarden Test Key",
		}, auth.HIDHandler())

		devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: ctap.TransportHID})
		if err != nil || len(devs) == 0 {
			t.Fatalf("Discover: %v (%d)", err, len(devs))
		}
		c, err := ctap.OpenDescriptor(ctx, devs[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := c.SetPIN(ctx, bytes.Clone(f.fidoPIN)); err != nil {
			t.Fatal(err)
		}
		tok, err := c.GetPINToken(ctx, bytes.Clone(f.fidoPIN), ctap.PermMakeCredential|ctap.PermGetAssertion, "mock.bitwarden.test")
		if err != nil {
			t.Fatal(err)
		}
		cdh := sha256.Sum256([]byte("register"))
		mc, err := c.MakeCredential(ctx, ctap.MakeCredentialRequest{
			ClientDataHash: cdh[:],
			RP:             ctap.RelyingParty{ID: "mock.bitwarden.test", Name: "Mock Bitwarden"},
			User:           ctap.UserEntity{ID: []byte("uid-1"), Name: f.email, DisplayName: "Alice"},
			Options:        map[string]bool{"rk": true},
			Extensions:     map[string]any{"hmac-secret": true},
			PinToken:       tok,
		})
		if err != nil {
			t.Fatal(err)
		}
		ad, _ := ctap.ParseAuthData(mc.AuthData)
		f.credIDB64 = base64.RawURLEncoding.EncodeToString(ad.CredentialID)

		// Obtain deterministic PRF output for this credential + Bitwarden salt to wrap the server's PRF option.
		salt1 := fido.PRFSaltForBitwarden()
		asserts, err := c.GetAssertion(ctx, ctap.GetAssertionRequest{
			RPID:           "mock.bitwarden.test",
			ClientDataHash: cdh[:],
			PinToken:       tok,
			HMACSecret:     &ctap.HMACSecretInput{Salt1: salt1[:]},
		})
		tok.Clear()
		_ = c.Close()
		if err != nil || len(asserts) == 0 || asserts[0].HMACSecret == nil {
			t.Fatalf("enroll PRF GetAssertion failed: %v", err)
		}
		prfOut := asserts[0].HMACSecret.Output1
		defer asserts[0].HMACSecret.Clear()

		prfRSA, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		prfRSADER, err := x509.MarshalPKCS8PrivateKey(prfRSA)
		if err != nil {
			t.Fatal(err)
		}
		prfSym, err := bwcrypto.StretchKey(prfOut)
		if err != nil {
			t.Fatal(err)
		}
		defer prfSym.Clear()

		encPRFPriv, err = bwcrypto.EncryptSym(prfRSADER, prfSym)
		if err != nil {
			t.Fatal(err)
		}
		encPRFUser, err = bwcrypto.EncryptRSAOAEP_SHA1(f.userKey, &prfRSA.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
	}

	return f
}

func TestEndToEndPassword2FAVaultAndUDS(t *testing.T) {
	fx := newMockBitwarden(t, false)
	fx.require2FA.Store(true)

	var logBuf bytes.Buffer
	logger, _ := logging.New(logging.Config{Level: "info", Format: "text"}, &logBuf)

	v := vault.New(vault.Options{
		DefaultServerURL: fx.server.URL,
		LockTimeout:      10 * time.Minute,
		DeviceID:         "test-device-uuid",
		HTTPClient:       fx.server.Client(),
		Logger:           logger,
	})
	t.Cleanup(v.Logout)

	sockPath := filepath.Join(t.TempDir(), "run", "bw.sock")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		_ = server.ServeUnix(ctx, sockPath, server.Options{Vault: v, Logger: logger})
	}()

	// Wait briefly for UDS listener socket creation.
	var auth bitwardenv1connect.AuthServiceClient
	var vc bitwardenv1connect.VaultServiceClient
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cc := connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockPath), "http://bitwarden.local"))
		auth = bitwardenv1connect.NewAuthServiceClient(cc)
		vc = bitwardenv1connect.NewVaultServiceClient(cc)
		if _, err := auth.Status(t.Context(), &bitwardenv1.StatusRequest{}); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 1. Login with password + TOTP 2FA over UDS h2c bidi stream.
	stream, err := auth.LoginPassword(t.Context())
	if err != nil {
		t.Fatalf("LoginPassword: %v", err)
	}
	if err := stream.Send(&bitwardenv1.LoginPasswordRequest{
		Step: &bitwardenv1.LoginPasswordRequest_Start{
			Start: &bitwardenv1.LoginPasswordStart{
				Email:    fx.email,
				Password: []byte(fx.password),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	prompt, err := stream.Receive()
	if err != nil || prompt.GetTwoFactorPrompt() == nil {
		t.Fatalf("expected 2FA prompt, got (%+v, %v)", prompt, err)
	}
	if err := stream.Send(&bitwardenv1.LoginPasswordRequest{
		Step: &bitwardenv1.LoginPasswordRequest_TwoFactorCode{
			TwoFactorCode: &bitwardenv1.TwoFactorCode{
				Provider: bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_AUTHENTICATOR,
				Code:     "654321",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	done, err := stream.Receive()
	if err != nil || done.GetComplete().GetState() != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		t.Fatalf("expected complete UNLOCKED, got (%+v, %v)", done, err)
	}
	_ = stream.Close()

	// 2. ListItems (must include GitHub, PerKey Bank, Prod AWS; must exclude deleted item).
	itemsResp, err := vc.ListItems(t.Context(), &bitwardenv1.ListItemsRequest{})
	if err != nil {
		t.Fatalf("ListItems: %v", err)
	}
	if len(itemsResp.Items) != 3 {
		t.Fatalf("ListItems count = %d, want 3", len(itemsResp.Items))
	}

	// Folder filter by folder name ("Work").
	workItems, err := vc.ListItems(t.Context(), &bitwardenv1.ListItemsRequest{FolderId: "Work"})
	if err != nil || len(workItems.Items) != 1 || workItems.Items[0].Name != "PerKey Bank" {
		t.Fatalf("ListItems(Work) = (%+v, %v)", workItems, err)
	}

	// Decrypt per-cipher-key item & organization item.
	bankPw, err := vc.GetItemField(t.Context(), &bitwardenv1.GetItemFieldRequest{Query: "PerKey Bank", Field: "password"})
	if err != nil || bankPw.Value != "bank-pin-999" {
		t.Fatalf("GetItemField(PerKey Bank) = (%+v, %v)", bankPw, err)
	}
	awsPw, err := vc.GetItemField(t.Context(), &bitwardenv1.GetItemFieldRequest{Query: "Prod AWS", Field: "password"})
	if err != nil || awsPw.Value != "aws-org-secret" {
		t.Fatalf("GetItemField(Prod AWS) = (%+v, %v)", awsPw, err)
	}

	// Custom field & TOTP generation.
	rec, err := vc.GetItemField(t.Context(), &bitwardenv1.GetItemFieldRequest{Query: "GitHub", Field: "recovery"})
	if err != nil || rec.Value != "backup-code-42" {
		t.Fatalf("custom field = (%+v, %v)", rec, err)
	}
	totp, err := vc.GetItemField(t.Context(), &bitwardenv1.GetItemFieldRequest{Query: "GitHub", Field: "totp"})
	if err != nil || len(totp.Value) != 6 || totp.TotpPeriod != 30 {
		t.Fatalf("totp = (%+v, %v)", totp, err)
	}

	// 3. Lock -> GetItem fails -> UnlockPassword offline -> GetItem succeeds -> Logout.
	if _, err := auth.Lock(t.Context(), &bitwardenv1.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := vc.GetItem(t.Context(), &bitwardenv1.GetItemRequest{Query: "GitHub"}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("GetItem while locked = %v, want CodeFailedPrecondition", err)
	}
	if _, err := auth.UnlockPassword(t.Context(), &bitwardenv1.UnlockPasswordRequest{Password: []byte(fx.password)}); err != nil {
		t.Fatalf("UnlockPassword: %v", err)
	}
	gh, err := vc.GetItem(t.Context(), &bitwardenv1.GetItemRequest{Query: "GitHub"})
	if err != nil || gh.Item.Login.Password != "gh-secret-pass" {
		t.Fatalf("GetItem after unlock = (%+v, %v)", gh, err)
	}
	if _, err := auth.Logout(t.Context(), &bitwardenv1.LogoutRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := vc.ListFolders(t.Context(), &bitwardenv1.ListFoldersRequest{}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("ListFolders after logout = %v, want CodeUnauthenticated", err)
	}
}

func TestEndToEndFidoPrfAndWebAuthn2FA(t *testing.T) {
	fx := newMockBitwarden(t, true)
	logger, _ := logging.New(logging.Config{Level: "warn", Format: "text"}, &bytes.Buffer{})

	v := vault.New(vault.Options{
		DefaultServerURL: fx.server.URL,
		LockTimeout:      10 * time.Minute,
		DeviceID:         "test-fido-uuid",
		HTTPClient:       fx.server.Client(),
		Logger:           logger,
	})
	t.Cleanup(v.Logout)

	connSrv := server.NewConnectServer(server.Options{
		Vault:          v,
		Logger:         logger,
		AllowInProcess: true,
	})
	cc := connect.NewClient(connectinprocess.New(connSrv))
	auth := bitwardenv1connect.NewAuthServiceClient(cc)
	vc := bitwardenv1connect.NewVaultServiceClient(cc)

	// 1. Passwordless FIDO2 PRF login via bidi stream + ctaptest.
	stream, err := auth.LoginFidoPrf(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&bitwardenv1.LoginFidoPrfRequest{
		Step: &bitwardenv1.LoginFidoPrfRequest_Start{
			Start: &bitwardenv1.FidoStart{Transport: "hid"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	for {
		resp, err := stream.Receive()
		if err != nil {
			t.Fatalf("LoginFidoPrf Receive: %v", err)
		}
		if ev := resp.GetEvent(); ev != nil {
			if ev.Kind == bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_PIN_REQUIRED {
				if err := stream.Send(&bitwardenv1.LoginFidoPrfRequest{
					Step: &bitwardenv1.LoginFidoPrfRequest_Input{
						Input: &bitwardenv1.FidoInput{Pin: bytes.Clone(fx.fidoPIN)},
					},
				}); err != nil {
					t.Fatal(err)
				}
			}
			continue
		}
		if done := resp.GetComplete(); done != nil {
			if done.State != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || done.Email != fx.email {
				t.Fatalf("unexpected complete status: %+v", done)
			}
			break
		}
	}
	_ = stream.Close()

	if len(fx.lastWebAuthnExt) != 0 {
		t.Fatalf("server received non-empty WebAuthn extensions: %+v", fx.lastWebAuthnExt)
	}

	// Verify decrypted item access after PRF login.
	pw, err := vc.GetItemField(t.Context(), &bitwardenv1.GetItemFieldRequest{Query: "GitHub", Field: "password"})
	if err != nil || pw.Value != "gh-secret-pass" {
		t.Fatalf("GetItemField after PRF login = (%+v, %v)", pw, err)
	}

	// Lock and offline UnlockFidoPrf.
	if _, err := auth.Lock(t.Context(), &bitwardenv1.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	ustream, err := auth.UnlockFidoPrf(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := ustream.Send(&bitwardenv1.UnlockFidoPrfRequest{
		Step: &bitwardenv1.UnlockFidoPrfRequest_Start{
			Start: &bitwardenv1.FidoUnlockStart{Transport: "hid"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	for {
		resp, err := ustream.Receive()
		if err != nil {
			t.Fatalf("UnlockFidoPrf Receive: %v", err)
		}
		if ev := resp.GetEvent(); ev != nil {
			if ev.Kind == bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_PIN_REQUIRED {
				if err := ustream.Send(&bitwardenv1.UnlockFidoPrfRequest{
					Step: &bitwardenv1.UnlockFidoPrfRequest_Input{
						Input: &bitwardenv1.FidoInput{Pin: bytes.Clone(fx.fidoPIN)},
					},
				}); err != nil {
					t.Fatal(err)
				}
			}
			continue
		}
		if done := resp.GetComplete(); done != nil {
			if done.State != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
				t.Fatalf("expected UNLOCKED after UnlockFidoPrf, got %+v", done)
			}
			break
		}
	}
	_ = ustream.Close()

	// 2. Password login + FIDO2 WebAuthn 2FA (provider 7).
	if _, err := auth.Logout(t.Context(), &bitwardenv1.LogoutRequest{}); err != nil {
		t.Fatal(err)
	}
	fx.require2FA.Store(true)
	fx.requireWebAuthn.Store(true)

	pstream, err := auth.LoginPassword(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := pstream.Send(&bitwardenv1.LoginPasswordRequest{
		Step: &bitwardenv1.LoginPasswordRequest_Start{
			Start: &bitwardenv1.LoginPasswordStart{Email: fx.email, Password: []byte(fx.password)},
		},
	}); err != nil {
		t.Fatal(err)
	}
	for {
		resp, err := pstream.Receive()
		if err != nil {
			t.Fatalf("LoginPassword WebAuthn 2FA Receive: %v", err)
		}
		if tf := resp.GetTwoFactorPrompt(); tf != nil {
			if !tf.WebauthnChallengeAvailable {
				t.Fatalf("expected WebAuthn challenge prompt, got %+v", tf)
			}
			if err := pstream.Send(&bitwardenv1.LoginPasswordRequest{
				Step: &bitwardenv1.LoginPasswordRequest_TwoFactorWebauthn{
					TwoFactorWebauthn: &bitwardenv1.TwoFactorWebAuthn{Transport: "hid"},
				},
			}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if ev := resp.GetFidoEvent(); ev != nil {
			if ev.Kind == bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_PIN_REQUIRED {
				if err := pstream.Send(&bitwardenv1.LoginPasswordRequest{
					Step: &bitwardenv1.LoginPasswordRequest_FidoInput{
						FidoInput: &bitwardenv1.FidoInput{Pin: bytes.Clone(fx.fidoPIN)},
					},
				}); err != nil {
					t.Fatal(err)
				}
			}
			continue
		}
		if done := resp.GetComplete(); done != nil {
			if done.State != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
				t.Fatalf("expected UNLOCKED after WebAuthn 2FA, got %+v", done)
			}
			break
		}
	}
	_ = pstream.Close()

	// 3. Token refresh during Sync when access token expires.
	fx.expireFirstSync.Store(true)
	if _, err := vc.Sync(t.Context(), &bitwardenv1.SyncRequest{Force: true}); err != nil {
		t.Fatalf("Sync with expired token refresh failed: %v", err)
	}
}
