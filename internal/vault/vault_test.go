package vault_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/vault"
	"github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/daemonkit/memsec"
)

type vaultTestFixture struct {
	email    string
	password string
	mux      *http.ServeMux
}

func newVaultTestFixture(t *testing.T) vaultTestFixture {
	t.Helper()

	const email = "alice@example.com"
	const password = "master-password-123"
	const kdfIters = 100

	mk, err := bwcrypto.DeriveMasterKey([]byte(password), email, bwcrypto.KDFParams{
		Type:       bwcrypto.KDFTypePBKDF2,
		Iterations: kdfIters,
	})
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
	encItemName, err := bwcrypto.EncryptSym([]byte("Demo Login"), userSym)
	if err != nil {
		t.Fatal(err)
	}
	encPassword, err := bwcrypto.EncryptSym([]byte("secret-pw"), userSym)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{
			Kdf:           bwcrypto.KDFTypePBKDF2,
			KdfIterations: kdfIters,
		})
	})
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("password") != expectedHash {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		_ = json.MarshalWrite(w, bwapi.TokenResponse{
			AccessToken:  "access-tok",
			RefreshToken: "refresh-tok",
			ExpiresIn:    3600,
			TokenType:    "Bearer",
			Key:          protectedKey,
		})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{ID: "u1", Email: email},
			Ciphers: []bwapi.CipherResponse{{
				ID:   "c1",
				Type: 1,
				Name: encItemName,
				Login: &bwapi.LoginAPI{
					Password: encPassword,
				},
			}},
		})
	})

	if prime, err := memsec.NewSecret([]byte("prime-memguard")); err == nil {
		prime.Destroy()
	}

	return vaultTestFixture{
		email:    email,
		password: password,
		mux:      mux,
	}
}

func TestAutoLockTimeoutWithSynctest(t *testing.T) {
	fx := newVaultTestFixture(t)

	synctest.Test(t, func(t *testing.T) {
		// Use Go 1.27 httptest.NewTestServer inside the synctest bubble so its
		// fake network listener and cleanup are owned by the bubble.
		srv := httptest.NewTestServer(t, fx.mux)
		defer srv.Close()

		v := vault.New(vault.Options{
			DefaultServerURL:  srv.URL,
			AllowInsecureHTTP: true,
			LockTimeout:       5 * time.Minute,
			DeviceID:          "dev-1",
			HTTPClient:        srv.Client(),
		})

		pending, err := v.BeginPasswordLogin(t.Context(), fx.email, []byte(fx.password), "", "")
		if err != nil || pending != nil {
			t.Fatalf("BeginPasswordLogin = (%v, %v)", pending, err)
		}

		// Advance 4m and read an item (resets 5m idle timer!).
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		if _, err := v.GetItemField("Demo Login", "password"); err != nil {
			t.Fatalf("GetItemField before timeout: %v", err)
		}

		// Advance 4m more (total 8m, only 4m since last read -> still unlocked!).
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		if st := v.Status(ipc.PeerCred{}); st.State != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
			t.Fatalf("state after 4m idle = %v, want UNLOCKED", st.State)
		}

		// Advance past remaining 1m -> auto-lock triggers!
		time.Sleep(1*time.Minute + time.Millisecond)
		synctest.Wait()
		if st := v.Status(ipc.PeerCred{}); st.State != bitwardenv1.AuthState_AUTH_STATE_LOCKED {
			t.Fatalf("state after 5m idle = %v, want LOCKED", st.State)
		}
		if _, err := v.GetItem("Demo Login"); !errors.Is(err, vault.ErrLocked) {
			t.Fatalf("GetItem after lock = %v, want ErrLocked", err)
		}

		// Offline unlock works cleanly.
		if err := v.UnlockPassword([]byte(fx.password)); err != nil {
			t.Fatalf("UnlockPassword: %v", err)
		}
		v.Logout()
	})
}

func TestMaxUnlockDurationAndLockWithReasonWithSynctest(t *testing.T) {
	fx := newVaultTestFixture(t)

	synctest.Test(t, func(t *testing.T) {
		srv := httptest.NewTestServer(t, fx.mux)
		defer srv.Close()

		v := vault.New(vault.Options{
			DefaultServerURL:  srv.URL,
			AllowInsecureHTTP: true,
			LockTimeout:       5 * time.Minute,
			MaxUnlockDuration: 10 * time.Minute,
			DeviceID:          "dev-1",
			HTTPClient:        srv.Client(),
		})

		unlockTime := time.Now()
		pending, err := v.BeginPasswordLogin(t.Context(), fx.email, []byte(fx.password), "", "")
		if err != nil || pending != nil {
			t.Fatalf("BeginPasswordLogin = (%v, %v)", pending, err)
		}

		// Reset idle timer at t=4m and t=8m; max unlock deadline stays at t=10m.
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		if _, err := v.GetItemField("Demo Login", "password"); err != nil {
			t.Fatalf("GetItemField at 4m: %v", err)
		}

		time.Sleep(4 * time.Minute) // now t=8m
		synctest.Wait()
		if _, err := v.GetItemField("Demo Login", "password"); err != nil {
			t.Fatalf("GetItemField at 8m: %v", err)
		}

		time.Sleep(1 * time.Minute) // now t=9m -> still unlocked; idle would be t=13m, max is t=10m
		synctest.Wait()
		st := v.Status(ipc.PeerCred{})
		if st.State != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
			t.Fatalf("state at 9m = %v, want UNLOCKED", st.State)
		}
		wantDeadline := unlockTime.Add(10 * time.Minute)
		if !st.LockExpiresAt.AsTime().Equal(wantDeadline) {
			t.Fatalf("LockExpiresAt = %v, want hard deadline %v", st.LockExpiresAt.AsTime(), wantDeadline)
		}

		// Advancing past t=10m forces lock despite idle activity at t=8m.
		time.Sleep(1*time.Minute + time.Millisecond)
		synctest.Wait()
		if st := v.Status(ipc.PeerCred{}); st.State != bitwardenv1.AuthState_AUTH_STATE_LOCKED {
			t.Fatalf("state at 10m+ = %v, want LOCKED", st.State)
		}

		// Unlock offline, then verify LockWithReason locks idempotently.
		if err := v.UnlockPassword([]byte(fx.password)); err != nil {
			t.Fatalf("UnlockPassword: %v", err)
		}
		v.LockWithReason("screen_lock")
		if st := v.Status(ipc.PeerCred{}); st.State != bitwardenv1.AuthState_AUTH_STATE_LOCKED {
			t.Fatalf("state after LockWithReason = %v, want LOCKED", st.State)
		}
		v.LockWithReason("screen_lock") // second call when already locked must be a safe no-op
		if st := v.Status(ipc.PeerCred{}); st.State != bitwardenv1.AuthState_AUTH_STATE_LOCKED {
			t.Fatalf("state after duplicate LockWithReason = %v, want LOCKED", st.State)
		}
		v.Logout()
	})
}

func TestVaultGetItemFieldSelectors(t *testing.T) {
	const email = "alice@example.com"
	const password = "selector-password-123"
	const kdfIters = 100

	mk, err := bwcrypto.DeriveMasterKey([]byte(password), email, bwcrypto.KDFParams{
		Type:       bwcrypto.KDFTypePBKDF2,
		Iterations: kdfIters,
	})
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

	enc := func(s string) string {
		out, err := bwcrypto.EncryptSym([]byte(s), userSym)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	protectedKey, err := bwcrypto.EncryptSym(userKeyRaw, stretched)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{Kdf: bwcrypto.KDFTypePBKDF2, KdfIterations: kdfIters})
	})
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("password") != expectedHash {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		_ = json.MarshalWrite(w, bwapi.TokenResponse{
			AccessToken: "at", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer", Key: protectedKey,
		})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.SyncResponse{
			Profile: &bwapi.ProfileResponse{ID: "u1", Email: email},
			Ciphers: []bwapi.CipherResponse{
				{
					ID:    "login-1",
					Type:  1,
					Name:  enc("GitHub"),
					Notes: enc("work login"),
					Login: &bwapi.LoginAPI{
						Username: enc("octocat"),
						Password: enc("gh-pass"),
						Totp:     enc("GEZDGNBVGY3TQOJQ"),
						Uris: []bwapi.LoginURIAPI{
							{URI: enc("https://github.com/login")},
							{URI: enc("https://api.github.com")},
						},
					},
					Fields: []bwapi.FieldAPI{
						{Name: enc("API_KEY"), Value: enc("tok-123"), Type: 1},
						{Name: enc("email"), Value: enc("custom@example.com"), Type: 0},
					},
				},
				{
					ID:   "card-1",
					Type: 3,
					Name: enc("Corp Card"),
					Card: &bwapi.CardAPI{
						CardholderName: enc("Alice Example"),
						Brand:          enc("Visa"),
						Number:         enc("4111222233334444"),
						ExpMonth:       enc("12"),
						ExpYear:        enc("2030"),
						Code:           enc("987"),
					},
				},
				{
					ID:   "id-1",
					Type: 4,
					Name: enc("Personal ID"),
					Identity: &bwapi.IdentityAPI{
						FirstName: enc("Alice"),
						LastName:  enc("Example"),
						Username:  enc("alice.id"),
						Email:     enc("alice@identity.test"),
						Phone:     enc("+46700000000"),
						SSN:       enc("123-45-6789"),
					},
				},
			},
		})
	})

	hs := httptest.NewServer(mux)
	defer hs.Close()

	v := vault.New(vault.Options{
		DefaultServerURL:  hs.URL,
		AllowInsecureHTTP: true,
		DeviceID:          "dev-sel",
		HTTPClient:        hs.Client(),
		Now:               func() time.Time { return time.Unix(59, 0).UTC() },
	})
	defer v.Logout()

	if _, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", ""); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		query   string
		field   string
		want    string
		wantErr error
	}{
		{"GitHub", "password", "gh-pass", nil},
		{"GitHub", "username", "octocat", nil},
		{"GitHub", "login.password", "", vault.ErrFieldNotFound},
		{"GitHub", "login.username", "", vault.ErrFieldNotFound},
		{"GitHub", "totp_secret", "GEZDGNBVGY3TQOJQ", nil},
		{"GitHub", "uri", "https://github.com/login", nil},
		{"GitHub", "uri.1", "https://api.github.com", nil},
		{"GitHub", "login.uri.1", "", vault.ErrFieldNotFound},
		{"GitHub", "uris", "https://github.com/login\nhttps://api.github.com", nil},
		{"GitHub", "notes", "work login", nil},
		{"GitHub", "id", "login-1", nil},
		{"GitHub", "type", "login", nil},
		{"GitHub", "fields.api_key", "tok-123", nil},
		{"GitHub", "API_KEY", "", vault.ErrFieldNotFound},
		{"GitHub", "field.api_key", "", vault.ErrFieldNotFound},
		{"GitHub", "email", "", vault.ErrFieldNotFound},
		{"GitHub", "identity.email", "", vault.ErrFieldNotFound},
		{"Corp Card", "card.number", "4111222233334444", nil},
		{"Corp Card", "card.code", "987", nil},
		{"Corp Card", "card.cardholder_name", "Alice Example", nil},
		{"Corp Card", "card.brand", "Visa", nil},
		{"Corp Card", "cvv", "", vault.ErrFieldNotFound},
		{"Corp Card", "cardholder", "", vault.ErrFieldNotFound},
		{"Corp Card", "brand", "", vault.ErrFieldNotFound},
		{"Corp Card", "totp", "", vault.ErrNoTOTP},
		{"Personal ID", "identity.email", "alice@identity.test", nil},
		{"Personal ID", "identity.phone", "+46700000000", nil},
		{"Personal ID", "identity.ssn", "123-45-6789", nil},
		{"Personal ID", "identity.username", "alice.id", nil},
		{"Personal ID", "username", "", vault.ErrFieldNotFound},
		{"Personal ID", "phone", "", vault.ErrFieldNotFound},
		{"Personal ID", "ssn", "", vault.ErrFieldNotFound},
		{"GitHub", "nonexistent", "", vault.ErrFieldNotFound},
	}

	for _, tc := range tests {
		got, err := v.GetItemField(tc.query, tc.field)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("GetItemField(%q, %q) err = %v, want %v", tc.query, tc.field, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("GetItemField(%q, %q) unexpected err: %v", tc.query, tc.field, err)
			continue
		}
		if got.Value != tc.want {
			t.Errorf("GetItemField(%q, %q) = %q, want %q", tc.query, tc.field, got.Value, tc.want)
		}
	}

	totpFV, err := v.GetItemField("GitHub", "totp")
	if err != nil || len(totpFV.Value) != 6 || totpFV.TOTPPeriod != 30 || totpFV.TOTPRemainingSeconds != 1 {
		t.Fatalf("GetItemField(GitHub, totp) = (%+v, %v), want 6-digit period=30 rem=1", totpFV, err)
	}
}

func TestVaultCRUDAndSSHKeyDecryption(t *testing.T) {
	const email = "alice@example.com"
	const password = "crud-test-password"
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
	block, err := ssh.MarshalPrivateKey(privEd, "alice@dev")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(block))
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	fp := ssh.FingerprintSHA256(sshPub)

	enc := func(s string) string {
		out, cerr := bwcrypto.EncryptSym([]byte(s), userSym)
		if cerr != nil {
			t.Fatal(cerr)
		}
		return out
	}

	var mu sync.Mutex
	var (
		nextCipherID  = 1
		nextFolderID  = 1
		softDeletes   []string
		hardDeletes   []string
		folderDeletes []string
	)
	folders := []bwapi.FolderResponse{{ID: "fld-1", Name: enc("Work")}}
	ciphers := []bwapi.CipherResponse{{
		ID:       "ssh-1",
		Type:     5,
		FolderID: "fld-1",
		Name:     enc("Work SSH Key"),
		SshKey: &bwapi.SSHKeyAPI{
			PrivateKey:     enc(privPEM),
			PublicKey:      enc(pubAuth),
			KeyFingerprint: enc(fp),
		},
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, bwapi.PreloginResponse{Kdf: bwcrypto.KDFTypePBKDF2, KdfIterations: kdfIters})
	})
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("password") != expectedHash {
			http.Error(w, "bad password", http.StatusBadRequest)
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
		resp := bwapi.FolderResponse{ID: fmt.Sprintf("fld-%d", nextFolderID), Name: req.Name}
		folders = append(folders, resp)
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("DELETE /api/folders/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		folderDeletes = append(folderDeletes, id)
		mu.Unlock()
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
		var folderID, notes, orgID, key string
		if req.FolderID != nil {
			folderID = *req.FolderID
		}
		if req.Notes != nil {
			notes = *req.Notes
		}
		if req.OrganizationID != nil {
			orgID = *req.OrganizationID
		}
		if req.Key != nil {
			key = *req.Key
		}
		resp := bwapi.CipherResponse{
			ID:             fmt.Sprintf("item-%d", nextCipherID),
			Type:           req.Type,
			Name:           req.Name,
			FolderID:       folderID,
			OrganizationID: orgID,
			Favorite:       req.Favorite,
			Notes:          notes,
			Key:            key,
			Login:          req.Login,
			SecureNote:     req.SecureNote,
			Card:           req.Card,
			Identity:       req.Identity,
			SshKey:         req.SshKey,
			Fields:         req.Fields,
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
		mu.Lock()
		defer mu.Unlock()
		var folderID, notes string
		if req.FolderID != nil {
			folderID = *req.FolderID
		}
		if req.Notes != nil {
			notes = *req.Notes
		}
		resp := bwapi.CipherResponse{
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
		}
		_ = json.MarshalWrite(w, resp)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		softDeletes = append(softDeletes, id)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("DELETE /api/ciphers/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		hardDeletes = append(hardDeletes, id)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	hs := httptest.NewServer(mux)
	defer hs.Close()

	v := vault.New(vault.Options{
		DefaultServerURL:  hs.URL,
		AllowInsecureHTTP: true,
		DeviceID:          "crud-dev",
		HTTPClient:        hs.Client(),
	})
	defer v.Logout()

	if _, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", ""); err != nil {
		t.Fatal(err)
	}

	// Verify FolderName and Type 5 SSH Key decryption + selectors.
	items, err := v.ListItems(vault.ListItemsFilter{Type: bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY})
	if err != nil || len(items) != 1 {
		t.Fatalf("ListItems SSH = (%+v, %v)", items, err)
	}
	if items[0].FolderName != "Work" {
		t.Fatalf("items[0].FolderName = %q, want Work", items[0].FolderName)
	}
	sshDetail, err := v.GetItem("Work SSH Key")
	if err != nil {
		t.Fatalf("GetItem(Work SSH Key): %v", err)
	}
	if sshDetail.FolderName != "Work" || sshDetail.SshKey == nil || sshDetail.SshKey.PublicKey != pubAuth || sshDetail.SshKey.KeyFingerprint != fp || sshDetail.SshKey.PrivateKey != privPEM {
		t.Fatalf("unexpected SSH detail: %+v", sshDetail)
	}
	for _, tc := range []struct {
		field   string
		want    string
		wantErr error
	}{
		{"type", "ssh", nil},
		{"ssh.public_key", pubAuth, nil},
		{"ssh.private_key", privPEM, nil},
		{"ssh.fingerprint", fp, nil},
		{"public_key", "", vault.ErrFieldNotFound},
		{"private_key", "", vault.ErrFieldNotFound},
		{"fingerprint", "", vault.ErrFieldNotFound},
	} {
		fv, err := v.GetItemField("Work SSH Key", tc.field)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("GetItemField(Work SSH Key, %q) err = %v, want %v", tc.field, err, tc.wantErr)
			}
			continue
		}
		if err != nil || fv.Value != tc.want {
			t.Fatalf("GetItemField(Work SSH Key, %q) = (%+v, %v), want %q", tc.field, fv, err, tc.want)
		}
	}

	// Validation errors wrap ErrInvalidInput.
	if _, err := v.CreateItem(t.Context(), &bitwardenv1.ItemDetail{Type: bitwardenv1.CipherType_CIPHER_TYPE_LOGIN}); !errors.Is(err, vault.ErrInvalidInput) {
		t.Fatalf("empty CreateItem err = %v, want ErrInvalidInput", err)
	}
	if _, err := v.CreateFolder(t.Context(), "  "); !errors.Is(err, vault.ErrInvalidInput) {
		t.Fatalf("empty CreateFolder err = %v, want ErrInvalidInput", err)
	}

	// CreateFolder -> CreateItem -> EditItem -> DeleteItem -> DeleteFolder.
	fld, err := v.CreateFolder(t.Context(), "Production")
	if err != nil || fld.Name != "Production" {
		t.Fatalf("CreateFolder = (%+v, %v)", fld, err)
	}
	created, err := v.CreateItem(t.Context(), &bitwardenv1.ItemDetail{
		Type:       bitwardenv1.CipherType_CIPHER_TYPE_LOGIN,
		Name:       "Prod DB",
		FolderName: "Production",
		Favorite:   true,
		Notes:      "primary postgres",
		Login: &bitwardenv1.LoginData{
			Username: "pgadmin",
			Password: "initial-secret",
			Uris:     []*bitwardenv1.LoginUri{{Uri: "https://db.internal"}},
		},
		Fields: []*bitwardenv1.CustomField{{Name: "env", Value: "prod", Type: 0}},
	})
	if err != nil {
		t.Fatalf("CreateItem: %v", err)
	}
	if created.FolderName != "Production" || created.Login.GetPassword() != "initial-secret" {
		t.Fatalf("created = %+v", created)
	}

	edited, err := v.EditItem(t.Context(), "Prod DB", &bitwardenv1.ItemDetail{
		Type:       bitwardenv1.CipherType_CIPHER_TYPE_LOGIN,
		Name:       "Prod DB",
		FolderName: "Work",
		Notes:      "rotated postgres",
		Login: &bitwardenv1.LoginData{
			Username: "pgadmin",
			Password: "rotated-secret",
			Uris:     []*bitwardenv1.LoginUri{{Uri: "https://db.internal"}},
		},
		Fields: []*bitwardenv1.CustomField{{Name: "env", Value: "prod", Type: 0}},
	})
	if err != nil {
		t.Fatalf("EditItem: %v", err)
	}
	if edited.FolderName != "Work" || edited.Login.GetPassword() != "rotated-secret" || edited.Notes != "rotated postgres" {
		t.Fatalf("edited = %+v", edited)
	}

	// Soft-delete created item.
	if err := v.DeleteItem(t.Context(), "Prod DB", false); err != nil {
		t.Fatalf("DeleteItem(soft): %v", err)
	}
	if _, err := v.GetItem("Prod DB"); !errors.Is(err, vault.ErrItemNotFound) {
		t.Fatalf("expected Prod DB removed from cache after delete, got %v", err)
	}
	// Permanent delete another created item.
	created2, err := v.CreateItem(t.Context(), &bitwardenv1.ItemDetail{
		Type:  bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE,
		Name:  "Temp Note",
		Notes: "ephemeral",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.DeleteItem(t.Context(), created2.Id, true); err != nil {
		t.Fatalf("DeleteItem(permanent): %v", err)
	}

	mu.Lock()
	if len(softDeletes) != 1 || softDeletes[0] != created.Id {
		mu.Unlock()
		t.Fatalf("softDeletes = %v, want [%s]", softDeletes, created.Id)
	}
	if len(hardDeletes) != 1 || hardDeletes[0] != created2.Id {
		mu.Unlock()
		t.Fatalf("hardDeletes = %v, want [%s]", hardDeletes, created2.Id)
	}
	mu.Unlock()

	// DeleteFolder "Work" must clear FolderId/FolderName on remaining cached cipher "Work SSH Key".
	if err := v.DeleteFolder(t.Context(), "Work"); err != nil {
		t.Fatalf("DeleteFolder: %v", err)
	}
	afterFolderDel, err := v.GetItem("Work SSH Key")
	if err != nil || afterFolderDel.FolderId != "" || afterFolderDel.FolderName != "" {
		t.Fatalf("expected FolderId/FolderName cleared after DeleteFolder, got (%+v, %v)", afterFolderDel, err)
	}
	mu.Lock()
	if len(folderDeletes) != 1 || folderDeletes[0] != "fld-1" {
		mu.Unlock()
		t.Fatalf("folderDeletes = %v, want [fld-1]", folderDeletes)
	}
	mu.Unlock()
}
