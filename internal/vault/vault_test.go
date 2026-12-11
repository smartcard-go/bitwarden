package vault_test

import (
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/ipc"
	"github.com/smartcard-go/bitwarden/internal/memsec"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

func TestAutoLockTimeoutWithSynctest(t *testing.T) {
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

	synctest.Test(t, func(t *testing.T) {
		// Use Go 1.27 httptest.NewTestServer inside the synctest bubble so its
		// fake network listener and cleanup are owned by the bubble.
		srv := httptest.NewTestServer(t, mux)
		defer srv.Close()

		v := vault.New(vault.Options{
			DefaultServerURL:  srv.URL,
			AllowInsecureHTTP: true,
			LockTimeout:       5 * time.Minute,
			DeviceID:          "dev-1",
			HTTPClient:        srv.Client(),
		})

		pending, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", "")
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
		if err := v.UnlockPassword([]byte(password)); err != nil {
			t.Fatalf("UnlockPassword: %v", err)
		}
		v.Logout()
	})
}

func TestMaxUnlockDurationAndLockWithReasonWithSynctest(t *testing.T) {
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

	synctest.Test(t, func(t *testing.T) {
		srv := httptest.NewTestServer(t, mux)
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
		pending, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", "")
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
		if err := v.UnlockPassword([]byte(password)); err != nil {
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
