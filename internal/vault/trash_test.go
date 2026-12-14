package vault_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

func TestVaultTrashIsolationRestorePurgeAndEmpty(t *testing.T) {
	const email = "alice@example.com"
	const password = "master-password-123"
	const kdfIters = 50

	mk, _ := bwcrypto.DeriveMasterKey([]byte(password), email, bwcrypto.KDFParams{Type: bwcrypto.KDFTypePBKDF2, Iterations: kdfIters})
	expectedHash, _ := bwcrypto.MasterPasswordHash(mk, []byte(password))
	stretched, _ := bwcrypto.StretchKey(mk)
	defer stretched.Clear()

	userKeyRaw := make([]byte, 64)
	_, _ = rand.Read(userKeyRaw)
	userSym, _ := bwcrypto.ParseSymKey(userKeyRaw)
	defer userSym.Clear()
	protectedKey, _ := bwcrypto.EncryptSym(userKeyRaw, stretched)

	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	privDER, _ := x509.MarshalPKCS8PrivateKey(rsaPriv)
	wrappedPriv, _ := bwcrypto.EncryptSym(privDER, userSym)

	orgKeyRaw := make([]byte, 64)
	_, _ = rand.Read(orgKeyRaw)
	orgSym, _ := bwcrypto.ParseSymKey(orgKeyRaw)
	defer orgSym.Clear()
	wrappedOrgKey, _ := bwcrypto.EncryptRSAOAEPSHA1(orgKeyRaw, &rsaPriv.PublicKey)

	encUser := func(s string) string {
		out, _ := bwcrypto.EncryptSym([]byte(s), userSym)
		return out
	}
	encOrg := func(s string) string {
		out, _ := bwcrypto.EncryptSym([]byte(s), orgSym)
		return out
	}

	pubEd, privEd, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pubEd)
	privBlock, _ := ssh.MarshalPrivateKey(privEd, "trashed@work")
	privPEM := string(pem.EncodeToMemory(privBlock))
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	var (
		mu          sync.Mutex
		bulkDeleted [][]string
		deletedIDs  []string
		restoredIDs []string
	)
	ciphers := []bwapi.CipherResponse{
		{
			ID: "c-active", Type: 1, Name: encUser("Active Login"),
			Login: &bwapi.LoginAPI{Username: encUser("alice"), Password: encUser("pw1")},
		},
		{
			ID: "c-trashed-ssh", Type: 5, Name: encUser("Trashed SSH"), DeletedDate: "2026-12-01T00:00:00Z",
			SSHKey: &bwapi.SSHKeyAPI{PrivateKey: encUser(privPEM), PublicKey: encUser(pubAuth)},
		},
		{
			ID: "c-trashed-personal", Type: 1, Name: encUser("Trashed Personal"), DeletedDate: "2026-12-02T00:00:00Z",
			Login: &bwapi.LoginAPI{Username: encUser("bob"), Password: encUser("pw2")},
		},
		{
			ID: "c-trashed-org", OrganizationID: "org1", CollectionIDs: []string{"col1"},
			Type: 1, Name: encOrg("Trashed Org"), DeletedDate: "2026-12-03T00:00:00Z",
			Login: &bwapi.LoginAPI{Username: encOrg("ops"), Password: encOrg("pw3")},
		},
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
			Collections: []bwapi.CollectionResponse{{ID: "col1", OrganizationID: "org1", Name: encOrg("Prod")}},
			Ciphers:     slices.Clone(ciphers),
		})
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i].DeletedDate = "2026-12-14T00:00:00Z"
				break
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/restore", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		restoredIDs = append(restoredIDs, id)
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
		deletedIDs = append(deletedIDs, id)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("DELETE /api/ciphers", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.BulkCipherIDsRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		bulkDeleted = append(bulkDeleted, slices.Clone(req.IDs))
		w.WriteHeader(http.StatusOK)
	})

	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	now := time.Date(2026, 12, 14, 17, 0, 0, 0, time.UTC)
	v := vault.New(&vault.Options{
		DefaultServerURL:  hs.URL,
		AllowInsecureHTTP: true,
		DeviceID:          "trash-dev",
		HTTPClient:        hs.Client(),
		Now:               func() time.Time { return now },
	})
	t.Cleanup(v.Logout)

	if _, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", ""); err != nil {
		t.Fatalf("login: %v", err)
	}

	// Trashed items must not appear in ListItems, GetItem, or SSHAgentKeys.
	active, err := v.ListItems(vault.ListItemsFilter{})
	if err != nil || len(active) != 1 || active[0].Id != "c-active" {
		t.Fatalf("expected only c-active in ListItems, got (%+v, %v)", active, err)
	}
	if _, gerr := v.GetItem("c-trashed-personal"); !errors.Is(gerr, vault.ErrItemNotFound) {
		t.Fatalf("expected ErrItemNotFound for trashed item in GetItem, got %v", gerr)
	}
	if sshKeys, sshErr := v.ListSSHKeys(); sshErr != nil || len(sshKeys) != 0 {
		t.Fatalf("expected trashed SSH key excluded, got (%+v, %v)", sshKeys, sshErr)
	}

	// ListTrash lists all 3 trashed items; org filter narrows to org1.
	trashed, err := v.ListTrash("")
	if err != nil || len(trashed) != 3 {
		t.Fatalf("ListTrash('') = (%+v, %v)", trashed, err)
	}
	orgTrashed, err := v.ListTrash("Engineering")
	if err != nil || len(orgTrashed) != 1 || orgTrashed[0].Id != "c-trashed-org" || orgTrashed[0].DeletedDate == "" {
		t.Fatalf("ListTrash('Engineering') = (%+v, %v)", orgTrashed, err)
	}

	// Soft-deleting active item moves it from rawCiphers to rawTrashedCiphers.
	if err := v.DeleteItem(t.Context(), "c-active", false); err != nil {
		t.Fatalf("soft DeleteItem: %v", err)
	}
	active, _ = v.ListItems(vault.ListItemsFilter{})
	if len(active) != 0 {
		t.Fatalf("expected 0 active items after soft delete, got %d", len(active))
	}
	trashed, _ = v.ListTrash("")
	if len(trashed) != 4 {
		t.Fatalf("expected 4 trashed items after soft delete, got %d", len(trashed))
	}

	// RestoreItem brings c-active back and removes it from trash.
	restored, err := v.RestoreItem(t.Context(), "Active Login")
	if err != nil || restored.Id != "c-active" {
		t.Fatalf("RestoreItem = (%+v, %v)", restored, err)
	}
	active, _ = v.ListItems(vault.ListItemsFilter{})
	trashed, _ = v.ListTrash("")
	if len(active) != 1 || len(trashed) != 3 {
		t.Fatalf("post-restore counts active=%d trash=%d", len(active), len(trashed))
	}

	// PurgeItem permanently deletes one trashed item via DELETE /api/ciphers/{id}.
	if err := v.PurgeItem(t.Context(), "Trashed SSH"); err != nil {
		t.Fatalf("PurgeItem: %v", err)
	}
	trashed, _ = v.ListTrash("")
	if len(trashed) != 2 {
		t.Fatalf("expected 2 trashed items after purge, got %d", len(trashed))
	}

	// EmptyTrash("") removes ONLY personal trashed items (c-trashed-personal), preserving c-trashed-org.
	n, err := v.EmptyTrash(t.Context(), "")
	if err != nil || n != 1 {
		t.Fatalf("EmptyTrash personal = (%d, %v), want 1", n, err)
	}
	orgLeft, err := v.ListTrash("")
	if err != nil || len(orgLeft) != 1 || orgLeft[0].Id != "c-trashed-org" {
		t.Fatalf("expected only c-trashed-org left after personal empty, got (%+v, %v)", orgLeft, err)
	}

	// EmptyTrash("Engineering") removes remaining org trashed cipher.
	nOrg, err := v.EmptyTrash(t.Context(), "Engineering")
	if err != nil || nOrg != 1 {
		t.Fatalf("EmptyTrash Engineering = (%d, %v), want 1", nOrg, err)
	}
	finalTrash, _ := v.ListTrash("")
	if len(finalTrash) != 0 {
		t.Fatalf("expected empty trash, got %+v", finalTrash)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(restoredIDs, []string{"c-active"}) || !slices.Equal(deletedIDs, []string{"c-trashed-ssh"}) {
		t.Fatalf("unexpected single calls: restored=%v deleted=%v", restoredIDs, deletedIDs)
	}
	if len(bulkDeleted) != 2 || !slices.Equal(bulkDeleted[0], []string{"c-trashed-personal"}) || !slices.Equal(bulkDeleted[1], []string{"c-trashed-org"}) {
		t.Fatalf("unexpected bulk deletes: %v", bulkDeleted)
	}
}
