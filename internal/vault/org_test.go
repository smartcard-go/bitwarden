package vault_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

type orgTestHarness struct {
	vault      *vault.Vault
	orgSym     *bwcrypto.SymKey
	getCalls   func() orgAPICalls
	getLastReq func() (createOrg *bwapi.CipherCreateOrgRequest, update *bwapi.CipherRequest, share *bwapi.CipherShareRequest, cols []string)
}

type orgAPICalls struct {
	createOrg   int
	update      int
	share       int
	collections int
	folderEdit  int
}

func newOrgTestHarness(t *testing.T) *orgTestHarness {
	t.Helper()

	const email = "alice@example.com"
	const password = "master-password-123"
	const kdfIters = 50

	mk, err := bwcrypto.DeriveMasterKey([]byte(password), email, bwcrypto.KDFParams{Type: bwcrypto.KDFTypePBKDF2, Iterations: kdfIters})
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

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	wrappedPriv, err := bwcrypto.EncryptSym(privDER, userSym)
	if err != nil {
		t.Fatal(err)
	}

	orgKeyRaw := make([]byte, 64)
	_, _ = rand.Read(orgKeyRaw)
	orgSym, err := bwcrypto.ParseSymKey(orgKeyRaw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(orgSym.Clear)

	wrappedOrgKey, err := bwcrypto.EncryptRSAOAEPSHA1(orgKeyRaw, &rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	encUser := func(s string) string {
		out, e := bwcrypto.EncryptSym([]byte(s), userSym)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	encOrg := func(s string) string {
		out, e := bwcrypto.EncryptSym([]byte(s), orgSym)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}

	// Build a personal cipher with per-cipher key, passkey, linked custom field, and password history.
	cipherKeyRaw := make([]byte, 64)
	_, _ = rand.Read(cipherKeyRaw)
	cipherSym, err := bwcrypto.ParseSymKey(cipherKeyRaw)
	if err != nil {
		t.Fatal(err)
	}
	defer cipherSym.Clear()
	encCipherKey, err := bwcrypto.EncryptSym(cipherKeyRaw, userSym)
	if err != nil {
		t.Fatal(err)
	}
	encC := func(s string) string {
		out, e := bwcrypto.EncryptSym([]byte(s), cipherSym)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	linkedID := 100

	var (
		mu          sync.Mutex
		calls       orgAPICalls
		lastCreateO *bwapi.CipherCreateOrgRequest
		lastUpdate  *bwapi.CipherRequest
		lastShare   *bwapi.CipherShareRequest
		lastCols    []string
	)
	folders := []bwapi.FolderResponse{{ID: "f1", Name: encUser("Work")}}
	ciphers := []bwapi.CipherResponse{{
		ID:       "c-personal",
		FolderID: "f1",
		Type:     1,
		Key:      encCipherKey,
		Name:     encC("Personal App"),
		Notes:    encC("original note"),
		Reprompt: 1,
		Login: &bwapi.LoginAPI{
			Username: encC("alice"),
			Password: encC("pw-v0"),
			Uris:     []bwapi.LoginURIAPI{{URI: encC("https://app.example.com")}},
			Fido2Credentials: []bwapi.Fido2CredentialAPI{{
				CredentialID: encC("cred-1"),
				KeyType:      encC("public-key"),
				KeyAlgorithm: encC("ECDSA"),
				KeyCurve:     encC("P-256"),
				KeyValue:     encC("pk-val"),
				RPID:         encC("app.example.com"),
				UserHandle:   encC("uh-1"),
				UserName:     encC("alice"),
				Counter:      encC("5"),
				RPName:       encC("Example App"),
				Discoverable: encC("true"),
				CreationDate: "2026-01-01T00:00:00Z",
			}},
		},
		Fields: []bwapi.FieldAPI{{
			Name:     encC("Linked User"),
			Value:    encC("linked-val"),
			Type:     2,
			LinkedID: &linkedID,
		}},
		PasswordHistory: []bwapi.PasswordHistoryAPI{{
			Password:     encC("pw-initial"),
			LastUsedDate: "2026-01-01T00:00:00Z",
		}},
	}}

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
			AccessToken:  "at",
			RefreshToken: "rt",
			ExpiresIn:    3600,
			TokenType:    "Bearer",
			Key:          protectedKey,
			PrivateKey:   wrappedPriv,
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
			Collections: []bwapi.CollectionResponse{
				{ID: "col1", OrganizationID: "org1", Name: encOrg("Prod")},
				{ID: "col2", OrganizationID: "org1", Name: encOrg("Oncall")},
			},
			Folders: slices.Clone(folders),
			Ciphers: slices.Clone(ciphers),
		})
	})
	mux.HandleFunc("POST /api/ciphers/create", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.CipherCreateOrgRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		calls.createOrg++
		lastCreateO = &req
		resp := responseFromCipherRequest("c-org-new", req.Cipher, req.CollectionIDs)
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
		calls.update++
		lastUpdate = &req
		var existingCols []string
		for _, c := range ciphers {
			if c.ID == id {
				existingCols = c.CollectionIDs
				break
			}
		}
		resp := responseFromCipherRequest(id, &req, existingCols)
		upsertTestCipher(&ciphers, id, resp)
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
		calls.share++
		lastShare = &req
		resp := responseFromCipherRequest(id, req.Cipher, req.CollectionIDs)
		upsertTestCipher(&ciphers, id, resp)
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
		calls.collections++
		lastCols = slices.Clone(req.CollectionIDs)
		for i := range ciphers {
			if ciphers[i].ID == id {
				ciphers[i].CollectionIDs = slices.Clone(req.CollectionIDs)
				_ = json.MarshalWrite(w, ciphers[i])
				return
			}
		}
		http.NotFound(w, r)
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
		calls.folderEdit++
		resp := bwapi.FolderResponse{ID: id, Name: req.Name}
		for i := range folders {
			if folders[i].ID == id {
				folders[i] = resp
				break
			}
		}
		_ = json.MarshalWrite(w, resp)
	})

	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	tick := 0
	baseNow := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	v := vault.New(&vault.Options{
		DefaultServerURL:  hs.URL,
		AllowInsecureHTTP: true,
		DeviceID:          "org-test-dev",
		HTTPClient:        hs.Client(),
		Now: func() time.Time {
			tick++
			return baseNow.Add(time.Duration(tick) * time.Minute)
		},
	})
	t.Cleanup(v.Logout)

	if _, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", ""); err != nil {
		t.Fatalf("BeginPasswordLogin: %v", err)
	}

	return &orgTestHarness{
		vault:  v,
		orgSym: orgSym,
		getCalls: func() orgAPICalls {
			mu.Lock()
			defer mu.Unlock()
			return calls
		},
		getLastReq: func() (*bwapi.CipherCreateOrgRequest, *bwapi.CipherRequest, *bwapi.CipherShareRequest, []string) {
			mu.Lock()
			defer mu.Unlock()
			return lastCreateO, lastUpdate, lastShare, slices.Clone(lastCols)
		},
	}
}

func responseFromCipherRequest(id string, req *bwapi.CipherRequest, cols []string) bwapi.CipherResponse {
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
		CollectionIDs:   slices.Clone(cols),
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
		Fields:          slices.Clone(req.Fields),
		PasswordHistory: slices.Clone(req.PasswordHistory),
	}
}

func upsertTestCipher(ciphers *[]bwapi.CipherResponse, id string, resp bwapi.CipherResponse) {
	for i := range *ciphers {
		if (*ciphers)[i].ID == id {
			(*ciphers)[i] = resp
			return
		}
	}
	*ciphers = append(*ciphers, resp)
}

func TestVaultOrgsCollectionsAndFolderEdit(t *testing.T) {
	h := newOrgTestHarness(t)

	orgs, err := h.vault.ListOrganizations()
	if err != nil {
		t.Fatalf("ListOrganizations: %v", err)
	}
	if len(orgs) != 1 || orgs[0].Id != "org1" || orgs[0].Name != "Engineering" {
		t.Fatalf("unexpected orgs: %+v", orgs)
	}

	cols, err := h.vault.ListCollections("")
	if err != nil || len(cols) != 2 {
		t.Fatalf("ListCollections all = (%+v, %v)", cols, err)
	}
	byName, err := h.vault.ListCollections("engineering")
	if err != nil || len(byName) != 2 || byName[0].OrganizationName != "Engineering" {
		t.Fatalf("ListCollections by name = (%+v, %v)", byName, err)
	}

	renamed, err := h.vault.EditFolder(t.Context(), "Work", "Work Renamed")
	if err != nil {
		t.Fatalf("EditFolder: %v", err)
	}
	if renamed.Id != "f1" || renamed.Name != "Work Renamed" {
		t.Fatalf("unexpected renamed folder: %+v", renamed)
	}
	if h.getCalls().folderEdit != 1 {
		t.Fatalf("expected 1 PUT /api/folders/{id}, got %d", h.getCalls().folderEdit)
	}
}

func TestVaultOrgCreateCollectionsShareAndCipherFidelity(t *testing.T) {
	h := newOrgTestHarness(t)

	// Verify initial decrypted passkey, linked field, reprompt, and password history.
	initial, err := h.vault.GetItem("c-personal")
	if err != nil {
		t.Fatalf("GetItem c-personal: %v", err)
	}
	if initial.Reprompt != 1 || len(initial.Fields) != 1 || initial.Fields[0].LinkedId == nil || *initial.Fields[0].LinkedId != 100 {
		t.Fatalf("unexpected initial fidelity: %+v", initial)
	}
	if initial.Login == nil || len(initial.Login.Fido2Credentials) != 1 || initial.Login.Fido2Credentials[0].RpId != "app.example.com" {
		t.Fatalf("expected Fido2Credentials decrypted, got %+v", initial.Login)
	}
	if len(initial.PasswordHistory) != 1 || initial.PasswordHistory[0].Password != "pw-initial" {
		t.Fatalf("expected 1 history entry, got %+v", initial.PasswordHistory)
	}

	// Rotate password 6 times to ensure history cap at 5 and preservation of Fido2Credentials & LinkedId.
	for i := 1; i <= 6; i++ {
		initial.Login.Password = "pw-v" + string(rune('0'+i))
		if _, err := h.vault.EditItem(t.Context(), "c-personal", initial); err != nil {
			t.Fatalf("EditItem #%d: %v", i, err)
		}
	}
	afterRot, err := h.vault.GetItem("c-personal")
	if err != nil {
		t.Fatalf("GetItem after rotation: %v", err)
	}
	if len(afterRot.PasswordHistory) != 5 {
		t.Fatalf("expected history capped at 5, got %d (%+v)", len(afterRot.PasswordHistory), afterRot.PasswordHistory)
	}
	if afterRot.PasswordHistory[0].Password != "pw-v5" || len(afterRot.Login.Fido2Credentials) != 1 {
		t.Fatalf("unexpected rotated history/passkey: hist=%+v fido=%+v", afterRot.PasswordHistory, afterRot.Login.Fido2Credentials)
	}

	// Share personal item into org1 / Prod collection and confirm org-key re-encryption.
	shared, err := h.vault.ShareItem(t.Context(), "c-personal", "Engineering", []string{"Prod"})
	if err != nil {
		t.Fatalf("ShareItem: %v", err)
	}
	if shared.OrganizationId != "org1" || shared.OrganizationName != "Engineering" {
		t.Fatalf("unexpected shared org metadata: %+v", shared)
	}
	if !slices.Equal(shared.CollectionNames, []string{"Prod"}) {
		t.Fatalf("unexpected shared collections: %+v", shared.CollectionNames)
	}
	if len(shared.Login.Fido2Credentials) != 1 || shared.Login.Fido2Credentials[0].RpId != "app.example.com" {
		t.Fatalf("passkey lost during ShareItem: %+v", shared.Login.Fido2Credentials)
	}
	if len(shared.Fields) != 1 || shared.Fields[0].LinkedId == nil || *shared.Fields[0].LinkedId != 100 {
		t.Fatalf("linked custom field lost during ShareItem: %+v", shared.Fields)
	}
	_, _, lastShare, _ := h.getLastReq()
	if lastShare == nil || lastShare.Cipher.Key != nil {
		t.Fatalf("expected per-cipher personal Key cleared when sharing under org key, got %+v", lastShare)
	}
	decShareName, err := bwcrypto.DecryptString(lastShare.Cipher.Name, h.orgSym)
	if err != nil || decShareName != "Personal App" {
		t.Fatalf("expected shared cipher encrypted under org key, got (%q, %v)", decShareName, err)
	}

	// Create org item directly and filter ListItems by org & collection.
	createdOrg, err := h.vault.CreateItem(t.Context(), &bitwardenv1.ItemDetail{
		Name:           "Shared DB",
		Type:           bitwardenv1.CipherType_CIPHER_TYPE_LOGIN,
		OrganizationId: "Engineering",
		CollectionIds:  []string{"Oncall"},
		Reprompt:       1,
		Login:          &bitwardenv1.LoginData{Username: "db", Password: "s3"},
	})
	if err != nil {
		t.Fatalf("CreateItem org: %v", err)
	}
	if h.getCalls().createOrg != 1 || createdOrg.OrganizationId != "org1" || !slices.Equal(createdOrg.CollectionNames, []string{"Oncall"}) {
		t.Fatalf("unexpected org create: calls=%+v item=%+v", h.getCalls(), createdOrg)
	}

	prodItems, err := h.vault.ListItems(vault.ListItemsFilter{
		OrgQuery:        "Engineering",
		CollectionQuery: "Prod",
	})
	if err != nil || len(prodItems) != 1 || prodItems[0].Id != "c-personal" {
		t.Fatalf("ListItems org+col filter = (%+v, %v)", prodItems, err)
	}

	// Update collections on org cipher.
	updatedCols, err := h.vault.UpdateItemCollections(t.Context(), "Shared DB", []string{"Prod", "Oncall"})
	if err != nil {
		t.Fatalf("UpdateItemCollections: %v", err)
	}
	if h.getCalls().collections != 1 || len(updatedCols.CollectionIds) != 2 {
		t.Fatalf("unexpected UpdateItemCollections: calls=%+v item=%+v", h.getCalls(), updatedCols)
	}
}
