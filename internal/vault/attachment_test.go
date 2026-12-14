package vault_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

func TestVaultAttachmentsDirectAzureFailuresAndShare(t *testing.T) {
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

	var (
		mu             sync.Mutex
		uploadMode     int // 0=direct, 1=azure
		failBlobUpload bool
		nextAttID      int
		blobs          = make(map[string][]byte)
		attMeta        = make(map[string]bwapi.AttachmentAPI)
		azureAuthSeen  string
		azureBlockType string
		azureVersion   string
		cleanedUpAtts  []string
		lastShareReq   *bwapi.CipherShareRequest
	)

	// Separate Azure host server so we can prove zero Bearer token leak and cross-origin behavior.
	azureMux := http.NewServeMux()
	azureMux.HandleFunc("PUT /sas/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		azureAuthSeen = r.Header.Get("Authorization")
		azureBlockType = r.Header.Get("x-ms-blob-type")
		azureVersion = r.Header.Get("x-ms-version")
		shouldFail := failBlobUpload
		if !shouldFail {
			blobs[id] = data
		}
		mu.Unlock()
		if shouldFail {
			http.Error(w, "azure upload failed", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	azureMux.HandleFunc("GET /sas/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		azureAuthSeen = r.Header.Get("Authorization")
		data, ok := blobs[id]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	azureSrv := httptest.NewServer(azureMux)
	t.Cleanup(azureSrv.Close)

	ciphers := []bwapi.CipherResponse{{
		ID: "c1", Type: 1, Name: encUser("App Secret"),
		Login: &bwapi.LoginAPI{Username: encUser("alice"), Password: encUser("pw")},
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
			AccessToken: "secret-bearer", RefreshToken: "rt", ExpiresIn: 3600, TokenType: "Bearer", Key: protectedKey, PrivateKey: wrappedPriv,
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
	mux.HandleFunc("POST /api/ciphers/{id}/attachment/v2", func(w http.ResponseWriter, r *http.Request) {
		cid := r.PathValue("id")
		var req bwapi.AttachmentV2Request
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		nextAttID++
		attID := "att-" + string(rune('0'+nextAttID))
		entry := bwapi.AttachmentAPI{
			ID:       attID,
			FileName: req.FileName,
			Size:     bwapi.FlexSize(req.FileSize),
			Key:      req.Key,
		}
		mode := uploadMode
		var upURL string
		if mode == 1 {
			upURL = azureSrv.URL + "/sas/" + attID
			entry.URL = azureSrv.URL + "/sas/" + attID
		} else {
			upURL = "/api/ciphers/" + cid + "/attachment/" + attID
			entry.URL = "/api/ciphers/" + cid + "/attachment/" + attID
		}
		attMeta[attID] = entry
		for i := range ciphers {
			if ciphers[i].ID == cid {
				ciphers[i].Attachments = append(ciphers[i].Attachments, entry)
				resp := ciphers[i]
				_ = json.MarshalWrite(w, bwapi.AttachmentV2Response{
					AttachmentID:   attID,
					URL:            upURL,
					FileUploadType: mode,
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
		if err != nil || part.FormName() != "data" {
			http.Error(w, "missing data field", http.StatusBadRequest)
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
		entry, ok := attMeta[attID]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		// Redirect check if client requested a relative same-origin blob directly vs GET metadata JSON.
		if stringsHasAcceptOctet(r) {
			http.NotFound(w, r)
			return
		}
		// Distinguish metadata JSON call (Accept: application/json) vs direct blob download URL.
		if r.Header.Get("Accept") == "application/json" {
			_ = json.MarshalWrite(w, entry)
			return
		}
		mu.Lock()
		data := blobs[attID]
		mu.Unlock()
		_, _ = w.Write(data)
	})
	mux.HandleFunc("DELETE /api/ciphers/{id}/attachment/{attId}", func(w http.ResponseWriter, r *http.Request) {
		cid := r.PathValue("id")
		attID := r.PathValue("attId")
		mu.Lock()
		defer mu.Unlock()
		cleanedUpAtts = append(cleanedUpAtts, attID)
		delete(attMeta, attID)
		delete(blobs, attID)
		for i := range ciphers {
			if ciphers[i].ID == cid {
				kept := ciphers[i].Attachments[:0]
				for _, a := range ciphers[i].Attachments {
					if a.ID != attID {
						kept = append(kept, a)
					}
				}
				ciphers[i].Attachments = kept
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("PUT /api/ciphers/{id}/share", func(w http.ResponseWriter, r *http.Request) {
		var req bwapi.CipherShareRequest
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		lastShareReq = &req
		mu.Unlock()
		resp := bwapi.CipherResponse{
			ID:             r.PathValue("id"),
			OrganizationID: *req.Cipher.OrganizationID,
			CollectionIDs:  req.CollectionIDs,
			Type:           req.Cipher.Type,
			Name:           req.Cipher.Name,
			Login:          req.Cipher.Login,
		}
		for aid, ent := range req.Cipher.Attachments2 {
			resp.Attachments = append(resp.Attachments, bwapi.AttachmentAPI{
				ID:       aid,
				FileName: ent.FileName,
				Key:      ent.Key,
			})
		}
		_ = json.MarshalWrite(w, resp)
	})

	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)

	v := vault.New(&vault.Options{
		DefaultServerURL:  hs.URL,
		AllowInsecureHTTP: true,
		MaxFileSizeMB:     1,
		DeviceID:          "att-dev",
		HTTPClient:        hs.Client(),
	})
	t.Cleanup(v.Logout)

	if _, err := v.BeginPasswordLogin(t.Context(), email, []byte(password), "", ""); err != nil {
		t.Fatalf("login: %v", err)
	}

	// 1. Upload exceeding MaxFileSizeMB (1 MiB) is rejected locally before HTTP calls.
	if _, err := v.UploadAttachment(t.Context(), "c1", "too-big.bin", make([]byte, (1<<20)+1)); !errors.Is(err, vault.ErrInvalidInput) {
		t.Fatalf("oversized upload err = %v, want ErrInvalidInput", err)
	}

	// 2. Direct upload (FileUploadType == 0) + List + Download + sanitize basename.
	directPayload := []byte("direct binary \x00\x01\xff payload")
	directAtt, err := v.UploadAttachment(t.Context(), "App Secret", "../../secret.key", directPayload)
	if err != nil {
		t.Fatalf("direct upload: %v", err)
	}
	if directAtt.FileName != "secret.key" {
		t.Fatalf("sanitized filename = %q, want secret.key", directAtt.FileName)
	}
	dlMeta, dlBytes, err := v.DownloadAttachment(t.Context(), "App Secret", "secret.key")
	if err != nil || !bytes.Equal(dlBytes, directPayload) || dlMeta.FileName != "secret.key" {
		t.Fatalf("direct download = (%+v, len=%d, %v)", dlMeta, len(dlBytes), err)
	}

	// 3. Azure Blob SAS upload (FileUploadType == 1) + zero Bearer leak + download without Bearer leak.
	mu.Lock()
	uploadMode = 1
	mu.Unlock()
	azurePayload := []byte("azure encrypted blob contents")
	azureAtt, err := v.UploadAttachment(t.Context(), "c1", "cert.pem", azurePayload)
	if err != nil {
		t.Fatalf("azure upload: %v", err)
	}
	mu.Lock()
	gotAuthUp := azureAuthSeen
	gotBlock := azureBlockType
	gotVer := azureVersion
	mu.Unlock()
	if gotAuthUp != "" || gotBlock != "BlockBlob" || gotVer != "2020-04-08" {
		t.Fatalf("unexpected Azure PUT headers: auth=%q block=%q ver=%q", gotAuthUp, gotBlock, gotVer)
	}

	mu.Lock()
	azureAuthSeen = ""
	mu.Unlock()
	_, dlAzure, err := v.DownloadAttachment(t.Context(), "c1", azureAtt.Id)
	if err != nil || !bytes.Equal(dlAzure, azurePayload) {
		t.Fatalf("azure download = (len=%d, %v)", len(dlAzure), err)
	}
	mu.Lock()
	gotAuthDown := azureAuthSeen
	mu.Unlock()
	if gotAuthDown != "" {
		t.Fatalf("Bearer token leaked to Azure download host: %q", gotAuthDown)
	}

	// 4. Failed step-2 blob upload cleans up orphaned /attachment/v2 metadata.
	mu.Lock()
	failBlobUpload = true
	cleanedBefore := len(cleanedUpAtts)
	mu.Unlock()
	if _, err := v.UploadAttachment(t.Context(), "c1", "fail.bin", []byte("fail")); err == nil {
		t.Fatal("expected failed blob upload error")
	}
	mu.Lock()
	cleanedAfter := len(cleanedUpAtts)
	mu.Unlock()
	if cleanedAfter != cleanedBefore+1 {
		t.Fatalf("expected best-effort DELETE cleanup on step-2 upload failure; before=%d after=%d", cleanedBefore, cleanedAfter)
	}

	// 5. Delete one attachment, keep cert.pem, then ShareItem and verify Attachments2 re-encryption under org key.
	if err := v.DeleteAttachment(t.Context(), "c1", "secret.key"); err != nil {
		t.Fatalf("DeleteAttachment: %v", err)
	}
	shared, err := v.ShareItem(t.Context(), "c1", "Engineering", []string{"Prod"})
	if err != nil {
		t.Fatalf("ShareItem with attachment: %v", err)
	}
	if len(shared.Attachments) != 1 || shared.Attachments[0].FileName != "cert.pem" {
		t.Fatalf("unexpected shared attachments: %+v", shared.Attachments)
	}
	mu.Lock()
	shareReq := lastShareReq
	mu.Unlock()
	if shareReq == nil || len(shareReq.Cipher.Attachments2) != 1 {
		t.Fatalf("expected Attachments2 populated on ShareItem, got %+v", shareReq)
	}
	for _, entry := range shareReq.Cipher.Attachments2 {
		decName, derr := bwcrypto.DecryptString(entry.FileName, orgSym)
		if derr != nil || decName != "cert.pem" {
			t.Fatalf("Attachments2 FileName not encrypted under org key: (%q, %v)", decName, derr)
		}
	}
}

func stringsHasAcceptOctet(_ *http.Request) bool { return false }
