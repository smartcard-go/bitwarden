package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/daemonkit/memsec"
	"google.golang.org/protobuf/proto"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

func withAuthedAPI[T any](ctx context.Context, v *Vault, fn func(ctx context.Context, client *bwapi.Client, accessToken string) (T, error)) (T, error) {
	return withAuthedAPIOpts(ctx, v, true, fn)
}

func withAuthedAPIOpts[T any](ctx context.Context, v *Vault, resetIdle bool, fn func(ctx context.Context, client *bwapi.Client, accessToken string) (T, error)) (T, error) {
	var zero T
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return zero, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return zero, ErrLocked
	}
	ep := v.endpoints
	atSec := v.accessToken
	rtSec := v.refreshToken
	needRefresh := atSec == nil || (!v.tokenExpiry.IsZero() && !v.now().Before(v.tokenExpiry.Add(-30*time.Second)))
	if resetIdle {
		v.resetIdleTimerLocked()
	}
	v.mu.Unlock()

	defer memsec.PurgeSecretHeap()

	client := v.newAPIClient(ep)
	refreshed := false
	if needRefresh && rtSec != nil {
		newAT, err := v.refreshAccessToken(ctx, client, rtSec)
		if err != nil {
			return zero, err
		}
		atSec = newAT
		refreshed = true
	}

	if atSec == nil {
		return zero, errors.New("vault: no access token available")
	}
	res, err := atSec.OpenDo(func(plain []byte) (T, error) {
		return fn(ctx, client, string(plain))
	})
	if err != nil {
		if apiErr, ok := errors.AsType[*bwapi.APIError](err); ok && apiErr.StatusCode == http.StatusUnauthorized && !refreshed && rtSec != nil {
			newAT, rerr := v.refreshAccessToken(ctx, client, rtSec)
			if rerr != nil {
				return zero, rerr
			}
			res, err = newAT.OpenDo(func(plain []byte) (T, error) {
				return fn(ctx, client, string(plain))
			})
		}
	}
	return res, err
}

// ErrInvalidInput indicates missing or invalid caller-supplied vault item/folder data.
var ErrInvalidInput = errors.New("vault: invalid input")

// CreateItem encrypts item and stores it in Bitwarden and the local encrypted cache.
func (v *Vault) CreateItem(ctx context.Context, item *bitwardenv1.ItemDetail) (*bitwardenv1.ItemDetail, error) {
	if item == nil {
		return nil, fmt.Errorf("%w: item is required", ErrInvalidInput)
	}
	if strings.TrimSpace(item.Name) == "" {
		return nil, fmt.Errorf("%w: item name is required", ErrInvalidInput)
	}
	if item.Type == bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED {
		return nil, fmt.Errorf("%w: item type is required", ErrInvalidInput)
	}

	folderID, folderErr := v.resolveOptionalFolderID(item.FolderId, item.FolderName)
	if folderErr != nil {
		return nil, folderErr
	}

	if strings.TrimSpace(item.OrganizationId) != "" {
		return v.createOrgItem(ctx, item, folderID)
	}

	req, err := v.WithSymKey("", func(baseKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		return encryptCipherRequest(item, folderID, "", baseKey, nil, nil)
	})
	if err != nil {
		return nil, err
	}

	created, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
		return client.CreateCipher(ctx, accessToken, req)
	})
	if err != nil {
		return nil, err
	}
	if created == nil || created.ID == "" {
		return nil, errors.New("vault: create cipher returned empty response")
	}

	v.mu.Lock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	v.rawCiphers = append(v.rawCiphers, *created)
	v.resetIdleTimerLocked()
	v.mu.Unlock()
	memsec.PurgeSecretHeap()

	return v.GetItem(created.ID)
}

func (v *Vault) createOrgItem(ctx context.Context, item *bitwardenv1.ItemDetail, folderID string) (*bitwardenv1.ItemDetail, error) {
	orgID, err := v.resolveOrganizationID(item.OrganizationId)
	if err != nil {
		return nil, err
	}
	colIDs, err := v.resolveCollectionIDs(orgID, item.CollectionIds)
	if err != nil {
		return nil, err
	}

	itemCopy := proto.CloneOf(item)
	itemCopy.OrganizationId = orgID

	req, err := v.WithSymKey(orgID, func(baseKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		return encryptCipherRequest(itemCopy, folderID, "", baseKey, nil, nil)
	})
	if err != nil {
		return nil, err
	}

	created, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
		return client.CreateOrgCipher(ctx, accessToken, &bwapi.CipherCreateOrgRequest{
			Cipher:        req,
			CollectionIDs: colIDs,
		})
	})
	if err != nil {
		return nil, err
	}
	if created == nil || created.ID == "" {
		return nil, errors.New("vault: create org cipher returned empty response")
	}
	if len(created.CollectionIDs) == 0 {
		created.CollectionIDs = slices.Clone(colIDs)
	}

	v.mu.Lock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	v.rawCiphers = append(v.rawCiphers, *created)
	v.resetIdleTimerLocked()
	v.mu.Unlock()
	memsec.PurgeSecretHeap()

	return v.GetItem(created.ID)
}

// EditItem encrypts item and updates the matching cipher on Bitwarden and in cache.
func (v *Vault) EditItem(ctx context.Context, query string, item *bitwardenv1.ItemDetail) (*bitwardenv1.ItemDetail, error) {
	if item == nil {
		return nil, fmt.Errorf("%w: item is required", ErrInvalidInput)
	}
	if strings.TrimSpace(item.Name) == "" {
		return nil, fmt.Errorf("%w: item name is required", ErrInvalidInput)
	}

	existing, err := v.findCipher(query)
	if err != nil {
		return nil, err
	}

	itemCopy := proto.CloneOf(item)
	if itemCopy.Type == bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED {
		itemCopy.Type = bitwardenv1.CipherType(clampInt32(existing.Type))
	}
	if itemCopy.OrganizationId == "" {
		itemCopy.OrganizationId = existing.OrganizationID
	}

	folderID, folderErr := v.resolveOptionalFolderID(itemCopy.FolderId, itemCopy.FolderName)
	if folderErr != nil {
		return nil, folderErr
	}

	now := v.now()
	req, err := v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		effKey, cleanup, perr := resolveCipherKey(&existing, baseKey)
		if perr != nil {
			return nil, fmt.Errorf("vault: decrypt existing per-cipher key: %w", perr)
		}
		defer cleanup()

		history := buildUpdatedPasswordHistory(&existing, itemCopy, effKey, now)
		var fido2 []bwapi.Fido2CredentialAPI
		if existing.Login != nil {
			fido2 = slices.Clone(existing.Login.Fido2Credentials)
		}
		return encryptCipherRequest(itemCopy, folderID, existing.Key, effKey, history, fido2)
	})
	if err != nil {
		return nil, err
	}

	updated, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
		return client.UpdateCipher(ctx, accessToken, existing.ID, req)
	})
	if err != nil {
		return nil, err
	}
	if updated == nil || updated.ID == "" {
		return nil, errors.New("vault: update cipher returned empty response")
	}
	if len(updated.CollectionIDs) == 0 && len(existing.CollectionIDs) > 0 {
		updated.CollectionIDs = slices.Clone(existing.CollectionIDs)
	}

	v.upsertCachedCipherLocked(existing.ID, updated)
	memsec.PurgeSecretHeap()

	return v.GetItem(updated.ID)
}

// ShareItem irreversibly moves a personal cipher into an organization and collections,
// re-encrypting all item secrets, custom fields, passkeys, and password history under the org key.
func (v *Vault) ShareItem(ctx context.Context, query, orgQuery string, collectionQueries []string) (*bitwardenv1.ItemDetail, error) {
	existing, err := v.findCipher(query)
	if err != nil {
		return nil, err
	}
	if existing.OrganizationID != "" {
		return nil, fmt.Errorf("%w: item %q already belongs to an organization", ErrInvalidInput, existing.ID)
	}

	orgID, err := v.resolveOrganizationID(orgQuery)
	if err != nil {
		return nil, err
	}
	colIDs, err := v.resolveCollectionIDs(orgID, collectionQueries)
	if err != nil {
		return nil, err
	}

	type decryptedSharePayload struct {
		detail *bitwardenv1.ItemDetail
		hist   []bwapi.PasswordHistoryAPI
		fido2  []bwapi.Fido2CredentialAPI
		atts   []plainAttachmentShare
	}
	payload, err := v.WithSymKey("", func(userKey *bwcrypto.SymKey) (decryptedSharePayload, error) {
		detail, plainHist, plainFido2, plainAtts, derr := decryptCipherForReencrypt(&existing, userKey)
		if derr != nil {
			return decryptedSharePayload{}, derr
		}
		return decryptedSharePayload{detail: detail, hist: plainHist, fido2: plainFido2, atts: plainAtts}, nil
	})
	if err != nil {
		return nil, err
	}
	detail, plainHist, plainFido2, plainAtts := payload.detail, payload.hist, payload.fido2, payload.atts
	defer wipeReencryptSecrets(detail, plainHist, plainFido2, plainAtts)

	detail.OrganizationId = orgID
	req, err := v.WithSymKey(orgID, func(orgKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		encHist, herr := encryptPasswordHistoryRaw(plainHist, orgKey)
		if herr != nil {
			return nil, herr
		}
		encFido2, ferr := encryptFido2CredsFull(plainFido2, orgKey)
		if ferr != nil {
			return nil, ferr
		}
		creq, cerr := encryptCipherRequest(detail, existing.FolderID, "", orgKey, encHist, encFido2)
		if cerr != nil {
			return nil, cerr
		}
		if len(plainAtts) > 0 {
			encAtts, aerr := encryptAttachmentsForShare(plainAtts, orgKey)
			if aerr != nil {
				return nil, aerr
			}
			creq.Attachments2 = encAtts
		}
		return creq, nil
	})
	if err != nil {
		return nil, err
	}

	updated, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
		return client.ShareCipher(ctx, accessToken, existing.ID, &bwapi.CipherShareRequest{
			Cipher:        req,
			CollectionIDs: colIDs,
		})
	})
	if err != nil {
		return nil, err
	}
	if updated == nil || updated.ID == "" {
		return nil, errors.New("vault: share cipher returned empty response")
	}
	if len(updated.CollectionIDs) == 0 {
		updated.CollectionIDs = slices.Clone(colIDs)
	}

	v.upsertCachedCipherLocked(existing.ID, updated)
	memsec.PurgeSecretHeap()

	return v.GetItem(updated.ID)
}

// UpdateItemCollections replaces the collection assignments on an organization cipher.
func (v *Vault) UpdateItemCollections(ctx context.Context, query string, collectionQueries []string) (*bitwardenv1.ItemDetail, error) {
	existing, err := v.findCipher(query)
	if err != nil {
		return nil, err
	}
	if existing.OrganizationID == "" {
		return nil, fmt.Errorf("%w: item %q is personal; share it into an organization first", ErrInvalidInput, existing.ID)
	}
	colIDs, err := v.resolveCollectionIDs(existing.OrganizationID, collectionQueries)
	if err != nil {
		return nil, err
	}

	updated, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
		return client.UpdateCipherCollections(ctx, accessToken, existing.ID, colIDs)
	})
	if err != nil {
		return nil, err
	}

	next := existing
	if updated != nil && updated.ID != "" {
		next = *updated
	}
	next.CollectionIDs = slices.Clone(colIDs)
	v.upsertCachedCipherLocked(existing.ID, &next)

	return v.GetItem(existing.ID)
}

func (v *Vault) upsertCachedCipherLocked(id string, updated *bwapi.CipherResponse) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		return
	}
	for i := range v.rawCiphers {
		if v.rawCiphers[i].ID == id {
			v.rawCiphers[i] = *updated
			v.resetIdleTimerLocked()
			return
		}
	}
	v.rawCiphers = append(v.rawCiphers, *updated)
	v.resetIdleTimerLocked()
}

// DeleteItem deletes (trash by default, or permanent when permanent=true) the matching item.
func (v *Vault) DeleteItem(ctx context.Context, query string, permanent bool) error {
	existing, err := v.findCipher(query)
	if err != nil {
		return err
	}

	_, err = withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
		if permanent {
			return struct{}{}, client.DeleteCipher(ctx, accessToken, existing.ID)
		}
		return struct{}{}, client.SoftDeleteCipher(ctx, accessToken, existing.ID)
	})
	if err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	filtered := v.rawCiphers[:0]
	for i := range v.rawCiphers {
		if v.rawCiphers[i].ID != existing.ID {
			filtered = append(filtered, v.rawCiphers[i])
		}
	}
	v.rawCiphers = filtered
	if !permanent {
		trashed := existing
		trashed.DeletedDate = v.now().UTC().Format(time.RFC3339)
		v.rawTrashedCiphers = append(v.rawTrashedCiphers, trashed)
	}
	v.resetIdleTimerLocked()
	return nil
}

// CreateFolder creates a new encrypted folder on Bitwarden and in cache.
func (v *Vault) CreateFolder(ctx context.Context, name string) (*bitwardenv1.Folder, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: folder name is required", ErrInvalidInput)
	}

	encName, err := v.WithSymKey("", func(sym *bwcrypto.SymKey) (string, error) {
		return bwcrypto.EncryptSym([]byte(trimmed), sym)
	})
	if err != nil {
		return nil, err
	}

	created, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.FolderResponse, error) {
		return client.CreateFolder(ctx, accessToken, &bwapi.FolderRequest{Name: encName})
	})
	if err != nil {
		return nil, err
	}
	if created == nil || created.ID == "" {
		return nil, errors.New("vault: create folder returned empty response")
	}

	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		v.rawFolders = append(v.rawFolders, *created)
		v.resetIdleTimerLocked()
	}
	v.mu.Unlock()

	return &bitwardenv1.Folder{Id: created.ID, Name: trimmed}, nil
}

// EditFolder renames an existing folder on Bitwarden and in cache.
func (v *Vault) EditFolder(ctx context.Context, query, newName string) (*bitwardenv1.Folder, error) {
	trimmed := strings.TrimSpace(newName)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: new folder name is required", ErrInvalidInput)
	}
	folder, err := v.findFolder(query)
	if err != nil {
		return nil, err
	}

	encName, err := v.WithSymKey("", func(sym *bwcrypto.SymKey) (string, error) {
		return bwcrypto.EncryptSym([]byte(trimmed), sym)
	})
	if err != nil {
		return nil, err
	}

	updated, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.FolderResponse, error) {
		return client.UpdateFolder(ctx, accessToken, folder.ID, &bwapi.FolderRequest{Name: encName})
	})
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		for i := range v.rawFolders {
			if v.rawFolders[i].ID == folder.ID {
				if updated != nil && updated.ID != "" {
					v.rawFolders[i] = *updated
				} else {
					v.rawFolders[i].Name = encName
				}
				break
			}
		}
		v.resetIdleTimerLocked()
	}
	v.mu.Unlock()

	return &bitwardenv1.Folder{Id: folder.ID, Name: trimmed}, nil
}

// DeleteFolder permanently deletes a folder matching ID or name and clears FolderID on cached items.
func (v *Vault) DeleteFolder(ctx context.Context, query string) error {
	folder, err := v.findFolder(query)
	if err != nil {
		return err
	}

	_, err = withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
		return struct{}{}, client.DeleteFolder(ctx, accessToken, folder.ID)
	})
	if err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	out := v.rawFolders[:0]
	for _, f := range v.rawFolders {
		if f.ID != folder.ID {
			out = append(out, f)
		}
	}
	v.rawFolders = out
	for i := range v.rawCiphers {
		if v.rawCiphers[i].FolderID == folder.ID {
			v.rawCiphers[i].FolderID = ""
		}
	}
	for i := range v.rawTrashedCiphers {
		if v.rawTrashedCiphers[i].FolderID == folder.ID {
			v.rawTrashedCiphers[i].FolderID = ""
		}
	}
	v.resetIdleTimerLocked()
	return nil
}

func (v *Vault) resolveOptionalFolderID(folderID, folderName string) (string, error) {
	cand := strings.TrimSpace(folderID)
	if cand == "" {
		cand = strings.TrimSpace(folderName)
	}
	if cand == "" || cand == "none" {
		return "", nil
	}
	f, err := v.findFolder(cand)
	if err != nil {
		return "", err
	}
	return f.ID, nil
}

func (v *Vault) findFolder(query string) (bwapi.FolderResponse, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return bwapi.FolderResponse{}, fmt.Errorf("%w: empty folder query", ErrItemNotFound)
	}
	folders, err := v.ListFolders()
	if err != nil {
		return bwapi.FolderResponse{}, err
	}
	for _, f := range folders {
		if f.Id == q {
			return bwapi.FolderResponse{ID: f.Id}, nil
		}
	}
	var exact, ci []bwapi.FolderResponse
	for _, f := range folders {
		if f.Name == q {
			exact = append(exact, bwapi.FolderResponse{ID: f.Id})
		} else if strings.EqualFold(f.Name, q) {
			ci = append(ci, bwapi.FolderResponse{ID: f.Id})
		}
	}
	switch {
	case len(exact) == 1:
		return exact[0], nil
	case len(exact) > 1:
		return bwapi.FolderResponse{}, fmt.Errorf("%w: %d folders named %q", ErrAmbiguousItem, len(exact), q)
	case len(ci) == 1:
		return ci[0], nil
	case len(ci) > 1:
		return bwapi.FolderResponse{}, fmt.Errorf("%w: %d folders match %q", ErrAmbiguousItem, len(ci), q)
	default:
		return bwapi.FolderResponse{}, fmt.Errorf("%w: folder %q", ErrItemNotFound, q)
	}
}

func encryptCipherRequest(
	item *bitwardenv1.ItemDetail,
	folderID, existingKey string,
	key *bwcrypto.SymKey,
	passwordHistory []bwapi.PasswordHistoryAPI,
	fido2Creds []bwapi.Fido2CredentialAPI,
) (*bwapi.CipherRequest, error) {
	enc := func(s string) (string, error) {
		if s == "" {
			return "", nil
		}
		return bwcrypto.EncryptSym([]byte(s), key)
	}

	nameEnc, err := bwcrypto.EncryptSym([]byte(strings.TrimSpace(item.Name)), key)
	if err != nil {
		return nil, err
	}

	req := &bwapi.CipherRequest{
		Type:            int(item.Type),
		Name:            nameEnc,
		Favorite:        item.Favorite,
		Reprompt:        int(item.Reprompt),
		PasswordHistory: passwordHistory,
	}
	if len(req.PasswordHistory) == 0 && len(item.PasswordHistory) > 0 {
		req.PasswordHistory, err = encryptProtoPasswordHistory(item.PasswordHistory, enc)
		if err != nil {
			return nil, err
		}
	}
	if folderID != "" {
		req.FolderID = &folderID
	}
	if item.OrganizationId != "" {
		org := item.OrganizationId
		req.OrganizationID = &org
	}
	if existingKey != "" {
		k := existingKey
		req.Key = &k
	}
	if item.Notes != "" {
		notesEnc, nerr := enc(item.Notes)
		if nerr != nil {
			return nil, nerr
		}
		req.Notes = &notesEnc
	}

	switch item.Type {
	case bitwardenv1.CipherType_CIPHER_TYPE_LOGIN:
		req.Login, err = encryptLoginAPI(item.Login, enc)
		if err == nil && req.Login != nil && len(fido2Creds) > 0 {
			req.Login.Fido2Credentials = fido2Creds
		}
	case bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE:
		req.SecureNote = &bwapi.SecureNoteAPI{Type: 0}
	case bitwardenv1.CipherType_CIPHER_TYPE_CARD:
		req.Card, err = encryptCardAPI(item.Card, enc)
	case bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY:
		req.Identity, err = encryptIdentityAPI(item.Identity, enc)
	case bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY:
		req.SSHKey, err = encryptSSHKeyAPI(item.SshKey, enc)
	case bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED:
		return nil, fmt.Errorf("%w: item type is required", ErrInvalidInput)
	default:
		return nil, fmt.Errorf("%w: unsupported item type %v", ErrInvalidInput, item.Type)
	}
	if err != nil {
		return nil, err
	}

	req.Fields, err = encryptCustomFields(item.Fields, enc)
	if err != nil {
		return nil, err
	}
	return req, nil
}

const maxPasswordHistoryEntries = 5

func buildUpdatedPasswordHistory(
	existing *bwapi.CipherResponse,
	item *bitwardenv1.ItemDetail,
	effKey *bwcrypto.SymKey,
	now time.Time,
) []bwapi.PasswordHistoryAPI {
	hist := slices.Clone(existing.PasswordHistory)
	if item.Login == nil || existing.Login == nil || existing.Login.Password == "" {
		return hist
	}
	oldPlain, err := bwcrypto.DecryptString(existing.Login.Password, effKey)
	if err != nil || oldPlain == "" || oldPlain == item.Login.Password {
		return hist
	}
	entry := bwapi.PasswordHistoryAPI{
		Password:     existing.Login.Password,
		LastUsedDate: now.UTC().Format(time.RFC3339),
	}
	out := make([]bwapi.PasswordHistoryAPI, 0, min(len(hist)+1, maxPasswordHistoryEntries))
	out = append(out, entry)
	out = append(out, hist...)
	if len(out) > maxPasswordHistoryEntries {
		out = out[:maxPasswordHistoryEntries]
	}
	return out
}

type plainAttachmentShare struct {
	id       string
	fileName string
	rawKey   []byte
}

func decryptCipherForReencrypt(
	c *bwapi.CipherResponse,
	baseKey *bwcrypto.SymKey,
) (*bitwardenv1.ItemDetail, []bwapi.PasswordHistoryAPI, []bwapi.Fido2CredentialAPI, []plainAttachmentShare, error) {
	detail, err := decryptCipherDetail(c, baseKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	effKey, cleanup, err := resolveCipherKey(c, baseKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer cleanup()

	var plainHist []bwapi.PasswordHistoryAPI
	for _, h := range c.PasswordHistory {
		pw, derr := bwcrypto.DecryptString(h.Password, effKey)
		if derr != nil {
			return nil, nil, nil, nil, derr
		}
		plainHist = append(plainHist, bwapi.PasswordHistoryAPI{
			Password:     pw,
			LastUsedDate: h.LastUsedDate,
		})
	}
	var plainFido2 []bwapi.Fido2CredentialAPI
	if c.Login != nil {
		plainFido2, err = decryptFido2CredsFull(c.Login.Fido2Credentials, effKey)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	plainAtts, err := decryptAttachmentsForShare(c.Attachments, effKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return detail, plainHist, plainFido2, plainAtts, nil
}

func decryptAttachmentsForShare(atts []bwapi.AttachmentAPI, effKey *bwcrypto.SymKey) ([]plainAttachmentShare, error) {
	if len(atts) == 0 {
		return nil, nil
	}
	out := make([]plainAttachmentShare, 0, len(atts))
	for i := range atts {
		a := &atts[i]
		if a.Key == "" {
			for j := range out {
				memsec.WipeBytes(out[j].rawKey)
			}
			return nil, fmt.Errorf("%w: attachment %q lacks a per-attachment key and cannot be shared", ErrInvalidInput, a.ID)
		}
		name, err := bwcrypto.DecryptString(a.FileName, effKey)
		if err != nil {
			for j := range out {
				memsec.WipeBytes(out[j].rawKey)
			}
			return nil, err
		}
		rawKey, err := bwcrypto.DecryptSym(a.Key, effKey)
		if err != nil {
			for j := range out {
				memsec.WipeBytes(out[j].rawKey)
			}
			return nil, err
		}
		out = append(out, plainAttachmentShare{
			id:       a.ID,
			fileName: name,
			rawKey:   rawKey,
		})
	}
	return out, nil
}

func encryptAttachmentsForShare(atts []plainAttachmentShare, orgKey *bwcrypto.SymKey) (map[string]bwapi.AttachmentShareEntry, error) {
	out := make(map[string]bwapi.AttachmentShareEntry, len(atts))
	for i := range atts {
		encName, err := bwcrypto.EncryptSym([]byte(atts[i].fileName), orgKey)
		if err != nil {
			return nil, err
		}
		encKey, err := bwcrypto.EncryptSym(atts[i].rawKey, orgKey)
		if err != nil {
			return nil, err
		}
		out[atts[i].id] = bwapi.AttachmentShareEntry{
			FileName: encName,
			Key:      encKey,
		}
	}
	return out, nil
}

func wipeReencryptSecrets(detail *bitwardenv1.ItemDetail, plainHist []bwapi.PasswordHistoryAPI, plainFido2 []bwapi.Fido2CredentialAPI, plainAtts []plainAttachmentShare) {
	clear(plainHist)
	clear(plainFido2)
	for i := range plainAtts {
		memsec.WipeBytes(plainAtts[i].rawKey)
	}
	if detail != nil && detail.Login != nil {
		detail.Login.Password = ""
		detail.Login.Totp = ""
	}
}

func encryptPasswordHistoryRaw(hist []bwapi.PasswordHistoryAPI, key *bwcrypto.SymKey) ([]bwapi.PasswordHistoryAPI, error) {
	if len(hist) == 0 {
		return nil, nil
	}
	out := make([]bwapi.PasswordHistoryAPI, 0, len(hist))
	for _, h := range hist {
		if h.Password == "" {
			continue
		}
		encPW, err := bwcrypto.EncryptSym([]byte(h.Password), key)
		if err != nil {
			return nil, err
		}
		out = append(out, bwapi.PasswordHistoryAPI{
			Password:     encPW,
			LastUsedDate: h.LastUsedDate,
		})
	}
	return out, nil
}

func encryptProtoPasswordHistory(hist []*bitwardenv1.PasswordHistoryEntry, enc func(string) (string, error)) ([]bwapi.PasswordHistoryAPI, error) {
	out := make([]bwapi.PasswordHistoryAPI, 0, len(hist))
	for _, h := range hist {
		if h == nil || h.Password == "" {
			continue
		}
		encPW, err := enc(h.Password)
		if err != nil {
			return nil, err
		}
		out = append(out, bwapi.PasswordHistoryAPI{
			Password:     encPW,
			LastUsedDate: h.LastUsedDate,
		})
	}
	return out, nil
}

func fido2FieldPairs(c *bwapi.Fido2CredentialAPI) []struct {
	val string
	dst *string
} {
	return []struct {
		val string
		dst *string
	}{
		{c.CredentialID, &c.CredentialID},
		{c.KeyType, &c.KeyType},
		{c.KeyAlgorithm, &c.KeyAlgorithm},
		{c.KeyCurve, &c.KeyCurve},
		{c.KeyValue, &c.KeyValue},
		{c.RPID, &c.RPID},
		{c.UserHandle, &c.UserHandle},
		{c.UserName, &c.UserName},
		{c.Counter, &c.Counter},
		{c.RPName, &c.RPName},
		{c.UserDisplayName, &c.UserDisplayName},
		{c.Discoverable, &c.Discoverable},
	}
}

func decryptFido2CredsFull(creds []bwapi.Fido2CredentialAPI, key *bwcrypto.SymKey) ([]bwapi.Fido2CredentialAPI, error) {
	if len(creds) == 0 {
		return nil, nil
	}
	out := make([]bwapi.Fido2CredentialAPI, 0, len(creds))
	for i := range creds {
		src := &creds[i]
		dec := bwapi.Fido2CredentialAPI{CreationDate: src.CreationDate}
		srcPairs := fido2FieldPairs(src)
		dstPairs := fido2FieldPairs(&dec)
		for j := range srcPairs {
			v, err := bwcrypto.DecryptString(srcPairs[j].val, key)
			if err != nil {
				return nil, err
			}
			*dstPairs[j].dst = v
		}
		out = append(out, dec)
	}
	return out, nil
}

func encryptFido2CredsFull(creds []bwapi.Fido2CredentialAPI, key *bwcrypto.SymKey) ([]bwapi.Fido2CredentialAPI, error) {
	if len(creds) == 0 {
		return nil, nil
	}
	out := make([]bwapi.Fido2CredentialAPI, 0, len(creds))
	for i := range creds {
		src := &creds[i]
		res := bwapi.Fido2CredentialAPI{CreationDate: src.CreationDate}
		srcPairs := fido2FieldPairs(src)
		dstPairs := fido2FieldPairs(&res)
		for i := range srcPairs {
			if srcPairs[i].val == "" {
				continue
			}
			v, err := bwcrypto.EncryptSym([]byte(srcPairs[i].val), key)
			if err != nil {
				return nil, err
			}
			*dstPairs[i].dst = v
		}
		out = append(out, res)
	}
	return out, nil
}

func encryptLoginAPI(login *bitwardenv1.LoginData, enc func(string) (string, error)) (*bwapi.LoginAPI, error) {
	l := &bwapi.LoginAPI{}
	if login == nil {
		return l, nil
	}
	var err error
	if l.Username, err = enc(login.Username); err != nil {
		return nil, err
	}
	if l.Password, err = enc(login.Password); err != nil {
		return nil, err
	}
	if l.Totp, err = enc(login.Totp); err != nil {
		return nil, err
	}
	for _, u := range login.Uris {
		if u == nil || u.Uri == "" {
			continue
		}
		uEnc, uerr := enc(u.Uri)
		if uerr != nil {
			return nil, uerr
		}
		var matchPtr *int
		if u.Match != 0 {
			m := int(u.Match)
			matchPtr = &m
		}
		l.Uris = append(l.Uris, bwapi.LoginURIAPI{URI: uEnc, Match: matchPtr})
	}
	return l, nil
}

func encryptCardAPI(card *bitwardenv1.CardData, enc func(string) (string, error)) (*bwapi.CardAPI, error) {
	c := &bwapi.CardAPI{}
	if card == nil {
		return c, nil
	}
	var err error
	if c.CardholderName, err = enc(card.CardholderName); err != nil {
		return nil, err
	}
	if c.Brand, err = enc(card.Brand); err != nil {
		return nil, err
	}
	if c.Number, err = enc(card.Number); err != nil {
		return nil, err
	}
	if c.ExpMonth, err = enc(card.ExpMonth); err != nil {
		return nil, err
	}
	if c.ExpYear, err = enc(card.ExpYear); err != nil {
		return nil, err
	}
	if c.Code, err = enc(card.Code); err != nil {
		return nil, err
	}
	return c, nil
}

func encryptIdentityAPI(ident *bitwardenv1.IdentityData, enc func(string) (string, error)) (*bwapi.IdentityAPI, error) {
	id := &bwapi.IdentityAPI{}
	if ident == nil {
		return id, nil
	}
	pairs := []struct {
		src string
		dst *string
	}{
		{ident.Title, &id.Title},
		{ident.FirstName, &id.FirstName},
		{ident.MiddleName, &id.MiddleName},
		{ident.LastName, &id.LastName},
		{ident.Username, &id.Username},
		{ident.Company, &id.Company},
		{ident.Email, &id.Email},
		{ident.Phone, &id.Phone},
		{ident.Address1, &id.Address1},
		{ident.Address2, &id.Address2},
		{ident.Address3, &id.Address3},
		{ident.City, &id.City},
		{ident.State, &id.State},
		{ident.PostalCode, &id.PostalCode},
		{ident.Country, &id.Country},
		{ident.Ssn, &id.SSN},
		{ident.PassportNumber, &id.PassportNumber},
		{ident.LicenseNumber, &id.LicenseNumber},
	}
	for _, p := range pairs {
		v, perr := enc(p.src)
		if perr != nil {
			return nil, perr
		}
		*p.dst = v
	}
	return id, nil
}

func encryptSSHKeyAPI(sshKey *bitwardenv1.SshKeyData, enc func(string) (string, error)) (*bwapi.SSHKeyAPI, error) {
	sk := &bwapi.SSHKeyAPI{}
	if sshKey == nil {
		return sk, nil
	}
	var err error
	if sk.PrivateKey, err = enc(sshKey.PrivateKey); err != nil {
		return nil, err
	}
	if sk.PublicKey, err = enc(sshKey.PublicKey); err != nil {
		return nil, err
	}
	if sk.KeyFingerprint, err = enc(sshKey.KeyFingerprint); err != nil {
		return nil, err
	}
	return sk, nil
}

func encryptCustomFields(fields []*bitwardenv1.CustomField, enc func(string) (string, error)) ([]bwapi.FieldAPI, error) {
	var out []bwapi.FieldAPI
	for _, f := range fields {
		if f == nil || strings.TrimSpace(f.Name) == "" {
			continue
		}
		fn, ferr := enc(f.Name)
		if ferr != nil {
			return nil, ferr
		}
		fv, verr := enc(f.Value)
		if verr != nil {
			return nil, verr
		}
		var linkedID *int
		if f.LinkedId != nil {
			lid := int(*f.LinkedId)
			linkedID = &lid
		}
		out = append(out, bwapi.FieldAPI{
			Name:     fn,
			Value:    fv,
			Type:     int(f.Type),
			LinkedID: linkedID,
		})
	}
	return out, nil
}
