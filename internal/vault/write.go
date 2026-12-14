package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/smartcard-go/daemonkit/memsec"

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

	req, err := v.WithSymKey(item.OrganizationId, func(baseKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		return encryptCipherRequest(item, folderID, "", baseKey)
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

	if item.Type == bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED {
		item.Type = bitwardenv1.CipherType(clampInt32(existing.Type))
	}
	if item.OrganizationId == "" {
		item.OrganizationId = existing.OrganizationID
	}

	folderID, folderErr := v.resolveOptionalFolderID(item.FolderId, item.FolderName)
	if folderErr != nil {
		return nil, folderErr
	}

	req, err := v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		effKey, cleanup, perr := resolveCipherKey(&existing, baseKey)
		if perr != nil {
			return nil, fmt.Errorf("vault: decrypt existing per-cipher key: %w", perr)
		}
		defer cleanup()
		return encryptCipherRequest(item, folderID, existing.Key, effKey)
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

	v.mu.Lock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	replaced := false
	for i := range v.rawCiphers {
		if v.rawCiphers[i].ID == existing.ID {
			v.rawCiphers[i] = *updated
			replaced = true
			break
		}
	}
	if !replaced {
		v.rawCiphers = append(v.rawCiphers, *updated)
	}
	v.resetIdleTimerLocked()
	v.mu.Unlock()
	memsec.PurgeSecretHeap()

	return v.GetItem(updated.ID)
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

func encryptCipherRequest(item *bitwardenv1.ItemDetail, folderID, existingKey string, key *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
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
		Type:     int(item.Type),
		Name:     nameEnc,
		Favorite: item.Favorite,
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
		out = append(out, bwapi.FieldAPI{
			Name:  fn,
			Value: fv,
			Type:  int(f.Type),
		})
	}
	return out, nil
}
