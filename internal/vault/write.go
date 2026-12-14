package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/daemonkit/memsec"
)

func withAuthedAPI[T any](v *Vault, ctx context.Context, fn func(ctx context.Context, client *bwapi.Client, accessToken string) (T, error)) (T, error) {
	return withAuthedAPIOpts(v, ctx, true, fn)
}

func withAuthedAPIOpts[T any](v *Vault, ctx context.Context, resetIdle bool, fn func(ctx context.Context, client *bwapi.Client, accessToken string) (T, error)) (T, error) {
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

	created, err := withAuthedAPI(v, ctx, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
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
		item.Type = bitwardenv1.CipherType(existing.Type)
	}
	if item.OrganizationId == "" {
		item.OrganizationId = existing.OrganizationID
	}

	folderID, folderErr := v.resolveOptionalFolderID(item.FolderId, item.FolderName)
	if folderErr != nil {
		return nil, folderErr
	}

	req, err := v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) (*bwapi.CipherRequest, error) {
		effKey := baseKey
		if existing.Key != "" {
			ck, perr := perCipherKey(existing, baseKey)
			if perr != nil {
				return nil, fmt.Errorf("vault: decrypt existing per-cipher key: %w", perr)
			}
			if ck != nil {
				defer ck.Clear()
				effKey = ck
			}
		}
		return encryptCipherRequest(item, folderID, existing.Key, effKey)
	})
	if err != nil {
		return nil, err
	}

	updated, err := withAuthedAPI(v, ctx, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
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

	_, err = withAuthedAPI(v, ctx, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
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
	for _, c := range v.rawCiphers {
		if c.ID != existing.ID {
			filtered = append(filtered, c)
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

	created, err := withAuthedAPI(v, ctx, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.FolderResponse, error) {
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

	_, err = withAuthedAPI(v, ctx, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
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
		l := &bwapi.LoginAPI{}
		if item.Login != nil {
			if l.Username, err = enc(item.Login.Username); err != nil {
				return nil, err
			}
			if l.Password, err = enc(item.Login.Password); err != nil {
				return nil, err
			}
			if l.Totp, err = enc(item.Login.Totp); err != nil {
				return nil, err
			}
			for _, u := range item.Login.Uris {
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
		}
		req.Login = l

	case bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE:
		req.SecureNote = &bwapi.SecureNoteAPI{Type: 0}

	case bitwardenv1.CipherType_CIPHER_TYPE_CARD:
		c := &bwapi.CardAPI{}
		if item.Card != nil {
			if c.CardholderName, err = enc(item.Card.CardholderName); err != nil {
				return nil, err
			}
			if c.Brand, err = enc(item.Card.Brand); err != nil {
				return nil, err
			}
			if c.Number, err = enc(item.Card.Number); err != nil {
				return nil, err
			}
			if c.ExpMonth, err = enc(item.Card.ExpMonth); err != nil {
				return nil, err
			}
			if c.ExpYear, err = enc(item.Card.ExpYear); err != nil {
				return nil, err
			}
			if c.Code, err = enc(item.Card.Code); err != nil {
				return nil, err
			}
		}
		req.Card = c

	case bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY:
		id := &bwapi.IdentityAPI{}
		if item.Identity != nil {
			pairs := []struct {
				src string
				dst *string
			}{
				{item.Identity.Title, &id.Title},
				{item.Identity.FirstName, &id.FirstName},
				{item.Identity.MiddleName, &id.MiddleName},
				{item.Identity.LastName, &id.LastName},
				{item.Identity.Username, &id.Username},
				{item.Identity.Company, &id.Company},
				{item.Identity.Email, &id.Email},
				{item.Identity.Phone, &id.Phone},
				{item.Identity.Address1, &id.Address1},
				{item.Identity.Address2, &id.Address2},
				{item.Identity.Address3, &id.Address3},
				{item.Identity.City, &id.City},
				{item.Identity.State, &id.State},
				{item.Identity.PostalCode, &id.PostalCode},
				{item.Identity.Country, &id.Country},
				{item.Identity.Ssn, &id.SSN},
				{item.Identity.PassportNumber, &id.PassportNumber},
				{item.Identity.LicenseNumber, &id.LicenseNumber},
			}
			for _, p := range pairs {
				v, perr := enc(p.src)
				if perr != nil {
					return nil, perr
				}
				*p.dst = v
			}
		}
		req.Identity = id

	case bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY:
		sk := &bwapi.SSHKeyAPI{}
		if item.SshKey != nil {
			if sk.PrivateKey, err = enc(item.SshKey.PrivateKey); err != nil {
				return nil, err
			}
			if sk.PublicKey, err = enc(item.SshKey.PublicKey); err != nil {
				return nil, err
			}
			if sk.KeyFingerprint, err = enc(item.SshKey.KeyFingerprint); err != nil {
				return nil, err
			}
		}
		req.SshKey = sk
	}

	for _, f := range item.Fields {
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
		req.Fields = append(req.Fields, bwapi.FieldAPI{
			Name:  fn,
			Value: fv,
			Type:  int(f.Type),
		})
	}

	return req, nil
}
