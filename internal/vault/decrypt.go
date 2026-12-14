package vault

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/daemonkit/memsec"
)

// ListFolders returns all decrypted vault folders.
func (v *Vault) ListFolders() ([]*bitwardenv1.Folder, error) {
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	rawFolders := append([]bwapi.FolderResponse(nil), v.rawFolders...)
	userSec := v.userSymKey
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	return userSec.OpenDo(func(plain []byte) ([]*bitwardenv1.Folder, error) {
		sym, err := bwcrypto.ParseSymKey(plain)
		if err != nil {
			return nil, err
		}
		defer sym.Clear()

		out := make([]*bitwardenv1.Folder, 0, len(rawFolders))
		for _, f := range rawFolders {
			name, derr := bwcrypto.DecryptString(f.Name, sym)
			if derr != nil {
				return nil, fmt.Errorf("vault: decrypt folder %s: %w", f.ID, derr)
			}
			out = append(out, &bitwardenv1.Folder{
				Id:   f.ID,
				Name: name,
			})
		}
		return out, nil
	})
}

// ListItemsFilter restricts items returned by ListItems.
type ListItemsFilter struct {
	FolderQuery  string
	Type         bitwardenv1.CipherType
	FavoriteOnly bool
	Search       string
}

// ListItems decrypts summary metadata (never passwords/secrets) for matching items.
func (v *Vault) ListItems(filter ListItemsFilter) ([]*bitwardenv1.ItemSummary, error) {
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	rawCiphers := append([]bwapi.CipherResponse(nil), v.rawCiphers...)
	rawFolders := append([]bwapi.FolderResponse(nil), v.rawFolders...)
	userSec := v.userSymKey
	orgSecs := make(map[string]*memsec.Secret, len(v.orgKeys))
	for k, s := range v.orgKeys {
		orgSecs[k] = s
	}
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	return userSec.OpenDo(func(userPlain []byte) ([]*bitwardenv1.ItemSummary, error) {
		userSym, err := bwcrypto.ParseSymKey(userPlain)
		if err != nil {
			return nil, err
		}
		defer userSym.Clear()

		folderNames := make(map[string]string, len(rawFolders))
		for _, f := range rawFolders {
			if fname, derr := bwcrypto.DecryptString(f.Name, userSym); derr == nil {
				folderNames[f.ID] = fname
			}
		}

		// Resolve folder name -> folder ID if FolderQuery is provided.
		targetFolderID := strings.TrimSpace(filter.FolderQuery)
		if targetFolderID != "" {
			for id, fname := range folderNames {
				if id == targetFolderID {
					break
				}
				if strings.EqualFold(fname, targetFolderID) {
					targetFolderID = id
					break
				}
			}
		}

		// Cache opened org symmetric keys for this batch call only.
		orgSyms := make(map[string]*bwcrypto.SymKey)
		defer func() {
			for _, k := range orgSyms {
				k.Clear()
			}
		}()

		search := strings.ToLower(strings.TrimSpace(filter.Search))
		out := make([]*bitwardenv1.ItemSummary, 0, len(rawCiphers))

		for _, c := range rawCiphers {
			if filter.FavoriteOnly && !c.Favorite {
				continue
			}
			if targetFolderID != "" && c.FolderID != targetFolderID {
				continue
			}
			ct := bitwardenv1.CipherType(c.Type)
			if filter.Type != bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED && ct != filter.Type {
				continue
			}

			key, kerr := resolveBatchCipherKey(c, userSym, orgSecs, orgSyms)
			if kerr != nil {
				continue
			}
			cKey, perr := perCipherKey(c, key)
			if perr != nil {
				continue
			}
			effKey := key
			if cKey != nil {
				effKey = cKey
			}

			name, _ := bwcrypto.DecryptString(c.Name, effKey)
			var username string
			var uris []string
			var hasTOTP bool
			if c.Login != nil {
				username, _ = bwcrypto.DecryptString(c.Login.Username, effKey)
				hasTOTP = c.Login.Totp != ""
				for _, u := range c.Login.Uris {
					if decURI, uerr := bwcrypto.DecryptString(u.URI, effKey); uerr == nil && decURI != "" {
						uris = append(uris, decURI)
					}
				}
			}
			if cKey != nil {
				cKey.Clear()
			}

			if search != "" && !matchesSearch(name, username, uris, search) {
				continue
			}

			out = append(out, &bitwardenv1.ItemSummary{
				Id:             c.ID,
				Name:           name,
				Type:           ct,
				FolderId:       c.FolderID,
				FolderName:     folderNames[c.FolderID],
				Username:       username,
				Uris:           uris,
				Favorite:       c.Favorite,
				HasTotp:        hasTOTP,
				OrganizationId: c.OrganizationID,
				RevisionDate:   c.RevisionDate,
			})
		}
		return out, nil
	})
}

// GetItem resolves a cipher by ID or unique name and decrypts its full details.
func (v *Vault) GetItem(query string) (*bitwardenv1.ItemDetail, error) {
	raw, err := v.findCipher(query)
	if err != nil {
		return nil, err
	}
	detail, err := v.WithSymKey(raw.OrganizationID, func(baseKey *bwcrypto.SymKey) (*bitwardenv1.ItemDetail, error) {
		return decryptCipherDetail(raw, baseKey)
	})
	if err != nil {
		return nil, err
	}
	if detail.FolderId != "" {
		detail.FolderName = v.lookupFolderName(detail.FolderId)
	}
	return detail, nil
}

func (v *Vault) lookupFolderName(folderID string) string {
	v.mu.RLock()
	if v.userSymKey == nil || v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		v.mu.RUnlock()
		return ""
	}
	userSec := v.userSymKey
	var encName string
	for _, f := range v.rawFolders {
		if f.ID == folderID {
			encName = f.Name
			break
		}
	}
	v.mu.RUnlock()
	if encName == "" {
		return ""
	}
	name, err := userSec.OpenDo(func(plain []byte) (string, error) {
		sym, err := bwcrypto.ParseSymKey(plain)
		if err != nil {
			return "", err
		}
		defer sym.Clear()
		return bwcrypto.DecryptString(encName, sym)
	})
	if err != nil {
		return ""
	}
	return name
}

// FieldValue holds a resolved item field (and TOTP timing metadata if applicable).
type FieldValue struct {
	Value                string
	TOTPPeriod           int32
	TOTPRemainingSeconds int32
}

// GetItemField decrypts a single field (such as password, username, totp, uri,
// uri.1, card.number, identity.email, ssh.public_key, notes, or fields.<name>)
// from the matching item.
func (v *Vault) GetItemField(query, field string) (*FieldValue, error) {
	detail, err := v.GetItem(query)
	if err != nil {
		return nil, err
	}
	return extractItemField(detail, field, v.now())
}

func extractItemField(detail *bitwardenv1.ItemDetail, field string, now time.Time) (*FieldValue, error) {
	rawField := strings.TrimSpace(field)
	if rawField == "" {
		return nil, ErrFieldNotFound
	}
	key := strings.ToLower(rawField)

	if name, ok := cutPrefixCaseInsensitive(rawField, "fields."); ok {
		if val, found := lookupCustomField(detail.Fields, name); found {
			return &FieldValue{Value: val}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, field)
	}
	if name, ok := cutPrefixCaseInsensitive(rawField, "field."); ok {
		if val, found := lookupCustomField(detail.Fields, name); found {
			return &FieldValue{Value: val}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, field)
	}

	if sub, ok := strings.CutPrefix(key, "login."); ok {
		return extractLoginField(detail.Login, sub, field, now)
	}
	if sub, ok := strings.CutPrefix(key, "card."); ok {
		if val := lookupCardField(detail.Card, sub); val != "" {
			return &FieldValue{Value: val}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, field)
	}
	if sub, ok := strings.CutPrefix(key, "identity."); ok {
		if val := lookupIdentityField(detail.Identity, sub); val != "" {
			return &FieldValue{Value: val}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, field)
	}
	if sub, ok := strings.CutPrefix(key, "ssh."); ok {
		if val := lookupSSHKeyField(detail.SshKey, sub); val != "" {
			return &FieldValue{Value: val}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, field)
	}

	if idxStr, ok := strings.CutPrefix(key, "uri."); ok {
		return extractIndexedURI(detail.Login, idxStr, field)
	}
	if idxStr, ok := strings.CutPrefix(key, "uris."); ok {
		return extractIndexedURI(detail.Login, idxStr, field)
	}

	// Special TOTP handling: bare "totp" returns ErrNoTOTP unless login TOTP or a custom "totp" field exists.
	if key == "totp" {
		if detail.Login != nil && detail.Login.Totp != "" {
			return generateTOTPField(detail.Login.Totp, now)
		}
		if val, found := lookupCustomField(detail.Fields, rawField); found && strings.TrimSpace(val) != "" {
			if fv, err := generateTOTPField(val, now); err == nil {
				return fv, nil
			}
			return &FieldValue{Value: val}, nil
		}
		return nil, ErrNoTOTP
	}

	if val, ok := lookupUnprefixedField(detail, key); ok {
		return &FieldValue{Value: val}, nil
	}

	if !strings.Contains(key, ".") {
		if val, found := lookupCustomField(detail.Fields, rawField); found {
			return &FieldValue{Value: val}, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, field)
}

func extractLoginField(login *bitwardenv1.LoginData, sub, orig string, now time.Time) (*FieldValue, error) {
	if sub == "totp" {
		if login == nil || login.Totp == "" {
			return nil, ErrNoTOTP
		}
		return generateTOTPField(login.Totp, now)
	}
	if idxStr, ok := strings.CutPrefix(sub, "uri."); ok {
		return extractIndexedURI(login, idxStr, orig)
	}
	if idxStr, ok := strings.CutPrefix(sub, "uris."); ok {
		return extractIndexedURI(login, idxStr, orig)
	}
	if login == nil {
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, orig)
	}
	switch sub {
	case "password":
		if login.Password != "" {
			return &FieldValue{Value: login.Password}, nil
		}
	case "username":
		if login.Username != "" {
			return &FieldValue{Value: login.Username}, nil
		}
	case "totp_secret":
		if login.Totp != "" {
			return &FieldValue{Value: login.Totp}, nil
		}
	case "uri":
		if len(login.Uris) > 0 && login.Uris[0].Uri != "" {
			return &FieldValue{Value: login.Uris[0].Uri}, nil
		}
	case "uris":
		if joined := joinLoginURIs(login.Uris); joined != "" {
			return &FieldValue{Value: joined}, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, orig)
}

func extractIndexedURI(login *bitwardenv1.LoginData, idxStr, orig string) (*FieldValue, error) {
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 || login == nil || idx >= len(login.Uris) || login.Uris[idx].Uri == "" {
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, orig)
	}
	return &FieldValue{Value: login.Uris[idx].Uri}, nil
}

func lookupUnprefixedField(detail *bitwardenv1.ItemDetail, key string) (string, bool) {
	switch key {
	case "id":
		return detail.Id, detail.Id != ""
	case "name":
		return detail.Name, detail.Name != ""
	case "type":
		t := detailCipherTypeString(detail.Type)
		return t, t != ""
	case "folder_id":
		return detail.FolderId, detail.FolderId != ""
	case "folder", "folder_name":
		return detail.FolderName, detail.FolderName != ""
	case "organization_id":
		return detail.OrganizationId, detail.OrganizationId != ""
	case "revision_date":
		return detail.RevisionDate, detail.RevisionDate != ""
	case "notes":
		return detail.Notes, detail.Notes != ""
	case "password":
		if detail.Login != nil && detail.Login.Password != "" {
			return detail.Login.Password, true
		}
		return "", false
	case "username":
		if detail.Login != nil && detail.Login.Username != "" {
			return detail.Login.Username, true
		}
		if detail.Identity != nil && detail.Identity.Username != "" {
			return detail.Identity.Username, true
		}
		return "", false
	case "totp_secret":
		if detail.Login != nil && detail.Login.Totp != "" {
			return detail.Login.Totp, true
		}
		return "", false
	case "uri":
		if detail.Login != nil && len(detail.Login.Uris) > 0 && detail.Login.Uris[0].Uri != "" {
			return detail.Login.Uris[0].Uri, true
		}
		return "", false
	case "uris":
		if detail.Login != nil {
			joined := joinLoginURIs(detail.Login.Uris)
			return joined, joined != ""
		}
		return "", false
	}

	if v := lookupCardField(detail.Card, key); v != "" {
		return v, true
	}
	if v := lookupIdentityField(detail.Identity, key); v != "" {
		return v, true
	}
	if v := lookupSSHKeyField(detail.SshKey, key); v != "" {
		return v, true
	}
	return "", false
}

func lookupCardField(card *bitwardenv1.CardData, key string) string {
	if card == nil {
		return ""
	}
	switch key {
	case "cardholder_name", "cardholder":
		return card.CardholderName
	case "brand":
		return card.Brand
	case "number", "card_number":
		return card.Number
	case "exp_month":
		return card.ExpMonth
	case "exp_year":
		return card.ExpYear
	case "code", "cvv":
		return card.Code
	default:
		return ""
	}
}

func lookupIdentityField(id *bitwardenv1.IdentityData, key string) string {
	if id == nil {
		return ""
	}
	switch key {
	case "title":
		return id.Title
	case "first_name":
		return id.FirstName
	case "middle_name":
		return id.MiddleName
	case "last_name":
		return id.LastName
	case "username":
		return id.Username
	case "company":
		return id.Company
	case "email":
		return id.Email
	case "phone":
		return id.Phone
	case "address1":
		return id.Address1
	case "address2":
		return id.Address2
	case "address3":
		return id.Address3
	case "city":
		return id.City
	case "state":
		return id.State
	case "postal_code":
		return id.PostalCode
	case "country":
		return id.Country
	case "ssn":
		return id.Ssn
	case "passport_number":
		return id.PassportNumber
	case "license_number":
		return id.LicenseNumber
	default:
		return ""
	}
}

func lookupSSHKeyField(sk *bitwardenv1.SshKeyData, key string) string {
	if sk == nil {
		return ""
	}
	switch key {
	case "private_key":
		return sk.PrivateKey
	case "public_key":
		return sk.PublicKey
	case "fingerprint", "key_fingerprint":
		return sk.KeyFingerprint
	default:
		return ""
	}
}

func generateTOTPField(seed string, now time.Time) (*FieldValue, error) {
	code, period, rem, err := bwcrypto.GenerateTOTP(seed, now)
	if err != nil {
		return nil, err
	}
	return &FieldValue{
		Value:                code,
		TOTPPeriod:           int32(period),
		TOTPRemainingSeconds: int32(rem),
	}, nil
}

func joinLoginURIs(uris []*bitwardenv1.LoginUri) string {
	if len(uris) == 0 {
		return ""
	}
	parts := make([]string, 0, len(uris))
	for _, u := range uris {
		if u != nil && u.Uri != "" {
			parts = append(parts, u.Uri)
		}
	}
	return strings.Join(parts, "\n")
}

func lookupCustomField(fields []*bitwardenv1.CustomField, name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	for _, f := range fields {
		if strings.EqualFold(f.Name, trimmed) {
			return f.Value, true
		}
	}
	return "", false
}

func cutPrefixCaseInsensitive(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

func detailCipherTypeString(t bitwardenv1.CipherType) string {
	switch t {
	case bitwardenv1.CipherType_CIPHER_TYPE_LOGIN:
		return "login"
	case bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE:
		return "note"
	case bitwardenv1.CipherType_CIPHER_TYPE_CARD:
		return "card"
	case bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY:
		return "identity"
	case bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY:
		return "ssh"
	default:
		return ""
	}
}

func (v *Vault) findCipher(query string) (bwapi.CipherResponse, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return bwapi.CipherResponse{}, ErrItemNotFound
	}

	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return bwapi.CipherResponse{}, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return bwapi.CipherResponse{}, ErrLocked
	}
	rawCiphers := append([]bwapi.CipherResponse(nil), v.rawCiphers...)
	userSec := v.userSymKey
	orgSecs := make(map[string]*memsec.Secret, len(v.orgKeys))
	for k, s := range v.orgKeys {
		orgSecs[k] = s
	}
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	for _, c := range rawCiphers {
		if c.ID == q {
			return c, nil
		}
	}

	type matchRes struct {
		cipher bwapi.CipherResponse
		err    error
	}
	res, err := userSec.OpenDo(func(userPlain []byte) (matchRes, error) {
		userSym, err := bwcrypto.ParseSymKey(userPlain)
		if err != nil {
			return matchRes{}, err
		}
		defer userSym.Clear()

		orgSyms := make(map[string]*bwcrypto.SymKey)
		defer func() {
			for _, k := range orgSyms {
				k.Clear()
			}
		}()

		var exactMatches []bwapi.CipherResponse
		var ciMatches []bwapi.CipherResponse
		for _, c := range rawCiphers {
			key, kerr := resolveBatchCipherKey(c, userSym, orgSecs, orgSyms)
			if kerr != nil {
				continue
			}
			cKey, perr := perCipherKey(c, key)
			if perr != nil {
				continue
			}
			effKey := key
			if cKey != nil {
				effKey = cKey
			}
			name, nerr := bwcrypto.DecryptString(c.Name, effKey)
			if cKey != nil {
				cKey.Clear()
			}
			if nerr != nil {
				continue
			}
			if name == q {
				exactMatches = append(exactMatches, c)
			} else if strings.EqualFold(name, q) {
				ciMatches = append(ciMatches, c)
			}
		}
		switch {
		case len(exactMatches) == 1:
			return matchRes{cipher: exactMatches[0]}, nil
		case len(exactMatches) > 1:
			return matchRes{err: fmt.Errorf("%w: %d items named %q (specify item ID)", ErrAmbiguousItem, len(exactMatches), q)}, nil
		case len(ciMatches) == 1:
			return matchRes{cipher: ciMatches[0]}, nil
		case len(ciMatches) > 1:
			return matchRes{err: fmt.Errorf("%w: %d items match %q (specify item ID)", ErrAmbiguousItem, len(ciMatches), q)}, nil
		default:
			return matchRes{err: ErrItemNotFound}, nil
		}
	})
	if err != nil {
		return bwapi.CipherResponse{}, err
	}
	if res.err != nil {
		return bwapi.CipherResponse{}, res.err
	}
	return res.cipher, nil
}

func resolveBatchCipherKey(
	c bwapi.CipherResponse,
	userSym *bwcrypto.SymKey,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) (*bwcrypto.SymKey, error) {
	if c.OrganizationID == "" {
		return userSym, nil
	}
	if k, ok := orgSyms[c.OrganizationID]; ok {
		return k, nil
	}
	sec, ok := orgSecs[c.OrganizationID]
	if !ok || sec == nil {
		return nil, fmt.Errorf("missing key for organization %s", c.OrganizationID)
	}
	sym, err := sec.OpenDo(func(plain []byte) (*bwcrypto.SymKey, error) {
		return bwcrypto.ParseSymKey(plain)
	})
	if err != nil {
		return nil, err
	}
	orgSyms[c.OrganizationID] = sym
	return sym, nil
}

func perCipherKey(c bwapi.CipherResponse, baseKey *bwcrypto.SymKey) (*bwcrypto.SymKey, error) {
	if c.Key == "" {
		return nil, nil
	}
	rawKey, err := bwcrypto.DecryptSym(c.Key, baseKey)
	if err != nil {
		return nil, err
	}
	defer memsec.WipeBytes(rawKey)
	return bwcrypto.ParseSymKey(rawKey)
}

func decryptCipherDetail(c bwapi.CipherResponse, baseKey *bwcrypto.SymKey) (*bitwardenv1.ItemDetail, error) {
	key := baseKey
	cKey, err := perCipherKey(c, baseKey)
	if err != nil {
		return nil, fmt.Errorf("vault: decrypt per-cipher key: %w", err)
	}
	if cKey != nil {
		defer cKey.Clear()
		key = cKey
	}

	name, err := bwcrypto.DecryptString(c.Name, key)
	if err != nil {
		return nil, err
	}
	notes, err := bwcrypto.DecryptString(c.Notes, key)
	if err != nil {
		return nil, err
	}

	detail := &bitwardenv1.ItemDetail{
		Id:             c.ID,
		Name:           name,
		Type:           bitwardenv1.CipherType(c.Type),
		FolderId:       c.FolderID,
		OrganizationId: c.OrganizationID,
		Favorite:       c.Favorite,
		Notes:          notes,
		RevisionDate:   c.RevisionDate,
	}

	if c.Login != nil {
		username, err := bwcrypto.DecryptString(c.Login.Username, key)
		if err != nil {
			return nil, err
		}
		password, err := bwcrypto.DecryptString(c.Login.Password, key)
		if err != nil {
			return nil, err
		}
		totp, err := bwcrypto.DecryptString(c.Login.Totp, key)
		if err != nil {
			return nil, err
		}
		uris := make([]*bitwardenv1.LoginUri, 0, len(c.Login.Uris))
		for _, u := range c.Login.Uris {
			decURI, err := bwcrypto.DecryptString(u.URI, key)
			if err != nil {
				return nil, err
			}
			var m int32
			if u.Match != nil {
				m = int32(*u.Match)
			}
			uris = append(uris, &bitwardenv1.LoginUri{
				Uri:   decURI,
				Match: m,
			})
		}
		detail.Login = &bitwardenv1.LoginData{
			Username: username,
			Password: password,
			Totp:     totp,
			Uris:     uris,
		}
	}

	if c.Card != nil {
		card := &bitwardenv1.CardData{}
		var derr error
		if card.CardholderName, derr = bwcrypto.DecryptString(c.Card.CardholderName, key); derr != nil {
			return nil, derr
		}
		if card.Brand, derr = bwcrypto.DecryptString(c.Card.Brand, key); derr != nil {
			return nil, derr
		}
		if card.Number, derr = bwcrypto.DecryptString(c.Card.Number, key); derr != nil {
			return nil, derr
		}
		if card.ExpMonth, derr = bwcrypto.DecryptString(c.Card.ExpMonth, key); derr != nil {
			return nil, derr
		}
		if card.ExpYear, derr = bwcrypto.DecryptString(c.Card.ExpYear, key); derr != nil {
			return nil, derr
		}
		if card.Code, derr = bwcrypto.DecryptString(c.Card.Code, key); derr != nil {
			return nil, derr
		}
		detail.Card = card
	}

	if c.Identity != nil {
		id := &bitwardenv1.IdentityData{}
		pairs := []struct {
			src string
			dst *string
		}{
			{c.Identity.Title, &id.Title},
			{c.Identity.FirstName, &id.FirstName},
			{c.Identity.MiddleName, &id.MiddleName},
			{c.Identity.LastName, &id.LastName},
			{c.Identity.Username, &id.Username},
			{c.Identity.Company, &id.Company},
			{c.Identity.Email, &id.Email},
			{c.Identity.Phone, &id.Phone},
			{c.Identity.Address1, &id.Address1},
			{c.Identity.Address2, &id.Address2},
			{c.Identity.Address3, &id.Address3},
			{c.Identity.City, &id.City},
			{c.Identity.State, &id.State},
			{c.Identity.PostalCode, &id.PostalCode},
			{c.Identity.Country, &id.Country},
			{c.Identity.SSN, &id.Ssn},
			{c.Identity.PassportNumber, &id.PassportNumber},
			{c.Identity.LicenseNumber, &id.LicenseNumber},
		}
		for _, p := range pairs {
			val, derr := bwcrypto.DecryptString(p.src, key)
			if derr != nil {
				return nil, derr
			}
			*p.dst = val
		}
		detail.Identity = id
	}

	if c.SshKey != nil {
		sk := &bitwardenv1.SshKeyData{}
		var derr error
		if sk.PrivateKey, derr = bwcrypto.DecryptString(c.SshKey.PrivateKey, key); derr != nil {
			return nil, derr
		}
		if sk.PublicKey, derr = bwcrypto.DecryptString(c.SshKey.PublicKey, key); derr != nil {
			return nil, derr
		}
		if sk.KeyFingerprint, derr = bwcrypto.DecryptString(c.SshKey.KeyFingerprint, key); derr != nil {
			return nil, derr
		}
		detail.SshKey = sk
	}

	for _, f := range c.Fields {
		fn, derr := bwcrypto.DecryptString(f.Name, key)
		if derr != nil {
			return nil, derr
		}
		fv, derr := bwcrypto.DecryptString(f.Value, key)
		if derr != nil {
			return nil, derr
		}
		detail.Fields = append(detail.Fields, &bitwardenv1.CustomField{
			Name:  fn,
			Value: fv,
			Type:  int32(f.Type),
		})
	}

	return detail, nil
}

func matchesSearch(name, username string, uris []string, search string) bool {
	if strings.Contains(strings.ToLower(name), search) || strings.Contains(strings.ToLower(username), search) {
		return true
	}
	for _, u := range uris {
		if strings.Contains(strings.ToLower(u), search) {
			return true
		}
	}
	return false
}
