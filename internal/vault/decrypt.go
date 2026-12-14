package vault

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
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
	FolderQuery     string
	OrgQuery        string
	CollectionQuery string
	Type            bitwardenv1.CipherType
	FavoriteOnly    bool
	Search          string
}

// ListItems decrypts summary metadata (never passwords/secrets) for matching items.
func (v *Vault) ListItems(filter ListItemsFilter) ([]*bitwardenv1.ItemSummary, error) {
	return v.listCiphers(filter, false)
}

func (v *Vault) listCiphers(filter ListItemsFilter, trashed bool) ([]*bitwardenv1.ItemSummary, error) {
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	src := v.rawCiphers
	if trashed {
		src = v.rawTrashedCiphers
	}
	rawCiphers := append([]bwapi.CipherResponse(nil), src...)
	rawFolders := append([]bwapi.FolderResponse(nil), v.rawFolders...)
	rawOrgs := append([]bwapi.ProfileOrganization(nil), v.rawOrgs...)
	rawCols := append([]bwapi.CollectionResponse(nil), v.rawCollections...)
	userSec := v.userSymKey
	orgSecs := make(map[string]*memsec.Secret, len(v.orgKeys))
	maps.Copy(orgSecs, v.orgKeys)
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	return userSec.OpenDo(func(userPlain []byte) ([]*bitwardenv1.ItemSummary, error) {
		userSym, err := bwcrypto.ParseSymKey(userPlain)
		if err != nil {
			return nil, err
		}
		defer userSym.Clear()

		folderNames := decryptFolderNames(rawFolders, userSym)
		targetFolderID := resolveFilterFolderID(filter.FolderQuery, folderNames)
		orgNames := buildOrgNameMap(rawOrgs)
		targetOrgID := resolveFilterOrgID(filter.OrgQuery, rawOrgs)

		// Cache opened org symmetric keys for this batch call only.
		orgSyms := make(map[string]*bwcrypto.SymKey)
		defer func() {
			for _, k := range orgSyms {
				k.Clear()
			}
		}()

		colNames := decryptCollectionNameMap(rawCols, orgSecs, orgSyms)
		targetColID := resolveFilterCollectionID(filter.CollectionQuery, targetOrgID, rawCols, orgSecs, orgSyms)

		search := strings.ToLower(strings.TrimSpace(filter.Search))
		out := make([]*bitwardenv1.ItemSummary, 0, len(rawCiphers))
		for i := range rawCiphers {
			if summary, ok := buildFilteredSummary(
				&rawCiphers[i],
				filter,
				targetFolderID,
				targetOrgID,
				targetColID,
				search,
				folderNames,
				orgNames,
				colNames,
				userSym,
				orgSecs,
				orgSyms,
			); ok {
				out = append(out, summary)
			}
		}
		return out, nil
	})
}

func decryptFolderNames(rawFolders []bwapi.FolderResponse, userSym *bwcrypto.SymKey) map[string]string {
	folderNames := make(map[string]string, len(rawFolders))
	for _, f := range rawFolders {
		if fname, derr := bwcrypto.DecryptString(f.Name, userSym); derr == nil {
			folderNames[f.ID] = fname
		}
	}
	return folderNames
}

func resolveFilterFolderID(folderQuery string, folderNames map[string]string) string {
	q := strings.TrimSpace(folderQuery)
	if q == "" {
		return ""
	}
	for id, fname := range folderNames {
		if id == q || strings.EqualFold(fname, q) {
			return id
		}
	}
	return q
}

func buildFilteredSummary(
	c *bwapi.CipherResponse,
	filter ListItemsFilter,
	targetFolderID, targetOrgID, targetColID, search string,
	folderNames, orgNames, colNames map[string]string,
	userSym *bwcrypto.SymKey,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) (*bitwardenv1.ItemSummary, bool) {
	if !matchesSummaryPreFilter(c, filter, targetFolderID, targetOrgID, targetColID) {
		return nil, false
	}

	key, kerr := resolveBatchCipherKey(c, userSym, orgSecs, orgSyms)
	if kerr != nil {
		return nil, false
	}
	effKey, cleanup, perr := resolveCipherKey(c, key)
	if perr != nil {
		return nil, false
	}
	defer cleanup()

	name, _ := bwcrypto.DecryptString(c.Name, effKey)
	username, uris, hasTOTP := decryptLoginSummary(c.Login, effKey)
	if search != "" && !matchesSearch(name, username, uris, search) {
		return nil, false
	}
	return &bitwardenv1.ItemSummary{
		Id:               c.ID,
		Name:             name,
		Type:             bitwardenv1.CipherType(clampInt32(c.Type)),
		FolderId:         c.FolderID,
		FolderName:       folderNames[c.FolderID],
		Username:         username,
		Uris:             uris,
		Favorite:         c.Favorite,
		HasTotp:          hasTOTP,
		OrganizationId:   c.OrganizationID,
		OrganizationName: orgNames[c.OrganizationID],
		CollectionIds:    slices.Clone(c.CollectionIDs),
		CollectionNames:  mapCollectionNames(c.CollectionIDs, colNames),
		RevisionDate:     c.RevisionDate,
		DeletedDate:      c.DeletedDate,
	}, true
}

func matchesSummaryPreFilter(c *bwapi.CipherResponse, filter ListItemsFilter, targetFolderID, targetOrgID, targetColID string) bool {
	if filter.FavoriteOnly && !c.Favorite {
		return false
	}
	if targetFolderID != "" && c.FolderID != targetFolderID {
		return false
	}
	if targetOrgID != "" && c.OrganizationID != targetOrgID {
		return false
	}
	if targetColID != "" && !slices.Contains(c.CollectionIDs, targetColID) {
		return false
	}
	ct := bitwardenv1.CipherType(clampInt32(c.Type))
	return filter.Type == bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED || ct == filter.Type
}

func decryptLoginSummary(login *bwapi.LoginAPI, effKey *bwcrypto.SymKey) (username string, uris []string, hasTOTP bool) {
	if login == nil {
		return "", nil, false
	}
	username, _ = bwcrypto.DecryptString(login.Username, effKey)
	hasTOTP = login.Totp != ""
	for _, u := range login.Uris {
		if decURI, uerr := bwcrypto.DecryptString(u.URI, effKey); uerr == nil && decURI != "" {
			uris = append(uris, decURI)
		}
	}
	return username, uris, hasTOTP
}

// GetItem resolves a cipher by ID or unique name and decrypts its full details.
func (v *Vault) GetItem(query string) (*bitwardenv1.ItemDetail, error) {
	raw, err := v.findCipher(query)
	if err != nil {
		return nil, err
	}
	detail, err := v.WithSymKey(raw.OrganizationID, func(baseKey *bwcrypto.SymKey) (*bitwardenv1.ItemDetail, error) {
		return decryptCipherDetail(&raw, baseKey)
	})
	if err != nil {
		return nil, err
	}
	if detail.FolderId != "" {
		detail.FolderName = v.lookupFolderName(detail.FolderId)
	}
	if detail.OrganizationId != "" || len(detail.CollectionIds) > 0 {
		detail.OrganizationName, detail.CollectionNames = v.lookupOrgAndCollectionNames(detail.OrganizationId, detail.CollectionIds)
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

	if fv, handled, err := extractPrefixedField(detail, rawField, key, field); handled {
		return fv, err
	}

	switch key {
	case "id":
		return nonEmptyField(detail.Id, field)
	case "name":
		return nonEmptyField(detail.Name, field)
	case "type":
		return nonEmptyField(detailCipherTypeString(detail.Type), field)
	case "folder":
		return nonEmptyField(detail.FolderName, field)
	case "folder_id":
		return nonEmptyField(detail.FolderId, field)
	case "organization", "org":
		if detail.OrganizationName != "" {
			return &FieldValue{Value: detail.OrganizationName}, nil
		}
		return nonEmptyField(detail.OrganizationId, field)
	case "organization_id":
		return nonEmptyField(detail.OrganizationId, field)
	case "collections":
		if len(detail.CollectionNames) > 0 {
			return &FieldValue{Value: strings.Join(detail.CollectionNames, ", ")}, nil
		}
		return nonEmptyField(strings.Join(detail.CollectionIds, ", "), field)
	case "reprompt":
		return &FieldValue{Value: strconv.Itoa(int(detail.Reprompt))}, nil
	case "revision_date":
		return nonEmptyField(detail.RevisionDate, field)
	case "notes":
		return nonEmptyField(detail.Notes, field)
	default:
		return extractLoginCoreField(detail.Login, key, field, now)
	}
}

func extractPrefixedField(detail *bitwardenv1.ItemDetail, rawField, key, origField string) (*FieldValue, bool, error) {
	if name, ok := cutPrefixCaseInsensitive(rawField, "fields."); ok {
		if val, found := lookupCustomField(detail.Fields, name); found {
			return &FieldValue{Value: val}, true, nil
		}
		return nil, true, fmt.Errorf("%w: %s", ErrFieldNotFound, origField)
	}
	if sub, ok := strings.CutPrefix(key, "card."); ok {
		fv, err := nonEmptyField(lookupCardField(detail.Card, sub), origField)
		return fv, true, err
	}
	if sub, ok := strings.CutPrefix(key, "identity."); ok {
		fv, err := nonEmptyField(lookupIdentityField(detail.Identity, sub), origField)
		return fv, true, err
	}
	if sub, ok := strings.CutPrefix(key, "ssh."); ok {
		fv, err := nonEmptyField(lookupSSHKeyField(detail.SshKey, sub), origField)
		return fv, true, err
	}
	if idxStr, ok := strings.CutPrefix(key, "uri."); ok {
		fv, err := extractIndexedURI(detail.Login, idxStr, origField)
		return fv, true, err
	}
	return nil, false, nil
}

func extractLoginCoreField(login *bitwardenv1.LoginData, key, origField string, now time.Time) (*FieldValue, error) {
	switch key {
	case "username":
		if login != nil && login.Username != "" {
			return &FieldValue{Value: login.Username}, nil
		}
	case "password":
		if login != nil && login.Password != "" {
			return &FieldValue{Value: login.Password}, nil
		}
	case "totp":
		if login == nil || login.Totp == "" {
			return nil, ErrNoTOTP
		}
		return generateTOTPField(login.Totp, now)
	case "totp_secret":
		if login != nil && login.Totp != "" {
			return &FieldValue{Value: login.Totp}, nil
		}
	case "uri":
		if login != nil && len(login.Uris) > 0 && login.Uris[0].Uri != "" {
			return &FieldValue{Value: login.Uris[0].Uri}, nil
		}
	case "uris":
		if login != nil {
			if joined := joinLoginURIs(login.Uris); joined != "" {
				return &FieldValue{Value: joined}, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, origField)
}

func nonEmptyField(val, orig string) (*FieldValue, error) {
	if val == "" {
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, orig)
	}
	return &FieldValue{Value: val}, nil
}

func extractIndexedURI(login *bitwardenv1.LoginData, idxStr, orig string) (*FieldValue, error) {
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 || login == nil || idx >= len(login.Uris) || login.Uris[idx].Uri == "" {
		return nil, fmt.Errorf("%w: %s", ErrFieldNotFound, orig)
	}
	return &FieldValue{Value: login.Uris[idx].Uri}, nil
}

func lookupCardField(card *bitwardenv1.CardData, key string) string {
	if card == nil {
		return ""
	}
	switch key {
	case "cardholder_name":
		return card.CardholderName
	case "brand":
		return card.Brand
	case "number":
		return card.Number
	case "exp_month":
		return card.ExpMonth
	case "exp_year":
		return card.ExpYear
	case "code":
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
	case "fingerprint":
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
		TOTPPeriod:           clampInt32(period),
		TOTPRemainingSeconds: clampInt32(rem),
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
	return v.findCipherIn(query, false)
}

func (v *Vault) findCipherIn(query string, trashed bool) (bwapi.CipherResponse, error) {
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
	src := v.rawCiphers
	if trashed {
		src = v.rawTrashedCiphers
	}
	rawCiphers := append([]bwapi.CipherResponse(nil), src...)
	userSec := v.userSymKey
	orgSecs := make(map[string]*memsec.Secret, len(v.orgKeys))
	maps.Copy(orgSecs, v.orgKeys)
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	for i := range rawCiphers {
		if rawCiphers[i].ID == q {
			return rawCiphers[i], nil
		}
	}

	type matchRes struct {
		cipher bwapi.CipherResponse
		err    error
	}
	res, err := userSec.OpenDo(func(userPlain []byte) (matchRes, error) {
		cipher, merr := findCipherByName(q, rawCiphers, userPlain, orgSecs)
		return matchRes{cipher: cipher, err: merr}, nil
	})
	if err != nil {
		return bwapi.CipherResponse{}, err
	}
	if res.err != nil {
		return bwapi.CipherResponse{}, res.err
	}
	return res.cipher, nil
}

func findCipherByName(q string, rawCiphers []bwapi.CipherResponse, userPlain []byte, orgSecs map[string]*memsec.Secret) (bwapi.CipherResponse, error) {
	userSym, err := bwcrypto.ParseSymKey(userPlain)
	if err != nil {
		return bwapi.CipherResponse{}, err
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
	for i := range rawCiphers {
		c := &rawCiphers[i]
		name, ok := decryptCipherName(c, userSym, orgSecs, orgSyms)
		if !ok {
			continue
		}
		if name == q {
			exactMatches = append(exactMatches, *c)
		} else if strings.EqualFold(name, q) {
			ciMatches = append(ciMatches, *c)
		}
	}
	switch {
	case len(exactMatches) == 1:
		return exactMatches[0], nil
	case len(exactMatches) > 1:
		return bwapi.CipherResponse{}, fmt.Errorf("%w: %d items named %q (specify item ID)", ErrAmbiguousItem, len(exactMatches), q)
	case len(ciMatches) == 1:
		return ciMatches[0], nil
	case len(ciMatches) > 1:
		return bwapi.CipherResponse{}, fmt.Errorf("%w: %d items match %q (specify item ID)", ErrAmbiguousItem, len(ciMatches), q)
	default:
		return bwapi.CipherResponse{}, ErrItemNotFound
	}
}

func decryptCipherName(
	c *bwapi.CipherResponse,
	userSym *bwcrypto.SymKey,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) (string, bool) {
	key, kerr := resolveBatchCipherKey(c, userSym, orgSecs, orgSyms)
	if kerr != nil {
		return "", false
	}
	effKey, cleanup, perr := resolveCipherKey(c, key)
	if perr != nil {
		return "", false
	}
	defer cleanup()

	name, nerr := bwcrypto.DecryptString(c.Name, effKey)
	return name, nerr == nil
}

func resolveBatchCipherKey(
	c *bwapi.CipherResponse,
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
	sym, err := sec.OpenDo(bwcrypto.ParseSymKey)
	if err != nil {
		return nil, err
	}
	orgSyms[c.OrganizationID] = sym
	return sym, nil
}

func resolveCipherKey(c *bwapi.CipherResponse, baseKey *bwcrypto.SymKey) (*bwcrypto.SymKey, func(), error) {
	if c.Key == "" {
		return baseKey, func() {}, nil
	}
	rawKey, err := bwcrypto.DecryptSym(c.Key, baseKey)
	if err != nil {
		return nil, nil, err
	}
	defer memsec.WipeBytes(rawKey)
	sym, err := bwcrypto.ParseSymKey(rawKey)
	if err != nil {
		return nil, nil, err
	}
	return sym, sym.Clear, nil
}

func decryptCipherDetail(c *bwapi.CipherResponse, baseKey *bwcrypto.SymKey) (*bitwardenv1.ItemDetail, error) {
	key, cleanup, err := resolveCipherKey(c, baseKey)
	if err != nil {
		return nil, fmt.Errorf("vault: decrypt per-cipher key: %w", err)
	}
	defer cleanup()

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
		Type:           bitwardenv1.CipherType(clampInt32(c.Type)),
		FolderId:       c.FolderID,
		OrganizationId: c.OrganizationID,
		CollectionIds:  slices.Clone(c.CollectionIDs),
		Favorite:       c.Favorite,
		Reprompt:       clampInt32(c.Reprompt),
		Notes:          notes,
		RevisionDate:   c.RevisionDate,
	}

	if detail.Login, err = decryptLoginDetail(c.Login, key); err != nil {
		return nil, err
	}
	if detail.Card, err = decryptCardDetail(c.Card, key); err != nil {
		return nil, err
	}
	if detail.Identity, err = decryptIdentityDetail(c.Identity, key); err != nil {
		return nil, err
	}
	if detail.SshKey, err = decryptSSHKeyDetail(c.SSHKey, key); err != nil {
		return nil, err
	}
	if detail.Fields, err = decryptCustomFieldsDetail(c.Fields, key); err != nil {
		return nil, err
	}
	if detail.PasswordHistory, err = decryptPasswordHistory(c.PasswordHistory, key); err != nil {
		return nil, err
	}
	if detail.Attachments, err = decryptAttachments(c.Attachments, key); err != nil {
		return nil, err
	}
	return detail, nil
}

func decryptAttachments(atts []bwapi.AttachmentAPI, key *bwcrypto.SymKey) ([]*bitwardenv1.Attachment, error) {
	if len(atts) == 0 {
		return nil, nil
	}
	out := make([]*bitwardenv1.Attachment, 0, len(atts))
	for i := range atts {
		a := &atts[i]
		name, err := bwcrypto.DecryptString(a.FileName, key)
		if err != nil {
			return nil, err
		}
		out = append(out, &bitwardenv1.Attachment{
			Id:       a.ID,
			FileName: name,
			Size:     int64(a.Size),
			SizeName: a.SizeName,
		})
	}
	return out, nil
}

func decryptPasswordHistory(hist []bwapi.PasswordHistoryAPI, key *bwcrypto.SymKey) ([]*bitwardenv1.PasswordHistoryEntry, error) {
	if len(hist) == 0 {
		return nil, nil
	}
	out := make([]*bitwardenv1.PasswordHistoryEntry, 0, len(hist))
	for _, h := range hist {
		pw, err := bwcrypto.DecryptString(h.Password, key)
		if err != nil {
			return nil, err
		}
		out = append(out, &bitwardenv1.PasswordHistoryEntry{
			Password:     pw,
			LastUsedDate: h.LastUsedDate,
		})
	}
	return out, nil
}

func decryptLoginDetail(src *bwapi.LoginAPI, key *bwcrypto.SymKey) (*bitwardenv1.LoginData, error) {
	if src == nil {
		return nil, nil //nolint:nilnil // Absent sub-object maps to nil proto LoginData.
	}
	username, err := bwcrypto.DecryptString(src.Username, key)
	if err != nil {
		return nil, err
	}
	password, err := bwcrypto.DecryptString(src.Password, key)
	if err != nil {
		return nil, err
	}
	totp, err := bwcrypto.DecryptString(src.Totp, key)
	if err != nil {
		return nil, err
	}
	uris := make([]*bitwardenv1.LoginUri, 0, len(src.Uris))
	for _, u := range src.Uris {
		decURI, uerr := bwcrypto.DecryptString(u.URI, key)
		if uerr != nil {
			return nil, uerr
		}
		var m int32
		if u.Match != nil {
			m = clampInt32(*u.Match)
		}
		uris = append(uris, &bitwardenv1.LoginUri{
			Uri:   decURI,
			Match: m,
		})
	}
	fido2Creds, err := decryptFido2Summaries(src.Fido2Credentials, key)
	if err != nil {
		return nil, err
	}
	return &bitwardenv1.LoginData{
		Username:         username,
		Password:         password,
		Totp:             totp,
		Uris:             uris,
		Fido2Credentials: fido2Creds,
	}, nil
}

func decryptFido2Summaries(creds []bwapi.Fido2CredentialAPI, key *bwcrypto.SymKey) ([]*bitwardenv1.Fido2CredentialSummary, error) {
	if len(creds) == 0 {
		return nil, nil
	}
	out := make([]*bitwardenv1.Fido2CredentialSummary, 0, len(creds))
	for i := range creds {
		c := &creds[i]
		s := &bitwardenv1.Fido2CredentialSummary{CreationDate: c.CreationDate}
		pairs := []struct {
			src string
			dst *string
		}{
			{c.CredentialID, &s.CredentialId},
			{c.RPID, &s.RpId},
			{c.RPName, &s.RpName},
			{c.UserName, &s.UserName},
			{c.UserDisplayName, &s.UserDisplayName},
		}
		for _, p := range pairs {
			val, err := bwcrypto.DecryptString(p.src, key)
			if err != nil {
				return nil, err
			}
			*p.dst = val
		}
		out = append(out, s)
	}
	return out, nil
}

func decryptCardDetail(src *bwapi.CardAPI, key *bwcrypto.SymKey) (*bitwardenv1.CardData, error) {
	if src == nil {
		return nil, nil //nolint:nilnil // Absent sub-object maps to nil proto CardData.
	}
	card := &bitwardenv1.CardData{}
	var err error
	if card.CardholderName, err = bwcrypto.DecryptString(src.CardholderName, key); err != nil {
		return nil, err
	}
	if card.Brand, err = bwcrypto.DecryptString(src.Brand, key); err != nil {
		return nil, err
	}
	if card.Number, err = bwcrypto.DecryptString(src.Number, key); err != nil {
		return nil, err
	}
	if card.ExpMonth, err = bwcrypto.DecryptString(src.ExpMonth, key); err != nil {
		return nil, err
	}
	if card.ExpYear, err = bwcrypto.DecryptString(src.ExpYear, key); err != nil {
		return nil, err
	}
	if card.Code, err = bwcrypto.DecryptString(src.Code, key); err != nil {
		return nil, err
	}
	return card, nil
}

func decryptIdentityDetail(src *bwapi.IdentityAPI, key *bwcrypto.SymKey) (*bitwardenv1.IdentityData, error) {
	if src == nil {
		return nil, nil //nolint:nilnil // Absent sub-object maps to nil proto IdentityData.
	}
	id := &bitwardenv1.IdentityData{}
	pairs := []struct {
		src string
		dst *string
	}{
		{src.Title, &id.Title},
		{src.FirstName, &id.FirstName},
		{src.MiddleName, &id.MiddleName},
		{src.LastName, &id.LastName},
		{src.Username, &id.Username},
		{src.Company, &id.Company},
		{src.Email, &id.Email},
		{src.Phone, &id.Phone},
		{src.Address1, &id.Address1},
		{src.Address2, &id.Address2},
		{src.Address3, &id.Address3},
		{src.City, &id.City},
		{src.State, &id.State},
		{src.PostalCode, &id.PostalCode},
		{src.Country, &id.Country},
		{src.SSN, &id.Ssn},
		{src.PassportNumber, &id.PassportNumber},
		{src.LicenseNumber, &id.LicenseNumber},
	}
	for _, p := range pairs {
		val, err := bwcrypto.DecryptString(p.src, key)
		if err != nil {
			return nil, err
		}
		*p.dst = val
	}
	return id, nil
}

func decryptSSHKeyDetail(src *bwapi.SSHKeyAPI, key *bwcrypto.SymKey) (*bitwardenv1.SshKeyData, error) {
	if src == nil {
		return nil, nil //nolint:nilnil // Absent sub-object maps to nil proto SshKeyData.
	}
	sk := &bitwardenv1.SshKeyData{}
	var err error
	if sk.PrivateKey, err = bwcrypto.DecryptString(src.PrivateKey, key); err != nil {
		return nil, err
	}
	if sk.PublicKey, err = bwcrypto.DecryptString(src.PublicKey, key); err != nil {
		return nil, err
	}
	if sk.KeyFingerprint, err = bwcrypto.DecryptString(src.KeyFingerprint, key); err != nil {
		return nil, err
	}
	return sk, nil
}

func decryptCustomFieldsDetail(fields []bwapi.FieldAPI, key *bwcrypto.SymKey) ([]*bitwardenv1.CustomField, error) {
	if len(fields) == 0 {
		return nil, nil
	}
	out := make([]*bitwardenv1.CustomField, 0, len(fields))
	for _, f := range fields {
		fn, err := bwcrypto.DecryptString(f.Name, key)
		if err != nil {
			return nil, err
		}
		fv, err := bwcrypto.DecryptString(f.Value, key)
		if err != nil {
			return nil, err
		}
		var linkedID *int32
		if f.LinkedID != nil {
			lid := clampInt32(*f.LinkedID)
			linkedID = &lid
		}
		out = append(out, &bitwardenv1.CustomField{
			Name:     fn,
			Value:    fv,
			Type:     clampInt32(f.Type),
			LinkedId: linkedID,
		})
	}
	return out, nil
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
