package vault

import (
	"fmt"
	"maps"
	"strings"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

// ListOrganizations returns organizations associated with the unlocked account.
func (v *Vault) ListOrganizations() ([]*bitwardenv1.Organization, error) {
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	rawOrgs := append([]bwapi.ProfileOrganization(nil), v.rawOrgs...)
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	out := make([]*bitwardenv1.Organization, 0, len(rawOrgs))
	for _, o := range rawOrgs {
		out = append(out, &bitwardenv1.Organization{
			Id:      o.ID,
			Name:    o.Name,
			Enabled: o.Enabled,
			Status:  clampInt32(o.Status),
		})
	}
	return out, nil
}

// ListCollections returns decrypted collections visible to the user, optionally
// filtered by organization ID or name.
func (v *Vault) ListCollections(orgQuery string) ([]*bitwardenv1.Collection, error) {
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	rawOrgs := append([]bwapi.ProfileOrganization(nil), v.rawOrgs...)
	rawCols := append([]bwapi.CollectionResponse(nil), v.rawCollections...)
	orgSecs := make(map[string]*memsec.Secret, len(v.orgKeys))
	maps.Copy(orgSecs, v.orgKeys)
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	orgNames := buildOrgNameMap(rawOrgs)
	targetOrgID := ""
	if strings.TrimSpace(orgQuery) != "" {
		targetOrgID = resolveFilterOrgID(orgQuery, rawOrgs)
	}

	orgSyms := make(map[string]*bwcrypto.SymKey)
	defer func() {
		for _, k := range orgSyms {
			k.Clear()
		}
	}()

	out := make([]*bitwardenv1.Collection, 0, len(rawCols))
	for _, col := range rawCols {
		if targetOrgID != "" && col.OrganizationID != targetOrgID {
			continue
		}
		name := decryptCollectionName(&col, orgSecs, orgSyms)
		out = append(out, &bitwardenv1.Collection{
			Id:               col.ID,
			OrganizationId:   col.OrganizationID,
			OrganizationName: orgNames[col.OrganizationID],
			Name:             name,
			ReadOnly:         col.ReadOnly,
			HidePasswords:    col.HidePasswords,
			Manage:           col.Manage,
		})
	}
	return out, nil
}

func buildOrgNameMap(rawOrgs []bwapi.ProfileOrganization) map[string]string {
	out := make(map[string]string, len(rawOrgs))
	for _, o := range rawOrgs {
		if o.ID != "" {
			out[o.ID] = o.Name
		}
	}
	return out
}

func resolveFilterOrgID(query string, rawOrgs []bwapi.ProfileOrganization) string {
	q := strings.TrimSpace(query)
	if q == "" {
		return ""
	}
	for _, o := range rawOrgs {
		if o.ID == q || strings.EqualFold(o.Name, q) {
			return o.ID
		}
	}
	return q
}

func decryptCollectionName(
	col *bwapi.CollectionResponse,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) string {
	if col.Name == "" {
		return ""
	}
	sym, ok := orgSyms[col.OrganizationID]
	if !ok {
		sec := orgSecs[col.OrganizationID]
		if sec == nil {
			return col.ID
		}
		var err error
		sym, err = sec.OpenDo(bwcrypto.ParseSymKey)
		if err != nil {
			return col.ID
		}
		orgSyms[col.OrganizationID] = sym
	}
	dec, err := bwcrypto.DecryptString(col.Name, sym)
	if err != nil {
		return col.ID
	}
	return dec
}

func resolveFilterCollectionID(
	colQuery, orgFilterID string,
	rawCols []bwapi.CollectionResponse,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) string {
	q := strings.TrimSpace(colQuery)
	if q == "" {
		return ""
	}
	for i := range rawCols {
		col := &rawCols[i]
		if orgFilterID != "" && col.OrganizationID != orgFilterID {
			continue
		}
		if col.ID == q || strings.EqualFold(decryptCollectionName(col, orgSecs, orgSyms), q) {
			return col.ID
		}
	}
	return q
}

func decryptCollectionNameMap(
	rawCols []bwapi.CollectionResponse,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) map[string]string {
	out := make(map[string]string, len(rawCols))
	for i := range rawCols {
		col := &rawCols[i]
		out[col.ID] = decryptCollectionName(col, orgSecs, orgSyms)
	}
	return out
}

func mapCollectionNames(ids []string, colNames map[string]string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if name := colNames[id]; name != "" {
			out = append(out, name)
		} else {
			out = append(out, id)
		}
	}
	return out
}

func (v *Vault) resolveOrganizationID(query string) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", fmt.Errorf("%w: organization is required", ErrInvalidInput)
	}
	orgs, err := v.ListOrganizations()
	if err != nil {
		return "", err
	}
	for _, o := range orgs {
		if o.Id == q {
			return o.Id, nil
		}
	}
	var exact, ci []string
	for _, o := range orgs {
		if o.Name == q {
			exact = append(exact, o.Id)
		} else if strings.EqualFold(o.Name, q) {
			ci = append(ci, o.Id)
		}
	}
	switch {
	case len(exact) == 1:
		return exact[0], nil
	case len(exact) > 1:
		return "", fmt.Errorf("%w: %d organizations named %q (specify ID)", ErrAmbiguousItem, len(exact), q)
	case len(ci) == 1:
		return ci[0], nil
	case len(ci) > 1:
		return "", fmt.Errorf("%w: %d organizations match %q (specify ID)", ErrAmbiguousItem, len(ci), q)
	default:
		return "", fmt.Errorf("%w: organization %q", ErrItemNotFound, q)
	}
}

func (v *Vault) resolveCollectionIDs(orgID string, queries []string) ([]string, error) {
	if len(queries) == 0 {
		return nil, fmt.Errorf("%w: at least one collection is required", ErrInvalidInput)
	}
	cols, err := v.ListCollections(orgID)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(queries))
	out := make([]string, 0, len(queries))
	for _, rawQ := range queries {
		id, cerr := matchCollectionQuery(cols, rawQ)
		if cerr != nil {
			return nil, cerr
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out, nil
}

func matchCollectionQuery(cols []*bitwardenv1.Collection, rawQuery string) (string, error) {
	q := strings.TrimSpace(rawQuery)
	if q == "" {
		return "", fmt.Errorf("%w: empty collection query", ErrInvalidInput)
	}
	for _, c := range cols {
		if c.Id == q {
			return c.Id, nil
		}
	}
	var exact, ci []string
	for _, c := range cols {
		if c.Name == q {
			exact = append(exact, c.Id)
		} else if strings.EqualFold(c.Name, q) {
			ci = append(ci, c.Id)
		}
	}
	switch {
	case len(exact) == 1:
		return exact[0], nil
	case len(exact) > 1:
		return "", fmt.Errorf("%w: %d collections named %q (specify ID)", ErrAmbiguousItem, len(exact), q)
	case len(ci) == 1:
		return ci[0], nil
	case len(ci) > 1:
		return "", fmt.Errorf("%w: %d collections match %q (specify ID)", ErrAmbiguousItem, len(ci), q)
	default:
		return "", fmt.Errorf("%w: collection %q", ErrItemNotFound, q)
	}
}

type orgColSnapshot struct {
	orgName string
	orgSec  *memsec.Secret
	cols    []bwapi.CollectionResponse
}

func (v *Vault) lookupOrgAndCollectionNames(orgID string, colIDs []string) (orgName string, colNames []string) {
	if orgID == "" && len(colIDs) == 0 {
		return "", nil
	}
	snap, ok := v.snapshotOrgAndMatchingCols(orgID, colIDs)
	if !ok || len(colIDs) == 0 {
		return snap.orgName, nil
	}
	colNamesMap := decryptMatchingCollectionNames(snap.orgSec, snap.cols)
	return snap.orgName, mapCollectionNames(colIDs, colNamesMap)
}

func (v *Vault) snapshotOrgAndMatchingCols(orgID string, colIDs []string) (orgColSnapshot, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		return orgColSnapshot{}, false
	}
	var snap orgColSnapshot
	for _, o := range v.rawOrgs {
		if o.ID == orgID {
			snap.orgName = o.Name
			break
		}
	}
	if orgID != "" {
		snap.orgSec = v.orgKeys[orgID]
	}
	if len(colIDs) == 0 {
		return snap, true
	}
	wanted := make(map[string]struct{}, len(colIDs))
	for _, id := range colIDs {
		wanted[id] = struct{}{}
	}
	for _, col := range v.rawCollections {
		if _, ok := wanted[col.ID]; ok {
			snap.cols = append(snap.cols, col)
		}
	}
	return snap, true
}

func decryptMatchingCollectionNames(orgSec *memsec.Secret, matchingCols []bwapi.CollectionResponse) map[string]string {
	colNames := make(map[string]string, len(matchingCols))
	if orgSec == nil {
		return colNames
	}
	_, _ = orgSec.OpenDo(func(plain []byte) (struct{}, error) {
		sym, err := bwcrypto.ParseSymKey(plain)
		if err != nil {
			return struct{}{}, err
		}
		defer sym.Clear()
		for _, col := range matchingCols {
			if col.Name == "" {
				continue
			}
			if dec, derr := bwcrypto.DecryptString(col.Name, sym); derr == nil {
				colNames[col.ID] = dec
			}
		}
		return struct{}{}, nil
	})
	return colNames
}
