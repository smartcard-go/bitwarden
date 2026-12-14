package vault

import (
	"context"
	"slices"
	"strings"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
)

// ListTrash decrypts summary metadata for soft-deleted items in the Bitwarden trash,
// optionally filtered by organization ID or name.
func (v *Vault) ListTrash(orgQuery string) ([]*bitwardenv1.ItemSummary, error) {
	return v.listCiphers(ListItemsFilter{OrgQuery: orgQuery}, true)
}

// RestoreItem restores a soft-deleted cipher from the Bitwarden trash back into active items.
func (v *Vault) RestoreItem(ctx context.Context, query string) (*bitwardenv1.ItemDetail, error) {
	existing, err := v.findCipherIn(query, true)
	if err != nil {
		return nil, err
	}

	restored, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.CipherResponse, error) {
		return client.RestoreCipher(ctx, accessToken, existing.ID)
	})
	if err != nil {
		return nil, err
	}

	item := existing
	if restored != nil && restored.ID != "" {
		item = *restored
	}
	item.DeletedDate = ""

	v.mu.Lock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	v.rawTrashedCiphers = removeCipherByID(v.rawTrashedCiphers, existing.ID)
	v.rawCiphers = upsertCipherSlice(v.rawCiphers, &item)
	v.resetIdleTimerLocked()
	v.mu.Unlock()
	memsec.PurgeSecretHeap()

	return v.GetItem(item.ID)
}

// PurgeItem permanently deletes a single item that currently resides in the Bitwarden trash.
func (v *Vault) PurgeItem(ctx context.Context, query string) error {
	existing, err := v.findCipherIn(query, true)
	if err != nil {
		return err
	}

	_, err = withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
		return struct{}{}, client.DeleteCipher(ctx, accessToken, existing.ID)
	})
	if err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	v.rawTrashedCiphers = removeCipherByID(v.rawTrashedCiphers, existing.ID)
	v.resetIdleTimerLocked()
	return nil
}

// EmptyTrash permanently deletes trashed items using Bitwarden's official bulk delete endpoint.
// When orgQuery is empty, only personal trashed ciphers (OrganizationID == "") are removed.
func (v *Vault) EmptyTrash(ctx context.Context, orgQuery string) (int32, error) {
	var targetOrgID string
	if strings.TrimSpace(orgQuery) != "" {
		var err error
		targetOrgID, err = v.resolveOrganizationID(orgQuery)
		if err != nil {
			return 0, err
		}
	}

	ids, err := v.collectTrashedCipherIDs(targetOrgID)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	_, err = withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
		return struct{}{}, client.BulkDeleteCiphers(ctx, accessToken, ids)
	})
	if err != nil {
		return 0, err
	}

	removed := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		removed[id] = struct{}{}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	kept := v.rawTrashedCiphers[:0]
	for i := range v.rawTrashedCiphers {
		if _, del := removed[v.rawTrashedCiphers[i].ID]; !del {
			kept = append(kept, v.rawTrashedCiphers[i])
		}
	}
	v.rawTrashedCiphers = kept
	v.resetIdleTimerLocked()
	return clampInt32(len(ids)), nil
}

func (v *Vault) collectTrashedCipherIDs(targetOrgID string) ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		return nil, ErrLocked
	}
	var ids []string
	for i := range v.rawTrashedCiphers {
		c := &v.rawTrashedCiphers[i]
		if targetOrgID == "" {
			if c.OrganizationID == "" {
				ids = append(ids, c.ID)
			}
		} else if c.OrganizationID == targetOrgID {
			ids = append(ids, c.ID)
		}
	}
	v.resetIdleTimerLocked()
	return ids, nil
}

func removeCipherByID(src []bwapi.CipherResponse, id string) []bwapi.CipherResponse {
	out := src[:0]
	for i := range src {
		if src[i].ID != id {
			out = append(out, src[i])
		}
	}
	return slices.Clip(out)
}

func upsertCipherSlice(src []bwapi.CipherResponse, item *bwapi.CipherResponse) []bwapi.CipherResponse {
	for i := range src {
		if src[i].ID == item.ID {
			src[i] = *item
			return src
		}
	}
	return append(src, *item)
}
