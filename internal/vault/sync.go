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

// Sync fetches encrypted vault data from Bitwarden, skipping the full /sync
// payload when /accounts/revision-date matches unless force is true.
func (v *Vault) Sync(ctx context.Context, force bool) error {
	_, err := v.sync(ctx, force, true)
	return err
}

func (v *Vault) sync(ctx context.Context, force, resetIdle bool) (bool, error) {
	v.mu.RLock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.RUnlock()
		return false, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.RUnlock()
		return false, ErrLocked
	}
	hasSynced := !v.lastSync.IsZero()
	prevRev := v.lastRevisionDate
	v.mu.RUnlock()

	var latestRev string
	revUnsupported := false
	if !force && hasSynced && prevRev != "" {
		rev, revErr := withAuthedAPIOpts(v, ctx, resetIdle, func(ctx context.Context, client *bwapi.Client, accessToken string) (string, error) {
			return client.RevisionDate(ctx, accessToken)
		})
		if revErr == nil {
			latestRev = rev
			if rev != "" && rev == prevRev {
				v.mu.Lock()
				if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
					v.mu.Unlock()
					return false, ErrLocked
				}
				v.lastSync = v.now()
				if resetIdle {
					v.resetIdleTimerLocked()
				}
				v.mu.Unlock()
				return false, nil
			}
		} else {
			if apiErr, ok := errors.AsType[*bwapi.APIError](revErr); ok &&
				(apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusMethodNotAllowed || apiErr.StatusCode == http.StatusNotImplemented) {
				revUnsupported = true
			} else {
				return false, revErr
			}
		}
	}

	syncResp, err := withAuthedAPIOpts(v, ctx, resetIdle, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.SyncResponse, error) {
		return client.Sync(ctx, accessToken)
	})
	if err != nil {
		return false, err
	}

	if latestRev == "" && !revUnsupported {
		if rev, rerr := withAuthedAPIOpts(v, ctx, false, func(ctx context.Context, client *bwapi.Client, accessToken string) (string, error) {
			return client.RevisionDate(ctx, accessToken)
		}); rerr == nil && rev != "" {
			latestRev = rev
		}
	}

	activeCiphers := make([]bwapi.CipherResponse, 0, len(syncResp.Ciphers))
	for _, c := range syncResp.Ciphers {
		if c.DeletedDate != "" {
			continue
		}
		activeCiphers = append(activeCiphers, c)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		return false, ErrLocked
	}
	v.rawCiphers = activeCiphers
	v.rawFolders = syncResp.Folders
	v.lastSync = v.now()
	if latestRev != "" {
		v.lastRevisionDate = latestRev
	}

	if syncResp.Profile != nil {
		if syncResp.Profile.Email != "" && v.email == "" {
			v.email = strings.ToLower(strings.TrimSpace(syncResp.Profile.Email))
		}
		if v.encProtectedKey == "" && syncResp.Profile.Key != "" {
			v.encProtectedKey = syncResp.Profile.Key
		}
		if wp := syncResp.Profile.WrappedPrivateKey(); wp != "" && v.rsaPrivKey == nil {
			v.encRSAPrivKey = wp
			_, _ = v.userSymKey.OpenDo(func(plain []byte) (struct{}, error) {
				sym, err := bwcrypto.ParseSymKey(plain)
				if err != nil {
					return struct{}{}, err
				}
				defer sym.Clear()
				privDER, err := bwcrypto.DecryptSym(wp, sym)
				if err != nil {
					return struct{}{}, err
				}
				sec, serr := memsec.NewSecret(privDER)
				memsec.WipeBytes(privDER)
				if serr == nil {
					v.rsaPrivKey = sec
				}
				return struct{}{}, serr
			})
		}
		orgs := syncResp.Profile.Organizations
		if len(syncResp.Profile.OrganizationsNew) > 0 {
			orgs = append(orgs, syncResp.Profile.OrganizationsNew...)
		}
		if v.rsaPrivKey != nil && len(orgs) > 0 {
			_, _ = v.rsaPrivKey.OpenDo(func(privDER []byte) (struct{}, error) {
				rsaPriv, err := bwcrypto.ParseRSAPrivateKey(privDER)
				if err != nil {
					return struct{}{}, err
				}
				for _, org := range orgs {
					if org.ID == "" || org.Key == "" {
						continue
					}
					v.encOrgKeys[org.ID] = org.Key
					okBytes, oerr := bwcrypto.DecryptRSA(org.Key, rsaPriv)
					if oerr != nil {
						continue
					}
					sec, serr := memsec.NewSecret(okBytes)
					memsec.WipeBytes(okBytes)
					if serr == nil {
						if prev, ok := v.orgKeys[org.ID]; ok {
							prev.Destroy()
						}
						v.orgKeys[org.ID] = sec
					}
				}
				return struct{}{}, nil
			})
		}
	}

	if resetIdle {
		v.resetIdleTimerLocked()
	}
	memsec.PurgeSecretHeap()
	return true, nil
}

// StartBackgroundSync launches a background loop that polls /accounts/revision-date
// every SyncInterval while unlocked without resetting the idle auto-lock timer.
// The returned channel closes after ctx is canceled and the loop exits.
func (v *Vault) StartBackgroundSync(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	v.mu.RLock()
	interval := v.syncInterval
	v.mu.RUnlock()
	if interval <= 0 {
		close(done)
		return done
	}

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if v.State() != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
					continue
				}
				tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				synced, err := v.sync(tickCtx, false, false)
				cancel()
				if err != nil {
					if errors.Is(err, ErrLocked) || errors.Is(err, ErrLoggedOut) || ctx.Err() != nil {
						continue
					}
					if v.logger != nil {
						v.logger.Warn("background vault sync failed", "error", err)
					}
					continue
				}
				if synced && v.logger != nil {
					v.logger.Info("background vault sync completed")
				}
			}
		}
	}()

	return done
}

type refreshedTokens struct {
	access    *memsec.Secret
	refresh   *memsec.Secret
	expiresIn int
}

func (v *Vault) refreshAccessToken(ctx context.Context, client *bwapi.Client, rtSec *memsec.Secret) (*memsec.Secret, error) {
	defer memsec.PurgeSecretHeap()

	tokens, err := rtSec.OpenDo(func(plain []byte) (refreshedTokens, error) {
		tokResp, rerr := client.RefreshToken(ctx, string(plain))
		if rerr != nil {
			return refreshedTokens{}, fmt.Errorf("vault: refresh access token: %w", rerr)
		}
		atBytes := []byte(tokResp.AccessToken)
		newAT, aerr := memsec.NewSecret(atBytes)
		memsec.WipeBytes(atBytes)
		if aerr != nil {
			return refreshedTokens{}, aerr
		}
		var newRT *memsec.Secret
		if tokResp.RefreshToken != "" {
			rtBytes := []byte(tokResp.RefreshToken)
			newRT, aerr = memsec.NewSecret(rtBytes)
			memsec.WipeBytes(rtBytes)
			if aerr != nil {
				newAT.Destroy()
				return refreshedTokens{}, aerr
			}
		}
		return refreshedTokens{
			access:    newAT,
			refresh:   newRT,
			expiresIn: tokResp.ExpiresIn,
		}, nil
	})
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.accessToken != nil {
		v.accessToken.Destroy()
	}
	v.accessToken = tokens.access
	if tokens.refresh != nil {
		if v.refreshToken != nil {
			v.refreshToken.Destroy()
		}
		v.refreshToken = tokens.refresh
	}
	if tokens.expiresIn > 0 {
		v.tokenExpiry = v.now().Add(time.Duration(tokens.expiresIn) * time.Second)
	}
	return tokens.access, nil
}
