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

// Sync fetches the latest encrypted vault data from Bitwarden, refreshing the
// access token first if needed.
func (v *Vault) Sync(ctx context.Context, force bool) error {
	_ = force
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return ErrLocked
	}
	ep := v.endpoints
	atSec := v.accessToken
	rtSec := v.refreshToken
	needRefresh := atSec == nil || (!v.tokenExpiry.IsZero() && !v.now().Before(v.tokenExpiry.Add(-30*time.Second)))
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	client := v.newAPIClient(ep)
	refreshed := false
	if needRefresh && rtSec != nil {
		newAT, err := v.refreshAccessToken(ctx, client, rtSec)
		if err != nil {
			return err
		}
		atSec = newAT
		refreshed = true
	}

	if atSec == nil {
		return errors.New("vault: no access token available")
	}
	accessToken, err := atSec.OpenDo(func(b []byte) (string, error) { return string(b), nil })
	if err != nil {
		return err
	}

	syncResp, err := client.Sync(ctx, accessToken)
	if err != nil {
		if apiErr, ok := errors.AsType[*bwapi.APIError](err); ok && apiErr.StatusCode == http.StatusUnauthorized && !refreshed && rtSec != nil {
			newAT, rerr := v.refreshAccessToken(ctx, client, rtSec)
			if rerr != nil {
				return rerr
			}
			accessToken, rerr = newAT.OpenDo(func(b []byte) (string, error) { return string(b), nil })
			if rerr != nil {
				return rerr
			}
			syncResp, err = client.Sync(ctx, accessToken)
		}
	}
	if err != nil {
		return err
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
		return ErrLocked
	}
	v.rawCiphers = activeCiphers
	v.rawFolders = syncResp.Folders
	v.lastSync = v.now()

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

	v.resetIdleTimerLocked()
	memsec.PurgeSecretHeap()
	return nil
}

func (v *Vault) refreshAccessToken(ctx context.Context, client *bwapi.Client, rtSec *memsec.Secret) (*memsec.Secret, error) {
	rt, err := rtSec.OpenDo(func(b []byte) (string, error) { return string(b), nil })
	if err != nil {
		return nil, err
	}
	tokResp, err := client.RefreshToken(ctx, rt)
	if err != nil {
		return nil, fmt.Errorf("vault: refresh access token: %w", err)
	}
	newAT, err := memsec.NewSecret([]byte(tokResp.AccessToken))
	if err != nil {
		return nil, err
	}
	var newRT *memsec.Secret
	if tokResp.RefreshToken != "" {
		newRT, err = memsec.NewSecret([]byte(tokResp.RefreshToken))
		if err != nil {
			newAT.Destroy()
			return nil, err
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.accessToken != nil {
		v.accessToken.Destroy()
	}
	v.accessToken = newAT
	if newRT != nil {
		if v.refreshToken != nil {
			v.refreshToken.Destroy()
		}
		v.refreshToken = newRT
	}
	if tokResp.ExpiresIn > 0 {
		v.tokenExpiry = v.now().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
	}
	return newAT, nil
}
