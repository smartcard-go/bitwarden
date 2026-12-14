package vault

import (
	"time"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

// Lock destroys decrypted symmetric/asymmetric key enclaves while keeping the
// encrypted vault cache and ciphertext unlock material in memory.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lockLocked()
}

// LockWithReason destroys decrypted key enclaves if the vault is currently
// unlocked, logging the lock trigger reason. It is a no-op when locked or logged out.
func (v *Vault) LockWithReason(reason string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		return
	}
	if v.logger != nil {
		v.logger.Info("auto-locking vault", "reason", reason)
	}
	v.lockLocked()
}

func (v *Vault) lockLocked() {
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		return
	}
	v.stopIdleTimerLocked()
	v.stopMaxLockTimerLocked()
	if v.userSymKey != nil {
		v.userSymKey.Destroy()
		v.userSymKey = nil
	}
	if v.rsaPrivKey != nil {
		v.rsaPrivKey.Destroy()
		v.rsaPrivKey = nil
	}
	for id, sec := range v.orgKeys {
		sec.Destroy()
		delete(v.orgKeys, id)
	}
	v.state = bitwardenv1.AuthState_AUTH_STATE_LOCKED
	memsec.PurgeSecretHeap()
}

func (v *Vault) lockIfGeneration(gen uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.lockTimerGen != gen || v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		return
	}
	if v.logger != nil {
		v.logger.Info("auto-locking vault after idle timeout", "timeout", v.lockTimeout)
	}
	v.lockLocked()
}

// Logout destroys all enclaves, OAuth tokens, unlock material, and cached vault data.
func (v *Vault) Logout() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.purgeAllLocked()
	memsec.PurgeSecretHeap()
}

func (v *Vault) purgeAllLocked() {
	v.stopIdleTimerLocked()
	v.stopMaxLockTimerLocked()
	if v.userSymKey != nil {
		v.userSymKey.Destroy()
		v.userSymKey = nil
	}
	if v.rsaPrivKey != nil {
		v.rsaPrivKey.Destroy()
		v.rsaPrivKey = nil
	}
	for id, sec := range v.orgKeys {
		sec.Destroy()
		delete(v.orgKeys, id)
	}
	if v.accessToken != nil {
		v.accessToken.Destroy()
		v.accessToken = nil
	}
	if v.refreshToken != nil {
		v.refreshToken.Destroy()
		v.refreshToken = nil
	}
	v.tokenExpiry = time.Time{}
	v.email = ""
	v.endpoints = bwapi.Endpoints{}
	v.authMethod = bitwardenv1.AuthMethod_AUTH_METHOD_UNSPECIFIED
	v.kdf = bwcrypto.KDFParams{}
	v.encProtectedKey = ""
	v.encRSAPrivKey = ""
	clear(v.encOrgKeys)
	v.encPRFOption = nil
	v.prfRPID = ""
	v.rawCiphers = nil
	v.rawTrashedCiphers = nil
	v.rawFolders = nil
	v.rawOrgs = nil
	v.rawCollections = nil
	v.lastSync = time.Time{}
	v.lastRevisionDate = ""
	v.failedUnlockAttempts = 0
	v.unlockRetryAfter = time.Time{}
	v.state = bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT
}

func (v *Vault) resetIdleTimerLocked() {
	if v.lockTimeout <= 0 {
		v.lockDeadline = time.Time{}
		return
	}
	if v.lockTimer != nil {
		v.lockTimer.Stop()
	}
	v.lockTimerGen++
	gen := v.lockTimerGen
	v.lockDeadline = v.now().Add(v.lockTimeout)
	v.lockTimer = time.AfterFunc(v.lockTimeout, func() {
		v.lockIfGeneration(gen)
	})
}

func (v *Vault) stopIdleTimerLocked() {
	v.lockTimerGen++
	if v.lockTimer != nil {
		v.lockTimer.Stop()
		v.lockTimer = nil
	}
	v.lockDeadline = time.Time{}
}

func (v *Vault) startMaxLockTimerLocked() {
	if v.maxUnlockDuration <= 0 {
		v.maxLockDeadline = time.Time{}
		return
	}
	if v.maxLockTimer != nil {
		v.maxLockTimer.Stop()
	}
	v.maxLockTimerGen++
	gen := v.maxLockTimerGen
	v.maxLockDeadline = v.now().Add(v.maxUnlockDuration)
	v.maxLockTimer = time.AfterFunc(v.maxUnlockDuration, func() {
		v.lockMaxIfGeneration(gen)
	})
}

func (v *Vault) stopMaxLockTimerLocked() {
	v.maxLockTimerGen++
	if v.maxLockTimer != nil {
		v.maxLockTimer.Stop()
		v.maxLockTimer = nil
	}
	v.maxLockDeadline = time.Time{}
}

func (v *Vault) lockMaxIfGeneration(gen uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.maxLockTimerGen != gen || v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		return
	}
	if v.logger != nil {
		v.logger.Info("auto-locking vault after max unlock duration", "max_duration", v.maxUnlockDuration)
	}
	v.lockLocked()
}

func earliestNonZero(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case b.Before(a):
		return b
	default:
		return a
	}
}
