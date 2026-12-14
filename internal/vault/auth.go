package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/fido"
)

// BeginPasswordLogin starts password authentication. If Bitwarden returns a 2FA
// challenge, PendingPasswordLogin is returned with nil error so the caller can
// continue with CompletePasswordLogin2FA.
func (v *Vault) BeginPasswordLogin(ctx context.Context, email string, password []byte, serverURL, region string) (*PendingPasswordLogin, error) {
	defer memsec.WipeBytes(password)

	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || len(password) == 0 {
		return nil, errors.New("vault: email and password are required")
	}
	ep, err := v.resolveEndpoints(serverURL, region)
	if err != nil {
		return nil, err
	}
	client := v.newAPIClient(ep)

	pre, err := client.Prelogin(ctx, normEmail)
	if err != nil {
		return nil, err
	}
	kdfType, iters, memMB, parallel := pre.KDFValues()
	kdf := bwcrypto.KDFParams{
		Type:        kdfType,
		Iterations:  iters,
		MemoryMB:    memMB,
		Parallelism: parallel,
	}

	masterKey, err := bwcrypto.DeriveMasterKey(password, normEmail, kdf)
	if err != nil {
		return nil, err
	}
	defer memsec.WipeBytes(masterKey)

	passHash, err := bwcrypto.MasterPasswordHash(masterKey, password)
	if err != nil {
		return nil, err
	}

	tokResp, err := client.TokenPassword(ctx, bwapi.PasswordLoginInput{
		Email:            normEmail,
		MasterPassHash:   passHash,
		DeviceIdentifier: v.deviceID,
		DeviceName:       v.deviceName,
	})
	if err != nil {
		if tfErr, ok := errors.AsType[*bwapi.TwoFactorRequiredError](err); ok {
			mkSec, secErr := memsec.NewSecret(masterKey)
			if secErr != nil {
				return nil, secErr
			}
			hashBytes := []byte(passHash)
			defer memsec.WipeBytes(hashBytes)
			hpSec, secErr := memsec.NewSecret(hashBytes)
			if secErr != nil {
				mkSec.Destroy()
				return nil, secErr
			}
			return &PendingPasswordLogin{
				email:          normEmail,
				endpoints:      ep,
				client:         client,
				kdf:            kdf,
				masterKey:      mkSec,
				masterPassHash: hpSec,
				twoFactorErr:   tfErr,
			}, nil
		}
		return nil, err
	}

	if err := v.finishPasswordToken(ctx, normEmail, ep, kdf, masterKey, tokResp); err != nil {
		return nil, err
	}
	return nil, nil //nolint:nilnil // A nil PendingPasswordLogin signals immediate login without a 2FA challenge.
}

// CompletePasswordLogin2FA submits a 2FA code or new-device OTP for pending.
func (v *Vault) CompletePasswordLogin2FA(ctx context.Context, pending *PendingPasswordLogin, provider int, code string, remember, isNewDeviceOTP bool) error {
	if pending == nil {
		return errors.New("vault: no pending password login")
	}
	defer memsec.PurgeSecretHeap()

	tokResp, err := pending.masterPassHash.OpenDo(func(plain []byte) (*bwapi.TokenResponse, error) {
		in := bwapi.PasswordLoginInput{
			Email:            pending.email,
			MasterPassHash:   string(plain),
			DeviceIdentifier: v.deviceID,
			DeviceName:       v.deviceName,
		}
		if isNewDeviceOTP {
			in.NewDeviceOTP = code
		} else {
			p := provider
			in.TwoFactorProv = &p
			in.TwoFactorToken = code
			in.TwoFactorRem = remember
		}
		return pending.client.TokenPassword(ctx, in)
	})
	if err != nil {
		if tfErr, ok := errors.AsType[*bwapi.TwoFactorRequiredError](err); ok {
			pending.twoFactorErr = tfErr
		}
		return err
	}

	_, err = pending.masterKey.OpenDo(func(mk []byte) (struct{}, error) {
		return struct{}{}, v.finishPasswordToken(ctx, pending.email, pending.endpoints, pending.kdf, mk, tokResp)
	})
	return err
}

func (v *Vault) finishPasswordToken(ctx context.Context, email string, ep bwapi.Endpoints, kdf bwcrypto.KDFParams, masterKey []byte, tok *bwapi.TokenResponse) error {
	protectedKey := tok.ProtectedUserKey()
	if protectedKey == "" {
		return errors.New("vault: Bitwarden token response missing protected user key")
	}
	stretched, err := bwcrypto.StretchKey(masterKey)
	if err != nil {
		return err
	}
	defer stretched.Clear()

	userKey, err := bwcrypto.DecryptSym(protectedKey, stretched)
	if err != nil {
		return fmt.Errorf("vault: decrypt user symmetric key: %w", err)
	}
	defer memsec.WipeBytes(userKey)

	if err := v.activateSession(
		email,
		ep,
		bitwardenv1.AuthMethod_AUTH_METHOD_PASSWORD,
		kdf,
		userKey,
		tok,
		protectedKey,
		nil,
		"",
	); err != nil {
		return err
	}

	if err := v.Sync(ctx, true); err != nil {
		if v.logger != nil {
			v.logger.WarnContext(ctx, "initial vault sync after password login failed", "error", err)
		}
	}
	return nil
}

// LoginFidoPrf authenticates passwordlessly with Bitwarden using FIDO2 WebAuthn
// PRF (CTAP2 hmac-secret), unwraps the user symmetric key strictly in server
// memory, seals keys in memguard, and performs an initial vault sync.
func (v *Vault) LoginFidoPrf(ctx context.Context, deviceSelector, transport, serverURL, region string, cb fido.PromptCallbacks) error {
	ep, err := v.resolveEndpoints(serverURL, region)
	if err != nil {
		return err
	}
	client := v.newAPIClient(ep)

	optsEnv, err := client.WebAuthnAssertionOptions(ctx)
	if err != nil {
		return fmt.Errorf("vault: fetch WebAuthn assertion options: %w", err)
	}
	rpID := optsEnv.Options.RPID
	if rpID == "" {
		rpID = ep.RPID
	}

	if deviceSelector == "" {
		deviceSelector = v.defaultFidoDevice
	}
	if transport == "" {
		transport = v.defaultFidoTransport
	}

	res, err := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:   deviceSelector,
		Transport:        transport,
		ChallengeB64URL:  optsEnv.Options.Challenge,
		RPID:             rpID,
		Origin:           ep.Origin,
		AllowCredentials: optsEnv.Options.AllowCredentials,
		UserVerification: optsEnv.Options.UserVerification,
		WithPRF:          true,
	}, cb)
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(res.PRFOutput)

	tokResp, err := client.TokenWebAuthn(ctx, &bwapi.WebAuthnLoginInput{
		Token:            optsEnv.Token,
		DeviceResponse:   res.LoginPayload,
		DeviceIdentifier: v.deviceID,
		DeviceName:       v.deviceName,
	})
	if err != nil {
		return err
	}

	if tokResp.UserDecryptionOptions == nil || tokResp.UserDecryptionOptions.WebAuthnPrfOption == nil {
		return errors.New("vault: server did not return WebAuthnPrfOption (passkey may not be enrolled for vault encryption)")
	}
	prfOpt := *tokResp.UserDecryptionOptions.WebAuthnPrfOption
	if prfOpt.CredentialID == "" {
		prfOpt.CredentialID = res.CredentialIDB64
	}

	userKey, err := bwcrypto.UnwrapPRFUserKey(res.PRFOutput, prfOpt.EncryptedPrivateKey, prfOpt.EncryptedUserKey)
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(userKey)

	if err := v.activateSession(
		"",
		ep,
		bitwardenv1.AuthMethod_AUTH_METHOD_FIDO_PRF,
		bwcrypto.KDFParams{},
		userKey,
		tokResp,
		"",
		&prfOpt,
		rpID,
	); err != nil {
		return err
	}

	if err := v.Sync(ctx, true); err != nil {
		if v.logger != nil {
			v.logger.WarnContext(ctx, "initial vault sync after FIDO PRF login failed", "error", err)
		}
	}
	return nil
}

func (v *Vault) activateSession(
	email string,
	ep bwapi.Endpoints,
	method bitwardenv1.AuthMethod,
	kdf bwcrypto.KDFParams,
	userKey []byte,
	tok *bwapi.TokenResponse,
	protectedKey string,
	prfOpt *bwapi.WebAuthnPrfOption,
	prfRPID string,
) error {
	userSym, err := bwcrypto.ParseSymKey(userKey)
	if err != nil {
		return err
	}
	defer userSym.Clear()

	userSec, err := memsec.NewSecret(userKey)
	if err != nil {
		return err
	}
	var atSec *memsec.Secret
	memsec.DoSecret(func() {
		atBytes := []byte(tok.AccessToken)
		atSec, err = memsec.NewSecret(atBytes)
		memsec.WipeBytes(atBytes)
	})
	if err != nil {
		userSec.Destroy()
		return err
	}
	var rtSec *memsec.Secret
	if tok.RefreshToken != "" {
		memsec.DoSecret(func() {
			rtBytes := []byte(tok.RefreshToken)
			rtSec, err = memsec.NewSecret(rtBytes)
			memsec.WipeBytes(rtBytes)
		})
		if err != nil {
			userSec.Destroy()
			atSec.Destroy()
			return err
		}
	}

	wrappedPriv := tok.WrappedPrivateKey()
	var privSec *memsec.Secret
	if wrappedPriv != "" {
		privDER, derr := bwcrypto.DecryptSym(wrappedPriv, userSym)
		if derr != nil {
			userSec.Destroy()
			atSec.Destroy()
			if rtSec != nil {
				rtSec.Destroy()
			}
			return fmt.Errorf("vault: decrypt account RSA private key: %w", derr)
		}
		privSec, err = memsec.NewSecret(privDER)
		memsec.WipeBytes(privDER)
		if err != nil {
			userSec.Destroy()
			atSec.Destroy()
			if rtSec != nil {
				rtSec.Destroy()
			}
			return err
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	v.purgeAllLocked()

	v.state = bitwardenv1.AuthState_AUTH_STATE_UNLOCKED
	v.email = email
	v.endpoints = ep
	v.authMethod = method
	v.kdf = kdf
	v.userSymKey = userSec
	v.rsaPrivKey = privSec
	v.accessToken = atSec
	v.refreshToken = rtSec
	if tok.ExpiresIn > 0 {
		v.tokenExpiry = v.now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	v.encProtectedKey = protectedKey
	v.encRSAPrivKey = wrappedPriv
	if prfOpt != nil {
		cp := *prfOpt
		v.encPRFOption = &cp
	}
	v.prfRPID = prfRPID
	v.resetIdleTimerLocked()
	v.startMaxLockTimerLocked()
	memsec.PurgeSecretHeap()
	return nil
}

// UnlockPassword unlocks a locked session using the master password offline.
func (v *Vault) UnlockPassword(password []byte) error {
	defer memsec.WipeBytes(password)
	if len(password) == 0 {
		return errors.New("vault: password must not be empty")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		return ErrLoggedOut
	}
	if v.encProtectedKey == "" || v.email == "" {
		return ErrNoPasswordUnlock
	}
	now := v.now()
	if !v.unlockRetryAfter.IsZero() && now.Before(v.unlockRetryAfter) {
		return fmt.Errorf("%w (retry in %s)", ErrUnlockRateLimited, v.unlockRetryAfter.Sub(now).Round(time.Millisecond))
	}

	mk, err := bwcrypto.DeriveMasterKey(password, v.email, v.kdf)
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(mk)

	stretched, err := bwcrypto.StretchKey(mk)
	if err != nil {
		return err
	}
	defer stretched.Clear()

	userKey, err := bwcrypto.DecryptSym(v.encProtectedKey, stretched)
	if err != nil {
		v.failedUnlockAttempts++
		if v.maxUnlockAttempts > 0 && v.failedUnlockAttempts >= v.maxUnlockAttempts {
			if v.logger != nil {
				v.logger.Warn("maximum failed unlock attempts reached; purging session", "attempts", v.failedUnlockAttempts)
			}
			v.purgeAllLocked()
			memsec.PurgeSecretHeap()
			return ErrMaxUnlockAttempts
		}
		shift := min(v.failedUnlockAttempts-1, 5)
		backoff := min(time.Second<<shift, 30*time.Second)
		v.unlockRetryAfter = v.now().Add(backoff)
		return fmt.Errorf("vault: invalid master password: %w", err)
	}
	defer memsec.WipeBytes(userKey)

	return v.finishUnlockLocked(userKey)
}

// UnlockFidoPrf unlocks a locked session using the FIDO2 authenticator's PRF output.
func (v *Vault) UnlockFidoPrf(ctx context.Context, deviceSelector, transport string, cb fido.PromptCallbacks) error {
	v.mu.RLock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.RUnlock()
		return ErrLoggedOut
	}
	if v.encPRFOption == nil {
		v.mu.RUnlock()
		return ErrNoPRFUnlock
	}
	prfOpt := *v.encPRFOption
	rpID := v.prfRPID
	if rpID == "" {
		rpID = v.endpoints.RPID
	}
	origin := v.endpoints.Origin
	v.mu.RUnlock()

	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return err
	}
	var allow []bwapi.PublicKeyCredentialDescriptor
	if prfOpt.CredentialID != "" {
		allow = []bwapi.PublicKeyCredentialDescriptor{{
			Type:       "public-key",
			ID:         prfOpt.CredentialID,
			Transports: prfOpt.Transports,
		}}
	}

	if deviceSelector == "" {
		deviceSelector = v.defaultFidoDevice
	}
	if transport == "" {
		transport = v.defaultFidoTransport
	}

	res, err := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:        deviceSelector,
		Transport:             transport,
		ChallengeB64URL:       base64.RawURLEncoding.EncodeToString(challenge[:]),
		RPID:                  rpID,
		Origin:                origin,
		AllowCredentials:      allow,
		PreferredCredentialID: prfOpt.CredentialID,
		UserVerification:      "required",
		WithPRF:               true,
	}, cb)
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(res.PRFOutput)

	userKey, err := bwcrypto.UnwrapPRFUserKey(res.PRFOutput, prfOpt.EncryptedPrivateKey, prfOpt.EncryptedUserKey)
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(userKey)

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		return ErrLoggedOut
	}
	return v.finishUnlockLocked(userKey)
}

func (v *Vault) finishUnlockLocked(userKey []byte) error {
	userSym, err := bwcrypto.ParseSymKey(userKey)
	if err != nil {
		return err
	}
	defer userSym.Clear()

	userSec, err := memsec.NewSecret(userKey)
	if err != nil {
		return err
	}

	privSec, unwrappedOrgs, err := v.unwrapAccountKeysLocked(userSym)
	if err != nil {
		userSec.Destroy()
		return err
	}

	if v.userSymKey != nil {
		v.userSymKey.Destroy()
	}
	if v.rsaPrivKey != nil {
		v.rsaPrivKey.Destroy()
	}
	for _, s := range v.orgKeys {
		s.Destroy()
	}

	v.userSymKey = userSec
	v.rsaPrivKey = privSec
	if unwrappedOrgs != nil {
		v.orgKeys = unwrappedOrgs
	} else {
		v.orgKeys = make(map[string]*memsec.Secret)
	}
	v.state = bitwardenv1.AuthState_AUTH_STATE_UNLOCKED
	v.failedUnlockAttempts = 0
	v.unlockRetryAfter = time.Time{}
	v.resetIdleTimerLocked()
	v.startMaxLockTimerLocked()
	memsec.PurgeSecretHeap()
	return nil
}

func (v *Vault) unwrapAccountKeysLocked(userSym *bwcrypto.SymKey) (*memsec.Secret, map[string]*memsec.Secret, error) {
	if v.encRSAPrivKey == "" {
		return nil, nil, nil
	}
	privDER, err := bwcrypto.DecryptSym(v.encRSAPrivKey, userSym)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: decrypt account RSA private key: %w", err)
	}
	defer memsec.WipeBytes(privDER)

	privSec, err := memsec.NewSecret(privDER)
	if err != nil {
		return nil, nil, err
	}
	if len(v.encOrgKeys) == 0 {
		return privSec, nil, nil
	}

	rsaPriv, perr := bwcrypto.ParseRSAPrivateKey(privDER)
	if perr != nil {
		return privSec, nil, nil
	}
	unwrappedOrgs := make(map[string]*memsec.Secret, len(v.encOrgKeys))
	for orgID, encOrgKey := range v.encOrgKeys {
		okBytes, oerr := bwcrypto.DecryptRSA(encOrgKey, rsaPriv)
		if oerr != nil {
			continue
		}
		if osec, serr := memsec.NewSecret(okBytes); serr == nil {
			unwrappedOrgs[orgID] = osec
		}
		memsec.WipeBytes(okBytes)
	}
	return privSec, unwrappedOrgs, nil
}
