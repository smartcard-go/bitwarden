// Package vault manages the Bitwarden authenticated session, memguard-sealed
// cryptographic keys, encrypted vault cache, auto-lock timer, and on-demand
// decryption.
package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/ipc"
	"github.com/smartcard-go/bitwarden/internal/memsec"
)

var (
	// ErrLoggedOut indicates the server is not logged into any Bitwarden account.
	ErrLoggedOut = errors.New("vault: not logged in")
	// ErrLocked indicates the vault is locked and must be unlocked before reading items.
	ErrLocked = errors.New("vault: vault is locked")
	// ErrItemNotFound indicates no vault item matched the query.
	ErrItemNotFound = errors.New("vault: item not found")
	// ErrAmbiguousItem indicates multiple vault items matched the query name.
	ErrAmbiguousItem = errors.New("vault: multiple items match query")
	// ErrFieldNotFound indicates the requested field does not exist on the item.
	ErrFieldNotFound = errors.New("vault: field not found")
	// ErrNoTOTP indicates the item has no TOTP secret configured.
	ErrNoTOTP = errors.New("vault: item has no TOTP secret")
	// ErrNoPRFUnlock indicates this session does not have cached FIDO2 PRF unlock data.
	ErrNoPRFUnlock = errors.New("vault: FIDO2 PRF unlock data is not available for this session")
	// ErrNoPasswordUnlock indicates this session does not have cached password unlock data.
	ErrNoPasswordUnlock = errors.New("vault: master password unlock data is not available for this session")
)

// Options configures a Vault instance.
type Options struct {
	DefaultServerURL  string
	DefaultRegion     string
	AllowInsecureHTTP bool
	LockTimeout       time.Duration
	MaxUnlockDuration time.Duration
	DeviceID          string
	DeviceName        string
	HTTPClient        *http.Client
	Logger            *slog.Logger
	Now               func() time.Time
}

// PendingPasswordLogin holds sealed intermediate state while awaiting a 2FA challenge.
type PendingPasswordLogin struct {
	email          string
	endpoints      bwapi.Endpoints
	client         *bwapi.Client
	kdf            bwcrypto.KDFParams
	masterKey      *memsec.Secret
	masterPassHash *memsec.Secret
	twoFactorErr   *bwapi.TwoFactorRequiredError
}

// Clear destroys sealed secrets held by an aborted PendingPasswordLogin.
func (p *PendingPasswordLogin) Clear() {
	if p == nil {
		return
	}
	if p.masterKey != nil {
		p.masterKey.Destroy()
	}
	if p.masterPassHash != nil {
		p.masterPassHash.Destroy()
	}
}

// TwoFactorError returns the Bitwarden 2FA challenge details.
func (p *PendingPasswordLogin) TwoFactorError() *bwapi.TwoFactorRequiredError {
	if p == nil {
		return nil
	}
	return p.twoFactorErr
}

// Endpoints returns the Bitwarden endpoints for the pending login.
func (p *PendingPasswordLogin) Endpoints() bwapi.Endpoints {
	if p == nil {
		return bwapi.Endpoints{}
	}
	return p.endpoints
}

// Vault holds the encrypted vault cache and memguard-sealed session keys.
type Vault struct {
	mu           sync.RWMutex
	state        bitwardenv1.AuthState
	email        string
	endpoints    bwapi.Endpoints
	authMethod   bitwardenv1.AuthMethod
	kdf          bwcrypto.KDFParams
	userSymKey   *memsec.Secret
	rsaPrivKey   *memsec.Secret
	orgKeys      map[string]*memsec.Secret
	accessToken  *memsec.Secret
	refreshToken *memsec.Secret
	tokenExpiry  time.Time

	// Ciphertext-only unlock material preserved while locked.
	encProtectedKey string
	encRSAPrivKey   string
	encOrgKeys      map[string]string
	encPRFOption    *bwapi.WebAuthnPrfOption
	prfRPID         string

	// Vault cache stored encrypted in memory; decrypted on demand per RPC.
	rawCiphers []bwapi.CipherResponse
	rawFolders []bwapi.FolderResponse
	lastSync   time.Time

	lockTimeout       time.Duration
	lockTimer         *time.Timer
	lockTimerGen      uint64
	lockDeadline      time.Time
	maxUnlockDuration time.Duration
	maxLockTimer      *time.Timer
	maxLockTimerGen   uint64
	maxLockDeadline   time.Time

	defaultServerURL  string
	defaultRegion     string
	allowInsecureHTTP bool
	deviceID          string
	deviceName        string
	httpClient        *http.Client
	logger            *slog.Logger
	now               func() time.Time
}

// New constructs a new logged-out Vault.
func New(opts Options) *Vault {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	devName := opts.DeviceName
	if devName == "" {
		if host, err := os.Hostname(); err == nil && host != "" {
			devName = "bitwarden-cli@" + host
		} else {
			devName = "bitwarden-cli"
		}
	}
	region := opts.DefaultRegion
	if region == "" && opts.DefaultServerURL == "" {
		region = "us"
	}
	return &Vault{
		state:             bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT,
		orgKeys:           make(map[string]*memsec.Secret),
		encOrgKeys:        make(map[string]string),
		lockTimeout:       opts.LockTimeout,
		maxUnlockDuration: opts.MaxUnlockDuration,
		defaultServerURL:  opts.DefaultServerURL,
		defaultRegion:     region,
		allowInsecureHTTP: opts.AllowInsecureHTTP,
		deviceID:          opts.DeviceID,
		deviceName:        devName,
		httpClient:        opts.HTTPClient,
		logger:            opts.Logger,
		now:               nowFn,
	}
}

func (v *Vault) newAPIClient(ep bwapi.Endpoints) *bwapi.Client {
	var opts []bwapi.ClientOption
	if v.httpClient != nil {
		opts = append(opts, bwapi.WithHTTPClient(v.httpClient))
	}
	return bwapi.NewClient(ep, opts...)
}

func (v *Vault) resolveEndpoints(serverURL, region string) (bwapi.Endpoints, error) {
	if serverURL == "" && region == "" {
		serverURL = v.defaultServerURL
		region = v.defaultRegion
	}
	return bwapi.ResolveEndpointsWithOptions(serverURL, region, bwapi.EndpointOptions{
		AllowInsecureHTTP: v.allowInsecureHTTP,
	})
}

// WithSymKey opens the sealed user or organization symmetric key enclave and
// executes fn inside memsec.DoSecret, wiping the opened buffer on return.
func (v *Vault) WithSymKey[T any](orgID string, fn func(key *bwcrypto.SymKey) (T, error)) (T, error) {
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
	sec := v.userSymKey
	if orgID != "" {
		var ok bool
		sec, ok = v.orgKeys[orgID]
		if !ok || sec == nil {
			v.mu.Unlock()
			return zero, fmt.Errorf("vault: missing decryption key for organization %s", orgID)
		}
	}
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	return sec.OpenDo(func(plain []byte) (T, error) {
		sym, err := bwcrypto.ParseSymKey(plain)
		if err != nil {
			var z T
			return z, err
		}
		defer sym.Clear()
		return fn(sym)
	})
}

// Status returns a snapshot of the vault authentication status without resetting
// the idle lock timer.
func (v *Vault) Status(caller ipc.PeerCred) *bitwardenv1.AuthStatus {
	v.mu.RLock()
	defer v.mu.RUnlock()

	st := &bitwardenv1.AuthStatus{
		State:       v.state,
		Email:       v.email,
		ServerUrl:   v.endpoints.Vault,
		AuthMethod:  v.authMethod,
		ItemCount:   int32(len(v.rawCiphers)),
		FolderCount: int32(len(v.rawFolders)),
		ServerPid:   int32(os.Getpid()),
		Caller:      caller.ToProto(),
	}
	if !v.lastSync.IsZero() {
		st.LastSync = timestamppb.New(v.lastSync)
	}
	if v.state == bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		if expires := earliestNonZero(v.lockDeadline, v.maxLockDeadline); !expires.IsZero() {
			st.LockExpiresAt = timestamppb.New(expires)
		}
	}
	return st
}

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
	return nil, nil
}

// CompletePasswordLogin2FA submits a 2FA code or new-device OTP for pending.
func (v *Vault) CompletePasswordLogin2FA(ctx context.Context, pending *PendingPasswordLogin, provider int, code string, remember, isNewDeviceOTP bool) error {
	if pending == nil {
		return errors.New("vault: no pending password login")
	}

	passHash, err := pending.masterPassHash.OpenDo(func(plain []byte) (string, error) {
		return string(plain), nil
	})
	if err != nil {
		return err
	}

	in := bwapi.PasswordLoginInput{
		Email:            pending.email,
		MasterPassHash:   passHash,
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

	tokResp, err := pending.client.TokenPassword(ctx, in)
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
			v.logger.Warn("initial vault sync after password login failed", "error", err)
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

	res, err := fido.AssertWebAuthn(ctx, fido.AssertOptions{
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

	tokResp, err := client.TokenWebAuthn(ctx, bwapi.WebAuthnLoginInput{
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
			v.logger.Warn("initial vault sync after FIDO PRF login failed", "error", err)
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
	atSec, err := memsec.NewSecret([]byte(tok.AccessToken))
	if err != nil {
		userSec.Destroy()
		return err
	}
	var rtSec *memsec.Secret
	if tok.RefreshToken != "" {
		rtSec, err = memsec.NewSecret([]byte(tok.RefreshToken))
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

	res, err := fido.AssertWebAuthn(ctx, fido.AssertOptions{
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

	var privSec *memsec.Secret
	var unwrappedOrgs map[string]*memsec.Secret
	if v.encRSAPrivKey != "" {
		privDER, err := bwcrypto.DecryptSym(v.encRSAPrivKey, userSym)
		if err != nil {
			userSec.Destroy()
			return fmt.Errorf("vault: decrypt account RSA private key: %w", err)
		}
		privSec, err = memsec.NewSecret(privDER)
		if err == nil && len(v.encOrgKeys) > 0 {
			rsaPriv, perr := bwcrypto.ParseRSAPrivateKey(privDER)
			if perr == nil {
				unwrappedOrgs = make(map[string]*memsec.Secret, len(v.encOrgKeys))
				for orgID, encOrgKey := range v.encOrgKeys {
					okBytes, oerr := bwcrypto.DecryptRSA(encOrgKey, rsaPriv)
					if oerr == nil {
						if osec, serr := memsec.NewSecret(okBytes); serr == nil {
							unwrappedOrgs[orgID] = osec
						}
						memsec.WipeBytes(okBytes)
					}
				}
			}
		}
		memsec.WipeBytes(privDER)
		if err != nil {
			userSec.Destroy()
			return err
		}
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
	v.resetIdleTimerLocked()
	v.startMaxLockTimerLocked()
	memsec.PurgeSecretHeap()
	return nil
}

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
	v.rawFolders = nil
	v.lastSync = time.Time{}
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
