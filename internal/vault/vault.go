// Package vault manages the Bitwarden authenticated session, memguard-sealed
// cryptographic keys, encrypted vault cache, auto-lock timer, and on-demand
// decryption.
package vault

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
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
	// ErrUnlockRateLimited indicates failed unlock attempts triggered backoff cooldown.
	ErrUnlockRateLimited = errors.New("vault: too many failed unlock attempts; wait before retrying")
	// ErrMaxUnlockAttempts indicates repeated failed unlocks purged the cached session.
	ErrMaxUnlockAttempts = errors.New("vault: maximum failed unlock attempts reached; session purged")
)

// Options configures a Vault instance.
type Options struct {
	DefaultServerURL     string
	DefaultRegion        string
	AllowInsecureHTTP    bool
	LockTimeout          time.Duration
	MaxUnlockDuration    time.Duration
	MaxUnlockAttempts    int
	MaxFileSizeMB        int
	SyncInterval         time.Duration
	DeviceID             string
	DeviceName           string
	DefaultFidoTransport string
	DefaultFidoDevice    string
	HTTPClient           *http.Client
	Logger               *slog.Logger
	Now                  func() time.Time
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
	rawCiphers        []bwapi.CipherResponse
	rawTrashedCiphers []bwapi.CipherResponse
	rawFolders        []bwapi.FolderResponse
	rawOrgs           []bwapi.ProfileOrganization
	rawCollections    []bwapi.CollectionResponse
	lastSync          time.Time
	lastRevisionDate  string
	syncInterval      time.Duration

	lockTimeout          time.Duration
	lockTimer            *time.Timer
	lockTimerGen         uint64
	lockDeadline         time.Time
	maxUnlockDuration    time.Duration
	maxLockTimer         *time.Timer
	maxLockTimerGen      uint64
	maxLockDeadline      time.Time
	maxUnlockAttempts    int
	failedUnlockAttempts int
	unlockRetryAfter     time.Time
	maxFileSizeBytes     int64

	defaultServerURL     string
	defaultRegion        string
	allowInsecureHTTP    bool
	deviceID             string
	deviceName           string
	defaultFidoTransport string
	defaultFidoDevice    string
	httpClient           *http.Client
	logger               *slog.Logger
	now                  func() time.Time
}

// New constructs a new logged-out Vault.
func New(opts *Options) *Vault {
	if opts == nil {
		opts = &Options{}
	}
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
	maxMB := opts.MaxFileSizeMB
	if maxMB <= 0 {
		maxMB = 100
	}
	return &Vault{
		state:                bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT,
		orgKeys:              make(map[string]*memsec.Secret),
		encOrgKeys:           make(map[string]string),
		lockTimeout:          opts.LockTimeout,
		maxUnlockDuration:    opts.MaxUnlockDuration,
		maxUnlockAttempts:    opts.MaxUnlockAttempts,
		maxFileSizeBytes:     int64(maxMB) << 20,
		syncInterval:         opts.SyncInterval,
		defaultServerURL:     opts.DefaultServerURL,
		defaultRegion:        region,
		allowInsecureHTTP:    opts.AllowInsecureHTTP,
		deviceID:             opts.DeviceID,
		deviceName:           devName,
		defaultFidoTransport: opts.DefaultFidoTransport,
		defaultFidoDevice:    opts.DefaultFidoDevice,
		httpClient:           opts.HTTPClient,
		logger:               opts.Logger,
		now:                  nowFn,
	}
}

func (v *Vault) newAPIClient(ep bwapi.Endpoints) *bwapi.Client {
	opts := []bwapi.ClientOption{
		bwapi.WithAllowInsecureHTTP(v.allowInsecureHTTP),
	}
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

// State returns the current vault authentication state without resetting the idle timer.
func (v *Vault) State() bitwardenv1.AuthState {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.state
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
		ItemCount:   clampInt32(len(v.rawCiphers)),
		FolderCount: clampInt32(len(v.rawFolders)),
		ServerPid:   clampInt32(os.Getpid()),
		Caller:      peerToProto(caller),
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

func clampInt32(n int) int32 {
	if n < math.MinInt32 {
		return math.MinInt32
	}
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(n)
}

func peerToProto(p ipc.PeerCred) *bitwardenv1.PeerInfo {
	if p.PID == 0 && p.Comm == "" && p.Exe == "" && p.UID == 0 && p.GID == 0 {
		return nil
	}
	return &bitwardenv1.PeerInfo{
		Uid:  p.UID,
		Gid:  p.GID,
		Pid:  p.PID,
		Comm: p.Comm,
		Exe:  p.Exe,
	}
}
