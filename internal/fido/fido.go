// Package fido adapts github.com/smartcard-go/webauthn (backed by
// github.com/smartcard-go/ctap) for Bitwarden passwordless FIDO2 PRF
// login/unlock and WebAuthn 2FA.
package fido

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/webauthn"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
)

const bitwardenPRFSaltInput = "passwordless-login"

var (
	// ErrNoDevices indicates no FIDO authenticators were discovered.
	ErrNoDevices = webauthn.ErrNoDevices
	// ErrPRFUnsupported indicates the selected authenticator lacks hmac-secret support.
	ErrPRFUnsupported = webauthn.ErrPRFUnsupported
	// ErrPRFMissing indicates the authenticator did not return an hmac-secret output.
	ErrPRFMissing = errors.New("fido: authenticator omitted hmac-secret PRF output")
)

// DeviceInfo describes a discovered FIDO2 authenticator and its PRF capability.
type DeviceInfo struct {
	Descriptor  ctap.DeviceDescriptor
	SupportsPRF bool
	HasPIN      bool
	HasUV       bool
}

// PromptCallbacks bridges server-side FIDO hardware interactions to an
// interactive client (such as a Connect-RPC bidirectional stream).
type PromptCallbacks interface {
	SelectDevice(ctx context.Context, devices []DeviceInfo) (ctap.DeviceDescriptor, error)
	RequestPIN(ctx context.Context, retriesLeft int) ([]byte, error)
	NotifyTouch(ctx context.Context, message string) error
	NotifyInfo(ctx context.Context, message string) error
}

// AssertOptions configures a WebAuthn authentication request.
type AssertOptions struct {
	DeviceSelector        string
	Transport             string
	ChallengeB64URL       string
	RPID                  string
	Origin                string
	AllowCredentials      []bwapi.PublicKeyCredentialDescriptor
	PreferredCredentialID string
	UserVerification      string
	WithPRF               bool
}

// AssertionResult contains the signed WebAuthn payloads (stripped of PRF data)
// and, when WithPRF is true, the raw 32-byte PRF output (to be sealed/wiped by
// the caller).
type AssertionResult struct {
	LoginPayload     bwapi.WebAuthnLoginAssertionPayload
	TwoFactorPayload bwapi.WebAuthnTwoFactorPayload
	CredentialIDB64  string
	PRFOutput        []byte
}

// BitwardenPRFInput returns the 32-byte WebAuthn PRF input used by Bitwarden
// passwordless login: SHA-256("passwordless-login").
func BitwardenPRFInput() []byte {
	sum := sha256.Sum256([]byte(bitwardenPRFSaltInput))
	return sum[:]
}

// PRFSaltForBitwarden computes the 32-byte CTAP2 hmac-secret Salt1 matching
// Bitwarden's "passwordless-login" PRF input mapped per WebAuthn Level 3 §10.1.4:
//
//	bwInput  = SHA-256("passwordless-login")
//	ctapSalt = SHA-256("WebAuthn PRF\x00" || bwInput)
func PRFSaltForBitwarden() [32]byte {
	return webauthn.DerivePRFSalt(BitwardenPRFInput())
}

// ParseTransport parses a transport string ("auto", "hid", "nfc").
func ParseTransport(t string) (ctap.TransportKind, error) {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "", "auto":
		return ctap.TransportAuto, nil
	case "hid", "usb":
		return ctap.TransportHID, nil
	case "nfc", "pcsc":
		return ctap.TransportNFC, nil
	default:
		return "", fmt.Errorf("fido: invalid transport %q (want auto, hid, or nfc)", t)
	}
}

func fromWebAuthnDevices(devs []webauthn.DeviceInfo) []DeviceInfo {
	out := make([]DeviceInfo, 0, len(devs))
	for i := range devs {
		d := &devs[i]
		di := DeviceInfo{Descriptor: d.Descriptor}
		if d.Info != nil {
			di.SupportsPRF = d.Info.SupportsExtension("hmac-secret")
			di.HasPIN = d.Info.Options["clientPin"]
			di.HasUV = d.Info.Options["uv"]
		}
		out = append(out, di)
	}
	return out
}

// Discover enumerates FIDO authenticators and probes GetInfo for PRF capability.
func Discover(ctx context.Context, transport string) ([]DeviceInfo, error) {
	kind, err := ParseTransport(transport)
	if err != nil {
		return nil, err
	}
	devs, err := webauthn.New(webauthn.WithTransport(kind)).Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("fido: discover devices: %w", err)
	}
	return fromWebAuthnDevices(devs), nil
}

// SelectDevice chooses a FIDO authenticator by selector (index, path, serial,
// or unique substring) via ctap.SelectDevice, or delegates to cb.SelectDevice
// when empty and multiple devices exist.
func SelectDevice(ctx context.Context, devices []DeviceInfo, selector string, cb PromptCallbacks) (ctap.DeviceDescriptor, error) {
	if len(devices) == 0 {
		return ctap.DeviceDescriptor{}, ErrNoDevices
	}
	sel := strings.TrimSpace(selector)
	if sel == "" {
		if len(devices) == 1 {
			return devices[0].Descriptor, nil
		}
		if cb == nil {
			return ctap.DeviceDescriptor{}, fmt.Errorf("fido: %d authenticators found; specify --device", len(devices))
		}
		return cb.SelectDevice(ctx, devices)
	}

	descs := make([]ctap.DeviceDescriptor, len(devices))
	for i, d := range devices {
		descs[i] = d.Descriptor
	}
	return ctap.SelectDevice(descs, sel)
}

// AssertWebAuthn performs a WebAuthn GetAssertion via smartcard-go/webauthn,
// optionally evaluating WebAuthn Level 3 PRF for Bitwarden vault decryption.
func AssertWebAuthn(ctx context.Context, opts *AssertOptions, cb PromptCallbacks) (*AssertionResult, error) {
	if opts == nil {
		return nil, errors.New("fido: options must not be nil")
	}
	if opts.ChallengeB64URL == "" {
		return nil, errors.New("fido: challenge must not be empty")
	}
	if opts.RPID == "" {
		return nil, errors.New("fido: rpId must not be empty")
	}
	if opts.Origin == "" {
		return nil, errors.New("fido: origin must not be empty")
	}

	kind, err := ParseTransport(opts.Transport)
	if err != nil {
		return nil, err
	}
	challengeBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(opts.ChallengeB64URL, "="))
	if err != nil {
		return nil, fmt.Errorf("fido: decode challenge: %w", err)
	}
	allowList, err := decodeAllowList(opts.AllowCredentials)
	if err != nil {
		return nil, err
	}

	prefID := strings.TrimRight(opts.PreferredCredentialID, "=")
	clientOpts := []webauthn.ClientOption{
		webauthn.WithTransport(kind),
		webauthn.WithInteraction(buildWebAuthnCallbacks(prefID, cb)),
	}
	if sel := strings.TrimSpace(opts.DeviceSelector); sel != "" {
		clientOpts = append(clientOpts, webauthn.WithDeviceSelector(sel))
	}

	uv := opts.UserVerification
	if opts.WithPRF && uv == "" {
		uv = webauthn.UserVerificationRequired
	}

	reqOpts := webauthn.RequestOptions{
		Challenge:        webauthn.Base64URL(challengeBytes),
		RPID:             opts.RPID,
		AllowCredentials: allowList,
		UserVerification: uv,
	}
	if opts.WithPRF {
		reqOpts.Extensions.PRF = &webauthn.PRFInputs{
			Eval: &webauthn.PRFValues{
				First: BitwardenPRFInput(),
			},
		}
	}

	webClient := webauthn.New(clientOpts...)
	cred, err := webClient.Get(ctx, opts.Origin, reqOpts)
	if err != nil {
		return nil, err
	}
	defer cred.Clear()

	var prfOut []byte
	if opts.WithPRF {
		prf := cred.ClientExtensionResults.PRF
		if prf == nil || prf.Results == nil || len(prf.Results.First) != 32 {
			return nil, ErrPRFMissing
		}
		prfOut = bytes.Clone(prf.Results.First)
	}

	rpCred := cred.ForRelyingParty()
	if rpCred == nil || rpCred.ID == "" {
		return nil, errors.New("fido: assertion missing credential ID")
	}

	credIDB64 := rpCred.ID
	rawIDB64 := rpCred.RawID.String()
	if rawIDB64 == "" {
		rawIDB64 = credIDB64
	}
	credType := rpCred.Type
	if credType == "" {
		credType = webauthn.CredentialTypePublicKey
	}

	authDataB64 := rpCred.Response.AuthenticatorData.String()
	sigB64 := rpCred.Response.Signature.String()
	clientDataB64 := rpCred.Response.ClientDataJSON.String()
	userHandleB64 := rpCred.Response.UserHandle.String()

	return &AssertionResult{
		CredentialIDB64: credIDB64,
		PRFOutput:       prfOut,
		LoginPayload: bwapi.WebAuthnLoginAssertionPayload{
			ID:         credIDB64,
			RawID:      rawIDB64,
			Type:       credType,
			Extensions: map[string]any{},
			Response: bwapi.WebAuthnLoginAssertionData{
				AuthenticatorData: authDataB64,
				Signature:         sigB64,
				ClientDataJSON:    clientDataB64,
				UserHandle:        userHandleB64,
			},
		},
		TwoFactorPayload: bwapi.WebAuthnTwoFactorPayload{
			ID:         credIDB64,
			RawID:      rawIDB64,
			Type:       credType,
			Extensions: map[string]any{},
			Response: bwapi.WebAuthnTwoFactorData{
				AuthenticatorData: authDataB64,
				ClientDataJSON:    clientDataB64,
				Signature:         sigB64,
			},
		},
	}, nil
}

func buildWebAuthnCallbacks(prefID string, cb PromptCallbacks) *webauthn.Callbacks {
	var attempts int
	var touchOnce sync.Once
	return &webauthn.Callbacks{
		OnSelectDevice: func(ctx context.Context, devs []webauthn.DeviceInfo) (webauthn.DeviceInfo, error) {
			return selectWebAuthnDevice(ctx, devs, cb)
		},
		OnPromptPIN: func(ctx context.Context, info webauthn.PINPromptInfo) ([]byte, error) {
			return promptWebAuthnPIN(ctx, &info, &attempts, cb)
		},
		OnTouch: func(ctx context.Context, dev webauthn.DeviceInfo) {
			notifyWebAuthnTouch(ctx, &dev, &touchOnce, cb)
		},
		OnSelectCredential: func(_ context.Context, candidates []webauthn.CredentialCandidate) (webauthn.CredentialCandidate, error) {
			return selectWebAuthnCredential(candidates, prefID)
		},
	}
}

func selectWebAuthnDevice(ctx context.Context, devs []webauthn.DeviceInfo, cb PromptCallbacks) (webauthn.DeviceInfo, error) {
	if len(devs) == 0 {
		return webauthn.DeviceInfo{}, ErrNoDevices
	}
	if cb == nil {
		return webauthn.DeviceInfo{}, fmt.Errorf("fido: %d authenticators found; specify --device", len(devs))
	}
	chosen, err := cb.SelectDevice(ctx, fromWebAuthnDevices(devs))
	if err != nil {
		return webauthn.DeviceInfo{}, err
	}
	for i := range devs {
		d := &devs[i]
		if (chosen.Path != "" && d.Path == chosen.Path) || (chosen.Path == "" && d.Name == chosen.Name) {
			return *d, nil
		}
	}
	return devs[0], nil
}

func promptWebAuthnPIN(ctx context.Context, info *webauthn.PINPromptInfo, attempts *int, cb PromptCallbacks) ([]byte, error) {
	if cb == nil {
		return nil, errors.New("fido: authenticator requires PIN but no prompt callback is configured")
	}
	*attempts++
	if info.LastAttemptFail {
		if *attempts > 3 || (info.Retries >= 0 && info.Retries <= 2) {
			return nil, errors.New("fido: too many incorrect PIN attempts")
		}
		_ = cb.NotifyInfo(ctx, "Incorrect FIDO PIN, try again.")
	}
	pin, perr := cb.RequestPIN(ctx, info.Retries)
	if perr != nil {
		return nil, perr
	}
	if len(pin) == 0 {
		return nil, errors.New("fido: PIN entry canceled")
	}
	return pin, nil
}

func notifyWebAuthnTouch(ctx context.Context, dev *webauthn.DeviceInfo, touchOnce *sync.Once, cb PromptCallbacks) {
	if cb == nil {
		return
	}
	name := dev.Name
	if name == "" {
		name = "security key"
	}
	touchOnce.Do(func() {
		_ = cb.NotifyTouch(ctx, fmt.Sprintf("Touch your security key (%s) to confirm...", name))
	})
}

func selectWebAuthnCredential(candidates []webauthn.CredentialCandidate, prefID string) (webauthn.CredentialCandidate, error) {
	if len(candidates) == 0 {
		return webauthn.CredentialCandidate{}, webauthn.ErrNoCredentials
	}
	if prefID != "" {
		for _, cand := range candidates {
			if cand.ID.String() == prefID {
				return cand, nil
			}
		}
	}
	return candidates[0], nil
}

func decodeAllowList(raw []bwapi.PublicKeyCredentialDescriptor) ([]webauthn.CredentialDescriptor, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]webauthn.CredentialDescriptor, 0, len(raw))
	for _, c := range raw {
		idBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(c.ID, "="))
		if err != nil {
			return nil, fmt.Errorf("fido: decode allowCredential id: %w", err)
		}
		typ := c.Type
		if typ == "" {
			typ = webauthn.CredentialTypePublicKey
		}
		out = append(out, webauthn.CredentialDescriptor{
			Type:       typ,
			ID:         webauthn.Base64URL(idBytes),
			Transports: append([]string(nil), c.Transports...),
		})
	}
	return out, nil
}

// ConfirmPresence discovers a FIDO2 authenticator, blinks its LED as a best-effort
// cue, and requires physical touch confirmation via CTAP 2.1 authenticatorSelection.
func ConfirmPresence(ctx context.Context, deviceSelector, transport string) error {
	kind, err := ParseTransport(transport)
	if err != nil {
		return err
	}
	descs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: kind})
	if err != nil {
		return fmt.Errorf("fido: discover authenticators: %w", err)
	}
	if len(descs) == 0 {
		return ErrNoDevices
	}

	var chosen ctap.DeviceDescriptor
	if sel := strings.TrimSpace(deviceSelector); sel != "" {
		chosen, err = ctap.SelectDevice(descs, sel)
		if err != nil {
			return err
		}
	} else {
		chosen = descs[0]
	}

	client, err := ctap.OpenDescriptor(ctx, chosen)
	if err != nil {
		return fmt.Errorf("fido: open authenticator %s: %w", chosen.Name, err)
	}
	defer func() { _ = client.Close() }()

	_ = client.Wink(ctx)
	return ConfirmPresenceWithClient(ctx, client)
}

// ConfirmPresenceWithClient performs CTAP 2.1 physical presence selection on client.
func ConfirmPresenceWithClient(ctx context.Context, client *ctap.Client) error {
	if client == nil {
		return errors.New("fido: CTAP client must not be nil")
	}
	if err := client.Selection(ctx); err != nil {
		return fmt.Errorf("fido: authenticator presence confirmation failed: %w", err)
	}
	return nil
}
