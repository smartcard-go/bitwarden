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
	"strconv"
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
	out := make([]DeviceInfo, 0, len(devs))
	for _, d := range devs {
		di := DeviceInfo{Descriptor: d.Descriptor}
		if d.Info != nil {
			di.SupportsPRF = d.Info.SupportsExtension("hmac-secret")
			di.HasPIN = d.Info.Options["clientPin"]
			di.HasUV = d.Info.Options["uv"]
		}
		out = append(out, di)
	}
	return out, nil
}

// SelectDevice chooses a FIDO authenticator by selector (index, path, serial,
// or unique substring) or delegates to cb.SelectDevice when ambiguous.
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

	// 1. Exact path or serial match.
	for _, d := range devices {
		if d.Descriptor.Path == sel || (d.Descriptor.Serial != "" && d.Descriptor.Serial == sel) {
			return d.Descriptor, nil
		}
	}
	// 2. Numeric index match.
	if idx, err := strconv.Atoi(sel); err == nil {
		for _, d := range devices {
			if d.Descriptor.Index == idx {
				return d.Descriptor, nil
			}
		}
		if idx >= 0 && idx < len(devices) {
			return devices[idx].Descriptor, nil
		}
		return ctap.DeviceDescriptor{}, fmt.Errorf("fido: no device at index %d", idx)
	}
	// 3. Unique case-insensitive substring match across name/path/serial/manufacturer.
	lower := strings.ToLower(sel)
	var matches []ctap.DeviceDescriptor
	for _, d := range devices {
		haystack := strings.ToLower(strings.Join([]string{
			d.Descriptor.Name,
			d.Descriptor.Manufacturer,
			d.Descriptor.Serial,
			d.Descriptor.Path,
			string(d.Descriptor.Transport),
		}, " "))
		if strings.Contains(haystack, lower) {
			matches = append(matches, d.Descriptor)
		}
	}
	switch len(matches) {
	case 0:
		return ctap.DeviceDescriptor{}, fmt.Errorf("fido: no authenticator matches %q", sel)
	case 1:
		return matches[0], nil
	default:
		return ctap.DeviceDescriptor{}, fmt.Errorf("fido: %q matches %d authenticators; be more specific", sel, len(matches))
	}
}

// AssertWebAuthn performs a WebAuthn GetAssertion via smartcard-go/webauthn,
// optionally evaluating WebAuthn Level 3 PRF for Bitwarden vault decryption.
func AssertWebAuthn(ctx context.Context, opts AssertOptions, cb PromptCallbacks) (*AssertionResult, error) {
	if opts.ChallengeB64URL == "" {
		return nil, errors.New("fido: challenge must not be empty")
	}
	if opts.RPID == "" {
		return nil, errors.New("fido: rpId must not be empty")
	}
	if opts.Origin == "" {
		return nil, errors.New("fido: origin must not be empty")
	}

	challengeBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(opts.ChallengeB64URL, "="))
	if err != nil {
		return nil, fmt.Errorf("fido: decode challenge: %w", err)
	}
	allowList, err := decodeAllowList(opts.AllowCredentials)
	if err != nil {
		return nil, err
	}

	devices, err := Discover(ctx, opts.Transport)
	if err != nil {
		return nil, err
	}
	desc, err := SelectDevice(ctx, devices, opts.DeviceSelector, cb)
	if err != nil {
		return nil, err
	}

	var attempts int
	var touchOnce sync.Once
	prefID := strings.TrimRight(opts.PreferredCredentialID, "=")

	clientOpts := []webauthn.ClientOption{
		webauthn.WithTransport(desc.Transport),
		webauthn.WithInteraction(&webauthn.Callbacks{
			OnSelectDevice: func(_ context.Context, devs []webauthn.DeviceInfo) (webauthn.DeviceInfo, error) {
				if len(devs) == 0 {
					return webauthn.DeviceInfo{}, ErrNoDevices
				}
				for _, d := range devs {
					if (desc.Path != "" && d.Path == desc.Path) || (desc.Path == "" && d.Name == desc.Name) {
						return d, nil
					}
				}
				return devs[0], nil
			},
			OnPromptPIN: func(ctx context.Context, info webauthn.PINPromptInfo) ([]byte, error) {
				if cb == nil {
					return nil, errors.New("fido: authenticator requires PIN but no prompt callback is configured")
				}
				attempts++
				if info.LastAttemptFail {
					if attempts > 3 || (info.Retries >= 0 && info.Retries <= 2) {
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
			},
			OnTouch: func(ctx context.Context, dev webauthn.DeviceInfo) {
				if cb == nil {
					return
				}
				name := dev.Name
				if name == "" {
					name = desc.Name
				}
				touchOnce.Do(func() {
					_ = cb.NotifyTouch(ctx, fmt.Sprintf("Touch your security key (%s) to confirm...", name))
				})
			},
			OnSelectCredential: func(_ context.Context, candidates []webauthn.CredentialCandidate) (webauthn.CredentialCandidate, error) {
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
			},
		}),
	}
	if desc.Path != "" {
		clientOpts = append(clientOpts, webauthn.WithDeviceSelector(desc.Path))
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
