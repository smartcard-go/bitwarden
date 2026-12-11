// Package fido integrates github.com/smartcard-go/ctap to discover USB HID
// and PC/SC NFC FIDO2 authenticators and execute WebAuthn assertions with the
// Level 3 PRF (hmac-secret) extension for Bitwarden passwordless login/unlock
// and WebAuthn 2FA.
package fido

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/smartcard-go/ctap"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/memsec"
)

const bitwardenPRFSaltInput = "passwordless-login"

var (
	// ErrNoDevices indicates no FIDO authenticators were discovered.
	ErrNoDevices = errors.New("fido: no FIDO authenticators found")
	// ErrPRFUnsupported indicates the selected authenticator lacks hmac-secret support.
	ErrPRFUnsupported = errors.New("fido: authenticator does not support hmac-secret (PRF)")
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

// AssertOptions configures a FIDO2 GetAssertion request.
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

// PRFSaltForBitwarden computes the 32-byte CTAP2 hmac-secret Salt1 matching
// Bitwarden's "passwordless-login" PRF input mapped per WebAuthn Level 3 §10.1.4:
//
//	bwInput  = SHA-256("passwordless-login")
//	ctapSalt = SHA-256("WebAuthn PRF\x00" || bwInput)
func PRFSaltForBitwarden() [32]byte {
	bwInput := sha256.Sum256([]byte(bitwardenPRFSaltInput))
	buf := make([]byte, 0, len("WebAuthn PRF\x00")+len(bwInput))
	buf = append(buf, "WebAuthn PRF\x00"...)
	buf = append(buf, bwInput[:]...)
	return sha256.Sum256(buf)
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
	descs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: kind})
	if err != nil {
		return nil, fmt.Errorf("fido: discover devices: %w", err)
	}
	out := make([]DeviceInfo, 0, len(descs))
	for _, d := range descs {
		di := DeviceInfo{Descriptor: d}
		if client, openErr := ctap.OpenDescriptor(ctx, d); openErr == nil {
			if info, infoErr := client.GetInfo(ctx); infoErr == nil {
				di.SupportsPRF = info.SupportsExtension("hmac-secret")
				di.HasPIN = info.Options["clientPin"]
				di.HasUV = info.Options["uv"]
			}
			_ = client.Close()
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

type webAuthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// AssertWebAuthn performs CTAP2 GetAssertion against a hardware/virtual FIDO
// authenticator, optionally evaluating WebAuthn PRF via CTAP2 hmac-secret.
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

	devices, err := Discover(ctx, opts.Transport)
	if err != nil {
		return nil, err
	}
	desc, err := SelectDevice(ctx, devices, opts.DeviceSelector, cb)
	if err != nil {
		return nil, err
	}

	var touchOnce sync.Once
	hidOpt := ctap.WithKeepAlive(func(status ctap.KeepAliveStatus) {
		if status == ctap.KeepAliveUPNeeded && cb != nil {
			touchOnce.Do(func() {
				_ = cb.NotifyTouch(ctx, fmt.Sprintf("Touch your security key (%s)...", desc.Name))
			})
		}
	})

	client, err := ctap.OpenDescriptor(ctx, desc, hidOpt)
	if err != nil {
		return nil, fmt.Errorf("fido: open %s: %w", desc.Name, err)
	}
	defer func() { _ = client.Close() }()

	info, err := client.GetInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("fido: getInfo on %s: %w", desc.Name, err)
	}
	if opts.WithPRF && !info.SupportsExtension("hmac-secret") {
		return nil, fmt.Errorf("%w (%s)", ErrPRFUnsupported, desc.Name)
	}

	allowList, err := decodeAllowList(opts.AllowCredentials)
	if err != nil {
		return nil, err
	}

	cd := webAuthnClientData{
		Type:        "webauthn.get",
		Challenge:   strings.TrimRight(opts.ChallengeB64URL, "="),
		Origin:      opts.Origin,
		CrossOrigin: false,
	}
	clientDataJSON, err := json.Marshal(cd)
	if err != nil {
		return nil, fmt.Errorf("fido: marshal clientDataJSON: %w", err)
	}
	cdHash := sha256.Sum256(clientDataJSON)

	pinToken, err := acquirePinOrUVToken(ctx, client, info, opts, cb)
	if err != nil {
		return nil, err
	}
	if pinToken != nil {
		defer pinToken.Clear()
	}

	var hmacIn *ctap.HMACSecretInput
	if opts.WithPRF {
		salt1 := PRFSaltForBitwarden()
		hmacIn = &ctap.HMACSecretInput{Salt1: salt1[:]}
	}

	if cb != nil {
		touchOnce.Do(func() {
			_ = cb.NotifyTouch(ctx, fmt.Sprintf("Touch your security key (%s) to confirm...", desc.Name))
		})
	}

	assertions, err := client.GetAssertion(ctx, ctap.GetAssertionRequest{
		RPID:           opts.RPID,
		ClientDataHash: cdHash[:],
		AllowList:      allowList,
		Options:        map[string]bool{"up": true},
		PinToken:       pinToken,
		HMACSecret:     hmacIn,
	})
	if err != nil {
		return nil, fmt.Errorf("fido: getAssertion: %w", err)
	}
	if len(assertions) == 0 {
		return nil, errors.New("fido: authenticator returned zero assertions")
	}

	selected := pickAssertion(assertions, opts.PreferredCredentialID)
	// Clear any unused HMAC secrets immediately.
	for i := range assertions {
		if &assertions[i] != selected && assertions[i].HMACSecret != nil {
			assertions[i].HMACSecret.Clear()
		}
	}

	var credID []byte
	if selected.Credential != nil && len(selected.Credential.ID) > 0 {
		credID = selected.Credential.ID
	} else if len(allowList) == 1 {
		credID = allowList[0].ID
	}
	if len(credID) == 0 {
		if selected.HMACSecret != nil {
			selected.HMACSecret.Clear()
		}
		return nil, errors.New("fido: assertion missing credential ID")
	}

	var prfOut []byte
	if opts.WithPRF {
		if selected.HMACSecret == nil || len(selected.HMACSecret.Output1) != 32 {
			if selected.HMACSecret != nil {
				selected.HMACSecret.Clear()
			}
			return nil, ErrPRFMissing
		}
		prfOut = bytes.Clone(selected.HMACSecret.Output1)
		selected.HMACSecret.Clear()
	} else if selected.HMACSecret != nil {
		selected.HMACSecret.Clear()
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	authDataB64 := base64.RawURLEncoding.EncodeToString(selected.AuthData)
	sigB64 := base64.RawURLEncoding.EncodeToString(selected.Signature)
	clientDataB64 := base64.RawURLEncoding.EncodeToString(clientDataJSON)
	var userHandleB64 string
	if selected.User != nil && len(selected.User.ID) > 0 {
		userHandleB64 = base64.RawURLEncoding.EncodeToString(selected.User.ID)
	}

	return &AssertionResult{
		CredentialIDB64: credIDB64,
		PRFOutput:       prfOut,
		LoginPayload: bwapi.WebAuthnLoginAssertionPayload{
			ID:         credIDB64,
			RawID:      credIDB64,
			Type:       "public-key",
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
			RawID:      credIDB64,
			Type:       "public-key",
			Extensions: map[string]any{},
			Response: bwapi.WebAuthnTwoFactorData{
				AuthenticatorData: authDataB64,
				ClientDataJSON:    clientDataB64,
				Signature:         sigB64,
			},
		},
	}, nil
}

func acquirePinOrUVToken(ctx context.Context, client *ctap.Client, info *ctap.AuthenticatorInfo, opts AssertOptions, cb PromptCallbacks) (*ctap.PINToken, error) {
	uvMode := strings.ToLower(strings.TrimSpace(opts.UserVerification))
	needUV := opts.WithPRF || uvMode == "required"
	preferUV := uvMode == "" || uvMode == "preferred"

	if !needUV && !preferUV {
		return nil, nil
	}

	hasUV := info.Options["uv"]
	hasPIN := info.Options["clientPin"]

	if hasUV && !hasPIN {
		if cb != nil {
			_ = cb.NotifyTouch(ctx, "Verify user presence/biometrics on your security key...")
		}
		tok, err := client.GetUVToken(ctx, ctap.PermGetAssertion, opts.RPID)
		if err == nil {
			return tok, nil
		}
		if !hasPIN {
			return nil, fmt.Errorf("fido: built-in user verification failed: %w", err)
		}
	}

	if hasPIN {
		if cb == nil {
			return nil, errors.New("fido: authenticator requires PIN but no prompt callback is configured")
		}
		const maxAttempts = 3
		for attempt := 0; attempt < maxAttempts; attempt++ {
			retries, _, rerr := client.GetPINRetries(ctx)
			if rerr != nil {
				retries = -1
			}
			pin, err := cb.RequestPIN(ctx, retries)
			if err != nil {
				return nil, err
			}
			if len(pin) == 0 {
				return nil, errors.New("fido: PIN entry canceled")
			}
			tok, err := client.GetPINToken(ctx, pin, ctap.PermGetAssertion, opts.RPID)
			memsec.WipeBytes(pin)
			if err == nil {
				return tok, nil
			}
			var se ctap.StatusError
			if errors.As(err, &se) {
				switch byte(se) {
				case ctap.StatusPINInvalid:
					if attempt+1 < maxAttempts && (retries < 0 || retries > 2) {
						_ = cb.NotifyInfo(ctx, "Incorrect FIDO PIN, try again.")
						continue
					}
					return nil, fmt.Errorf("fido: invalid PIN (%w)", err)
				case ctap.StatusPINBlocked, ctap.StatusPINAuthBlocked:
					return nil, fmt.Errorf("fido: PIN blocked (%w)", err)
				}
			}
			return nil, fmt.Errorf("fido: get PIN token: %w", err)
		}
	}

	if needUV {
		return nil, errors.New("fido: user verification is required, but authenticator has neither PIN nor UV configured")
	}
	return nil, nil
}

func decodeAllowList(raw []bwapi.PublicKeyCredentialDescriptor) ([]ctap.CredentialDescriptor, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]ctap.CredentialDescriptor, 0, len(raw))
	for _, c := range raw {
		idBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(c.ID, "="))
		if err != nil {
			return nil, fmt.Errorf("fido: decode allowCredential id: %w", err)
		}
		typ := c.Type
		if typ == "" {
			typ = "public-key"
		}
		out = append(out, ctap.CredentialDescriptor{
			Type:       typ,
			ID:         idBytes,
			Transports: c.Transports,
		})
	}
	return out, nil
}

func pickAssertion(assertions []ctap.Assertion, preferredCredB64 string) *ctap.Assertion {
	if preferredCredB64 != "" {
		if want, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(preferredCredB64, "=")); err == nil {
			for i := range assertions {
				if assertions[i].Credential != nil && bytes.Equal(assertions[i].Credential.ID, want) {
					return &assertions[i]
				}
			}
		}
	}
	return &assertions[0]
}
