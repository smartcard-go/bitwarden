package fido_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/fido"
)

type stubCallbacks struct {
	pins     [][]byte
	pinIdx   int
	touches  int
	infos    int
	selected string
}

func (s *stubCallbacks) SelectDevice(_ context.Context, devices []fido.DeviceInfo) (ctap.DeviceDescriptor, error) {
	for _, d := range devices {
		if s.selected == "" || d.Descriptor.Path == s.selected || d.Descriptor.Name == s.selected {
			return d.Descriptor, nil
		}
	}
	return devices[0].Descriptor, nil
}

func (s *stubCallbacks) RequestPIN(_ context.Context, _ int) ([]byte, error) {
	if s.pinIdx >= len(s.pins) {
		return nil, errors.New("no more PINs in test stub")
	}
	p := bytes.Clone(s.pins[s.pinIdx])
	s.pinIdx++
	return p, nil
}

func (s *stubCallbacks) NotifyTouch(_ context.Context, _ string) error {
	s.touches++
	return nil
}

func (s *stubCallbacks) NotifyInfo(_ context.Context, _ string) error {
	s.infos++
	return nil
}

func TestPRFSaltForBitwarden(t *testing.T) {
	bwIn := sha256.Sum256([]byte("passwordless-login"))
	want := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), bwIn[:]...))
	if got := fido.PRFSaltForBitwarden(); got != want {
		t.Fatalf("PRFSaltForBitwarden = %x, want %x", got, want)
	}
}

func TestDiscoverAndAssertWebAuthnPRFOverHIDAndNFC(t *testing.T) {
	ctx := t.Context()

	authHID := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-test0",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "Virtual YubiKey USB",
	}, authHID.HIDHandler())

	authNFC := ctaptest.New()
	pcscSvc := pcsctest.Use(t)
	pcscSvc.AddReader("Virtual NFC Reader", &pcsctest.Card{Respond: authNFC.ISO7816Responder()})

	devs, err := fido.Discover(ctx, "auto")
	if err != nil {
		t.Fatalf("Discover(auto): %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("Discover(auto) found %d devices, want 2", len(devs))
	}
	for _, d := range devs {
		if !d.SupportsPRF {
			t.Fatalf("expected device %s to support hmac-secret PRF", d.Descriptor.Name)
		}
	}

	// Enroll PIN + hmac-secret credential on the USB HID virtual authenticator.
	client, err := ctap.OpenDescriptor(ctx, devs[0].Descriptor)
	if err != nil {
		t.Fatalf("OpenDescriptor: %v", err)
	}
	if err := client.SetPIN(ctx, []byte("246810")); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}
	pinTok, err := client.GetPINToken(ctx, []byte("246810"), ctap.PermMakeCredential, "vault.example.test")
	if err != nil {
		t.Fatalf("GetPINToken: %v", err)
	}
	cdh := sha256.Sum256([]byte("enroll"))
	mc, err := client.MakeCredential(ctx, ctap.MakeCredentialRequest{
		ClientDataHash: cdh[:],
		RP:             ctap.RelyingParty{ID: "vault.example.test", Name: "Vault"},
		User:           ctap.UserEntity{ID: []byte("user-1"), Name: "alice@example.com", DisplayName: "Alice"},
		Options:        map[string]bool{"rk": true},
		Extensions:     map[string]any{"hmac-secret": true},
		PinToken:       pinTok,
	})
	pinTok.Clear()
	_ = client.Close()
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	ad, err := ctap.ParseAuthData(mc.AuthData)
	if err != nil {
		t.Fatal(err)
	}
	credIDB64 := base64.RawURLEncoding.EncodeToString(ad.CredentialID)

	// 1) Assert with PRF enabled + one wrong PIN followed by correct PIN.
	cb := &stubCallbacks{
		pins: [][]byte{[]byte("000000"), []byte("246810")},
	}
	res1, err := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:   "Virtual YubiKey USB",
		Transport:        "hid",
		ChallengeB64URL:  base64.RawURLEncoding.EncodeToString([]byte("challenge-one")),
		RPID:             "vault.example.test",
		Origin:           "https://vault.example.test",
		UserVerification: "required",
		WithPRF:          true,
	}, cb)
	if err != nil {
		t.Fatalf("AssertWebAuthn PRF #1: %v", err)
	}
	if len(res1.PRFOutput) != 32 {
		t.Fatalf("PRFOutput len = %d, want 32", len(res1.PRFOutput))
	}
	if len(res1.LoginPayload.Extensions) != 0 {
		t.Fatalf("LoginPayload.Extensions must be empty so PRF never leaks, got %+v", res1.LoginPayload.Extensions)
	}
	if res1.CredentialIDB64 != credIDB64 {
		t.Fatalf("CredentialIDB64 = %q, want %q", res1.CredentialIDB64, credIDB64)
	}
	if cb.touches == 0 || cb.infos == 0 {
		t.Fatalf("expected touch & retry info callbacks, got touches=%d infos=%d", cb.touches, cb.infos)
	}

	// 2) Repeat assertion -> PRF output must be deterministic.
	cb2 := &stubCallbacks{pins: [][]byte{[]byte("246810")}}
	res2, err := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:  "0",
		Transport:       "hid",
		ChallengeB64URL: base64.RawURLEncoding.EncodeToString([]byte("challenge-two")),
		RPID:            "vault.example.test",
		Origin:          "https://vault.example.test",
		AllowCredentials: []bwapi.PublicKeyCredentialDescriptor{{
			Type: "public-key",
			ID:   credIDB64,
		}},
		UserVerification: "required",
		WithPRF:          true,
	}, cb2)
	if err != nil {
		t.Fatalf("AssertWebAuthn PRF #2: %v", err)
	}
	if !bytes.Equal(res1.PRFOutput, res2.PRFOutput) {
		t.Fatal("expected deterministic PRF output for same credential & salt")
	}

	// 3) WebAuthn 2FA assertion (WithPRF: false).
	cb3 := &stubCallbacks{pins: [][]byte{[]byte("246810")}}
	res2FA, err := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:  "Virtual YubiKey USB",
		Transport:       "hid",
		ChallengeB64URL: base64.RawURLEncoding.EncodeToString([]byte("2fa-challenge")),
		RPID:            "vault.example.test",
		Origin:          "https://vault.example.test",
		AllowCredentials: []bwapi.PublicKeyCredentialDescriptor{{
			Type: "public-key",
			ID:   credIDB64,
		}},
		UserVerification: "discouraged",
		WithPRF:          false,
	}, cb3)
	if err != nil {
		t.Fatalf("AssertWebAuthn 2FA: %v", err)
	}
	if len(res2FA.PRFOutput) != 0 || res2FA.TwoFactorPayload.Response.Signature == "" {
		t.Fatalf("unexpected 2FA payload: %+v", res2FA)
	}

	// 4) Strict origin <-> RPID validation must reject mismatched RPID/origin pairs.
	if _, err := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:  "Virtual YubiKey USB",
		Transport:       "hid",
		ChallengeB64URL: base64.RawURLEncoding.EncodeToString([]byte("bad-origin-chal")),
		RPID:            "vault.example.test",
		Origin:          "https://evil.example.org",
	}, nil); err == nil {
		t.Fatal("expected origin/RPID mismatch error, got nil")
	}
}

func TestConfirmPresence(t *testing.T) {
	ctx := t.Context()
	auth := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-presence0",
		VendorID:  0x1050,
		ProductID: 0x0407,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "Virtual Presence Key",
	}, auth.HIDHandler())

	if err := fido.ConfirmPresence(ctx, "", "hid"); err != nil {
		t.Fatalf("ConfirmPresence: %v", err)
	}
	if auth.WinkCount() < 1 {
		t.Fatalf("expected WinkCount >= 1, got %d", auth.WinkCount())
	}
}
