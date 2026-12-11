package bwcrypto_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

func TestKDFAndStretchKey(t *testing.T) {
	pw := []byte("correct-horse-battery-staple")
	email := "  Alice@Example.COM "

	mk1, err := bwcrypto.DeriveMasterKey(pw, email, bwcrypto.KDFParams{
		Type:       bwcrypto.KDFTypePBKDF2,
		Iterations: 1000,
	})
	if err != nil {
		t.Fatalf("DeriveMasterKey PBKDF2: %v", err)
	}
	mk2, err := bwcrypto.DeriveMasterKey(pw, "alice@example.com", bwcrypto.KDFParams{
		Type:       bwcrypto.KDFTypePBKDF2,
		Iterations: 1000,
	})
	if err != nil || !bytes.Equal(mk1, mk2) {
		t.Fatalf("email normalization failed: err=%v equal=%v", err, bytes.Equal(mk1, mk2))
	}

	mkArgon, err := bwcrypto.DeriveMasterKey(pw, email, bwcrypto.KDFParams{
		Type:        bwcrypto.KDFTypeArgon2id,
		Iterations:  2,
		MemoryMB:    16,
		Parallelism: 2,
	})
	if err != nil || len(mkArgon) != 32 {
		t.Fatalf("DeriveMasterKey Argon2id: len=%d err=%v", len(mkArgon), err)
	}

	hash, err := bwcrypto.MasterPasswordHash(mk1, pw)
	if err != nil || hash == "" {
		t.Fatalf("MasterPasswordHash: %v", err)
	}

	sym, err := bwcrypto.StretchKey(mk1)
	if err != nil {
		t.Fatalf("StretchKey: %v", err)
	}
	defer sym.Clear()
	if len(sym.Enc) != 32 || len(sym.Mac) != 32 || bytes.Equal(sym.Enc, sym.Mac) {
		t.Fatalf("unexpected StretchKey output: enc=%d mac=%d", len(sym.Enc), len(sym.Mac))
	}
}

func TestEncStringRoundTripAndTamperDetection(t *testing.T) {
	rawKey := make([]byte, 64)
	_, _ = rand.Read(rawKey)
	sym, err := bwcrypto.ParseSymKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	defer sym.Clear()

	plain := []byte("vault-item-secret-value-1234567890")
	enc, err := bwcrypto.EncryptSym(plain, sym)
	if err != nil {
		t.Fatalf("EncryptSym: %v", err)
	}
	if !strings.HasPrefix(enc, "2.") {
		t.Fatalf("expected type 2 EncString, got %q", enc)
	}

	dec, err := bwcrypto.DecryptSym(enc, sym)
	if err != nil || !bytes.Equal(dec, plain) {
		t.Fatalf("DecryptSym = (%q, %v), want %q", dec, err, plain)
	}

	// Tamper with ciphertext character inside the middle part.
	parts := strings.Split(enc[2:], "|")
	ctBytes := []byte(parts[1])
	if ctBytes[0] == 'A' {
		ctBytes[0] = 'B'
	} else {
		ctBytes[0] = 'A'
	}
	tampered := "2." + parts[0] + "|" + string(ctBytes) + "|" + parts[2]
	if _, err := bwcrypto.DecryptSym(tampered, sym); err == nil {
		t.Fatal("expected MAC verification failure on tampered ciphertext")
	}
}

func TestPRFUnwrapRoundTrip(t *testing.T) {
	prfOut := make([]byte, 32)
	_, _ = rand.Read(prfOut)

	userKey := make([]byte, 64)
	_, _ = rand.Read(userKey)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	prfSym, err := bwcrypto.StretchKey(prfOut)
	if err != nil {
		t.Fatal(err)
	}
	defer prfSym.Clear()

	encPriv, err := bwcrypto.EncryptSym(privDER, prfSym)
	if err != nil {
		t.Fatal(err)
	}
	encUserKey, err := bwcrypto.EncryptRSAOAEP_SHA1(userKey, &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	got, err := bwcrypto.UnwrapPRFUserKey(prfOut, encPriv, encUserKey)
	if err != nil {
		t.Fatalf("UnwrapPRFUserKey: %v", err)
	}
	if !bytes.Equal(got, userKey) {
		t.Fatal("unwrapped user key mismatch")
	}

	// Wrong PRF output must fail MAC verification cleanly.
	wrongPRF := bytes.Clone(prfOut)
	wrongPRF[0] ^= 0xff
	if _, err := bwcrypto.UnwrapPRFUserKey(wrongPRF, encPriv, encUserKey); err == nil {
		t.Fatal("expected wrong PRF key to fail")
	}
}

func TestGenerateTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238 SHA1 test secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	// At t=59, 8-digit SHA1 TOTP MUST be "94287082".
	uri := "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1"
	code, period, rem, err := bwcrypto.GenerateTOTP(uri, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	if code != "94287082" || period != 30 || rem != 1 {
		t.Fatalf("got code=%q period=%d rem=%d, want 94287082 30 1", code, period, rem)
	}

	// Raw base32 without padding, spaces tolerated.
	code6, _, _, err := bwcrypto.GenerateTOTP("gezd gnbv gy3t qojq", time.Unix(59, 0).UTC())
	if err != nil || len(code6) != 6 {
		t.Fatalf("raw base32 TOTP = (%q, %v)", code6, err)
	}
}
