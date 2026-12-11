package bwcrypto

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/smartcard-go/bitwarden/internal/memsec"
)

// UnwrapPRFUserKey recovers the Bitwarden User Symmetric Key (and wrapped
// credential RSA private key PKCS#8 DER) from a 32-byte WebAuthn PRF output.
//
// Per Bitwarden's passkey PRF spec:
//  1. Stretch the 32-byte PRF output via HKDF-Expand ("enc" / "mac") into 64 bytes.
//  2. Decrypt encPrivateKey using AES-256-CBC + HMAC-SHA256 to obtain PKCS#8 DER.
//  3. Parse the credential-specific RSA private key.
//  4. Decrypt encUserKey using RSA-OAEP (type 4 / SHA-1 or type 3 / SHA-256).
func UnwrapPRFUserKey(prfOutput32 []byte, encPrivateKey, encUserKey string) ([]byte, error) {
	if len(prfOutput32) != 32 {
		return nil, fmt.Errorf("bwcrypto: PRF output length %d, want 32", len(prfOutput32))
	}
	if encPrivateKey == "" || encUserKey == "" {
		return nil, errors.New("bwcrypto: missing PRF encrypted private key or user key")
	}

	var (
		userKey []byte
		err     error
	)
	memsec.DoSecret(func() {
		var prfSym *SymKey
		prfSym, err = StretchKey(prfOutput32)
		if err != nil {
			return
		}
		defer prfSym.Clear()

		var privDER []byte
		privDER, err = DecryptSym(encPrivateKey, prfSym)
		if err != nil {
			err = fmt.Errorf("bwcrypto: decrypt PRF private key: %w", err)
			return
		}
		defer memsec.WipeBytes(privDER)

		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(privDER)
		if err != nil {
			err = fmt.Errorf("bwcrypto: parse PRF RSA private key: %w", err)
			return
		}
		rsaPriv, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			err = fmt.Errorf("bwcrypto: unexpected PRF private key type %T (want *rsa.PrivateKey)", parsed)
			return
		}

		userKey, err = DecryptRSA(encUserKey, rsaPriv)
		if err != nil {
			err = fmt.Errorf("bwcrypto: decrypt PRF user key: %w", err)
			return
		}
		if len(userKey) != 64 && len(userKey) != 32 {
			memsec.WipeBytes(userKey)
			userKey = nil
			err = fmt.Errorf("bwcrypto: unexpected unwrapped user key length %d", len(userKey))
			return
		}
	})
	memsec.PurgeSecretHeap()
	if err != nil {
		return nil, err
	}
	return userKey, nil
}

// ParseRSAPrivateKey parses a PKCS#8 DER private key decrypted with the User Symmetric Key.
func ParseRSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("bwcrypto: parse PKCS#8 RSA private key: %w", err)
	}
	rsaPriv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("bwcrypto: unexpected private key type %T", k)
	}
	return rsaPriv, nil
}
