// Package bwcrypto implements Bitwarden key derivation (PBKDF2-SHA256,
// Argon2id), HKDF-Expand key stretching, EncString authenticated encryption and
// decryption, WebAuthn PRF key unwrapping, and RFC 6238 TOTP generation.
package bwcrypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"

	"github.com/smartcard-go/daemonkit/memsec"
)

// Bitwarden KDF type identifiers.
const (
	KDFTypePBKDF2   = 0
	KDFTypeArgon2id = 1
)

// KDFParams describes the account's master key derivation configuration.
type KDFParams struct {
	Type        int
	Iterations  int
	MemoryMB    int
	Parallelism int
}

// SymKey holds Bitwarden's 64-byte symmetric key split into AES-256-CBC
// encryption key (Enc) and HMAC-SHA256 authentication key (Mac).
type SymKey struct {
	Enc []byte
	Mac []byte
}

// ParseSymKey wraps a 64-byte (Enc||Mac) or legacy 32-byte (Enc-only) key slice.
func ParseSymKey(raw []byte) (*SymKey, error) {
	switch len(raw) {
	case 64:
		enc := make([]byte, 32)
		mac := make([]byte, 32)
		copy(enc, raw[:32])
		copy(mac, raw[32:64])
		return &SymKey{Enc: enc, Mac: mac}, nil
	case 32:
		enc := make([]byte, 32)
		copy(enc, raw)
		return &SymKey{Enc: enc}, nil
	default:
		return nil, fmt.Errorf("bwcrypto: invalid symmetric key length %d (want 32 or 64)", len(raw))
	}
}

// Bytes returns a newly allocated 64-byte (or 32-byte legacy) slice of the key.
func (k *SymKey) Bytes() []byte {
	if k == nil {
		return nil
	}
	out := make([]byte, len(k.Enc)+len(k.Mac))
	copy(out, k.Enc)
	copy(out[len(k.Enc):], k.Mac)
	return out
}

// Clear zeroes the key material in memory.
func (k *SymKey) Clear() {
	if k == nil {
		return
	}
	memsec.WipeBytes(k.Enc)
	memsec.WipeBytes(k.Mac)
}

// DeriveMasterKey derives the 32-byte master key from password and email using params.
func DeriveMasterKey(password []byte, email string, params KDFParams) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("bwcrypto: master password must not be empty")
	}
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" {
		return nil, errors.New("bwcrypto: email must not be empty")
	}

	var (
		out []byte
		err error
	)
	memsec.DoSecret(func() {
		switch params.Type {
		case KDFTypePBKDF2:
			iters := params.Iterations
			if iters < 1 {
				err = fmt.Errorf("bwcrypto: invalid PBKDF2 iterations %d", iters)
				return
			}
			out = pbkdf2.Key(password, []byte(normEmail), iters, 32, sha256.New)
		case KDFTypeArgon2id:
			if params.Iterations < 1 || params.Iterations > math.MaxUint32 ||
				params.MemoryMB < 1 || params.MemoryMB > math.MaxUint32/1024 ||
				params.Parallelism < 1 || params.Parallelism > 255 {
				err = fmt.Errorf("bwcrypto: invalid Argon2id parameters (t=%d, m=%dMB, p=%d)",
					params.Iterations, params.MemoryMB, params.Parallelism)
				return
			}
			salt := sha256.Sum256([]byte(normEmail))
			out = argon2.IDKey(
				password,
				salt[:],
				uint32(params.Iterations),
				uint32(params.MemoryMB)*1024,
				uint8(params.Parallelism),
				32,
			)
		default:
			err = fmt.Errorf("bwcrypto: unsupported KDF type %d", params.Type)
		}
	})
	memsec.PurgeSecretHeap()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MasterPasswordHash computes Bitwarden's server authentication hash:
// 1-round PBKDF2-SHA256 of masterKey with password as salt, Base64-encoded.
func MasterPasswordHash(masterKey, password []byte) (string, error) {
	if len(masterKey) != 32 {
		return "", fmt.Errorf("bwcrypto: master key length %d, want 32", len(masterKey))
	}
	if len(password) == 0 {
		return "", errors.New("bwcrypto: master password must not be empty")
	}
	var hash string
	memsec.DoSecret(func() {
		derived := pbkdf2.Key(masterKey, password, 1, 32, sha256.New)
		defer memsec.WipeBytes(derived)
		hash = base64.StdEncoding.EncodeToString(derived)
	})
	memsec.PurgeSecretHeap()
	return hash, nil
}

// StretchKey stretches a 32-byte key (Master Key or WebAuthn PRF output) into
// a 64-byte SymKey using HKDF-SHA256 Expand ONLY (RFC 5869 §2.3, without Extract),
// matching Bitwarden's specification.
func StretchKey(key32 []byte) (*SymKey, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("bwcrypto: stretch key length %d, want 32", len(key32))
	}
	var (
		sym *SymKey
		err error
	)
	memsec.DoSecret(func() {
		var enc, mac []byte
		enc, err = hkdf.Expand(sha256.New, key32, "enc", 32)
		if err != nil {
			return
		}
		mac, err = hkdf.Expand(sha256.New, key32, "mac", 32)
		if err != nil {
			memsec.WipeBytes(enc)
			return
		}
		sym = &SymKey{Enc: enc, Mac: mac}
	})
	if err != nil {
		return nil, fmt.Errorf("bwcrypto: hkdf expand: %w", err)
	}
	return sym, nil
}
