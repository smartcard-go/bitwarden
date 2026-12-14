package bwcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Bitwarden EncType 4 wire format specifies RSA-OAEP-SHA1.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/smartcard-go/daemonkit/memsec"
)

// Bitwarden EncString cipher type prefixes.
const (
	EncTypeAesCbc256B64           = 0
	EncTypeAesCbc128HmacSha256B64 = 1
	EncTypeAesCbc256HmacSha256B64 = 2
	EncTypeRsa2048OaepSha256B64   = 3
	EncTypeRsa2048OaepSha1B64     = 4
	EncTypeRsa2048OaepSha256Hmac  = 5
	EncTypeRsa2048OaepSha1Hmac    = 6
)

var (
	// ErrInvalidEncString indicates malformed Bitwarden EncString syntax.
	ErrInvalidEncString = errors.New("bwcrypto: invalid encrypted string")
	// ErrMACMismatch indicates HMAC verification failed prior to decryption.
	ErrMACMismatch = errors.New("bwcrypto: MAC verification failed")
	// ErrInvalidPadding indicates invalid PKCS#7 padding.
	ErrInvalidPadding = errors.New("bwcrypto: invalid PKCS#7 padding")
)

// ParsedEncString represents a parsed Bitwarden EncString (<type>.<parts>).
type ParsedEncString struct {
	Type int
	IV   []byte
	Data []byte
	MAC  []byte
}

// ParseEncString parses a Bitwarden EncString into its constituent byte slices.
func ParseEncString(s string) (*ParsedEncString, error) {
	dot := strings.IndexByte(s, '.')
	if dot <= 0 || dot+1 >= len(s) {
		return nil, ErrInvalidEncString
	}
	typ, err := strconv.Atoi(s[:dot])
	if err != nil {
		return nil, fmt.Errorf("%w: bad type", ErrInvalidEncString)
	}
	parts := strings.Split(s[dot+1:], "|")

	switch typ {
	case EncTypeAesCbc256B64:
		return parseAESEncString(typ, parts, false)
	case EncTypeAesCbc128HmacSha256B64, EncTypeAesCbc256HmacSha256B64:
		return parseAESEncString(typ, parts, true)
	case EncTypeRsa2048OaepSha256B64, EncTypeRsa2048OaepSha1B64:
		return parseRSAEncString(typ, parts, false)
	case EncTypeRsa2048OaepSha256Hmac, EncTypeRsa2048OaepSha1Hmac:
		return parseRSAEncString(typ, parts, true)
	default:
		return nil, fmt.Errorf("%w: unsupported cipher type %d", ErrInvalidEncString, typ)
	}
}

func parseAESEncString(typ int, parts []string, withMAC bool) (*ParsedEncString, error) {
	wantParts := 2
	if withMAC {
		wantParts = 3
	}
	if len(parts) != wantParts {
		return nil, ErrInvalidEncString
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(iv) != aes.BlockSize {
		return nil, ErrInvalidEncString
	}
	ct, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, ErrInvalidEncString
	}
	var mac []byte
	if withMAC {
		mac, err = base64.StdEncoding.DecodeString(parts[2])
		if err != nil || len(mac) != sha256.Size {
			return nil, ErrInvalidEncString
		}
	}
	return &ParsedEncString{Type: typ, IV: iv, Data: ct, MAC: mac}, nil
}

func parseRSAEncString(typ int, parts []string, withMAC bool) (*ParsedEncString, error) {
	wantParts := 1
	if withMAC {
		wantParts = 2
	}
	if len(parts) != wantParts {
		return nil, ErrInvalidEncString
	}
	ct, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(ct) == 0 {
		return nil, ErrInvalidEncString
	}
	var mac []byte
	if withMAC {
		mac, err = base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, ErrInvalidEncString
		}
	}
	return &ParsedEncString{Type: typ, Data: ct, MAC: mac}, nil
}

// EncryptSym encrypts plain using AES-256-CBC + HMAC-SHA256 (EncType 2).
func EncryptSym(plain []byte, key *SymKey) (string, error) {
	if key == nil || len(key.Enc) != 32 || len(key.Mac) != 32 {
		return "", errors.New("bwcrypto: EncryptSym requires 64-byte SymKey (Enc+Mac)")
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	padded := pkcs7Pad(plain, aes.BlockSize)
	defer memsec.WipeBytes(padded)

	block, err := aes.NewCipher(key.Enc)
	if err != nil {
		return "", err
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	h := hmac.New(sha256.New, key.Mac)
	h.Write(iv)
	h.Write(ct)
	mac := h.Sum(nil)

	return fmt.Sprintf("2.%s|%s|%s",
		base64.StdEncoding.EncodeToString(iv),
		base64.StdEncoding.EncodeToString(ct),
		base64.StdEncoding.EncodeToString(mac),
	), nil
}

// DecryptSym decrypts a symmetric Bitwarden EncString (type 0 or 2).
func DecryptSym(encStr string, key *SymKey) ([]byte, error) {
	if key == nil || len(key.Enc) == 0 {
		return nil, errors.New("bwcrypto: symmetric key is empty")
	}
	p, err := ParseEncString(encStr)
	if err != nil {
		return nil, err
	}

	switch p.Type {
	case EncTypeAesCbc256B64:
		return nil, fmt.Errorf("%w: unauthenticated EncType 0 is rejected", ErrInvalidEncString)
	case EncTypeAesCbc256HmacSha256B64:
		if len(key.Enc) != 32 || len(key.Mac) != 32 {
			return nil, errors.New("bwcrypto: type 2 EncString requires 32-byte Enc and 32-byte Mac keys")
		}
		h := hmac.New(sha256.New, key.Mac)
		h.Write(p.IV)
		h.Write(p.Data)
		expectedMAC := h.Sum(nil)
		if !hmac.Equal(p.MAC, expectedMAC) {
			return nil, ErrMACMismatch
		}
	default:
		return nil, fmt.Errorf("%w: expected symmetric EncString, got type %d", ErrInvalidEncString, p.Type)
	}

	block, err := aes.NewCipher(key.Enc)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(p.Data))
	cipher.NewCBCDecrypter(block, p.IV).CryptBlocks(pt, p.Data)
	unpadded, err := pkcs7UnpadConstantTime(pt, aes.BlockSize)
	if err != nil {
		memsec.WipeBytes(pt)
		return nil, err
	}
	out := make([]byte, len(unpadded))
	copy(out, unpadded)
	memsec.WipeBytes(pt)
	return out, nil
}

// DecryptString decrypts a symmetric EncString into a string. Empty input returns "".
func DecryptString(encStr string, key *SymKey) (string, error) {
	if encStr == "" {
		return "", nil
	}
	b, err := DecryptSym(encStr, key)
	if err != nil {
		return "", err
	}
	defer memsec.WipeBytes(b)
	return string(b), nil
}

// EncryptRSAOAEPSHA1 encrypts plain using RSA-OAEP-SHA1 (EncType 4).
func EncryptRSAOAEPSHA1(plain []byte, pub *rsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("bwcrypto: nil RSA public key")
	}
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plain, nil) //nolint:gosec // Bitwarden EncType 4 wire format requires SHA-1 OAEP.
	if err != nil {
		return "", err
	}
	return "4." + base64.StdEncoding.EncodeToString(ct), nil
}

// EncryptRSAOAEPSHA256 encrypts plain using RSA-OAEP-SHA256 (EncType 3).
func EncryptRSAOAEPSHA256(plain []byte, pub *rsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("bwcrypto: nil RSA public key")
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plain, nil)
	if err != nil {
		return "", err
	}
	return "3." + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptRSA decrypts an asymmetric Bitwarden EncString (type 3, 4, 5, or 6).
func DecryptRSA(encStr string, priv *rsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("bwcrypto: nil RSA private key")
	}
	p, err := ParseEncString(encStr)
	if err != nil {
		return nil, err
	}
	switch p.Type {
	case EncTypeRsa2048OaepSha256B64, EncTypeRsa2048OaepSha256Hmac:
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, p.Data, nil)
	case EncTypeRsa2048OaepSha1B64, EncTypeRsa2048OaepSha1Hmac:
		return rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, p.Data, nil) //nolint:gosec // Bitwarden EncType 4/6 wire format requires SHA-1 OAEP.
	default:
		return nil, fmt.Errorf("%w: expected RSA EncString, got type %d", ErrInvalidEncString, p.Type)
	}
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	pad := blockSize - (len(src) % blockSize)
	out := make([]byte, len(src)+pad)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = byte(pad) //nolint:gosec // pad is in [1, aes.BlockSize] (max 16).
	}
	return out
}

func pkcs7UnpadConstantTime(src []byte, blockSize int) ([]byte, error) {
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, ErrInvalidPadding
	}
	padByte := src[len(src)-1]
	padLen := int(padByte)
	valid := subtle.ConstantTimeLessOrEq(1, padLen) & subtle.ConstantTimeLessOrEq(padLen, blockSize)
	// Always scan the last blockSize bytes in constant time to avoid padding oracles.
	start := len(src) - blockSize
	for i := range blockSize {
		idx := start + i
		isPad := subtle.ConstantTimeLessOrEq(len(src)-padLen, idx)
		match := subtle.ConstantTimeByteEq(src[idx], padByte)
		// If isPad == 1, match must be 1.
		valid &= (isPad ^ 1) | match
	}
	if valid != 1 {
		return nil, ErrInvalidPadding
	}
	return src[:len(src)-padLen], nil
}
