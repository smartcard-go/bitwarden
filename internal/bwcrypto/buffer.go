package bwcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/daemonkit/memsec"
)

const encBufferHeaderLen = 1 + aes.BlockSize + sha256.Size // 0x02 || 16B IV || 32B MAC = 49 bytes

// EncryptBuffer encrypts raw file/binary bytes into Bitwarden's binary EncType 2 format:
// [0x02][16-byte IV][32-byte HMAC-SHA256(IV || ct)][AES-256-CBC(PKCS#7(plain))].
func EncryptBuffer(plain []byte, key *SymKey) ([]byte, error) {
	if key == nil || len(key.Enc) != 32 || len(key.Mac) != 32 {
		return nil, errors.New("bwcrypto: EncryptBuffer requires 64-byte SymKey (Enc+Mac)")
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("bwcrypto: generate IV: %w", err)
	}
	padded := pkcs7Pad(plain, aes.BlockSize)
	defer memsec.WipeBytes(padded)

	block, err := aes.NewCipher(key.Enc)
	if err != nil {
		return nil, err
	}

	out := make([]byte, encBufferHeaderLen+len(padded))
	out[0] = EncTypeAesCbc256HmacSha256B64
	copy(out[1:1+aes.BlockSize], iv)

	ct := out[encBufferHeaderLen:]
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	h := hmac.New(sha256.New, key.Mac)
	h.Write(iv)
	h.Write(ct)
	copy(out[1+aes.BlockSize:encBufferHeaderLen], h.Sum(nil))
	return out, nil
}

// DecryptBuffer authenticates and decrypts Bitwarden's binary EncType 2 buffer format.
func DecryptBuffer(buf []byte, key *SymKey) ([]byte, error) {
	if key == nil || len(key.Enc) != 32 || len(key.Mac) != 32 {
		return nil, errors.New("bwcrypto: DecryptBuffer requires 64-byte SymKey (Enc+Mac)")
	}
	if len(buf) < encBufferHeaderLen+aes.BlockSize {
		return nil, fmt.Errorf("%w: buffer too short", ErrInvalidEncString)
	}
	if buf[0] != EncTypeAesCbc256HmacSha256B64 {
		return nil, fmt.Errorf("%w: unsupported binary cipher type %d", ErrInvalidEncString, buf[0])
	}

	iv := buf[1 : 1+aes.BlockSize]
	mac := buf[1+aes.BlockSize : encBufferHeaderLen]
	ct := buf[encBufferHeaderLen:]
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: invalid ciphertext block alignment", ErrInvalidEncString)
	}

	h := hmac.New(sha256.New, key.Mac)
	h.Write(iv)
	h.Write(ct)
	if !hmac.Equal(mac, h.Sum(nil)) {
		return nil, ErrMACMismatch
	}

	block, err := aes.NewCipher(key.Enc)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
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
