package bwcrypto_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

func TestEncryptDecryptBufferRoundTripAndFailures(t *testing.T) {
	rawKey := make([]byte, 64)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatal(err)
	}
	sym, err := bwcrypto.ParseSymKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	defer sym.Clear()

	for _, name := range []string{"empty", "small", "block_aligned", "large_binary"} {
		t.Run(name, func(t *testing.T) {
			var plain []byte
			switch name {
			case "empty":
				plain = nil
			case "small":
				plain = []byte("hello attachment")
			case "block_aligned":
				plain = bytes.Repeat([]byte("A"), 32)
			case "large_binary":
				plain = make([]byte, 4096+7)
				_, _ = rand.Read(plain)
			}

			enc, err := bwcrypto.EncryptBuffer(plain, sym)
			if err != nil {
				t.Fatalf("EncryptBuffer: %v", err)
			}
			if enc[0] != bwcrypto.EncTypeAesCbc256HmacSha256B64 {
				t.Fatalf("version byte = %d, want 2", enc[0])
			}
			dec, err := bwcrypto.DecryptBuffer(enc, sym)
			if err != nil {
				t.Fatalf("DecryptBuffer: %v", err)
			}
			if !bytes.Equal(dec, plain) {
				t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(dec), len(plain))
			}

			// Tampering MAC fails before CBC decryption.
			badMAC := bytes.Clone(enc)
			badMAC[20] ^= 0xff
			if _, merr := bwcrypto.DecryptBuffer(badMAC, sym); !errors.Is(merr, bwcrypto.ErrMACMismatch) {
				t.Fatalf("tampered MAC err = %v, want ErrMACMismatch", merr)
			}

			// Tampering ciphertext also fails MAC verification.
			badCT := bytes.Clone(enc)
			badCT[len(badCT)-1] ^= 0x01
			if _, cerr := bwcrypto.DecryptBuffer(badCT, sym); !errors.Is(cerr, bwcrypto.ErrMACMismatch) {
				t.Fatalf("tampered ciphertext err = %v, want ErrMACMismatch", cerr)
			}
		})
	}

	// Wrong type prefix, truncated buffer, and wrong block length are rejected.
	if _, err := bwcrypto.DecryptBuffer(make([]byte, 10), sym); !errors.Is(err, bwcrypto.ErrInvalidEncString) {
		t.Fatalf("short buffer err = %v, want ErrInvalidEncString", err)
	}
	badType := make([]byte, 65)
	badType[0] = 0
	if _, err := bwcrypto.DecryptBuffer(badType, sym); !errors.Is(err, bwcrypto.ErrInvalidEncString) {
		t.Fatalf("bad type err = %v, want ErrInvalidEncString", err)
	}
}
