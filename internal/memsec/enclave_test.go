package memsec_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/smartcard-go/bitwarden/internal/memsec"
)

func TestSecretLifecycleAndOpenDo(t *testing.T) {
	raw := []byte("super-secret-symmetric-key-bytes")
	orig := bytes.Clone(raw)

	sec, err := memsec.NewSecret(raw)
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	if !sec.IsAlive() {
		t.Fatal("expected secret to be alive")
	}

	got, err := sec.OpenDo(func(plain []byte) ([]byte, error) {
		if !bytes.Equal(plain, orig) {
			return nil, errors.New("opened bytes mismatch")
		}
		return bytes.Clone(plain), nil
	})
	if err != nil {
		t.Fatalf("OpenDo: %v", err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("OpenDo returned %q, want %q", got, orig)
	}

	sec.Destroy()
	if sec.IsAlive() {
		t.Fatal("expected secret to be destroyed")
	}
	if _, err := sec.OpenDo(func(plain []byte) (int, error) { return len(plain), nil }); !errors.Is(err, memsec.ErrDestroyed) {
		t.Fatalf("OpenDo after Destroy = %v, want ErrDestroyed", err)
	}
}

func TestNewSecretRejectsEmpty(t *testing.T) {
	if _, err := memsec.NewSecret(nil); !errors.Is(err, memsec.ErrDestroyed) {
		t.Fatalf("NewSecret(nil) = %v, want ErrDestroyed", err)
	}
	if _, err := memsec.NewSecret([]byte{}); !errors.Is(err, memsec.ErrDestroyed) {
		t.Fatalf("NewSecret(empty) = %v, want ErrDestroyed", err)
	}
}

func TestWipeBytes(t *testing.T) {
	buf := []byte("sensitive-pin-material")
	memsec.WipeBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte[%d] = %d, want 0", i, b)
		}
	}
}
