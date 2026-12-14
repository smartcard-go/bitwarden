package bwcrypto_test

import (
	"strings"
	"testing"

	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

func TestGeneratePassword(t *testing.T) {
	pw, err := bwcrypto.GeneratePassword(bwcrypto.PasswordGenOptions{
		Length:         24,
		Lower:          true,
		Upper:          true,
		Digits:         true,
		Symbols:        true,
		AvoidAmbiguous: true,
	})
	if err != nil {
		t.Fatalf("GeneratePassword: %v", err)
	}
	if len(pw) != 24 {
		t.Fatalf("len(pw) = %d, want 24", len(pw))
	}
	for _, ch := range "lI1O0" {
		if strings.ContainsRune(pw, ch) {
			t.Fatalf("ambiguous rune %q present in %q", ch, pw)
		}
	}

	var hasLow, hasUp, hasDig, hasSym bool
	for _, r := range pw {
		switch {
		case r >= 'a' && r <= 'z':
			hasLow = true
		case r >= 'A' && r <= 'Z':
			hasUp = true
		case r >= '0' && r <= '9':
			hasDig = true
		default:
			hasSym = true
		}
	}
	if !hasLow || !hasUp || !hasDig || !hasSym {
		t.Fatalf("password %q missing required classes (low=%v up=%v dig=%v sym=%v)", pw, hasLow, hasUp, hasDig, hasSym)
	}

	if _, err := bwcrypto.GeneratePassword(bwcrypto.PasswordGenOptions{Length: 2}); err == nil {
		t.Fatal("expected error for too-short password length")
	}
}

func TestGeneratePassphrase(t *testing.T) {
	p1, err := bwcrypto.GeneratePassphrase(bwcrypto.PassphraseGenOptions{
		Words:        6,
		Separator:    "-",
		Capitalize:   true,
		IncludeDigit: true,
	})
	if err != nil {
		t.Fatalf("GeneratePassphrase: %v", err)
	}
	parts := strings.Split(p1, "-")
	if len(parts) != 6 {
		t.Fatalf("passphrase parts = %d, want 6 (%q)", len(parts), p1)
	}
	digits := 0
	for _, w := range parts {
		if w[0] < 'A' || w[0] > 'Z' {
			t.Fatalf("expected capitalized word in %q", w)
		}
		if last := w[len(w)-1]; last >= '0' && last <= '9' {
			digits++
		}
	}
	if digits != 1 {
		t.Fatalf("expected 1 word with trailing digit in %q, got %d", p1, digits)
	}

	p2, err := bwcrypto.GeneratePassphrase(bwcrypto.DefaultPassphraseGenOptions())
	if err != nil {
		t.Fatalf("default passphrase: %v", err)
	}
	if p1 == p2 {
		t.Fatalf("expected distinct random passphrases, got identical %q", p1)
	}

	if _, err := bwcrypto.GeneratePassphrase(bwcrypto.PassphraseGenOptions{Words: 2}); err == nil {
		t.Fatal("expected error for too-few passphrase words")
	}
}
