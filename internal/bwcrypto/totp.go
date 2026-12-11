package bwcrypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const steamAlphabet = "23456789BCDFGHJKMNPQRTVWXY"

// GenerateTOTP computes an RFC 6238 TOTP code (or Steam Guard code for steam:// seeds)
// and returns the code, period in seconds, and seconds remaining in the current window.
func GenerateTOTP(seed string, now time.Time) (code string, period int, remaining int, err error) {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return "", 0, 0, errors.New("bwcrypto: empty TOTP seed")
	}

	digits := 6
	period = 30
	alg := "SHA1"
	secretStr := seed
	isSteam := false

	switch {
	case strings.HasPrefix(strings.ToLower(seed), "otpauth://"):
		u, parseErr := url.Parse(seed)
		if parseErr != nil {
			return "", 0, 0, fmt.Errorf("bwcrypto: invalid otpauth URI: %w", parseErr)
		}
		if strings.ToLower(u.Host) != "totp" {
			return "", 0, 0, fmt.Errorf("bwcrypto: unsupported otpauth type %q (want totp)", u.Host)
		}
		q := u.Query()
		secretStr = q.Get("secret")
		if d := q.Get("digits"); d != "" {
			digits, parseErr = strconv.Atoi(d)
			if parseErr != nil || digits < 6 || digits > 10 {
				return "", 0, 0, fmt.Errorf("bwcrypto: invalid TOTP digits %q", d)
			}
		}
		if p := q.Get("period"); p != "" {
			period, parseErr = strconv.Atoi(p)
			if parseErr != nil || period <= 0 {
				return "", 0, 0, fmt.Errorf("bwcrypto: invalid TOTP period %q", p)
			}
		}
		if a := q.Get("algorithm"); a != "" {
			alg = strings.ToUpper(a)
		}
	case strings.HasPrefix(strings.ToLower(seed), "steam://"):
		isSteam = true
		secretStr = seed[len("steam://"):]
		digits = 5
	}

	secret, err := decodeBase32Secret(secretStr)
	if err != nil {
		return "", 0, 0, err
	}

	var hashNew func() hash.Hash
	switch alg {
	case "SHA1", "":
		hashNew = sha1.New
	case "SHA256":
		hashNew = sha256.New
	case "SHA512":
		hashNew = sha512.New
	default:
		return "", 0, 0, fmt.Errorf("bwcrypto: unsupported TOTP algorithm %q", alg)
	}

	unixSec := now.Unix()
	counter := uint64(unixSec / int64(period))
	remaining = period - int(unixSec%int64(period))

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(hashNew, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	if isSteam {
		var b strings.Builder
		b.Grow(5)
		val := binCode
		for range 5 {
			b.WriteByte(steamAlphabet[val%uint32(len(steamAlphabet))])
			val /= uint32(len(steamAlphabet))
		}
		return b.String(), period, remaining, nil
	}

	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	val := binCode % mod
	return fmt.Sprintf("%0*d", digits, val), period, remaining, nil
}

func decodeBase32Secret(s string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(s)))
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return nil, errors.New("bwcrypto: empty base32 TOTP secret")
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("bwcrypto: invalid base32 TOTP secret: %w", err)
	}
	return b, nil
}
