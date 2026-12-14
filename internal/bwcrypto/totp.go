package bwcrypto

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/smartcard-go/daemonkit/memsec"
)

// GenerateTOTP computes an RFC 6238 TOTP code (or Steam Guard code for steam:// seeds)
// and returns the code, period in seconds, and seconds remaining in the current window.
func GenerateTOTP(seed string, now time.Time) (code string, period int, remaining int, err error) {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return "", 0, 0, errors.New("bwcrypto: empty TOTP seed")
	}

	opts := totp.ValidateOpts{
		Period:    30,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
		Encoder:   otp.EncoderDefault,
	}
	secretStr := seed

	switch {
	case strings.HasPrefix(strings.ToLower(seed), "otpauth://"):
		u, parseErr := url.Parse(seed)
		if parseErr != nil {
			return "", 0, 0, fmt.Errorf("bwcrypto: invalid otpauth URI: %w", parseErr)
		}
		key, keyErr := otp.NewKeyFromURL(seed)
		if keyErr != nil {
			return "", 0, 0, fmt.Errorf("bwcrypto: invalid otpauth URI: %w", keyErr)
		}
		if !strings.EqualFold(key.Type(), "totp") {
			return "", 0, 0, fmt.Errorf("bwcrypto: unsupported otpauth type %q (want totp)", key.Type())
		}

		q := u.Query()
		switch strings.ToLower(q.Get("encoder")) {
		case "":
			opts.Encoder = otp.EncoderDefault
		case "steam":
			opts.Encoder = otp.EncoderSteam
		default:
			return "", 0, 0, fmt.Errorf("bwcrypto: unsupported TOTP encoder %q", q.Get("encoder"))
		}

		if d := q.Get("digits"); d != "" {
			digits, convErr := strconv.Atoi(d)
			minDigits := 6
			if opts.Encoder == otp.EncoderSteam {
				minDigits = 5
			}
			if convErr != nil || digits < minDigits || digits > 10 {
				return "", 0, 0, fmt.Errorf("bwcrypto: invalid TOTP digits %q", d)
			}
			opts.Digits = key.Digits()
		} else if opts.Encoder == otp.EncoderSteam {
			opts.Digits = otp.Digits(5)
		}

		if p := q.Get("period"); p != "" {
			parsedPeriod, convErr := strconv.Atoi(p)
			if convErr != nil || parsedPeriod <= 0 {
				return "", 0, 0, fmt.Errorf("bwcrypto: invalid TOTP period %q", p)
			}
			opts.Period = uint(parsedPeriod)
		}

		switch strings.ToUpper(q.Get("algorithm")) {
		case "", "SHA1", "SHA256", "SHA512":
			opts.Algorithm = key.Algorithm()
		default:
			return "", 0, 0, fmt.Errorf("bwcrypto: unsupported TOTP algorithm %q", q.Get("algorithm"))
		}

		secretStr = key.Secret()

	case strings.HasPrefix(strings.ToLower(seed), "steam://"):
		secretStr = seed[len("steam://"):]
		opts.Digits = otp.Digits(5)
		opts.Encoder = otp.EncoderSteam
	}

	cleaned := normalizeBase32Secret(secretStr)
	if cleaned == "" {
		return "", 0, 0, errors.New("bwcrypto: empty base32 TOTP secret")
	}

	var genErr error
	memsec.DoSecret(func() {
		code, genErr = totp.GenerateCodeCustom(cleaned, now, opts)
	})
	if genErr != nil {
		return "", 0, 0, fmt.Errorf("bwcrypto: invalid base32 TOTP secret: %w", genErr)
	}

	period = int(opts.Period)
	rem := now.Unix() % int64(period)
	if rem < 0 {
		rem += int64(period)
	}
	remaining = period - int(rem)
	return code, period, remaining, nil
}

func normalizeBase32Secret(s string) string {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(s)))
	return strings.TrimRight(cleaned, "=")
}
