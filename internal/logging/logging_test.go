package logging_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/smartcard-go/bitwarden/internal/logging"
)

func TestSecretRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger, err := logging.New(logging.Config{Level: "debug", Format: "json"}, &buf)
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}

	logger.Debug("auth attempt",
		"email", "alice@example.com",
		"password", "hunter2",
		"fido_pin", "123456",
		"val_redacted", logging.Redacted("top-secret"),
		"bytes_redacted", logging.RedactedBytes([]byte("raw-prf")),
		slog.Group("nested",
			slog.String("access_token", "tok_xyz"),
			slog.String("user", "alice"),
		),
	)

	out := buf.String()
	for _, leaked := range []string{"hunter2", "123456", "top-secret", "raw-prf", "tok_xyz"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("log output leaked secret %q: %s", leaked, out)
		}
	}
	if !strings.Contains(out, "alice@example.com") {
		t.Fatalf("log output missing non-secret email: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("log output missing [REDACTED]: %s", out)
	}
}
