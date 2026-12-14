package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

type memClipboard struct {
	text string
}

func (m *memClipboard) Name() string                              { return "mem-clipboard" }
func (m *memClipboard) Copy(_ context.Context, text string) error { m.text = text; return nil }
func (m *memClipboard) Read(_ context.Context) (string, error)    { return m.text, nil }

func TestClearClipboardHMACOverStdin(t *testing.T) {
	key := make([]byte, clipboardHMACKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	const secret = "123456"
	mac := computeClipboardHMAC(key, []byte(secret))
	stdinPayload := hex.EncodeToString(key) + ":" + hex.EncodeToString(mac) + "\n"

	runClear := func(initialClip, stdin string) string {
		t.Helper()
		cb := &memClipboard{text: initialClip}
		var out, errOut bytes.Buffer
		app := &App{
			In:         strings.NewReader(stdin),
			Out:        &out,
			Err:        &errOut,
			Clipboard:  cb,
			IsTerminal: func(io.Writer) bool { return false },
		}
		if err := app.Run(t.Context(), []string{"__clear-clipboard", "--delay", "0"}); err != nil {
			t.Fatalf("__clear-clipboard returned error: %v", err)
		}
		return cb.text
	}

	// Matching clipboard value is cleared.
	if got := runClear(secret, stdinPayload); got != "" {
		t.Fatalf("expected matching clipboard cleared, got %q", got)
	}

	// Changed clipboard value is preserved.
	if got := runClear("user-copied-other-text", stdinPayload); got != "user-copied-other-text" {
		t.Fatalf("expected different clipboard preserved, got %q", got)
	}

	// Empty or malformed stdin is a safe no-op.
	if got := runClear(secret, ""); got != secret {
		t.Fatalf("expected empty stdin to preserve clipboard, got %q", got)
	}
	if got := runClear(secret, "deadbeef:bad"); got != secret {
		t.Fatalf("expected invalid stdin to preserve clipboard, got %q", got)
	}

	// Removed --digest flag must be rejected.
	cb := &memClipboard{text: secret}
	app := &App{
		In:        strings.NewReader(stdinPayload),
		Out:       &bytes.Buffer{},
		Err:       &bytes.Buffer{},
		Clipboard: cb,
	}
	if err := app.Run(t.Context(), []string{"__clear-clipboard", "--digest", "abcd"}); err == nil {
		t.Fatal("expected removed --digest flag to fail")
	}
}
