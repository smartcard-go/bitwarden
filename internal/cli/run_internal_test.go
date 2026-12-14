package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"
)

func TestExitCodeAndErrorWrapping(t *testing.T) {
	code, ok := classifyError(&exitCodeError{code: 42})
	if !ok || code != 42 {
		t.Fatalf("classifyError(exitCodeError{42}) = (%d, %v), want (42, true)", code, ok)
	}

	app := NewApp()
	app.Config.Socket = "/tmp/bw-test.sock"

	sockErr := app.wrapRPCError(os.ErrNotExist)
	if !strings.Contains(clierr.Reason(sockErr), "bitwarden-server serve") {
		t.Fatalf("wrapRPCError(ErrNotExist) reason = %q", clierr.Reason(sockErr))
	}

	lockedErr := app.wrapRPCError(connect.NewError(connect.CodeFailedPrecondition, "vault is locked"))
	if !strings.Contains(clierr.Reason(lockedErr), "--auto-unlock") {
		t.Fatalf("wrapRPCError(locked) reason = %q", clierr.Reason(lockedErr))
	}
	if code := clierr.ExitCode(lockedErr, classifyError); code != clierr.ExitAuth {
		t.Fatalf("ExitCode(wrapped locked) = %d, want ExitAuth (%d)", code, clierr.ExitAuth)
	}

	unauthErr := app.wrapRPCError(connect.NewError(connect.CodeUnauthenticated, "logged out"))
	if !strings.Contains(clierr.Reason(unauthErr), "bitwarden-client login") ||
		!strings.Contains(clierr.Reason(unauthErr), "--auto-unlock") {
		t.Fatalf("wrapRPCError(unauth) reason = %q", clierr.Reason(unauthErr))
	}
	if !errors.Is(unauthErr, unauthErr) || clierr.ExitCode(unauthErr, classifyError) != clierr.ExitAuth {
		t.Fatal("ExitCode(wrapped unauth) unexpected")
	}
}

func TestMaskingWriterAndEnvFileParser(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env.bw")
	content := strings.Join([]string{
		"# comment line",
		"",
		"export DB_PASS=\"bw://Prod DB/password\" # ignored?",
		"API_KEY='raw-literal-secret#1'",
		"DIRECT_REF=bw://My #1 Item/fields.TOKEN",
		"ESCAPED=\"line1\\nline2\\\\tail\"",
		"COMMENTED=plainval # inline comment",
	}, "\n")
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := parseEnvFile(envPath)
	if err != nil {
		t.Fatalf("parseEnvFile: %v", err)
	}
	got := make(map[string]string, len(entries))
	for _, e := range entries {
		got[e.key] = e.val
	}
	if got["DB_PASS"] != "bw://Prod DB/password" {
		t.Fatalf("DB_PASS = %q", got["DB_PASS"])
	}
	if got["API_KEY"] != "raw-literal-secret#1" {
		t.Fatalf("API_KEY = %q", got["API_KEY"])
	}
	if got["DIRECT_REF"] != "bw://My #1 Item/fields.TOKEN" {
		t.Fatalf("DIRECT_REF = %q", got["DIRECT_REF"])
	}
	if got["ESCAPED"] != "line1\nline2\\tail" {
		t.Fatalf("ESCAPED = %q", got["ESCAPED"])
	}
	if got["COMMENTED"] != "plainval" {
		t.Fatalf("COMMENTED = %q", got["COMMENTED"])
	}

	var out bytes.Buffer
	patterns := collectMaskPatterns([]string{"super-secret-value", "short", "super-secret"})
	mw := newMaskingWriter(&out, patterns)
	_, _ = mw.Write([]byte("prefix super-secret-"))
	_, _ = mw.Write([]byte("value\nsecond super-secret\ntrail super-secret-value"))
	if err := mw.Flush(); err != nil {
		t.Fatal(err)
	}
	want := "prefix [REDACTED]\nsecond [REDACTED]\ntrail [REDACTED]"
	if out.String() != want {
		t.Fatalf("masked output = %q, want %q", out.String(), want)
	}
}

func TestAllClientCommandsHaveExamples(t *testing.T) {
	root := NewApp().rootCmd()
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Hidden || cmd.Name() == "help" || cmd.Name() == "completion" {
			return
		}
		if strings.TrimSpace(cmd.Example) == "" {
			t.Errorf("command %q is missing Usage Examples", cmd.CommandPath())
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(root)
}
