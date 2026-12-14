package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"
)

// Clipboard abstracts reading and writing the OS clipboard so tests can inject
// an in-memory implementation without shelling out.
type Clipboard interface {
	Name() string
	Copy(ctx context.Context, text string) error
	Read(ctx context.Context) (string, error)
}

type osClipboard struct {
	name     string
	copyCmd  []string
	pasteCmd []string
}

func (c *osClipboard) Name() string { return c.name }

func (c *osClipboard) Copy(ctx context.Context, text string) error {
	cmd := exec.CommandContext(ctx, c.copyCmd[0], c.copyCmd[1:]...)
	cmd.Stdin = strings.NewReader(text)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%s failed: %s: %w", c.name, msg, err)
		}
		return fmt.Errorf("%s failed: %w", c.name, err)
	}
	return nil
}

func (c *osClipboard) Read(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, c.pasteCmd[0], c.pasteCmd[1:]...)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s read failed: %w", c.name, err)
	}
	return string(out), nil
}

// DetectOSClipboard selects the active platform clipboard helper.
func DetectOSClipboard() (Clipboard, error) {
	has := func(bin string) bool {
		_, err := exec.LookPath(bin)
		return err == nil
	}

	if runtime.GOOS == "darwin" && has("pbcopy") && has("pbpaste") {
		return &osClipboard{
			name:     "pbcopy/pbpaste",
			copyCmd:  []string{"pbcopy"},
			pasteCmd: []string{"pbpaste"},
		}, nil
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" && has("wl-copy") && has("wl-paste") {
		return &osClipboard{
			name:     "wl-clipboard",
			copyCmd:  []string{"wl-copy"},
			pasteCmd: []string{"wl-paste", "--no-newline"},
		}, nil
	}
	if has("xclip") {
		return &osClipboard{
			name:     "xclip",
			copyCmd:  []string{"xclip", "-selection", "clipboard"},
			pasteCmd: []string{"xclip", "-selection", "clipboard", "-o"},
		}, nil
	}
	if has("xsel") {
		return &osClipboard{
			name:     "xsel",
			copyCmd:  []string{"xsel", "--clipboard", "--input"},
			pasteCmd: []string{"xsel", "--clipboard", "--output"},
		}, nil
	}
	if has("wl-copy") && has("wl-paste") {
		return &osClipboard{
			name:     "wl-clipboard",
			copyCmd:  []string{"wl-copy"},
			pasteCmd: []string{"wl-paste", "--no-newline"},
		}, nil
	}
	return nil, clierr.Explain(
		"no OS clipboard helper found (install wl-clipboard, xclip, or xsel on Linux; pbcopy on macOS)",
		errors.New("clipboard unavailable"),
	)
}

func (a *App) copySecret(ctx context.Context, label, value string) error {
	cb := a.Clipboard
	isOS := cb == nil
	if cb == nil {
		var err error
		cb, err = DetectOSClipboard()
		if err != nil {
			return err
		}
	}
	if err := cb.Copy(ctx, value); err != nil {
		return err
	}

	ttl := a.Config.CopyTTL
	if isOS && ttl > 0 {
		sum := sha256.Sum256([]byte(value))
		digest := hex.EncodeToString(sum[:])
		if exe, err := os.Executable(); err == nil && exe != "" {
			bg := exec.Command(exe, "__clear-clipboard", "--digest", digest, "--delay", ttl.String())
			bg.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			bg.Stdin = nil
			bg.Stdout = nil
			bg.Stderr = nil
			if startErr := bg.Start(); startErr == nil {
				_ = bg.Process.Release()
			}
		}
	}

	if ttl > 0 {
		_, _ = fmt.Fprintf(a.Err, "Copied %s to clipboard (clears in %s).\n", label, ttl)
	} else {
		_, _ = fmt.Fprintf(a.Err, "Copied %s to clipboard.\n", label)
	}
	return nil
}

func (a *App) clearClipboardCmd() *cobra.Command {
	var (
		digest string
		delay  time.Duration
	)
	cmd := &cobra.Command{
		Use:               "__clear-clipboard",
		Hidden:            true,
		Args:              cobra.NoArgs,
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, _ []string) error {
			if digest == "" {
				return nil
			}
			if delay > 0 {
				t := time.NewTimer(delay)
				select {
				case <-cmd.Context().Done():
					t.Stop()
					return nil
				case <-t.C:
				}
			}
			cb := a.Clipboard
			if cb == nil {
				var err error
				cb, err = DetectOSClipboard()
				if err != nil {
					return nil
				}
			}
			cur, err := cb.Read(cmd.Context())
			if err != nil {
				return nil
			}
			sum := sha256.Sum256([]byte(cur))
			if hex.EncodeToString(sum[:]) == digest {
				_ = cb.Copy(cmd.Context(), "")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&digest, "digest", "", "SHA-256 hex digest of secret to clear")
	cmd.Flags().DurationVar(&delay, "delay", 30*time.Second, "delay before clearing clipboard")
	return cmd
}
