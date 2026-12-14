package cli

import (
	"fmt"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"
)

// SecretRef represents a parsed bw://<item>/<field> secret URI reference.
type SecretRef struct {
	Item  string
	Field string
}

// ParseSecretRef parses a bw://<item>/<field> URI, splitting on the last slash so
// item names containing slashes (for example "prod/db") are supported cleanly.
func ParseSecretRef(raw string) (SecretRef, error) {
	if !strings.HasPrefix(raw, "bw://") {
		return SecretRef{}, fmt.Errorf("invalid secret reference %q: must start with bw://", raw)
	}
	rest := strings.TrimPrefix(raw, "bw://")
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 || idx >= len(rest)-1 {
		return SecretRef{}, fmt.Errorf("invalid secret reference %q: expected bw://<item>/<field>", raw)
	}
	item := strings.TrimSpace(rest[:idx])
	field := strings.TrimSpace(rest[idx+1:])
	if item == "" || field == "" {
		return SecretRef{}, fmt.Errorf("invalid secret reference %q: empty item or field", raw)
	}
	return SecretRef{Item: item, Field: field}, nil
}

func (a *App) readCmd() *cobra.Command {
	var (
		raw      bool
		copyClip bool
	)
	cmd := &cobra.Command{
		Use:   "read bw://ITEM/FIELD",
		Short: "read a single decrypted secret using a bw://<item>/<field> URI",
		Long:  "Reads a single field resolved from a bw://<item>/<field> secret URI reference.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref, err := ParseSecretRef(args[0])
			if err != nil {
				return clierr.Usage("%v", err)
			}
			return a.runGetItemField(cmd, ref.Item, ref.Field, raw, copyClip)
		},
	}
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare field value without trailing newline when piped")
	cmd.Flags().BoolVarP(&copyClip, "copy", "c", false, "copy secret value to clipboard (auto-clears after --copy-ttl)")
	return cmd
}
