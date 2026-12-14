package cli

import (
	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

type generateOutputJSON struct {
	Value  string `json:"value" yaml:"value"`
	Mode   string `json:"mode" yaml:"mode"`
	Length int    `json:"length" yaml:"length"`
}

func (a *App) generateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "generate cryptographically random passwords or Diceware passphrases locally",
		Long: "Generates strong random passwords or Diceware passphrases locally using crypto/rand " +
			"(does not require an active bitwarden-server connection).",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(
		a.generatePasswordCmd(),
		a.generatePassphraseCmd(),
	)
	return cmd
}

func (a *App) generatePasswordCmd() *cobra.Command {
	var (
		length         int
		noUpper        bool
		noLower        bool
		noDigits       bool
		noSymbols      bool
		avoidAmbiguous bool
		copyClip       bool
	)
	cmd := &cobra.Command{
		Use:   "password",
		Short: "generate a random character password",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			val, err := bwcrypto.GeneratePassword(bwcrypto.PasswordGenOptions{
				Length:         length,
				Upper:          !noUpper,
				Lower:          !noLower,
				Digits:         !noDigits,
				Symbols:        !noSymbols,
				AvoidAmbiguous: avoidAmbiguous,
			})
			if err != nil {
				return clierr.Usage("%v", err)
			}
			return a.emitGenerated(cmd, "generated password", "password", val, copyClip)
		},
	}

	f := cmd.Flags()
	f.IntVarP(&length, "length", "l", 24, "generated password length")
	f.BoolVar(&noUpper, "no-upper", false, "exclude uppercase letters")
	f.BoolVar(&noLower, "no-lower", false, "exclude lowercase letters")
	f.BoolVar(&noDigits, "no-digits", false, "exclude digits")
	f.BoolVar(&noSymbols, "no-symbols", false, "exclude symbol characters")
	f.BoolVar(&avoidAmbiguous, "avoid-ambiguous", false, "exclude ambiguous characters (Il1O0)")
	f.BoolVarP(&copyClip, "copy", "c", false, "copy generated password to clipboard (auto-clears after --copy-ttl)")
	return cmd
}

func (a *App) generatePassphraseCmd() *cobra.Command {
	var (
		words         int
		separator     string
		capitalize    bool
		includeNumber bool
		copyClip      bool
	)
	cmd := &cobra.Command{
		Use:   "passphrase",
		Short: "generate a random Diceware passphrase",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			val, err := bwcrypto.GeneratePassphrase(bwcrypto.PassphraseGenOptions{
				Words:        words,
				Separator:    separator,
				Capitalize:   capitalize,
				IncludeDigit: includeNumber,
			})
			if err != nil {
				return clierr.Usage("%v", err)
			}
			return a.emitGenerated(cmd, "generated passphrase", "passphrase", val, copyClip)
		},
	}

	f := cmd.Flags()
	f.IntVarP(&words, "words", "w", 5, "number of words in generated passphrase")
	f.StringVar(&separator, "separator", "-", "word separator")
	f.BoolVar(&capitalize, "capitalize", false, "capitalize each word")
	f.BoolVar(&includeNumber, "include-number", false, "append a random digit to one word")
	f.BoolVarP(&copyClip, "copy", "c", false, "copy generated passphrase to clipboard (auto-clears after --copy-ttl)")
	return cmd
}

func (a *App) emitGenerated(cmd *cobra.Command, label, mode, val string, copyClip bool) error {
	if copyClip {
		return a.copySecret(cmd.Context(), label, val)
	}
	if a.isStructuredOutput() {
		return a.WriteOutput(generateOutputJSON{
			Value:  val,
			Mode:   mode,
			Length: len(val),
		})
	}
	return a.printRaw(val)
}
