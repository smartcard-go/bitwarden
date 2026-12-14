package cli

import (
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"
)

type generateOutputJSON struct {
	Value  string `json:"value" yaml:"value"`
	Mode   string `json:"mode" yaml:"mode"`
	Length int    `json:"length" yaml:"length"`
}

func (a *App) generateCmd() *cobra.Command {
	var (
		length         int
		noUpper        bool
		noLower        bool
		noDigits       bool
		noSymbols      bool
		avoidAmbiguous bool

		passphrase    bool
		words         int
		separator     string
		capitalize    bool
		includeNumber bool

		raw      bool
		copyClip bool
	)

	cmd := &cobra.Command{
		Use:     "generate",
		Aliases: []string{"gen"},
		Short:   "generate a cryptographically random password or Diceware passphrase locally",
		Long: "Generates strong random passwords or Diceware passphrases locally using crypto/rand " +
			"(does not require an active bitwarden-server connection).",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// Load client config if present so copy-ttl and -o/--output honor defaults,
			// but don't fail if server socket/config doesn't exist.
			return a.initConfig(cmd)
		},
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var (
				val  string
				mode string
				err  error
			)
			if passphrase {
				mode = "passphrase"
				val, err = bwcrypto.GeneratePassphrase(bwcrypto.PassphraseGenOptions{
					Words:        words,
					Separator:    separator,
					Capitalize:   capitalize,
					IncludeDigit: includeNumber,
				})
			} else {
				mode = "password"
				val, err = bwcrypto.GeneratePassword(bwcrypto.PasswordGenOptions{
					Length:         length,
					Upper:          !noUpper,
					Lower:          !noLower,
					Digits:         !noDigits,
					Symbols:        !noSymbols,
					AvoidAmbiguous: avoidAmbiguous,
				})
			}
			if err != nil {
				return clierr.Usage("%v", err)
			}

			if copyClip {
				return a.copySecret(cmd.Context(), "generated "+mode, val)
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(generateOutputJSON{
					Value:  val,
					Mode:   mode,
					Length: len(val),
				})
			}
			if raw {
				return a.printRaw(val)
			}
			_, err = a.Out.Write([]byte(val + "\n"))
			return err
		},
	}

	f := cmd.Flags()
	f.IntVarP(&length, "length", "l", 24, "generated password length")
	f.BoolVar(&noUpper, "no-upper", false, "exclude uppercase letters")
	f.BoolVar(&noLower, "no-lower", false, "exclude lowercase letters")
	f.BoolVar(&noDigits, "no-digits", false, "exclude digits")
	f.BoolVar(&noSymbols, "no-symbols", false, "exclude symbol characters")
	f.BoolVar(&avoidAmbiguous, "avoid-ambiguous", false, "exclude ambiguous characters (Il1O0)")
	f.BoolVarP(&passphrase, "passphrase", "p", false, "generate a multi-word Diceware passphrase instead of characters")
	f.IntVarP(&words, "words", "w", 5, "number of words in generated passphrase")
	f.StringVar(&separator, "separator", "-", "word separator for passphrases")
	f.BoolVar(&capitalize, "capitalize", false, "capitalize each passphrase word")
	f.BoolVar(&includeNumber, "include-number", false, "append a random digit to one passphrase word")
	f.BoolVar(&raw, "raw", false, "print bare generated value without trailing newline when piped")
	f.BoolVarP(&copyClip, "copy", "c", false, "copy generated secret to clipboard (auto-clears after --copy-ttl)")
	return cmd
}
