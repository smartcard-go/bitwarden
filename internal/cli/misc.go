package cli

import (
	"fmt"
	"runtime"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfgUsed := a.Config.ConfigUsed
			if cfgUsed == "" {
				cfgUsed = "(none)"
			}
			if a.Config.JSON {
				return a.WriteJSON(map[string]any{
					"config_file":    cfgUsed,
					"socket":         a.Config.Socket,
					"log_level":      a.Config.LogLevel,
					"log_format":     a.Config.LogFormat,
					"region":         a.Config.Region,
					"server_url":     a.Config.ServerURL,
					"auth_method":    a.Config.AuthMethod,
					"email":          a.Config.Email,
					"fido_transport": a.Config.FidoTransport,
					"fido_device":    a.Config.FidoDevice,
					"timeout":        a.Config.Timeout.String(),
				})
			}
			s := sheet.New(a.Out)
			s.Row("Config file", cfgUsed)
			s.Row("Socket", a.Config.Socket)
			s.Row("Log level", a.Config.LogLevel)
			s.Row("Log format", a.Config.LogFormat)
			region := a.Config.Region
			if region == "" {
				region = "(server default)"
			}
			s.Row("Region", region)
			if a.Config.ServerURL != "" {
				s.Row("Server URL", a.Config.ServerURL)
			}
			s.Row("Auth method", a.Config.AuthMethod)
			if a.Config.Email != "" {
				s.Row("Email", a.Config.Email)
			}
			s.Row("FIDO transport", a.Config.FidoTransport)
			if a.Config.FidoDevice != "" {
				s.Row("FIDO device", a.Config.FidoDevice)
			}
			s.Row("Timeout", a.Config.Timeout.String())
			return s.Flush()
		},
	})
	return cmd
}

func (a *App) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print bitwarden-client version and Go runtime information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if a.Config.JSON {
				return a.WriteJSON(map[string]string{
					"version": a.Version,
					"commit":  a.Commit,
					"go":      runtime.Version(),
					"os_arch": runtime.GOOS + "/" + runtime.GOARCH,
				})
			}
			_, err := fmt.Fprintf(a.Out, "bitwarden-client %s (%s, %s, go=%s)\n",
				a.Version, a.Commit, runtime.GOOS+"/"+runtime.GOARCH, runtime.Version())
			return err
		},
	}
}

func (a *App) wireCompletions(root *cobra.Command) {
	_ = root.RegisterFlagCompletionFunc("log-level", cobrax.CompleteStatic("debug", "info", "warn", "error"))
	_ = root.RegisterFlagCompletionFunc("log-format", cobrax.CompleteStatic("text", "json"))

	if loginCmd, _, err := root.Find([]string{"login"}); err == nil && loginCmd != nil {
		_ = loginCmd.RegisterFlagCompletionFunc("method", cobrax.CompleteStatic("password", "fido"))
		_ = loginCmd.RegisterFlagCompletionFunc("region", cobrax.CompleteStatic("us", "eu"))
		_ = loginCmd.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic("auto", "hid", "nfc"))
	}
	if unlockCmd, _, err := root.Find([]string{"unlock"}); err == nil && unlockCmd != nil {
		_ = unlockCmd.RegisterFlagCompletionFunc("method", cobrax.CompleteStatic("auto", "password", "fido"))
		_ = unlockCmd.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic("auto", "hid", "nfc"))
	}
	if listCmd, _, err := root.Find([]string{"item", "list"}); err == nil && listCmd != nil {
		_ = listCmd.RegisterFlagCompletionFunc("type", cobrax.CompleteStatic("login", "note", "card", "identity"))
	}
	if fidoList, _, err := root.Find([]string{"fido", "list"}); err == nil && fidoList != nil {
		_ = fidoList.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic("auto", "hid", "nfc"))
	}
	if getCmd, _, err := root.Find([]string{"item", "get"}); err == nil && getCmd != nil {
		_ = getCmd.RegisterFlagCompletionFunc("field", cobrax.CompleteStatic("password", "username", "totp", "notes", "uri"))
	}
}

func attachExamples(root *cobra.Command) {
	examples := map[string]string{
		"status":        "bitwarden-client status\nbitwarden-client status --json",
		"login":         "bitwarden-client login --email alice@example.com\nbitwarden-client login --method fido",
		"unlock":        "bitwarden-client unlock\nbitwarden-client unlock --method fido",
		"item list":     "bitwarden-client item list --type login\nbitwarden-client item list --favorite",
		"item get":      "bitwarden-client item get \"GitHub\"\nbitwarden-client item get \"GitHub\" --field password --raw",
		"item password": "bitwarden-client item password \"GitHub\" --raw",
		"item totp":     "bitwarden-client item totp \"GitHub\"",
		"fido list":     "bitwarden-client fido list --transport auto",
	}
	cobrax.AttachExamples(root, examples)
}
