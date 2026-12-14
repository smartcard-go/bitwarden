package cli

import (
	"fmt"
	"runtime"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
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
			if a.isStructuredOutput() {
				return a.WriteOutput(map[string]any{
					"config_file":    cfgUsed,
					"socket":         a.Config.Socket,
					"log_level":      a.Config.LogLevel,
					"log_format":     a.Config.LogFormat,
					"output":         a.Config.Output,
					"region":         a.Config.Region,
					"server_url":     a.Config.ServerURL,
					"auth_method":    a.Config.AuthMethod,
					"email":          a.Config.Email,
					"fido_transport": a.Config.FidoTransport,
					"fido_device":    a.Config.FidoDevice,
					"timeout":        a.Config.Timeout.String(),
					"copy_ttl":       a.Config.CopyTTL.String(),
					"auto_unlock":    a.Config.AutoUnlock,
				})
			}
			s := sheet.New(a.Out)
			s.Row("Config file", cfgUsed)
			s.Row("Socket", a.Config.Socket)
			s.Row("Log level", a.Config.LogLevel)
			s.Row("Log format", a.Config.LogFormat)
			s.Row("Output", a.Config.Output)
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
			s.Row("Copy TTL", a.Config.CopyTTL.String())
			s.Row("Auto-unlock", fmt.Sprintf("%v", a.Config.AutoUnlock))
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
			if a.isStructuredOutput() {
				return a.WriteOutput(map[string]string{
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
	_ = root.RegisterFlagCompletionFunc("output", cobrax.CompleteStatic("text", "json", "yaml"))

	if loginCmd, _, err := root.Find([]string{"login"}); err == nil && loginCmd != nil {
		_ = loginCmd.RegisterFlagCompletionFunc("method", cobrax.CompleteStatic("password", "fido"))
		_ = loginCmd.RegisterFlagCompletionFunc("region", cobrax.CompleteStatic("us", "eu"))
		_ = loginCmd.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic("auto", "hid", "nfc"))
	}
	if unlockCmd, _, err := root.Find([]string{"unlock"}); err == nil && unlockCmd != nil {
		_ = unlockCmd.RegisterFlagCompletionFunc("method", cobrax.CompleteStatic("auto", "password", "fido"))
		_ = unlockCmd.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic("auto", "hid", "nfc"))
	}
	if getTopCmd, _, err := root.Find([]string{"get"}); err == nil && getTopCmd != nil {
		getTopCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, false)
		_ = getTopCmd.RegisterFlagCompletionFunc("field", a.completeFieldFlag())
	}
	if readCmd, _, err := root.Find([]string{"read"}); err == nil && readCmd != nil {
		readCmd.ValidArgsFunction = a.completeSecretRef()
	}
	if listCmd, _, err := root.Find([]string{"item", "list"}); err == nil && listCmd != nil {
		_ = listCmd.RegisterFlagCompletionFunc("type", cobrax.CompleteStatic("login", "note", "card", "identity", "ssh"))
		_ = listCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
	}
	if searchCmd, _, err := root.Find([]string{"item", "search"}); err == nil && searchCmd != nil {
		_ = searchCmd.RegisterFlagCompletionFunc("type", cobrax.CompleteStatic("login", "note", "card", "identity", "ssh"))
		_ = searchCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
	}
	if getCmd, _, err := root.Find([]string{"item", "get"}); err == nil && getCmd != nil {
		getCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, false)
		_ = getCmd.RegisterFlagCompletionFunc("field", a.completeFieldFlag())
	}
	if createCmd, _, err := root.Find([]string{"item", "create"}); err == nil && createCmd != nil {
		_ = createCmd.RegisterFlagCompletionFunc("type", cobrax.CompleteStatic("login", "note", "card", "identity", "ssh"))
		_ = createCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
	}
	if editCmd, _, err := root.Find([]string{"item", "edit"}); err == nil && editCmd != nil {
		editCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, false)
		_ = editCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
	}
	if delCmd, _, err := root.Find([]string{"item", "delete"}); err == nil && delCmd != nil {
		delCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, false)
	}
	if fieldCmd, _, err := root.Find([]string{"item", "field"}); err == nil && fieldCmd != nil {
		fieldCmd.ValidArgsFunction = a.completeItemFieldArgs()
	}
	if pwCmd, _, err := root.Find([]string{"item", "password"}); err == nil && pwCmd != nil {
		pwCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_LOGIN, false)
	}
	if userCmd, _, err := root.Find([]string{"item", "username"}); err == nil && userCmd != nil {
		userCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, false)
	}
	if totpCmd, _, err := root.Find([]string{"item", "totp"}); err == nil && totpCmd != nil {
		totpCmd.ValidArgsFunction = a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_LOGIN, true)
	}
	if fldDelCmd, _, err := root.Find([]string{"folder", "delete"}); err == nil && fldDelCmd != nil {
		fldDelCmd.ValidArgsFunction = a.completeFolders()
	}
	if fidoList, _, err := root.Find([]string{"fido", "list"}); err == nil && fidoList != nil {
		_ = fidoList.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic("auto", "hid", "nfc"))
	}
}

func attachExamples(root *cobra.Command) {
	examples := map[string]string{
		"status":         "bitwarden-client status\nbitwarden-client status -o json\nbitwarden-client status -o yaml",
		"login":          "bitwarden-client login --email alice@example.com\nbitwarden-client login --method fido",
		"unlock":         "bitwarden-client unlock\nbitwarden-client unlock --method fido",
		"get":            "bitwarden-client get \"GitHub\"\nbitwarden-client get \"GitHub\" -f password --copy",
		"read":           "bitwarden-client read \"bw://GitHub/password\" --raw\nbitwarden-client read \"bw://Prod DB/fields.API_KEY\" -c",
		"run":            "TOKEN=\"bw://GitHub/fields.API_KEY\" bitwarden-client run -- printenv TOKEN\nbitwarden-client run --env-file .env.bw -- docker compose up",
		"generate":       "bitwarden-client generate -l 32\nbitwarden-client gen --passphrase -w 6 --capitalize -c",
		"git-credential": "git config --global credential.helper 'bitwarden-client git-credential'",
		"doctor":         "bitwarden-client doctor\nbitwarden-client doctor -o json",
		"item list":      "bitwarden-client item ls --type login -o yaml\nbitwarden-client item ls --type ssh",
		"item get":       "bitwarden-client item get \"GitHub\" -o yaml\nbitwarden-client item get \"GitHub\" -f password --raw",
		"item create":    "bitwarden-client item create \"Prod DB\" --folder Production --username pgadmin --generate\nbitwarden-client item create \"Deploy Key\" --type ssh --private-key-file ~/.ssh/id_ed25519",
		"item edit":      "bitwarden-client item edit \"Prod DB\" --generate\nbitwarden-client item edit \"Prod DB\" --field env=staging",
		"item field":     "bitwarden-client item field \"GitHub\" username --raw\nbitwarden-client item field \"Corp Card\" card.number -o json",
		"item password":  "bitwarden-client item pw \"GitHub\" --raw\nbitwarden-client item pw \"GitHub\" --copy",
		"item totp":      "bitwarden-client item totp \"GitHub\"",
		"folder create":  "bitwarden-client folder create Production",
		"fido list":      "bitwarden-client fido list --transport auto",
	}
	cobrax.AttachExamples(root, examples)
}
