package cli

import (
	"fmt"
	"runtime"
	"strconv"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
		Args:  cobra.NoArgs,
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
			s.Row("Auto-unlock", strconv.FormatBool(a.Config.AutoUnlock))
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
	_ = root.RegisterFlagCompletionFunc("fido-transport", cobrax.CompleteStatic("auto", "hid", "nfc"))

	if loginCmd, _, err := root.Find([]string{"login"}); err == nil && loginCmd != nil {
		_ = loginCmd.RegisterFlagCompletionFunc("auth-method", cobrax.CompleteStatic("password", "fido"))
		_ = loginCmd.RegisterFlagCompletionFunc("region", cobrax.CompleteStatic("us", "eu"))
	}
	a.wireItemCompletions(root)
	a.wireFolderOrgTrashCompletions(root)
	a.wireAttachmentCompletions(root)
}

func (a *App) wireAttachmentCompletions(root *cobra.Command) {
	if listCmd, _, err := root.Find([]string{"attachment", "list"}); err == nil && listCmd != nil {
		listCmd.ValidArgsFunction = a.completeItems()
	}
	if upCmd, _, err := root.Find([]string{"attachment", "upload"}); err == nil && upCmd != nil {
		upCmd.ValidArgsFunction = a.completeAttachmentArgs(true)
	}
	if dlCmd, _, err := root.Find([]string{"attachment", "download"}); err == nil && dlCmd != nil {
		dlCmd.ValidArgsFunction = a.completeAttachmentArgs(false)
	}
	if delCmd, _, err := root.Find([]string{"attachment", "delete"}); err == nil && delCmd != nil {
		delCmd.ValidArgsFunction = a.completeAttachmentArgs(false)
	}
}

func (a *App) wireItemCompletions(root *cobra.Command) {
	if listCmd, _, err := root.Find([]string{"item", "list"}); err == nil && listCmd != nil {
		_ = listCmd.RegisterFlagCompletionFunc("type", cobrax.CompleteStatic("login", "note", "card", "identity", "ssh"))
		_ = listCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
		_ = listCmd.RegisterFlagCompletionFunc("org", a.completeOrganizations())
		_ = listCmd.RegisterFlagCompletionFunc("collection", a.completeCollections())
	}
	if getCmd, _, err := root.Find([]string{"item", "get"}); err == nil && getCmd != nil {
		getCmd.ValidArgsFunction = a.completeItems()
		_ = getCmd.RegisterFlagCompletionFunc("field", a.completeFieldFlag())
	}
	if createCmd, _, err := root.Find([]string{"item", "create"}); err == nil && createCmd != nil {
		_ = createCmd.RegisterFlagCompletionFunc("type", cobrax.CompleteStatic("login", "note", "card", "identity", "ssh"))
		_ = createCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
		_ = createCmd.RegisterFlagCompletionFunc("org", a.completeOrganizations())
		_ = createCmd.RegisterFlagCompletionFunc("collection", a.completeCollections())
	}
	if editCmd, _, err := root.Find([]string{"item", "edit"}); err == nil && editCmd != nil {
		editCmd.ValidArgsFunction = a.completeItems()
		_ = editCmd.RegisterFlagCompletionFunc("folder", a.completeFolders())
		_ = editCmd.RegisterFlagCompletionFunc("collection", a.completeCollections())
	}
	if shareCmd, _, err := root.Find([]string{"item", "share"}); err == nil && shareCmd != nil {
		shareCmd.ValidArgsFunction = a.completeItems()
		_ = shareCmd.RegisterFlagCompletionFunc("org", a.completeOrganizations())
		_ = shareCmd.RegisterFlagCompletionFunc("collection", a.completeCollections())
	}
	if delCmd, _, err := root.Find([]string{"item", "delete"}); err == nil && delCmd != nil {
		delCmd.ValidArgsFunction = a.completeItems()
	}
}

func (a *App) wireFolderOrgTrashCompletions(root *cobra.Command) {
	if fldEditCmd, _, err := root.Find([]string{"folder", "edit"}); err == nil && fldEditCmd != nil {
		fldEditCmd.ValidArgsFunction = a.completeFolders()
	}
	if fldDelCmd, _, err := root.Find([]string{"folder", "delete"}); err == nil && fldDelCmd != nil {
		fldDelCmd.ValidArgsFunction = a.completeFolders()
	}
	if colListCmd, _, err := root.Find([]string{"collection", "list"}); err == nil && colListCmd != nil {
		_ = colListCmd.RegisterFlagCompletionFunc("org", a.completeOrganizations())
	}
	if trashListCmd, _, err := root.Find([]string{"trash", "list"}); err == nil && trashListCmd != nil {
		_ = trashListCmd.RegisterFlagCompletionFunc("org", a.completeOrganizations())
	}
	if trashRestoreCmd, _, err := root.Find([]string{"trash", "restore"}); err == nil && trashRestoreCmd != nil {
		trashRestoreCmd.ValidArgsFunction = a.completeTrashItems()
	}
	if trashDelCmd, _, err := root.Find([]string{"trash", "delete"}); err == nil && trashDelCmd != nil {
		trashDelCmd.ValidArgsFunction = a.completeTrashItems()
	}
	if trashEmptyCmd, _, err := root.Find([]string{"trash", "empty"}); err == nil && trashEmptyCmd != nil {
		_ = trashEmptyCmd.RegisterFlagCompletionFunc("org", a.completeOrganizations())
	}
}

func attachExamples(root *cobra.Command) {
	examples := map[string]string{
		"": "# Start the background daemon first (in another terminal or service)\n" +
			"bitwarden-server serve\n" +
			"# Authenticate with master password or FIDO2 PRF passkey\n" +
			"bitwarden-client login --email alice@example.com\n" +
			"bitwarden-client login --auth-method fido\n" +
			"# Check session state and sync vault (auto-logging in or unlocking if needed)\n" +
			"bitwarden-client status\n" +
			"bitwarden-client sync --auto-unlock\n" +
			"# Search items, extract a single field/TOTP, or inject secrets into a process\n" +
			"bitwarden-client item list --search github\n" +
			"bitwarden-client item get \"GitHub\" -f password --copy\n" +
			"bitwarden-client item get \"GitHub\" -f totp\n" +
			"TOKEN=\"bw://GitHub/fields.API_TOKEN\" bitwarden-client run -- printenv TOKEN",
		"status": "bitwarden-client status\n" +
			"bitwarden-client status -o json\n" +
			"bitwarden-client status -o yaml",
		"login": "# Interactive master password login (prompts for password and 2FA if enabled)\n" +
			"bitwarden-client login --email alice@example.com\n" +
			"bitwarden-client login --email alice@example.com --region eu\n" +
			"bitwarden-client login --email alice@example.com --server-url https://vault.example.com\n" +
			"# Passwordless FIDO2 WebAuthn PRF login over USB HID or NFC\n" +
			"bitwarden-client login --auth-method fido\n" +
			"bitwarden-client login --auth-method fido --fido-transport nfc --fido-device 0",
		"unlock": "# Unlock a locked session (requires an active logged-in session in bitwarden-server)\n" +
			"bitwarden-client unlock\n" +
			"bitwarden-client unlock --fido-transport hid\n" +
			"bitwarden-client unlock -o json",
		"lock": "# Destroy decrypted key enclaves in bitwarden-server while keeping encrypted cache\n" +
			"bitwarden-client lock\n" +
			"bitwarden-client lock -o json",
		"logout": "# Purge all keys, OAuth tokens, and cached vault data from bitwarden-server\n" +
			"bitwarden-client logout\n" +
			"bitwarden-client logout -o json",
		"sync": "# Conditional sync (uses /accounts/revision-date when unchanged)\n" +
			"bitwarden-client sync\n" +
			"# Automatically log in or unlock if needed, and force a full sync\n" +
			"bitwarden-client sync --auto-unlock\n" +
			"bitwarden-client sync --auto-unlock --force -o json",
		"run": "# Resolve bw://<item>/<field> references from environment variables\n" +
			"TOKEN=\"bw://GitHub/fields.API_TOKEN\" bitwarden-client run -- printenv TOKEN\n" +
			"# Load references from a dotenv file and auto-unlock/login if needed\n" +
			"bitwarden-client run --auto-unlock --env-file .env.bw -- docker compose up\n" +
			"# Disable [REDACTED] stdout/stderr masking when passing secrets to tools directly\n" +
			"DB_PASS=\"bw://Prod DB/password\" bitwarden-client run --no-masking -- env",
		"generate": "bitwarden-client generate password -l 32\n" +
			"bitwarden-client generate password -l 24 --avoid-ambiguous --copy\n" +
			"bitwarden-client generate passphrase -w 6 --capitalize --copy",
		"generate password": "bitwarden-client generate password -l 32\n" +
			"bitwarden-client generate password -l 20 --no-symbols --avoid-ambiguous\n" +
			"bitwarden-client generate password -l 32 --copy\n" +
			"bitwarden-client generate password -l 24 -o json",
		"generate passphrase": "bitwarden-client generate passphrase -w 6 --capitalize --copy\n" +
			"bitwarden-client generate passphrase -w 5 --separator _ --include-number\n" +
			"bitwarden-client generate passphrase -w 4 -o json",
		"git-credential": "# Register bitwarden-client as your global read-only Git credential helper\n" +
			"git config --global credential.helper 'bitwarden-client git-credential'\n" +
			"# Optionally enable automatic login/unlock on Git HTTPS prompts\n" +
			"git config --global credential.helper 'bitwarden-client git-credential --auto-unlock'\n" +
			"# Test resolving a Git host from stdin manually\n" +
			"printf 'protocol=https\\nhost=github.com\\n\\n' | bitwarden-client git-credential get",
		"doctor": "# Verify config, Unix socket permissions, server health, SSH agent, FIDO2, and clipboard\n" +
			"bitwarden-client doctor\n" +
			"bitwarden-client doctor -o json",
		"item": "bitwarden-client item list --type login\n" +
			"bitwarden-client item get \"GitHub\" -f password --copy\n" +
			"bitwarden-client item create \"Prod DB\" --username pgadmin --password -\n" +
			"bitwarden-client item edit \"Prod DB\" --field env=staging\n" +
			"bitwarden-client item share \"Prod DB\" --org Engineering --collection Prod\n" +
			"bitwarden-client item delete \"Prod DB\"",
		"item list": "bitwarden-client item list\n" +
			"bitwarden-client item list --type login -o yaml\n" +
			"bitwarden-client item list --org Engineering --collection Prod\n" +
			"bitwarden-client item list --search github --type ssh\n" +
			"bitwarden-client item list --folder Production --favorite -o json",
		"item get": "# Display full item details (masked secrets unless --show-password) or structured output\n" +
			"bitwarden-client item get \"GitHub\"\n" +
			"bitwarden-client item get \"GitHub\" --show-password\n" +
			"bitwarden-client item get \"GitHub\" -o yaml\n" +
			"# Extract a single field, TOTP code, custom field, or SSH key\n" +
			"bitwarden-client item get \"GitHub\" -f password --copy\n" +
			"bitwarden-client item get \"GitHub\" -f totp\n" +
			"bitwarden-client item get \"GitHub\" -f fields.API_TOKEN\n" +
			"bitwarden-client item get \"Deploy Key\" -f ssh.public_key\n" +
			"bitwarden-client item get \"GitHub\" --auto-unlock -f password",
		"item create": "# Pipe a newly generated password on stdin so it never enters shell history\n" +
			"bitwarden-client generate password | bitwarden-client item create \"Prod DB\" --folder Production --username pgadmin --password -\n" +
			"# Create an organization item assigned to one or more collections\n" +
			"bitwarden-client item create \"Shared AWS\" --org Engineering --collection Infra --username deploy --password -\n" +
			"# Store a secure note or SSH key pair\n" +
			"bitwarden-client item create \"Runbook\" --type note --notes \"Rotate quarterly\"\n" +
			"bitwarden-client item create \"Deploy Key\" --type ssh --private-key-file ~/.ssh/id_ed25519\n" +
			"# Create a login with custom hidden fields read from stdin\n" +
			"bitwarden-client item create \"Stripe API\" --username svc --hidden-field secret_key=-",
		"item edit": "bitwarden-client item edit \"Prod DB\" --notes rotated\n" +
			"bitwarden-client item edit \"Prod DB\" --folder Staging --favorite=true\n" +
			"bitwarden-client item edit \"Shared AWS\" --collection Infra --collection Ops\n" +
			"bitwarden-client item edit \"Prod DB\" --field env=staging --remove-field legacy_key\n" +
			"bitwarden-client generate password | bitwarden-client item edit \"Prod DB\" --password -",
		"item share": "# Move a personal item into an organization and collections (irreversible)\n" +
			"bitwarden-client item share \"Prod DB\" --org Engineering --collection Prod\n" +
			"bitwarden-client item share \"Prod DB\" --org Engineering --collection Prod --collection Oncall -y",
		"item delete": "# Move item to Bitwarden trash (recoverable)\n" +
			"bitwarden-client item delete \"Prod DB\"\n" +
			"# Permanently delete without confirmation prompt\n" +
			"bitwarden-client item delete \"Prod DB\" --permanent -y",
		"attachment": "bitwarden-client attachment list \"Prod DB\"\n" +
			"bitwarden-client attachment upload \"Prod DB\" ./ca.pem\n" +
			"bitwarden-client attachment download \"Prod DB\" ca.pem --out ./ca.pem\n" +
			"bitwarden-client attachment delete \"Prod DB\" ca.pem -y",
		"attachment list": "bitwarden-client attachment list \"Prod DB\"\n" +
			"bitwarden-client attachment list \"Prod DB\" -o json",
		"attachment upload": "bitwarden-client attachment upload \"Prod DB\" ./ca.pem\n" +
			"bitwarden-client attachment upload \"Prod DB\" ./bundle.pem --name tls-bundle.pem",
		"attachment download": "# Save to sanitized attachment filename in cwd (mode 0600, no overwrite)\n" +
			"bitwarden-client attachment download \"Prod DB\" ca.pem\n" +
			"# Stream decrypted bytes to stdout\n" +
			"bitwarden-client attachment download \"Prod DB\" ca.pem --out -",
		"attachment delete": "bitwarden-client attachment delete \"Prod DB\" ca.pem\n" +
			"bitwarden-client attachment delete \"Prod DB\" ca.pem -y",
		"trash": "bitwarden-client trash list\n" +
			"bitwarden-client trash restore \"Prod DB\"\n" +
			"bitwarden-client trash delete \"Prod DB\" -y\n" +
			"bitwarden-client trash empty -y",
		"trash list": "bitwarden-client trash list\n" +
			"bitwarden-client trash list --org Engineering -o json",
		"trash restore": "bitwarden-client trash restore \"Prod DB\"\n" +
			"bitwarden-client trash restore \"Prod DB\" -o json",
		"trash delete": "bitwarden-client trash delete \"Prod DB\"\n" +
			"bitwarden-client trash delete \"Prod DB\" -y",
		"trash empty": "# Empty personal trash only\n" +
			"bitwarden-client trash empty -y\n" +
			"# Empty trash for a specific organization\n" +
			"bitwarden-client trash empty --org Engineering -y",
		"folder": "bitwarden-client folder list\n" +
			"bitwarden-client folder create Production\n" +
			"bitwarden-client folder edit Production --name Prod\n" +
			"bitwarden-client folder delete Prod -y",
		"folder list": "bitwarden-client folder list\n" +
			"bitwarden-client folder list -o json",
		"folder create": "bitwarden-client folder create Production\n" +
			"bitwarden-client folder create Production -o json",
		"folder edit": "bitwarden-client folder edit Production --name \"Prod Servers\"\n" +
			"bitwarden-client folder edit Production --name \"Prod Servers\" -o json",
		"folder delete": "bitwarden-client folder delete Production\n" +
			"bitwarden-client folder delete Production -y",
		"org": "bitwarden-client org list\n" +
			"bitwarden-client org list -o json",
		"org list": "bitwarden-client org list\n" +
			"bitwarden-client org list -o yaml",
		"collection": "bitwarden-client collection list\n" +
			"bitwarden-client collection list --org Engineering",
		"collection list": "bitwarden-client collection list\n" +
			"bitwarden-client collection list --org Engineering -o json",
		"fido": "bitwarden-client fido list\n" +
			"bitwarden-client fido list --fido-transport hid -o json",
		"fido list": "bitwarden-client fido list\n" +
			"bitwarden-client fido list --fido-transport hid\n" +
			"bitwarden-client fido list --fido-transport nfc -o json",
		"config": "bitwarden-client config show\n" +
			"bitwarden-client config show -o json",
		"config show": "bitwarden-client config show\n" +
			"bitwarden-client config show --config ~/.config/bitwarden/config.yaml -o yaml",
		"version": "bitwarden-client version\n" +
			"bitwarden-client version -o json",
	}
	cobrax.AttachExamples(root, examples)
}
