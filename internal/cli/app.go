// Package cli implements the bitwarden-client Cobra/Viper CLI modeled after
// smartcard-go/piv and smartcard-go/fido2.
package cli

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/termio"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/clikit/logging"
	"github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/daemonkit/memsec"
	"go.yaml.in/yaml/v3"

	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/config"
)

// App holds runtime configuration, I/O streams, prompt hooks, and RPC transport
// factories for one bitwarden-client CLI invocation.
type App struct {
	In            io.Reader
	Out           io.Writer
	Err           io.Writer
	Prompter      termio.Prompter
	IsTerminal    func(io.Writer) bool
	AskLine       func(prompt string) (string, error)
	DialTransport func(cfg config.ClientConfig) connect.Transport
	Clipboard     Clipboard

	Version string
	Commit  string

	ConfigFile    string
	Socket        string
	LogLevel      string
	LogFormat     string
	Output        string
	FidoTransport string
	FidoDevice    string
	Timeout       time.Duration
	CopyTTL       time.Duration
	AutoUnlock    bool

	Config config.ClientConfig
	Logger *slog.Logger
}

// NewApp constructs an App wired to OS stdio, controlling-terminal secret prompts,
// and Unix domain socket h2c transport.
func NewApp() *App {
	a := &App{
		In:         os.Stdin,
		Out:        os.Stdout,
		Err:        os.Stderr,
		Prompter:   termio.NewPrompter(),
		IsTerminal: termio.DefaultIsTerminal,
		Version:    "dev",
		Commit:     "none",
	}
	a.AskLine = a.defaultAskLine
	return a
}

// Main runs the bitwarden-client CLI with SIGINT cancellation and returns a
// stable clikit/clierr exit code.
func Main(args []string, version, commit string) int {
	_ = memsec.HardenProcess()
	defer memsec.PurgeSecretHeap()

	a := NewApp()
	if version != "" {
		a.Version = version
	}
	if commit != "" {
		a.Commit = commit
	}
	return cobrax.Main(a.rootCmd(), args, classifyError)
}

// Run executes args against a root command built from a, returning any error.
func (a *App) Run(ctx context.Context, args []string) error {
	return cobrax.Execute(ctx, a.rootCmd(), args, a.Err) //nolint:contextcheck // cobrax.Execute injects ctx into cobra cmd.Context() for subcommands.
}

type exitCodeError struct {
	code int
}

func (*exitCodeError) Error() string { return "" }

func classifyError(err error) (int, bool) {
	if ece, ok := errors.AsType[*exitCodeError](err); ok {
		return ece.code, true
	}
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated, connect.CodePermissionDenied, connect.CodeFailedPrecondition:
		return clierr.ExitAuth, true
	case connect.CodeInvalidArgument:
		return clierr.ExitUsage, true
	case connect.CodeNotFound:
		if strings.Contains(strings.ToLower(err.Error()), "fido") ||
			strings.Contains(strings.ToLower(err.Error()), "authenticator") {
			return clierr.ExitNoCard, true
		}
		return clierr.ExitError, true
	default:
		return 0, false
	}
}

func (a *App) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "bitwarden-client",
		Short: "Bitwarden vault CLI communicating with bitwarden-server over Connect-RPC v2",
		Long: "bitwarden-client is a pure-Go CLI for bitwarden-server supporting master password, " +
			"2FA (TOTP/Email/WebAuthn), passwordless FIDO2 PRF authentication, secret injection, and SSH keys over Unix domain sockets.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.HasSubCommands() {
				return nil
			}
			return a.initConfig(cmd)
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "config file path (YAML, TOML, or JSON)")
	pf.StringVar(&a.Socket, "socket", ipc.DefaultSocketPath("bitwarden-server", "bw.sock"), "bitwarden-server Unix domain socket path")
	pf.StringVar(&a.LogLevel, "log-level", "warn", "client log level: debug, info, warn, error")
	pf.StringVar(&a.LogFormat, "log-format", "text", "client log format: text or json")
	pf.StringVarP(&a.Output, "output", "o", "text", "output format: text, json, or yaml")
	pf.StringVar(&a.FidoTransport, "fido-transport", "auto", "FIDO2 transport: auto, hid, or nfc")
	pf.StringVar(&a.FidoDevice, "fido-device", "", "FIDO2 authenticator index, path, serial, or name")
	pf.DurationVar(&a.Timeout, "timeout", 30*time.Second, "RPC timeout for unary requests")
	pf.DurationVar(&a.CopyTTL, "copy-ttl", 30*time.Second, "clipboard auto-clear delay for --copy (0 disables)")
	pf.BoolVar(&a.AutoUnlock, "auto-unlock", false, "automatically prompt to unlock or log in if the vault is locked or logged out")

	root.AddCommand(
		a.statusCmd(),
		a.loginCmd(),
		a.unlockCmd(),
		a.lockCmd(),
		a.logoutCmd(),
		a.syncCmd(),
		a.runCmd(),
		a.generateCmd(),
		a.gitCredentialCmd(),
		a.doctorCmd(),
		a.itemCmd(),
		a.attachmentCmd(),
		a.trashCmd(),
		a.folderCmd(),
		a.orgCmd(),
		a.collectionCmd(),
		a.fidoCmd(),
		a.configCmd(),
		a.versionCmd(),
		a.clearClipboardCmd(),
	)

	a.wireCompletions(root)
	attachExamples(root)
	enforceSubcommandGroups(root)
	root.SetUsageTemplate(strings.Replace(
		root.UsageTemplate(),
		"{{if .Runnable}}",
		"{{if and .Runnable (not .HasAvailableSubCommands)}}",
		1,
	))
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func enforceSubcommandGroups(root *cobra.Command) {
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasSubCommands() && !c.Runnable() {
			c.Args = cobra.NoArgs
			c.RunE = func(cmd *cobra.Command, _ []string) error {
				return cmd.Help()
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	for _, sub := range root.Commands() {
		walk(sub)
	}
}

func (a *App) initConfig(cmd *cobra.Command) error {
	cfg, err := config.LoadClient(cmd, a.ConfigFile)
	if err != nil {
		return err
	}
	a.Config = cfg
	logger, err := logging.New(logging.Config{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
	}, a.Err)
	if err != nil {
		return clierr.Usage("%v", err)
	}
	a.Logger = logger
	return nil
}

func (a *App) clients() (bitwardenv1connect.AuthServiceClient, bitwardenv1connect.VaultServiceClient) {
	var tr connect.Transport
	if a.DialTransport != nil {
		tr = a.DialTransport(a.Config)
	} else {
		hc := newVerifiedClientHTTP(a.Config.Socket)
		tr = connecthttp.NewTransport(hc, "http://bitwarden.local")
	}
	c := connect.NewClient(tr)
	return bitwardenv1connect.NewAuthServiceClient(c), bitwardenv1connect.NewVaultServiceClient(c)
}

func (a *App) rpcContext(parent context.Context) (context.Context, context.CancelFunc) {
	if a.Config.Timeout > 0 {
		return context.WithTimeout(parent, a.Config.Timeout)
	}
	return context.WithCancel(parent)
}

func (a *App) wrapRPCError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[clierr.Explained](err); ok {
		return err
	}
	if _, ok := errors.AsType[*net.OpError](err); ok || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return clierr.Explain(
			fmt.Sprintf("cannot connect to bitwarden-server at %s — start it with: bitwarden-server serve", a.Config.Socket),
			err,
		)
	}
	switch connect.CodeOf(err) {
	case connect.CodeFailedPrecondition:
		if strings.Contains(strings.ToLower(err.Error()), "locked") {
			return clierr.Explain(
				`vault is locked — run "bitwarden-client unlock" (or pass --auto-unlock)`,
				err,
			)
		}
	case connect.CodeUnauthenticated:
		return clierr.Explain(
			`not logged in — run "bitwarden-client login" (or pass --auto-unlock)`,
			err,
		)
	default:
		return err
	}
	return err
}

func isAutoUnlockableError(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated:
		return true
	case connect.CodeFailedPrecondition:
		return strings.Contains(strings.ToLower(err.Error()), "locked")
	default:
		return false
	}
}

func withAutoUnlock[T any](parent context.Context, a *App, fn func(context.Context) (T, error)) (T, error) {
	ctx, cancel := a.rpcContext(parent)
	res, err := fn(ctx)
	cancel()
	if err == nil {
		return res, nil
	}
	if a.Config.AutoUnlock && isAutoUnlockableError(err) {
		if uerr := a.unlockQuiet(parent, connect.CodeOf(err) == connect.CodeUnauthenticated); uerr != nil {
			var zero T
			return zero, a.wrapRPCError(uerr)
		}
		ctx2, cancel2 := a.rpcContext(parent)
		res, err = fn(ctx2)
		cancel2()
		if err == nil {
			return res, nil
		}
	}
	var zero T
	return zero, a.wrapRPCError(err)
}

func (a *App) isStructuredOutput() bool {
	return a.Config.Output == "json" || a.Config.Output == "yaml"
}

// WriteOutput serializes v as JSON or YAML according to a.Config.Output.
func (a *App) WriteOutput[T any](v T) error {
	if a.Config.Output == "yaml" {
		return a.WriteYAML(v)
	}
	return a.WriteJSON(v)
}

// WriteJSON serializes v using Go 1.27 encoding/json/v2 with 2-space indentation.
func (a *App) WriteJSON[T any](v T) error {
	if err := json.MarshalWrite(a.Out, v, jsontext.WithIndent("  ")); err != nil {
		return err
	}
	_, err := fmt.Fprintln(a.Out)
	return err
}

// WriteYAML serializes v as YAML with 2-space indentation.
func (a *App) WriteYAML[T any](v T) error {
	enc := yaml.NewEncoder(a.Out)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		_ = enc.Close()
		return err
	}
	return enc.Close()
}

func (a *App) defaultAskLine(prompt string) (string, error) {
	if prompt != "" {
		_, _ = fmt.Fprint(a.Err, prompt)
	}
	reader := bufio.NewReader(a.In)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *App) printRaw(val string) error {
	if a.IsTerminal != nil && a.IsTerminal(a.Out) {
		if strings.HasSuffix(val, "\n") {
			_, err := io.WriteString(a.Out, val)
			return err
		}
		_, err := fmt.Fprintln(a.Out, val)
		return err
	}
	_, err := io.WriteString(a.Out, val)
	return err
}
