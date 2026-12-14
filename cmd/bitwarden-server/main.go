package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/logging"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/daemonkit/memsec"
	"github.com/smartcard-go/daemonkit/syslock"

	"github.com/smartcard-go/bitwarden/internal/config"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/sandbox"
	"github.com/smartcard-go/bitwarden/internal/server"
	"github.com/smartcard-go/bitwarden/internal/sshagent"
	"github.com/smartcard-go/bitwarden/internal/state"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return cobrax.MainContext(ctx, newRootCmd(), args)
}

type flags struct {
	configFile        string
	socket            string
	logLevel          string
	logFormat         string
	serverURL         string
	region            string
	lockTimeout       time.Duration
	maxUnlockDuration time.Duration
	maxUnlockAttempts int
	maxFileSizeMB     int
	syncInterval      time.Duration
	lockOnScreenLock  bool
	lockOnSleep       bool
	deviceName        string
	allowExes         []string
	sshAgentAllowExes []string
	stateDir          string
	fidoTransport     string
	fidoDevice        string
	sshAgentSocket    string
	sshAgentConfirm   bool
}

func newRootCmd() *cobra.Command {
	f := &flags{}
	root := &cobra.Command{
		Use:           "bitwarden-server",
		Short:         "Hardened Bitwarden vault daemon communicating over Connect-RPC v2 Unix domain sockets",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pf := root.PersistentFlags()
	pf.StringVar(&f.configFile, "config", "", "config file path (YAML, TOML, or JSON)")
	pf.StringVar(&f.socket, "socket", ipc.DefaultSocketPath("bitwarden-server", "bw.sock"), "Unix domain socket path")
	pf.StringVar(&f.logLevel, "log-level", "info", "log level: debug, info, warn, error")
	pf.StringVar(&f.logFormat, "log-format", "text", "log format: text or json")
	pf.StringVar(&f.serverURL, "server-url", "", "custom Bitwarden or Vaultwarden base URL")
	pf.StringVar(&f.region, "region", "us", "Bitwarden cloud region: us or eu")
	pf.DurationVar(&f.lockTimeout, "lock-timeout", 15*time.Minute, "idle auto-lock timeout (0 disables)")
	pf.DurationVar(&f.maxUnlockDuration, "max-unlock-duration", 0, "hard maximum unlock duration regardless of activity (0 disables)")
	pf.IntVar(&f.maxUnlockAttempts, "max-unlock-attempts", 5, "maximum consecutive failed password unlocks before purging session (0 disables)")
	pf.IntVar(&f.maxFileSizeMB, "max-file-size-mb", 100, "maximum file attachment or send upload/download size in MiB")
	pf.DurationVar(&f.syncInterval, "sync-interval", 5*time.Minute, "background vault revision sync interval while unlocked (0 disables)")
	pf.BoolVar(&f.lockOnScreenLock, "lock-on-screen-lock", true, "auto-lock vault when OS screen locks")
	pf.BoolVar(&f.lockOnSleep, "lock-on-sleep", true, "auto-lock vault when system sleeps or suspends")
	pf.StringVar(&f.deviceName, "device-name", "", "device name reported to Bitwarden")
	pf.StringSliceVar(&f.allowExes, "allow-exe", nil, "optional peer executable path allowlist for the vault RPC socket")
	pf.StringSliceVar(&f.sshAgentAllowExes, "ssh-agent-allow-exe", nil, "optional peer executable path allowlist for the SSH agent socket (defaults to same-UID)")
	pf.StringVar(&f.stateDir, "state-dir", state.DefaultStateDir(), "directory for non-secret local state (device_id)")
	pf.StringVar(&f.fidoTransport, "fido-transport", "auto", "default FIDO transport: auto, hid, or nfc")
	pf.StringVar(&f.fidoDevice, "fido-device", "", "default FIDO device selector")
	pf.StringVar(&f.sshAgentSocket, "ssh-agent-socket", "", "Unix domain socket path for read-only OpenSSH ssh-agent (empty disables)")
	pf.BoolVar(&f.sshAgentConfirm, "ssh-agent-confirm", false, "require FIDO2 authenticator touch confirmation for each ssh-agent signature")

	serveCmd := &cobra.Command{
		Use:   "serve",
		Short: "start the Bitwarden vault server daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServe(cmd, f)
		},
	}

	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved server configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cfgCmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.LoadServer(cmd, f.configFile)
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			cfgUsed := cfg.ConfigUsed
			if cfgUsed == "" {
				cfgUsed = "(none)"
			}
			s.Row("Config file", cfgUsed)
			s.Row("Socket", cfg.Socket)
			s.Row("Log level", cfg.LogLevel)
			s.Row("Log format", cfg.LogFormat)
			s.Row("Region", cfg.Region)
			if cfg.ServerURL != "" {
				s.Row("Server URL", cfg.ServerURL)
			}
			s.Row("Lock timeout", cfg.LockTimeout.String())
			s.Row("Max unlock duration", cfg.MaxUnlockDuration.String())
			s.Row("Max unlock attempts", strconv.Itoa(cfg.MaxUnlockAttempts))
			s.Row("Max file size", strconv.Itoa(cfg.MaxFileSizeMB)+" MiB")
			s.Row("Sync interval", cfg.SyncInterval.String())
			s.Row("Lock on screen lock", strconv.FormatBool(cfg.LockOnScreenLock))
			s.Row("Lock on sleep", strconv.FormatBool(cfg.LockOnSleep))
			s.Row("State dir", cfg.StateDir)
			s.Row("FIDO transport", cfg.FidoTransport)
			if cfg.FidoDevice != "" {
				s.Row("FIDO device", cfg.FidoDevice)
			}
			if cfg.SSHAgentSocket != "" {
				s.Row("SSH agent socket", cfg.SSHAgentSocket)
			}
			s.Row("SSH agent confirm", strconv.FormatBool(cfg.SSHAgentConfirm))
			if len(cfg.AllowExes) > 0 {
				s.Row("Allowed exes", strings.Join(cfg.AllowExes, ", "))
			}
			if len(cfg.SSHAgentAllowExes) > 0 {
				s.Row("SSH agent allowed exes", strings.Join(cfg.SSHAgentAllowExes, ", "))
			}
			return s.Flush()
		},
	})

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "show bitwarden-server version and runtime security features",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "bitwarden-server %s (%s, %s, go=%s, runtime/secret=%v)\n",
				version, commit, runtime.GOOS+"/"+runtime.GOARCH, runtime.Version(), memsec.SecretModeSupported())
			return err
		},
	}

	root.AddCommand(serveCmd, cfgCmd, versionCmd)
	root.SetUsageTemplate(strings.Replace(
		root.UsageTemplate(),
		"{{if .Runnable}}",
		"{{if and .Runnable (not .HasAvailableSubCommands)}}",
		1,
	))
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func runServe(cmd *cobra.Command, f *flags) error {
	defer memsec.Purge()

	cfg, err := config.LoadServer(cmd, f.configFile)
	if err != nil {
		return err
	}
	logger, err := logging.New(logging.Config{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
	}, cmd.ErrOrStderr())
	if err != nil {
		return clierr.Usage("%v", err)
	}

	if err := memsec.HardenProcess(); err != nil {
		logger.Warn("process hardening incomplete", "error", err)
	}

	deviceID, err := state.LoadOrCreateDeviceID(cfg.StateDir)
	if err != nil {
		return err
	}

	v := vault.New(&vault.Options{
		DefaultServerURL:     cfg.ServerURL,
		DefaultRegion:        cfg.Region,
		DefaultFidoTransport: cfg.FidoTransport,
		DefaultFidoDevice:    cfg.FidoDevice,
		LockTimeout:          cfg.LockTimeout,
		MaxUnlockDuration:    cfg.MaxUnlockDuration,
		MaxUnlockAttempts:    cfg.MaxUnlockAttempts,
		MaxFileSizeMB:        cfg.MaxFileSizeMB,
		SyncInterval:         cfg.SyncInterval,
		DeviceID:             deviceID,
		DeviceName:           cfg.DeviceName,
		Logger:               logger,
	})

	watchCtx, cancelWatch := context.WithCancel(cmd.Context())
	syslockDone := syslock.Start(watchCtx, syslock.Options{
		LockOnScreenLock: cfg.LockOnScreenLock,
		LockOnSleep:      cfg.LockOnSleep,
		LockOnSignalUSR1: true,
		Logger:           logger,
		OnLock: func(reason syslock.Reason) {
			v.LockWithReason(string(reason))
		},
	})
	syncDone := v.StartBackgroundSync(watchCtx)
	defer func() {
		cancelWatch()
		<-syncDone
		<-syslockDone
	}()

	landlockApplied, lerr := sandbox.Apply(sandbox.Options{
		SocketPath:     cfg.Socket,
		SSHAgentSocket: cfg.SSHAgentSocket,
	})
	if lerr != nil {
		logger.Warn("landlock sandbox unavailable", "error", lerr)
	}

	logger.Info("starting bitwarden-server",
		"version", version,
		"pid", os.Getpid(),
		"uid", os.Getuid(),
		"hardened_runtime", memsec.SecretModeSupported(),
		"landlock_applied", landlockApplied,
		"lock_timeout", cfg.LockTimeout,
		"max_unlock_duration", cfg.MaxUnlockDuration,
		"max_unlock_attempts", cfg.MaxUnlockAttempts,
		"sync_interval", cfg.SyncInterval,
		"lock_on_screen_lock", cfg.LockOnScreenLock,
		"lock_on_sleep", cfg.LockOnSleep,
		"ssh_agent_socket", cfg.SSHAgentSocket,
		"ssh_agent_confirm", cfg.SSHAgentConfirm,
	)

	if cfg.SSHAgentSocket == "" {
		return server.ServeUnix(cmd.Context(), cfg.Socket, server.Options{
			Vault:       v,
			Logger:      logger,
			AllowedExes: cfg.AllowExes,
		})
	}

	serveCtx, cancelServe := context.WithCancel(cmd.Context())
	defer cancelServe()

	var confirmSign sshagent.ConfirmSignFunc
	if cfg.SSHAgentConfirm {
		confirmSign = func(ctx context.Context, _, _ string, _ *ipc.PeerCred) error {
			return fido.ConfirmPresence(ctx, cfg.FidoDevice, cfg.FidoTransport)
		}
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- server.ServeUnix(serveCtx, cfg.Socket, server.Options{
			Vault:       v,
			Logger:      logger,
			AllowedExes: cfg.AllowExes,
		})
	}()
	go func() {
		errCh <- sshagent.ServeUnix(serveCtx, cfg.SSHAgentSocket, sshagent.Options{
			Vault:       v,
			Logger:      logger,
			AllowedExes: cfg.SSHAgentAllowExes,
			ConfirmSign: confirmSign,
		})
	}()

	err1 := <-errCh
	cancelServe()
	err2 := <-errCh
	if err1 != nil {
		return err1
	}
	return err2
}
