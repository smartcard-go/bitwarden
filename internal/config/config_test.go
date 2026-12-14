package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/smartcard-go/bitwarden/internal/config"
)

func TestConfigPrecedenceAndSecretRejection(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
socket: /tmp/from-file.sock
log-level: debug
server:
  region: eu
  lock-timeout: 5m
  max-unlock-duration: 3h
  lock-on-screen-lock: false
  lock-on-sleep: true
  allow-exe:
    - /usr/bin/bitwarden-client
client:
  email: file@example.com
  timeout: 45s
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := &cobra.Command{Use: "test"}
	var socketFlag, logLevel, region, serverURL, deviceName, stateDir, fidoT, fidoD string
	var lockTO, maxUnlock time.Duration
	var lockScreen, lockSleep bool
	var allowExes []string
	cmd.Flags().StringVar(&socketFlag, "socket", "", "")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "")
	cmd.Flags().StringVar(&region, "region", "us", "")
	cmd.Flags().StringVar(&serverURL, "server-url", "", "")
	cmd.Flags().DurationVar(&lockTO, "lock-timeout", 15*time.Minute, "")
	cmd.Flags().DurationVar(&maxUnlock, "max-unlock-duration", 0, "")
	cmd.Flags().BoolVar(&lockScreen, "lock-on-screen-lock", true, "")
	cmd.Flags().BoolVar(&lockSleep, "lock-on-sleep", true, "")
	cmd.Flags().StringVar(&deviceName, "device-name", "", "")
	cmd.Flags().StringSliceVar(&allowExes, "allow-exe", nil, "")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "")
	cmd.Flags().StringVar(&fidoT, "fido-transport", "auto", "")
	cmd.Flags().StringVar(&fidoD, "fido-device", "", "")

	t.Setenv("BITWARDEN_REGION", "us")
	t.Setenv("BITWARDEN_LOCK_ON_SLEEP", "false")
	t.Setenv("BITWARDEN_MAX_UNLOCK_DURATION", "2h")
	if err := cmd.Flags().Set("socket", "/tmp/from-flag.sock"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set("max-unlock-duration", "1h"); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadServer(cmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer: %v", err)
	}
	if cfg.Socket != "/tmp/from-flag.sock" {
		t.Fatalf("socket = %q, want flag precedence /tmp/from-flag.sock", cfg.Socket)
	}
	if cfg.Region != "us" {
		t.Fatalf("region = %q, want env precedence us", cfg.Region)
	}
	if cfg.LockTimeout != 5*time.Minute {
		t.Fatalf("lock-timeout = %v, want config file 5m", cfg.LockTimeout)
	}
	if cfg.MaxUnlockDuration != time.Hour {
		t.Fatalf("max-unlock-duration = %v, want flag precedence 1h", cfg.MaxUnlockDuration)
	}
	if cfg.LockOnScreenLock {
		t.Fatal("lock-on-screen-lock = true, want config file false")
	}
	if cfg.LockOnSleep {
		t.Fatal("lock-on-sleep = true, want env override false")
	}
	if len(cfg.AllowExes) != 1 || cfg.AllowExes[0] != "/usr/bin/bitwarden-client" {
		t.Fatalf("allow-exe = %v, want [/usr/bin/bitwarden-client]", cfg.AllowExes)
	}

	// Verify defaults when no config/env/flag set.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))
	defaultCfg, err := config.LoadServer(&cobra.Command{Use: "empty"}, "")
	if err != nil {
		t.Fatalf("LoadServer defaults: %v", err)
	}
	if defaultCfg.MaxUnlockDuration != 2*time.Hour {
		t.Fatalf("defaultCfg.MaxUnlockDuration with env = %v, want 2h", defaultCfg.MaxUnlockDuration)
	}
	if !defaultCfg.LockOnScreenLock {
		t.Fatal("defaultCfg.LockOnScreenLock = false, want true")
	}

	// Secret keys in config file MUST be rejected.
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("client:\n  password: oops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadClient(nil, badPath); err == nil {
		t.Fatal("expected LoadClient to reject secret key in config file")
	}
}

func TestClientAuthMethodPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))

	// 1) Default with nil cmd -> password.
	defCfg, err := config.LoadClient(nil, "")
	if err != nil {
		t.Fatalf("LoadClient default: %v", err)
	}
	if defCfg.AuthMethod != "password" {
		t.Fatalf("default AuthMethod = %q, want password", defCfg.AuthMethod)
	}

	// 2) Config file client.auth-method -> fido (and legacy client.method ignored).
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n  fido-transport: hid\n  fido-device: hw-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileCfg, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient file: %v", err)
	}
	if fileCfg.AuthMethod != "fido" || fileCfg.FidoTransport != "hid" || fileCfg.FidoDevice != "hw-1" {
		t.Fatalf("file cfg = %+v, want auth=fido transport=hid device=hw-1", fileCfg)
	}

	legacyPath := filepath.Join(dir, "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("client:\n  method: fido\n  transport: nfc\n  device: legacy-dev\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyCfg, err := config.LoadClient(nil, legacyPath)
	if err != nil {
		t.Fatalf("LoadClient legacy file: %v", err)
	}
	if legacyCfg.AuthMethod != "password" || legacyCfg.FidoTransport != "auto" || legacyCfg.FidoDevice != "" {
		t.Fatalf("legacy keys should be ignored, got %+v", legacyCfg)
	}

	// 3) Canonical env var overrides config file.
	t.Setenv("BITWARDEN_METHOD", "password")
	envIgnored, err := config.LoadClient(nil, cfgPath)
	if err != nil || envIgnored.AuthMethod != "fido" {
		t.Fatalf("BITWARDEN_METHOD should be ignored, got (%q, %v)", envIgnored.AuthMethod, err)
	}

	t.Setenv("BITWARDEN_AUTH_METHOD", "password")
	envAuthCfg, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient env BITWARDEN_AUTH_METHOD: %v", err)
	}
	if envAuthCfg.AuthMethod != "password" {
		t.Fatalf("BITWARDEN_AUTH_METHOD AuthMethod = %q, want password", envAuthCfg.AuthMethod)
	}

	// 4) Explicit --auth-method flag overrides env and config file.
	cmd := &cobra.Command{Use: "login"}
	var method, transport, device string
	cmd.Flags().StringVarP(&method, "auth-method", "m", "password", "")
	cmd.Flags().StringVar(&transport, "fido-transport", "auto", "")
	cmd.Flags().StringVar(&device, "fido-device", "", "")
	if err := cmd.Flags().Set("auth-method", "fido"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set("fido-transport", "nfc"); err != nil {
		t.Fatal(err)
	}
	flagCfg, err := config.LoadClient(cmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient flag: %v", err)
	}
	if flagCfg.AuthMethod != "fido" || flagCfg.FidoTransport != "nfc" {
		t.Fatalf("flag cfg = %+v, want auth-method=fido fido-transport=nfc", flagCfg)
	}
}

func TestClientOutputFormatPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))

	// 1) Default -> text.
	defCfg, err := config.LoadClient(nil, "")
	if err != nil {
		t.Fatalf("LoadClient default: %v", err)
	}
	if defCfg.Output != "text" {
		t.Fatalf("default output = %q, want text", defCfg.Output)
	}

	// 2) client.output: yaml.
	yamlCfgPath := filepath.Join(dir, "yaml.yaml")
	if err := os.WriteFile(yamlCfgPath, []byte("client:\n  output: yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlCfg, err := config.LoadClient(nil, yamlCfgPath)
	if err != nil {
		t.Fatalf("LoadClient yaml file: %v", err)
	}
	if yamlCfg.Output != "yaml" {
		t.Fatalf("yaml config output = %q, want yaml", yamlCfg.Output)
	}

	// 3) Legacy client.json: true is ignored -> text.
	legacyJSONPath := filepath.Join(dir, "legacy-json.yaml")
	if err := os.WriteFile(legacyJSONPath, []byte("client:\n  json: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyCfg, err := config.LoadClient(nil, legacyJSONPath)
	if err != nil {
		t.Fatalf("LoadClient legacy json: %v", err)
	}
	if legacyCfg.Output != "text" {
		t.Fatalf("legacy json output = %q, want text", legacyCfg.Output)
	}

	// 4) Env var overrides config file.
	t.Setenv("BITWARDEN_OUTPUT", "json")
	envCfg, err := config.LoadClient(nil, yamlCfgPath)
	if err != nil {
		t.Fatalf("LoadClient BITWARDEN_OUTPUT: %v", err)
	}
	if envCfg.Output != "json" {
		t.Fatalf("env output = %q, want json", envCfg.Output)
	}

	// 5) --output flag overrides env and config.
	newCmd := func() *cobra.Command {
		c := &cobra.Command{Use: "test"}
		var out string
		c.Flags().StringVarP(&out, "output", "o", "text", "")
		return c
	}
	cmdYAML := newCmd()
	if err := cmdYAML.Flags().Set("output", "yaml"); err != nil {
		t.Fatal(err)
	}
	flagCfg, err := config.LoadClient(cmdYAML, yamlCfgPath)
	if err != nil {
		t.Fatalf("LoadClient --output yaml: %v", err)
	}
	if flagCfg.Output != "yaml" {
		t.Fatalf("--output flag = %q, want yaml", flagCfg.Output)
	}

	// 6) Removed "yml" alias and unknown formats must fail.
	cmdYML := newCmd()
	_ = cmdYML.Flags().Set("output", "yml")
	if _, err := config.LoadClient(cmdYML, ""); err == nil {
		t.Fatal("expected error for removed yml alias")
	}

	cmdBad := newCmd()
	_ = cmdBad.Flags().Set("output", "xml")
	if _, err := config.LoadClient(cmdBad, ""); err == nil {
		t.Fatal("expected error for invalid --output xml")
	}
}

func TestNewServerAndClientOptionsPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))

	// 1) Defaults.
	defSrv, err := config.LoadServer(nil, "")
	if err != nil {
		t.Fatalf("LoadServer defaults: %v", err)
	}
	if defSrv.SSHAgentSocket != "" {
		t.Fatalf("default SSHAgentSocket = %q, want empty", defSrv.SSHAgentSocket)
	}
	defCli, err := config.LoadClient(nil, "")
	if err != nil {
		t.Fatalf("LoadClient defaults: %v", err)
	}
	if defCli.AutoUnlock || defCli.CopyTTL != 30*time.Second {
		t.Fatalf("default client = (AutoUnlock=%v, CopyTTL=%v), want (false, 30s)", defCli.AutoUnlock, defCli.CopyTTL)
	}

	// 2) Config file values.
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
server:
  ssh-agent-socket: /tmp/file-agent.sock
client:
  auto-unlock: true
  copy-ttl: 45s
`), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer file: %v", err)
	}
	if fileSrv.SSHAgentSocket != "/tmp/file-agent.sock" {
		t.Fatalf("file SSHAgentSocket = %q, want /tmp/file-agent.sock", fileSrv.SSHAgentSocket)
	}
	fileCli, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient file: %v", err)
	}
	if !fileCli.AutoUnlock || fileCli.CopyTTL != 45*time.Second {
		t.Fatalf("file client = (AutoUnlock=%v, CopyTTL=%v), want (true, 45s)", fileCli.AutoUnlock, fileCli.CopyTTL)
	}

	// 3) Environment overrides config file.
	t.Setenv("BITWARDEN_SSH_AGENT_SOCKET", "/tmp/env-agent.sock")
	t.Setenv("BITWARDEN_AUTO_UNLOCK", "false")
	t.Setenv("BITWARDEN_COPY_TTL", "1m")
	envSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer env: %v", err)
	}
	if envSrv.SSHAgentSocket != "/tmp/env-agent.sock" {
		t.Fatalf("env SSHAgentSocket = %q, want /tmp/env-agent.sock", envSrv.SSHAgentSocket)
	}
	envCli, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient env: %v", err)
	}
	if envCli.AutoUnlock || envCli.CopyTTL != time.Minute {
		t.Fatalf("env client = (AutoUnlock=%v, CopyTTL=%v), want (false, 1m)", envCli.AutoUnlock, envCli.CopyTTL)
	}

	// 4) Flags override environment and config file.
	srvCmd := &cobra.Command{Use: "srv"}
	var srvSock string
	srvCmd.Flags().StringVar(&srvSock, "ssh-agent-socket", "", "")
	if err := srvCmd.Flags().Set("ssh-agent-socket", "/tmp/flag-agent.sock"); err != nil {
		t.Fatal(err)
	}
	flagSrv, err := config.LoadServer(srvCmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer flag: %v", err)
	}
	if flagSrv.SSHAgentSocket != "/tmp/flag-agent.sock" {
		t.Fatalf("flag SSHAgentSocket = %q, want /tmp/flag-agent.sock", flagSrv.SSHAgentSocket)
	}

	cliCmd := &cobra.Command{Use: "cli"}
	var autoUnlock bool
	var copyTTL time.Duration
	cliCmd.Flags().BoolVar(&autoUnlock, "auto-unlock", false, "")
	cliCmd.Flags().DurationVar(&copyTTL, "copy-ttl", 30*time.Second, "")
	if err := cliCmd.Flags().Set("auto-unlock", "true"); err != nil {
		t.Fatal(err)
	}
	if err := cliCmd.Flags().Set("copy-ttl", "0"); err != nil {
		t.Fatal(err)
	}
	flagCli, err := config.LoadClient(cliCmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient flag: %v", err)
	}
	if !flagCli.AutoUnlock || flagCli.CopyTTL != 0 {
		t.Fatalf("flag client = (AutoUnlock=%v, CopyTTL=%v), want (true, 0)", flagCli.AutoUnlock, flagCli.CopyTTL)
	}
}

func TestServerSyncIntervalAndSSHAgentAllowExesPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))

	defSrv, err := config.LoadServer(nil, "")
	if err != nil {
		t.Fatalf("LoadServer defaults: %v", err)
	}
	if defSrv.SyncInterval != 5*time.Minute {
		t.Fatalf("default SyncInterval = %v, want 5m", defSrv.SyncInterval)
	}
	if len(defSrv.SSHAgentAllowExes) != 0 {
		t.Fatalf("default SSHAgentAllowExes = %v, want empty", defSrv.SSHAgentAllowExes)
	}

	cfgPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
server:
  sync-interval: 2m
  allow-exe:
    - /usr/local/bin/bitwarden-client
  ssh-agent-allow-exe:
    - /usr/bin/ssh
    - /usr/bin/git
`), 0o600); err != nil {
		t.Fatal(err)
	}

	fileSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer file: %v", err)
	}
	if fileSrv.SyncInterval != 2*time.Minute {
		t.Fatalf("file SyncInterval = %v, want 2m", fileSrv.SyncInterval)
	}
	if len(fileSrv.AllowExes) != 1 || fileSrv.AllowExes[0] != "/usr/local/bin/bitwarden-client" {
		t.Fatalf("file AllowExes = %v", fileSrv.AllowExes)
	}
	if len(fileSrv.SSHAgentAllowExes) != 2 || fileSrv.SSHAgentAllowExes[0] != "/usr/bin/ssh" {
		t.Fatalf("file SSHAgentAllowExes = %v", fileSrv.SSHAgentAllowExes)
	}

	t.Setenv("BITWARDEN_SYNC_INTERVAL", "0")
	t.Setenv("BITWARDEN_SSH_AGENT_ALLOW_EXE", "/opt/bin/ssh, /opt/bin/git")
	envSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer env: %v", err)
	}
	if envSrv.SyncInterval != 0 {
		t.Fatalf("env SyncInterval = %v, want 0", envSrv.SyncInterval)
	}
	if len(envSrv.SSHAgentAllowExes) != 2 || envSrv.SSHAgentAllowExes[1] != "/opt/bin/git" {
		t.Fatalf("env SSHAgentAllowExes = %v", envSrv.SSHAgentAllowExes)
	}

	srvCmd := &cobra.Command{Use: "serve"}
	var syncInt time.Duration
	var sshAllow []string
	srvCmd.Flags().DurationVar(&syncInt, "sync-interval", 5*time.Minute, "")
	srvCmd.Flags().StringSliceVar(&sshAllow, "ssh-agent-allow-exe", nil, "")
	if err := srvCmd.Flags().Set("sync-interval", "90s"); err != nil {
		t.Fatal(err)
	}
	if err := srvCmd.Flags().Set("ssh-agent-allow-exe", "/usr/local/bin/ssh"); err != nil {
		t.Fatal(err)
	}
	flagSrv, err := config.LoadServer(srvCmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer flag: %v", err)
	}
	if flagSrv.SyncInterval != 90*time.Second {
		t.Fatalf("flag SyncInterval = %v, want 90s", flagSrv.SyncInterval)
	}
	if len(flagSrv.SSHAgentAllowExes) != 1 || flagSrv.SSHAgentAllowExes[0] != "/usr/local/bin/ssh" {
		t.Fatalf("flag SSHAgentAllowExes = %v", flagSrv.SSHAgentAllowExes)
	}
}

func TestServerMaxUnlockAttemptsPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))

	defSrv, err := config.LoadServer(nil, "")
	if err != nil {
		t.Fatalf("LoadServer defaults: %v", err)
	}
	if defSrv.MaxUnlockAttempts != 5 {
		t.Fatalf("default MaxUnlockAttempts = %d, want 5", defSrv.MaxUnlockAttempts)
	}

	cfgPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  max-unlock-attempts: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer file: %v", err)
	}
	if fileSrv.MaxUnlockAttempts != 7 {
		t.Fatalf("file MaxUnlockAttempts = %d, want 7", fileSrv.MaxUnlockAttempts)
	}

	t.Setenv("BITWARDEN_MAX_UNLOCK_ATTEMPTS", "3")
	envSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer env: %v", err)
	}
	if envSrv.MaxUnlockAttempts != 3 {
		t.Fatalf("env MaxUnlockAttempts = %d, want 3", envSrv.MaxUnlockAttempts)
	}

	// Verify explicit 0 flag disables max attempts cleanly.
	srvCmd := &cobra.Command{Use: "serve"}
	var attempts int
	srvCmd.Flags().IntVar(&attempts, "max-unlock-attempts", 5, "")
	if err := srvCmd.Flags().Set("max-unlock-attempts", "0"); err != nil {
		t.Fatal(err)
	}
	flagSrv, err := config.LoadServer(srvCmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer flag: %v", err)
	}
	if flagSrv.MaxUnlockAttempts != 0 {
		t.Fatalf("flag MaxUnlockAttempts = %d, want 0", flagSrv.MaxUnlockAttempts)
	}
}

func TestServerSSHAgentConfirmPrecedence(t *testing.T) {
	defSrv, err := config.LoadServer(nil, "")
	if err != nil {
		t.Fatalf("LoadServer default: %v", err)
	}
	if defSrv.SSHAgentConfirm {
		t.Fatal("default SSHAgentConfirm = true, want false")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  ssh-agent-confirm: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer config: %v", err)
	}
	if !cfgSrv.SSHAgentConfirm {
		t.Fatal("config SSHAgentConfirm = false, want true")
	}

	t.Setenv("BITWARDEN_SSH_AGENT_CONFIRM", "false")
	envSrv, err := config.LoadServer(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer env: %v", err)
	}
	if envSrv.SSHAgentConfirm {
		t.Fatal("env SSHAgentConfirm = true, want false")
	}

	srvCmd := &cobra.Command{Use: "serve"}
	var confirm bool
	srvCmd.Flags().BoolVar(&confirm, "ssh-agent-confirm", false, "")
	if err := srvCmd.Flags().Set("ssh-agent-confirm", "true"); err != nil {
		t.Fatal(err)
	}
	flagSrv, err := config.LoadServer(srvCmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer flag: %v", err)
	}
	if !flagSrv.SSHAgentConfirm {
		t.Fatal("flag SSHAgentConfirm = false, want true")
	}
}

func TestServerConfigMaxFileSizeMB(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	defCfg, err := config.LoadServer(&cobra.Command{Use: "serve"}, "")
	if err != nil {
		t.Fatalf("LoadServer defaults: %v", err)
	}
	if defCfg.MaxFileSizeMB != 100 {
		t.Fatalf("default MaxFileSizeMB = %d, want 100", defCfg.MaxFileSizeMB)
	}

	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  max-file-size-mb: 250\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileCfg, err := config.LoadServer(&cobra.Command{Use: "serve"}, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer file: %v", err)
	}
	if fileCfg.MaxFileSizeMB != 250 {
		t.Fatalf("file MaxFileSizeMB = %d, want 250", fileCfg.MaxFileSizeMB)
	}

	t.Setenv("BITWARDEN_MAX_FILE_SIZE_MB", "0")
	if _, err := config.LoadServer(&cobra.Command{Use: "serve"}, cfgPath); err == nil {
		t.Fatal("expected error for max-file-size-mb=0")
	}

	cmd := &cobra.Command{Use: "serve"}
	var sz int
	cmd.Flags().IntVar(&sz, "max-file-size-mb", 100, "")
	if err := cmd.Flags().Set("max-file-size-mb", "64"); err != nil {
		t.Fatal(err)
	}
	flagCfg, err := config.LoadServer(cmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadServer flag: %v", err)
	}
	if flagCfg.MaxFileSizeMB != 64 {
		t.Fatalf("flag MaxFileSizeMB = %d, want 64", flagCfg.MaxFileSizeMB)
	}
}
