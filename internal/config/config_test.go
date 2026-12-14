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
		t.Fatalf("lock-on-screen-lock = true, want config file false")
	}
	if cfg.LockOnSleep {
		t.Fatalf("lock-on-sleep = true, want env override false")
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
		t.Fatalf("defaultCfg.LockOnScreenLock = false, want true")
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

	// 2) Config file client.auth-method -> fido.
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("client:\n  auth-method: fido\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileCfg, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient file: %v", err)
	}
	if fileCfg.AuthMethod != "fido" {
		t.Fatalf("file AuthMethod = %q, want fido", fileCfg.AuthMethod)
	}

	// Config file alias client.method also supported.
	aliasPath := filepath.Join(dir, "alias.yaml")
	if err := os.WriteFile(aliasPath, []byte("client:\n  method: fido\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aliasCfg, err := config.LoadClient(nil, aliasPath)
	if err != nil {
		t.Fatalf("LoadClient alias file: %v", err)
	}
	if aliasCfg.AuthMethod != "fido" {
		t.Fatalf("alias file AuthMethod = %q, want fido", aliasCfg.AuthMethod)
	}

	// 3) Env var overrides config file.
	t.Setenv("BITWARDEN_METHOD", "password")
	envCfg, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient env BITWARDEN_METHOD: %v", err)
	}
	if envCfg.AuthMethod != "password" {
		t.Fatalf("BITWARDEN_METHOD AuthMethod = %q, want password", envCfg.AuthMethod)
	}

	t.Setenv("BITWARDEN_AUTH_METHOD", "fido")
	envAuthCfg, err := config.LoadClient(nil, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient env BITWARDEN_AUTH_METHOD: %v", err)
	}
	if envAuthCfg.AuthMethod != "fido" {
		t.Fatalf("BITWARDEN_AUTH_METHOD AuthMethod = %q, want fido", envAuthCfg.AuthMethod)
	}

	// 4) Explicit --method flag overrides env and config file.
	cmd := &cobra.Command{Use: "login"}
	var method string
	cmd.Flags().StringVarP(&method, "method", "m", "password", "")
	if err := cmd.Flags().Set("method", "password"); err != nil {
		t.Fatal(err)
	}
	flagCfg, err := config.LoadClient(cmd, cfgPath)
	if err != nil {
		t.Fatalf("LoadClient flag: %v", err)
	}
	if flagCfg.AuthMethod != "password" {
		t.Fatalf("flag AuthMethod = %q, want password", flagCfg.AuthMethod)
	}
}

func TestClientOutputFormatPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "empty-xdg"))

	// 1) Default -> text, JSON=false.
	defCfg, err := config.LoadClient(nil, "")
	if err != nil {
		t.Fatalf("LoadClient default: %v", err)
	}
	if defCfg.Output != "text" || defCfg.JSON {
		t.Fatalf("default output = (%q, JSON=%v), want (text, false)", defCfg.Output, defCfg.JSON)
	}

	// 2) client.output: yaml and yml alias.
	yamlCfgPath := filepath.Join(dir, "yaml.yaml")
	if err := os.WriteFile(yamlCfgPath, []byte("client:\n  output: YML\n  json: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlCfg, err := config.LoadClient(nil, yamlCfgPath)
	if err != nil {
		t.Fatalf("LoadClient yaml file: %v", err)
	}
	if yamlCfg.Output != "yaml" || yamlCfg.JSON {
		t.Fatalf("yaml config output = (%q, JSON=%v), want (yaml, false)", yamlCfg.Output, yamlCfg.JSON)
	}

	// 3) Legacy client.json: true without client.output -> json.
	legacyJSONPath := filepath.Join(dir, "legacy-json.yaml")
	if err := os.WriteFile(legacyJSONPath, []byte("client:\n  json: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyCfg, err := config.LoadClient(nil, legacyJSONPath)
	if err != nil {
		t.Fatalf("LoadClient legacy json: %v", err)
	}
	if legacyCfg.Output != "json" || !legacyCfg.JSON {
		t.Fatalf("legacy json output = (%q, JSON=%v), want (json, true)", legacyCfg.Output, legacyCfg.JSON)
	}

	// 4) Env var overrides config file.
	t.Setenv("BITWARDEN_OUTPUT", "yaml")
	envCfg, err := config.LoadClient(nil, legacyJSONPath)
	if err != nil {
		t.Fatalf("LoadClient BITWARDEN_OUTPUT: %v", err)
	}
	if envCfg.Output != "yaml" || envCfg.JSON {
		t.Fatalf("env output = (%q, JSON=%v), want (yaml, false)", envCfg.Output, envCfg.JSON)
	}

	// 5) --json flag sets output=json, JSON=true even when BITWARDEN_OUTPUT=yaml.
	newCmd := func() *cobra.Command {
		c := &cobra.Command{Use: "test"}
		var out string
		var jsonFlag bool
		c.Flags().StringVarP(&out, "output", "o", "text", "")
		c.Flags().BoolVar(&jsonFlag, "json", false, "")
		return c
	}
	cmdJSON := newCmd()
	if err := cmdJSON.Flags().Set("json", "true"); err != nil {
		t.Fatal(err)
	}
	flagJSONCfg, err := config.LoadClient(cmdJSON, yamlCfgPath)
	if err != nil {
		t.Fatalf("LoadClient --json: %v", err)
	}
	if flagJSONCfg.Output != "json" || !flagJSONCfg.JSON {
		t.Fatalf("--json flag output = (%q, JSON=%v), want (json, true)", flagJSONCfg.Output, flagJSONCfg.JSON)
	}

	// 6) Conflicting --json and --output yaml must fail.
	cmdConflict := newCmd()
	_ = cmdConflict.Flags().Set("json", "true")
	_ = cmdConflict.Flags().Set("output", "yaml")
	if _, err := config.LoadClient(cmdConflict, ""); err == nil {
		t.Fatal("expected error for conflicting --json and --output yaml flags")
	}

	// 7) Invalid output format must fail.
	cmdBad := newCmd()
	_ = cmdBad.Flags().Set("output", "xml")
	if _, err := config.LoadClient(cmdBad, ""); err == nil {
		t.Fatal("expected error for invalid --output xml")
	}
}
