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
	var lockTO time.Duration
	var allowExes []string
	cmd.Flags().StringVar(&socketFlag, "socket", "", "")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "")
	cmd.Flags().StringVar(&region, "region", "us", "")
	cmd.Flags().StringVar(&serverURL, "server-url", "", "")
	cmd.Flags().DurationVar(&lockTO, "lock-timeout", 15*time.Minute, "")
	cmd.Flags().StringVar(&deviceName, "device-name", "", "")
	cmd.Flags().StringSliceVar(&allowExes, "allow-exe", nil, "")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "")
	cmd.Flags().StringVar(&fidoT, "fido-transport", "auto", "")
	cmd.Flags().StringVar(&fidoD, "fido-device", "", "")

	t.Setenv("BITWARDEN_REGION", "us")
	if err := cmd.Flags().Set("socket", "/tmp/from-flag.sock"); err != nil {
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
	if len(cfg.AllowExes) != 1 || cfg.AllowExes[0] != "/usr/bin/bitwarden-client" {
		t.Fatalf("allow-exe = %v, want [/usr/bin/bitwarden-client]", cfg.AllowExes)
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
