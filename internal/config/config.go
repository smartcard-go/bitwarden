// Package config loads shared non-secret configuration for bitwarden-server and
// bitwarden-client using smartcard-go/clikit/config (non-global Viper) with strict
// precedence: explicit flags > environment variables > config file > defaults.
package config

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/smartcard-go/daemonkit/ipc"

	"github.com/smartcard-go/bitwarden/internal/state"
)

const (
	AppName   = "bitwarden"
	EnvPrefix = "BITWARDEN"
)

// ForbiddenSecretKeys lists configuration keys rejected if present in config.yaml
// so plaintext credentials, PINs, and tokens are never stored on disk.
var ForbiddenSecretKeys = buildForbiddenKeys()

func buildForbiddenKeys() []string {
	extra := []string{
		"password",
		"master_password",
		"master-password",
		"master_key",
		"master-key",
		"user_key",
		"user-key",
		"access_token",
		"access-token",
		"refresh_token",
		"refresh-token",
		"client_secret",
		"client-secret",
		"api_key",
		"api-key",
		"fido_pin",
		"fido-pin",
		"fido2_pin",
		"fido2-pin",
		"session_key",
		"session-key",
		"passphrase",
		"totp_secret",
		"totp-secret",
		"prf_key",
		"prf-key",
	}
	base := slices.Concat(clikitcfg.DefaultForbiddenSecretKeys, extra)
	out := make([]string, 0, len(base)+2*len(base))
	out = append(out, base...)
	for _, k := range base {
		out = append(out, "server."+k, "client."+k)
	}
	return out
}

// CommonConfig holds settings shared across server and client.
type CommonConfig struct {
	ConfigUsed string
	Socket     string
	LogLevel   string
	LogFormat  string
}

// ServerConfig holds resolved configuration for bitwarden-server.
type ServerConfig struct {
	CommonConfig

	ServerURL         string
	Region            string
	LockTimeout       time.Duration
	MaxUnlockDuration time.Duration
	MaxUnlockAttempts int
	MaxFileSizeMB     int
	SyncInterval      time.Duration
	LockOnScreenLock  bool
	LockOnSleep       bool
	DeviceName        string
	AllowExes         []string
	SSHAgentAllowExes []string
	StateDir          string
	FidoTransport     string
	FidoDevice        string
	SSHAgentSocket    string
	SSHAgentConfirm   bool
}

// ClientConfig holds resolved configuration for bitwarden-client.
type ClientConfig struct {
	CommonConfig

	AuthMethod    string
	Email         string
	ServerURL     string
	Region        string
	FidoTransport string
	FidoDevice    string
	Timeout       time.Duration
	CopyTTL       time.Duration
	AutoUnlock    bool
	Output        string
}

// NormalizeOutputFormat validates and normalizes an output format string into
// "text", "json", or "yaml". Empty defaults to "text".
func NormalizeOutputFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	case "yaml":
		return "yaml", nil
	default:
		return "", clierr.Usage("unknown output format %q (want text, json, or yaml)", raw)
	}
}

// LoadServer resolves ServerConfig from cmd flags, BITWARDEN_* env vars, config file, and defaults.
func LoadServer(cmd *cobra.Command, configFile string) (ServerConfig, error) {
	if configFile == "" && cmd != nil && !cmd.Flags().Changed("config") {
		configFile = os.Getenv("BITWARDEN_CONFIG")
	}
	defaults := map[string]any{
		"socket":              ipc.DefaultSocketPath("bitwarden-server", "bw.sock"),
		"log-level":           "info",
		"log-format":          "text",
		"region":              "us",
		"lock-timeout":        "15m",
		"max-unlock-duration": "0s",
		"max-unlock-attempts": 5,
		"max-file-size-mb":    100,
		"sync-interval":       "5m",
		"lock-on-screen-lock": true,
		"lock-on-sleep":       true,
		"ssh-agent-confirm":   false,
		"state-dir":           state.DefaultStateDir(),
		"fido-transport":      "auto",
	}
	v, used, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       AppName,
		EnvPrefix:     EnvPrefix,
		ConfigFile:    configFile,
		Defaults:      defaults,
		ForbiddenKeys: ForbiddenSecretKeys,
	})
	if err != nil {
		return ServerConfig{}, err
	}

	cfg := ServerConfig{
		ConfigUsed:        used,
		Socket:            resolveString(v, cmd, "socket", "server.socket", "socket"),
		LogLevel:          resolveString(v, cmd, "log-level", "server.log-level", "log-level"),
		LogFormat:         resolveString(v, cmd, "log-format", "server.log-format", "log-format"),
		ServerURL:         resolveString(v, cmd, "server-url", "server.server-url", "server-url"),
		Region:            resolveString(v, cmd, "region", "server.region", "region"),
		LockTimeout:       resolveDuration(v, cmd, "lock-timeout", 15*time.Minute, "server.lock-timeout", "lock-timeout"),
		MaxUnlockDuration: resolveDuration(v, cmd, "max-unlock-duration", 0, "server.max-unlock-duration", "max-unlock-duration"),
		MaxUnlockAttempts: resolveInt(v, cmd, "max-unlock-attempts", 5, "server.max-unlock-attempts", "max-unlock-attempts"),
		MaxFileSizeMB:     resolveInt(v, cmd, "max-file-size-mb", 100, "server.max-file-size-mb", "max-file-size-mb"),
		SyncInterval:      resolveDuration(v, cmd, "sync-interval", 5*time.Minute, "server.sync-interval", "sync-interval"),
		LockOnScreenLock:  resolveBool(v, cmd, "lock-on-screen-lock", "server.lock-on-screen-lock", "lock-on-screen-lock"),
		LockOnSleep:       resolveBool(v, cmd, "lock-on-sleep", "server.lock-on-sleep", "lock-on-sleep"),
		DeviceName:        resolveString(v, cmd, "device-name", "server.device-name", "device-name"),
		AllowExes:         resolveStringSlice(v, cmd, "allow-exe", "server.allow-exe", "allow-exe"),
		SSHAgentAllowExes: resolveStringSlice(v, cmd, "ssh-agent-allow-exe", "server.ssh-agent-allow-exe", "ssh-agent-allow-exe"),
		StateDir:          resolveString(v, cmd, "state-dir", "server.state-dir", "state-dir"),
		FidoTransport:     resolveString(v, cmd, "fido-transport", "server.fido-transport", "fido-transport"),
		FidoDevice:        resolveString(v, cmd, "fido-device", "server.fido-device", "fido-device"),
		SSHAgentSocket:    resolveString(v, cmd, "ssh-agent-socket", "server.ssh-agent-socket", "ssh-agent-socket"),
		SSHAgentConfirm:   resolveBool(v, cmd, "ssh-agent-confirm", "server.ssh-agent-confirm", "ssh-agent-confirm"),
	}
	if cfg.MaxFileSizeMB <= 0 {
		return ServerConfig{}, fmt.Errorf("config: server.max-file-size-mb must be > 0 (got %d)", cfg.MaxFileSizeMB)
	}
	return cfg, nil
}

// LoadClient resolves ClientConfig from cmd flags, BITWARDEN_* env vars, config file, and defaults.
func LoadClient(cmd *cobra.Command, configFile string) (ClientConfig, error) {
	if configFile == "" && cmd != nil && !cmd.Flags().Changed("config") {
		configFile = os.Getenv("BITWARDEN_CONFIG")
	}
	defaults := map[string]any{
		"auth-method":    "password",
		"socket":         ipc.DefaultSocketPath("bitwarden-server", "bw.sock"),
		"log-level":      "warn",
		"log-format":     "text",
		"fido-transport": "auto",
		"timeout":        "30s",
		"copy-ttl":       "30s",
		"auto-unlock":    false,
		"output":         "text",
	}
	v, used, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       AppName,
		EnvPrefix:     EnvPrefix,
		ConfigFile:    configFile,
		Defaults:      defaults,
		ForbiddenKeys: ForbiddenSecretKeys,
	})
	if err != nil {
		return ClientConfig{}, err
	}

	output, err := resolveClientOutput(v, cmd)
	if err != nil {
		return ClientConfig{}, err
	}

	cfg := ClientConfig{
		ConfigUsed:    used,
		Socket:        resolveString(v, cmd, "socket", "client.socket", "socket"),
		LogLevel:      resolveString(v, cmd, "log-level", "client.log-level", "log-level"),
		LogFormat:     resolveString(v, cmd, "log-format", "client.log-format", "log-format"),
		AuthMethod:    resolveString(v, cmd, "auth-method", "client.auth-method", "auth-method"),
		Email:         resolveString(v, cmd, "email", "client.email", "email"),
		ServerURL:     resolveString(v, cmd, "server-url", "client.server-url", "server.server-url", "server-url"),
		Region:        resolveString(v, cmd, "region", "client.region", "server.region", "region"),
		FidoTransport: resolveString(v, cmd, "fido-transport", "client.fido-transport", "server.fido-transport", "fido-transport"),
		FidoDevice:    resolveString(v, cmd, "fido-device", "client.fido-device", "server.fido-device", "fido-device"),
		Timeout:       resolveDuration(v, cmd, "timeout", 30*time.Second, "client.timeout", "timeout"),
		CopyTTL:       resolveDuration(v, cmd, "copy-ttl", 30*time.Second, "client.copy-ttl", "copy-ttl"),
		AutoUnlock:    resolveBool(v, cmd, "auto-unlock", "client.auto-unlock", "auto-unlock"),
		Output:        output,
	}
	return cfg, nil
}

func resolveClientOutput(v *viper.Viper, cmd *cobra.Command) (string, error) {
	if cmd != nil && cmd.Flags().Changed("output") {
		return NormalizeOutputFormat(v.GetString("output"))
	}
	if val, ok := lookupEnv("output"); ok {
		return NormalizeOutputFormat(val)
	}
	if v.InConfig("client.output") {
		return NormalizeOutputFormat(v.GetString("client.output"))
	}
	if v.InConfig("output") {
		return NormalizeOutputFormat(v.GetString("output"))
	}
	return "text", nil
}

func resolveString(v *viper.Viper, cmd *cobra.Command, flagKey string, yamlKeys ...string) string {
	if cmd != nil && cmd.Flags().Changed(flagKey) {
		return v.GetString(flagKey)
	}
	if val, ok := lookupEnv(flagKey); ok {
		return val
	}
	for _, k := range yamlKeys {
		if v.InConfig(k) {
			return v.GetString(k)
		}
	}
	if val := v.GetString(flagKey); val != "" {
		return val
	}
	return ""
}

func resolveBool(v *viper.Viper, cmd *cobra.Command, flagKey string, yamlKeys ...string) bool {
	if cmd != nil && cmd.Flags().Changed(flagKey) {
		return v.GetBool(flagKey)
	}
	if val, ok := lookupEnv(flagKey); ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(val)); err == nil {
			return b
		}
		return v.GetBool(flagKey)
	}
	for _, k := range yamlKeys {
		if v.InConfig(k) {
			return v.GetBool(k)
		}
	}
	return v.GetBool(flagKey)
}

func resolveInt(v *viper.Viper, cmd *cobra.Command, flagKey string, fallback int, yamlKeys ...string) int {
	if cmd != nil && cmd.Flags().Changed(flagKey) {
		return v.GetInt(flagKey)
	}
	if val, ok := lookupEnv(flagKey); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
			return n
		}
		return v.GetInt(flagKey)
	}
	for _, k := range yamlKeys {
		if v.InConfig(k) {
			return v.GetInt(k)
		}
	}
	if v.IsSet(flagKey) {
		return v.GetInt(flagKey)
	}
	return fallback
}

func resolveDuration(v *viper.Viper, cmd *cobra.Command, flagKey string, fallback time.Duration, yamlKeys ...string) time.Duration {
	if cmd != nil && cmd.Flags().Changed(flagKey) {
		if d := v.GetDuration(flagKey); d >= 0 {
			return d
		}
	}
	if val, ok := lookupEnv(flagKey); ok {
		trimmed := strings.TrimSpace(val)
		if trimmed == "0" {
			return 0
		}
		if d, err := time.ParseDuration(trimmed); err == nil && d >= 0 {
			return d
		}
		return v.GetDuration(flagKey)
	}
	for _, k := range yamlKeys {
		if v.InConfig(k) {
			return v.GetDuration(k)
		}
	}
	if d := v.GetDuration(flagKey); d > 0 {
		return d
	}
	return fallback
}

func resolveStringSlice(v *viper.Viper, cmd *cobra.Command, flagKey string, yamlKeys ...string) []string {
	if cmd != nil && cmd.Flags().Changed(flagKey) {
		return v.GetStringSlice(flagKey)
	}
	if raw, ok := lookupEnv(flagKey); ok {
		if strings.TrimSpace(raw) == "" {
			return nil
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	for _, k := range yamlKeys {
		if v.InConfig(k) {
			return v.GetStringSlice(k)
		}
	}
	return v.GetStringSlice(flagKey)
}

func lookupEnv(flagKey string) (string, bool) {
	envKey := EnvPrefix + "_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(flagKey))
	return os.LookupEnv(envKey)
}
