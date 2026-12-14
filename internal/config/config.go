// Package config loads shared non-secret configuration for bitwarden-server and
// bitwarden-client using smartcard-go/clikit/config (non-global Viper) with strict
// precedence: explicit flags > environment variables > config file > defaults.
package config

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/smartcard-go/bitwarden/internal/state"
	"github.com/smartcard-go/daemonkit/ipc"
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
	var out []string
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
	LockOnScreenLock  bool
	LockOnSleep       bool
	DeviceName        string
	AllowExes         []string
	StateDir          string
	FidoTransport     string
	FidoDevice        string
	SSHAgentSocket    string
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
	JSON          bool
}

// NormalizeOutputFormat validates and normalizes an output format string into
// "text", "json", or "yaml". Empty defaults to "text", and "yml" aliases "yaml".
func NormalizeOutputFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	case "yaml", "yml":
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
		"lock-on-screen-lock": true,
		"lock-on-sleep":       true,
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
		CommonConfig: CommonConfig{
			ConfigUsed: used,
			Socket:     resolveString(v, cmd, "socket", "server.socket", "socket"),
			LogLevel:   resolveString(v, cmd, "log-level", "server.log-level", "log-level"),
			LogFormat:  resolveString(v, cmd, "log-format", "server.log-format", "log-format"),
		},
		ServerURL:         resolveString(v, cmd, "server-url", "server.server-url", "server-url"),
		Region:            resolveString(v, cmd, "region", "server.region", "region"),
		LockTimeout:       resolveDuration(v, cmd, "lock-timeout", 15*time.Minute, "server.lock-timeout", "lock-timeout"),
		MaxUnlockDuration: resolveDuration(v, cmd, "max-unlock-duration", 0, "server.max-unlock-duration", "max-unlock-duration"),
		LockOnScreenLock:  resolveBool(v, cmd, "lock-on-screen-lock", "server.lock-on-screen-lock", "lock-on-screen-lock"),
		LockOnSleep:       resolveBool(v, cmd, "lock-on-sleep", "server.lock-on-sleep", "lock-on-sleep"),
		DeviceName:        resolveString(v, cmd, "device-name", "server.device-name", "device-name"),
		AllowExes:         resolveStringSlice(v, cmd, "allow-exe", "server.allow-exe", "allow-exe"),
		StateDir:          resolveString(v, cmd, "state-dir", "server.state-dir", "state-dir"),
		FidoTransport:     resolveString(v, cmd, "fido-transport", "server.fido-transport", "fido-transport"),
		FidoDevice:        resolveString(v, cmd, "fido-device", "server.fido-device", "fido-device"),
		SSHAgentSocket:    resolveString(v, cmd, "ssh-agent-socket", "server.ssh-agent-socket", "ssh-agent-socket"),
	}
	return cfg, nil
}

// LoadClient resolves ClientConfig from cmd flags, BITWARDEN_* env vars, config file, and defaults.
func LoadClient(cmd *cobra.Command, configFile string) (ClientConfig, error) {
	if configFile == "" && cmd != nil && !cmd.Flags().Changed("config") {
		configFile = os.Getenv("BITWARDEN_CONFIG")
	}
	defaults := map[string]any{
		"auth-method": "password",
		"socket":      ipc.DefaultSocketPath("bitwarden-server", "bw.sock"),
		"log-level":   "warn",
		"log-format":  "text",
		"transport":   "auto",
		"timeout":     "30s",
		"copy-ttl":    "30s",
		"auto-unlock": false,
		"output":      "text",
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
		CommonConfig: CommonConfig{
			ConfigUsed: used,
			Socket:     resolveString(v, cmd, "socket", "client.socket", "socket"),
			LogLevel:   resolveString(v, cmd, "log-level", "client.log-level", "log-level"),
			LogFormat:  resolveString(v, cmd, "log-format", "client.log-format", "log-format"),
		},
		AuthMethod:    resolveStringWithEnvAliases(v, cmd, "method", []string{"auth-method", "method"}, "client.auth-method", "client.method", "auth-method", "method"),
		Email:         resolveString(v, cmd, "email", "client.email", "email"),
		ServerURL:     resolveString(v, cmd, "server-url", "client.server-url", "server.server-url", "server-url"),
		Region:        resolveString(v, cmd, "region", "client.region", "server.region", "region"),
		FidoTransport: resolveString(v, cmd, "transport", "client.transport", "client.fido-transport", "transport"),
		FidoDevice:    resolveString(v, cmd, "device", "client.device", "client.fido-device", "device"),
		Timeout:       resolveDuration(v, cmd, "timeout", 30*time.Second, "client.timeout", "timeout"),
		CopyTTL:       resolveDuration(v, cmd, "copy-ttl", 30*time.Second, "client.copy-ttl", "copy-ttl"),
		AutoUnlock:    resolveBool(v, cmd, "auto-unlock", "client.auto-unlock", "auto-unlock"),
		Output:        output,
		JSON:          output == "json",
	}
	return cfg, nil
}

func resolveClientOutput(v *viper.Viper, cmd *cobra.Command) (string, error) {
	if cmd != nil && cmd.Flags().Changed("output") && cmd.Flags().Changed("json") {
		norm, err := NormalizeOutputFormat(v.GetString("output"))
		if err != nil {
			return "", err
		}
		jsonFlag := v.GetBool("json")
		if (jsonFlag && norm != "json") || (!jsonFlag && norm == "json") {
			return "", clierr.Usage("conflicting flags --json and --output %s", norm)
		}
		return norm, nil
	}
	if cmd != nil && cmd.Flags().Changed("output") {
		return NormalizeOutputFormat(v.GetString("output"))
	}
	if cmd != nil && cmd.Flags().Changed("json") {
		if v.GetBool("json") {
			return "json", nil
		}
		return "text", nil
	}
	if val, ok := lookupEnv("output"); ok {
		return NormalizeOutputFormat(val)
	}
	if val, ok := lookupEnv("json"); ok {
		b, err := strconv.ParseBool(strings.TrimSpace(val))
		if err != nil {
			return "", clierr.Usage("invalid BITWARDEN_JSON value %q: %v", val, err)
		}
		if b {
			return "json", nil
		}
		return "text", nil
	}
	if v.InConfig("client.output") {
		return NormalizeOutputFormat(v.GetString("client.output"))
	}
	if v.InConfig("output") {
		return NormalizeOutputFormat(v.GetString("output"))
	}
	if (v.InConfig("client.json") && v.GetBool("client.json")) || (v.InConfig("json") && v.GetBool("json")) {
		return "json", nil
	}
	return "text", nil
}

func resolveString(v *viper.Viper, cmd *cobra.Command, flagKey string, yamlKeys ...string) string {
	return resolveStringWithEnvAliases(v, cmd, flagKey, []string{flagKey}, yamlKeys...)
}

func resolveStringWithEnvAliases(v *viper.Viper, cmd *cobra.Command, flagKey string, envKeys []string, yamlKeys ...string) string {
	if cmd != nil && cmd.Flags().Changed(flagKey) {
		return v.GetString(flagKey)
	}
	for _, ek := range envKeys {
		if val, ok := lookupEnv(ek); ok {
			return val
		}
	}
	for _, k := range yamlKeys {
		if v.InConfig(k) {
			return v.GetString(k)
		}
	}
	for _, k := range envKeys {
		if val := v.GetString(k); val != "" {
			return val
		}
	}
	return v.GetString(flagKey)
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
