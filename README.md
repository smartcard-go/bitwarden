# smartcard-go/bitwarden

Pure-Go (CGO-free) Bitwarden server daemon and CLI client written in idiomatic **Go 1.27**, built around **Connect-RPC v2** (`connectrpc.com/connect/v2`) + **Buf v2** + **Protovalidate** over hardened **Unix domain sockets**, **`memguard`** enclave memory protection, and **`smartcard-go/webauthn`** (backed by **`smartcard-go/ctap`**) for FIDO2 WebAuthn **PRF (`hmac-secret`)** passwordless authentication and WebAuthn 2FA.

## Architecture

- **`bitwarden-server`**: Long-running daemon holding Bitwarden OAuth tokens and account decryption keys sealed inside `memguard` enclaves (`memcall` locked/guarded memory), keeping vault items encrypted in RAM and decrypting strictly on demand. Owns USB HID and PC/SC NFC FIDO2 hardware access via `smartcard-go/webauthn` and `smartcard-go/ctap` so FIDO2 PRF secrets never leave the hardened daemon.
- **`bitwarden-client`**: Stateless Cobra + Viper CLI (built on `smartcard-go/clikit`) communicating with `bitwarden-server` over an HTTP/2 (`h2c`) Unix domain socket. Prompts interactively for passwords, 2FA codes, FIDO2 PINs, and touch confirmations over bidirectional Connect-RPC v2 streams.

## Security Model

1. **Kernel-verified IPC (`smartcard-go/daemonkit/ipc`, `smartcard-go/daemonkit/connectipc`)**:
   - Socket parent directory is enforced `0700` owned by the current UID; the socket itself is `0600`.
   - `http.Server.ConnContext` inspects `*net.UnixConn` via `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` + `LOCAL_PEERPID` (macOS).
   - Connect-RPC v2 `ServerInterceptor` verifies caller UID (and optional `--allow-exe` executable allowlist) on every unary and streaming RPC, emitting structured `slog` audit logs, alongside direct `buf.build/go/protovalidate` request validation.
2. **Memory & Process Hardening (`smartcard-go/daemonkit/memsec`)**:
   - `bitwarden-server` disables core dumps and ptrace (`PR_SET_DUMPABLE=0` on Linux, `RLIMIT_CORE=0` on Linux/macOS).
   - Long-lived keys and tokens are sealed in `memguard.Enclave`s; ephemeral buffers are cleared immediately with `clear()`.
   - Supports Go 1.27 `GOEXPERIMENT=runtimesecret` (`runtime/secret.Do`) via the `goexperiment.runtimesecret` build tag.
   - Zero secrets are persisted to disk (`$XDG_STATE_HOME/bitwarden/device_id` stores only a non-secret device UUID).
3. **Secret-Free Configuration & Logging (`internal/config`, `smartcard-go/clikit/logging`)**:
   - `clikit/config` rejects passwords, PINs, tokens, and keys if placed in `config.yaml`.
   - `slog` wraps all handlers in a secret-redacting handler plus `Redacted` / `RedactedBytes` `LogValuer` types.
4. **Automatic Locking (`internal/vault`, `smartcard-go/daemonkit/syslock`)**:
   - Idle timeout (`--lock-timeout`, default `15m`) plus optional hard cap (`--max-unlock-duration`).
   - Locks immediately on OS screen lock (`--lock-on-screen-lock`, default `true`: Linux `login1`/`ScreenSaver` D-Bus; macOS `CGSSessionScreenIsLocked`) and system suspend/wake (`--lock-on-sleep`, default `true`: Linux `PrepareForSleep` + wall-vs-monotonic clock-jump detector).
   - `SIGUSR1` immediately locks the daemon for custom screen-lock/idle hooks (`kill -USR1`).

## Build & Proto Generation

Requires Go 1.27+ and `buf`:

```sh
make proto          # buf dep update && buf lint && buf generate
make build          # builds bin/bitwarden-server and bin/bitwarden-client
make build-hardened # builds with GOEXPERIMENT=runtimesecret (Linux amd64/arm64)
make test           # go test -race -count=1 ./...
```

## Quick Start

Start the daemon (or install [systemd user unit](docs/systemd/bitwarden-server.service) / [launchd plist](docs/launchd/com.smartcard-go.bitwarden-server.plist)):

```sh
./bin/bitwarden-server serve --lock-timeout 15m --max-unlock-duration 4h
```

Authenticate and query your vault from another terminal:

```sh
# Master password login (supports TOTP, Email, New-Device OTP, and FIDO2 WebAuthn 2FA)
./bin/bitwarden-client login --email alice@example.com

# Passwordless FIDO2 PRF login (USB HID or NFC via smartcard-go/ctap)
./bin/bitwarden-client login --method fido

# List, search, and read items (table, -o json, or -o yaml)
./bin/bitwarden-client item list --type login
./bin/bitwarden-client item get "GitHub" -o yaml
./bin/bitwarden-client item get "GitHub" -f password --raw
./bin/bitwarden-client item field "GitHub" card.number
./bin/bitwarden-client item totp "GitHub"

# Enable live item/field shell completion (bash, zsh, or fish)
source <(./bin/bitwarden-client completion zsh)

# Lock & unlock offline (with password or FIDO2 PRF)
./bin/bitwarden-client lock
./bin/bitwarden-client unlock --method fido

# Purge everything from server memory
./bin/bitwarden-client logout
```

## Configuration

Place non-secret defaults in `~/.config/bitwarden/config.yaml` (see [config.example.yaml](docs/config.example.yaml)). Precedence is strictly:

`CLI flags > BITWARDEN_* environment variables > config file > defaults`
