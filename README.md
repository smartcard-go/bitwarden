# smartcard-go/bitwarden

Pure-Go (CGO-free) Bitwarden server daemon and CLI client written in idiomatic **Go 1.27**, built around **Connect-RPC v2** (`connectrpc.com/connect/v2`) + **Buf v2** + **Protovalidate** over hardened **Unix domain sockets**, **`memguard`** enclave memory protection, and **`smartcard-go/webauthn`** (backed by **`smartcard-go/ctap`**) for FIDO2 WebAuthn **PRF (`hmac-secret`)** passwordless authentication and WebAuthn 2FA.

## Architecture

- **`bitwarden-server`**: Long-running daemon holding Bitwarden OAuth tokens and account decryption keys sealed inside `memguard` enclaves (`memcall` locked/guarded memory), keeping vault items encrypted in RAM and decrypting strictly on demand. Owns USB HID and PC/SC NFC FIDO2 hardware access via `smartcard-go/webauthn` and `smartcard-go/ctap` so FIDO2 PRF secrets never leave the hardened daemon.
- **`bitwarden-client`**: Stateless Cobra + Viper CLI (built on `smartcard-go/clikit`) communicating with `bitwarden-server` over an HTTP/2 (`h2c`) Unix domain socket. Prompts interactively for passwords, 2FA codes, FIDO2 PINs, and touch confirmations over bidirectional Connect-RPC v2 streams.

## Security Model

1. **Kernel-verified Mutual IPC (`smartcard-go/daemonkit/ipc`, `smartcard-go/daemonkit/connectipc`)**:
   - Socket parent directory is enforced `0700` owned by the current UID; the socket itself is `0600` (non-symlink).
   - Both ends verify kernel peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED` + `LOCAL_PEERPID`): `bitwarden-server` verifies client UID/exe via `ServerInterceptor`, and `bitwarden-client` verifies directory/socket ownership, permissions, and server UID before transmitting RPC frames.
   - Connect-RPC v2 enforces `Connect-Protocol-Version` header validation, 4 MiB request size bounds, structured `slog` audit logs, and `buf.build/go/protovalidate` request validation.
2. **Memory, Transport, Cryptographic & Process Hardening (`smartcard-go/daemonkit/memsec`, `internal/sandbox`)**:
   - Both `bitwarden-server` and `bitwarden-client` disable core dumps and ptrace (`PR_SET_DUMPABLE=0` on Linux, `RLIMIT_CORE=0` on Linux/macOS); clipboard `--copy` tags secrets on macOS with `NSPasteboard` concealed/transient markers (`org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType`) to suppress clipboard history managers, and auto-clearing sends an ephemeral keyed `HMAC-SHA256` over stdin pipe instead of exposing unsalted hashes on `argv`.
   - On Linux, `bitwarden-server` applies Landlock self-sandboxing via `go-landlock` restricting filesystem and UNIX socket access strictly to socket dirs, HID/PC-SC hardware paths, TLS/DNS config, `/proc`, and D-Bus sockets.
   - Outbound Bitwarden HTTPS requests enforce TLS 1.3 with post-quantum key exchange enabled (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`); `bwcrypto` rejects unauthenticated legacy EncType 0 ciphertexts.
   - Long-lived keys and tokens are sealed in `memguard.Enclave`s; ephemeral buffers are cleared immediately with `clear()`.
   - Supports Go 1.27 `GOEXPERIMENT=runtimesecret` (`runtime/secret.Do`) via the `goexperiment.runtimesecret` build tag.
   - Zero secrets are persisted to disk (`$XDG_STATE_HOME/bitwarden/device_id` stores only a non-secret device UUID).
3. **Secret-Free Configuration & Logging (`internal/config`, `smartcard-go/clikit/logging`)**:
   - `clikit/config` rejects passwords, PINs, tokens, and keys if placed in `config.yaml`.
   - `slog` wraps all handlers in a secret-redacting handler plus `Redacted` / `RedactedBytes` `LogValuer` types.
4. **Automatic Locking, Brute-Force Lockout & Background Sync (`internal/vault`, `smartcard-go/daemonkit/syslock`)**:
   - Idle timeout (`--lock-timeout`, default `15m`) plus optional hard cap (`--max-unlock-duration`) and failed password unlock exponential backoff + session purge after `--max-unlock-attempts` (default `5`).
   - Background revision polling (`--sync-interval`, default `5m`) pulls remote changes via `/accounts/revision-date` while unlocked without resetting the idle lock timer (`sync --force` bypasses the revision cache).
   - Locks immediately on OS screen lock (`--lock-on-screen-lock`, default `true`: Linux `login1`/`ScreenSaver` D-Bus; macOS `CGSSessionScreenIsLocked`) and system suspend/wake (`--lock-on-sleep`, default `true`: Linux `PrepareForSleep` + wall-vs-monotonic clock-jump detector).
   - `SIGUSR1` immediately locks the daemon for custom screen-lock/idle hooks (`kill -USR1`).

- **Read-only OpenSSH `ssh-agent` (`internal/sshagent`)**: Exposes Bitwarden Type 5 SSH keys (`CIPHER_TYPE_SSH_KEY`) over `--ssh-agent-socket` with kernel peer verification (`SO_PEERCRED` / `LOCAL_PEERCRED`), optional `--ssh-agent-allow-exe` allowlist, optional per-signature FIDO2 authenticator touch confirmation (`--ssh-agent-confirm`), structured `slog` signing audit logs, refusal of `ssh-add` mutations, and immediate key erasure whenever locked.

## Build & Proto Generation

Requires Go 1.27+ and `buf`:

```sh
make proto          # buf dep update && buf lint && buf generate
make build          # builds bin/bitwarden-server and bin/bitwarden-client
make build-hardened # builds with GOEXPERIMENT=runtimesecret (Linux amd64/arm64)
make lint           # runs strict golangci-lint v2 checks
make test           # go test -race -count=1 ./...
```

## Quick Start

Start the daemon (optionally enabling the read-only SSH agent socket, or install [systemd user unit](docs/systemd/bitwarden-server.service) / [launchd plist](docs/launchd/com.smartcard-go.bitwarden-server.plist)):

```sh
./bin/bitwarden-server serve --lock-timeout 15m --max-unlock-duration 4h \
  --ssh-agent-socket "$XDG_RUNTIME_DIR/bitwarden-server/ssh-agent.sock"
```

Verify config, daemon socket permissions, FIDO2 devices, SSH agent, and clipboard backend:

```sh
./bin/bitwarden-client doctor
```

Authenticate and work with your vault:

```sh
# Master password login (supports TOTP, Email, New-Device OTP, and FIDO2 WebAuthn 2FA)
./bin/bitwarden-client login --email alice@example.com

# Passwordless FIDO2 PRF login (USB HID or NFC via smartcard-go/ctap)
./bin/bitwarden-client login --auth-method fido

# List, search, and read items or single fields (text, -o json, -o yaml, --copy, --auto-unlock)
./bin/bitwarden-client item list --type login
./bin/bitwarden-client item list --search github -o yaml
./bin/bitwarden-client item get "GitHub" -f password
./bin/bitwarden-client item get "GitHub" -f password --copy   # auto-clears after --copy-ttl (default 30s)
./bin/bitwarden-client item get "GitHub" -f totp
./bin/bitwarden-client sync --force                           # bypass revision-date check

# Inject secrets into child processes (with automatic [REDACTED] stdout/stderr masking)
DATABASE_URL="bw://Prod DB/password" ./bin/bitwarden-client run --env-file .env.bw -- ./my-app

# Generate secrets locally and manage items/folders cleanly
./bin/bitwarden-client folder create Production
./bin/bitwarden-client generate password | ./bin/bitwarden-client item create "Prod DB" --folder Production --username pgadmin --password -
./bin/bitwarden-client item create "Deploy Key" --type ssh --private-key-file ~/.ssh/id_ed25519
./bin/bitwarden-client generate passphrase --words 6 --capitalize --copy

# Read-only Git HTTPS credential helper & OpenSSH agent integration
git config --global credential.helper 'bitwarden-client git-credential'
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/bitwarden-server/ssh-agent.sock"
ssh-add -L

# Enable live item/field shell completion (bash, zsh, or fish)
source <(./bin/bitwarden-client completion zsh)

# Lock, unlock offline (auto-uses active login method), and purge
./bin/bitwarden-client lock
./bin/bitwarden-client unlock
./bin/bitwarden-client logout
```

## Configuration

Place non-secret defaults in `~/.config/bitwarden/config.yaml` (see [config.example.yaml](docs/config.example.yaml)). Precedence is strictly:

`CLI flags > BITWARDEN_* environment variables > config file > defaults`
