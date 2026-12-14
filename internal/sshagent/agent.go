// Package sshagent exposes unlocked Bitwarden Type 5 SSH keys over a Unix
// domain socket implementing the OpenSSH ssh-agent protocol with kernel peer
// credential verification.
package sshagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/daemonkit/ipc"

	"github.com/smartcard-go/bitwarden/internal/vault"
)

var errReadOnly = errors.New("sshagent: bitwarden ssh-agent is read-only; manage keys via bitwarden-client")

const defaultConfirmTimeout = 30 * time.Second

// ConfirmSignFunc prompts for physical confirmation before signing an SSH challenge.
type ConfirmSignFunc func(ctx context.Context, keyName, fingerprint string, peer *ipc.PeerCred) error

// Options configures the Unix SSH agent daemon.
type Options struct {
	Vault          *vault.Vault
	Logger         *slog.Logger
	AllowedUID     *uint32
	AllowedExes    []string
	ConfirmSign    ConfirmSignFunc
	ConfirmTimeout time.Duration
}

// Agent implements agent.ExtendedAgent backed directly by an unlocked Vault.
type Agent struct {
	vault          *vault.Vault
	logger         *slog.Logger
	confirmSign    ConfirmSignFunc
	confirmTimeout time.Duration
	confirmMu      sync.Mutex
}

// New returns a read-only agent.ExtendedAgent backed by v.
func New(v *vault.Vault, logger *slog.Logger) *Agent {
	return &Agent{vault: v, logger: logger}
}

// NewWithOptions returns a read-only Agent configured from opts.
func NewWithOptions(v *vault.Vault, logger *slog.Logger, opts Options) *Agent {
	timeout := opts.ConfirmTimeout
	if timeout <= 0 {
		timeout = defaultConfirmTimeout
	}
	return &Agent{
		vault:          v,
		logger:         logger,
		confirmSign:    opts.ConfirmSign,
		confirmTimeout: timeout,
	}
}

var _ agent.ExtendedAgent = (*Agent)(nil)

// List returns all SSH public keys in the vault, or an empty slice when locked or logged out.
func (a *Agent) List() ([]*agent.Key, error) {
	entries, err := a.vault.ListSSHKeys()
	if err != nil {
		if errors.Is(err, vault.ErrLocked) || errors.Is(err, vault.ErrLoggedOut) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]*agent.Key, 0, len(entries))
	for _, e := range entries {
		out = append(out, &agent.Key{
			Format:  e.PublicKey.Type(),
			Blob:    e.PublicKey.Marshal(),
			Comment: e.Name,
		})
	}
	return out, nil
}

// Sign signs data with the Bitwarden SSH key matching key.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags signs data with key, honoring RSA-SHA2 flags.
func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.signWithPeer(key, data, flags, nil)
}

func (a *Agent) signWithPeer(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, peer *ipc.PeerCred) (*ssh.Signature, error) {
	algo := resolveSSHSignAlgorithm(key, flags)
	ctx := context.Background()

	if a.confirmSign != nil {
		matched, err := a.resolveSSHKeyEntry(key)
		if err != nil {
			a.logSignAudit(ctx, "ssh-agent sign rejected", key, matched, algo, peer, err)
			return nil, err
		}
		a.confirmMu.Lock()
		timeout := a.confirmTimeout
		if timeout <= 0 {
			timeout = defaultConfirmTimeout
		}
		confirmCtx, cancel := context.WithTimeout(ctx, timeout)
		cerr := a.confirmSign(confirmCtx, matched.Name, matched.Fingerprint, peer)
		cancel()
		a.confirmMu.Unlock()
		if cerr != nil {
			a.logSignAudit(ctx, "ssh-agent sign confirmation denied", key, matched, algo, peer, cerr)
			return nil, cerr
		}
	}

	sig, entry, err := a.vault.SignSSHWithEntry(ctx, key, data, algo)
	msg := "ssh-agent signed request"
	if err != nil {
		msg = "ssh-agent sign rejected"
	}
	a.logSignAudit(ctx, msg, key, entry, algo, peer, err)
	return sig, err
}

func resolveSSHSignAlgorithm(key ssh.PublicKey, flags agent.SignatureFlags) string {
	if key != nil && key.Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			return ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			return ssh.KeyAlgoRSASHA256
		}
	}
	return ""
}

func (a *Agent) resolveSSHKeyEntry(key ssh.PublicKey) (vault.SSHKeyEntry, error) {
	if key == nil {
		return vault.SSHKeyEntry{}, errors.New("sshagent: public key is nil")
	}
	entries, err := a.vault.ListSSHKeys()
	if err != nil {
		return vault.SSHKeyEntry{}, err
	}
	wantMarshal := key.Marshal()
	for _, e := range entries {
		if bytes.Equal(e.PublicKey.Marshal(), wantMarshal) {
			return e, nil
		}
	}
	return vault.SSHKeyEntry{}, fmt.Errorf("%w: no matching SSH key in vault", vault.ErrItemNotFound)
}

func (a *Agent) logSignAudit(ctx context.Context, msg string, key ssh.PublicKey, entry vault.SSHKeyEntry, algo string, peer *ipc.PeerCred, err error) {
	if a.logger == nil {
		return
	}
	algoLabel := algo
	if algoLabel == "" && key != nil {
		algoLabel = key.Type()
	}
	fp := entry.Fingerprint
	if fp == "" && key != nil {
		fp = ssh.FingerprintSHA256(key)
	}
	attrs := []any{
		slog.String("key_name", entry.Name),
		slog.String("fingerprint", fp),
		slog.String("algorithm", algoLabel),
	}
	if peer != nil {
		attrs = append(attrs,
			slog.Uint64("uid", uint64(peer.UID)),
			slog.Int("pid", int(peer.PID)),
			slog.String("comm", peer.Comm),
			slog.String("exe", peer.Exe),
		)
	}
	if err != nil {
		attrs = append(attrs, slog.Any("error", err))
		a.logger.WarnContext(ctx, msg, attrs...)
		return
	}
	a.logger.InfoContext(ctx, msg, attrs...)
}

// Signers returns read-only ssh.Signer views backed by the vault.
func (a *Agent) Signers() ([]ssh.Signer, error) {
	return a.signersWithPeer(nil)
}

func (a *Agent) signersWithPeer(peer *ipc.PeerCred) ([]ssh.Signer, error) {
	entries, err := a.vault.ListSSHKeys()
	if err != nil {
		if errors.Is(err, vault.ErrLocked) || errors.Is(err, vault.ErrLoggedOut) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]ssh.Signer, 0, len(entries))
	for _, e := range entries {
		out = append(out, &vaultSigner{agent: a, pub: e.PublicKey, peer: peer})
	}
	return out, nil
}

func (*Agent) Add(_ agent.AddedKey) error   { return errReadOnly }
func (*Agent) Remove(_ ssh.PublicKey) error { return errReadOnly }
func (*Agent) RemoveAll() error             { return errReadOnly }
func (*Agent) Lock(_ []byte) error          { return errReadOnly }
func (*Agent) Unlock(_ []byte) error        { return errReadOnly }
func (*Agent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

type peerAgent struct {
	*Agent

	peer ipc.PeerCred
}

var _ agent.ExtendedAgent = (*peerAgent)(nil)

func (p *peerAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return p.signWithPeer(key, data, 0, &p.peer)
}

func (p *peerAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return p.signWithPeer(key, data, flags, &p.peer)
}

func (p *peerAgent) Signers() ([]ssh.Signer, error) {
	return p.signersWithPeer(&p.peer)
}

type vaultSigner struct {
	agent *Agent
	pub   ssh.PublicKey
	peer  *ipc.PeerCred
}

func (s *vaultSigner) PublicKey() ssh.PublicKey { return s.pub }
func (s *vaultSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.agent.signWithPeer(s.pub, data, 0, s.peer)
}

func (s *vaultSigner) SignWithAlgorithm(_ io.Reader, data []byte, algo string) (*ssh.Signature, error) {
	var flags agent.SignatureFlags
	switch algo {
	case ssh.KeyAlgoRSASHA256:
		flags = agent.SignatureFlagRsaSha256
	case ssh.KeyAlgoRSASHA512:
		flags = agent.SignatureFlagRsaSha512
	}
	return s.agent.signWithPeer(s.pub, data, flags, s.peer)
}

// ServeUnix listens on socketPath (0700 dir, 0600 socket), verifies kernel peer
// credentials on every connection, and serves the OpenSSH ssh-agent protocol.
func ServeUnix(ctx context.Context, socketPath string, opts Options) error {
	if opts.Vault == nil {
		return errors.New("sshagent: Vault is required")
	}
	ln, cleanup, err := ipc.ListenUnix(socketPath)
	if err != nil {
		return err
	}
	defer cleanup()

	allowedUID := uint32(os.Getuid()) //nolint:gosec // Process UID fits in uint32 on POSIX systems.
	if opts.AllowedUID != nil {
		allowedUID = *opts.AllowedUID
	}

	if opts.Logger != nil {
		opts.Logger.InfoContext(ctx, "ssh-agent listening", "socket", socketPath)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	ag := NewWithOptions(opts.Vault, opts.Logger, opts)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("sshagent: accept: %w", err)
		}

		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		peer, perr := ipc.ExtractPeer(uc)
		if perr != nil || peer.UID != allowedUID || (len(opts.AllowedExes) > 0 && !slices.Contains(opts.AllowedExes, peer.Exe)) {
			if opts.Logger != nil {
				opts.Logger.WarnContext(ctx, "ssh-agent rejected peer", "uid", peer.UID, "pid", peer.PID, "exe", peer.Exe, "error", perr)
			}
			_ = conn.Close()
			continue
		}
		if opts.Logger != nil {
			opts.Logger.DebugContext(ctx, "ssh-agent accepted peer", "uid", peer.UID, "pid", peer.PID, "comm", peer.Comm, "exe", peer.Exe)
		}

		go func(c net.Conn, p ipc.PeerCred) {
			defer func() { _ = c.Close() }()
			if err := agent.ServeAgent(&peerAgent{Agent: ag, peer: p}, c); !errors.Is(err, io.EOF) && ctx.Err() == nil && opts.Logger != nil {
				opts.Logger.DebugContext(ctx, "ssh-agent connection closed", "error", err)
			}
		}(conn, peer)
	}
}
