// Package sshagent exposes unlocked Bitwarden Type 5 SSH keys over a Unix
// domain socket implementing the OpenSSH ssh-agent protocol with kernel peer
// credential verification.
package sshagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/bitwarden/internal/vault"
	"github.com/smartcard-go/daemonkit/ipc"
)

var errReadOnly = errors.New("sshagent: bitwarden ssh-agent is read-only; manage keys via bitwarden-client")

// Options configures the Unix SSH agent daemon.
type Options struct {
	Vault       *vault.Vault
	Logger      *slog.Logger
	AllowedUID  *uint32
	AllowedExes []string
}

// Agent implements agent.ExtendedAgent backed directly by an unlocked Vault.
type Agent struct {
	vault  *vault.Vault
	logger *slog.Logger
}

// New returns a read-only agent.ExtendedAgent backed by v.
func New(v *vault.Vault, logger *slog.Logger) *Agent {
	return &Agent{vault: v, logger: logger}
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
	var algo string
	if key != nil && key.Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		}
	}
	sig, entry, err := a.vault.SignSSHWithEntry(context.Background(), key, data, algo)
	if a.logger != nil {
		algoLabel := algo
		if algoLabel == "" && key != nil {
			algoLabel = key.Type()
		}
		fp := entry.Fingerprint
		if fp == "" && key != nil {
			fp = ssh.FingerprintSHA256(key)
		}
		attrs := []any{
			"key_name", entry.Name,
			"fingerprint", fp,
			"algorithm", algoLabel,
		}
		if peer != nil {
			attrs = append(attrs,
				"uid", peer.UID,
				"pid", peer.PID,
				"comm", peer.Comm,
				"exe", peer.Exe,
			)
		}
		if err != nil {
			attrs = append(attrs, "error", err)
			a.logger.Warn("ssh-agent sign rejected", attrs...)
		} else {
			a.logger.Info("ssh-agent signed request", attrs...)
		}
	}
	return sig, err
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

func (a *Agent) Add(_ agent.AddedKey) error   { return errReadOnly }
func (a *Agent) Remove(_ ssh.PublicKey) error { return errReadOnly }
func (a *Agent) RemoveAll() error             { return errReadOnly }
func (a *Agent) Lock(_ []byte) error          { return errReadOnly }
func (a *Agent) Unlock(_ []byte) error        { return errReadOnly }
func (a *Agent) Extension(string, []byte) ([]byte, error) {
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

	allowedUID := uint32(os.Getuid())
	if opts.AllowedUID != nil {
		allowedUID = *opts.AllowedUID
	}

	if opts.Logger != nil {
		opts.Logger.Info("ssh-agent listening", "socket", socketPath)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	ag := New(opts.Vault, opts.Logger)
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
				opts.Logger.Warn("ssh-agent rejected peer", "uid", peer.UID, "pid", peer.PID, "exe", peer.Exe, "error", perr)
			}
			_ = conn.Close()
			continue
		}
		if opts.Logger != nil {
			opts.Logger.Debug("ssh-agent accepted peer", "uid", peer.UID, "pid", peer.PID, "comm", peer.Comm, "exe", peer.Exe)
		}

		go func(c net.Conn, p ipc.PeerCred) {
			defer func() { _ = c.Close() }()
			if err := agent.ServeAgent(&peerAgent{Agent: ag, peer: p}, c); err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil && opts.Logger != nil {
				opts.Logger.Debug("ssh-agent connection closed", "error", err)
			}
		}(conn, peer)
	}
}
