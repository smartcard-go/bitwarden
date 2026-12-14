package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"

	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

// SSHKeyEntry represents a decrypted Bitwarden SSH Key (Type 5) public metadata entry.
type SSHKeyEntry struct {
	CipherID    string
	Name        string
	Fingerprint string
	PublicKey   ssh.PublicKey
}

// ListSSHKeys returns all parseable SSH public keys stored in the unlocked vault
// without decrypting any SSH private keys.
func (v *Vault) ListSSHKeys() ([]SSHKeyEntry, error) {
	v.mu.Lock()
	if v.state == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		v.mu.Unlock()
		return nil, ErrLoggedOut
	}
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		v.mu.Unlock()
		return nil, ErrLocked
	}
	var sshCiphers []bwapi.CipherResponse
	for i := range v.rawCiphers {
		c := &v.rawCiphers[i]
		if c.Type == int(bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY) && c.SSHKey != nil && c.SSHKey.PublicKey != "" {
			sshCiphers = append(sshCiphers, *c)
		}
	}
	userSec := v.userSymKey
	orgSecs := make(map[string]*memsec.Secret, len(v.orgKeys))
	maps.Copy(orgSecs, v.orgKeys)
	v.resetIdleTimerLocked()
	v.mu.Unlock()

	if len(sshCiphers) == 0 {
		return nil, nil
	}

	return userSec.OpenDo(func(userPlain []byte) ([]SSHKeyEntry, error) {
		userSym, err := bwcrypto.ParseSymKey(userPlain)
		if err != nil {
			return nil, err
		}
		defer userSym.Clear()

		orgSyms := make(map[string]*bwcrypto.SymKey)
		defer func() {
			for _, k := range orgSyms {
				k.Clear()
			}
		}()

		out := make([]SSHKeyEntry, 0, len(sshCiphers))
		for i := range sshCiphers {
			if entry, ok := decryptSSHKeyEntry(&sshCiphers[i], userSym, orgSecs, orgSyms); ok {
				out = append(out, entry)
			}
		}
		return out, nil
	})
}

func decryptSSHKeyEntry(
	c *bwapi.CipherResponse,
	userSym *bwcrypto.SymKey,
	orgSecs map[string]*memsec.Secret,
	orgSyms map[string]*bwcrypto.SymKey,
) (SSHKeyEntry, bool) {
	baseKey, kerr := resolveBatchCipherKey(c, userSym, orgSecs, orgSyms)
	if kerr != nil {
		return SSHKeyEntry{}, false
	}
	effKey, cleanup, perr := resolveCipherKey(c, baseKey)
	if perr != nil {
		return SSHKeyEntry{}, false
	}
	defer cleanup()

	name, _ := bwcrypto.DecryptString(c.Name, effKey)
	pubStr, pubErr := bwcrypto.DecryptString(c.SSHKey.PublicKey, effKey)
	fp, _ := bwcrypto.DecryptString(c.SSHKey.KeyFingerprint, effKey)
	if pubErr != nil || pubStr == "" {
		return SSHKeyEntry{}, false
	}
	parsed, _, _, _, parseErr := ssh.ParseAuthorizedKey([]byte(pubStr))
	if parseErr != nil {
		return SSHKeyEntry{}, false
	}
	if fp == "" {
		fp = ssh.FingerprintSHA256(parsed)
	}
	return SSHKeyEntry{
		CipherID:    c.ID,
		Name:        name,
		Fingerprint: fp,
		PublicKey:   parsed,
	}, true
}

// SignSSH signs data using the Bitwarden Type 5 SSH private key matching pub.
// The decrypted PEM key is wiped immediately on return and purged from secret heap.
func (v *Vault) SignSSH(ctx context.Context, pub ssh.PublicKey, data []byte, algo string) (*ssh.Signature, error) {
	sig, _, err := v.SignSSHWithEntry(ctx, pub, data, algo)
	return sig, err
}

// SignSSHWithEntry signs data using the Bitwarden Type 5 SSH private key matching pub
// and returns the matched SSHKeyEntry metadata for audit logging.
func (v *Vault) SignSSHWithEntry(_ context.Context, pub ssh.PublicKey, data []byte, algo string) (*ssh.Signature, SSHKeyEntry, error) {
	if pub == nil {
		return nil, SSHKeyEntry{}, errors.New("vault: ssh public key is nil")
	}
	wantMarshal := pub.Marshal()

	entries, err := v.ListSSHKeys()
	if err != nil {
		return nil, SSHKeyEntry{}, err
	}
	var matched SSHKeyEntry
	for _, e := range entries {
		if bytes.Equal(e.PublicKey.Marshal(), wantMarshal) {
			matched = e
			break
		}
	}
	if matched.CipherID == "" {
		return nil, SSHKeyEntry{}, fmt.Errorf("%w: no matching SSH key in vault", ErrItemNotFound)
	}

	raw, err := v.findCipher(matched.CipherID)
	if err != nil {
		return nil, matched, err
	}
	if raw.SSHKey == nil || raw.SSHKey.PrivateKey == "" {
		return nil, matched, fmt.Errorf("%w: SSH cipher %s has no private key", ErrFieldNotFound, matched.CipherID)
	}

	defer memsec.PurgeSecretHeap()
	sig, err := v.WithSymKey(raw.OrganizationID, func(baseKey *bwcrypto.SymKey) (*ssh.Signature, error) {
		key, cleanup, err := resolveCipherKey(&raw, baseKey)
		if err != nil {
			return nil, fmt.Errorf("vault: decrypt per-cipher key: %w", err)
		}
		defer cleanup()

		pemBytes, err := bwcrypto.DecryptSym(raw.SSHKey.PrivateKey, key)
		if err != nil {
			return nil, fmt.Errorf("vault: decrypt SSH private key: %w", err)
		}
		defer memsec.WipeBytes(pemBytes)

		priv, err := ssh.ParseRawPrivateKey(pemBytes)
		memsec.WipeBytes(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("vault: parse SSH private key: %w", err)
		}
		signer, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, fmt.Errorf("vault: build SSH signer: %w", err)
		}
		if algo != "" {
			if algSigner, ok := signer.(ssh.AlgorithmSigner); ok {
				return algSigner.SignWithAlgorithm(rand.Reader, data, algo)
			}
		}
		return signer.Sign(rand.Reader, data)
	})
	return sig, matched, err
}
