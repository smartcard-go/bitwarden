// Package memsec provides memguard-sealed secrets, Go 1.27 runtime/secret
// integration, memory wiping utilities, and OS process core-dump hardening.
package memsec

import (
	"bytes"
	"errors"
	"runtime"
	"sync"

	"github.com/awnumar/memguard"
)

// ErrDestroyed is returned when accessing a Secret after it has been destroyed
// or when an empty secret is sealed.
var ErrDestroyed = errors.New("memsec: secret is empty or destroyed")

// Secret holds sensitive bytes sealed in a memguard encrypted enclave.
// It is safe for concurrent use.
type Secret struct {
	mu      sync.RWMutex
	enclave *memguard.Enclave
}

// NewSecret seals a clone of plain into a memguard Enclave. The caller remains
// responsible for wiping plain if needed; the internal clone is wiped by memguard.
func NewSecret(plain []byte) (*Secret, error) {
	if len(plain) == 0 {
		return nil, ErrDestroyed
	}
	e := memguard.NewEnclave(bytes.Clone(plain))
	if e == nil {
		return nil, ErrDestroyed
	}
	return &Secret{enclave: e}, nil
}

// OpenDo opens the sealed enclave into a locked, guarded buffer, runs fn
// inside DoSecret, destroys the locked buffer immediately on return, and
// returns fn's typed result.
func (s *Secret) OpenDo[T any](fn func(plain []byte) (T, error)) (T, error) {
	var zero T
	if s == nil {
		return zero, ErrDestroyed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.enclave == nil {
		return zero, ErrDestroyed
	}
	lb, err := s.enclave.Open()
	if err != nil {
		return zero, err
	}
	defer lb.Destroy()

	var (
		res   T
		fnErr error
	)
	DoSecret(func() {
		res, fnErr = fn(lb.Bytes())
	})
	return res, fnErr
}

// IsAlive reports whether the secret is non-nil and has not been destroyed.
func (s *Secret) IsAlive() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.enclave != nil
}

// Destroy drops the underlying enclave reference so the secret can no longer
// be opened.
func (s *Secret) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enclave = nil
}

// WipeBytes zeroes b and ensures the compiler does not elide the wipe.
func WipeBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// Purge destroys the global memguard enclave key on process exit.
// Never call Purge inside reusable unit tests because it invalidates all
// memguard enclaves for the remainder of the process lifetime.
func Purge() {
	memguard.Purge()
}
