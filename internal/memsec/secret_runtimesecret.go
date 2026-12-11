//go:build goexperiment.runtimesecret

package memsec

import (
	"runtime"
	"runtime/secret"
)

// SecretModeSupported reports whether the binary was built with GOEXPERIMENT=runtimesecret.
func SecretModeSupported() bool {
	return true
}

// SecretModeActive reports whether the current goroutine is actively executing in secret mode.
func SecretModeActive() bool {
	return secret.Enabled()
}

// DoSecret executes fn inside Go 1.27 runtime/secret.Do so ephemeral stack,
// register, and heap allocations are tagged for erasure on GC.
func DoSecret(fn func()) {
	secret.Do(fn)
}

// PurgeSecretHeap forces a garbage collection cycle when runtime/secret is active
// so allocations tagged inside DoSecret are zeroed immediately after key
// derivation, key unwrapping, or lock operations.
func PurgeSecretHeap() {
	runtime.GC()
}
