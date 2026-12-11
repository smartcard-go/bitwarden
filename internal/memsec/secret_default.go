//go:build !goexperiment.runtimesecret

package memsec

// SecretModeSupported reports whether the binary was built with GOEXPERIMENT=runtimesecret.
func SecretModeSupported() bool {
	return false
}

// SecretModeActive reports whether the current goroutine is actively executing in secret mode.
func SecretModeActive() bool {
	return false
}

// DoSecret executes fn directly when GOEXPERIMENT=runtimesecret is not enabled.
func DoSecret(fn func()) {
	fn()
}

// PurgeSecretHeap is a no-op when runtime/secret is disabled.
func PurgeSecretHeap() {}
