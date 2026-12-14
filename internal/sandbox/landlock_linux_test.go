//go:build linux

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLandlockRestrictsUnauthorizedPaths(t *testing.T) {
	if os.Getenv("GO_TEST_LANDLOCK_HELPER") == "1" {
		allowedSocket := os.Getenv("GO_TEST_LANDLOCK_SOCKET")
		secretFile := os.Getenv("GO_TEST_LANDLOCK_SECRET")

		applied, err := Apply(Options{SocketPath: allowedSocket})
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !applied {
			t.Fatal("expected Apply to report applied=true on Linux")
		}

		// Writing and reading inside the allowed socket directory must succeed.
		testFile := filepath.Join(filepath.Dir(allowedSocket), "test.tmp")
		if err := os.WriteFile(testFile, []byte("ok"), 0o600); err != nil {
			t.Fatalf("WriteFile in allowed socket dir failed: %v", err)
		}
		if got, err := os.ReadFile(testFile); err != nil || string(got) != "ok" {
			t.Fatalf("ReadFile in allowed socket dir = (%q, %v)", string(got), err)
		}
		_ = os.Remove(testFile)

		// Reading a file outside allowed directories must fail with EACCES/EPERM
		// on Landlock-capable kernels (skip if kernel lacks Landlock support).
		_, readErr := os.ReadFile(secretFile)
		if readErr == nil {
			// Verify whether Landlock ABI is absent on this kernel before failing.
			if _, statErr := os.Stat("/sys/kernel/security/landlock"); os.IsNotExist(statErr) {
				t.Skip("kernel does not expose Landlock LSM; BestEffort ran cleanly")
			}
			t.Fatalf("expected permission denied reading %s after Landlock restriction, succeeded unexpectedly", secretFile)
		}
		if !errors.Is(readErr, os.ErrPermission) {
			t.Fatalf("expected permission error reading unauthorized path, got: %v", readErr)
		}
		return
	}

	allowedDir := t.TempDir()
	secretDir := t.TempDir()
	allowedSocket := filepath.Join(allowedDir, "bw.sock")
	secretFile := filepath.Join(secretDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLandlockRestrictsUnauthorizedPaths$")
	cmd.Env = append(os.Environ(),
		"GO_TEST_LANDLOCK_HELPER=1",
		"GO_TEST_LANDLOCK_SOCKET="+allowedSocket,
		"GO_TEST_LANDLOCK_SECRET="+secretFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Landlock helper failed: %v\nOutput:\n%s", err, string(out))
	}
}
