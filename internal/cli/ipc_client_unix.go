//go:build unix

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/smartcard-go/daemonkit/ipc"
)

var errNotUnixSocket = errors.New("ipc client: dialed connection is not a Unix domain socket")

func verifySocketPath(socketPath string) error {
	if socketPath == "" {
		return errors.New("ipc client: socket path must not be empty")
	}
	absPath, err := filepath.Abs(socketPath)
	if err != nil {
		return fmt.Errorf("ipc client: resolve socket path: %w", err)
	}
	dir := filepath.Dir(absPath)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("ipc client: stat socket directory %s: %w", dir, err)
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("ipc client: socket directory %s is not a directory", dir)
	}
	dirSt, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("ipc client: unable to inspect ownership of %s", dir)
	}
	expectedUID := uint32(os.Getuid()) //nolint:gosec // Process UID fits in uint32 on POSIX systems.
	if dirSt.Uid != expectedUID {
		return fmt.Errorf("ipc client: socket directory %s is owned by uid %d, expected %d", dir, dirSt.Uid, expectedUID)
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ipc client: socket directory %s has unsafe permissions %04o (want 0700)", dir, dirInfo.Mode().Perm())
	}

	fi, err := os.Lstat(absPath)
	if err != nil {
		// Preserve raw os.ErrNotExist so wrapRPCError keeps its friendly hint.
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("ipc client: socket %s must not be a symlink", absPath)
	}
	if fi.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("ipc client: %s exists and is not a Unix socket", absPath)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("ipc client: unable to inspect ownership of socket %s", absPath)
	}
	if st.Uid != expectedUID {
		return fmt.Errorf("ipc client: socket %s is owned by uid %d, expected %d", absPath, st.Uid, expectedUID)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ipc client: socket %s has unsafe permissions %04o (want 0600)", absPath, fi.Mode().Perm())
	}
	return nil
}

func verifyServerConn(uc *net.UnixConn) error {
	peer, err := ipc.ExtractPeer(uc)
	if err != nil {
		return fmt.Errorf("ipc client: verify server peer credentials: %w", err)
	}
	expectedUID := uint32(os.Getuid()) //nolint:gosec // Process UID fits in uint32 on POSIX systems.
	if peer.UID != expectedUID {
		return fmt.Errorf("ipc client: server peer uid %d (%s pid=%d) does not match current uid %d", peer.UID, peer.Exe, peer.PID, expectedUID)
	}
	return nil
}
