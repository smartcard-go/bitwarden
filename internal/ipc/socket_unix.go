//go:build unix

package ipc

import (
	"fmt"
	"os"
	"syscall"
)

func checkDirOwnership(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("ipc: unable to inspect ownership of %s", path)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("ipc: socket directory %s is owned by uid %d, expected %d", path, st.Uid, os.Getuid())
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ipc: socket directory %s has insecure permissions %04o (must not be group/world accessible)", path, info.Mode().Perm())
	}
	return nil
}
