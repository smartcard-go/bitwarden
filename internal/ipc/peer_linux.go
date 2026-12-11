//go:build linux

package ipc

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ExtractPeer reads SO_PEERCRED from conn and enriches it with /proc/<pid> metadata.
func ExtractPeer(conn *net.UnixConn) (PeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("ipc: syscall conn: %w", err)
	}
	var (
		ucred *unix.Ucred
		uerr  error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, uerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerCred{}, fmt.Errorf("ipc: control fd: %w", err)
	}
	if uerr != nil {
		return PeerCred{}, fmt.Errorf("ipc: getsockopt SO_PEERCRED: %w", uerr)
	}

	cred := PeerCred{
		UID: ucred.Uid,
		GID: ucred.Gid,
		PID: ucred.Pid,
	}
	if ucred.Pid > 0 {
		pidStr := strconv.FormatInt(int64(ucred.Pid), 10)
		if b, err := os.ReadFile("/proc/" + pidStr + "/comm"); err == nil {
			cred.Comm = strings.TrimSpace(string(b))
		}
		if exe, err := os.Readlink("/proc/" + pidStr + "/exe"); err == nil {
			cred.Exe = strings.TrimSuffix(exe, " (deleted)")
		}
	}
	return cred, nil
}
