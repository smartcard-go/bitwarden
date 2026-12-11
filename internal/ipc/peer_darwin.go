//go:build darwin

package ipc

import (
	"bytes"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// ExtractPeer reads LOCAL_PEERCRED and LOCAL_PEERPID from conn and enriches
// them via sysctl on macOS.
func ExtractPeer(conn *net.UnixConn) (PeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("ipc: syscall conn: %w", err)
	}
	var (
		xucred *unix.Xucred
		pid    int
		uerr   error
	)
	if err := raw.Control(func(fd uintptr) {
		xucred, uerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if uerr != nil {
			uerr = fmt.Errorf("getsockopt LOCAL_PEERCRED: %w", uerr)
			return
		}
		pid, uerr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if uerr != nil {
			uerr = fmt.Errorf("getsockopt LOCAL_PEERPID: %w", uerr)
			return
		}
	}); err != nil {
		return PeerCred{}, fmt.Errorf("ipc: control fd: %w", err)
	}
	if uerr != nil {
		return PeerCred{}, fmt.Errorf("ipc: %w", uerr)
	}

	var gid uint32
	if xucred.Ngroups > 0 {
		gid = xucred.Groups[0]
	}
	cred := PeerCred{
		UID: xucred.Uid,
		GID: gid,
		PID: int32(pid),
	}
	if pid > 0 {
		if kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
			comm, _, _ := bytes.Cut(kp.Proc.P_comm[:], []byte{0})
			cred.Comm = string(comm)
		}
		if rawArgs, err := unix.SysctlRaw("kern.procargs2", pid); err == nil && len(rawArgs) > 4 {
			exe, _, ok := bytes.Cut(rawArgs[4:], []byte{0})
			if ok && len(exe) > 0 {
				cred.Exe = string(exe)
			}
		}
	}
	return cred, nil
}
