//go:build !linux && !darwin

package ipc

import (
	"errors"
	"net"
)

// ExtractPeer is unsupported on non-Unix platforms.
func ExtractPeer(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, errors.New("ipc: unix peer credentials unsupported on this platform")
}
