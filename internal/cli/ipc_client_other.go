//go:build !unix

package cli

import (
	"errors"
	"net"
)

var errNotUnixSocket = errors.New("ipc client: dialed connection is not a Unix domain socket")

func verifySocketPath(_ string) error { return nil }

func verifyServerConn(_ *net.UnixConn) error { return nil }
