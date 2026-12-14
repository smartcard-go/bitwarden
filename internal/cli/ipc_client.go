package cli

import (
	"context"
	"net"
	"net/http"
	"time"
)

func newVerifiedClientHTTP(socketPath string) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(false)
	protocols.SetUnencryptedHTTP2(true)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Protocols: protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if err := verifySocketPath(socketPath); err != nil {
				return nil, err
			}
			conn, err := dialer.DialContext(ctx, "unix", socketPath)
			if err != nil {
				return nil, err
			}
			uc, ok := conn.(*net.UnixConn)
			if !ok {
				_ = conn.Close()
				return nil, errNotUnixSocket
			}
			if err := verifyServerConn(uc); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: tr,
	}
}
