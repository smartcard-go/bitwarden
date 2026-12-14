package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh/agent"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/config"
)

type doctorCheckJSON struct {
	Name   string `json:"name" yaml:"name"`
	Status string `json:"status" yaml:"status"`
	Detail string `json:"detail" yaml:"detail"`
}

type doctorReportJSON struct {
	Checks []doctorCheckJSON `json:"checks" yaml:"checks"`
	Passed bool              `json:"passed" yaml:"passed"`
}

func (a *App) doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "run diagnostic checks on config, socket security, vault status, SSH agent, FIDO2, and clipboard",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runDoctor(cmd.Context())
		},
	}
}

func (a *App) runDoctor(ctx context.Context) error {
	var checks []doctorCheckJSON
	hasFail := false
	add := func(name, status, detail string) {
		if status == "fail" {
			hasFail = true
		}
		checks = append(checks, doctorCheckJSON{
			Name:   name,
			Status: status,
			Detail: detail,
		})
	}

	if a.Config.ConfigUsed != "" {
		add("config", "ok", a.Config.ConfigUsed)
	} else {
		add("config", "ok", "using defaults/environment (no config file)")
	}

	if a.DialTransport != nil {
		add("socket", "ok", "custom test/in-process transport")
	} else {
		sockDetail, sockStatus := inspectSocketSecurity(a.Config.Socket)
		add("socket", sockStatus, sockDetail)
	}

	auth, _ := a.clients()
	daemonStatus, daemonDetail, serverOK := a.checkDaemonStatus(ctx, auth)
	add("daemon", daemonStatus, daemonDetail)

	sshStatus, sshDetail := a.checkSSHAgentDoctor(ctx)
	add("ssh-agent", sshStatus, sshDetail)

	fidoStatus, fidoDetail := a.checkFidoDoctor(ctx, auth, serverOK)
	add("fido2", fidoStatus, fidoDetail)

	cbStatus, cbDetail := a.checkClipboardDoctor()
	add("clipboard", cbStatus, cbDetail)

	if err := a.renderDoctorReport(checks, hasFail); err != nil {
		return err
	}
	if hasFail {
		return clierr.Explain("one or more diagnostic checks failed", errors.New("doctor check failed"))
	}
	return nil
}

func (a *App) checkDaemonStatus(ctx context.Context, auth bitwardenv1connect.AuthServiceClient) (status, detail string, serverOK bool) {
	rpcCtx, cancel := a.rpcContext(ctx)
	stResp, stErr := auth.Status(rpcCtx, &bitwardenv1.StatusRequest{})
	cancel()

	switch {
	case stErr != nil:
		return "fail", a.wrapRPCError(stErr).Error(), false
	case stResp.Status != nil:
		st := stResp.Status
		detail = fmt.Sprintf("state=%s pid=%d items=%d folders=%d",
			formatAuthState(st.State), st.ServerPid, st.ItemCount, st.FolderCount)
		if st.Email != "" {
			detail += " email=" + st.Email
		}
		return "ok", detail, true
	default:
		return "warn", "connected, empty status response", true
	}
}

func (a *App) checkSSHAgentDoctor(ctx context.Context) (status, detail string) {
	sshSock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	sshSource := "SSH_AUTH_SOCK"
	if sshSock == "" {
		if srvCfg, err := config.LoadServer(nil, a.ConfigFile); err == nil && srvCfg.SSHAgentSocket != "" {
			sshSock = srvCfg.SSHAgentSocket
			sshSource = "server.ssh-agent-socket"
		}
	}
	if sshSock == "" {
		return "warn", "neither SSH_AUTH_SOCK nor server.ssh-agent-socket is set"
	}
	d := net.Dialer{Timeout: a.Config.Timeout}
	conn, err := d.DialContext(ctx, "unix", sshSock)
	if err != nil {
		return "warn", fmt.Sprintf("%s (%s): dial failed: %v", sshSock, sshSource, err)
	}
	defer func() { _ = conn.Close() }()

	keys, kerr := agent.NewClient(conn).List()
	if kerr != nil {
		return "warn", fmt.Sprintf("%s: list error: %v", sshSock, kerr)
	}
	return "ok", fmt.Sprintf("%s (%s, %d keys)", sshSock, sshSource, len(keys))
}

func (a *App) checkFidoDoctor(ctx context.Context, auth bitwardenv1connect.AuthServiceClient, serverOK bool) (status, detail string) {
	if !serverOK {
		return "warn", "skipped (daemon unreachable)"
	}
	fctx, fcancel := a.rpcContext(ctx)
	fResp, fErr := auth.ListFidoDevices(fctx, &bitwardenv1.ListFidoDevicesRequest{Transport: a.Config.FidoTransport})
	fcancel()

	switch {
	case fErr != nil:
		return "warn", fErr.Error()
	case len(fResp.Devices) == 0:
		return "warn", "no authenticators detected (transport=" + a.Config.FidoTransport + ")"
	default:
		return "ok", fmt.Sprintf("%d device(s) detected (first: %s)", len(fResp.Devices), fResp.Devices[0].Name)
	}
}

func (a *App) checkClipboardDoctor() (status, detail string) {
	if a.Clipboard != nil {
		return "ok", a.Clipboard.Name() + " (injected)"
	}
	cb, cerr := DetectOSClipboard()
	if cerr != nil {
		return "warn", cerr.Error()
	}
	return "ok", cb.Name()
}

func (a *App) renderDoctorReport(checks []doctorCheckJSON, hasFail bool) error {
	if a.isStructuredOutput() {
		return a.WriteOutput(doctorReportJSON{Checks: checks, Passed: !hasFail})
	}
	s := sheet.New(a.Out)
	s.Header("Check", "Status", "Detail")
	for _, c := range checks {
		s.Row(c.Name, strings.ToUpper(c.Status), c.Detail)
	}
	return s.Flush()
}

func inspectSocketSecurity(sockPath string) (detail, status string) {
	dir := filepath.Dir(sockPath)
	dirInfo, dirErr := os.Stat(dir)
	if dirErr != nil {
		if errors.Is(dirErr, os.ErrNotExist) {
			return sockPath + " (not yet created)", "warn"
		}
		return fmt.Sprintf("stat dir %s: %v", dir, dirErr), "fail"
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("dir %s has unsafe permissions %04o (want 0700)", dir, dirInfo.Mode().Perm()), "fail"
	}
	fi, err := os.Stat(sockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sockPath + " not listening (start bitwarden-server serve)", "fail"
		}
		return fmt.Sprintf("stat %s: %v", sockPath, err), "fail"
	}
	if fi.Mode().Type()&os.ModeSocket == 0 {
		return sockPath + " is not a Unix socket", "fail"
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("%s has unsafe permissions %04o (want 0600)", sockPath, fi.Mode().Perm()), "fail"
	}
	return fmt.Sprintf("%s (dir %04o, sock %04o)", sockPath, dirInfo.Mode().Perm(), fi.Mode().Perm()), "ok"
}
