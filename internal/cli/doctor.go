package cli

import (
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

			// 1. Config check.
			if a.Config.ConfigUsed != "" {
				add("config", "ok", a.Config.ConfigUsed)
			} else {
				add("config", "ok", "using defaults/environment (no config file)")
			}

			// 2. Vault socket path & permission check.
			if a.DialTransport != nil {
				add("socket", "ok", "custom test/in-process transport")
			} else {
				sockDetail, sockStatus := inspectSocketSecurity(a.Config.Socket)
				add("socket", sockStatus, sockDetail)
			}

			// 3. Server RPC & vault status check.
			auth, _ := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			stResp, stErr := auth.Status(ctx, &bitwardenv1.StatusRequest{})
			cancel()

			serverOK := false
			if stErr != nil {
				add("daemon", "fail", a.wrapRPCError(stErr).Error())
			} else if stResp.Status != nil {
				serverOK = true
				st := stResp.Status
				detail := fmt.Sprintf("state=%s pid=%d items=%d folders=%d",
					formatAuthState(st.State), st.ServerPid, st.ItemCount, st.FolderCount)
				if st.Email != "" {
					detail += " email=" + st.Email
				}
				add("daemon", "ok", detail)
			} else {
				serverOK = true
				add("daemon", "warn", "connected, empty status response")
			}

			// 4. SSH agent check.
			sshSock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
			sshSource := "SSH_AUTH_SOCK"
			if sshSock == "" {
				if srvCfg, err := config.LoadServer(nil, a.ConfigFile); err == nil && srvCfg.SSHAgentSocket != "" {
					sshSock = srvCfg.SSHAgentSocket
					sshSource = "server.ssh-agent-socket"
				}
			}
			if sshSock == "" {
				add("ssh-agent", "warn", "neither SSH_AUTH_SOCK nor server.ssh-agent-socket is set")
			} else {
				d := net.Dialer{Timeout: a.Config.Timeout}
				if conn, err := d.DialContext(cmd.Context(), "unix", sshSock); err != nil {
					add("ssh-agent", "warn", fmt.Sprintf("%s (%s): dial failed: %v", sshSock, sshSource, err))
				} else {
					keys, kerr := agent.NewClient(conn).List()
					_ = conn.Close()
					if kerr != nil {
						add("ssh-agent", "warn", fmt.Sprintf("%s: list error: %v", sshSock, kerr))
					} else {
						add("ssh-agent", "ok", fmt.Sprintf("%s (%s, %d keys)", sshSock, sshSource, len(keys)))
					}
				}
			}

			// 5. FIDO2 authenticator check via server.
			if !serverOK {
				add("fido2", "warn", "skipped (daemon unreachable)")
			} else {
				fctx, fcancel := a.rpcContext(cmd.Context())
				fResp, fErr := auth.ListFidoDevices(fctx, &bitwardenv1.ListFidoDevicesRequest{Transport: a.Config.FidoTransport})
				fcancel()
				if fErr != nil {
					add("fido2", "warn", fErr.Error())
				} else if len(fResp.Devices) == 0 {
					add("fido2", "warn", fmt.Sprintf("no authenticators detected (transport=%s)", a.Config.FidoTransport))
				} else {
					add("fido2", "ok", fmt.Sprintf("%d device(s) detected (first: %s)", len(fResp.Devices), fResp.Devices[0].Name))
				}
			}

			// 6. Clipboard backend check.
			if a.Clipboard != nil {
				add("clipboard", "ok", a.Clipboard.Name()+" (injected)")
			} else if cb, cerr := DetectOSClipboard(); cerr != nil {
				add("clipboard", "warn", cerr.Error())
			} else {
				add("clipboard", "ok", cb.Name())
			}

			if a.isStructuredOutput() {
				if err := a.WriteOutput(doctorReportJSON{Checks: checks, Passed: !hasFail}); err != nil {
					return err
				}
			} else {
				s := sheet.New(a.Out)
				s.Header("Check", "Status", "Detail")
				for _, c := range checks {
					s.Row(c.Name, strings.ToUpper(c.Status), c.Detail)
				}
				if err := s.Flush(); err != nil {
					return err
				}
			}
			if hasFail {
				return clierr.Explain("one or more diagnostic checks failed", errors.New("doctor check failed"))
			}
			return nil
		},
	}
}

func inspectSocketSecurity(sockPath string) (string, string) {
	dir := filepath.Dir(sockPath)
	dirInfo, dirErr := os.Stat(dir)
	if dirErr != nil {
		if errors.Is(dirErr, os.ErrNotExist) {
			return fmt.Sprintf("%s (not yet created)", sockPath), "warn"
		}
		return fmt.Sprintf("stat dir %s: %v", dir, dirErr), "fail"
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("dir %s has unsafe permissions %04o (want 0700)", dir, dirInfo.Mode().Perm()), "fail"
	}
	fi, err := os.Stat(sockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Sprintf("%s not listening (start bitwarden-server serve)", sockPath), "fail"
		}
		return fmt.Sprintf("stat %s: %v", sockPath, err), "fail"
	}
	if fi.Mode().Type()&os.ModeSocket == 0 {
		return fmt.Sprintf("%s is not a Unix socket", sockPath), "fail"
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("%s has unsafe permissions %04o (want 0600)", sockPath, fi.Mode().Perm()), "fail"
	}
	return fmt.Sprintf("%s (dir %04o, sock %04o)", sockPath, dirInfo.Mode().Perm(), fi.Mode().Perm()), "ok"
}
