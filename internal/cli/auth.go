package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/daemonkit/memsec"
)

type statusJSON struct {
	State         string    `json:"state" yaml:"state"`
	Email         string    `json:"email,omitempty" yaml:"email,omitempty"`
	ServerURL     string    `json:"server_url,omitempty" yaml:"server_url,omitempty"`
	AuthMethod    string    `json:"auth_method,omitempty" yaml:"auth_method,omitempty"`
	ItemCount     int32     `json:"item_count" yaml:"item_count"`
	FolderCount   int32     `json:"folder_count" yaml:"folder_count"`
	LastSync      string    `json:"last_sync,omitempty" yaml:"last_sync,omitempty"`
	LockExpiresAt string    `json:"lock_expires_at,omitempty" yaml:"lock_expires_at,omitempty"`
	ServerPID     int32     `json:"server_pid" yaml:"server_pid"`
	Caller        *peerJSON `json:"caller,omitempty" yaml:"caller,omitempty"`
}

type peerJSON struct {
	UID  uint32 `json:"uid" yaml:"uid"`
	GID  uint32 `json:"gid" yaml:"gid"`
	PID  int32  `json:"pid" yaml:"pid"`
	Comm string `json:"comm,omitempty" yaml:"comm,omitempty"`
	Exe  string `json:"exe,omitempty" yaml:"exe,omitempty"`
}

func (a *App) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "show authentication, vault sync, lock timer, and verified caller status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			auth, _ := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := auth.Status(ctx, &bitwardenv1.StatusRequest{})
			if err != nil {
				return a.wrapRPCError(err)
			}
			return a.renderStatus(resp.Status)
		},
	}
}

func (a *App) renderStatus(st *bitwardenv1.AuthStatus) error {
	if st == nil {
		return nil
	}
	if a.isStructuredOutput() {
		out := statusJSON{
			State:       formatAuthState(st.State),
			Email:       st.Email,
			ServerURL:   st.ServerUrl,
			AuthMethod:  formatAuthMethod(st.AuthMethod),
			ItemCount:   st.ItemCount,
			FolderCount: st.FolderCount,
			ServerPID:   st.ServerPid,
		}
		if st.LastSync != nil {
			out.LastSync = st.LastSync.AsTime().UTC().Format(time.RFC3339)
		}
		if st.LockExpiresAt != nil {
			out.LockExpiresAt = st.LockExpiresAt.AsTime().UTC().Format(time.RFC3339)
		}
		if st.Caller != nil {
			out.Caller = &peerJSON{
				UID:  st.Caller.Uid,
				GID:  st.Caller.Gid,
				PID:  st.Caller.Pid,
				Comm: st.Caller.Comm,
				Exe:  st.Caller.Exe,
			}
		}
		return a.WriteOutput(out)
	}

	s := sheet.New(a.Out)
	s.Row("State", formatAuthState(st.State))
	if st.Email != "" {
		s.Row("Email", st.Email)
	}
	if st.ServerUrl != "" {
		s.Row("Server", st.ServerUrl)
	}
	if st.AuthMethod != bitwardenv1.AuthMethod_AUTH_METHOD_UNSPECIFIED {
		s.Row("Auth method", formatAuthMethod(st.AuthMethod))
	}
	s.Row("Items", strconv.Itoa(int(st.ItemCount)))
	s.Row("Folders", strconv.Itoa(int(st.FolderCount)))
	if st.LastSync != nil {
		s.Row("Last sync", st.LastSync.AsTime().Local().Format(time.RFC3339))
	}
	if st.LockExpiresAt != nil {
		rem := time.Until(st.LockExpiresAt.AsTime()).Round(time.Second)
		if rem < 0 {
			rem = 0
		}
		s.Row("Auto-lock in", rem.String())
	}
	s.Row("Server PID", strconv.Itoa(int(st.ServerPid)))
	if st.Caller != nil {
		caller := fmt.Sprintf("pid=%d uid=%d", st.Caller.Pid, st.Caller.Uid)
		if st.Caller.Comm != "" {
			caller = st.Caller.Comm + " (" + caller + ")"
		}
		s.Row("Caller", caller)
	}
	return s.Flush()
}

func (a *App) loginCmd() *cobra.Command {
	var (
		method    string
		email     string
		serverURL string
		region    string
		device    string
		transport string
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "authenticate with Bitwarden using master password or FIDO2 PRF passkey",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("method") && a.Config.AuthMethod != "" {
				method = a.Config.AuthMethod
			}
			if !cmd.Flags().Changed("email") && email == "" {
				email = a.Config.Email
			}
			if !cmd.Flags().Changed("server-url") && serverURL == "" {
				serverURL = a.Config.ServerURL
			}
			if !cmd.Flags().Changed("region") && region == "" {
				region = a.Config.Region
			}
			if !cmd.Flags().Changed("device") && device == "" {
				device = a.Config.FidoDevice
			}
			if !cmd.Flags().Changed("transport") && a.Config.FidoTransport != "" {
				transport = a.Config.FidoTransport
			}

			switch strings.ToLower(strings.TrimSpace(method)) {
			case "", "password":
				return a.wrapRPCError(a.loginPassword(cmd.Context(), email, serverURL, region, device, transport))
			case "fido", "fido-prf", "passkey":
				return a.wrapRPCError(a.loginFidoPrf(cmd.Context(), device, transport, serverURL, region))
			default:
				return clierr.Usage("unknown login method %q (want password or fido)", method)
			}
		},
	}

	f := cmd.Flags()
	f.StringVarP(&method, "method", "m", "password", "authentication method: password or fido (configurable via client.auth-method)")
	f.StringVarP(&email, "email", "e", "", "Bitwarden account email")
	f.StringVar(&serverURL, "server-url", "", "custom Bitwarden or Vaultwarden base URL")
	f.StringVar(&region, "region", "", "Bitwarden cloud region: us or eu")
	f.StringVarP(&device, "device", "d", "", "FIDO2 authenticator index, path, serial, or name")
	f.StringVarP(&transport, "transport", "t", "auto", "FIDO2 transport: auto, hid, or nfc")
	return cmd
}

func (a *App) loginPassword(ctx context.Context, email, serverURL, region, fidoDevice, fidoTransport string) error {
	if strings.TrimSpace(email) == "" {
		var err error
		email, err = a.AskLine("Email address: ")
		if err != nil {
			return err
		}
		if strings.TrimSpace(email) == "" {
			return clierr.Usage("email is required")
		}
	}

	pw, err := a.Prompter.Secret("BITWARDEN_PASSWORD", "Master password: ")
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(pw)
	if len(pw) == 0 {
		return clierr.Usage("master password must not be empty")
	}

	auth, _ := a.clients()
	stream, err := auth.LoginPassword(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()

	if err := stream.Send(&bitwardenv1.LoginPasswordRequest{
		Step: &bitwardenv1.LoginPasswordRequest_Start{
			Start: &bitwardenv1.LoginPasswordStart{
				Email:     strings.TrimSpace(email),
				Password:  pw,
				ServerUrl: serverURL,
				Region:    region,
			},
		},
	}); err != nil {
		return err
	}

	for {
		resp, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			return errors.New("server closed login stream unexpectedly")
		}
		if err != nil {
			return err
		}

		switch step := resp.Step.(type) {
		case *bitwardenv1.LoginPasswordResponse_TwoFactorPrompt:
			req, err := a.promptTwoFactor(step.TwoFactorPrompt, fidoDevice, fidoTransport)
			if err != nil {
				return err
			}
			if err := stream.Send(req); err != nil {
				return err
			}
		case *bitwardenv1.LoginPasswordResponse_FidoEvent:
			in, err := a.handleFidoEvent(step.FidoEvent)
			if err != nil {
				return err
			}
			if in != nil {
				if err := stream.Send(&bitwardenv1.LoginPasswordRequest{
					Step: &bitwardenv1.LoginPasswordRequest_FidoInput{FidoInput: in},
				}); err != nil {
					return err
				}
			}
		case *bitwardenv1.LoginPasswordResponse_Complete:
			_ = stream.CloseSend()
			return a.renderStatus(step.Complete)
		}
	}
}

func (a *App) promptTwoFactor(p *bitwardenv1.TwoFactorPrompt, fidoDevice, fidoTransport string) (*bitwardenv1.LoginPasswordRequest, error) {
	if p.Message != "" {
		_, _ = fmt.Fprintln(a.Err, p.Message)
	}
	if p.WebauthnChallengeAvailable {
		return &bitwardenv1.LoginPasswordRequest{
			Step: &bitwardenv1.LoginPasswordRequest_TwoFactorWebauthn{
				TwoFactorWebauthn: &bitwardenv1.TwoFactorWebAuthn{
					DeviceSelector: fidoDevice,
					Transport:      fidoTransport,
				},
			},
		}, nil
	}

	prov := bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_AUTHENTICATOR
	label := "Two-factor code: "
	if len(p.Providers) > 0 {
		prov = p.Providers[0]
		switch prov {
		case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_EMAIL:
			label = "Email verification code: "
		case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_NEW_DEVICE_OTP:
			label = "New-device verification code (check email): "
		case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_AUTHENTICATOR:
			label = "Authenticator TOTP code: "
		}
	}
	code, err := a.AskLine(label)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(code) == "" {
		return nil, clierr.Usage("two-factor code must not be empty")
	}
	return &bitwardenv1.LoginPasswordRequest{
		Step: &bitwardenv1.LoginPasswordRequest_TwoFactorCode{
			TwoFactorCode: &bitwardenv1.TwoFactorCode{
				Provider: prov,
				Code:     strings.TrimSpace(code),
			},
		},
	}, nil
}

type fidoBidiStream[Req, Resp any] interface {
	Send(*Req) error
	Receive() (*Resp, error)
	CloseSend() error
	Close() error
}

func runFidoBidiStream[Req, Resp any](
	a *App,
	stream fidoBidiStream[Req, Resp],
	start *Req,
	wrapInput func(*bitwardenv1.FidoInput) *Req,
	extract func(*Resp) (*bitwardenv1.FidoEvent, *bitwardenv1.AuthStatus, bool),
	opName string,
	render bool,
) error {
	defer func() { _ = stream.Close() }()

	if err := stream.Send(start); err != nil {
		return err
	}

	for {
		resp, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("server closed %s stream unexpectedly", opName)
		}
		if err != nil {
			return err
		}

		ev, complete, done := extract(resp)
		if done {
			_ = stream.CloseSend()
			if !render {
				return nil
			}
			return a.renderStatus(complete)
		}
		if ev != nil {
			in, err := a.handleFidoEvent(ev)
			if err != nil {
				return err
			}
			if in != nil {
				if err := stream.Send(wrapInput(in)); err != nil {
					return err
				}
			}
		}
	}
}

func (a *App) loginFidoPrf(ctx context.Context, device, transport, serverURL, region string) error {
	auth, _ := a.clients()
	stream, err := auth.LoginFidoPrf(ctx)
	if err != nil {
		return err
	}
	return runFidoBidiStream(
		a,
		stream,
		&bitwardenv1.LoginFidoPrfRequest{
			Step: &bitwardenv1.LoginFidoPrfRequest_Start{
				Start: &bitwardenv1.FidoStart{
					DeviceSelector: device,
					Transport:      transport,
					ServerUrl:      serverURL,
					Region:         region,
				},
			},
		},
		func(in *bitwardenv1.FidoInput) *bitwardenv1.LoginFidoPrfRequest {
			return &bitwardenv1.LoginFidoPrfRequest{
				Step: &bitwardenv1.LoginFidoPrfRequest_Input{Input: in},
			}
		},
		func(resp *bitwardenv1.LoginFidoPrfResponse) (*bitwardenv1.FidoEvent, *bitwardenv1.AuthStatus, bool) {
			switch step := resp.Step.(type) {
			case *bitwardenv1.LoginFidoPrfResponse_Event:
				return step.Event, nil, false
			case *bitwardenv1.LoginFidoPrfResponse_Complete:
				return nil, step.Complete, true
			default:
				return nil, nil, false
			}
		},
		"FIDO login",
		true,
	)
}

func (a *App) unlockCmd() *cobra.Command {
	var (
		method    string
		device    string
		transport string
	)
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "unlock a locked vault session with master password or FIDO2 PRF",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("device") && device == "" {
				device = a.Config.FidoDevice
			}
			if !cmd.Flags().Changed("transport") && a.Config.FidoTransport != "" {
				transport = a.Config.FidoTransport
			}

			if method == "" || method == "auto" {
				auth, _ := a.clients()
				ctx, cancel := a.rpcContext(cmd.Context())
				stResp, err := auth.Status(ctx, &bitwardenv1.StatusRequest{})
				cancel()
				if err != nil {
					return a.wrapRPCError(err)
				}
				if stResp.Status != nil && stResp.Status.AuthMethod == bitwardenv1.AuthMethod_AUTH_METHOD_FIDO_PRF {
					method = "fido"
				} else {
					method = "password"
				}
			}

			switch strings.ToLower(strings.TrimSpace(method)) {
			case "password":
				return a.wrapRPCError(a.unlockPassword(cmd.Context(), true))
			case "fido", "fido-prf", "passkey":
				return a.wrapRPCError(a.unlockFidoPrf(cmd.Context(), device, transport, true))
			default:
				return clierr.Usage("unknown unlock method %q (want auto, password, or fido)", method)
			}
		},
	}
	f := cmd.Flags()
	f.StringVarP(&method, "method", "m", "auto", "unlock method: auto, password, or fido")
	f.StringVarP(&device, "device", "d", "", "FIDO2 authenticator index, path, serial, or name")
	f.StringVarP(&transport, "transport", "t", "auto", "FIDO2 transport: auto, hid, or nfc")
	return cmd
}

func (a *App) unlockQuiet(parent context.Context) error {
	auth, _ := a.clients()
	ctx, cancel := a.rpcContext(parent)
	stResp, err := auth.Status(ctx, &bitwardenv1.StatusRequest{})
	cancel()
	if err != nil {
		return err
	}
	if stResp.Status != nil && stResp.Status.State == bitwardenv1.AuthState_AUTH_STATE_UNLOCKED {
		return nil
	}
	if stResp.Status != nil && stResp.Status.State == bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT {
		return clierr.Explain(`not logged in — run "bitwarden-client login"`, errors.New("not logged in"))
	}

	_, _ = fmt.Fprintln(a.Err, "Vault is locked; unlocking...")
	if stResp.Status != nil && stResp.Status.AuthMethod == bitwardenv1.AuthMethod_AUTH_METHOD_FIDO_PRF {
		return a.unlockFidoPrf(parent, a.Config.FidoDevice, a.Config.FidoTransport, false)
	}
	return a.unlockPassword(parent, false)
}

func (a *App) unlockPassword(parent context.Context, render bool) error {
	pw, err := a.Prompter.Secret("BITWARDEN_PASSWORD", "Master password: ")
	if err != nil {
		return err
	}
	defer memsec.WipeBytes(pw)
	if len(pw) == 0 {
		return clierr.Usage("master password must not be empty")
	}

	auth, _ := a.clients()
	ctx, cancel := a.rpcContext(parent)
	defer cancel()

	resp, err := auth.UnlockPassword(ctx, &bitwardenv1.UnlockPasswordRequest{Password: pw})
	if err != nil {
		return err
	}
	if !render {
		return nil
	}
	return a.renderStatus(resp.Status)
}

func (a *App) unlockFidoPrf(ctx context.Context, device, transport string, render bool) error {
	auth, _ := a.clients()
	stream, err := auth.UnlockFidoPrf(ctx)
	if err != nil {
		return err
	}
	return runFidoBidiStream(
		a,
		stream,
		&bitwardenv1.UnlockFidoPrfRequest{
			Step: &bitwardenv1.UnlockFidoPrfRequest_Start{
				Start: &bitwardenv1.FidoUnlockStart{
					DeviceSelector: device,
					Transport:      transport,
				},
			},
		},
		func(in *bitwardenv1.FidoInput) *bitwardenv1.UnlockFidoPrfRequest {
			return &bitwardenv1.UnlockFidoPrfRequest{
				Step: &bitwardenv1.UnlockFidoPrfRequest_Input{Input: in},
			}
		},
		func(resp *bitwardenv1.UnlockFidoPrfResponse) (*bitwardenv1.FidoEvent, *bitwardenv1.AuthStatus, bool) {
			switch step := resp.Step.(type) {
			case *bitwardenv1.UnlockFidoPrfResponse_Event:
				return step.Event, nil, false
			case *bitwardenv1.UnlockFidoPrfResponse_Complete:
				return nil, step.Complete, true
			default:
				return nil, nil, false
			}
		},
		"FIDO unlock",
		render,
	)
}

func (a *App) handleFidoEvent(ev *bitwardenv1.FidoEvent) (*bitwardenv1.FidoInput, error) {
	if ev == nil {
		return nil, nil
	}
	switch ev.Kind {
	case bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_DEVICE_SELECTION:
		_, _ = fmt.Fprintln(a.Err, "Available FIDO2 authenticators:")
		for _, d := range ev.Devices {
			_, _ = fmt.Fprintf(a.Err, "  [%d] %s (%s, path=%s)\n", d.Index, d.Name, d.Transport, d.Path)
		}
		choice, err := a.AskLine("Select authenticator index or name: ")
		if err != nil {
			return nil, err
		}
		return &bitwardenv1.FidoInput{SelectedDevice: choice}, nil

	case bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_PIN_REQUIRED:
		prompt := "FIDO2 PIN: "
		if ev.RetriesLeft > 0 {
			prompt = fmt.Sprintf("FIDO2 PIN (%d tries left): ", ev.RetriesLeft)
		}
		pin, err := a.Prompter.Secret("BITWARDEN_FIDO_PIN", prompt)
		if err != nil {
			return nil, err
		}
		// Copy into proto payload; wiped after Send or caller handles.
		in := &bitwardenv1.FidoInput{Pin: append([]byte(nil), pin...)}
		memsec.WipeBytes(pin)
		return in, nil

	case bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_TOUCH_REQUIRED, bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_INFO:
		if ev.Message != "" {
			_, _ = fmt.Fprintln(a.Err, ev.Message)
		}
		return nil, nil
	}
	return nil, nil
}

func (a *App) lockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "lock the vault in bitwarden-server (destroys key enclaves)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			auth, _ := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := auth.Lock(ctx, &bitwardenv1.LockRequest{})
			if err != nil {
				return a.wrapRPCError(err)
			}
			return a.renderStatus(resp.Status)
		},
	}
}

func (a *App) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "log out and purge all keys, tokens, and cached vault data from bitwarden-server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			auth, _ := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := auth.Logout(ctx, &bitwardenv1.LogoutRequest{})
			if err != nil {
				return a.wrapRPCError(err)
			}
			return a.renderStatus(resp.Status)
		},
	}
}

type fidoDeviceJSON struct {
	Index        int32  `json:"index" yaml:"index"`
	Transport    string `json:"transport" yaml:"transport"`
	Path         string `json:"path" yaml:"path"`
	Name         string `json:"name" yaml:"name"`
	Manufacturer string `json:"manufacturer,omitempty" yaml:"manufacturer,omitempty"`
	Serial       string `json:"serial,omitempty" yaml:"serial,omitempty"`
	SupportsPRF  bool   `json:"supports_prf" yaml:"supports_prf"`
}

func (a *App) fidoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fido",
		Short: "inspect FIDO2 authenticators attached to bitwarden-server",
	}
	var transport string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list FIDO2 authenticators visible to bitwarden-server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("transport") && a.Config.FidoTransport != "" {
				transport = a.Config.FidoTransport
			}
			auth, _ := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := auth.ListFidoDevices(ctx, &bitwardenv1.ListFidoDevicesRequest{Transport: transport})
			if err != nil {
				return a.wrapRPCError(err)
			}
			if a.isStructuredOutput() {
				out := make([]fidoDeviceJSON, 0, len(resp.Devices))
				for _, d := range resp.Devices {
					out = append(out, fidoDeviceJSON{
						Index:        d.Index,
						Transport:    d.Transport,
						Path:         d.Path,
						Name:         d.Name,
						Manufacturer: d.Manufacturer,
						Serial:       d.Serial,
						SupportsPRF:  d.SupportsPrf,
					})
				}
				return a.WriteOutput(out)
			}
			if len(resp.Devices) == 0 {
				_, err := fmt.Fprintln(a.Out, "No FIDO2 authenticators found.")
				return err
			}
			s := sheet.New(a.Out)
			s.Header("Index", "Transport", "Name", "PRF", "Path")
			for _, d := range resp.Devices {
				prf := "no"
				if d.SupportsPrf {
					prf = "yes"
				}
				s.Row(strconv.Itoa(int(d.Index)), d.Transport, d.Name, prf, d.Path)
			}
			return s.Flush()
		},
	}
	listCmd.Flags().StringVarP(&transport, "transport", "t", "auto", "transport: auto, hid, or nfc")
	cmd.AddCommand(listCmd)
	return cmd
}

func formatAuthState(s bitwardenv1.AuthState) string {
	switch s {
	case bitwardenv1.AuthState_AUTH_STATE_LOGGED_OUT:
		return "logged_out"
	case bitwardenv1.AuthState_AUTH_STATE_LOCKED:
		return "locked"
	case bitwardenv1.AuthState_AUTH_STATE_UNLOCKED:
		return "unlocked"
	default:
		return "unspecified"
	}
}

func formatAuthMethod(m bitwardenv1.AuthMethod) string {
	switch m {
	case bitwardenv1.AuthMethod_AUTH_METHOD_PASSWORD:
		return "password"
	case bitwardenv1.AuthMethod_AUTH_METHOD_FIDO_PRF:
		return "fido-prf"
	default:
		return ""
	}
}
