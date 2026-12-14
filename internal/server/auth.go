package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"

	"connectrpc.com/connect/v2"
	"github.com/smartcard-go/ctap"

	"github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/fido"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

type authHandler struct {
	bitwardenv1connect.UnimplementedAuthServiceHandler

	vault  *vault.Vault
	logger *slog.Logger
}

func callerFromCtx(ctx context.Context) ipc.PeerCred {
	if cred, _, ok := ipc.PeerFromContext(ctx); ok {
		return cred
	}
	return ipc.PeerCred{}
}

func (h *authHandler) Status(ctx context.Context, _ *bitwardenv1.StatusRequest) (*bitwardenv1.StatusResponse, error) {
	return &bitwardenv1.StatusResponse{
		Status: h.vault.Status(callerFromCtx(ctx)),
	}, nil
}

func (h *authHandler) LoginPassword(ctx context.Context, stream bitwardenv1connect.AuthServiceLoginPasswordServerStream) error {
	first, err := stream.Receive()
	if err != nil {
		return mapRPCError(err)
	}
	start := first.GetStart()
	if start == nil {
		return connect.NewError(connect.CodeInvalidArgument, "first LoginPassword message must be start")
	}
	// Make a mutable copy and guarantee wiping even if protobuf message holds slice.
	pw := bytes.Clone(start.Password)
	memsec.WipeBytes(start.Password)
	defer memsec.WipeBytes(pw)

	pending, err := h.vault.BeginPasswordLogin(ctx, start.Email, pw, start.ServerUrl, start.Region)
	if err != nil {
		return mapAuthError(err)
	}
	if pending == nil {
		return stream.Send(&bitwardenv1.LoginPasswordResponse{
			Step: &bitwardenv1.LoginPasswordResponse_Complete{
				Complete: h.vault.Status(callerFromCtx(ctx)),
			},
		})
	}
	defer pending.Clear()

	for {
		tf := pending.TwoFactorError()
		if err := stream.Send(&bitwardenv1.LoginPasswordResponse{
			Step: &bitwardenv1.LoginPasswordResponse_TwoFactorPrompt{
				TwoFactorPrompt: &bitwardenv1.TwoFactorPrompt{
					Providers:                  mapProvidersToProto(tf),
					WebauthnChallengeAvailable: tf.WebAuthnOptions != nil,
					Message:                    tf.Message,
				},
			},
		}); err != nil {
			return err
		}

		msg, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			return connect.NewError(connect.CodeCanceled, "client closed stream during 2FA")
		}
		if err != nil {
			return mapRPCError(err)
		}

		switch step := msg.Step.(type) {
		case *bitwardenv1.LoginPasswordRequest_TwoFactorCode:
			provInt, isNewDevice := mapProtoToProvider(step.TwoFactorCode.Provider, tf.NewDeviceOTP)
			err = h.vault.CompletePasswordLogin2FA(
				ctx,
				pending,
				provInt,
				step.TwoFactorCode.Code,
				step.TwoFactorCode.Remember,
				isNewDevice,
			)
		case *bitwardenv1.LoginPasswordRequest_TwoFactorWebauthn:
			err = h.handleTwoFactorWebAuthn(ctx, stream, pending, tf, step.TwoFactorWebauthn)
		default:
			return connect.NewError(connect.CodeInvalidArgument, "expected two_factor_code or two_factor_webauthn")
		}

		if err == nil {
			return stream.Send(&bitwardenv1.LoginPasswordResponse{
				Step: &bitwardenv1.LoginPasswordResponse_Complete{
					Complete: h.vault.Status(callerFromCtx(ctx)),
				},
			})
		}
		if _, isTF := errors.AsType[*bwapi.TwoFactorRequiredError](err); isTF {
			// Bitwarden rejected the 2FA code or requested another factor; re-prompt.
			continue
		}
		return mapAuthError(err)
	}
}

func (h *authHandler) handleTwoFactorWebAuthn(
	ctx context.Context,
	stream bitwardenv1connect.AuthServiceLoginPasswordServerStream,
	pending *vault.PendingPasswordLogin,
	tf *bwapi.TwoFactorRequiredError,
	req *bitwardenv1.TwoFactorWebAuthn,
) error {
	if tf.WebAuthnOptions == nil {
		return connect.NewError(connect.CodeFailedPrecondition, "server did not issue a WebAuthn 2FA challenge")
	}
	ep := pending.Endpoints()
	rpID := tf.WebAuthnOptions.RPID
	if rpID == "" {
		rpID = ep.RPID
	}
	cb := &fidoStreamCallbacks{
		selectMessage: "Select a FIDO authenticator for 2FA",
		pinMessage:    "Enter FIDO2 PIN for 2FA",
		send: func(ev *bitwardenv1.FidoEvent) error {
			return stream.Send(&bitwardenv1.LoginPasswordResponse{
				Step: &bitwardenv1.LoginPasswordResponse_FidoEvent{FidoEvent: ev},
			})
		},
		recv: func() (*bitwardenv1.FidoInput, error) {
			msg, err := stream.Receive()
			if err != nil {
				return nil, err
			}
			in := msg.GetFidoInput()
			if in == nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, "expected fido_input")
			}
			return in, nil
		},
	}
	res, aerr := fido.AssertWebAuthn(ctx, &fido.AssertOptions{
		DeviceSelector:   req.DeviceSelector,
		Transport:        req.Transport,
		ChallengeB64URL:  tf.WebAuthnOptions.Challenge,
		RPID:             rpID,
		Origin:           ep.Origin,
		AllowCredentials: tf.WebAuthnOptions.AllowCredentials,
		UserVerification: tf.WebAuthnOptions.UserVerification,
		WithPRF:          false,
	}, cb)
	if aerr != nil {
		return mapFidoError(aerr)
	}
	rawToken, merr := json.Marshal(res.TwoFactorPayload)
	if merr != nil {
		return connect.Errorf(connect.CodeInternal, "marshal WebAuthn 2FA token: %v", merr)
	}
	return h.vault.CompletePasswordLogin2FA(ctx, pending, bwapi.TwoFactorWebAuthn, string(rawToken), false, false)
}

func (h *authHandler) LoginFidoPrf(ctx context.Context, stream bitwardenv1connect.AuthServiceLoginFidoPrfServerStream) error {
	first, err := stream.Receive()
	if err != nil {
		return mapRPCError(err)
	}
	start := first.GetStart()
	if start == nil {
		return connect.NewError(connect.CodeInvalidArgument, "first LoginFidoPrf message must be start")
	}

	cb := &fidoStreamCallbacks{
		send: func(ev *bitwardenv1.FidoEvent) error {
			return stream.Send(&bitwardenv1.LoginFidoPrfResponse{
				Step: &bitwardenv1.LoginFidoPrfResponse_Event{Event: ev},
			})
		},
		recv: func() (*bitwardenv1.FidoInput, error) {
			req, err := stream.Receive()
			if err != nil {
				return nil, err
			}
			in := req.GetInput()
			if in == nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, "expected FidoInput message")
			}
			return in, nil
		},
	}

	if err := h.vault.LoginFidoPrf(ctx, start.DeviceSelector, start.Transport, start.ServerUrl, start.Region, cb); err != nil {
		return mapAuthError(err)
	}

	return stream.Send(&bitwardenv1.LoginFidoPrfResponse{
		Step: &bitwardenv1.LoginFidoPrfResponse_Complete{
			Complete: h.vault.Status(callerFromCtx(ctx)),
		},
	})
}

func (h *authHandler) UnlockPassword(ctx context.Context, req *bitwardenv1.UnlockPasswordRequest) (*bitwardenv1.UnlockPasswordResponse, error) {
	pw := bytes.Clone(req.Password)
	memsec.WipeBytes(req.Password)
	defer memsec.WipeBytes(pw)

	if err := h.vault.UnlockPassword(pw); err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.UnlockPasswordResponse{
		Status: h.vault.Status(callerFromCtx(ctx)),
	}, nil
}

func (h *authHandler) UnlockFidoPrf(ctx context.Context, stream bitwardenv1connect.AuthServiceUnlockFidoPrfServerStream) error {
	first, err := stream.Receive()
	if err != nil {
		return mapRPCError(err)
	}
	start := first.GetStart()
	if start == nil {
		return connect.NewError(connect.CodeInvalidArgument, "first UnlockFidoPrf message must be start")
	}

	cb := &fidoStreamCallbacks{
		send: func(ev *bitwardenv1.FidoEvent) error {
			return stream.Send(&bitwardenv1.UnlockFidoPrfResponse{
				Step: &bitwardenv1.UnlockFidoPrfResponse_Event{Event: ev},
			})
		},
		recv: func() (*bitwardenv1.FidoInput, error) {
			req, err := stream.Receive()
			if err != nil {
				return nil, err
			}
			in := req.GetInput()
			if in == nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, "expected FidoInput message")
			}
			return in, nil
		},
	}

	if err := h.vault.UnlockFidoPrf(ctx, start.DeviceSelector, start.Transport, cb); err != nil {
		return mapVaultError(err)
	}

	return stream.Send(&bitwardenv1.UnlockFidoPrfResponse{
		Step: &bitwardenv1.UnlockFidoPrfResponse_Complete{
			Complete: h.vault.Status(callerFromCtx(ctx)),
		},
	})
}

func (h *authHandler) Lock(ctx context.Context, _ *bitwardenv1.LockRequest) (*bitwardenv1.LockResponse, error) {
	h.vault.Lock()
	return &bitwardenv1.LockResponse{
		Status: h.vault.Status(callerFromCtx(ctx)),
	}, nil
}

func (h *authHandler) Logout(ctx context.Context, _ *bitwardenv1.LogoutRequest) (*bitwardenv1.LogoutResponse, error) {
	h.vault.Logout()
	return &bitwardenv1.LogoutResponse{
		Status: h.vault.Status(callerFromCtx(ctx)),
	}, nil
}

func (*authHandler) ListFidoDevices(ctx context.Context, req *bitwardenv1.ListFidoDevicesRequest) (*bitwardenv1.ListFidoDevicesResponse, error) {
	devs, err := fido.Discover(ctx, req.Transport)
	if err != nil {
		return nil, mapFidoError(err)
	}
	return &bitwardenv1.ListFidoDevicesResponse{
		Devices: fidoDevicesToProto(devs),
	}, nil
}

type fidoStreamCallbacks struct {
	selectMessage string
	pinMessage    string
	send          func(*bitwardenv1.FidoEvent) error
	recv          func() (*bitwardenv1.FidoInput, error)
}

func (c *fidoStreamCallbacks) SelectDevice(ctx context.Context, devices []fido.DeviceInfo) (ctap.DeviceDescriptor, error) {
	msg := c.selectMessage
	if msg == "" {
		msg = "Select a FIDO authenticator"
	}
	if err := c.send(&bitwardenv1.FidoEvent{
		Kind:    bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_DEVICE_SELECTION,
		Devices: fidoDevicesToProto(devices),
		Message: msg,
	}); err != nil {
		return ctap.DeviceDescriptor{}, err
	}
	in, err := c.recv()
	if err != nil {
		return ctap.DeviceDescriptor{}, err
	}
	return fido.SelectDevice(ctx, devices, in.SelectedDevice, nil)
}

func (c *fidoStreamCallbacks) RequestPIN(_ context.Context, retriesLeft int) ([]byte, error) {
	msg := c.pinMessage
	if msg == "" {
		msg = "Enter FIDO2 PIN"
	}
	if err := c.send(&bitwardenv1.FidoEvent{
		Kind:        bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_PIN_REQUIRED,
		RetriesLeft: clampInt32(retriesLeft),
		Message:     msg,
	}); err != nil {
		return nil, err
	}
	in, err := c.recv()
	if err != nil {
		return nil, err
	}
	pin := bytes.Clone(in.Pin)
	memsec.WipeBytes(in.Pin)
	return pin, nil
}

func (c *fidoStreamCallbacks) NotifyTouch(_ context.Context, message string) error {
	return c.send(&bitwardenv1.FidoEvent{
		Kind:    bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_TOUCH_REQUIRED,
		Message: message,
	})
}

func (c *fidoStreamCallbacks) NotifyInfo(_ context.Context, message string) error {
	return c.send(&bitwardenv1.FidoEvent{
		Kind:    bitwardenv1.FidoEventKind_FIDO_EVENT_KIND_INFO,
		Message: message,
	})
}

func fidoDevicesToProto(devs []fido.DeviceInfo) []*bitwardenv1.FidoDevice {
	out := make([]*bitwardenv1.FidoDevice, 0, len(devs))
	for _, d := range devs {
		out = append(out, &bitwardenv1.FidoDevice{
			Index:        clampInt32(d.Descriptor.Index),
			Transport:    string(d.Descriptor.Transport),
			Path:         d.Descriptor.Path,
			Name:         d.Descriptor.Name,
			Manufacturer: d.Descriptor.Manufacturer,
			Serial:       d.Descriptor.Serial,
			SupportsPrf:  d.SupportsPRF,
		})
	}
	return out
}

func mapProvidersToProto(tf *bwapi.TwoFactorRequiredError) []bitwardenv1.TwoFactorProvider {
	if tf == nil {
		return nil
	}
	if tf.NewDeviceOTP {
		return []bitwardenv1.TwoFactorProvider{bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_NEW_DEVICE_OTP}
	}
	var out []bitwardenv1.TwoFactorProvider
	add := func(p bitwardenv1.TwoFactorProvider) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, id := range tf.Providers {
		switch id {
		case bwapi.TwoFactorAuthenticator:
			add(bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_AUTHENTICATOR)
		case bwapi.TwoFactorEmail:
			add(bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_EMAIL)
		case bwapi.TwoFactorWebAuthn:
			add(bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_WEBAUTHN)
		}
	}
	return out
}

func mapProtoToProvider(p bitwardenv1.TwoFactorProvider, defaultNewDevice bool) (int, bool) {
	switch p {
	case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_NEW_DEVICE_OTP:
		return 0, true
	case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_AUTHENTICATOR:
		return bwapi.TwoFactorAuthenticator, false
	case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_EMAIL:
		return bwapi.TwoFactorEmail, false
	case bitwardenv1.TwoFactorProvider_TWO_FACTOR_PROVIDER_WEBAUTHN:
		return bwapi.TwoFactorWebAuthn, false
	default:
		if defaultNewDevice {
			return 0, true
		}
		return bwapi.TwoFactorAuthenticator, false
	}
}

func mapAuthError(err error) error {
	if err == nil {
		return nil
	}
	if cerr, ok := errors.AsType[*connect.Error](err); ok {
		return cerr
	}
	if apiErr, ok := errors.AsType[*bwapi.APIError](err); ok {
		if apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusUnauthorized {
			return connect.NewError(connect.CodeUnauthenticated, apiErr.Error())
		}
		return connect.NewError(connect.CodeUnavailable, apiErr.Error())
	}
	if errors.Is(err, ctap.ErrNotFound) || errors.Is(err, fido.ErrNoDevices) {
		return connect.NewError(connect.CodeNotFound, err.Error())
	}
	if _, ok := errors.AsType[ctap.StatusError](err); ok {
		return connect.NewError(connect.CodeUnauthenticated, fmt.Sprintf("fido error: %v", err))
	}
	return connect.NewError(connect.CodeInternal, err.Error())
}

func clampInt32(n int) int32 {
	if n < math.MinInt32 {
		return math.MinInt32
	}
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(n)
}

func mapFidoError(err error) error {
	if err == nil {
		return nil
	}
	if cerr, ok := errors.AsType[*connect.Error](err); ok {
		return cerr
	}
	if errors.Is(err, ctap.ErrNotFound) || errors.Is(err, fido.ErrNoDevices) {
		return connect.NewError(connect.CodeNotFound, err.Error())
	}
	if errors.Is(err, fido.ErrPRFUnsupported) {
		return connect.NewError(connect.CodeFailedPrecondition, err.Error())
	}
	return connect.NewError(connect.CodeUnauthenticated, err.Error())
}

func mapRPCError(err error) error {
	if cerr, ok := errors.AsType[*connect.Error](err); ok {
		return cerr
	}
	return connect.NewError(connect.CodeInvalidArgument, err.Error())
}
