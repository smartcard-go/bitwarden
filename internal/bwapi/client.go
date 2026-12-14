package bwapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxResponseBytes  = 32 << 20 // 32 MiB cap for sync responses
	defaultClientName = "cli"
	defaultClientVer  = "2026.12.0"
)

var defaultCurvePreferences = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
	tls.CurveP384,
	tls.CurveP521,
	tls.X25519,
	tls.CurveP256,
}

var defaultHTTPTransport = newDefaultHTTPTransport()

func newDefaultHTTPTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: slices.Clone(defaultCurvePreferences),
			},
		}
	}
	cloned := base.Clone()
	if cloned.TLSClientConfig != nil {
		cloned.TLSClientConfig = cloned.TLSClientConfig.Clone()
	} else {
		cloned.TLSClientConfig = &tls.Config{}
	}
	if cloned.TLSClientConfig.MinVersion < tls.VersionTLS13 {
		cloned.TLSClientConfig.MinVersion = tls.VersionTLS13
	}
	cloned.TLSClientConfig.CurvePreferences = slices.Clone(defaultCurvePreferences)
	return cloned
}

// Client is a Bitwarden Identity & Vault REST client using Go 1.27 generic
// request methods and encoding/json/v2.
type Client struct {
	httpClient        *http.Client
	fileHTTPClient    *http.Client
	endpoints         Endpoints
	userAgent         string
	allowInsecureHTTP bool
}

// ClientOption configures a Client.
type ClientOption func(*Client)

// WithHTTPClient overrides the underlying *http.Client (useful for httptest).
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithAllowInsecureHTTP allows plain http:// transfer URLs on non-loopback hosts (e.g. test setups).
func WithAllowInsecureHTTP(allow bool) ClientOption {
	return func(c *Client) {
		c.allowInsecureHTTP = allow
	}
}

// WithUserAgent overrides the User-Agent header sent to Bitwarden.
func WithUserAgent(ua string) ClientOption {
	return func(c *Client) {
		if ua != "" {
			c.userAgent = ua
		}
	}
}

// NewClient constructs a Client bound to endpoints with TLS 1.3 and PQC key exchange enabled.
func NewClient(endpoints Endpoints, opts ...ClientOption) *Client {
	c := &Client{
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: defaultHTTPTransport,
		},
		endpoints: endpoints,
		userAgent: "smartcard-go-bitwarden/" + defaultClientVer,
	}
	for _, opt := range opts {
		opt(c)
	}
	fileClient := &http.Client{
		Timeout:   5 * time.Minute,
		Transport: c.httpClient.Transport,
	}
	if fileClient.Transport == nil {
		fileClient.Transport = defaultHTTPTransport
	}
	origCheck := c.httpClient.CheckRedirect
	fileClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if origCheck != nil {
			if err := origCheck(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if len(via) > 0 && !sameOriginURL(req.URL, via[0].URL) {
			req.Header.Del("Authorization")
			req.Header.Del("Bitwarden-Client-Name")
			req.Header.Del("Bitwarden-Client-Version")
			req.Header.Del("Device-Type")
		}
		return nil
	}
	c.fileHTTPClient = fileClient
	return c
}

// Endpoints returns the Client's resolved endpoints.
func (c *Client) Endpoints() Endpoints {
	return c.endpoints
}

// RequestOption customizes an outbound Bitwarden HTTP request.
type RequestOption func(http.Header)

// WithBearerToken attaches an OAuth2 Bearer access token.
func WithBearerToken(token string) RequestOption {
	return func(h http.Header) {
		if token != "" {
			h.Set("Authorization", "Bearer "+token)
		}
	}
}

// WithAuthEmail sets Bitwarden's Auth-Email header (unpadded base64url of email).
func WithAuthEmail(email string) RequestOption {
	return func(h http.Header) {
		if norm := strings.ToLower(strings.TrimSpace(email)); norm != "" {
			h.Set("Auth-Email", base64.RawURLEncoding.EncodeToString([]byte(norm)))
		}
	}
}

// DoJSON executes an HTTP request with optional JSON body and decodes the JSON
// response into Resp via Go 1.27 encoding/json/v2.
func (c *Client) DoJSON[Req, Resp any](ctx context.Context, method, fullURL string, reqBody *Req, opts ...RequestOption) (*Resp, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("bwapi: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("bwapi: build request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.applyCommonHeaders(req.Header, opts)

	rawResp, status, err := c.doRaw(req)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, decodeError(status, rawResp)
	}
	var out Resp
	if len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, &out, json.MatchCaseInsensitiveNames(true)); err != nil {
			return nil, fmt.Errorf("bwapi: decode JSON response: %w", err)
		}
	}
	return &out, nil
}

// DoForm executes an application/x-www-form-urlencoded POST request and decodes
// the JSON response into Resp via Go 1.27 encoding/json/v2.
func (c *Client) DoForm[Resp any](ctx context.Context, fullURL string, form url.Values, opts ...RequestOption) (*Resp, error) {
	encoded := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, strings.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("bwapi: build form request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.applyCommonHeaders(req.Header, opts)

	rawResp, status, err := c.doRaw(req)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, decodeError(status, rawResp)
	}
	var out Resp
	if len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, &out, json.MatchCaseInsensitiveNames(true)); err != nil {
			return nil, fmt.Errorf("bwapi: decode JSON form response: %w", err)
		}
	}
	return &out, nil
}

func (c *Client) applyCommonHeaders(h http.Header, opts []RequestOption) {
	h.Set("Accept", "application/json")
	h.Set("Bitwarden-Client-Name", defaultClientName)
	h.Set("Bitwarden-Client-Version", defaultClientVer)
	h.Set("Device-Type", DeviceTypeCLI)
	if c.userAgent != "" {
		h.Set("User-Agent", c.userAgent)
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
}

func (c *Client) doRaw(req *http.Request) (body []byte, status int, err error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("bwapi: http request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("bwapi: read response body: %w", err)
	}
	if len(data) > maxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("bwapi: response exceeded %d bytes", maxResponseBytes)
	}
	return data, resp.StatusCode, nil
}

func decodeError(status int, raw []byte) error {
	var tf TwoFactorErrorResponse
	if len(raw) > 0 && json.Unmarshal(raw, &tf, json.MatchCaseInsensitiveNames(true)) == nil {
		if len(tf.TwoFactorProviders) > 0 || len(tf.TwoFactorProviders2) > 0 {
			return &TwoFactorRequiredError{
				Providers:       tf.TwoFactorProviders,
				ProviderData:    tf.TwoFactorProviders2,
				Message:         tf.ErrorDescription,
				WebAuthnOptions: parseWebAuthn2FAOptions(tf.TwoFactorProviders2),
			}
		}
		if strings.Contains(strings.ToLower(tf.ErrorDescription), "new device verification") ||
			(tf.ErrorModel != nil && strings.Contains(strings.ToLower(tf.ErrorModel.Message), "new device verification")) {
			msg := tf.ErrorDescription
			if msg == "" && tf.ErrorModel != nil {
				msg = tf.ErrorModel.Message
			}
			return &TwoFactorRequiredError{
				NewDeviceOTP: true,
				Message:      msg,
			}
		}
		msg := tf.ErrorDescription
		if msg == "" && tf.ErrorModel != nil {
			msg = tf.ErrorModel.Message
		}
		return &APIError{
			StatusCode: status,
			ErrorCode:  tf.Error,
			Message:    msg,
		}
	}
	return &APIError{
		StatusCode: status,
		Message:    strings.TrimSpace(string(raw)),
	}
}

// Prelogin fetches KDF settings for email.
func (c *Client) Prelogin(ctx context.Context, email string) (*PreloginResponse, error) {
	req := &PreloginRequest{Email: strings.TrimSpace(email)}
	return c.DoJSON[PreloginRequest, PreloginResponse](
		ctx,
		http.MethodPost,
		c.endpoints.Identity+"/accounts/prelogin",
		req,
	)
}

// PasswordLoginInput configures a password-grant /connect/token request.
type PasswordLoginInput struct {
	Email            string
	MasterPassHash   string
	DeviceIdentifier string
	DeviceName       string
	TwoFactorToken   string
	TwoFactorProv    *int
	TwoFactorRem     bool
	NewDeviceOTP     string
}

// TokenPassword authenticates using master password hash and optional 2FA / new-device OTP.
func (c *Client) TokenPassword(ctx context.Context, in PasswordLoginInput) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":       {"password"},
		"scope":            {"api offline_access"},
		"client_id":        {defaultClientName},
		"username":         {strings.TrimSpace(in.Email)},
		"password":         {in.MasterPassHash},
		"deviceType":       {DeviceTypeCLI},
		"deviceIdentifier": {in.DeviceIdentifier},
		"deviceName":       {in.DeviceName},
	}
	if in.TwoFactorToken != "" && in.TwoFactorProv != nil {
		form.Set("twoFactorToken", in.TwoFactorToken)
		form.Set("twoFactorProvider", strconv.Itoa(*in.TwoFactorProv))
		if in.TwoFactorRem {
			form.Set("twoFactorRemember", "1")
		} else {
			form.Set("twoFactorRemember", "0")
		}
	}
	if in.NewDeviceOTP != "" {
		form.Set("newDeviceOtp", in.NewDeviceOTP)
	}
	return c.DoForm[TokenResponse](
		ctx,
		c.endpoints.Identity+"/connect/token",
		form,
		WithAuthEmail(in.Email),
	)
}

// WebAuthnAssertionOptions fetches WebAuthn passkey login challenge and stateless token.
func (c *Client) WebAuthnAssertionOptions(ctx context.Context) (*WebAuthnAssertionOptionsEnvelope, error) {
	return c.DoJSON[struct{}, WebAuthnAssertionOptionsEnvelope](
		ctx,
		http.MethodGet,
		c.endpoints.Identity+"/accounts/webauthn/assertion-options",
		nil,
	)
}

// WebAuthnLoginInput configures a grant_type=webauthn /connect/token request.
type WebAuthnLoginInput struct {
	Token            string
	DeviceResponse   WebAuthnLoginAssertionPayload
	DeviceIdentifier string
	DeviceName       string
}

// TokenWebAuthn authenticates using a signed WebAuthn assertion (without PRF secrets).
func (c *Client) TokenWebAuthn(ctx context.Context, in *WebAuthnLoginInput) (*TokenResponse, error) {
	if in == nil {
		return nil, errors.New("bwapi: nil webauthn login input")
	}
	rawResp, err := json.Marshal(in.DeviceResponse)
	if err != nil {
		return nil, fmt.Errorf("bwapi: marshal webauthn deviceResponse: %w", err)
	}
	form := url.Values{
		"grant_type":       {"webauthn"},
		"scope":            {"api offline_access"},
		"client_id":        {defaultClientName},
		"token":            {in.Token},
		"deviceResponse":   {string(rawResp)},
		"deviceType":       {DeviceTypeCLI},
		"deviceIdentifier": {in.DeviceIdentifier},
		"deviceName":       {in.DeviceName},
	}
	return c.DoForm[TokenResponse](ctx, c.endpoints.Identity+"/connect/token", form)
}

// RefreshToken refreshes an expired access token using refresh_token grant.
func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {defaultClientName},
		"refresh_token": {refreshToken},
	}
	return c.DoForm[TokenResponse](ctx, c.endpoints.Identity+"/connect/token", form)
}

// Sync retrieves the user's encrypted profile, organizations, folders, and ciphers.
func (c *Client) Sync(ctx context.Context, accessToken string) (*SyncResponse, error) {
	return c.DoJSON[struct{}, SyncResponse](
		ctx,
		http.MethodGet,
		c.endpoints.API+"/sync?excludeDomains=true",
		nil,
		WithBearerToken(accessToken),
	)
}

// RevisionDate fetches the account's current vault revision timestamp from Bitwarden.
// It accepts either a JSON integer (Unix milliseconds) or quoted timestamp string.
func (c *Client) RevisionDate(ctx context.Context, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoints.API+"/accounts/revision-date", http.NoBody)
	if err != nil {
		return "", fmt.Errorf("bwapi: build request: %w", err)
	}
	c.applyCommonHeaders(req.Header, []RequestOption{WithBearerToken(accessToken)})

	rawResp, status, err := c.doRaw(req)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", decodeError(status, rawResp)
	}
	trimmed := strings.TrimSpace(string(rawResp))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(rawResp, &s); err != nil {
			return "", fmt.Errorf("bwapi: decode revision-date string: %w", err)
		}
		return strings.TrimSpace(s), nil
	}
	var n int64
	if err := json.Unmarshal(rawResp, &n); err != nil {
		return "", fmt.Errorf("bwapi: unexpected revision-date response %q: %w", trimmed, err)
	}
	return strconv.FormatInt(n, 10), nil
}

// CreateCipher creates a new personal encrypted cipher in Bitwarden.
func (c *Client) CreateCipher(ctx context.Context, accessToken string, req *CipherRequest) (*CipherResponse, error) {
	return c.DoJSON[CipherRequest, CipherResponse](
		ctx,
		http.MethodPost,
		c.endpoints.API+"/ciphers",
		req,
		WithBearerToken(accessToken),
	)
}

// CreateOrgCipher creates a new organization cipher assigned to collections.
func (c *Client) CreateOrgCipher(ctx context.Context, accessToken string, req *CipherCreateOrgRequest) (*CipherResponse, error) {
	return c.DoJSON[CipherCreateOrgRequest, CipherResponse](
		ctx,
		http.MethodPost,
		c.endpoints.API+"/ciphers/create",
		req,
		WithBearerToken(accessToken),
	)
}

// UpdateCipher updates an existing encrypted cipher by ID.
func (c *Client) UpdateCipher(ctx context.Context, accessToken, id string, req *CipherRequest) (*CipherResponse, error) {
	return c.DoJSON[CipherRequest, CipherResponse](
		ctx,
		http.MethodPut,
		c.endpoints.API+"/ciphers/"+url.PathEscape(id),
		req,
		WithBearerToken(accessToken),
	)
}

// ShareCipher moves an existing personal cipher into an organization and collections.
func (c *Client) ShareCipher(ctx context.Context, accessToken, id string, req *CipherShareRequest) (*CipherResponse, error) {
	return c.DoJSON[CipherShareRequest, CipherResponse](
		ctx,
		http.MethodPut,
		c.endpoints.API+"/ciphers/"+url.PathEscape(id)+"/share",
		req,
		WithBearerToken(accessToken),
	)
}

// UpdateCipherCollections updates the collection assignments for an organization cipher.
func (c *Client) UpdateCipherCollections(ctx context.Context, accessToken, id string, collectionIDs []string) (*CipherResponse, error) {
	req := &CipherCollectionsRequest{CollectionIDs: collectionIDs}
	return c.DoJSON[CipherCollectionsRequest, CipherResponse](
		ctx,
		http.MethodPut,
		c.endpoints.API+"/ciphers/"+url.PathEscape(id)+"/collections",
		req,
		WithBearerToken(accessToken),
	)
}

// SoftDeleteCipher moves a cipher to the Bitwarden trash.
func (c *Client) SoftDeleteCipher(ctx context.Context, accessToken, id string) error {
	_, err := c.DoJSON[struct{}, struct{}](
		ctx,
		http.MethodPut,
		c.endpoints.API+"/ciphers/"+url.PathEscape(id)+"/delete",
		nil,
		WithBearerToken(accessToken),
	)
	return err
}

// DeleteCipher permanently deletes a cipher from Bitwarden.
func (c *Client) DeleteCipher(ctx context.Context, accessToken, id string) error {
	_, err := c.DoJSON[struct{}, struct{}](
		ctx,
		http.MethodDelete,
		c.endpoints.API+"/ciphers/"+url.PathEscape(id),
		nil,
		WithBearerToken(accessToken),
	)
	return err
}

// RestoreCipher restores a soft-deleted cipher from the Bitwarden trash.
func (c *Client) RestoreCipher(ctx context.Context, accessToken, id string) (*CipherResponse, error) {
	return c.DoJSON[struct{}, CipherResponse](
		ctx,
		http.MethodPut,
		c.endpoints.API+"/ciphers/"+url.PathEscape(id)+"/restore",
		nil,
		WithBearerToken(accessToken),
	)
}

// BulkDeleteCiphers permanently deletes multiple ciphers using the official
// Bitwarden bulk delete endpoint (DELETE /api/ciphers).
func (c *Client) BulkDeleteCiphers(ctx context.Context, accessToken string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := c.DoJSON[BulkCipherIDsRequest, struct{}](
		ctx,
		http.MethodDelete,
		c.endpoints.API+"/ciphers",
		&BulkCipherIDsRequest{IDs: ids},
		WithBearerToken(accessToken),
	)
	return err
}

// CreateFolder creates a new encrypted folder in Bitwarden.
func (c *Client) CreateFolder(ctx context.Context, accessToken string, req *FolderRequest) (*FolderResponse, error) {
	return c.DoJSON[FolderRequest, FolderResponse](
		ctx,
		http.MethodPost,
		c.endpoints.API+"/folders",
		req,
		WithBearerToken(accessToken),
	)
}

// UpdateFolder renames an existing encrypted folder in Bitwarden.
func (c *Client) UpdateFolder(ctx context.Context, accessToken, id string, req *FolderRequest) (*FolderResponse, error) {
	return c.DoJSON[FolderRequest, FolderResponse](
		ctx,
		http.MethodPut,
		c.endpoints.API+"/folders/"+url.PathEscape(id),
		req,
		WithBearerToken(accessToken),
	)
}

// DeleteFolder permanently deletes a folder from Bitwarden.
func (c *Client) DeleteFolder(ctx context.Context, accessToken, id string) error {
	_, err := c.DoJSON[struct{}, struct{}](
		ctx,
		http.MethodDelete,
		c.endpoints.API+"/folders/"+url.PathEscape(id),
		nil,
		WithBearerToken(accessToken),
	)
	return err
}
