package bwapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

// GetAttachment fetches fresh attachment metadata (including download Url) from Bitwarden.
func (c *Client) GetAttachment(ctx context.Context, accessToken, cipherID, attachmentID string) (*AttachmentAPI, error) {
	return c.DoJSON[struct{}, AttachmentAPI](
		ctx,
		http.MethodGet,
		c.endpoints.API+"/ciphers/"+url.PathEscape(cipherID)+"/attachment/"+url.PathEscape(attachmentID),
		nil,
		WithBearerToken(accessToken),
	)
}

// CreateAttachmentV2 registers an encrypted attachment and returns its upload destination.
func (c *Client) CreateAttachmentV2(ctx context.Context, accessToken, cipherID string, req *AttachmentV2Request) (*AttachmentV2Response, error) {
	return c.DoJSON[AttachmentV2Request, AttachmentV2Response](
		ctx,
		http.MethodPost,
		c.endpoints.API+"/ciphers/"+url.PathEscape(cipherID)+"/attachment/v2",
		req,
		WithBearerToken(accessToken),
	)
}

// DeleteAttachment deletes an encrypted attachment from a Bitwarden cipher.
func (c *Client) DeleteAttachment(ctx context.Context, accessToken, cipherID, attachmentID string) error {
	_, err := c.DoJSON[struct{}, struct{}](
		ctx,
		http.MethodDelete,
		c.endpoints.API+"/ciphers/"+url.PathEscape(cipherID)+"/attachment/"+url.PathEscape(attachmentID),
		nil,
		WithBearerToken(accessToken),
	)
	return err
}

// UploadFileData uploads encrypted binary payload using Bitwarden's FileUploadType:
//   - 0 (Direct): POST multipart/form-data field "data" (Bearer attached only for same-origin Bitwarden hosts)
//   - 1 (Azure):  PUT raw encrypted bytes with Azure BlockBlob headers and zero Bitwarden auth headers
func (c *Client) UploadFileData(ctx context.Context, accessToken string, fileUploadType int, uploadURL, fallbackDirectURL string, encData []byte) error {
	rawTarget := strings.TrimSpace(uploadURL)
	if rawTarget == "" && fileUploadType == 0 {
		rawTarget = fallbackDirectURL
	}
	targetURL, err := c.resolveTransferURL(rawTarget)
	if err != nil {
		return err
	}

	if fileUploadType == 1 {
		return c.uploadAzureBlob(ctx, targetURL, encData)
	}
	return c.uploadDirectMultipart(ctx, accessToken, targetURL, encData)
}

func (c *Client) uploadAzureBlob(ctx context.Context, targetURL string, encData []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(encData))
	if err != nil {
		return fmt.Errorf("bwapi: build Azure upload request: %w", err)
	}
	req.ContentLength = int64(len(encData))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("x-ms-blob-type", "BlockBlob")
	req.Header.Set("x-ms-version", "2020-04-08")

	resp, err := c.fileHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("bwapi: Azure upload failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		return decodeError(resp.StatusCode, errBody)
	}
	return nil
}

func (c *Client) uploadDirectMultipart(ctx context.Context, accessToken, targetURL string, encData []byte) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("data", "data")
	if err != nil {
		return fmt.Errorf("bwapi: build multipart upload: %w", err)
	}
	if _, werr := part.Write(encData); werr != nil {
		return fmt.Errorf("bwapi: write multipart payload: %w", werr)
	}
	if cerr := mw.Close(); cerr != nil {
		return fmt.Errorf("bwapi: finalize multipart payload: %w", cerr)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, &body)
	if err != nil {
		return fmt.Errorf("bwapi: build direct upload request: %w", err)
	}
	var opts []RequestOption
	if accessToken != "" && c.isSameBitwardenOrigin(targetURL) {
		opts = append(opts, WithBearerToken(accessToken))
	}
	c.applyCommonHeaders(req.Header, opts)
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := c.fileHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("bwapi: direct upload failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		return decodeError(resp.StatusCode, errBody)
	}
	return nil
}

// DownloadFileData downloads encrypted attachment or Send binary data up to maxBytes,
// attaching the Bearer token only when targeting the same Bitwarden origin.
func (c *Client) DownloadFileData(ctx context.Context, accessToken, downloadURL string, maxBytes int64) ([]byte, error) {
	targetURL, err := c.resolveTransferURL(downloadURL)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("bwapi: build file download request: %w", err)
	}
	if accessToken != "" && c.isSameBitwardenOrigin(targetURL) {
		c.applyCommonHeaders(req.Header, []RequestOption{WithBearerToken(accessToken)})
		req.Header.Set("Accept", "*/*")
	}

	resp, err := c.fileHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bwapi: file download failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		return nil, decodeError(resp.StatusCode, errBody)
	}

	if maxBytes > 0 {
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if rerr != nil {
			return nil, fmt.Errorf("bwapi: read downloaded file: %w", rerr)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("bwapi: downloaded file exceeded maximum allowed size (%d bytes)", maxBytes)
		}
		return data, nil
	}
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if rerr != nil {
		return nil, fmt.Errorf("bwapi: read downloaded file: %w", rerr)
	}
	return data, nil
}

func (c *Client) resolveTransferURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("bwapi: empty transfer URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("bwapi: invalid transfer URL %q: %w", trimmed, err)
	}
	if !u.IsAbs() {
		baseRaw := c.endpoints.API + "/"
		if strings.HasPrefix(trimmed, "/") && c.endpoints.Origin != "" {
			baseRaw = c.endpoints.Origin
		} else if c.endpoints.Vault != "" && !strings.HasPrefix(trimmed, "/") && c.endpoints.API == "" {
			baseRaw = c.endpoints.Vault + "/"
		}
		base, berr := url.Parse(baseRaw)
		if berr != nil {
			return "", fmt.Errorf("bwapi: invalid base endpoint %q: %w", baseRaw, berr)
		}
		u = base.ResolveReference(u)
	}
	if u.Host == "" {
		return "", fmt.Errorf("bwapi: transfer URL %q missing host", trimmed)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !isLoopbackHTTP(scheme, u.Hostname()) && (!c.allowInsecureHTTP || scheme != "http") {
		return "", fmt.Errorf("bwapi: insecure transfer scheme %q for host %q (https required)", scheme, u.Hostname())
	}
	return u.String(), nil
}

func (c *Client) isSameBitwardenOrigin(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, ep := range []string{c.endpoints.API, c.endpoints.Vault, c.endpoints.Origin} {
		if ep == "" {
			continue
		}
		eu, eerr := url.Parse(ep)
		if eerr == nil && sameOriginURL(u, eu) {
			return true
		}
	}
	return false
}

func sameOriginURL(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
