package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/bwcrypto"
)

const defaultMaxFileTransferBytes = 100 << 20

// MaxFileSizeBytes returns the server's configured maximum attachment/send file size in bytes.
func (v *Vault) MaxFileSizeBytes() int64 {
	if v == nil || v.maxFileSizeBytes <= 0 {
		return defaultMaxFileTransferBytes
	}
	return v.maxFileSizeBytes
}

// ListAttachments decrypts attachment metadata for an existing active item.
func (v *Vault) ListAttachments(itemQuery string) ([]*bitwardenv1.Attachment, error) {
	existing, err := v.findCipher(itemQuery)
	if err != nil {
		return nil, err
	}
	return v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) ([]*bitwardenv1.Attachment, error) {
		effKey, cleanup, kerr := resolveCipherKey(&existing, baseKey)
		if kerr != nil {
			return nil, fmt.Errorf("vault: decrypt per-cipher key: %w", kerr)
		}
		defer cleanup()
		return decryptAttachments(existing.Attachments, effKey)
	})
}

// UploadAttachment encrypts fileName and plainBytes with a fresh 64-byte attachment key
// and uploads them to Bitwarden using the official v2 two-phase upload API.
func (v *Vault) UploadAttachment(ctx context.Context, itemQuery, fileName string, plainBytes []byte) (*bitwardenv1.Attachment, error) {
	cleanName, err := sanitizeUploadFilename(fileName)
	if err != nil {
		return nil, err
	}
	maxBytes := v.MaxFileSizeBytes()
	if int64(len(plainBytes)) > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds maximum allowed size (%d bytes)", ErrInvalidInput, maxBytes)
	}

	existing, err := v.findCipher(itemQuery)
	if err != nil {
		return nil, err
	}

	attKeyRaw := make([]byte, 64)
	if _, rerr := rand.Read(attKeyRaw); rerr != nil {
		return nil, fmt.Errorf("vault: generate attachment key: %w", rerr)
	}
	defer memsec.WipeBytes(attKeyRaw)

	attSym, err := bwcrypto.ParseSymKey(attKeyRaw)
	if err != nil {
		return nil, err
	}
	defer attSym.Clear()

	encBuf, err := bwcrypto.EncryptBuffer(plainBytes, attSym)
	if err != nil {
		return nil, err
	}

	type encryptedAttMeta struct {
		fileName string
		attKey   string
	}
	meta, err := v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) (encryptedAttMeta, error) {
		effKey, cleanup, kerr := resolveCipherKey(&existing, baseKey)
		if kerr != nil {
			return encryptedAttMeta{}, fmt.Errorf("vault: decrypt per-cipher key: %w", kerr)
		}
		defer cleanup()

		encName, nerr := bwcrypto.EncryptSym([]byte(cleanName), effKey)
		if nerr != nil {
			return encryptedAttMeta{}, nerr
		}
		encKey, aerr := bwcrypto.EncryptSym(attKeyRaw, effKey)
		if aerr != nil {
			return encryptedAttMeta{}, aerr
		}
		return encryptedAttMeta{fileName: encName, attKey: encKey}, nil
	})
	if err != nil {
		return nil, err
	}

	v2Resp, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.AttachmentV2Response, error) {
		return client.CreateAttachmentV2(ctx, accessToken, existing.ID, &bwapi.AttachmentV2Request{
			Key:      meta.attKey,
			FileName: meta.fileName,
			FileSize: int64(len(encBuf)),
		})
	})
	if err != nil {
		return nil, err
	}
	if v2Resp == nil || v2Resp.AttachmentID == "" {
		return nil, errors.New("vault: attachment/v2 returned empty attachment ID")
	}

	if err := withAuthedAttachmentUpload(ctx, v, existing.ID, v2Resp, encBuf); err != nil {
		// Best-effort cleanup of dangling attachment metadata if blob upload fails.
		cleanCtx := context.WithoutCancel(ctx)
		_, _ = withAuthedAPIOpts(cleanCtx, v, false, func(cctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
			return struct{}{}, client.DeleteAttachment(cctx, accessToken, existing.ID, v2Resp.AttachmentID)
		})
		return nil, err
	}

	newRawAtt := bwapi.AttachmentAPI{
		ID:       v2Resp.AttachmentID,
		FileName: meta.fileName,
		Size:     bwapi.FlexSize(len(encBuf)),
		SizeName: formatByteSize(int64(len(encBuf))),
		Key:      meta.attKey,
	}
	v.applyUploadedAttachmentCache(existing.ID, v2Resp.CipherResponse, &newRawAtt)
	memsec.PurgeSecretHeap()

	return &bitwardenv1.Attachment{
		Id:       v2Resp.AttachmentID,
		FileName: cleanName,
		Size:     int64(len(encBuf)),
		SizeName: formatByteSize(int64(len(encBuf))),
	}, nil
}

func withAuthedAttachmentUpload(
	ctx context.Context,
	v *Vault,
	cipherID string,
	v2Resp *bwapi.AttachmentV2Response,
	encBuf []byte,
) error {
	_, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
		fallback := client.Endpoints().API + "/ciphers/" + url.PathEscape(cipherID) + "/attachment/" + url.PathEscape(v2Resp.AttachmentID)
		return struct{}{}, client.UploadFileData(ctx, accessToken, v2Resp.FileUploadType, v2Resp.URL, fallback, encBuf)
	})
	return err
}

func (v *Vault) applyUploadedAttachmentCache(cipherID string, respCipher *bwapi.CipherResponse, added *bwapi.AttachmentAPI) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state != bitwardenv1.AuthState_AUTH_STATE_UNLOCKED || v.userSymKey == nil {
		return
	}
	for i := range v.rawCiphers {
		if v.rawCiphers[i].ID != cipherID {
			continue
		}
		if respCipher != nil && respCipher.ID != "" {
			cols := v.rawCiphers[i].CollectionIDs
			v.rawCiphers[i] = *respCipher
			if len(v.rawCiphers[i].CollectionIDs) == 0 && len(cols) > 0 {
				v.rawCiphers[i].CollectionIDs = slices.Clone(cols)
			}
			if len(v.rawCiphers[i].Attachments) == 0 && added != nil {
				v.rawCiphers[i].Attachments = []bwapi.AttachmentAPI{*added}
			}
		} else if added != nil {
			v.rawCiphers[i].Attachments = append(v.rawCiphers[i].Attachments, *added)
		}
		v.resetIdleTimerLocked()
		return
	}
}

// DownloadAttachment fetches the signed/direct download URL for an attachment,
// downloads its ciphertext, and decrypts it using its per-attachment key (or cipher key fallback).
func (v *Vault) DownloadAttachment(ctx context.Context, itemQuery, attQuery string) (*bitwardenv1.Attachment, []byte, error) {
	existing, matched, err := v.resolveAttachment(&itemQuery, &attQuery)
	if err != nil {
		return nil, nil, err
	}

	fresh, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (*bwapi.AttachmentAPI, error) {
		return client.GetAttachment(ctx, accessToken, existing.ID, matched.raw.ID)
	})
	if err != nil {
		return nil, nil, err
	}
	dlURL := matched.raw.URL
	attKeyEnc := matched.raw.Key
	if fresh != nil {
		if fresh.URL != "" {
			dlURL = fresh.URL
		}
		if fresh.Key != "" {
			attKeyEnc = fresh.Key
		}
	}

	maxBytes := v.MaxFileSizeBytes()
	encBytes, err := withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) ([]byte, error) {
		return client.DownloadFileData(ctx, accessToken, dlURL, maxBytes+128)
	})
	if err != nil {
		return nil, nil, err
	}

	plain, err := v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) ([]byte, error) {
		effKey, cleanup, kerr := resolveCipherKey(&existing, baseKey)
		if kerr != nil {
			return nil, fmt.Errorf("vault: decrypt per-cipher key: %w", kerr)
		}
		defer cleanup()

		decKey := effKey
		if attKeyEnc != "" {
			rawAttKey, derr := bwcrypto.DecryptSym(attKeyEnc, effKey)
			if derr != nil {
				return nil, fmt.Errorf("vault: decrypt attachment key: %w", derr)
			}
			defer memsec.WipeBytes(rawAttKey)
			parsed, perr := bwcrypto.ParseSymKey(rawAttKey)
			if perr != nil {
				return nil, perr
			}
			defer parsed.Clear()
			decKey = parsed
		}
		return bwcrypto.DecryptBuffer(encBytes, decKey)
	})
	if err != nil {
		return nil, nil, err
	}
	if int64(len(plain)) > maxBytes {
		memsec.WipeBytes(plain)
		return nil, nil, fmt.Errorf("%w: decrypted attachment exceeds maximum size (%d bytes)", ErrInvalidInput, maxBytes)
	}

	memsec.PurgeSecretHeap()
	return &bitwardenv1.Attachment{
		Id:       matched.meta.Id,
		FileName: matched.meta.FileName,
		Size:     int64(len(plain)),
		SizeName: matched.meta.SizeName,
	}, plain, nil
}

// DeleteAttachment removes an attachment from Bitwarden and the local cipher cache.
func (v *Vault) DeleteAttachment(ctx context.Context, itemQuery, attQuery string) error {
	existing, matched, err := v.resolveAttachment(&itemQuery, &attQuery)
	if err != nil {
		return err
	}

	_, err = withAuthedAPI(ctx, v, func(ctx context.Context, client *bwapi.Client, accessToken string) (struct{}, error) {
		return struct{}{}, client.DeleteAttachment(ctx, accessToken, existing.ID, matched.raw.ID)
	})
	if err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.rawCiphers {
		if v.rawCiphers[i].ID == existing.ID {
			filtered := v.rawCiphers[i].Attachments[:0]
			for j := range v.rawCiphers[i].Attachments {
				if v.rawCiphers[i].Attachments[j].ID != matched.raw.ID {
					filtered = append(filtered, v.rawCiphers[i].Attachments[j])
				}
			}
			v.rawCiphers[i].Attachments = slices.Clip(filtered)
			break
		}
	}
	v.resetIdleTimerLocked()
	return nil
}

type matchedAttachment struct {
	raw  bwapi.AttachmentAPI
	meta *bitwardenv1.Attachment
}

func (v *Vault) resolveAttachment(itemQuery, attQuery *string) (bwapi.CipherResponse, matchedAttachment, error) {
	q := strings.TrimSpace(*attQuery)
	if q == "" {
		return bwapi.CipherResponse{}, matchedAttachment{}, ErrItemNotFound
	}
	existing, err := v.findCipher(*itemQuery)
	if err != nil {
		return bwapi.CipherResponse{}, matchedAttachment{}, err
	}
	atts, err := v.WithSymKey(existing.OrganizationID, func(baseKey *bwcrypto.SymKey) ([]*bitwardenv1.Attachment, error) {
		effKey, cleanup, kerr := resolveCipherKey(&existing, baseKey)
		if kerr != nil {
			return nil, fmt.Errorf("vault: decrypt per-cipher key: %w", kerr)
		}
		defer cleanup()
		return decryptAttachments(existing.Attachments, effKey)
	})
	if err != nil {
		return bwapi.CipherResponse{}, matchedAttachment{}, err
	}

	for i := range existing.Attachments {
		if existing.Attachments[i].ID == q {
			return existing, matchedAttachment{raw: existing.Attachments[i], meta: atts[i]}, nil
		}
	}
	var exact, ci []matchedAttachment
	for i := range existing.Attachments {
		m := matchedAttachment{raw: existing.Attachments[i], meta: atts[i]}
		if m.meta.FileName == q {
			exact = append(exact, m)
		} else if strings.EqualFold(m.meta.FileName, q) {
			ci = append(ci, m)
		}
	}
	switch {
	case len(exact) == 1:
		return existing, exact[0], nil
	case len(exact) > 1:
		return bwapi.CipherResponse{}, matchedAttachment{}, fmt.Errorf("%w: %d attachments named %q (specify ID)", ErrAmbiguousItem, len(exact), q)
	case len(ci) == 1:
		return existing, ci[0], nil
	case len(ci) > 1:
		return bwapi.CipherResponse{}, matchedAttachment{}, fmt.Errorf("%w: %d attachments match %q (specify ID)", ErrAmbiguousItem, len(ci), q)
	default:
		return bwapi.CipherResponse{}, matchedAttachment{}, fmt.Errorf("%w: attachment %q", ErrItemNotFound, q)
	}
}

func sanitizeUploadFilename(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("%w: filename is required", ErrInvalidInput)
	}
	// Normalize Windows backslashes as well before taking base name.
	normalized := strings.ReplaceAll(trimmed, `\`, "/")
	base := filepath.Base(normalized)
	if base == "" || base == "." || base == ".." || base == "/" || base == string(filepath.Separator) {
		return "", fmt.Errorf("%w: invalid filename %q", ErrInvalidInput, name)
	}
	return base, nil
}

func formatByteSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
