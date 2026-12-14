package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"connectrpc.com/connect/v2"
	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
	"github.com/smartcard-go/bitwarden/gen/bitwarden/v1/bitwardenv1connect"
	"github.com/smartcard-go/bitwarden/internal/bwapi"
	"github.com/smartcard-go/bitwarden/internal/vault"
)

type vaultHandler struct {
	bitwardenv1connect.UnimplementedVaultServiceHandler

	vault  *vault.Vault
	logger *slog.Logger
}

func (h *vaultHandler) Sync(ctx context.Context, req *bitwardenv1.SyncRequest) (*bitwardenv1.SyncResponse, error) {
	if err := h.vault.Sync(ctx, req.Force); err != nil {
		return nil, mapVaultError(err)
	}
	st := h.vault.Status(callerFromCtx(ctx))
	return &bitwardenv1.SyncResponse{
		ItemCount:   st.ItemCount,
		FolderCount: st.FolderCount,
		LastSync:    st.LastSync,
	}, nil
}

func (h *vaultHandler) ListItems(_ context.Context, req *bitwardenv1.ListItemsRequest) (*bitwardenv1.ListItemsResponse, error) {
	items, err := h.vault.ListItems(vault.ListItemsFilter{
		FolderQuery:     req.FolderId,
		OrgQuery:        req.OrganizationId,
		CollectionQuery: req.CollectionId,
		Type:            req.Type,
		FavoriteOnly:    req.FavoriteOnly,
		Search:          req.Search,
	})
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ListItemsResponse{Items: items}, nil
}

func (h *vaultHandler) GetItem(_ context.Context, req *bitwardenv1.GetItemRequest) (*bitwardenv1.GetItemResponse, error) {
	item, err := h.vault.GetItem(req.Query)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.GetItemResponse{Item: item}, nil
}

func (h *vaultHandler) GetItemField(_ context.Context, req *bitwardenv1.GetItemFieldRequest) (*bitwardenv1.GetItemFieldResponse, error) {
	res, err := h.vault.GetItemField(req.Query, req.Field)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.GetItemFieldResponse{
		Value:                res.Value,
		TotpPeriod:           res.TOTPPeriod,
		TotpRemainingSeconds: res.TOTPRemainingSeconds,
	}, nil
}

func (h *vaultHandler) ListFolders(_ context.Context, _ *bitwardenv1.ListFoldersRequest) (*bitwardenv1.ListFoldersResponse, error) {
	folders, err := h.vault.ListFolders()
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ListFoldersResponse{Folders: folders}, nil
}

func (h *vaultHandler) ListOrganizations(_ context.Context, _ *bitwardenv1.ListOrganizationsRequest) (*bitwardenv1.ListOrganizationsResponse, error) {
	orgs, err := h.vault.ListOrganizations()
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ListOrganizationsResponse{Organizations: orgs}, nil
}

func (h *vaultHandler) ListCollections(_ context.Context, req *bitwardenv1.ListCollectionsRequest) (*bitwardenv1.ListCollectionsResponse, error) {
	cols, err := h.vault.ListCollections(req.OrganizationId)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ListCollectionsResponse{Collections: cols}, nil
}

func (h *vaultHandler) CreateItem(ctx context.Context, req *bitwardenv1.CreateItemRequest) (*bitwardenv1.CreateItemResponse, error) {
	item, err := h.vault.CreateItem(ctx, req.Item)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.CreateItemResponse{Item: item}, nil
}

func (h *vaultHandler) EditItem(ctx context.Context, req *bitwardenv1.EditItemRequest) (*bitwardenv1.EditItemResponse, error) {
	item, err := h.vault.EditItem(ctx, req.Query, req.Item)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.EditItemResponse{Item: item}, nil
}

func (h *vaultHandler) ShareItem(ctx context.Context, req *bitwardenv1.ShareItemRequest) (*bitwardenv1.ShareItemResponse, error) {
	item, err := h.vault.ShareItem(ctx, req.Query, req.OrganizationId, req.CollectionIds)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ShareItemResponse{Item: item}, nil
}

func (h *vaultHandler) UpdateItemCollections(ctx context.Context, req *bitwardenv1.UpdateItemCollectionsRequest) (*bitwardenv1.UpdateItemCollectionsResponse, error) {
	item, err := h.vault.UpdateItemCollections(ctx, req.Query, req.CollectionIds)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.UpdateItemCollectionsResponse{Item: item}, nil
}

func (h *vaultHandler) DeleteItem(ctx context.Context, req *bitwardenv1.DeleteItemRequest) (*bitwardenv1.DeleteItemResponse, error) {
	if err := h.vault.DeleteItem(ctx, req.Query, req.Permanent); err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.DeleteItemResponse{}, nil
}

func (h *vaultHandler) CreateFolder(ctx context.Context, req *bitwardenv1.CreateFolderRequest) (*bitwardenv1.CreateFolderResponse, error) {
	folder, err := h.vault.CreateFolder(ctx, req.Name)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.CreateFolderResponse{Folder: folder}, nil
}

func (h *vaultHandler) EditFolder(ctx context.Context, req *bitwardenv1.EditFolderRequest) (*bitwardenv1.EditFolderResponse, error) {
	folder, err := h.vault.EditFolder(ctx, req.Query, req.Name)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.EditFolderResponse{Folder: folder}, nil
}

func (h *vaultHandler) DeleteFolder(ctx context.Context, req *bitwardenv1.DeleteFolderRequest) (*bitwardenv1.DeleteFolderResponse, error) {
	if err := h.vault.DeleteFolder(ctx, req.Query); err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.DeleteFolderResponse{}, nil
}

func (h *vaultHandler) ListTrash(_ context.Context, req *bitwardenv1.ListTrashRequest) (*bitwardenv1.ListTrashResponse, error) {
	items, err := h.vault.ListTrash(req.OrganizationId)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ListTrashResponse{Items: items}, nil
}

func (h *vaultHandler) RestoreItem(ctx context.Context, req *bitwardenv1.RestoreItemRequest) (*bitwardenv1.RestoreItemResponse, error) {
	item, err := h.vault.RestoreItem(ctx, req.Query)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.RestoreItemResponse{Item: item}, nil
}

func (h *vaultHandler) PurgeItem(ctx context.Context, req *bitwardenv1.PurgeItemRequest) (*bitwardenv1.PurgeItemResponse, error) {
	if err := h.vault.PurgeItem(ctx, req.Query); err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.PurgeItemResponse{}, nil
}

func (h *vaultHandler) EmptyTrash(ctx context.Context, req *bitwardenv1.EmptyTrashRequest) (*bitwardenv1.EmptyTrashResponse, error) {
	count, err := h.vault.EmptyTrash(ctx, req.OrganizationId)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.EmptyTrashResponse{DeletedCount: count}, nil
}

const serverFileChunkSize = 256 << 10

func (h *vaultHandler) ListAttachments(_ context.Context, req *bitwardenv1.ListAttachmentsRequest) (*bitwardenv1.ListAttachmentsResponse, error) {
	atts, err := h.vault.ListAttachments(req.ItemQuery)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.ListAttachmentsResponse{Attachments: atts}, nil
}

func (h *vaultHandler) UploadAttachment(ctx context.Context, stream bitwardenv1connect.VaultServiceUploadAttachmentServerStream) (*bitwardenv1.UploadAttachmentResponse, error) {
	itemQuery, fileName, plain, err := readUploadAttachmentStream(stream, h.vault.MaxFileSizeBytes())
	if err != nil {
		return nil, mapVaultError(err)
	}
	defer memsec.WipeBytes(plain)

	att, err := h.vault.UploadAttachment(ctx, itemQuery, fileName, plain)
	if err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.UploadAttachmentResponse{Attachment: att}, nil
}

func readUploadAttachmentStream(
	stream bitwardenv1connect.VaultServiceUploadAttachmentServerStream,
	maxBytes int64,
) (itemQuery, fileName string, plain []byte, err error) {
	var (
		hasMeta bool
		chunks  [][]byte
		total   int64
	)
	defer func() {
		for _, c := range chunks {
			memsec.WipeBytes(c)
		}
	}()

	for {
		req, rerr := stream.Receive()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", "", nil, rerr
		}
		switch p := req.Payload.(type) {
		case *bitwardenv1.UploadAttachmentRequest_Metadata:
			if hasMeta || p.Metadata == nil {
				return "", "", nil, connect.NewError(connect.CodeInvalidArgument, "invalid or duplicate upload metadata")
			}
			hasMeta = true
			itemQuery = p.Metadata.ItemQuery
			fileName = p.Metadata.FileName
		case *bitwardenv1.UploadAttachmentRequest_Chunk:
			if !hasMeta {
				return "", "", nil, connect.NewError(connect.CodeInvalidArgument, "upload metadata must precede data chunks")
			}
			chunkLen := int64(len(p.Chunk))
			if total+chunkLen > maxBytes {
				return "", "", nil, connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf("attachment exceeds server limit (%d bytes)", maxBytes))
			}
			if chunkLen > 0 {
				chunks = append(chunks, p.Chunk)
				total += chunkLen
			}
		default:
			return "", "", nil, connect.NewError(connect.CodeInvalidArgument, "missing upload stream payload")
		}
	}
	if !hasMeta {
		return "", "", nil, connect.NewError(connect.CodeInvalidArgument, "missing upload metadata frame")
	}

	plain = make([]byte, total)
	off := 0
	for _, c := range chunks {
		off += copy(plain[off:], c)
	}
	return itemQuery, fileName, plain, nil
}

func (h *vaultHandler) DownloadAttachment(
	ctx context.Context,
	req *bitwardenv1.DownloadAttachmentRequest,
	stream bitwardenv1connect.VaultServiceDownloadAttachmentServerStream,
) error {
	att, plain, err := h.vault.DownloadAttachment(ctx, req.ItemQuery, req.AttachmentQuery)
	if err != nil {
		return mapVaultError(err)
	}
	defer memsec.WipeBytes(plain)

	if err := stream.Send(&bitwardenv1.DownloadAttachmentResponse{
		Payload: &bitwardenv1.DownloadAttachmentResponse_Metadata{Metadata: att},
	}); err != nil {
		return err
	}
	for off := 0; off < len(plain); off += serverFileChunkSize {
		end := min(off+serverFileChunkSize, len(plain))
		if err := stream.Send(&bitwardenv1.DownloadAttachmentResponse{
			Payload: &bitwardenv1.DownloadAttachmentResponse_Chunk{Chunk: plain[off:end]},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (h *vaultHandler) DeleteAttachment(ctx context.Context, req *bitwardenv1.DeleteAttachmentRequest) (*bitwardenv1.DeleteAttachmentResponse, error) {
	if err := h.vault.DeleteAttachment(ctx, req.ItemQuery, req.AttachmentQuery); err != nil {
		return nil, mapVaultError(err)
	}
	return &bitwardenv1.DeleteAttachmentResponse{}, nil
}

func mapVaultError(err error) error {
	if err == nil {
		return nil
	}
	if cerr, ok := errors.AsType[*connect.Error](err); ok {
		return cerr
	}
	switch {
	case errors.Is(err, vault.ErrLoggedOut), errors.Is(err, vault.ErrMaxUnlockAttempts):
		return connect.NewError(connect.CodeUnauthenticated, err.Error())
	case errors.Is(err, vault.ErrUnlockRateLimited):
		return connect.NewError(connect.CodeResourceExhausted, err.Error())
	case errors.Is(err, vault.ErrLocked), errors.Is(err, vault.ErrNoPRFUnlock), errors.Is(err, vault.ErrNoPasswordUnlock):
		return connect.NewError(connect.CodeFailedPrecondition, err.Error())
	case errors.Is(err, vault.ErrItemNotFound), errors.Is(err, vault.ErrFieldNotFound), errors.Is(err, vault.ErrNoTOTP):
		return connect.NewError(connect.CodeNotFound, err.Error())
	case errors.Is(err, vault.ErrAmbiguousItem), errors.Is(err, vault.ErrInvalidInput):
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	if apiErr, ok := errors.AsType[*bwapi.APIError](err); ok {
		if apiErr.StatusCode == http.StatusUnauthorized {
			return connect.NewError(connect.CodeUnauthenticated, apiErr.Error())
		}
		return connect.NewError(connect.CodeUnavailable, apiErr.Error())
	}
	return mapAuthError(err)
}
