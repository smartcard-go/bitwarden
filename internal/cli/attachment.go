package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/daemonkit/memsec"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

const cliAttachmentChunkSize = 256 << 10

type attachmentJSON struct {
	ID       string `json:"id" yaml:"id"`
	FileName string `json:"file_name" yaml:"file_name"`
	Size     int64  `json:"size" yaml:"size"`
	SizeName string `json:"size_name,omitempty" yaml:"size_name,omitempty"`
}

type attachmentDownloadJSON struct {
	ID       string `json:"id" yaml:"id"`
	FileName string `json:"file_name" yaml:"file_name"`
	Size     int64  `json:"size" yaml:"size"`
	Path     string `json:"path" yaml:"path"`
}

func (a *App) attachmentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "attachment",
		Short: "list, upload, download, and delete encrypted item file attachments",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		a.attachmentListCmd(),
		a.attachmentUploadCmd(),
		a.attachmentDownloadCmd(),
		a.attachmentDeleteCmd(),
	)
	return cmd
}

func (a *App) attachmentListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list ITEM",
		Short: "list encrypted file attachments on a vault item",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.ListAttachmentsResponse, error) {
				_, vc := a.clients()
				return vc.ListAttachments(ctx, &bitwardenv1.ListAttachmentsRequest{ItemQuery: args[0]})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				out := make([]attachmentJSON, 0, len(resp.Attachments))
				for _, att := range resp.Attachments {
					out = append(out, attachmentJSON{
						ID:       att.Id,
						FileName: att.FileName,
						Size:     att.Size,
						SizeName: att.SizeName,
					})
				}
				return a.WriteOutput(out)
			}
			if len(resp.Attachments) == 0 {
				_, err := fmt.Fprintln(a.Out, "No attachments found.")
				return err
			}
			s := sheet.New(a.Out)
			s.Header("Name", "Size", "ID")
			for _, att := range resp.Attachments {
				s.Row(att.FileName, formatAttSize(att), att.Id)
			}
			return s.Flush()
		},
	}
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) attachmentUploadCmd() *cobra.Command {
	var nameOverride string
	cmd := &cobra.Command{
		Use:   "upload ITEM FILE",
		Short: "encrypt and upload a file attachment to a vault item",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			filePath := args[1]
			fileName := strings.TrimSpace(nameOverride)
			if fileName == "" {
				fileName = filepath.Base(filePath)
			}
			info, err := os.Stat(filePath)
			if err != nil {
				return clierr.Explain("cannot inspect file "+filePath, err)
			}
			if info.IsDir() {
				return clierr.Usage("cannot upload directory %s", filePath)
			}

			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.UploadAttachmentResponse, error) {
				return a.streamUploadAttachment(ctx, args[0], fileName, filePath)
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(attachmentJSON{
					ID:       resp.Attachment.Id,
					FileName: resp.Attachment.FileName,
					Size:     resp.Attachment.Size,
					SizeName: resp.Attachment.SizeName,
				})
			}
			s := sheet.New(a.Out)
			s.Row("ID", resp.Attachment.Id)
			s.Row("File", resp.Attachment.FileName)
			s.Row("Size", formatAttSize(resp.Attachment))
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&nameOverride, "name", "", "override the attachment filename stored on the item")
	_ = cmd.RegisterFlagCompletionFunc("name", cobrax.CompleteStatic())
	return cmd
}

func (a *App) streamUploadAttachment(ctx context.Context, itemQuery, fileName, filePath string) (*bitwardenv1.UploadAttachmentResponse, error) {
	f, err := os.Open(filePath) //nolint:gosec // User explicitly passed local attachment path via CLI argument.
	if err != nil {
		return nil, clierr.Explain("cannot open file "+filePath, err)
	}
	defer func() { _ = f.Close() }()

	_, vc := a.clients()
	stream, err := vc.UploadAttachment(ctx)
	if err != nil {
		return nil, err
	}
	if serr := stream.Send(&bitwardenv1.UploadAttachmentRequest{
		Payload: &bitwardenv1.UploadAttachmentRequest_Metadata{
			Metadata: &bitwardenv1.UploadAttachmentMetadata{
				ItemQuery: itemQuery,
				FileName:  fileName,
			},
		},
	}); serr != nil {
		return nil, serr
	}

	buf := make([]byte, cliAttachmentChunkSize)
	defer memsec.WipeBytes(buf)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if serr := stream.Send(&bitwardenv1.UploadAttachmentRequest{
				Payload: &bitwardenv1.UploadAttachmentRequest_Chunk{
					Chunk: buf[:n],
				},
			}); serr != nil {
				return nil, serr
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, clierr.Explain("read attachment file", rerr)
		}
	}
	return stream.CloseAndReceive()
}

func (a *App) attachmentDownloadCmd() *cobra.Command {
	var (
		outPath string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "download ITEM ATTACHMENT",
		Short: "download and decrypt a file attachment from a vault item",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if outPath == "-" && a.isStructuredOutput() {
				return clierr.Usage("cannot combine --out - with structured -o output format")
			}
			res, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*attachmentDownloadJSON, error) {
				return a.streamDownloadAttachment(ctx, args[0], args[1], outPath, force)
			})
			if err != nil {
				return err
			}
			if outPath == "-" {
				return nil
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(res)
			}
			_, err = fmt.Fprintf(a.Out, "Downloaded %q (%d bytes) to %s.\n", res.FileName, res.Size, res.Path)
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&outPath, "out", "", "destination file path or '-' for stdout (defaults to attachment filename in cwd)")
	f.BoolVarP(&force, "force", "y", false, "overwrite existing destination file")
	return cmd
}

func (a *App) streamDownloadAttachment(ctx context.Context, itemQuery, attQuery, outPath string, force bool) (*attachmentDownloadJSON, error) {
	_, vc := a.clients()
	stream, err := vc.DownloadAttachment(ctx, &bitwardenv1.DownloadAttachmentRequest{
		ItemQuery:       itemQuery,
		AttachmentQuery: attQuery,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()

	var (
		meta     *bitwardenv1.Attachment
		dst      io.Writer
		dstFile  *os.File
		destPath string
		written  int64
	)
	cleanupPartial := func() {
		if dstFile != nil {
			_ = dstFile.Close()
			if !force {
				_ = os.Remove(destPath)
			}
		}
	}

	for {
		msg, rerr := stream.Receive()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			cleanupPartial()
			return nil, rerr
		}
		switch p := msg.Payload.(type) {
		case *bitwardenv1.DownloadAttachmentResponse_Metadata:
			meta = p.Metadata
			dst, dstFile, destPath, err = a.openDownloadTarget(meta.GetFileName(), outPath, force)
			if err != nil {
				return nil, err
			}
		case *bitwardenv1.DownloadAttachmentResponse_Chunk:
			if dst == nil {
				return nil, errors.New("attachment stream sent chunk before metadata")
			}
			n, werr := dst.Write(p.Chunk)
			written += int64(n)
			if werr != nil {
				cleanupPartial()
				return nil, clierr.Explain("write downloaded attachment", werr)
			}
		}
	}
	if meta == nil {
		cleanupPartial()
		return nil, errors.New("attachment download returned no metadata")
	}
	if dstFile != nil {
		if cerr := dstFile.Close(); cerr != nil {
			return nil, clierr.Explain("close downloaded file", cerr)
		}
	}
	return &attachmentDownloadJSON{
		ID:       meta.Id,
		FileName: meta.FileName,
		Size:     written,
		Path:     destPath,
	}, nil
}

func (a *App) openDownloadTarget(attName, outPath string, force bool) (dst io.Writer, file *os.File, destPath string, err error) {
	if outPath == "-" {
		return a.Out, nil, "-", nil
	}
	destPath = strings.TrimSpace(outPath)
	if destPath == "" {
		clean, serr := sanitizeCLIFilename(attName)
		if serr != nil {
			return nil, nil, "", serr
		}
		destPath = clean
	}
	flags := os.O_CREATE | os.O_WRONLY
	if force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(destPath, flags, 0o600) //nolint:gosec // User explicitly passed destination path or sanitized attachment filename via CLI flag.
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, nil, "", clierr.Usage("destination %q already exists (pass --force or -y to overwrite)", destPath)
		}
		return nil, nil, "", clierr.Explain("cannot create output file "+destPath, err)
	}
	return f, f, destPath, nil
}

func sanitizeCLIFilename(name string) (string, error) {
	normalized := strings.ReplaceAll(strings.TrimSpace(name), `\`, "/")
	base := filepath.Base(normalized)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", clierr.Usage("attachment filename %q is unsafe; pass --out PATH explicitly", name)
	}
	return base, nil
}

func (a *App) attachmentDeleteCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "delete ITEM ATTACHMENT",
		Short: "permanently delete an encrypted file attachment from a vault item",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.Prompter.Confirm(force, fmt.Sprintf("Permanently delete attachment %q from item %q?", args[1], args[0])); err != nil {
				return err
			}
			_, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.DeleteAttachmentResponse, error) {
				_, vc := a.clients()
				return vc.DeleteAttachment(ctx, &bitwardenv1.DeleteAttachmentRequest{
					ItemQuery:       args[0],
					AttachmentQuery: args[1],
				})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(deleteResultJSON{Deleted: args[1], Permanent: true})
			}
			_, err = fmt.Fprintf(a.Out, "Deleted attachment %q from %q.\n", args[1], args[0])
			return err
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "y", false, "skip confirmation prompt")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func formatAttSize(att *bitwardenv1.Attachment) string {
	if att.SizeName != "" {
		return att.SizeName
	}
	return strconv.FormatInt(att.Size, 10) + " B"
}
