package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

type trashItemJSON struct {
	ID               string   `json:"id" yaml:"id"`
	Name             string   `json:"name" yaml:"name"`
	Type             string   `json:"type" yaml:"type"`
	FolderID         string   `json:"folder_id,omitempty" yaml:"folder_id,omitempty"`
	FolderName       string   `json:"folder_name,omitempty" yaml:"folder_name,omitempty"`
	Username         string   `json:"username,omitempty" yaml:"username,omitempty"`
	OrganizationID   string   `json:"organization_id,omitempty" yaml:"organization_id,omitempty"`
	OrganizationName string   `json:"organization_name,omitempty" yaml:"organization_name,omitempty"`
	DeletedDate      string   `json:"deleted_date,omitempty" yaml:"deleted_date,omitempty"`
	URIs             []string `json:"uris,omitempty" yaml:"uris,omitempty"`
}

type trashEmptyJSON struct {
	DeletedCount   int32  `json:"deleted_count" yaml:"deleted_count"`
	OrganizationID string `json:"organization_id,omitempty" yaml:"organization_id,omitempty"`
}

func (a *App) trashCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "trash",
		Short: "list, restore, or permanently delete items in the Bitwarden trash",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		a.trashListCmd(),
		a.trashRestoreCmd(),
		a.trashDeleteCmd(),
		a.trashEmptyCmd(),
	)
	return cmd
}

func (a *App) trashListCmd() *cobra.Command {
	var org string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "list items currently in the Bitwarden trash",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runTrashList(cmd.Context(), org)
		},
	}
	cmd.Flags().StringVar(&org, "org", "", "filter by organization ID or name")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) runTrashList(ctx context.Context, org string) error {
	resp, err := withAutoUnlock(ctx, a, func(rpcCtx context.Context) (*bitwardenv1.ListTrashResponse, error) {
		_, vc := a.clients()
		return vc.ListTrash(rpcCtx, &bitwardenv1.ListTrashRequest{OrganizationId: strings.TrimSpace(org)})
	})
	if err != nil {
		return err
	}
	if a.isStructuredOutput() {
		out := make([]trashItemJSON, 0, len(resp.Items))
		for _, it := range resp.Items {
			out = append(out, trashItemJSON{
				ID:               it.Id,
				Name:             it.Name,
				Type:             formatCipherType(it.Type),
				FolderID:         it.FolderId,
				FolderName:       it.FolderName,
				Username:         it.Username,
				OrganizationID:   it.OrganizationId,
				OrganizationName: it.OrganizationName,
				DeletedDate:      it.DeletedDate,
				URIs:             it.Uris,
			})
		}
		return a.WriteOutput(out)
	}
	if len(resp.Items) == 0 {
		_, err := fmt.Fprintln(a.Out, "Trash is empty.")
		return err
	}
	s := sheet.New(a.Out)
	s.Header("Name", "Type", "Organization", "Deleted", "ID")
	for _, it := range resp.Items {
		orgCol := it.OrganizationName
		if orgCol == "" {
			orgCol = it.OrganizationId
		}
		s.Row(it.Name, formatCipherType(it.Type), orgCol, it.DeletedDate, it.Id)
	}
	return s.Flush()
}

func (a *App) trashRestoreCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restore ID_OR_NAME",
		Short: "restore an item from the Bitwarden trash back into your vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.RestoreItemResponse, error) {
				_, vc := a.clients()
				return vc.RestoreItem(ctx, &bitwardenv1.RestoreItemRequest{Query: args[0]})
			})
			if err != nil {
				return err
			}
			return a.renderItemDetail(resp.Item, false)
		},
	}
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) trashDeleteCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "delete ID_OR_NAME",
		Short: "permanently delete an item from the Bitwarden trash",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.Prompter.Confirm(force, fmt.Sprintf("Permanently delete trashed item %q? This cannot be undone.", args[0])); err != nil {
				return err
			}
			_, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.PurgeItemResponse, error) {
				_, vc := a.clients()
				return vc.PurgeItem(ctx, &bitwardenv1.PurgeItemRequest{Query: args[0]})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(deleteResultJSON{Deleted: args[0], Permanent: true})
			}
			_, err = fmt.Fprintf(a.Out, "Permanently deleted %q from trash.\n", args[0])
			return err
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "y", false, "skip confirmation prompt")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) trashEmptyCmd() *cobra.Command {
	var (
		org   string
		force bool
	)
	cmd := &cobra.Command{
		Use:   "empty",
		Short: "permanently delete all items in trash (personal trash unless --org is set)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			trimmedOrg := strings.TrimSpace(org)
			prompt := "Permanently empty personal trash? All personal trashed items will be deleted forever."
			if trimmedOrg != "" {
				prompt = fmt.Sprintf("Permanently empty trash for organization %q? This cannot be undone.", trimmedOrg)
			}
			if err := a.Prompter.Confirm(force, prompt); err != nil {
				return err
			}
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.EmptyTrashResponse, error) {
				_, vc := a.clients()
				return vc.EmptyTrash(ctx, &bitwardenv1.EmptyTrashRequest{OrganizationId: trimmedOrg})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(trashEmptyJSON{
					DeletedCount:   resp.DeletedCount,
					OrganizationID: trimmedOrg,
				})
			}
			_, err = fmt.Fprintf(a.Out, "Permanently deleted %d item(s) from trash.\n", resp.DeletedCount)
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&org, "org", "", "empty trash for the specified organization ID or name")
	f.BoolVarP(&force, "force", "y", false, "skip confirmation prompt")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}
