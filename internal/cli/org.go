package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

type organizationJSON struct {
	ID      string `json:"id" yaml:"id"`
	Name    string `json:"name" yaml:"name"`
	Enabled bool   `json:"enabled" yaml:"enabled"`
	Status  int32  `json:"status" yaml:"status"`
}

type collectionJSON struct {
	ID               string `json:"id" yaml:"id"`
	OrganizationID   string `json:"organization_id" yaml:"organization_id"`
	OrganizationName string `json:"organization_name,omitempty" yaml:"organization_name,omitempty"`
	Name             string `json:"name" yaml:"name"`
	ReadOnly         bool   `json:"read_only,omitempty" yaml:"read_only,omitempty"`
	HidePasswords    bool   `json:"hide_passwords,omitempty" yaml:"hide_passwords,omitempty"`
	Manage           bool   `json:"manage,omitempty" yaml:"manage,omitempty"`
}

func (a *App) orgCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "org",
		Short: "inspect Bitwarden organizations for the active account",
		Args:  cobra.NoArgs,
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list organizations the active account belongs to",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runListOrganizations(cmd.Context())
		},
	}
	cmd.AddCommand(listCmd)
	return cmd
}

func (a *App) runListOrganizations(ctx context.Context) error {
	resp, err := withAutoUnlock(ctx, a, func(rpcCtx context.Context) (*bitwardenv1.ListOrganizationsResponse, error) {
		_, vc := a.clients()
		return vc.ListOrganizations(rpcCtx, &bitwardenv1.ListOrganizationsRequest{})
	})
	if err != nil {
		return err
	}
	if a.isStructuredOutput() {
		out := make([]organizationJSON, 0, len(resp.Organizations))
		for _, o := range resp.Organizations {
			out = append(out, organizationJSON{
				ID:      o.Id,
				Name:    o.Name,
				Enabled: o.Enabled,
				Status:  o.Status,
			})
		}
		return a.WriteOutput(out)
	}
	if len(resp.Organizations) == 0 {
		_, err := fmt.Fprintln(a.Out, "No organizations found.")
		return err
	}
	s := sheet.New(a.Out)
	s.Header("Name", "Enabled", "Status", "ID")
	for _, o := range resp.Organizations {
		s.Row(o.Name, strconv.FormatBool(o.Enabled), strconv.Itoa(int(o.Status)), o.Id)
	}
	return s.Flush()
}

func (a *App) collectionCmd() *cobra.Command {
	var orgQuery string
	cmd := &cobra.Command{
		Use:   "collection",
		Short: "inspect Bitwarden organization collections",
		Args:  cobra.NoArgs,
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list decrypted collections accessible to the active account",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runListCollections(cmd.Context(), orgQuery)
		},
	}
	listCmd.Flags().StringVar(&orgQuery, "org", "", "filter by organization ID or name")
	cmd.AddCommand(listCmd)
	return cmd
}

func (a *App) runListCollections(ctx context.Context, orgQuery string) error {
	resp, err := withAutoUnlock(ctx, a, func(rpcCtx context.Context) (*bitwardenv1.ListCollectionsResponse, error) {
		_, vc := a.clients()
		return vc.ListCollections(rpcCtx, &bitwardenv1.ListCollectionsRequest{
			OrganizationId: orgQuery,
		})
	})
	if err != nil {
		return err
	}
	if a.isStructuredOutput() {
		out := make([]collectionJSON, 0, len(resp.Collections))
		for _, c := range resp.Collections {
			out = append(out, collectionJSON{
				ID:               c.Id,
				OrganizationID:   c.OrganizationId,
				OrganizationName: c.OrganizationName,
				Name:             c.Name,
				ReadOnly:         c.ReadOnly,
				HidePasswords:    c.HidePasswords,
				Manage:           c.Manage,
			})
		}
		return a.WriteOutput(out)
	}
	if len(resp.Collections) == 0 {
		_, err := fmt.Fprintln(a.Out, "No collections found.")
		return err
	}
	s := sheet.New(a.Out)
	s.Header("Name", "Organization", "ReadOnly", "ID")
	for _, c := range resp.Collections {
		orgDisp := c.OrganizationName
		if orgDisp == "" {
			orgDisp = c.OrganizationId
		}
		s.Row(c.Name, orgDisp, strconv.FormatBool(c.ReadOnly), c.Id)
	}
	return s.Flush()
}
