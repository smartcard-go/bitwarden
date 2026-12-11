package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

type syncJSON struct {
	ItemCount   int32  `json:"item_count"`
	FolderCount int32  `json:"folder_count"`
	LastSync    string `json:"last_sync,omitempty"`
}

func (a *App) syncCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "synchronize encrypted vault data from Bitwarden",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, vc := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := vc.Sync(ctx, &bitwardenv1.SyncRequest{Force: force})
			if err != nil {
				return err
			}
			if a.Config.JSON {
				out := syncJSON{
					ItemCount:   resp.ItemCount,
					FolderCount: resp.FolderCount,
				}
				if resp.LastSync != nil {
					out.LastSync = resp.LastSync.AsTime().UTC().Format(time.RFC3339)
				}
				return a.WriteJSON(out)
			}
			s := sheet.New(a.Out)
			s.Row("Items", strconv.Itoa(int(resp.ItemCount)))
			s.Row("Folders", strconv.Itoa(int(resp.FolderCount)))
			if resp.LastSync != nil {
				s.Row("Last sync", resp.LastSync.AsTime().Local().Format(time.RFC3339))
			}
			return s.Flush()
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "force full vault refresh")
	return cmd
}

type itemSummaryJSON struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	FolderID       string   `json:"folder_id,omitempty"`
	Username       string   `json:"username,omitempty"`
	URIs           []string `json:"uris,omitempty"`
	Favorite       bool     `json:"favorite,omitempty"`
	HasTOTP        bool     `json:"has_totp,omitempty"`
	OrganizationID string   `json:"organization_id,omitempty"`
	RevisionDate   string   `json:"revision_date,omitempty"`
}

type itemDetailJSON struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	FolderID       string            `json:"folder_id,omitempty"`
	OrganizationID string            `json:"organization_id,omitempty"`
	Favorite       bool              `json:"favorite,omitempty"`
	Notes          string            `json:"notes,omitempty"`
	Login          *loginDetailJSON  `json:"login,omitempty"`
	Card           *cardDetailJSON   `json:"card,omitempty"`
	Fields         []customFieldJSON `json:"fields,omitempty"`
	RevisionDate   string            `json:"revision_date,omitempty"`
}

type loginDetailJSON struct {
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	TOTP     string   `json:"totp,omitempty"`
	URIs     []string `json:"uris,omitempty"`
}

type cardDetailJSON struct {
	CardholderName string `json:"cardholder_name,omitempty"`
	Brand          string `json:"brand,omitempty"`
	Number         string `json:"number,omitempty"`
	ExpMonth       string `json:"exp_month,omitempty"`
	ExpYear        string `json:"exp_year,omitempty"`
	Code           string `json:"code,omitempty"`
}

type customFieldJSON struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int32  `json:"type"`
}

type totpJSON struct {
	Code             string `json:"code"`
	Period           int32  `json:"period"`
	RemainingSeconds int32  `json:"remaining_seconds"`
}

func (a *App) itemCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "item",
		Short: "list, search, and read decrypted vault items",
	}
	cmd.AddCommand(
		a.itemListCmd(),
		a.itemSearchCmd(),
		a.itemGetCmd(),
		a.itemFieldShortcutCmd("password", "print only the password for an item"),
		a.itemFieldShortcutCmd("username", "print only the username for an item"),
		a.itemTOTPCmd(),
	)
	return cmd
}

func (a *App) itemListCmd() *cobra.Command {
	var (
		folder   string
		typ      string
		favorite bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "list vault items",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ct, err := parseCipherType(typ)
			if err != nil {
				return err
			}
			return a.runListItems(cmd, &bitwardenv1.ListItemsRequest{
				FolderId:     folder,
				Type:         ct,
				FavoriteOnly: favorite,
			})
		},
	}
	cmd.Flags().StringVar(&folder, "folder", "", "filter by folder ID or name")
	cmd.Flags().StringVar(&typ, "type", "", "filter by type: login, note, card, identity")
	cmd.Flags().BoolVar(&favorite, "favorite", false, "only show favorite items")
	return cmd
}

func (a *App) itemSearchCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "search QUERY",
		Short: "search vault items by name, username, or URI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runListItems(cmd, &bitwardenv1.ListItemsRequest{
				Search: args[0],
			})
		},
	}
}

func (a *App) runListItems(cmd *cobra.Command, req *bitwardenv1.ListItemsRequest) error {
	_, vc := a.clients()
	ctx, cancel := a.rpcContext(cmd.Context())
	defer cancel()

	resp, err := vc.ListItems(ctx, req)
	if err != nil {
		return err
	}
	if a.Config.JSON {
		out := make([]itemSummaryJSON, 0, len(resp.Items))
		for _, it := range resp.Items {
			out = append(out, itemSummaryJSON{
				ID:             it.Id,
				Name:           it.Name,
				Type:           formatCipherType(it.Type),
				FolderID:       it.FolderId,
				Username:       it.Username,
				URIs:           it.Uris,
				Favorite:       it.Favorite,
				HasTOTP:        it.HasTotp,
				OrganizationID: it.OrganizationId,
				RevisionDate:   it.RevisionDate,
			})
		}
		return a.WriteJSON(out)
	}
	if len(resp.Items) == 0 {
		_, err := fmt.Fprintln(a.Out, "No items found.")
		return err
	}
	s := sheet.New(a.Out)
	s.Header("Name", "Type", "Username", "ID")
	for _, it := range resp.Items {
		s.Row(it.Name, formatCipherType(it.Type), it.Username, it.Id)
	}
	return s.Flush()
}

func (a *App) itemGetCmd() *cobra.Command {
	var (
		field        string
		raw          bool
		showPassword bool
	)
	cmd := &cobra.Command{
		Use:   "get ID_OR_NAME",
		Short: "decrypt and display one vault item (or a specific field)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, vc := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			if field != "" {
				resp, err := vc.GetItemField(ctx, &bitwardenv1.GetItemFieldRequest{
					Query: args[0],
					Field: field,
				})
				if err != nil {
					return err
				}
				if a.Config.JSON {
					return a.WriteJSON(map[string]string{"field": field, "value": resp.Value})
				}
				if raw {
					return a.printRaw(resp.Value)
				}
				_, err = fmt.Fprintln(a.Out, resp.Value)
				return err
			}

			resp, err := vc.GetItem(ctx, &bitwardenv1.GetItemRequest{Query: args[0]})
			if err != nil {
				return err
			}
			it := resp.Item
			if a.Config.JSON {
				out := itemDetailJSON{
					ID:             it.Id,
					Name:           it.Name,
					Type:           formatCipherType(it.Type),
					FolderID:       it.FolderId,
					OrganizationID: it.OrganizationId,
					Favorite:       it.Favorite,
					Notes:          it.Notes,
					RevisionDate:   it.RevisionDate,
				}
				if it.Login != nil {
					uris := make([]string, 0, len(it.Login.Uris))
					for _, u := range it.Login.Uris {
						uris = append(uris, u.Uri)
					}
					out.Login = &loginDetailJSON{
						Username: it.Login.Username,
						Password: it.Login.Password,
						TOTP:     it.Login.Totp,
						URIs:     uris,
					}
				}
				if it.Card != nil {
					out.Card = &cardDetailJSON{
						CardholderName: it.Card.CardholderName,
						Brand:          it.Card.Brand,
						Number:         it.Card.Number,
						ExpMonth:       it.Card.ExpMonth,
						ExpYear:        it.Card.ExpYear,
						Code:           it.Card.Code,
					}
				}
				for _, f := range it.Fields {
					out.Fields = append(out.Fields, customFieldJSON{Name: f.Name, Value: f.Value, Type: f.Type})
				}
				return a.WriteJSON(out)
			}

			s := sheet.New(a.Out)
			s.Row("ID", it.Id)
			s.Row("Name", it.Name)
			s.Row("Type", formatCipherType(it.Type))
			if it.FolderId != "" {
				s.Row("Folder", it.FolderId)
			}
			if it.Login != nil {
				s.Section("Login")
				if it.Login.Username != "" {
					s.Row("Username", it.Login.Username)
				}
				if it.Login.Password != "" {
					pw := "••••••••"
					if showPassword {
						pw = it.Login.Password
					}
					s.Row("Password", pw)
				}
				if it.Login.Totp != "" {
					s.Row("TOTP", "configured")
				}
				for _, u := range it.Login.Uris {
					s.Row("URI", u.Uri)
				}
			}
			if it.Card != nil {
				s.Section("Card")
				if it.Card.CardholderName != "" {
					s.Row("Cardholder", it.Card.CardholderName)
				}
				if it.Card.Brand != "" {
					s.Row("Brand", it.Card.Brand)
				}
				if it.Card.Number != "" {
					num := it.Card.Number
					if !showPassword && len(num) > 4 {
						num = "•••• " + num[len(num)-4:]
					}
					s.Row("Number", num)
				}
				if it.Card.ExpMonth != "" || it.Card.ExpYear != "" {
					s.Row("Expires", it.Card.ExpMonth+"/"+it.Card.ExpYear)
				}
			}
			if it.Notes != "" {
				s.Section("Notes")
				s.Row("Notes", it.Notes)
			}
			if len(it.Fields) > 0 {
				s.Section("Custom Fields")
				for _, f := range it.Fields {
					val := f.Value
					if f.Type == 1 && !showPassword {
						val = "••••••••"
					}
					s.Row(f.Name, val)
				}
			}
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&field, "field", "", "extract a single field (password, username, totp, notes, uri, or custom name)")
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare field value without trailing newline when piped")
	cmd.Flags().BoolVar(&showPassword, "show-password", false, "reveal masked secrets in table output")
	return cmd
}

func (a *App) itemFieldShortcutCmd(field, short string) *cobra.Command {
	var raw bool
	cmd := &cobra.Command{
		Use:   field + " ID_OR_NAME",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, vc := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := vc.GetItemField(ctx, &bitwardenv1.GetItemFieldRequest{
				Query: args[0],
				Field: field,
			})
			if err != nil {
				return err
			}
			if a.Config.JSON {
				return a.WriteJSON(map[string]string{field: resp.Value})
			}
			if raw {
				return a.printRaw(resp.Value)
			}
			_, err = fmt.Fprintln(a.Out, resp.Value)
			return err
		},
	}
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare value without trailing newline when piped")
	return cmd
}

func (a *App) itemTOTPCmd() *cobra.Command {
	var raw bool
	cmd := &cobra.Command{
		Use:   "totp ID_OR_NAME",
		Short: "generate the current TOTP code for an item",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, vc := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := vc.GetItemField(ctx, &bitwardenv1.GetItemFieldRequest{
				Query: args[0],
				Field: "totp",
			})
			if err != nil {
				return err
			}
			if a.Config.JSON {
				return a.WriteJSON(totpJSON{
					Code:             resp.Value,
					Period:           resp.TotpPeriod,
					RemainingSeconds: resp.TotpRemainingSeconds,
				})
			}
			if raw {
				return a.printRaw(resp.Value)
			}
			_, err = fmt.Fprintf(a.Out, "%s (%ds remaining)\n", resp.Value, resp.TotpRemainingSeconds)
			return err
		},
	}
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare TOTP code without TTL or trailing newline when piped")
	return cmd
}

type folderJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (a *App) folderCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "folder",
		Short: "inspect vault folders",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "list decrypted vault folders",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, vc := a.clients()
			ctx, cancel := a.rpcContext(cmd.Context())
			defer cancel()

			resp, err := vc.ListFolders(ctx, &bitwardenv1.ListFoldersRequest{})
			if err != nil {
				return err
			}
			if a.Config.JSON {
				out := make([]folderJSON, 0, len(resp.Folders))
				for _, f := range resp.Folders {
					out = append(out, folderJSON{ID: f.Id, Name: f.Name})
				}
				return a.WriteJSON(out)
			}
			if len(resp.Folders) == 0 {
				_, err := fmt.Fprintln(a.Out, "No folders found.")
				return err
			}
			s := sheet.New(a.Out)
			s.Header("Name", "ID")
			for _, f := range resp.Folders {
				s.Row(f.Name, f.Id)
			}
			return s.Flush()
		},
	})
	return cmd
}

func parseCipherType(s string) (bitwardenv1.CipherType, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, nil
	case "login":
		return bitwardenv1.CipherType_CIPHER_TYPE_LOGIN, nil
	case "note", "securenote", "secure-note":
		return bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE, nil
	case "card":
		return bitwardenv1.CipherType_CIPHER_TYPE_CARD, nil
	case "identity":
		return bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY, nil
	default:
		return bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, clierr.Usage("unknown item type %q (want login, note, card, or identity)", s)
	}
}

func formatCipherType(t bitwardenv1.CipherType) string {
	switch t {
	case bitwardenv1.CipherType_CIPHER_TYPE_LOGIN:
		return "login"
	case bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE:
		return "note"
	case bitwardenv1.CipherType_CIPHER_TYPE_CARD:
		return "card"
	case bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY:
		return "identity"
	default:
		return "unknown"
	}
}
