package cli

import (
	"context"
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
	ItemCount   int32  `json:"item_count" yaml:"item_count"`
	FolderCount int32  `json:"folder_count" yaml:"folder_count"`
	LastSync    string `json:"last_sync,omitempty" yaml:"last_sync,omitempty"`
}

func (a *App) syncCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "synchronize encrypted vault data from Bitwarden",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.SyncResponse, error) {
				_, vc := a.clients()
				return vc.Sync(ctx, &bitwardenv1.SyncRequest{Force: force})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				out := syncJSON{
					ItemCount:   resp.ItemCount,
					FolderCount: resp.FolderCount,
				}
				if resp.LastSync != nil {
					out.LastSync = resp.LastSync.AsTime().UTC().Format(time.RFC3339)
				}
				return a.WriteOutput(out)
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
	ID             string   `json:"id" yaml:"id"`
	Name           string   `json:"name" yaml:"name"`
	Type           string   `json:"type" yaml:"type"`
	FolderID       string   `json:"folder_id,omitempty" yaml:"folder_id,omitempty"`
	FolderName     string   `json:"folder_name,omitempty" yaml:"folder_name,omitempty"`
	Username       string   `json:"username,omitempty" yaml:"username,omitempty"`
	URIs           []string `json:"uris,omitempty" yaml:"uris,omitempty"`
	Favorite       bool     `json:"favorite,omitempty" yaml:"favorite,omitempty"`
	HasTOTP        bool     `json:"has_totp,omitempty" yaml:"has_totp,omitempty"`
	OrganizationID string   `json:"organization_id,omitempty" yaml:"organization_id,omitempty"`
	RevisionDate   string   `json:"revision_date,omitempty" yaml:"revision_date,omitempty"`
}

type itemDetailJSON struct {
	ID             string              `json:"id" yaml:"id"`
	Name           string              `json:"name" yaml:"name"`
	Type           string              `json:"type" yaml:"type"`
	FolderID       string              `json:"folder_id,omitempty" yaml:"folder_id,omitempty"`
	FolderName     string              `json:"folder_name,omitempty" yaml:"folder_name,omitempty"`
	OrganizationID string              `json:"organization_id,omitempty" yaml:"organization_id,omitempty"`
	Favorite       bool                `json:"favorite,omitempty" yaml:"favorite,omitempty"`
	Notes          string              `json:"notes,omitempty" yaml:"notes,omitempty"`
	Login          *loginDetailJSON    `json:"login,omitempty" yaml:"login,omitempty"`
	Card           *cardDetailJSON     `json:"card,omitempty" yaml:"card,omitempty"`
	Identity       *identityDetailJSON `json:"identity,omitempty" yaml:"identity,omitempty"`
	SshKey         *sshKeyDetailJSON   `json:"ssh_key,omitempty" yaml:"ssh_key,omitempty"`
	Fields         []customFieldJSON   `json:"fields,omitempty" yaml:"fields,omitempty"`
	RevisionDate   string              `json:"revision_date,omitempty" yaml:"revision_date,omitempty"`
}

type loginDetailJSON struct {
	Username string   `json:"username,omitempty" yaml:"username,omitempty"`
	Password string   `json:"password,omitempty" yaml:"password,omitempty"`
	TOTP     string   `json:"totp,omitempty" yaml:"totp,omitempty"`
	URIs     []string `json:"uris,omitempty" yaml:"uris,omitempty"`
}

type cardDetailJSON struct {
	CardholderName string `json:"cardholder_name,omitempty" yaml:"cardholder_name,omitempty"`
	Brand          string `json:"brand,omitempty" yaml:"brand,omitempty"`
	Number         string `json:"number,omitempty" yaml:"number,omitempty"`
	ExpMonth       string `json:"exp_month,omitempty" yaml:"exp_month,omitempty"`
	ExpYear        string `json:"exp_year,omitempty" yaml:"exp_year,omitempty"`
	Code           string `json:"code,omitempty" yaml:"code,omitempty"`
}

type identityDetailJSON struct {
	Title          string `json:"title,omitempty" yaml:"title,omitempty"`
	FirstName      string `json:"first_name,omitempty" yaml:"first_name,omitempty"`
	MiddleName     string `json:"middle_name,omitempty" yaml:"middle_name,omitempty"`
	LastName       string `json:"last_name,omitempty" yaml:"last_name,omitempty"`
	Username       string `json:"username,omitempty" yaml:"username,omitempty"`
	Company        string `json:"company,omitempty" yaml:"company,omitempty"`
	Email          string `json:"email,omitempty" yaml:"email,omitempty"`
	Phone          string `json:"phone,omitempty" yaml:"phone,omitempty"`
	Address1       string `json:"address1,omitempty" yaml:"address1,omitempty"`
	Address2       string `json:"address2,omitempty" yaml:"address2,omitempty"`
	Address3       string `json:"address3,omitempty" yaml:"address3,omitempty"`
	City           string `json:"city,omitempty" yaml:"city,omitempty"`
	State          string `json:"state,omitempty" yaml:"state,omitempty"`
	PostalCode     string `json:"postal_code,omitempty" yaml:"postal_code,omitempty"`
	Country        string `json:"country,omitempty" yaml:"country,omitempty"`
	SSN            string `json:"ssn,omitempty" yaml:"ssn,omitempty"`
	PassportNumber string `json:"passport_number,omitempty" yaml:"passport_number,omitempty"`
	LicenseNumber  string `json:"license_number,omitempty" yaml:"license_number,omitempty"`
}

type sshKeyDetailJSON struct {
	PrivateKey     string `json:"private_key,omitempty" yaml:"private_key,omitempty"`
	PublicKey      string `json:"public_key,omitempty" yaml:"public_key,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty" yaml:"key_fingerprint,omitempty"`
}

type customFieldJSON struct {
	Name  string `json:"name" yaml:"name"`
	Value string `json:"value" yaml:"value"`
	Type  int32  `json:"type" yaml:"type"`
}

type fieldResultJSON struct {
	Field            string `json:"field" yaml:"field"`
	Value            string `json:"value" yaml:"value"`
	Period           int32  `json:"period,omitempty" yaml:"period,omitempty"`
	RemainingSeconds int32  `json:"remaining_seconds,omitempty" yaml:"remaining_seconds,omitempty"`
}

type totpJSON struct {
	Code             string `json:"code" yaml:"code"`
	Period           int32  `json:"period" yaml:"period"`
	RemainingSeconds int32  `json:"remaining_seconds" yaml:"remaining_seconds"`
}

func (a *App) itemCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "item",
		Aliases: []string{"i"},
		Short:   "list, search, create, edit, delete, and read decrypted vault items",
	}
	cmd.AddCommand(
		a.itemListCmd(),
		a.itemSearchCmd(),
		a.itemGetCmd(),
		a.itemCreateCmd(),
		a.itemEditCmd(),
		a.itemDeleteCmd(),
		a.itemFieldCmd(),
		a.itemFieldShortcutCmd("password", "print only the password for an item", "pw", "pass"),
		a.itemFieldShortcutCmd("username", "print only the username for an item", "user"),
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
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "list vault items",
		Args:    cobra.NoArgs,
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
	cmd.Flags().StringVar(&typ, "type", "", "filter by type: login, note, card, identity, ssh")
	cmd.Flags().BoolVar(&favorite, "favorite", false, "only show favorite items")
	return cmd
}

func (a *App) itemSearchCmd() *cobra.Command {
	var (
		folder   string
		typ      string
		favorite bool
	)
	cmd := &cobra.Command{
		Use:   "search QUERY",
		Short: "search vault items by name, username, or URI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ct, err := parseCipherType(typ)
			if err != nil {
				return err
			}
			return a.runListItems(cmd, &bitwardenv1.ListItemsRequest{
				Search:       args[0],
				FolderId:     folder,
				Type:         ct,
				FavoriteOnly: favorite,
			})
		},
	}
	cmd.Flags().StringVar(&folder, "folder", "", "filter by folder ID or name")
	cmd.Flags().StringVar(&typ, "type", "", "filter by type: login, note, card, identity, ssh")
	cmd.Flags().BoolVar(&favorite, "favorite", false, "only show favorite items")
	return cmd
}

func (a *App) runListItems(cmd *cobra.Command, req *bitwardenv1.ListItemsRequest) error {
	resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.ListItemsResponse, error) {
		_, vc := a.clients()
		return vc.ListItems(ctx, req)
	})
	if err != nil {
		return err
	}
	if a.isStructuredOutput() {
		out := make([]itemSummaryJSON, 0, len(resp.Items))
		for _, it := range resp.Items {
			out = append(out, itemSummaryJSON{
				ID:             it.Id,
				Name:           it.Name,
				Type:           formatCipherType(it.Type),
				FolderID:       it.FolderId,
				FolderName:     it.FolderName,
				Username:       it.Username,
				URIs:           it.Uris,
				Favorite:       it.Favorite,
				HasTOTP:        it.HasTotp,
				OrganizationID: it.OrganizationId,
				RevisionDate:   it.RevisionDate,
			})
		}
		return a.WriteOutput(out)
	}
	if len(resp.Items) == 0 {
		_, err := fmt.Fprintln(a.Out, "No items found.")
		return err
	}
	s := sheet.New(a.Out)
	s.Header("Name", "Type", "Username", "Folder", "ID")
	for _, it := range resp.Items {
		s.Row(it.Name, formatCipherType(it.Type), it.Username, it.FolderName, it.Id)
	}
	return s.Flush()
}

func (a *App) topLevelGetCmd() *cobra.Command {
	return a.buildGetCmd("get", "decrypt and display one vault item (shorthand for \"item get\")")
}

func (a *App) itemGetCmd() *cobra.Command {
	return a.buildGetCmd("get", "decrypt and display one vault item (or a specific field)")
}

func (a *App) buildGetCmd(use, short string) *cobra.Command {
	var (
		field        string
		raw          bool
		copyClip     bool
		showPassword bool
	)
	cmd := &cobra.Command{
		Use:     use + " ID_OR_NAME",
		Aliases: []string{"show"},
		Short:   short,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if field != "" {
				return a.runGetItemField(cmd, args[0], field, raw, copyClip)
			}
			if copyClip {
				return clierr.Usage("--copy requires --field (for example: -f password)")
			}

			resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.GetItemResponse, error) {
				_, vc := a.clients()
				return vc.GetItem(ctx, &bitwardenv1.GetItemRequest{Query: args[0]})
			})
			if err != nil {
				return err
			}
			return a.renderItemDetail(resp.Item, showPassword)
		},
	}
	cmd.Flags().StringVarP(&field, "field", "f", "", "extract a single field selector (password, username, totp, uri, card.number, identity.email, ssh.public_key, fields.<name>, ...)")
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare field value without trailing newline when piped")
	cmd.Flags().BoolVarP(&copyClip, "copy", "c", false, "copy extracted --field value to clipboard (auto-clears after --copy-ttl)")
	cmd.Flags().BoolVar(&showPassword, "show-password", false, "reveal masked secrets in table output")
	return cmd
}

func (a *App) renderItemDetail(it *bitwardenv1.ItemDetail, showPassword bool) error {
	if it == nil {
		return nil
	}
	if a.isStructuredOutput() {
		out := itemDetailJSON{
			ID:             it.Id,
			Name:           it.Name,
			Type:           formatCipherType(it.Type),
			FolderID:       it.FolderId,
			FolderName:     it.FolderName,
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
		if it.Identity != nil {
			out.Identity = &identityDetailJSON{
				Title:          it.Identity.Title,
				FirstName:      it.Identity.FirstName,
				MiddleName:     it.Identity.MiddleName,
				LastName:       it.Identity.LastName,
				Username:       it.Identity.Username,
				Company:        it.Identity.Company,
				Email:          it.Identity.Email,
				Phone:          it.Identity.Phone,
				Address1:       it.Identity.Address1,
				Address2:       it.Identity.Address2,
				Address3:       it.Identity.Address3,
				City:           it.Identity.City,
				State:          it.Identity.State,
				PostalCode:     it.Identity.PostalCode,
				Country:        it.Identity.Country,
				SSN:            it.Identity.Ssn,
				PassportNumber: it.Identity.PassportNumber,
				LicenseNumber:  it.Identity.LicenseNumber,
			}
		}
		if it.SshKey != nil {
			out.SshKey = &sshKeyDetailJSON{
				PrivateKey:     it.SshKey.PrivateKey,
				PublicKey:      it.SshKey.PublicKey,
				KeyFingerprint: it.SshKey.KeyFingerprint,
			}
		}
		for _, f := range it.Fields {
			out.Fields = append(out.Fields, customFieldJSON{Name: f.Name, Value: f.Value, Type: f.Type})
		}
		return a.WriteOutput(out)
	}

	s := sheet.New(a.Out)
	s.Row("ID", it.Id)
	s.Row("Name", it.Name)
	s.Row("Type", formatCipherType(it.Type))
	if it.FolderName != "" {
		s.Row("Folder", it.FolderName)
	} else if it.FolderId != "" {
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
	if it.Identity != nil {
		s.Section("Identity")
		maskVal := func(v string) string {
			if showPassword || v == "" {
				return v
			}
			return "••••••••"
		}
		idRows := []struct {
			label string
			val   string
		}{
			{"Title", it.Identity.Title},
			{"First name", it.Identity.FirstName},
			{"Middle name", it.Identity.MiddleName},
			{"Last name", it.Identity.LastName},
			{"Username", it.Identity.Username},
			{"Company", it.Identity.Company},
			{"Email", it.Identity.Email},
			{"Phone", it.Identity.Phone},
			{"Address 1", it.Identity.Address1},
			{"Address 2", it.Identity.Address2},
			{"Address 3", it.Identity.Address3},
			{"City", it.Identity.City},
			{"State", it.Identity.State},
			{"Postal code", it.Identity.PostalCode},
			{"Country", it.Identity.Country},
			{"SSN", maskVal(it.Identity.Ssn)},
			{"Passport number", maskVal(it.Identity.PassportNumber)},
			{"License number", maskVal(it.Identity.LicenseNumber)},
		}
		for _, r := range idRows {
			if r.val != "" {
				s.Row(r.label, r.val)
			}
		}
	}
	if it.SshKey != nil {
		s.Section("SSH Key")
		if it.SshKey.KeyFingerprint != "" {
			s.Row("Fingerprint", it.SshKey.KeyFingerprint)
		}
		if it.SshKey.PublicKey != "" {
			s.Row("Public key", it.SshKey.PublicKey)
		}
		if it.SshKey.PrivateKey != "" {
			pk := "••••••••"
			if showPassword {
				pk = it.SshKey.PrivateKey
			}
			s.Row("Private key", pk)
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
}

func (a *App) itemFieldCmd() *cobra.Command {
	var (
		raw      bool
		copyClip bool
	)
	cmd := &cobra.Command{
		Use:     "field ID_OR_NAME FIELD",
		Aliases: []string{"f"},
		Short:   "decrypt and print a single item field selector",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runGetItemField(cmd, args[0], args[1], raw, copyClip)
		},
	}
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare field value without trailing newline when piped")
	cmd.Flags().BoolVarP(&copyClip, "copy", "c", false, "copy field value to clipboard (auto-clears after --copy-ttl)")
	return cmd
}

func (a *App) runGetItemField(cmd *cobra.Command, query, field string, raw, copyClip bool) error {
	resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.GetItemFieldResponse, error) {
		_, vc := a.clients()
		return vc.GetItemField(ctx, &bitwardenv1.GetItemFieldRequest{
			Query: query,
			Field: field,
		})
	})
	if err != nil {
		return err
	}
	if copyClip {
		return a.copySecret(cmd.Context(), fmt.Sprintf("%s (%s)", query, field), resp.Value)
	}
	if a.isStructuredOutput() {
		return a.WriteOutput(fieldResultJSON{
			Field:            field,
			Value:            resp.Value,
			Period:           resp.TotpPeriod,
			RemainingSeconds: resp.TotpRemainingSeconds,
		})
	}
	if raw {
		return a.printRaw(resp.Value)
	}
	_, err = fmt.Fprintln(a.Out, resp.Value)
	return err
}

func (a *App) itemFieldShortcutCmd(field, short string, aliases ...string) *cobra.Command {
	var (
		raw      bool
		copyClip bool
	)
	cmd := &cobra.Command{
		Use:     field + " ID_OR_NAME",
		Aliases: aliases,
		Short:   short,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.GetItemFieldResponse, error) {
				_, vc := a.clients()
				return vc.GetItemField(ctx, &bitwardenv1.GetItemFieldRequest{
					Query: args[0],
					Field: field,
				})
			})
			if err != nil {
				return err
			}
			if copyClip {
				return a.copySecret(cmd.Context(), fmt.Sprintf("%s (%s)", args[0], field), resp.Value)
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(map[string]string{field: resp.Value})
			}
			if raw {
				return a.printRaw(resp.Value)
			}
			_, err = fmt.Fprintln(a.Out, resp.Value)
			return err
		},
	}
	cmd.Flags().BoolVar(&raw, "raw", false, "print bare value without trailing newline when piped")
	cmd.Flags().BoolVarP(&copyClip, "copy", "c", false, "copy value to clipboard (auto-clears after --copy-ttl)")
	return cmd
}

func (a *App) itemTOTPCmd() *cobra.Command {
	var (
		raw      bool
		copyClip bool
	)
	cmd := &cobra.Command{
		Use:     "totp ID_OR_NAME",
		Aliases: []string{"otp"},
		Short:   "generate the current TOTP code for an item",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.GetItemFieldResponse, error) {
				_, vc := a.clients()
				return vc.GetItemField(ctx, &bitwardenv1.GetItemFieldRequest{
					Query: args[0],
					Field: "totp",
				})
			})
			if err != nil {
				return err
			}
			if copyClip {
				return a.copySecret(cmd.Context(), fmt.Sprintf("%s (TOTP)", args[0]), resp.Value)
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(totpJSON{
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
	cmd.Flags().BoolVarP(&copyClip, "copy", "c", false, "copy TOTP code to clipboard (auto-clears after --copy-ttl)")
	return cmd
}

type folderJSON struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
}

func (a *App) folderCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "folder",
		Aliases: []string{"folders"},
		Short:   "inspect, create, and delete vault folders",
	}
	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "list decrypted vault folders",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := withAutoUnlock(a, cmd.Context(), func(ctx context.Context) (*bitwardenv1.ListFoldersResponse, error) {
				_, vc := a.clients()
				return vc.ListFolders(ctx, &bitwardenv1.ListFoldersRequest{})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				out := make([]folderJSON, 0, len(resp.Folders))
				for _, f := range resp.Folders {
					out = append(out, folderJSON{ID: f.Id, Name: f.Name})
				}
				return a.WriteOutput(out)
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
	}
	cmd.AddCommand(listCmd, a.folderCreateCmd(), a.folderDeleteCmd())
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
	case "ssh", "sshkey", "ssh-key", "ssh_key":
		return bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY, nil
	default:
		return bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, clierr.Usage("unknown item type %q (want login, note, card, identity, or ssh)", s)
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
	case bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY:
		return "ssh"
	default:
		return "unknown"
	}
}
