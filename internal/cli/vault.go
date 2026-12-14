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
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.SyncResponse, error) {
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
	ID               string   `json:"id" yaml:"id"`
	Name             string   `json:"name" yaml:"name"`
	Type             string   `json:"type" yaml:"type"`
	FolderID         string   `json:"folder_id,omitempty" yaml:"folder_id,omitempty"`
	FolderName       string   `json:"folder_name,omitempty" yaml:"folder_name,omitempty"`
	Username         string   `json:"username,omitempty" yaml:"username,omitempty"`
	URIs             []string `json:"uris,omitempty" yaml:"uris,omitempty"`
	Favorite         bool     `json:"favorite,omitempty" yaml:"favorite,omitempty"`
	HasTOTP          bool     `json:"has_totp,omitempty" yaml:"has_totp,omitempty"`
	OrganizationID   string   `json:"organization_id,omitempty" yaml:"organization_id,omitempty"`
	OrganizationName string   `json:"organization_name,omitempty" yaml:"organization_name,omitempty"`
	CollectionIDs    []string `json:"collection_ids,omitempty" yaml:"collection_ids,omitempty"`
	CollectionNames  []string `json:"collection_names,omitempty" yaml:"collection_names,omitempty"`
	RevisionDate     string   `json:"revision_date,omitempty" yaml:"revision_date,omitempty"`
}

type itemDetailJSON struct {
	ID               string                    `json:"id" yaml:"id"`
	Name             string                    `json:"name" yaml:"name"`
	Type             string                    `json:"type" yaml:"type"`
	FolderID         string                    `json:"folder_id,omitempty" yaml:"folder_id,omitempty"`
	FolderName       string                    `json:"folder_name,omitempty" yaml:"folder_name,omitempty"`
	OrganizationID   string                    `json:"organization_id,omitempty" yaml:"organization_id,omitempty"`
	OrganizationName string                    `json:"organization_name,omitempty" yaml:"organization_name,omitempty"`
	CollectionIDs    []string                  `json:"collection_ids,omitempty" yaml:"collection_ids,omitempty"`
	CollectionNames  []string                  `json:"collection_names,omitempty" yaml:"collection_names,omitempty"`
	Favorite         bool                      `json:"favorite,omitempty" yaml:"favorite,omitempty"`
	Reprompt         int32                     `json:"reprompt,omitempty" yaml:"reprompt,omitempty"`
	Notes            string                    `json:"notes,omitempty" yaml:"notes,omitempty"`
	Login            *loginDetailJSON          `json:"login,omitempty" yaml:"login,omitempty"`
	Card             *cardDetailJSON           `json:"card,omitempty" yaml:"card,omitempty"`
	Identity         *identityDetailJSON       `json:"identity,omitempty" yaml:"identity,omitempty"`
	SSHKey           *sshKeyDetailJSON         `json:"ssh_key,omitempty" yaml:"ssh_key,omitempty"`
	Fields           []customFieldJSON         `json:"fields,omitempty" yaml:"fields,omitempty"`
	PasswordHistory  []passwordHistoryItemJSON `json:"password_history,omitempty" yaml:"password_history,omitempty"`
	Attachments      []attachmentJSON          `json:"attachments,omitempty" yaml:"attachments,omitempty"`
	RevisionDate     string                    `json:"revision_date,omitempty" yaml:"revision_date,omitempty"`
}

type passwordHistoryItemJSON struct {
	Password     string `json:"password" yaml:"password"`
	LastUsedDate string `json:"last_used_date,omitempty" yaml:"last_used_date,omitempty"`
}

type fido2CredentialJSON struct {
	CredentialID    string `json:"credential_id" yaml:"credential_id"`
	RPID            string `json:"rp_id,omitempty" yaml:"rp_id,omitempty"`
	RPName          string `json:"rp_name,omitempty" yaml:"rp_name,omitempty"`
	UserName        string `json:"user_name,omitempty" yaml:"user_name,omitempty"`
	UserDisplayName string `json:"user_display_name,omitempty" yaml:"user_display_name,omitempty"`
	CreationDate    string `json:"creation_date,omitempty" yaml:"creation_date,omitempty"`
}

type loginDetailJSON struct {
	Username         string                `json:"username,omitempty" yaml:"username,omitempty"`
	Password         string                `json:"password,omitempty" yaml:"password,omitempty"`
	TOTP             string                `json:"totp,omitempty" yaml:"totp,omitempty"`
	URIs             []string              `json:"uris,omitempty" yaml:"uris,omitempty"`
	Fido2Credentials []fido2CredentialJSON `json:"fido2_credentials,omitempty" yaml:"fido2_credentials,omitempty"`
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
	PrivateKey  string `json:"private_key,omitempty" yaml:"private_key,omitempty"`
	PublicKey   string `json:"public_key,omitempty" yaml:"public_key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
}

type customFieldJSON struct {
	Name     string `json:"name" yaml:"name"`
	Value    string `json:"value" yaml:"value"`
	Type     int32  `json:"type" yaml:"type"`
	LinkedID *int32 `json:"linked_id,omitempty" yaml:"linked_id,omitempty"`
}

type fieldResultJSON struct {
	Field            string `json:"field" yaml:"field"`
	Value            string `json:"value" yaml:"value"`
	Period           int32  `json:"period,omitempty" yaml:"period,omitempty"`
	RemainingSeconds int32  `json:"remaining_seconds,omitempty" yaml:"remaining_seconds,omitempty"`
}

func (a *App) itemCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "item",
		Short: "list, read, create, edit, and delete decrypted vault items",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		a.itemListCmd(),
		a.itemGetCmd(),
		a.itemCreateCmd(),
		a.itemEditCmd(),
		a.itemShareCmd(),
		a.itemDeleteCmd(),
	)
	return cmd
}

func (a *App) itemListCmd() *cobra.Command {
	var (
		search     string
		folder     string
		org        string
		collection string
		typ        string
		favorite   bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "list or filter vault items",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ct, err := parseCipherType(typ)
			if err != nil {
				return err
			}
			return a.runListItems(cmd, &bitwardenv1.ListItemsRequest{
				Search:         search,
				FolderId:       folder,
				OrganizationId: org,
				CollectionId:   collection,
				Type:           ct,
				FavoriteOnly:   favorite,
			})
		},
	}
	cmd.Flags().StringVarP(&search, "search", "s", "", "filter by name, username, or URI")
	cmd.Flags().StringVar(&folder, "folder", "", "filter by folder ID or name")
	cmd.Flags().StringVar(&org, "org", "", "filter by organization ID or name")
	cmd.Flags().StringVar(&collection, "collection", "", "filter by collection ID or name")
	cmd.Flags().StringVar(&typ, "type", "", "filter by type: login, note, card, identity, ssh")
	cmd.Flags().BoolVar(&favorite, "favorite", false, "only show favorite items")
	return cmd
}

func (a *App) runListItems(cmd *cobra.Command, req *bitwardenv1.ListItemsRequest) error {
	resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.ListItemsResponse, error) {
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
				ID:               it.Id,
				Name:             it.Name,
				Type:             formatCipherType(it.Type),
				FolderID:         it.FolderId,
				FolderName:       it.FolderName,
				Username:         it.Username,
				URIs:             it.Uris,
				Favorite:         it.Favorite,
				HasTOTP:          it.HasTotp,
				OrganizationID:   it.OrganizationId,
				OrganizationName: it.OrganizationName,
				CollectionIDs:    it.CollectionIds,
				CollectionNames:  it.CollectionNames,
				RevisionDate:     it.RevisionDate,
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

func (a *App) itemGetCmd() *cobra.Command {
	var (
		field        string
		copyClip     bool
		showPassword bool
	)
	cmd := &cobra.Command{
		Use:   "get ID_OR_NAME",
		Short: "decrypt and display a vault item or a single field (--field)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if field != "" {
				return a.runGetItemField(cmd, args[0], field, copyClip)
			}
			if copyClip {
				return clierr.Usage("--copy requires --field (for example: -f password)")
			}

			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.GetItemResponse, error) {
				_, vc := a.clients()
				return vc.GetItem(ctx, &bitwardenv1.GetItemRequest{Query: args[0]})
			})
			if err != nil {
				return err
			}
			return a.renderItemDetail(resp.Item, showPassword)
		},
	}
	cmd.Flags().StringVarP(&field, "field", "f", "", "extract one field (password, username, totp, uri, card.number, identity.email, ssh.public_key, fields.<name>, ...)")
	cmd.Flags().BoolVarP(&copyClip, "copy", "c", false, "copy extracted --field value to clipboard (auto-clears after --copy-ttl)")
	cmd.Flags().BoolVar(&showPassword, "show-password", false, "reveal masked secrets in table output")
	return cmd
}

func (a *App) renderItemDetail(it *bitwardenv1.ItemDetail, showPassword bool) error {
	if it == nil {
		return nil
	}
	if a.isStructuredOutput() {
		return a.WriteOutput(buildItemDetailJSON(it))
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
	if it.OrganizationName != "" {
		s.Row("Organization", it.OrganizationName)
	} else if it.OrganizationId != "" {
		s.Row("Organization", it.OrganizationId)
	}
	if len(it.CollectionNames) > 0 {
		s.Row("Collections", strings.Join(it.CollectionNames, ", "))
	} else if len(it.CollectionIds) > 0 {
		s.Row("Collections", strings.Join(it.CollectionIds, ", "))
	}
	if it.Reprompt != 0 {
		s.Row("Reprompt", "master-password")
	}
	renderLoginSection(s, it.Login, showPassword)
	renderCardSection(s, it.Card, showPassword)
	renderIdentitySection(s, it.Identity, showPassword)
	renderSSHKeySection(s, it.SshKey, showPassword)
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
	if len(it.PasswordHistory) > 0 {
		s.Row("Password history", strconv.Itoa(len(it.PasswordHistory)))
	}
	if len(it.Attachments) > 0 {
		s.Section("Attachments")
		for _, att := range it.Attachments {
			s.Row(att.FileName, formatAttSize(att)+" ("+att.Id+")")
		}
	}
	return s.Flush()
}

func buildItemDetailJSON(it *bitwardenv1.ItemDetail) itemDetailJSON {
	out := itemDetailJSON{
		ID:               it.Id,
		Name:             it.Name,
		Type:             formatCipherType(it.Type),
		FolderID:         it.FolderId,
		FolderName:       it.FolderName,
		OrganizationID:   it.OrganizationId,
		OrganizationName: it.OrganizationName,
		CollectionIDs:    it.CollectionIds,
		CollectionNames:  it.CollectionNames,
		Favorite:         it.Favorite,
		Reprompt:         it.Reprompt,
		Notes:            it.Notes,
		RevisionDate:     it.RevisionDate,
	}
	if it.Login != nil {
		out.Login = buildLoginDetailJSON(it.Login)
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
		out.Identity = buildIdentityDetailJSON(it.Identity)
	}
	if it.SshKey != nil {
		out.SSHKey = &sshKeyDetailJSON{
			PrivateKey:  it.SshKey.PrivateKey,
			PublicKey:   it.SshKey.PublicKey,
			Fingerprint: it.SshKey.KeyFingerprint,
		}
	}
	for _, f := range it.Fields {
		out.Fields = append(out.Fields, customFieldJSON{
			Name:     f.Name,
			Value:    f.Value,
			Type:     f.Type,
			LinkedID: f.LinkedId,
		})
	}
	for _, h := range it.PasswordHistory {
		out.PasswordHistory = append(out.PasswordHistory, passwordHistoryItemJSON{
			Password:     h.Password,
			LastUsedDate: h.LastUsedDate,
		})
	}
	for _, att := range it.Attachments {
		out.Attachments = append(out.Attachments, attachmentJSON{
			ID:       att.Id,
			FileName: att.FileName,
			Size:     att.Size,
			SizeName: att.SizeName,
		})
	}
	return out
}

func buildLoginDetailJSON(login *bitwardenv1.LoginData) *loginDetailJSON {
	uris := make([]string, 0, len(login.Uris))
	for _, u := range login.Uris {
		uris = append(uris, u.Uri)
	}
	fido2 := make([]fido2CredentialJSON, 0, len(login.Fido2Credentials))
	for _, c := range login.Fido2Credentials {
		fido2 = append(fido2, fido2CredentialJSON{
			CredentialID:    c.CredentialId,
			RPID:            c.RpId,
			RPName:          c.RpName,
			UserName:        c.UserName,
			UserDisplayName: c.UserDisplayName,
			CreationDate:    c.CreationDate,
		})
	}
	return &loginDetailJSON{
		Username:         login.Username,
		Password:         login.Password,
		TOTP:             login.Totp,
		URIs:             uris,
		Fido2Credentials: fido2,
	}
}

func buildIdentityDetailJSON(id *bitwardenv1.IdentityData) *identityDetailJSON {
	return &identityDetailJSON{
		Title:          id.Title,
		FirstName:      id.FirstName,
		MiddleName:     id.MiddleName,
		LastName:       id.LastName,
		Username:       id.Username,
		Company:        id.Company,
		Email:          id.Email,
		Phone:          id.Phone,
		Address1:       id.Address1,
		Address2:       id.Address2,
		Address3:       id.Address3,
		City:           id.City,
		State:          id.State,
		PostalCode:     id.PostalCode,
		Country:        id.Country,
		SSN:            id.Ssn,
		PassportNumber: id.PassportNumber,
		LicenseNumber:  id.LicenseNumber,
	}
}

func renderLoginSection(s *sheet.Sheet, login *bitwardenv1.LoginData, showPassword bool) {
	if login == nil {
		return
	}
	s.Section("Login")
	if login.Username != "" {
		s.Row("Username", login.Username)
	}
	if login.Password != "" {
		masked := "••••••••"
		if showPassword {
			masked = login.Password
		}
		s.Row("Password", masked)
	}
	if login.Totp != "" {
		s.Row("TOTP", "configured")
	}
	if len(login.Fido2Credentials) > 0 {
		s.Row("Passkeys", strconv.Itoa(len(login.Fido2Credentials)))
	}
	for _, u := range login.Uris {
		s.Row("URI", u.Uri)
	}
}

func renderCardSection(s *sheet.Sheet, card *bitwardenv1.CardData, showPassword bool) {
	if card == nil {
		return
	}
	s.Section("Card")
	if card.CardholderName != "" {
		s.Row("Cardholder", card.CardholderName)
	}
	if card.Brand != "" {
		s.Row("Brand", card.Brand)
	}
	if card.Number != "" {
		num := card.Number
		if !showPassword && len(num) > 4 {
			num = "•••• " + num[len(num)-4:]
		}
		s.Row("Number", num)
	}
	if card.ExpMonth != "" || card.ExpYear != "" {
		s.Row("Expires", card.ExpMonth+"/"+card.ExpYear)
	}
}

func renderIdentitySection(s *sheet.Sheet, id *bitwardenv1.IdentityData, showPassword bool) {
	if id == nil {
		return
	}
	s.Section("Identity")
	maskVal := func(v string) string {
		if showPassword || v == "" {
			return v
		}
		return "••••••••"
	}
	for _, r := range []struct{ label, val string }{
		{"Title", id.Title},
		{"First name", id.FirstName},
		{"Middle name", id.MiddleName},
		{"Last name", id.LastName},
		{"Username", id.Username},
		{"Company", id.Company},
		{"Email", id.Email},
		{"Phone", id.Phone},
		{"Address 1", id.Address1},
		{"Address 2", id.Address2},
		{"Address 3", id.Address3},
		{"City", id.City},
		{"State", id.State},
		{"Postal code", id.PostalCode},
		{"Country", id.Country},
		{"SSN", maskVal(id.Ssn)},
		{"Passport number", maskVal(id.PassportNumber)},
		{"License number", maskVal(id.LicenseNumber)},
	} {
		if r.val != "" {
			s.Row(r.label, r.val)
		}
	}
}

func renderSSHKeySection(s *sheet.Sheet, sk *bitwardenv1.SshKeyData, showPassword bool) {
	if sk == nil {
		return
	}
	s.Section("SSH Key")
	if sk.KeyFingerprint != "" {
		s.Row("Fingerprint", sk.KeyFingerprint)
	}
	if sk.PublicKey != "" {
		s.Row("Public key", sk.PublicKey)
	}
	if sk.PrivateKey != "" {
		pk := "••••••••"
		if showPassword {
			pk = sk.PrivateKey
		}
		s.Row("Private key", pk)
	}
}

func (a *App) runGetItemField(cmd *cobra.Command, query, field string, copyClip bool) error {
	resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.GetItemFieldResponse, error) {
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
	return a.printRaw(resp.Value)
}

type folderJSON struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
}

func (a *App) folderCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "folder",
		Short: "list, create, edit, and delete vault folders",
		Args:  cobra.NoArgs,
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list decrypted vault folders",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.ListFoldersResponse, error) {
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
	cmd.AddCommand(listCmd, a.folderCreateCmd(), a.folderEditCmd(), a.folderDeleteCmd())
	return cmd
}

func parseCipherType(s string) (bitwardenv1.CipherType, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, nil
	case "login":
		return bitwardenv1.CipherType_CIPHER_TYPE_LOGIN, nil
	case "note":
		return bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE, nil
	case "card":
		return bitwardenv1.CipherType_CIPHER_TYPE_CARD, nil
	case "identity":
		return bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY, nil
	case "ssh":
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
