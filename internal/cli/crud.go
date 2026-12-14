package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/daemonkit/memsec"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

func (a *App) resolveSecretInput(val, envHint, prompt, flagName string) (string, error) {
	if val != "-" {
		if val != "" && flagName != "" && a.Err != nil {
			_, _ = fmt.Fprintf(a.Err, "Warning: passing --%s on the command line exposes secrets in shell history and process lists; use --%s - instead.\n", flagName, flagName)
		}
		return val, nil
	}
	if a.In != nil && !termio.IsTerminalReader(a.In) {
		raw, err := io.ReadAll(io.LimitReader(a.In, 1<<20))
		defer memsec.WipeBytes(raw)
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimRight(string(raw), "\r\n")
		if trimmed != "" {
			return trimmed, nil
		}
	}
	pwBytes, err := a.Prompter.Secret(envHint, prompt)
	if err != nil {
		return "", err
	}
	defer memsec.WipeBytes(pwBytes)
	return string(pwBytes), nil
}

func (a *App) itemCreateCmd() *cobra.Command {
	var (
		typ         string
		folder      string
		org         string
		collections []string
		favorite    bool
		reprompt    bool
		notes       string
		username    string
		password    string
		uris        []string
		totp        string

		cardholder string
		brand      string
		number     string
		expMonth   string
		expYear    string
		code       string

		privKeyFile string
		pubKeyFile  string

		fields       []string
		hiddenFields []string
	)

	cmd := &cobra.Command{
		Use:   "create NAME",
		Short: "create a new encrypted vault item",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ct, err := parseCipherType(typ)
			if err != nil {
				return err
			}
			if ct == bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED {
				ct = bitwardenv1.CipherType_CIPHER_TYPE_LOGIN
			}
			if strings.TrimSpace(org) != "" && len(collections) == 0 {
				return clierr.Usage("--org requires at least one --collection")
			}

			customFields, err := a.parseCustomFieldSpecs(fields, hiddenFields)
			if err != nil {
				return err
			}

			var repromptVal int32
			if reprompt {
				repromptVal = 1
			}
			detail := &bitwardenv1.ItemDetail{
				Name:           strings.TrimSpace(args[0]),
				Type:           ct,
				FolderName:     folder,
				OrganizationId: strings.TrimSpace(org),
				CollectionIds:  collections,
				Favorite:       favorite,
				Reprompt:       repromptVal,
				Notes:          notes,
				Fields:         customFields,
			}

			if err := a.populateCreateDetail(detail, &createItemInputs{
				username:    username,
				password:    password,
				uris:        uris,
				totp:        totp,
				cardholder:  cardholder,
				brand:       brand,
				number:      number,
				expMonth:    expMonth,
				expYear:     expYear,
				code:        code,
				privKeyFile: privKeyFile,
				pubKeyFile:  pubKeyFile,
			}); err != nil {
				return err
			}

			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.CreateItemResponse, error) {
				_, vc := a.clients()
				return vc.CreateItem(ctx, &bitwardenv1.CreateItemRequest{Item: detail})
			})
			if err != nil {
				return err
			}
			return a.renderItemDetail(resp.Item, false)
		},
	}

	f := cmd.Flags()
	f.StringVar(&typ, "type", "login", "item type: login, note, card, identity, ssh")
	f.StringVar(&folder, "folder", "", "folder name or ID")
	f.StringVar(&org, "org", "", "organization ID or name (creates item in organization)")
	f.StringArrayVar(&collections, "collection", nil, "collection ID or name (required with --org; repeatable)")
	f.BoolVar(&favorite, "favorite", false, "mark item as favorite")
	f.BoolVar(&reprompt, "reprompt", false, "require master password reprompt before accessing")
	f.StringVar(&notes, "notes", "", "item notes")
	f.StringVar(&username, "username", "", "login or identity username")
	f.StringVar(&password, "password", "", "login password (use '-' to read piped stdin or prompt)")
	f.StringArrayVar(&uris, "uri", nil, "login URI (repeatable)")
	f.StringVar(&totp, "totp", "", "TOTP secret or otpauth:// URI (use '-' to read piped stdin or prompt)")
	f.StringVar(&cardholder, "cardholder", "", "cardholder name")
	f.StringVar(&brand, "brand", "", "card brand")
	f.StringVar(&number, "number", "", "card number (use '-' to read piped stdin or prompt)")
	f.StringVar(&expMonth, "exp-month", "", "card expiration month")
	f.StringVar(&expYear, "exp-year", "", "card expiration year")
	f.StringVar(&code, "code", "", "card security code (use '-' to read piped stdin or prompt)")
	f.StringVar(&privKeyFile, "private-key-file", "", "path to SSH private key file (for --type ssh)")
	f.StringVar(&pubKeyFile, "public-key-file", "", "path to SSH public key file (auto-derived from private key if omitted)")
	f.StringArrayVar(&fields, "field", nil, "custom text field KEY=VALUE (repeatable)")
	f.StringArrayVar(&hiddenFields, "hidden-field", nil, "custom hidden field KEY=VALUE (use KEY=- to read piped stdin or prompt; repeatable)")

	fileComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveDefault
	}
	_ = cmd.RegisterFlagCompletionFunc("private-key-file", fileComp)
	_ = cmd.RegisterFlagCompletionFunc("public-key-file", fileComp)
	return cmd
}

type createItemInputs struct {
	username    string
	password    string
	uris        []string
	totp        string
	cardholder  string
	brand       string
	number      string
	expMonth    string
	expYear     string
	code        string
	privKeyFile string
	pubKeyFile  string
}

func (a *App) populateCreateDetail(detail *bitwardenv1.ItemDetail, in *createItemInputs) error {
	switch detail.Type {
	case bitwardenv1.CipherType_CIPHER_TYPE_LOGIN:
		resolvedPass, err := a.resolveSecretInput(in.password, "BITWARDEN_ITEM_PASSWORD", "Item password: ", "password")
		if err != nil {
			return err
		}
		resolvedTOTP, err := a.resolveSecretInput(in.totp, "BITWARDEN_ITEM_TOTP", "TOTP secret: ", "totp")
		if err != nil {
			return err
		}
		login := &bitwardenv1.LoginData{
			Username: in.username,
			Password: resolvedPass,
			Totp:     resolvedTOTP,
		}
		for _, u := range in.uris {
			if trimmed := strings.TrimSpace(u); trimmed != "" {
				login.Uris = append(login.Uris, &bitwardenv1.LoginUri{Uri: trimmed})
			}
		}
		detail.Login = login
	case bitwardenv1.CipherType_CIPHER_TYPE_SECURE_NOTE:
		// Notes field handles secure note content.
	case bitwardenv1.CipherType_CIPHER_TYPE_CARD:
		resolvedNum, err := a.resolveSecretInput(in.number, "BITWARDEN_CARD_NUMBER", "Card number: ", "number")
		if err != nil {
			return err
		}
		resolvedCode, err := a.resolveSecretInput(in.code, "BITWARDEN_CARD_CODE", "Card security code: ", "code")
		if err != nil {
			return err
		}
		detail.Card = &bitwardenv1.CardData{
			CardholderName: in.cardholder,
			Brand:          in.brand,
			Number:         resolvedNum,
			ExpMonth:       in.expMonth,
			ExpYear:        in.expYear,
			Code:           resolvedCode,
		}
	case bitwardenv1.CipherType_CIPHER_TYPE_IDENTITY:
		detail.Identity = &bitwardenv1.IdentityData{
			Username: in.username,
		}
	case bitwardenv1.CipherType_CIPHER_TYPE_SSH_KEY:
		sk, err := buildSSHKeyData(in.privKeyFile, in.pubKeyFile)
		if err != nil {
			return err
		}
		detail.SshKey = sk
	case bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED:
		return clierr.Usage("item type is required")
	default:
		return clierr.Usage("unsupported item type %v", detail.Type)
	}
	return nil
}

type itemEditInput struct {
	name         string
	folder       string
	favorite     bool
	reprompt     bool
	collections  []string
	notes        string
	username     string
	password     string
	uris         []string
	totp         string
	fields       []string
	hiddenFields []string
	removeFields []string
}

var itemEditContentFlags = []string{
	"name", "folder", "favorite", "reprompt", "notes",
	"username", "password", "uri", "totp",
	"field", "hidden-field", "remove-field",
}

func hasItemFieldFlagChanged(f flagChangedChecker) bool {
	return slices.ContainsFunc(itemEditContentFlags, f.Changed)
}

func (a *App) itemEditCmd() *cobra.Command {
	var in itemEditInput

	cmd := &cobra.Command{
		Use:   "edit ID_OR_NAME",
		Short: "update fields on an existing Bitwarden item",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := cmd.Flags()
			colsChanged := flags.Changed("collection")
			onlyCols := colsChanged && !hasItemFieldFlagChanged(flags)

			var result *bitwardenv1.ItemDetail
			if !onlyCols {
				getResp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.GetItemResponse, error) {
					_, vc := a.clients()
					return vc.GetItem(ctx, &bitwardenv1.GetItemRequest{Query: args[0]})
				})
				if err != nil {
					return err
				}
				it := getResp.Item
				if it == nil {
					return clierr.Explain("item lookup returned empty response", errors.New("empty item"))
				}
				if err := a.applyItemEditFlags(flags, it, &in); err != nil {
					return err
				}

				editResp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.EditItemResponse, error) {
					_, vc := a.clients()
					return vc.EditItem(ctx, &bitwardenv1.EditItemRequest{
						Query: it.Id,
						Item:  it,
					})
				})
				if err != nil {
					return err
				}
				result = editResp.Item
			}

			if colsChanged {
				target := args[0]
				if result != nil && result.Id != "" {
					target = result.Id
				}
				colResp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.UpdateItemCollectionsResponse, error) {
					_, vc := a.clients()
					return vc.UpdateItemCollections(ctx, &bitwardenv1.UpdateItemCollectionsRequest{
						Query:         target,
						CollectionIds: in.collections,
					})
				})
				if err != nil {
					return err
				}
				result = colResp.Item
			}
			return a.renderItemDetail(result, false)
		},
	}

	f := cmd.Flags()
	f.StringVar(&in.name, "name", "", "updated item name")
	f.StringVar(&in.folder, "folder", "", "updated folder name, ID, or 'none' to clear")
	f.BoolVar(&in.favorite, "favorite", false, "set favorite status")
	f.BoolVar(&in.reprompt, "reprompt", false, "require master password reprompt before accessing")
	f.StringArrayVar(&in.collections, "collection", nil, "replace organization collection assignments (repeatable)")
	f.StringVar(&in.notes, "notes", "", "updated notes")
	f.StringVar(&in.username, "username", "", "updated login username")
	f.StringVar(&in.password, "password", "", "updated login password (use '-' to read piped stdin or prompt)")
	f.StringArrayVar(&in.uris, "uri", nil, "replace login URIs (repeatable)")
	f.StringVar(&in.totp, "totp", "", "updated TOTP secret or otpauth:// URI (use '-' to read piped stdin or prompt)")
	f.StringArrayVar(&in.fields, "field", nil, "set custom text field KEY=VALUE (repeatable)")
	f.StringArrayVar(&in.hiddenFields, "hidden-field", nil, "set custom hidden field KEY=VALUE (use KEY=- to read piped stdin or prompt; repeatable)")
	f.StringArrayVar(&in.removeFields, "remove-field", nil, "remove custom field by name (repeatable)")
	return cmd
}

type flagChangedChecker interface {
	Changed(name string) bool
}

func (a *App) applyItemEditFlags(f flagChangedChecker, it *bitwardenv1.ItemDetail, in *itemEditInput) error {
	if f.Changed("name") {
		it.Name = strings.TrimSpace(in.name)
	}
	if f.Changed("folder") {
		it.FolderId = ""
		it.FolderName = in.folder
	}
	if f.Changed("favorite") {
		it.Favorite = in.favorite
	}
	if f.Changed("reprompt") {
		if in.reprompt {
			it.Reprompt = 1
		} else {
			it.Reprompt = 0
		}
	}
	if f.Changed("notes") {
		it.Notes = in.notes
	}
	if err := a.applyLoginEditFlags(f, it, in); err != nil {
		return err
	}
	return a.applyCustomFieldEditFlags(it, in.fields, in.hiddenFields, in.removeFields)
}

func (a *App) applyLoginEditFlags(f flagChangedChecker, it *bitwardenv1.ItemDetail, in *itemEditInput) error {
	if !f.Changed("username") && !f.Changed("password") && !f.Changed("totp") && !f.Changed("uri") {
		return nil
	}
	if it.Login == nil {
		it.Login = &bitwardenv1.LoginData{}
	}
	if f.Changed("username") {
		it.Login.Username = in.username
	}
	if f.Changed("password") {
		resolvedPass, perr := a.resolveSecretInput(in.password, "BITWARDEN_ITEM_PASSWORD", "New password: ", "password")
		if perr != nil {
			return perr
		}
		it.Login.Password = resolvedPass
	}
	if f.Changed("totp") {
		resolvedTOTP, terr := a.resolveSecretInput(in.totp, "BITWARDEN_ITEM_TOTP", "New TOTP secret: ", "totp")
		if terr != nil {
			return terr
		}
		it.Login.Totp = resolvedTOTP
	}
	if f.Changed("uri") {
		it.Login.Uris = nil
		for _, u := range in.uris {
			if trimmed := strings.TrimSpace(u); trimmed != "" {
				it.Login.Uris = append(it.Login.Uris, &bitwardenv1.LoginUri{Uri: trimmed})
			}
		}
	}
	return nil
}

func (a *App) applyCustomFieldEditFlags(it *bitwardenv1.ItemDetail, fields, hiddenFields, removeFields []string) error {
	if len(removeFields) > 0 {
		var kept []*bitwardenv1.CustomField
		for _, existing := range it.Fields {
			if !matchesAnyFieldName(existing.Name, removeFields) {
				kept = append(kept, existing)
			}
		}
		it.Fields = kept
	}

	updates, err := a.parseCustomFieldSpecs(fields, hiddenFields)
	if err != nil {
		return err
	}
	for _, u := range updates {
		idx := slices.IndexFunc(it.Fields, func(cf *bitwardenv1.CustomField) bool {
			return strings.EqualFold(cf.Name, u.Name)
		})
		if idx >= 0 {
			it.Fields[idx] = u
		} else {
			it.Fields = append(it.Fields, u)
		}
	}
	return nil
}

func matchesAnyFieldName(name string, targets []string) bool {
	for _, target := range targets {
		if strings.EqualFold(name, strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

type deleteResultJSON struct {
	Deleted   string `json:"deleted" yaml:"deleted"`
	Permanent bool   `json:"permanent,omitempty" yaml:"permanent,omitempty"`
}

func (a *App) itemDeleteCmd() *cobra.Command {
	var (
		permanent bool
		force     bool
	)
	cmd := &cobra.Command{
		Use:   "delete ID_OR_NAME",
		Short: "delete a vault item (moves to trash unless --permanent)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if permanent {
				if err := a.Prompter.Confirm(force, fmt.Sprintf("Permanently delete item %q? This cannot be undone.", args[0])); err != nil {
					return err
				}
			}

			_, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.DeleteItemResponse, error) {
				_, vc := a.clients()
				return vc.DeleteItem(ctx, &bitwardenv1.DeleteItemRequest{
					Query:     args[0],
					Permanent: permanent,
				})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(deleteResultJSON{
					Deleted:   args[0],
					Permanent: permanent,
				})
			}
			suffix := " (moved to trash)"
			if permanent {
				suffix = " (permanently)"
			}
			_, err = fmt.Fprintf(a.Out, "Deleted %q%s.\n", args[0], suffix)
			return err
		},
	}
	cmd.Flags().BoolVar(&permanent, "permanent", false, "permanently delete instead of moving to trash")
	cmd.Flags().BoolVarP(&force, "force", "y", false, "skip confirmation prompt for permanent deletion")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) itemShareCmd() *cobra.Command {
	var (
		org         string
		collections []string
		force       bool
	)
	cmd := &cobra.Command{
		Use:   "share ID_OR_NAME",
		Short: "move a personal item into an organization and collections",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			org = strings.TrimSpace(org)
			if org == "" {
				return clierr.Usage("--org is required")
			}
			if len(collections) == 0 {
				return clierr.Usage("at least one --collection is required")
			}
			if err := a.Prompter.Confirm(force, fmt.Sprintf("Share item %q into organization %q? Ownership transfers to the organization and cannot be undone.", args[0], org)); err != nil {
				return err
			}
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.ShareItemResponse, error) {
				_, vc := a.clients()
				return vc.ShareItem(ctx, &bitwardenv1.ShareItemRequest{
					Query:          args[0],
					OrganizationId: org,
					CollectionIds:  collections,
				})
			})
			if err != nil {
				return err
			}
			return a.renderItemDetail(resp.Item, false)
		},
	}
	f := cmd.Flags()
	f.StringVar(&org, "org", "", "target organization ID or name")
	f.StringArrayVar(&collections, "collection", nil, "target collection ID or name (repeatable)")
	f.BoolVarP(&force, "force", "y", false, "skip confirmation prompt")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) folderCreateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "create NAME",
		Short: "create a new encrypted vault folder",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.CreateFolderResponse, error) {
				_, vc := a.clients()
				return vc.CreateFolder(ctx, &bitwardenv1.CreateFolderRequest{
					Name: strings.TrimSpace(args[0]),
				})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(folderJSON{ID: resp.Folder.Id, Name: resp.Folder.Name})
			}
			s := sheet.New(a.Out)
			s.Row("ID", resp.Folder.Id)
			s.Row("Name", resp.Folder.Name)
			return s.Flush()
		},
	}
}

func (a *App) folderEditCmd() *cobra.Command {
	var name string
	cmd := &cobra.Command{
		Use:   "edit ID_OR_NAME",
		Short: "rename an encrypted vault folder",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name = strings.TrimSpace(name)
			if name == "" {
				return clierr.Usage("--name is required")
			}
			resp, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.EditFolderResponse, error) {
				_, vc := a.clients()
				return vc.EditFolder(ctx, &bitwardenv1.EditFolderRequest{
					Query: args[0],
					Name:  name,
				})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(folderJSON{ID: resp.Folder.Id, Name: resp.Folder.Name})
			}
			s := sheet.New(a.Out)
			s.Row("ID", resp.Folder.Id)
			s.Row("Name", resp.Folder.Name)
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "updated folder name")
	cobrax.ApplyNoFileCompletions(cmd)
	return cmd
}

func (a *App) folderDeleteCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "delete ID_OR_NAME",
		Short: "permanently delete a vault folder",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.Prompter.Confirm(force, fmt.Sprintf("Delete folder %q? Items inside become unassigned.", args[0])); err != nil {
				return err
			}
			_, err := withAutoUnlock(cmd.Context(), a, func(ctx context.Context) (*bitwardenv1.DeleteFolderResponse, error) {
				_, vc := a.clients()
				return vc.DeleteFolder(ctx, &bitwardenv1.DeleteFolderRequest{Query: args[0]})
			})
			if err != nil {
				return err
			}
			if a.isStructuredOutput() {
				return a.WriteOutput(deleteResultJSON{Deleted: args[0], Permanent: true})
			}
			_, err = fmt.Fprintf(a.Out, "Deleted folder %q.\n", args[0])
			return err
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "y", false, "skip confirmation prompt")
	return cmd
}

func (a *App) parseCustomFieldSpecs(textSpecs, hiddenSpecs []string) ([]*bitwardenv1.CustomField, error) {
	var out []*bitwardenv1.CustomField
	add := func(specs []string, fieldType int32) error {
		for _, spec := range specs {
			k, v, ok := strings.Cut(spec, "=")
			name := strings.TrimSpace(k)
			if !ok || name == "" {
				return clierr.Usage("invalid custom field %q (expected KEY=VALUE)", spec)
			}
			if fieldType == 1 {
				if v == "-" {
					resolved, err := a.resolveSecretInput("-", "BITWARDEN_HIDDEN_FIELD", fmt.Sprintf("Hidden field %q value: ", name), "")
					if err != nil {
						return err
					}
					v = resolved
				} else if v != "" && a.Err != nil {
					_, _ = fmt.Fprint(a.Err, "Warning: passing --hidden-field KEY=VALUE on the command line exposes secrets in shell history and process lists; use --hidden-field KEY=- instead.\n")
				}
			}
			out = append(out, &bitwardenv1.CustomField{
				Name:  name,
				Value: v,
				Type:  fieldType,
			})
		}
		return nil
	}
	if err := add(textSpecs, 0); err != nil {
		return nil, err
	}
	if err := add(hiddenSpecs, 1); err != nil {
		return nil, err
	}
	return out, nil
}

func buildSSHKeyData(privKeyFile, pubKeyFile string) (*bitwardenv1.SshKeyData, error) {
	sk := &bitwardenv1.SshKeyData{}
	if strings.TrimSpace(privKeyFile) != "" {
		fi, err := os.Stat(privKeyFile)
		if err != nil {
			return nil, clierr.Explain("cannot inspect SSH private key file "+privKeyFile, err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, clierr.Usage("SSH private key file %s has unsafe permissions %04o (must not be group/world readable; run chmod 600)", privKeyFile, fi.Mode().Perm())
		}
		b, err := os.ReadFile(privKeyFile) //nolint:gosec // User explicitly passed SSH private key file path via CLI flag.
		if err != nil {
			return nil, clierr.Explain("cannot read SSH private key file "+privKeyFile, err)
		}
		sk.PrivateKey = string(b)
	}
	if strings.TrimSpace(pubKeyFile) != "" {
		b, err := os.ReadFile(pubKeyFile) //nolint:gosec // User explicitly passed SSH public key file path via CLI flag.
		if err != nil {
			return nil, clierr.Explain("cannot read SSH public key file "+pubKeyFile, err)
		}
		sk.PublicKey = strings.TrimSpace(string(b))
	}

	if sk.PrivateKey == "" && sk.PublicKey == "" {
		return nil, clierr.Usage("creating an ssh item requires --private-key-file or --public-key-file")
	}

	if sk.PublicKey == "" && sk.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(sk.PrivateKey))
		if err != nil {
			return nil, clierr.Usage("cannot derive public key from %s (pass --public-key-file or use an unencrypted private key): %v", privKeyFile, err)
		}
		sk.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		sk.KeyFingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	} else if sk.PublicKey != "" {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sk.PublicKey))
		if err != nil {
			return nil, clierr.Usage("invalid SSH public key: %v", err)
		}
		sk.KeyFingerprint = ssh.FingerprintSHA256(pub)
	}
	return sk, nil
}
