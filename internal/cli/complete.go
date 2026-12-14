package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"

	bitwardenv1 "github.com/smartcard-go/bitwarden/gen/bitwarden/v1"
)

func (a *App) ensureCompletionConfig(cmd *cobra.Command) bool {
	if a.Logger == nil {
		if err := a.initConfig(cmd); err != nil {
			return false
		}
	}
	return true
}

func (a *App) completeItems(filterType bitwardenv1.CipherType, requireTOTP bool) cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 || !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		_, vc := a.clients()
		resp, err := vc.ListItems(ctx, &bitwardenv1.ListItemsRequest{Type: filterType})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var filtered []*bitwardenv1.ItemSummary
		nameCounts := make(map[string]int, len(resp.Items))
		for _, it := range resp.Items {
			if requireTOTP && !it.HasTotp {
				continue
			}
			filtered = append(filtered, it)
			if name := strings.TrimSpace(it.Name); name != "" {
				nameCounts[strings.ToLower(name)]++
			}
		}

		needle := strings.ToLower(strings.TrimSpace(toComplete))
		var prefixMatches []*bitwardenv1.ItemSummary
		var substrMatches []*bitwardenv1.ItemSummary
		for _, it := range filtered {
			nameLow := strings.ToLower(it.Name)
			idLow := strings.ToLower(it.Id)
			if needle == "" || strings.HasPrefix(nameLow, needle) || strings.HasPrefix(idLow, needle) {
				prefixMatches = append(prefixMatches, it)
			} else if strings.Contains(nameLow, needle) || strings.Contains(idLow, needle) || strings.Contains(strings.ToLower(it.Username), needle) {
				substrMatches = append(substrMatches, it)
			}
		}
		matches := prefixMatches
		if len(matches) == 0 && needle != "" {
			matches = substrMatches
		}

		out := make([]string, 0, len(matches))
		for _, it := range matches {
			desc := formatItemCompletionDesc(it)
			name := strings.TrimSpace(it.Name)
			if name != "" && nameCounts[strings.ToLower(name)] == 1 {
				out = append(out, fmt.Sprintf("%s\t%s", name, desc))
			} else if name != "" {
				out = append(out, fmt.Sprintf("%s\t%s (%s)", it.Id, name, desc))
			} else {
				out = append(out, fmt.Sprintf("%s\t%s", it.Id, desc))
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})
}

func formatItemCompletionDesc(it *bitwardenv1.ItemSummary) string {
	typ := formatCipherType(it.Type)
	if u := strings.TrimSpace(it.Username); u != "" {
		return fmt.Sprintf("%s (%s)", typ, u)
	}
	return typ
}

func (a *App) completeFolders() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		_, vc := a.clients()
		resp, err := vc.ListFolders(ctx, &bitwardenv1.ListFoldersRequest{})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		needle := strings.ToLower(strings.TrimSpace(toComplete))
		var out []string
		for _, f := range resp.Folders {
			if needle == "" || strings.HasPrefix(strings.ToLower(f.Name), needle) || strings.HasPrefix(strings.ToLower(f.Id), needle) {
				out = append(out, fmt.Sprintf("%s\t%s", f.Name, f.Id))
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})
}

func (a *App) completeFieldFlag() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		var query string
		if len(args) > 0 {
			query = args[0]
		}
		return a.completeFields(ctx, cmd, query, toComplete)
	})
}

func (a *App) completeItemFieldArgs() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return a.completeItems(bitwardenv1.CipherType_CIPHER_TYPE_UNSPECIFIED, false)(cmd, args, toComplete)
		case 1:
			return a.completeFields(ctx, cmd, args[0], toComplete)
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	})
}

var defaultFieldCandidates = []string{
	"password\tLogin password",
	"username\tLogin or identity username",
	"totp\tLive TOTP code",
	"totp_secret\tRaw TOTP seed",
	"uri\tPrimary login URI",
	"uris\tAll login URIs",
	"notes\tItem notes",
	"card.number\tCard number",
	"card.code\tCard security code",
	"card.exp_month\tCard expiration month",
	"card.exp_year\tCard expiration year",
	"card.cardholder_name\tCardholder name",
	"card.brand\tCard brand",
	"identity.email\tIdentity email",
	"identity.phone\tIdentity phone",
	"ssh.public_key\tSSH public key",
	"ssh.private_key\tSSH private key",
	"ssh.fingerprint\tSSH key fingerprint",
	"id\tItem UUID",
	"name\tItem name",
}

func (a *App) completeSecretRef() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 || !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		rest := toComplete
		if strings.HasPrefix(rest, "bw://") {
			rest = strings.TrimPrefix(rest, "bw://")
		} else if toComplete == "" || strings.HasPrefix("bw://", toComplete) {
			// Still fall through to suggest bw://<item>/ directly.
			rest = ""
		}

		if idx := strings.LastIndex(rest, "/"); idx > 0 {
			itemQuery := rest[:idx]
			fieldPrefix := rest[idx+1:]
			rawFields, _ := a.completeFields(ctx, cmd, itemQuery, fieldPrefix)
			out := make([]string, 0, len(rawFields))
			for _, f := range rawFields {
				name, desc, hasDesc := strings.Cut(f, "\t")
				val := "bw://" + itemQuery + "/" + name
				if hasDesc {
					out = append(out, val+"\t"+desc)
				} else {
					out = append(out, val)
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		}

		_, vc := a.clients()
		resp, err := vc.ListItems(ctx, &bitwardenv1.ListItemsRequest{})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		nameCounts := make(map[string]int, len(resp.Items))
		for _, it := range resp.Items {
			if name := strings.TrimSpace(it.Name); name != "" {
				nameCounts[strings.ToLower(name)]++
			}
		}

		needle := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(rest, "/")))
		var out []string
		for _, it := range resp.Items {
			name := strings.TrimSpace(it.Name)
			target := name
			if target == "" || nameCounts[strings.ToLower(target)] > 1 {
				target = it.Id
			}
			if needle == "" || strings.Contains(strings.ToLower(target), needle) || strings.Contains(strings.ToLower(name), needle) {
				out = append(out, fmt.Sprintf("bw://%s/\t%s", target, formatItemCompletionDesc(it)))
			}
		}
		return out, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
	})
}

func (a *App) completeFields(ctx context.Context, cmd *cobra.Command, itemQuery, toComplete string) ([]string, cobra.ShellCompDirective) {
	candidates := defaultFieldCandidates

	if strings.TrimSpace(itemQuery) != "" && a.ensureCompletionConfig(cmd) {
		_, vc := a.clients()
		if resp, err := vc.GetItem(ctx, &bitwardenv1.GetItemRequest{Query: itemQuery}); err == nil && resp.Item != nil {
			if itemFields := itemFieldCandidates(resp.Item); len(itemFields) > 0 {
				candidates = itemFields
			}
		}
	}

	return filterFieldCandidates(candidates, toComplete), cobra.ShellCompDirectiveNoFileComp
}

func itemFieldCandidates(it *bitwardenv1.ItemDetail) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(name, desc string) {
		if name == "" {
			return
		}
		low := strings.ToLower(name)
		if _, ok := seen[low]; ok {
			return
		}
		seen[low] = struct{}{}
		out = append(out, fmt.Sprintf("%s\t%s", name, desc))
	}

	if it.Login != nil {
		if it.Login.Password != "" {
			add("password", "Login password")
		}
		if it.Login.Username != "" {
			add("username", "Login username")
		}
		if it.Login.Totp != "" {
			add("totp", "Live TOTP code")
			add("totp_secret", "Raw TOTP seed")
		}
		if len(it.Login.Uris) > 0 {
			add("uri", "Primary login URI")
			if len(it.Login.Uris) > 1 {
				add("uris", "All login URIs")
				for i := range it.Login.Uris {
					add(fmt.Sprintf("uri.%d", i), "Login URI by index")
				}
			}
		}
	}
	if it.Card != nil {
		if it.Card.CardholderName != "" {
			add("card.cardholder_name", "Cardholder name")
		}
		if it.Card.Brand != "" {
			add("card.brand", "Card brand")
		}
		if it.Card.Number != "" {
			add("card.number", "Card number")
		}
		if it.Card.ExpMonth != "" {
			add("card.exp_month", "Card expiration month")
		}
		if it.Card.ExpYear != "" {
			add("card.exp_year", "Card expiration year")
		}
		if it.Card.Code != "" {
			add("card.code", "Card security code")
		}
	}
	if it.Identity != nil {
		idChecks := []struct {
			val  string
			name string
			desc string
		}{
			{it.Identity.Title, "identity.title", "Identity title"},
			{it.Identity.FirstName, "identity.first_name", "Identity first name"},
			{it.Identity.MiddleName, "identity.middle_name", "Identity middle name"},
			{it.Identity.LastName, "identity.last_name", "Identity last name"},
			{it.Identity.Username, "identity.username", "Identity username"},
			{it.Identity.Company, "identity.company", "Identity company"},
			{it.Identity.Email, "identity.email", "Identity email"},
			{it.Identity.Phone, "identity.phone", "Identity phone"},
			{it.Identity.Address1, "identity.address1", "Identity address line 1"},
			{it.Identity.Address2, "identity.address2", "Identity address line 2"},
			{it.Identity.Address3, "identity.address3", "Identity address line 3"},
			{it.Identity.City, "identity.city", "Identity city"},
			{it.Identity.State, "identity.state", "Identity state"},
			{it.Identity.PostalCode, "identity.postal_code", "Identity postal code"},
			{it.Identity.Country, "identity.country", "Identity country"},
			{it.Identity.Ssn, "identity.ssn", "Identity SSN"},
			{it.Identity.PassportNumber, "identity.passport_number", "Identity passport number"},
			{it.Identity.LicenseNumber, "identity.license_number", "Identity license number"},
		}
		for _, c := range idChecks {
			if c.val != "" {
				add(c.name, c.desc)
			}
		}
	}
	if it.SshKey != nil {
		if it.SshKey.PublicKey != "" {
			add("ssh.public_key", "SSH public key")
		}
		if it.SshKey.KeyFingerprint != "" {
			add("ssh.fingerprint", "SSH key fingerprint")
		}
		if it.SshKey.PrivateKey != "" {
			add("ssh.private_key", "SSH private key")
		}
	}
	if it.Notes != "" {
		add("notes", "Item notes")
	}
	for _, f := range it.Fields {
		fname := strings.TrimSpace(f.Name)
		if fname == "" {
			continue
		}
		add(fname, "Custom field")
		add("fields."+fname, "Custom field")
	}
	add("id", "Item UUID")
	add("name", "Item name")
	add("type", "Item type")
	if it.FolderName != "" {
		add("folder", "Folder name")
	}
	if it.FolderId != "" {
		add("folder_id", "Folder UUID")
	}
	if it.OrganizationId != "" {
		add("organization_id", "Organization UUID")
	}
	if it.RevisionDate != "" {
		add("revision_date", "Revision timestamp")
	}
	return out
}

func filterFieldCandidates(candidates []string, toComplete string) []string {
	needle := strings.ToLower(strings.TrimSpace(toComplete))
	if needle == "" {
		return append([]string(nil), candidates...)
	}
	var prefix []string
	var substr []string
	for _, cand := range candidates {
		val, _, _ := strings.Cut(cand, "\t")
		low := strings.ToLower(val)
		if strings.HasPrefix(low, needle) {
			prefix = append(prefix, cand)
		} else if strings.Contains(low, needle) {
			substr = append(substr, cand)
		}
	}
	if len(prefix) > 0 {
		return prefix
	}
	return substr
}
