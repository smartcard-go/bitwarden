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

func (a *App) completeItems() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 || !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		_, vc := a.clients()
		resp, err := vc.ListItems(ctx, &bitwardenv1.ListItemsRequest{})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		filtered, nameCounts := filterCompletionItems(resp.Items)
		matches := matchCompletionItems(filtered, toComplete)
		return formatItemCompletionCandidates(matches, nameCounts), cobra.ShellCompDirectiveNoFileComp
	})
}

func (a *App) completeTrashItems() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 || !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		_, vc := a.clients()
		resp, err := vc.ListTrash(ctx, &bitwardenv1.ListTrashRequest{})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		filtered, nameCounts := filterCompletionItems(resp.Items)
		matches := matchCompletionItems(filtered, toComplete)
		return formatItemCompletionCandidates(matches, nameCounts), cobra.ShellCompDirectiveNoFileComp
	})
}

func (a *App) completeAttachmentArgs(allowLocalSecondArg bool) cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		_, vc := a.clients()
		if len(args) == 0 {
			resp, err := vc.ListItems(ctx, &bitwardenv1.ListItemsRequest{})
			if err != nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			filtered, nameCounts := filterCompletionItems(resp.Items)
			matches := matchCompletionItems(filtered, toComplete)
			return formatItemCompletionCandidates(matches, nameCounts), cobra.ShellCompDirectiveNoFileComp
		}
		if len(args) > 1 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		if allowLocalSecondArg {
			return nil, cobra.ShellCompDirectiveDefault
		}
		resp, err := vc.ListAttachments(ctx, &bitwardenv1.ListAttachmentsRequest{ItemQuery: args[0]})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		counts := make(map[string]int, len(resp.Attachments))
		for _, att := range resp.Attachments {
			counts[strings.ToLower(strings.TrimSpace(att.FileName))]++
		}
		needle := strings.ToLower(strings.TrimSpace(toComplete))
		var cands []string
		for _, att := range resp.Attachments {
			if needle == "" || strings.Contains(strings.ToLower(att.FileName), needle) || strings.HasPrefix(strings.ToLower(att.Id), needle) {
				if counts[strings.ToLower(strings.TrimSpace(att.FileName))] > 1 || att.FileName == "" {
					cands = append(cands, att.Id+"\t"+att.FileName)
				} else {
					cands = append(cands, att.FileName+"\t"+att.Id)
				}
			}
		}
		return cands, cobra.ShellCompDirectiveNoFileComp
	})
}

func filterCompletionItems(items []*bitwardenv1.ItemSummary) (filtered []*bitwardenv1.ItemSummary, nameCounts map[string]int) {
	nameCounts = make(map[string]int, len(items))
	for _, it := range items {
		filtered = append(filtered, it)
		if name := strings.TrimSpace(it.Name); name != "" {
			nameCounts[strings.ToLower(name)]++
		}
	}
	return filtered, nameCounts
}

func matchCompletionItems(filtered []*bitwardenv1.ItemSummary, toComplete string) []*bitwardenv1.ItemSummary {
	needle := strings.ToLower(strings.TrimSpace(toComplete))
	if needle == "" {
		return filtered
	}
	var prefixMatches []*bitwardenv1.ItemSummary
	var substrMatches []*bitwardenv1.ItemSummary
	for _, it := range filtered {
		nameLow := strings.ToLower(it.Name)
		idLow := strings.ToLower(it.Id)
		switch {
		case strings.HasPrefix(nameLow, needle) || strings.HasPrefix(idLow, needle):
			prefixMatches = append(prefixMatches, it)
		case strings.Contains(nameLow, needle) || strings.Contains(idLow, needle) || strings.Contains(strings.ToLower(it.Username), needle):
			substrMatches = append(substrMatches, it)
		}
	}
	if len(prefixMatches) > 0 {
		return prefixMatches
	}
	return substrMatches
}

func formatItemCompletionCandidates(matches []*bitwardenv1.ItemSummary, nameCounts map[string]int) []string {
	out := make([]string, 0, len(matches))
	for _, it := range matches {
		desc := formatItemCompletionDesc(it)
		name := strings.TrimSpace(it.Name)
		switch {
		case name != "" && nameCounts[strings.ToLower(name)] == 1:
			out = append(out, fmt.Sprintf("%s\t%s", name, desc))
		case name != "":
			out = append(out, fmt.Sprintf("%s\t%s (%s)", it.Id, name, desc))
		default:
			out = append(out, fmt.Sprintf("%s\t%s", it.Id, desc))
		}
	}
	return out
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

func (a *App) completeOrganizations() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		_, vc := a.clients()
		resp, err := vc.ListOrganizations(ctx, &bitwardenv1.ListOrganizationsRequest{})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		needle := strings.ToLower(strings.TrimSpace(toComplete))
		var out []string
		for _, o := range resp.Organizations {
			if needle == "" || strings.HasPrefix(strings.ToLower(o.Name), needle) || strings.HasPrefix(strings.ToLower(o.Id), needle) {
				out = append(out, fmt.Sprintf("%s\t%s", o.Name, o.Id))
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})
}

func (a *App) completeCollections() cobrax.CompletionFunc {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if !a.ensureCompletionConfig(cmd) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		orgFilter, _ := cmd.Flags().GetString("org")
		_, vc := a.clients()
		resp, err := vc.ListCollections(ctx, &bitwardenv1.ListCollectionsRequest{OrganizationId: orgFilter})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		needle := strings.ToLower(strings.TrimSpace(toComplete))
		var out []string
		for _, c := range resp.Collections {
			if needle == "" || strings.HasPrefix(strings.ToLower(c.Name), needle) || strings.HasPrefix(strings.ToLower(c.Id), needle) {
				desc := c.Id
				if c.OrganizationName != "" {
					desc = c.OrganizationName + " (" + c.Id + ")"
				}
				out = append(out, fmt.Sprintf("%s\t%s", c.Name, desc))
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

var defaultFieldCandidates = []string{
	"password\tLogin password",
	"username\tLogin username",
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

	addLoginFieldCandidates(it.Login, add)
	addCardFieldCandidates(it.Card, add)
	addIdentityFieldCandidates(it.Identity, add)
	addSSHKeyFieldCandidates(it.SshKey, add)
	addCommonFieldCandidates(it, add)
	return out
}

func addLoginFieldCandidates(login *bitwardenv1.LoginData, add func(string, string)) {
	if login == nil {
		return
	}
	if login.Password != "" {
		add("password", "Login password")
	}
	if login.Username != "" {
		add("username", "Login username")
	}
	if login.Totp != "" {
		add("totp", "Live TOTP code")
		add("totp_secret", "Raw TOTP seed")
	}
	if len(login.Uris) > 0 {
		add("uri", "Primary login URI")
		if len(login.Uris) > 1 {
			add("uris", "All login URIs")
			for i := range login.Uris {
				add(fmt.Sprintf("uri.%d", i), "Login URI by index")
			}
		}
	}
}

func addCardFieldCandidates(card *bitwardenv1.CardData, add func(string, string)) {
	if card == nil {
		return
	}
	for _, c := range []struct{ val, name, desc string }{
		{card.CardholderName, "card.cardholder_name", "Cardholder name"},
		{card.Brand, "card.brand", "Card brand"},
		{card.Number, "card.number", "Card number"},
		{card.ExpMonth, "card.exp_month", "Card expiration month"},
		{card.ExpYear, "card.exp_year", "Card expiration year"},
		{card.Code, "card.code", "Card security code"},
	} {
		if c.val != "" {
			add(c.name, c.desc)
		}
	}
}

func addIdentityFieldCandidates(id *bitwardenv1.IdentityData, add func(string, string)) {
	if id == nil {
		return
	}
	for _, c := range []struct{ val, name, desc string }{
		{id.Title, "identity.title", "Identity title"},
		{id.FirstName, "identity.first_name", "Identity first name"},
		{id.MiddleName, "identity.middle_name", "Identity middle name"},
		{id.LastName, "identity.last_name", "Identity last name"},
		{id.Username, "identity.username", "Identity username"},
		{id.Company, "identity.company", "Identity company"},
		{id.Email, "identity.email", "Identity email"},
		{id.Phone, "identity.phone", "Identity phone"},
		{id.Address1, "identity.address1", "Identity address line 1"},
		{id.Address2, "identity.address2", "Identity address line 2"},
		{id.Address3, "identity.address3", "Identity address line 3"},
		{id.City, "identity.city", "Identity city"},
		{id.State, "identity.state", "Identity state"},
		{id.PostalCode, "identity.postal_code", "Identity postal code"},
		{id.Country, "identity.country", "Identity country"},
		{id.Ssn, "identity.ssn", "Identity SSN"},
		{id.PassportNumber, "identity.passport_number", "Identity passport number"},
		{id.LicenseNumber, "identity.license_number", "Identity license number"},
	} {
		if c.val != "" {
			add(c.name, c.desc)
		}
	}
}

func addSSHKeyFieldCandidates(sk *bitwardenv1.SshKeyData, add func(string, string)) {
	if sk == nil {
		return
	}
	if sk.PublicKey != "" {
		add("ssh.public_key", "SSH public key")
	}
	if sk.KeyFingerprint != "" {
		add("ssh.fingerprint", "SSH key fingerprint")
	}
	if sk.PrivateKey != "" {
		add("ssh.private_key", "SSH private key")
	}
}

func addCommonFieldCandidates(it *bitwardenv1.ItemDetail, add func(string, string)) {
	if it.Notes != "" {
		add("notes", "Item notes")
	}
	for _, f := range it.Fields {
		if fname := strings.TrimSpace(f.Name); fname != "" {
			add("fields."+fname, "Custom field")
		}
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
	if it.OrganizationName != "" {
		add("organization", "Organization name")
	}
	if it.OrganizationId != "" {
		add("organization_id", "Organization UUID")
	}
	if len(it.CollectionNames) > 0 || len(it.CollectionIds) > 0 {
		add("collections", "Assigned collection names")
	}
	if it.Reprompt != 0 {
		add("reprompt", "Master password reprompt flag")
	}
	if it.RevisionDate != "" {
		add("revision_date", "Revision timestamp")
	}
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
