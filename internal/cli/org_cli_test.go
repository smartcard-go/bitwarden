package cli_test

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
)

func TestCLIOrgsCollectionsFolderEditAndCipherFidelity(t *testing.T) {
	setup := newFullDevCLISetup(t)

	// 1. org list & collection list (text and JSON).
	out, _, err := setup.run("org", "list", "-o", "json")
	if err != nil {
		t.Fatalf("org list: %v", err)
	}
	var orgs []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if jerr := json.Unmarshal([]byte(out), &orgs); jerr != nil || len(orgs) != 1 || orgs[0].Name != "Engineering" {
		t.Fatalf("unexpected org list JSON %q (%v)", out, jerr)
	}

	out, _, err = setup.run("collection", "list", "--org", "Engineering", "-o", "json")
	if err != nil {
		t.Fatalf("collection list: %v", err)
	}
	var cols []struct {
		ID               string `json:"id"`
		OrganizationName string `json:"organization_name"`
		Name             string `json:"name"`
	}
	if jerr := json.Unmarshal([]byte(out), &cols); jerr != nil || len(cols) != 2 || cols[0].OrganizationName != "Engineering" {
		t.Fatalf("unexpected collection list JSON %q (%v)", out, jerr)
	}

	// 2. item create --org --collection --reprompt + item list --org/--collection.
	setup.in.Reset()
	setup.in.WriteString("db-pass-1\n")
	out, _, err = setup.run("item", "create", "Shared DB", "--org", "Engineering", "--collection", "Prod", "--username", "svc", "--password", "-", "--reprompt", "-o", "json")
	if err != nil {
		t.Fatalf("item create org: %v", err)
	}
	var created struct {
		ID               string   `json:"id"`
		OrganizationName string   `json:"organization_name"`
		CollectionNames  []string `json:"collection_names"`
		Reprompt         int32    `json:"reprompt"`
	}
	if jerr := json.Unmarshal([]byte(out), &created); jerr != nil {
		t.Fatalf("decode created org item JSON %q: %v", out, jerr)
	}
	if created.OrganizationName != "Engineering" || !slices.Equal(created.CollectionNames, []string{"Prod"}) || created.Reprompt != 1 {
		t.Fatalf("unexpected created org item: %+v", created)
	}

	out, _, err = setup.run("item", "list", "--org", "Engineering", "--collection", "Prod", "-o", "json")
	if err != nil || !strings.Contains(out, "Shared DB") || strings.Contains(out, "Corp Card") {
		t.Fatalf("item list --org/--collection = (%q, %v)", out, err)
	}

	// 3. Collection-only item edit must skip PUT /api/ciphers/{id} and only hit /collections.
	before := setup.apiCounts()
	out, _, err = setup.run("item", "edit", "Shared DB", "--collection", "Prod", "--collection", "Oncall", "-o", "json")
	if err != nil {
		t.Fatalf("item edit --collection: %v", err)
	}
	after := setup.apiCounts()
	if after.updateCols != before.updateCols+1 || after.updateCipher != before.updateCipher {
		t.Fatalf("expected only UpdateItemCollections RPC; before=%+v after=%+v", before, after)
	}
	if !strings.Contains(out, "Oncall") || !strings.Contains(out, "Prod") {
		t.Fatalf("expected updated collections in JSON output, got %q", out)
	}

	// 4. Password rotation adds PasswordHistory, preserves Fido2Credentials, and text render shows fidelity fields.
	setup.in.Reset()
	setup.in.WriteString("new-gh-secret\n")
	if _, _, err = setup.run("item", "edit", "GitHub", "--password", "-", "--reprompt"); err != nil {
		t.Fatalf("item edit GitHub: %v", err)
	}
	out, _, err = setup.run("item", "get", "GitHub", "-o", "json")
	if err != nil {
		t.Fatalf("item get GitHub JSON: %v", err)
	}
	var ghDetail struct {
		Reprompt        int32    `json:"reprompt"`
		PasswordHistory []any    `json:"password_history"`
		CollectionNames []string `json:"collection_names"`
		Login           *struct {
			Fido2Credentials []any `json:"fido2_credentials"`
		} `json:"login"`
	}
	if jerr := json.Unmarshal([]byte(out), &ghDetail); jerr != nil {
		t.Fatalf("decode GitHub JSON %q: %v", out, jerr)
	}
	if ghDetail.Reprompt != 1 || len(ghDetail.PasswordHistory) != 1 || ghDetail.Login == nil || len(ghDetail.Login.Fido2Credentials) != 1 {
		t.Fatalf("unexpected GitHub detail fidelity: %+v", ghDetail)
	}

	// 5. item share transfers personal cipher into org/collections cleanly.
	out, _, err = setup.run("item", "share", "GitHub", "--org", "Engineering", "--collection", "Prod", "-y", "-o", "json")
	if err != nil {
		t.Fatalf("item share GitHub: %v", err)
	}
	if !strings.Contains(out, "Engineering") || !strings.Contains(out, "gh-passkey") {
		t.Fatalf("unexpected item share JSON %q", out)
	}

	textOut, _, err := setup.run("item", "get", "GitHub")
	if err != nil {
		t.Fatalf("item get GitHub text: %v", err)
	}
	for _, want := range []string{"Engineering", "Prod", "master-password", "Passkeys", "Password history"} {
		if !strings.Contains(textOut, want) {
			t.Fatalf("expected %q in text detail:\n%s", want, textOut)
		}
	}

	// 6. folder edit renames folder and works with -o json.
	out, _, err = setup.run("folder", "edit", "Personal", "--name", "RenamedPersonal", "-o", "json")
	if err != nil {
		t.Fatalf("folder edit: %v", err)
	}
	if !strings.Contains(out, "RenamedPersonal") {
		t.Fatalf("unexpected folder edit JSON %q", out)
	}
}
