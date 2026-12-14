package cli_test

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestCLITrashWorkflowsAndIsolation(t *testing.T) {
	setup := newFullDevCLISetup(t)

	setup.in.Reset()
	setup.in.WriteString("org-sec-pw\n")
	if _, _, err := setup.run("item", "create", "Org Secret", "--org", "Engineering", "--collection", "Prod", "--username", "svc", "--password", "-"); err != nil {
		t.Fatalf("create Org Secret: %v", err)
	}

	// Soft-delete one personal item and one org item.
	if _, _, err := setup.run("item", "delete", "GitHub"); err != nil {
		t.Fatalf("soft delete GitHub: %v", err)
	}
	if _, _, err := setup.run("item", "delete", "Org Secret"); err != nil {
		t.Fatalf("soft delete Org Secret: %v", err)
	}

	// Trashed items must not resolve via item list, item get, or run.
	listOut, _, err := setup.run("item", "list", "-o", "json")
	if err != nil || strings.Contains(listOut, "GitHub") || strings.Contains(listOut, "Org Secret") {
		t.Fatalf("trashed item leaked into item list: (%q, %v)", listOut, err)
	}
	if _, _, gerr := setup.run("item", "get", "GitHub"); gerr == nil {
		t.Fatal("expected item get on trashed GitHub to fail")
	}
	if _, _, rerr := setup.run("run", "--env", "GH=bw://GitHub/password", "--", "true"); rerr == nil {
		t.Fatal("expected run secret lookup on trashed GitHub to fail")
	}

	// trash list shows both; --org narrows to Engineering.
	trashAll, _, err := setup.run("trash", "list", "-o", "json")
	if err != nil || !strings.Contains(trashAll, "GitHub") || !strings.Contains(trashAll, "Org Secret") {
		t.Fatalf("trash list = (%q, %v)", trashAll, err)
	}
	trashOrg, _, err := setup.run("trash", "list", "--org", "Engineering", "-o", "json")
	if err != nil || strings.Contains(trashOrg, "GitHub") || !strings.Contains(trashOrg, "Org Secret") {
		t.Fatalf("trash list --org = (%q, %v)", trashOrg, err)
	}

	// trash empty (no --org) removes only personal trash ("GitHub") and spares "Org Secret".
	emptyPersonal, _, err := setup.run("trash", "empty", "-y", "-o", "json")
	if err != nil {
		t.Fatalf("trash empty personal: %v", err)
	}
	var emptyRes struct {
		DeletedCount int32 `json:"deleted_count"`
	}
	if jerr := json.Unmarshal([]byte(emptyPersonal), &emptyRes); jerr != nil || emptyRes.DeletedCount != 1 {
		t.Fatalf("unexpected trash empty personal JSON %q (%v)", emptyPersonal, jerr)
	}
	trashAfter, _, err := setup.run("trash", "list", "-o", "json")
	if err != nil || strings.Contains(trashAfter, "GitHub") || !strings.Contains(trashAfter, "Org Secret") {
		t.Fatalf("expected only Org Secret in trash after personal empty, got (%q, %v)", trashAfter, err)
	}

	// Restore Org Secret and verify item get works again.
	restoredOut, _, err := setup.run("trash", "restore", "Org Secret", "-o", "json")
	if err != nil || !strings.Contains(restoredOut, "Org Secret") {
		t.Fatalf("trash restore Org Secret = (%q, %v)", restoredOut, err)
	}
	pw, _, err := setup.run("item", "get", "Org Secret", "-f", "password")
	if err != nil || pw != "org-sec-pw" {
		t.Fatalf("item get restored Org Secret = (%q, %v)", pw, err)
	}

	// Soft-delete then single purge with trash delete -y, plus org-scoped empty.
	if _, _, err := setup.run("item", "delete", "Org Secret"); err != nil {
		t.Fatalf("re-delete Org Secret: %v", err)
	}
	if _, _, err := setup.run("trash", "delete", "Org Secret", "-y"); err != nil {
		t.Fatalf("trash delete Org Secret: %v", err)
	}
	if _, _, err := setup.run("item", "delete", "Corp Card"); err != nil {
		t.Fatalf("soft delete Corp Card: %v", err)
	}

	// Empty org trash when empty reports 0 cleanly; create/delete another org item and empty via --org.
	setup.in.Reset()
	setup.in.WriteString("pw2\n")
	if _, _, err := setup.run("item", "create", "Org Temp", "--org", "Engineering", "--collection", "Prod", "--username", "u", "--password", "-"); err != nil {
		t.Fatalf("create Org Temp: %v", err)
	}
	if _, _, err := setup.run("item", "delete", "Org Temp"); err != nil {
		t.Fatalf("delete Org Temp: %v", err)
	}
	emptyOrgOut, _, err := setup.run("trash", "empty", "--org", "Engineering", "-y", "-o", "json")
	if err != nil || !strings.Contains(emptyOrgOut, `"deleted_count": 1`) {
		t.Fatalf("trash empty --org Engineering = (%q, %v)", emptyOrgOut, err)
	}
}
