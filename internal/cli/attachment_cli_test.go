package cli_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIAttachmentStreamingListDownloadAndDelete(t *testing.T) {
	setup := newFullDevCLISetup(t)

	workDir := t.TempDir()
	t.Chdir(workDir)

	// 400 KiB payload (> 256 KiB chunk size) verifies multi-frame streaming both ways.
	srcPayload := make([]byte, 400*1024+13)
	if _, err := rand.Read(srcPayload); err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "backup.bin")
	if err := os.WriteFile(srcPath, srcPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := setup.run("attachment", "upload", "GitHub", srcPath, "-o", "json")
	if err != nil {
		t.Fatalf("attachment upload: %v", err)
	}
	var uploaded struct {
		ID       string `json:"id"`
		FileName string `json:"file_name"`
	}
	if jerr := json.Unmarshal([]byte(out), &uploaded); jerr != nil || uploaded.ID == "" || uploaded.FileName != "backup.bin" {
		t.Fatalf("unexpected upload JSON %q (%v)", out, jerr)
	}

	// attachment list and item get both include the attachment.
	listOut, _, err := setup.run("attachment", "list", "GitHub", "-o", "json")
	if err != nil || !strings.Contains(listOut, "backup.bin") {
		t.Fatalf("attachment list = (%q, %v)", listOut, err)
	}
	itemText, _, err := setup.run("item", "get", "GitHub")
	if err != nil || !strings.Contains(itemText, "Attachments") || !strings.Contains(itemText, "backup.bin") {
		t.Fatalf("item get text missing attachments: (%q, %v)", itemText, err)
	}

	// Download to default sanitized filename in cwd -> mode 0600, refuses overwrite without -y.
	if _, _, err := setup.run("attachment", "download", "GitHub", "backup.bin"); err != nil {
		t.Fatalf("attachment download default: %v", err)
	}
	destPath := filepath.Join(workDir, "backup.bin")
	info, err := os.Stat(destPath)
	if err != nil {
		t.Fatalf("stat downloaded file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("downloaded file mode = %04o, want 0600", info.Mode().Perm())
	}
	gotBytes, err := os.ReadFile(destPath)
	if err != nil || !bytes.Equal(gotBytes, srcPayload) {
		t.Fatalf("downloaded bytes mismatch: len=%d want=%d (%v)", len(gotBytes), len(srcPayload), err)
	}

	if _, _, err := setup.run("attachment", "download", "GitHub", "backup.bin"); err == nil {
		t.Fatal("expected overwrite refusal without -y/--force")
	}
	if _, _, err := setup.run("attachment", "download", "GitHub", "backup.bin", "-y"); err != nil {
		t.Fatalf("attachment download -y overwrite: %v", err)
	}

	// Download to stdout (--out -) outputs exact binary payload.
	stdoutRaw, _, err := setup.run("attachment", "download", "GitHub", "backup.bin", "--out", "-")
	if err != nil || !bytes.Equal([]byte(stdoutRaw), srcPayload) {
		t.Fatalf("attachment download --out - mismatch: len=%d want=%d (%v)", len(stdoutRaw), len(srcPayload), err)
	}

	// Delete attachment and confirm list is empty.
	if _, _, err := setup.run("attachment", "delete", "GitHub", "backup.bin", "-y"); err != nil {
		t.Fatalf("attachment delete: %v", err)
	}
	listAfter, _, err := setup.run("attachment", "list", "GitHub")
	if err != nil || !strings.Contains(listAfter, "No attachments") {
		t.Fatalf("expected empty attachment list after delete, got (%q, %v)", listAfter, err)
	}
}
