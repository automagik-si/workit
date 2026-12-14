package mcp

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var allowedTestGoogleScopes = map[string]struct{}{
	"https://www.googleapis.com/auth/drive":                   {},
	"https://www.googleapis.com/auth/drive.readonly":          {},
	"https://www.googleapis.com/auth/drive.file":              {},
	"https://www.googleapis.com/auth/gmail.modify":            {},
	"https://www.googleapis.com/auth/gmail.readonly":          {},
	"https://www.googleapis.com/auth/calendar":                {},
	"https://www.googleapis.com/auth/calendar.readonly":       {},
	"https://www.googleapis.com/auth/documents":               {},
	"https://www.googleapis.com/auth/documents.readonly":      {},
	"https://www.googleapis.com/auth/spreadsheets":            {},
	"https://www.googleapis.com/auth/spreadsheets.readonly":   {},
	"https://www.googleapis.com/auth/presentations":           {},
	"https://www.googleapis.com/auth/presentations.readonly":  {},
	"https://www.googleapis.com/auth/tasks":                   {},
	"https://www.googleapis.com/auth/tasks.readonly":          {},
	"https://www.googleapis.com/auth/contacts":                {},
	"https://www.googleapis.com/auth/contacts.readonly":       {},
	"https://www.googleapis.com/auth/contacts.other.readonly": {},
	"https://www.googleapis.com/auth/directory.readonly":      {},
	"https://www.googleapis.com/auth/userinfo.email":          {},
	"https://www.googleapis.com/auth/userinfo.profile":        {},
}

func TestGoogleReadCatalog_IntegrityAndPolicy(t *testing.T) {
	t.Parallel()

	cat, err := loadGoogleReadCatalog()
	if err != nil {
		t.Fatalf("loadGoogleReadCatalog: %v", err)
	}

	if cat.SchemaVersion != googleReadCatalogSchemaVersion {
		t.Fatalf("schema_version = %q, want %q", cat.SchemaVersion, googleReadCatalogSchemaVersion)
	}

	if cat.SDKModule != "google.golang.org/api" || strings.TrimSpace(cat.SDKVersion) == "" {
		t.Fatalf("unexpected sdk metadata: module=%q version=%q", cat.SDKModule, cat.SDKVersion)
	}

	if len(cat.CatalogHash) != 64 {
		t.Fatalf("expected 64-char sha256 catalog_hash, got %q", cat.CatalogHash)
	}

	computedHash, err := computeGoogleCatalogHash(cat)
	if err != nil {
		t.Fatalf("computeGoogleCatalogHash: %v", err)
	}

	if computedHash != cat.CatalogHash {
		t.Fatalf("catalog_hash mismatch: stored=%s computed=%s", cat.CatalogHash, computedHash)
	}

	servicesSeen := make(map[string]int)

	for _, op := range cat.Operations {
		servicesSeen[op.Service]++

		if op.HTTPMethod != "GET" {
			t.Fatalf("operation %s has non-GET method %q", op.ID, op.HTTPMethod)
		}

		if strings.HasPrefix(op.ID, "gmail.users.settings.") ||
			strings.HasSuffix(op.ID, ".watch") ||
			strings.HasSuffix(op.ID, ".stop") {
			t.Fatalf("excluded operation leaked into catalog: %s", op.ID)
		}

		if len(op.Scopes) == 0 {
			t.Fatalf("operation %s has empty scopes", op.ID)
		}

		for _, scope := range op.Scopes {
			if _, ok := allowedTestGoogleScopes[scope]; !ok {
				t.Fatalf("operation %s contains unapproved scope %q", op.ID, scope)
			}
		}

		if op.Service == "gmail" {
			userParam, ok := op.paramsByName["userId"]
			if !ok {
				t.Fatalf("gmail operation %s missing userId param", op.ID)
			}

			if userParam.ServerInjected != "me" || userParam.Required {
				t.Fatalf("gmail operation %s userId must be server_injected=me and required=false, got %+v", op.ID, userParam)
			}
		}
	}

	for _, wantSvc := range []string{"calendar", "docs", "drive", "gmail", "people", "sheets", "slides", "tasks"} {
		if servicesSeen[wantSvc] == 0 {
			t.Fatalf("expected service %q in compiled catalog, got counts=%v", wantSvc, servicesSeen)
		}
	}

	for _, wantOp := range []string{
		"drive.files.list",
		"gmail.users.messages.get",
		"calendar.events.list",
		"docs.documents.get",
		"sheets.spreadsheets.values.batchGet",
		"slides.presentations.get",
		"tasks.tasks.list",
		"people.people.connections.list",
	} {
		if _, ok := cat.lookup(wantOp); !ok {
			t.Fatalf("expected required operation %q in catalog", wantOp)
		}
	}
}

func TestGoogleReadCatalog_ZeroDriftAgainstPinnedSDK(t *testing.T) {
	ctx := context.Background()

	listCmd := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}\n{{.Version}}", "google.golang.org/api")

	out, err := listCmd.Output()
	if err != nil {
		t.Skipf("google.golang.org/api module not available on disk: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		t.Skip("google.golang.org/api module metadata incomplete")
	}

	apiDir := strings.TrimSpace(lines[0])
	sdkVer := strings.TrimSpace(lines[1])

	if _, statErr := os.Stat(filepath.Join(apiDir, "drive", "v3", "drive-api.json")); statErr != nil {
		t.Skipf("discovery json not present in module dir %s: %v", apiDir, statErr)
	}

	tmpOut := filepath.Join(t.TempDir(), "catalog_google.json")

	genCmd := exec.CommandContext(ctx, "go", "run", "./cataloggen", "-api-dir", apiDir, "-sdk-version", sdkVer, "-out", tmpOut)
	if combined, runErr := genCmd.CombinedOutput(); runErr != nil {
		t.Fatalf("cataloggen failed: %v\n%s", runErr, string(combined))
	}

	generated, err := os.ReadFile(tmpOut)
	if err != nil {
		t.Fatalf("read generated catalog: %v", err)
	}

	if !bytes.Equal(generated, embeddedGoogleReadCatalogJSON) {
		t.Fatalf("embedded catalog_google.json drifted from pinned google.golang.org/api@%s; run `go generate ./internal/mcp/...`", sdkVer)
	}
}
