package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/automagik-si/workit/internal/mcp/writepolicy"
)

func TestGoogleWriteCatalog_IntegrityAndPolicy(t *testing.T) {
	t.Parallel()

	readCat, err := loadGoogleReadCatalog()
	if err != nil {
		t.Fatalf("loadGoogleReadCatalog: %v", err)
	}

	if len(readCat.Operations) != 51 {
		t.Fatalf("expected 51 read operations, got %d", len(readCat.Operations))
	}

	writeCat, err := loadGoogleWriteCatalog()
	if err != nil {
		t.Fatalf("loadGoogleWriteCatalog: %v", err)
	}

	if writeCat.SchemaVersion != writepolicy.SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", writeCat.SchemaVersion, writepolicy.SchemaVersion)
	}

	if writeCat.SDKModule != "google.golang.org/api" || strings.TrimSpace(writeCat.SDKVersion) == "" {
		t.Fatalf("unexpected sdk metadata: module=%q version=%q", writeCat.SDKModule, writeCat.SDKVersion)
	}

	if len(writeCat.CatalogHash) != 64 {
		t.Fatalf("expected 64-char sha256 catalog_hash, got %q", writeCat.CatalogHash)
	}

	if len(writeCat.Operations) != 10 {
		t.Fatalf("expected exactly 10 write operations, got %d", len(writeCat.Operations))
	}

	computedHash, err := computeGoogleWriteCatalogHash(writeCat)
	if err != nil {
		t.Fatalf("computeGoogleWriteCatalogHash: %v", err)
	}

	if computedHash != writeCat.CatalogHash {
		t.Fatalf("catalog_hash mismatch: stored=%s computed=%s", writeCat.CatalogHash, computedHash)
	}

	for _, op := range writeCat.Operations {
		if _, overlaps := readCat.lookup(op.ID); overlaps {
			t.Fatalf("write operation %q overlaps read catalog", op.ID)
		}

		if op.HTTPMethod == http.MethodGet {
			t.Fatalf("write operation %q must not be HTTP GET", op.ID)
		}

		if len(op.Scopes) == 0 {
			t.Fatalf("write operation %q has empty scopes", op.ID)
		}

		if !writepolicy.IsKnownBodyValidator(op.BodyValidator) {
			t.Fatalf("write operation %q has unknown body validator %q", op.ID, op.BodyValidator)
		}

		if strings.TrimSpace(op.Description) == "" || strings.HasSuffix(op.Description, "...") {
			t.Fatalf("write operation %q must have complete policy description, got %q", op.ID, op.Description)
		}
	}

	// Ensure Slides/Docs create descriptions match the closed title-only subset.
	if slidesCreate, ok := writeCat.lookup("slides.presentations.create"); !ok ||
		strings.Contains(slidesCreate.Description, "are ignored") ||
		strings.Contains(slidesCreate.Description, "If a `presentationId` is provided") {
		t.Fatalf("slides.presentations.create description drifted from closed subset: %+v", slidesCreate)
	}

	if docsCreate, ok := writeCat.lookup("docs.documents.create"); !ok ||
		strings.Contains(docsCreate.Description, "are ignored") {
		t.Fatalf("docs.documents.create description drifted from closed subset: %+v", docsCreate)
	}

	// Slides batchUpdate must explicitly reject drive.readonly, spreadsheets, and spreadsheets.readonly.
	slidesBatch, ok := writeCat.lookup("slides.presentations.batchUpdate")
	if !ok {
		t.Fatal("missing slides.presentations.batchUpdate")
	}

	for _, forbidden := range []string{
		"https://www.googleapis.com/auth/drive.readonly",
		"https://www.googleapis.com/auth/spreadsheets",
		"https://www.googleapis.com/auth/spreadsheets.readonly",
	} {
		if slices.Contains(slidesBatch.Scopes, forbidden) {
			t.Fatalf("slides.presentations.batchUpdate must not accept scope %q", forbidden)
		}
	}
}

func TestGoogleCatalogs_ZeroDriftBothReadAndWriteAgainstPinnedSDK(t *testing.T) {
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

	if _, statErr := os.Stat(filepath.Join(apiDir, "slides", "v1", "slides-api.json")); statErr != nil {
		t.Skipf("discovery json not present in module dir %s: %v", apiDir, statErr)
	}

	tmpDir := t.TempDir()

	// 1. Regenerate read catalog (default and explicit -kind read) and verify byte equality.
	readOut := filepath.Join(tmpDir, "catalog_google.json")
	readCmd := exec.CommandContext(ctx, "go", "run", "./cataloggen", "-kind", "read", "-api-dir", apiDir, "-sdk-version", sdkVer, "-out", readOut)

	if combined, runErr := readCmd.CombinedOutput(); runErr != nil {
		t.Fatalf("cataloggen -kind read failed: %v\n%s", runErr, string(combined))
	}

	genRead, err := os.ReadFile(readOut)
	if err != nil {
		t.Fatalf("read generated read catalog: %v", err)
	}

	if !bytes.Equal(genRead, embeddedGoogleReadCatalogJSON) {
		t.Fatalf("embedded catalog_google.json drifted from pinned google.golang.org/api@%s", sdkVer)
	}

	// 2. Regenerate write catalog (-kind write) and verify byte equality.
	writeOut := filepath.Join(tmpDir, "catalog_google_write.json")
	writeCmd := exec.CommandContext(ctx, "go", "run", "./cataloggen", "-kind", "write", "-api-dir", apiDir, "-sdk-version", sdkVer, "-out", writeOut)

	if combined, runErr := writeCmd.CombinedOutput(); runErr != nil {
		t.Fatalf("cataloggen -kind write failed: %v\n%s", runErr, string(combined))
	}

	genWrite, err := os.ReadFile(writeOut)
	if err != nil {
		t.Fatalf("read generated write catalog: %v", err)
	}

	if !bytes.Equal(genWrite, embeddedGoogleWriteCatalogJSON) {
		t.Fatalf("embedded catalog_google_write.json drifted from pinned google.golang.org/api@%s; run `go generate ./internal/mcp/...`", sdkVer)
	}
}

func TestGoogleWriteCatalog_TamperAndPolicyDriftRejection(t *testing.T) {
	t.Parallel()

	readCat, err := loadGoogleReadCatalog()
	if err != nil {
		t.Fatalf("loadGoogleReadCatalog: %v", err)
	}

	marshalWithRecomputedHash := func(t *testing.T, cat googleWriteCatalog) []byte {
		t.Helper()

		h, hashErr := computeGoogleWriteCatalogHash(&cat)
		if hashErr != nil {
			t.Fatalf("computeGoogleWriteCatalogHash: %v", hashErr)
		}

		cat.CatalogHash = h

		raw, mErr := json.Marshal(cat)
		if mErr != nil {
			t.Fatalf("marshal catalog: %v", mErr)
		}

		return raw
	}

	cloneBase := func(t *testing.T) googleWriteCatalog {
		t.Helper()

		var cat googleWriteCatalog
		if uErr := json.Unmarshal(embeddedGoogleWriteCatalogJSON, &cat); uErr != nil {
			t.Fatalf("unmarshal base write catalog: %v", uErr)
		}

		return cat
	}

	t.Run("digest tamper rejected", func(t *testing.T) {
		t.Parallel()

		cat := cloneBase(t)
		cat.Operations[0].Description += " tampered"

		raw, _ := json.Marshal(cat)
		if _, parseErr := parseGoogleWriteCatalog(raw, readCat); !errors.Is(parseErr, errWriteCatalogIntegrity) {
			t.Fatalf("expected errWriteCatalogIntegrity on digest tamper, got %v", parseErr)
		}
	})

	driftCases := []struct {
		name   string
		mutate func(cat *googleWriteCatalog)
	}{
		{
			name: "wrong schema version with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.SchemaVersion = "workit.google_write_catalog.v2"
			},
		},
		{
			name: "wrong origin with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].Origin = "https://evil.googleapis.com"
			},
		},
		{
			name: "wrong HTTP method with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].HTTPMethod = http.MethodDelete
			},
		},
		{
			name: "wrong request_ref with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].RequestRef = "ArbitraryRequest"
			},
		},
		{
			name: "disallowed scope added with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				for i := range cat.Operations {
					if cat.Operations[i].ID == "slides.presentations.batchUpdate" {
						cat.Operations[i].Scopes = append(cat.Operations[i].Scopes, "https://www.googleapis.com/auth/drive.readonly")
					}
				}
			},
		},
		{
			name: "empty scopes with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].Scopes = nil
			},
		},
		{
			name: "unknown body validator with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].BodyValidator = "passthrough_any"
			},
		},
		{
			name: "extra query param with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].Params = append(cat.Operations[0].Params, catalogParam{
					Name:     "includeValuesInResponse",
					Location: "query",
					Type:     "boolean",
				})
			},
		},
		{
			name: "duplicate operation ID with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[1].ID = cat.Operations[0].ID
			},
		},
		{
			name: "overlapping read catalog ID with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations[0].ID = "drive.files.list"
			},
		},
		{
			name: "missing operation count mismatch with recomputed hash",
			mutate: func(cat *googleWriteCatalog) {
				cat.Operations = cat.Operations[:len(cat.Operations)-1]
			},
		},
	}

	for _, tc := range driftCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cat := cloneBase(t)
			tc.mutate(&cat)

			raw := marshalWithRecomputedHash(t, cat)
			if _, parseErr := parseGoogleWriteCatalog(raw, readCat); !errors.Is(parseErr, errWriteCatalogIntegrity) {
				t.Fatalf("expected errWriteCatalogIntegrity for %s, got %v", tc.name, parseErr)
			}
		})
	}
}

func TestGoogleWriteCatalog_AllExamplesPassStrictLocalValidation(t *testing.T) {
	t.Parallel()

	writeCat, err := loadGoogleWriteCatalog()
	if err != nil {
		t.Fatalf("loadGoogleWriteCatalog: %v", err)
	}

	for i := range writeCat.Operations {
		op := &writeCat.Operations[i]

		rawExample, err := json.Marshal(op.Example)
		if err != nil {
			t.Fatalf("%s marshal example: %v", op.ID, err)
		}

		env, decErr := decodeStrictApplyEnvelope(rawExample)
		if decErr != nil {
			t.Fatalf("%s example failed decodeStrictApplyEnvelope: %v", op.ID, decErr)
		}

		if env.op != op.ID || !env.dryRun {
			t.Fatalf("%s example must target %s with dry_run=true, got op=%q dry_run=%v", op.ID, op.ID, env.op, env.dryRun)
		}

		pathVals, queryVals, _, paramErr := validateApplyArgs(op, env.args)
		if paramErr != nil {
			t.Fatalf("%s example failed validateApplyArgs: %v", op.ID, paramErr)
		}

		if _, urlErr := buildWriteRequestURL(op, pathVals, queryVals); urlErr != nil {
			t.Fatalf("%s example failed buildWriteRequestURL: %v", op.ID, urlErr)
		}

		if bodyErr := validateWriteBody(op.BodyValidator, env.body); bodyErr != nil {
			t.Fatalf("%s example failed validateWriteBody: %v", op.ID, bodyErr)
		}

		compacted, compactErr := compactStrictJSON(env.body)
		if compactErr != nil || len(compacted) == 0 || len(compacted) > maxApplyBodyBytes {
			t.Fatalf("%s example failed compaction: err=%v len=%d", op.ID, compactErr, len(compacted))
		}
	}
}
