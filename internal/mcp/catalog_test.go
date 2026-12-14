package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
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

func TestGoogleReadCatalog_AllExamplesPassLocalValidation(t *testing.T) {
	t.Parallel()

	cat, err := loadGoogleReadCatalog()
	if err != nil {
		t.Fatalf("loadGoogleReadCatalog: %v", err)
	}

	if len(cat.Operations) != 51 {
		t.Fatalf("expected 51 compiled operations, got %d", len(cat.Operations))
	}

	for i := range cat.Operations {
		op := &cat.Operations[i]
		if len(op.Example) == 0 {
			t.Fatalf("%s missing example", op.ID)
		}

		// Round-trip example through JSON so numbers decode as float64 and slices
		// decode as []any, matching real MCP JSON-RPC arguments.
		rawEx, err := json.Marshal(op.Example)
		if err != nil {
			t.Fatalf("%s marshal example: %v", op.ID, err)
		}

		var ex map[string]any
		if err := json.Unmarshal(rawEx, &ex); err != nil {
			t.Fatalf("%s unmarshal example: %v", op.ID, err)
		}

		if gotOp, _ := ex["op"].(string); gotOp != op.ID {
			t.Fatalf("%s example op = %q, want %q", op.ID, gotOp, op.ID)
		}

		fields, _ := ex["fields"].(string)
		fields = strings.TrimSpace(fields)

		if op.RequiresFields && fields == "" {
			t.Fatalf("%s requires_fields=true but example omits fields", op.ID)
		}

		if fields != "" {
			if !op.SupportsFields {
				t.Fatalf("%s example specifies fields but supports_fields=false", op.ID)
			}

			if !isValidFieldsSpec(fields) {
				t.Fatalf("%s example has invalid fields spec %q", op.ID, fields)
			}
		}

		argsMap, _ := ex["args"].(map[string]any)

		pathVals, queryVals, _, argErr := validateAndCollectArgs(op, argsMap)
		if argErr != nil {
			t.Fatalf("%s example failed validateAndCollectArgs: %+v", op.ID, argErr)
		}

		if _, _, _, urlErr := buildCatalogRequestURL(op, "", pathVals, queryVals); urlErr != nil {
			t.Fatalf("%s example failed buildCatalogRequestURL: %v", op.ID, urlErr)
		}
	}
}

func TestGoogleReadCatalog_ExplicitRequiredParamsEnforced(t *testing.T) {
	t.Parallel()

	cat, err := loadGoogleReadCatalog()
	if err != nil {
		t.Fatalf("loadGoogleReadCatalog: %v", err)
	}

	wantRequired := map[string][]string{
		"gmail.users.history.list":            {"startHistoryId"},
		"people.otherContacts.list":           {"readMask"},
		"people.otherContacts.search":         {"query", "readMask"},
		"people.people.listDirectoryPeople":   {"readMask", "sources"},
		"people.people.searchContacts":        {"query", "readMask"},
		"people.people.searchDirectoryPeople": {"query", "readMask", "sources"},
		"sheets.spreadsheets.values.batchGet": {"ranges", "spreadsheetId"},
	}

	for opID, wantParams := range wantRequired {
		op, ok := cat.lookup(opID)
		if !ok {
			t.Fatalf("expected operation %q in catalog", opID)
		}

		if got := op.requiredParamNames(); !reflect.DeepEqual(got, wantParams) {
			t.Fatalf("%s requiredParamNames() = %v, want %v", opID, got, wantParams)
		}
	}

	wantAnyOf := map[string][][]string{
		"people.people.connections.list": {{"personFields", "requestMask.includeField"}},
		"people.people.get":              {{"personFields", "requestMask.includeField"}},
	}

	for opID, wantGroups := range wantAnyOf {
		op, ok := cat.lookup(opID)
		if !ok {
			t.Fatalf("expected operation %q in catalog", opID)
		}

		if !reflect.DeepEqual(op.RequiredAnyOf, wantGroups) {
			t.Fatalf("%s RequiredAnyOf = %v, want %v", opID, op.RequiredAnyOf, wantGroups)
		}
	}

	wantRequiresFields := []string{
		"drive.about.get",
		"drive.comments.get",
		"drive.comments.list",
		"drive.replies.get",
		"drive.replies.list",
	}

	for _, opID := range wantRequiresFields {
		op, ok := cat.lookup(opID)
		if !ok {
			t.Fatalf("expected operation %q in catalog", opID)
		}

		if !op.RequiresFields {
			t.Fatalf("%s RequiresFields = false, want true", opID)
		}
	}

	var upstreamHits atomic.Int32

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		http.NotFound(w, r)
	})

	scopes := append(allCoreReadScopes(),
		"https://www.googleapis.com/auth/contacts.other.readonly",
		"https://www.googleapis.com/auth/directory.readonly",
	)
	h.seedGoogle(t, "alice", "alice@example.com", scopes)
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. workit_describe reports required_params for all runtime-required ops.
	for opID, wantParams := range wantRequired {
		descSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_describe", map[string]any{
			"op": opID,
		}))

		rawReqParams, ok := descSC["required_params"].([]any)
		if !ok {
			t.Fatalf("%s describe missing required_params: %+v", opID, descSC)
		}

		gotReqList := make([]string, 0, len(rawReqParams))
		for _, item := range rawReqParams {
			gotReqList = append(gotReqList, item.(string))
		}

		if !reflect.DeepEqual(gotReqList, wantParams) {
			t.Fatalf("workit_describe(%s) required_params = %v, want %v", opID, gotReqList, wantParams)
		}

		rawParams, ok := descSC["params"].([]any)
		if !ok {
			t.Fatalf("%s describe missing params: %+v", opID, descSC)
		}

		gotReq := make(map[string]bool)

		for _, item := range rawParams {
			pm := item.(map[string]any)
			if req, _ := pm["required"].(bool); req {
				gotReq[pm["name"].(string)] = true
			}
		}

		for _, reqName := range wantParams {
			if !gotReq[reqName] {
				t.Fatalf("workit_describe(%s) did not mark %q required; got=%v", opID, reqName, gotReq)
			}
		}
	}

	// 2. workit_describe exposes required_any_of in both detail and search views.
	for opID, wantGroups := range wantAnyOf {
		descSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_describe", map[string]any{
			"op": opID,
		}))

		gotGroups := decodeStringMatrix(t, descSC["required_any_of"])
		if !reflect.DeepEqual(gotGroups, wantGroups) {
			t.Fatalf("workit_describe(%s) required_any_of = %v, want %v", opID, gotGroups, wantGroups)
		}
	}

	searchSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_describe", map[string]any{
		"service": "people",
		"limit":   10,
	}))

	foundAnyOfInSearch := 0

	for _, rawOp := range searchSC["operations"].([]any) {
		item := rawOp.(map[string]any)
		if wantGroups, ok := wantAnyOf[item["op"].(string)]; ok {
			gotGroups := decodeStringMatrix(t, item["required_any_of"])
			if !reflect.DeepEqual(gotGroups, wantGroups) {
				t.Fatalf("workit_describe(search) %s required_any_of = %v, want %v", item["op"], gotGroups, wantGroups)
			}

			foundAnyOfInSearch++
		}
	}

	if foundAnyOfInSearch != len(wantAnyOf) {
		t.Fatalf("expected %d required_any_of ops in search results, found %d", len(wantAnyOf), foundAnyOfInSearch)
	}

	// 3. workit_describe exposes requires_fields for Drive ops that mandate fields.
	for _, opID := range wantRequiresFields {
		descSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_describe", map[string]any{
			"op": opID,
		}))
		if reqFields, _ := descSC["requires_fields"].(bool); !reqFields {
			t.Fatalf("workit_describe(%s) expected requires_fields=true, got %+v", opID, descSC)
		}
	}

	// 4. workit_read rejects calls missing required params, mask groups, or required fields with zero upstream HTTP calls.
	env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "h-missing", "op": "gmail.users.history.list", "args": map[string]any{}},
			{"id": "c-missing-both", "op": "people.people.searchContacts", "args": map[string]any{}},
			{"id": "c-missing-mask", "op": "people.people.searchContacts", "args": map[string]any{"query": "alice"}},
			{"id": "c-missing-query", "op": "people.people.searchContacts", "args": map[string]any{"readMask": "names"}},
			{"id": "p-get-missing-mask", "op": "people.people.get", "args": map[string]any{"resourceName": "people/me"}},
			{"id": "p-conn-empty-mask", "op": "people.people.connections.list", "args": map[string]any{"resourceName": "people/me", "personFields": "   "}},
			{"id": "s-batch-missing-ranges", "op": "sheets.spreadsheets.values.batchGet", "args": map[string]any{"spreadsheetId": "sheet-1"}},
			{"id": "d-about-missing-fields", "op": "drive.about.get"},
		},
	}))

	wantHints := []string{
		"startHistoryId",
		"query, readMask",
		"readMask",
		"query",
		"preferred: personFields; alternatives: requestMask.includeField",
		"preferred: personFields; alternatives: requestMask.includeField",
		"ranges",
		"fields",
	}

	for i, res := range env.Results {
		if res.Error == nil || res.Error.Code != errCodeMissingRequiredParam || !strings.Contains(res.Error.Hint, wantHints[i]) {
			t.Fatalf("result[%d] (%s) expected %s mentioning %q, got %+v", i, res.ID, errCodeMissingRequiredParam, wantHints[i], res)
		}
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits when required params are missing, got %d", hits)
	}
}

func decodeStringMatrix(t *testing.T, raw any) [][]string {
	t.Helper()

	outer, ok := raw.([]any)
	if !ok {
		t.Fatalf("expected [][]string JSON array, got %T (%v)", raw, raw)
	}

	out := make([][]string, 0, len(outer))
	for _, rawInner := range outer {
		inner, ok := rawInner.([]any)
		if !ok {
			t.Fatalf("expected inner []string JSON array, got %T (%v)", rawInner, rawInner)
		}

		group := make([]string, 0, len(inner))
		for _, elem := range inner {
			group = append(group, elem.(string))
		}

		out = append(out, group)
	}

	return out
}
