package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errTestRawTransport = errors.New("RAW_TRANSPORT_URL_MARKER https://slides.googleapis.com?tok=tok-1")

type trackingReadCloser struct {
	io.Reader
	closed atomic.Bool
}

func (t *trackingReadCloser) Close() error {
	t.closed.Store(true)
	return nil
}

type applyTestHarness struct {
	srv          *Server
	priv         ed25519.PrivateKey
	store        *MemoryTokenStore
	refreshCalls atomic.Int32
	apiCalls     atomic.Int32
	mu           sync.Mutex
	lastAPIReq   *capturedWriteReq
	refreshFn    func(*http.Request) (*http.Response, error)
	apiFn        func(*http.Request) (*http.Response, error)
}

type capturedWriteReq struct {
	Method        string
	URL           string
	Scheme        string
	Host          string
	EscapedPath   string
	RawQuery      string
	Accept        string
	ContentType   string
	Authorization string
	HasGetBody    bool
	Body          string
}

func newApplyTestHarness(t *testing.T) *applyTestHarness {
	t.Helper()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	h := &applyTestHarness{
		priv:  priv,
		store: store,
	}

	h.refreshFn = func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, map[string]any{
			"access_token": "tok-1",
			"token_type":   "Bearer",
			"expires_in":   3600,
		}), nil
	}

	h.apiFn = func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, map[string]any{"id": "res-1"}), nil
	}

	srv, err := NewServer(Config{
		BaseURL:            DefaultResourceURL,
		ResourceURL:        DefaultResourceURL,
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "cid-1",
		GoogleClientSecret: "val-1",
		// Intentionally populate override endpoints to prove workit_apply ignores them.
		GoogleTokenURL:    "http://override.invalid/token",
		GoogleAPIEndpoint: "http://override.invalid/api",
		MasterKey:         testMasterKey(t),
		TokenStore:        store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.tools.providers.googleWriteBaseTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "oauth2.googleapis.com" && req.URL.Path == "/token" {
			h.refreshCalls.Add(1)
			return h.refreshFn(req)
		}

		h.apiCalls.Add(1)

		var bodyBytes []byte
		if req.Body != nil {
			bodyBytes, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
		}

		h.mu.Lock()
		h.lastAPIReq = &capturedWriteReq{
			Method:        req.Method,
			URL:           req.URL.String(),
			Scheme:        req.URL.Scheme,
			Host:          req.URL.Host,
			EscapedPath:   req.URL.EscapedPath(),
			RawQuery:      req.URL.RawQuery,
			Accept:        req.Header.Get("Accept"),
			ContentType:   req.Header.Get("Content-Type"),
			Authorization: req.Header.Get("Authorization"),
			HasGetBody:    req.GetBody != nil,
			Body:          string(bodyBytes),
		}
		fn := h.apiFn
		h.mu.Unlock()

		return fn(req)
	})

	h.srv = srv

	return h
}

func jsonHTTPResponse(status int, payload any) *http.Response {
	raw, _ := json.Marshal(payload)

	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func (h *applyTestHarness) seedGoogleCred(t *testing.T, account string, scopes, confirmed []string) {
	t.Helper()

	if err := h.store.Put(context.Background(), StoredCredential{
		Tenant:          TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
		Provider:        ProviderGoogle,
		Account:         account,
		Scopes:          scopes,
		ConfirmedScopes: confirmed,
		RefreshToken:    "ref-1",
	}); err != nil {
		t.Fatalf("seedGoogleCred: %v", err)
	}
}

func callMCPToolRaw(t *testing.T, srv *Server, bearer, sessID, toolName, rawArgsJSON string) jsonRPCResponse {
	t.Helper()

	payload := `{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":` +
		strconvQuote(toolName) + `,"arguments":` + rawArgsJSON + `}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(headerMCPSessionID, sessID)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call %s HTTP = %d (%s)", toolName, rec.Code, rec.Body.String())
	}

	var resp jsonRPCResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode tools/call response: %v", err)
	}

	return resp
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func decodeApplyError(t *testing.T, resp jsonRPCResponse) (map[string]any, string) {
	t.Helper()

	if resp.Error != nil {
		t.Fatalf("expected MCP tool error (isError=true), got JSON-RPC error: %+v", resp.Error)
	}

	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}

	var toolRes struct {
		Content           []mcpToolContent `json:"content"`
		StructuredContent map[string]any   `json:"structuredContent"`
		IsError           bool             `json:"isError"`
	}
	if err := json.Unmarshal(raw, &toolRes); err != nil {
		t.Fatalf("unmarshal tool result: %v", err)
	}

	if !toolRes.IsError {
		t.Fatalf("expected isError=true, got %+v", toolRes)
	}

	if len(toolRes.Content) != 1 || toolRes.Content[0].Type != "text" {
		t.Fatalf("expected single text content entry, got %+v", toolRes.Content)
	}

	if toolRes.StructuredContent == nil {
		t.Fatalf("expected structuredContent on safe tool error, got nil (text=%s)", toolRes.Content[0].Text)
	}

	// Verify content[0].text and structuredContent carry identical JSON!
	var textParsed map[string]any
	if err := json.Unmarshal([]byte(toolRes.Content[0].Text), &textParsed); err != nil {
		t.Fatalf("content[0].text is not valid JSON: %v (%s)", err, toolRes.Content[0].Text)
	}

	scBytes, _ := json.Marshal(toolRes.StructuredContent)
	textNormBytes, _ := json.Marshal(textParsed)

	if !bytes.Equal(scBytes, textNormBytes) {
		t.Fatalf("content[0].text and structuredContent differ:\ntext=%s\nsc  =%s", textNormBytes, scBytes)
	}

	return toolRes.StructuredContent, toolRes.Content[0].Text
}

func TestWorkitApply_ZeroCallPathsAndStrictValidation(t *testing.T) {
	t.Parallel()

	h := newApplyTestHarness(t)
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. No connected account -> zero Google calls, preview returns authorized=false + no_connected_account.
	noAcctSC, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
		"op":      "slides.presentations.create",
		"body":    map[string]any{"title": "Deck A"},
		"dry_run": true,
	}))
	if noAcctSC["authorized"] != false || noAcctSC["outcome"] != outcomeNotSent {
		t.Fatalf("unexpected no-account preview: %+v", noAcctSC)
	}

	if errMap := noAcctSC["error"].(map[string]any); errMap["code"] != applyErrNoAccount || errMap["retryable"] != false {
		t.Fatalf("unexpected no-account error: %+v", errMap)
	}

	// 2. Legacy credential with empty ConfirmedScopes (even though Scopes has presentations!) -> missing_scope, 0 calls.
	h.seedGoogleCred(t, "acc-1@example.com",
		[]string{"https://www.googleapis.com/auth/presentations", "https://www.googleapis.com/auth/drive"},
		nil,
	)

	legacySC, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
		"op":      "slides.presentations.create",
		"body":    map[string]any{"title": "Deck A"},
		"dry_run": true,
	}))
	if legacySC["authorized"] != false || legacySC["outcome"] != outcomeNotSent {
		t.Fatalf("legacy row must not authorize apply: %+v", legacySC)
	}

	errObj := legacySC["error"].(map[string]any)
	if errObj["code"] != applyErrMissingScope || !strings.Contains(errObj["hint"].(string), "workit_connect_provider") || !strings.Contains(errObj["hint"].(string), "drive_file") {
		t.Fatalf("unexpected legacy missing_scope error: %+v", errObj)
	}

	// 3. Readonly-only AND spreadsheet-only confirmed grants on slides.presentations.batchUpdate -> missing_scope, 0 calls.
	h.seedGoogleCred(t, "acc-1@example.com",
		[]string{"https://www.googleapis.com/auth/presentations.readonly", "https://www.googleapis.com/auth/drive.readonly", "https://www.googleapis.com/auth/spreadsheets"},
		[]string{"https://www.googleapis.com/auth/presentations.readonly", "https://www.googleapis.com/auth/drive.readonly", "https://www.googleapis.com/auth/spreadsheets", "https://www.googleapis.com/auth/spreadsheets.readonly"},
	)

	slidesDeniedSC, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
		"op":   "slides.presentations.batchUpdate",
		"args": map[string]any{"presentationId": "deck-1"},
		"body": map[string]any{
			"requests": []any{
				map[string]any{
					"replaceAllText": map[string]any{
						"containsText": map[string]any{"text": "A", "matchCase": true},
						"replaceText":  "B",
					},
				},
			},
		},
		"dry_run": false,
	}))
	if slidesDeniedSC["outcome"] != outcomeNotSent || slidesDeniedSC["error"].(map[string]any)["code"] != applyErrMissingScope {
		t.Fatalf("spreadsheet/readonly grant must fail slides.presentations.batchUpdate: %+v", slidesDeniedSC)
	}

	// 4. Ambiguous multiple connected accounts -> multiple_connected_accounts, 0 calls.
	h.seedGoogleCred(t, "acc-2@example.com",
		[]string{"https://www.googleapis.com/auth/presentations"},
		[]string{"https://www.googleapis.com/auth/presentations"},
	)

	ambigSC, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
		"op":      "slides.presentations.create",
		"body":    map[string]any{"title": "Deck A"},
		"dry_run": true,
	}))
	if ambigSC["outcome"] != outcomeNotSent || ambigSC["error"].(map[string]any)["code"] != applyErrMultipleAccounts {
		t.Fatalf("expected multiple_connected_accounts, got %+v", ambigSC)
	}

	// 5. Authorized preview (dry_run: true) returns EXACT 8 keys and makes 0 calls.
	previewSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
		"account": "acc-2@example.com",
		"op":      "slides.presentations.batchUpdate",
		"args":    map[string]any{"presentationId": "deck-1"},
		"body": map[string]any{
			"requests": []any{
				map[string]any{
					"replaceAllText": map[string]any{
						"containsText":  map[string]any{"text": "Q3", "matchCase": true},
						"replaceText":   "Q4",
						"pageObjectIds": []string{"slide-1"},
					},
				},
			},
			"writeControl": map[string]any{"requiredRevisionId": "rev-1"},
		},
		"dry_run": true,
	}))

	wantKeys := []string{"dry_run", "op", "http_method", "url_template", "required_scopes", "authorized", "body_bytes", "params"}
	if len(previewSC) != len(wantKeys) {
		t.Fatalf("preview must have exact %d keys, got %d: %+v", len(wantKeys), len(previewSC), previewSC)
	}

	for _, k := range wantKeys {
		if _, ok := previewSC[k]; !ok {
			t.Fatalf("preview missing key %q: %+v", k, previewSC)
		}
	}

	if previewSC["dry_run"] != true || previewSC["authorized"] != true || previewSC["http_method"] != "POST" ||
		previewSC["url_template"] != "https://slides.googleapis.com/v1/presentations/{presentationId}:batchUpdate" {
		t.Fatalf("unexpected preview fields: %+v", previewSC)
	}

	// Ensure body, expanded URL, headers, and account token are absent from preview.
	for _, forbiddenKey := range []string{"body", "url", "headers", "token", "account"} {
		if _, leaked := previewSC[forbiddenKey]; leaked {
			t.Fatalf("preview must not contain key %q: %+v", forbiddenKey, previewSC)
		}
	}

	// 6. Cross-dispatch rejection: read op passed to workit_apply, write op passed to workit_read.
	crossSC, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
		"account": "acc-2@example.com",
		"op":      "drive.files.list",
		"body":    map[string]any{"title": "X"},
		"dry_run": true,
	}))
	if crossSC["error"].(map[string]any)["code"] != applyErrUnknownOp {
		t.Fatalf("read op in workit_apply must return unknown_operation, got %+v", crossSC)
	}

	readEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"account": "acc-2@example.com",
		"calls":   []map[string]any{{"id": "c1", "op": "slides.presentations.create"}},
	}))
	if len(readEnv.Results) != 1 || readEnv.Results[0].Error == nil || readEnv.Results[0].Error.Code != "unknown_operation" {
		t.Fatalf("write op in workit_read must return unknown_operation, got %+v", readEnv)
	}

	// 7. Strict JSON decoder & closed body / param rejections.
	invalidPayloads := []struct {
		name     string
		rawJSON  string
		wantCode string
	}{
		{
			name:     "missing dry_run",
			rawJSON:  `{"op":"slides.presentations.create","body":{"title":"Deck"}}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "string dry_run coercion rejected",
			rawJSON:  `{"op":"slides.presentations.create","body":{"title":"Deck"},"dry_run":"false"}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "null dry_run rejected",
			rawJSON:  `{"op":"slides.presentations.create","body":{"title":"Deck"},"dry_run":null}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "duplicate top-level key",
			rawJSON:  `{"op":"slides.presentations.create","op":"docs.documents.create","body":{"title":"Deck"},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "duplicate nested key in body",
			rawJSON:  `{"op":"slides.presentations.create","body":{"title":"A","title":"B"},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "duplicate nested key in args",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"d1","documentId":"d2"},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "unknown top-level field",
			rawJSON:  `{"op":"slides.presentations.create","body":{"title":"Deck"},"dry_run":true,"calls":[]}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "array input rejected",
			rawJSON:  `[{"op":"slides.presentations.create","body":{"title":"Deck"},"dry_run":true}]`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "blank account rejected",
			rawJSON:  `{"account":"   ","op":"slides.presentations.create","body":{"title":"Deck"},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Task.deleted rejected",
			rawJSON:  `{"op":"tasks.tasks.patch","args":{"tasklist":"@default","task":"t1"},"body":{"deleted":true},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Task.hidden rejected",
			rawJSON:  `{"op":"tasks.tasks.insert","args":{"tasklist":"@default"},"body":{"title":"T","hidden":true},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Task.id rejected",
			rawJSON:  `{"op":"tasks.tasks.insert","args":{"tasklist":"@default"},"body":{"title":"T","id":"x"},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Task.assignmentInfo rejected",
			rawJSON:  `{"op":"tasks.tasks.patch","args":{"tasklist":"@default","task":"t1"},"body":{"assignmentInfo":{}},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Task.due invalid RFC 3339 rejected",
			rawJSON:  `{"op":"tasks.tasks.insert","args":{"tasklist":"@default"},"body":{"title":"T","due":"2026-12-20"},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Task.patch empty body rejected",
			rawJSON:  `{"op":"tasks.tasks.patch","args":{"tasklist":"@default","task":"t1"},"body":{},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Sheets missing valueInputOption",
			rawJSON:  `{"op":"sheets.spreadsheets.values.update","args":{"spreadsheetId":"s1","range":"Sheet1!A1"},"body":{"values":[["x"]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Sheets INPUT_VALUE_OPTION_UNSPECIFIED rejected",
			rawJSON:  `{"op":"sheets.spreadsheets.values.update","args":{"spreadsheetId":"s1","range":"Sheet1!A1","valueInputOption":"INPUT_VALUE_OPTION_UNSPECIFIED"},"body":{"values":[["x"]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Sheets includeValuesInResponse query rejected",
			rawJSON:  `{"op":"sheets.spreadsheets.values.update","args":{"spreadsheetId":"s1","range":"Sheet1!A1","valueInputOption":"RAW","includeValuesInResponse":"true"},"body":{"values":[["x"]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Sheets range in body rejected",
			rawJSON:  `{"op":"sheets.spreadsheets.values.update","args":{"spreadsheetId":"s1","range":"Sheet1!A1","valueInputOption":"RAW"},"body":{"range":"Sheet1!A1","values":[["x"]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Sheets null cell rejected",
			rawJSON:  `{"op":"sheets.spreadsheets.values.update","args":{"spreadsheetId":"s1","range":"Sheet1!A1","valueInputOption":"RAW"},"body":{"values":[[null]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Slides disallowed deleteObject variant",
			rawJSON:  `{"op":"slides.presentations.batchUpdate","args":{"presentationId":"p1"},"body":{"requests":[{"deleteObject":{"objectId":"o1"}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Slides two variants in single request item",
			rawJSON:  `{"op":"slides.presentations.batchUpdate","args":{"presentationId":"p1"},"body":{"requests":[{"replaceAllText":{"containsText":{"text":"a","matchCase":true},"replaceText":"b"},"insertText":{"objectId":"o1","insertionIndex":0,"text":"x"}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Slides negative insertionIndex",
			rawJSON:  `{"op":"slides.presentations.batchUpdate","args":{"presentationId":"p1"},"body":{"requests":[{"insertText":{"objectId":"o1","insertionIndex":-1,"text":"x"}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Docs location index 0 rejected",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"d1"},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":0}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Docs targetRevisionId rejected",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"d1"},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}],"writeControl":{"targetRevisionId":"r1"}},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Path traversal dot-dot rejected",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"../other"},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Standalone dot segment rejected on documentId",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"."},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Standalone dot-dot segment rejected on documentId",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":".."},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Standalone dot segment rejected on Sheets range",
			rawJSON:  `{"op":"sheets.spreadsheets.values.update","args":{"spreadsheetId":"s1","range":".","valueInputOption":"RAW"},"body":{"values":[["x"]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Standalone dot-dot segment rejected on Sheets range",
			rawJSON:  `{"op":"sheets.spreadsheets.values.append","args":{"spreadsheetId":"s1","range":"..","valueInputOption":"RAW"},"body":{"values":[["x"]]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Path pre-escape %2f rejected",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"a%2fb"},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
		{
			name:     "Path delimiter ? rejected",
			rawJSON:  `{"op":"docs.documents.batchUpdate","args":{"documentId":"a?b=1"},"body":{"requests":[{"insertText":{"text":"hi","location":{"index":1}}}]},"dry_run":true}`,
			wantCode: errCodeInvalidArguments,
		},
	}

	for _, tc := range invalidPayloads {
		sc, _ := decodeApplyError(t, callMCPToolRaw(t, h.srv, tok, sess, "workit_apply", tc.rawJSON))
		if sc["outcome"] != outcomeNotSent {
			t.Fatalf("%s: outcome = %v, want not_sent", tc.name, sc["outcome"])
		}

		if gotCode := sc["error"].(map[string]any)["code"]; gotCode != tc.wantCode {
			t.Fatalf("%s: error.code = %v, want %q (%+v)", tc.name, gotCode, tc.wantCode, sc)
		}
	}

	// 8. Oversized compacted body (> 1 MiB) tested directly via toolRegistry.call (bypassing HTTP 1 MiB envelope limit).
	bigTitle := strings.Repeat("a", maxApplyBodyBytes+32)
	bigPayload, _ := json.Marshal(map[string]any{
		"account": "acc-2@example.com",
		"op":      "slides.presentations.create",
		"body":    map[string]any{"title": bigTitle},
		"dry_run": true,
	})

	bigRes, errCode, callErr := h.srv.tools.call(
		context.Background(),
		TokenClaims{Issuer: DefaultUpstreamIssuer, Subject: "alice", Scopes: []string{scopeRead, scopeWrite}},
		mcpProfileFull,
		"workit_apply",
		bigPayload,
	)
	if callErr != nil || errCode != 0 || !bigRes.IsError {
		t.Fatalf("expected safe tool error for oversized body, got res=%+v code=%d err=%v", bigRes, errCode, callErr)
	}

	var bigSC map[string]any
	_ = json.Unmarshal([]byte(bigRes.Content[0].Text), &bigSC)

	if bigSC["outcome"] != outcomeNotSent || bigSC["error"].(map[string]any)["code"] != applyErrBodyTooLarge {
		t.Fatalf("expected body_too_large, got %+v", bigSC)
	}

	if h.refreshCalls.Load() != 0 || h.apiCalls.Load() != 0 {
		t.Fatalf("zero-call paths must make 0 refresh and 0 API calls, got refresh=%d api=%d", h.refreshCalls.Load(), h.apiCalls.Load())
	}
}

func TestWorkitApply_AllTenOperationsLiveExecutionAndSafeProjection(t *testing.T) {
	t.Parallel()

	allWriteScopes := []string{
		"https://www.googleapis.com/auth/presentations",
		"https://www.googleapis.com/auth/documents",
		"https://www.googleapis.com/auth/spreadsheets",
		"https://www.googleapis.com/auth/tasks",
	}

	cases := []struct {
		name             string
		op               string
		args             map[string]any
		body             map[string]any
		wantMethod       string
		wantHost         string
		wantPath         string
		wantQuery        string
		wantBodyContains string
		upstreamResp     map[string]any
		wantResultKeys   []string
		forbidInResult   []string
	}{
		{
			name:       "slides.presentations.create",
			op:         "slides.presentations.create",
			body:       map[string]any{"title": "Q4 Board Deck"},
			wantMethod: http.MethodPost,
			wantHost:   "slides.googleapis.com",
			wantPath:   "/v1/presentations",
			upstreamResp: map[string]any{
				"presentationId": "pres-1",
				"revisionId":     "rev-1",
				"title":          "Q4 Board Deck",
				"slides":         []any{map[string]any{"objectId": "raw-slide-content"}},
			},
			wantResultKeys: []string{"presentationId", "revisionId"},
			forbidInResult: []string{"raw-slide-content", "Q4 Board Deck"},
		},
		{
			name: "slides.presentations.batchUpdate",
			op:   "slides.presentations.batchUpdate",
			args: map[string]any{"presentationId": "pres-1"},
			body: map[string]any{
				"requests": []any{
					map[string]any{
						"replaceAllText": map[string]any{
							"containsText":  map[string]any{"text": "Q3", "matchCase": true},
							"replaceText":   "Q4",
							"pageObjectIds": []string{"p1"},
						},
					},
					map[string]any{
						"insertText": map[string]any{
							"objectId":       "shape-1",
							"insertionIndex": 0,
							"text":           "Hello",
						},
					},
				},
				"writeControl": map[string]any{"requiredRevisionId": "rev-1"},
			},
			wantMethod: http.MethodPost,
			wantHost:   "slides.googleapis.com",
			wantPath:   "/v1/presentations/pres-1:batchUpdate",
			upstreamResp: map[string]any{
				"presentationId": "pres-1",
				"writeControl":   map[string]any{"requiredRevisionId": "rev-2"},
				"replies": []any{
					map[string]any{"replaceAllText": map[string]any{"occurrencesChanged": 3}, "extra": "leak-me"},
					map[string]any{},
				},
			},
			wantResultKeys: []string{"presentationId", "revisionId", "replies"},
			forbidInResult: []string{"leak-me"},
		},
		{
			name:       "docs.documents.create",
			op:         "docs.documents.create",
			body:       map[string]any{"title": "Launch Spec"},
			wantMethod: http.MethodPost,
			wantHost:   "docs.googleapis.com",
			wantPath:   "/v1/documents",
			upstreamResp: map[string]any{
				"documentId": "doc-1",
				"revisionId": "drev-1",
				"title":      "Launch Spec",
				"body":       map[string]any{"content": "raw-doc-text"},
			},
			wantResultKeys: []string{"documentId", "revisionId"},
			forbidInResult: []string{"raw-doc-text", "Launch Spec"},
		},
		{
			name: "docs.documents.batchUpdate",
			op:   "docs.documents.batchUpdate",
			args: map[string]any{"documentId": "doc-1"},
			body: map[string]any{
				"requests": []any{
					map[string]any{
						"replaceAllText": map[string]any{
							"containsText": map[string]any{"text": "OLD", "matchCase": false},
							"replaceText":  "NEW",
						},
					},
					map[string]any{
						"insertText": map[string]any{
							"text":     "Intro",
							"location": map[string]any{"index": 1},
						},
					},
				},
				"writeControl": map[string]any{"requiredRevisionId": "drev-1"},
			},
			wantMethod: http.MethodPost,
			wantHost:   "docs.googleapis.com",
			wantPath:   "/v1/documents/doc-1:batchUpdate",
			upstreamResp: map[string]any{
				"documentId":   "doc-1",
				"writeControl": map[string]any{"requiredRevisionId": "drev-2"},
				"replies": []any{
					map[string]any{"replaceAllText": map[string]any{"occurrencesChanged": 2}},
					map[string]any{},
				},
			},
			wantResultKeys: []string{"documentId", "revisionId", "replies"},
			forbidInResult: []string{"raw-doc"},
		},
		{
			name:       "sheets.spreadsheets.create",
			op:         "sheets.spreadsheets.create",
			body:       map[string]any{"properties": map[string]any{"title": "Budget"}},
			wantMethod: http.MethodPost,
			wantHost:   "sheets.googleapis.com",
			wantPath:   "/v4/spreadsheets",
			upstreamResp: map[string]any{
				"spreadsheetId":  "sheet-1",
				"spreadsheetUrl": "https://docs.google.com/spreadsheets/d/sheet-1",
				"properties":     map[string]any{"title": "Budget"},
			},
			wantResultKeys: []string{"spreadsheetId"},
			forbidInResult: []string{"Budget", "spreadsheetUrl"},
		},
		{
			name: "sheets.spreadsheets.values.update with quoted A1 range",
			op:   "sheets.spreadsheets.values.update",
			args: map[string]any{
				"spreadsheetId":    "sheet-1",
				"range":            "'Q4 Sales'!A1:B2",
				"valueInputOption": "RAW",
			},
			body: map[string]any{
				"values":         []any{[]any{"Region", 12345678901234567}, []any{"US", true}},
				"majorDimension": "ROWS",
			},
			wantMethod:       http.MethodPut,
			wantHost:         "sheets.googleapis.com",
			wantPath:         "/v4/spreadsheets/sheet-1/values/%27Q4%20Sales%27%21A1:B2",
			wantQuery:        "valueInputOption=RAW",
			wantBodyContains: "12345678901234567",
			upstreamResp: map[string]any{
				"spreadsheetId":  "sheet-1",
				"updatedRange":   "'Q4 Sales'!A1:B2",
				"updatedRows":    2,
				"updatedColumns": 2,
				"updatedCells":   4,
				"updatedData":    map[string]any{"values": [][]any{{"private-cell"}}},
			},
			wantResultKeys: []string{"spreadsheetId", "updatedRange", "updatedRows", "updatedColumns", "updatedCells"},
			forbidInResult: []string{"private-cell", "updatedData"},
		},
		{
			name: "sheets.spreadsheets.values.append with USER_ENTERED and INSERT_ROWS",
			op:   "sheets.spreadsheets.values.append",
			args: map[string]any{
				"spreadsheetId":    "sheet-1",
				"range":            "'Q4 Sales'!A1:B1",
				"valueInputOption": "USER_ENTERED",
				"insertDataOption": "INSERT_ROWS",
			},
			body: map[string]any{
				"values": []any{[]any{"EU", 99.5}},
			},
			wantMethod: http.MethodPost,
			wantHost:   "sheets.googleapis.com",
			wantPath:   "/v4/spreadsheets/sheet-1/values/%27Q4%20Sales%27%21A1:B1:append",
			wantQuery:  "insertDataOption=INSERT_ROWS&valueInputOption=USER_ENTERED",
			upstreamResp: map[string]any{
				"spreadsheetId": "sheet-1",
				"tableRange":    "'Q4 Sales'!A1:B2",
				"updates": map[string]any{
					"updatedRange":   "'Q4 Sales'!A3:B3",
					"updatedRows":    1,
					"updatedColumns": 2,
					"updatedCells":   2,
					"updatedData":    map[string]any{"values": [][]any{{"cell-data-hidden"}}},
				},
			},
			wantResultKeys: []string{"spreadsheetId", "updates"},
			forbidInResult: []string{"cell-data-hidden", "updatedData", "tableRange"},
		},
		{
			name: "sheets.spreadsheets.batchUpdate addSheet",
			op:   "sheets.spreadsheets.batchUpdate",
			args: map[string]any{"spreadsheetId": "sheet-1"},
			body: map[string]any{
				"requests": []any{
					map[string]any{
						"addSheet": map[string]any{
							"properties": map[string]any{"title": "New Tab"},
						},
					},
				},
			},
			wantMethod: http.MethodPost,
			wantHost:   "sheets.googleapis.com",
			wantPath:   "/v4/spreadsheets/sheet-1:batchUpdate",
			upstreamResp: map[string]any{
				"spreadsheetId": "sheet-1",
				"replies": []any{
					map[string]any{
						"addSheet": map[string]any{
							"properties": map[string]any{"sheetId": 42, "title": "New Tab"},
						},
					},
				},
				"updatedSpreadsheet": map[string]any{"sheets": "raw-sheet-dump"},
			},
			wantResultKeys: []string{"spreadsheetId", "replies"},
			forbidInResult: []string{"raw-sheet-dump", "New Tab"},
		},
		{
			name: "tasks.tasks.insert",
			op:   "tasks.tasks.insert",
			args: map[string]any{"tasklist": "@default", "parent": "p-1", "previous": "prev-1"},
			body: map[string]any{
				"title":  "Ship D2",
				"notes":  "Verify gates",
				"due":    "2026-12-20T00:00:00Z",
				"status": "needsAction",
			},
			wantMethod: http.MethodPost,
			wantHost:   "tasks.googleapis.com",
			wantPath:   "/tasks/v1/lists/@default/tasks",
			wantQuery:  "parent=p-1&previous=prev-1",
			upstreamResp: map[string]any{
				"id":    "task-99",
				"title": "Ship D2",
				"notes": "private-notes",
			},
			wantResultKeys: []string{"id"},
			forbidInResult: []string{"private-notes", "Ship D2"},
		},
		{
			name:       "tasks.tasks.patch",
			op:         "tasks.tasks.patch",
			args:       map[string]any{"tasklist": "@default", "task": "task-99"},
			body:       map[string]any{"status": "completed"},
			wantMethod: http.MethodPatch,
			wantHost:   "tasks.googleapis.com",
			wantPath:   "/tasks/v1/lists/@default/tasks/task-99",
			upstreamResp: map[string]any{
				"id":    "task-99",
				"notes": "private-patch-notes",
			},
			wantResultKeys: []string{"id"},
			forbidInResult: []string{"private-patch-notes"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newApplyTestHarness(t)
			h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)
			h.apiFn = func(req *http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, tc.upstreamResp), nil
			}

			tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
			sess := initializeTestSession(t, h.srv, tok)

			params := map[string]any{
				"op":      tc.op,
				"body":    tc.body,
				"dry_run": false,
			}
			if tc.args != nil {
				params["args"] = tc.args
			}

			sc := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", params))
			if sc["op"] != tc.op || sc["dry_run"] != false || sc["outcome"] != outcomeApplied || sc["http_status"] != float64(200) {
				t.Fatalf("unexpected live apply response: %+v", sc)
			}

			if h.refreshCalls.Load() != 1 || h.apiCalls.Load() != 1 {
				t.Fatalf("expected 1 refresh + 1 API call, got refresh=%d api=%d", h.refreshCalls.Load(), h.apiCalls.Load())
			}

			h.mu.Lock()
			gotReq := h.lastAPIReq
			h.mu.Unlock()

			if gotReq.Method != tc.wantMethod || gotReq.Scheme != "https" || gotReq.Host != tc.wantHost ||
				gotReq.EscapedPath != tc.wantPath || gotReq.RawQuery != tc.wantQuery {
				t.Fatalf("request mismatch:\n got=%s %s://%s%s?%s\nwant=%s https://%s%s?%s",
					gotReq.Method, gotReq.Scheme, gotReq.Host, gotReq.EscapedPath, gotReq.RawQuery,
					tc.wantMethod, tc.wantHost, tc.wantPath, tc.wantQuery)
			}

			if tc.wantBodyContains != "" && !strings.Contains(gotReq.Body, tc.wantBodyContains) {
				t.Fatalf("compacted body missing %q: %s", tc.wantBodyContains, gotReq.Body)
			}

			if gotReq.HasGetBody {
				t.Fatal("live write request must set GetBody=nil (non-replayable)")
			}

			if gotReq.Accept != "application/json" || gotReq.ContentType != "application/json" || gotReq.Authorization != "Bearer tok-1" {
				t.Fatalf("unexpected headers: accept=%q ct=%q auth=%q", gotReq.Accept, gotReq.ContentType, gotReq.Authorization)
			}

			resMap := sc["result"].(map[string]any)
			for _, k := range tc.wantResultKeys {
				if _, ok := resMap[k]; !ok {
					t.Fatalf("projected result missing key %q: %+v", k, resMap)
				}
			}

			resJSON, _ := json.Marshal(resMap)
			for _, forbid := range tc.forbidInResult {
				if strings.Contains(string(resJSON), forbid) {
					t.Fatalf("projected result leaked %q: %s", forbid, resJSON)
				}
			}
		})
	}
}

func TestWorkitApply_SingleAttemptFailureModesRedactionAndNarrowedRefresh(t *testing.T) {
	t.Parallel()

	allWriteScopes := []string{
		"https://www.googleapis.com/auth/presentations",
		"https://www.googleapis.com/auth/spreadsheets",
		"https://www.googleapis.com/auth/tasks",
	}

	type opFixture struct {
		name string
		op   string
		args map[string]any
		body map[string]any
	}

	// Cover POST, PUT, and PATCH for single-attempt proof.
	methodOps := []opFixture{
		{
			name: "POST",
			op:   "slides.presentations.create",
			body: map[string]any{"title": "Deck"},
		},
		{
			name: "PUT",
			op:   "sheets.spreadsheets.values.update",
			args: map[string]any{"spreadsheetId": "s1", "range": "Sheet1!A1", "valueInputOption": "RAW"},
			body: map[string]any{"values": []any{[]any{"x"}}},
		},
		{
			name: "PATCH",
			op:   "tasks.tasks.patch",
			args: map[string]any{"tasklist": "@default", "task": "t1"},
			body: map[string]any{"status": "completed"},
		},
	}

	failureCases := []struct {
		name           string
		responder      func(*http.Request) (*http.Response, error)
		wantOutcome    string
		wantCode       string
		wantGoogleCode float64
		wantGoogleStat string
	}{
		{
			name: "429 rate limited",
			responder: func(*http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusTooManyRequests, map[string]any{
					"error": map[string]any{
						"code":    429,
						"status":  "RESOURCE_EXHAUSTED",
						"message": "RAW_UPSTREAM_MARKER_429",
						"details": []any{"INTERNAL_DETAIL_MARKER"},
					},
				}), nil
			},
			wantOutcome:    outcomeRejected,
			wantCode:       applyErrRateLimited,
			wantGoogleCode: 429,
			wantGoogleStat: "RESOURCE_EXHAUSTED",
		},
		{
			name: "412 revision conflict",
			responder: func(*http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusPreconditionFailed, map[string]any{
					"error": map[string]any{
						"code":    412,
						"status":  "FAILED_PRECONDITION",
						"message": "RAW_UPSTREAM_MARKER_412",
					},
				}), nil
			},
			wantOutcome:    outcomeRejected,
			wantCode:       applyErrConflict,
			wantGoogleCode: 412,
			wantGoogleStat: "FAILED_PRECONDITION",
		},
		{
			name: "408 timeout unknown outcome",
			responder: func(*http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusRequestTimeout, map[string]any{
					"error": map[string]any{"code": 408, "message": "RAW_UPSTREAM_MARKER_408"},
				}), nil
			},
			wantOutcome: outcomeUnknown,
			wantCode:    applyErrUpstreamTimeout,
		},
		{
			name: "503 server error single attempt",
			responder: func(*http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusServiceUnavailable, map[string]any{
					"error": map[string]any{
						"code":    503,
						"status":  "UNAVAILABLE",
						"message": "RAW_UPSTREAM_MARKER_503",
					},
				}), nil
			},
			wantOutcome:    outcomeUnknown,
			wantCode:       applyErrUpstreamError,
			wantGoogleCode: 503,
			wantGoogleStat: "UNAVAILABLE",
		},
		{
			name: "302 same-host redirect rejected",
			responder: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{req.URL.Scheme + "://" + req.URL.Host + "/redirected"}},
					Body:       io.NopCloser(strings.NewReader("RAW_REDIRECT_BODY_MARKER")),
				}, nil
			},
			wantOutcome: outcomeUnknown,
			wantCode:    applyErrRedirectBlocked,
		},
		{
			name: "302 cross-host redirect rejected",
			responder: func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"https://other.example.com/steal"}},
					Body:       io.NopCloser(strings.NewReader("RAW_CROSS_REDIRECT_MARKER")),
				}, nil
			},
			wantOutcome: outcomeUnknown,
			wantCode:    applyErrRedirectBlocked,
		},
		{
			name: "transport lost reply",
			responder: func(*http.Request) (*http.Response, error) {
				return nil, errTestRawTransport
			},
			wantOutcome: outcomeUnknown,
			wantCode:    applyErrTransport,
		},
	}

	for _, mo := range methodOps {
		for _, fc := range failureCases {
			t.Run(mo.name+"_"+fc.name, func(t *testing.T) {
				t.Parallel()

				h := newApplyTestHarness(t)
				h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)
				h.apiFn = fc.responder

				tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
				sess := initializeTestSession(t, h.srv, tok)

				args := map[string]any{"op": mo.op, "body": mo.body, "dry_run": false}
				if mo.args != nil {
					args["args"] = mo.args
				}

				sc, rawText := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", args))
				if h.apiCalls.Load() != 1 {
					t.Fatalf("expected exactly 1 API attempt (no retries), got %d", h.apiCalls.Load())
				}

				if sc["outcome"] != fc.wantOutcome {
					t.Fatalf("outcome = %v, want %q (%+v)", sc["outcome"], fc.wantOutcome, sc)
				}

				errMap := sc["error"].(map[string]any)
				if errMap["code"] != fc.wantCode || errMap["retryable"] != false {
					t.Fatalf("error = %+v, want code=%q retryable=false", errMap, fc.wantCode)
				}

				if fc.wantGoogleCode > 0 && errMap["google_code"] != fc.wantGoogleCode {
					t.Fatalf("google_code = %v, want %v", errMap["google_code"], fc.wantGoogleCode)
				}

				if fc.wantGoogleStat != "" && errMap["google_status"] != fc.wantGoogleStat {
					t.Fatalf("google_status = %v, want %q", errMap["google_status"], fc.wantGoogleStat)
				}

				// Verify zero leakage of raw upstream error messages, details, redirect bodies, or transport errors.
				for _, leak := range []string{"RAW_UPSTREAM_MARKER", "INTERNAL_DETAIL_MARKER", "RAW_REDIRECT_BODY_MARKER", "RAW_CROSS_REDIRECT_MARKER", "RAW_TRANSPORT_URL_MARKER", "tok-1"} {
					if strings.Contains(rawText, leak) {
						t.Fatalf("sanitized error leaked %q: %s", leak, rawText)
					}
				}
			})
		}
	}

	t.Run("narrowed refresh scope returns grant_changed with 0 API calls", func(t *testing.T) {
		t.Parallel()

		h := newApplyTestHarness(t)
		h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)
		h.refreshFn = func(*http.Request) (*http.Response, error) {
			return jsonHTTPResponse(http.StatusOK, map[string]any{
				"access_token": "tok-1",
				"token_type":   "Bearer",
				"expires_in":   3600,
				"scope":        "https://www.googleapis.com/auth/presentations.readonly openid email",
			}), nil
		}

		tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, h.srv, tok)

		sc, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
			"op":      "slides.presentations.create",
			"body":    map[string]any{"title": "Deck"},
			"dry_run": false,
		}))
		if sc["outcome"] != outcomeNotSent || sc["error"].(map[string]any)["code"] != applyErrGrantChanged {
			t.Fatalf("expected grant_changed / not_sent, got %+v", sc)
		}

		if h.refreshCalls.Load() != 1 || h.apiCalls.Load() != 0 {
			t.Fatalf("expected 1 refresh and 0 API calls on grant_changed, got refresh=%d api=%d", h.refreshCalls.Load(), h.apiCalls.Load())
		}
	})

	t.Run("refresh redirect fails with not_sent and 0 API calls", func(t *testing.T) {
		t.Parallel()

		h := newApplyTestHarness(t)
		h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)
		h.refreshFn = func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://oauth2.googleapis.com/token2"}},
				Body:       io.NopCloser(strings.NewReader("RAW_REFRESH_REDIRECT")),
			}, nil
		}

		tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, h.srv, tok)

		sc, rawText := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
			"op":      "slides.presentations.create",
			"body":    map[string]any{"title": "Deck"},
			"dry_run": false,
		}))
		if sc["outcome"] != outcomeNotSent || sc["error"].(map[string]any)["code"] != applyErrRedirectBlocked {
			t.Fatalf("expected redirect_not_allowed / not_sent, got %+v", sc)
		}

		if strings.Contains(rawText, "RAW_REFRESH_REDIRECT") {
			t.Fatalf("leaked redirect body: %s", rawText)
		}

		if h.refreshCalls.Load() != 1 || h.apiCalls.Load() != 0 {
			t.Fatalf("expected 1 refresh and 0 API calls, got refresh=%d api=%d", h.refreshCalls.Load(), h.apiCalls.Load())
		}
	})

	t.Run("oversized and malformed 2xx responses return applied with body closed", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name     string
			body     []byte
			wantCode string
		}{
			{
				name:     "oversized 2xx",
				body:     bytes.Repeat([]byte("a"), maxApplyResponseBytes+64),
				wantCode: applyErrResponseTooLarge,
			},
			{
				name:     "malformed 2xx JSON",
				body:     []byte(`{"presentationId": `),
				wantCode: applyErrInvalidResponse,
			},
			{
				name:     "2xx missing required resource ID",
				body:     []byte(`{"title":"No ID"}`),
				wantCode: applyErrInvalidResponse,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				h := newApplyTestHarness(t)
				h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)

				tracker := &trackingReadCloser{Reader: bytes.NewReader(tc.body)}
				h.apiFn = func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       tracker,
					}, nil
				}

				tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
				sess := initializeTestSession(t, h.srv, tok)

				sc, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
					"op":      "slides.presentations.create",
					"body":    map[string]any{"title": "Deck"},
					"dry_run": false,
				}))
				if sc["outcome"] != outcomeApplied || sc["http_status"] != float64(200) || sc["error"].(map[string]any)["code"] != tc.wantCode {
					t.Fatalf("%s: got %+v, want outcome=applied code=%q", tc.name, sc, tc.wantCode)
				}

				if !tracker.closed.Load() {
					t.Fatalf("%s: response body was not closed", tc.name)
				}
			})
		}
	})

	t.Run("timeout after dispatch returns unknown and honors short timeout", func(t *testing.T) {
		t.Parallel()

		h := newApplyTestHarness(t)
		h.srv.tools.applyTimeout = 40 * time.Millisecond
		h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)
		h.apiFn = func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}

		tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, h.srv, tok)

		sc, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
			"op":      "slides.presentations.create",
			"body":    map[string]any{"title": "Deck"},
			"dry_run": false,
		}))
		if sc["outcome"] != outcomeUnknown || sc["error"].(map[string]any)["code"] != applyErrTimeout {
			t.Fatalf("expected timeout / unknown, got %+v", sc)
		}

		if h.apiCalls.Load() != 1 {
			t.Fatalf("expected 1 API call on timeout, got %d", h.apiCalls.Load())
		}
	})

	t.Run("cancelled context before refresh returns not_sent with 0 calls", func(t *testing.T) {
		t.Parallel()

		h := newApplyTestHarness(t)
		h.seedGoogleCred(t, "acc-1@example.com", allWriteScopes, allWriteScopes)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		rawArgs, _ := json.Marshal(map[string]any{
			"op":      "slides.presentations.create",
			"body":    map[string]any{"title": "Deck"},
			"dry_run": false,
		})

		res, code, err := h.srv.tools.call(
			ctx,
			TokenClaims{Issuer: DefaultUpstreamIssuer, Subject: "alice", Scopes: []string{scopeRead, scopeWrite}},
			mcpProfileFull,
			"workit_apply",
			rawArgs,
		)
		if err != nil || code != 0 || !res.IsError {
			t.Fatalf("expected safe tool error on cancelled ctx, got res=%+v code=%d err=%v", res, code, err)
		}

		var sc map[string]any
		_ = json.Unmarshal([]byte(res.Content[0].Text), &sc)

		if sc["outcome"] != outcomeNotSent || sc["error"].(map[string]any)["code"] != applyErrCancelled {
			t.Fatalf("expected cancelled / not_sent, got %+v", sc)
		}

		if h.refreshCalls.Load() != 0 || h.apiCalls.Load() != 0 {
			t.Fatalf("expected 0 refresh & 0 API calls, got refresh=%d api=%d", h.refreshCalls.Load(), h.apiCalls.Load())
		}
	})
}

func TestWorkitApply_VisibilityMatrixDescribeInstructionsAndPublicDiscovery(t *testing.T) {
	t.Parallel()

	makeSrv := func(t *testing.T, googleOn, m365On, readOnly bool) (*Server, ed25519.PrivateKey, *MemoryTokenStore) {
		t.Helper()

		pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		cfg := Config{
			BaseURL:        DefaultResourceURL,
			ResourceURL:    DefaultResourceURL,
			UpstreamIssuer: DefaultUpstreamIssuer,
			ReadOnly:       readOnly,
			MasterKey:      testMasterKey(t),
			TokenStore:     store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		}
		if googleOn {
			cfg.GoogleClientID = "cid-1"
			cfg.GoogleClientSecret = "val-1"
		}

		if m365On {
			cfg.M365ClientID = "m365-cid-1"
		}

		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		return srv, priv, store
	}

	hasToolName := func(defs []mcpToolDefinition, name string) (mcpToolDefinition, bool) {
		for _, d := range defs {
			if d.Name == name {
				return d, true
			}
		}

		return mcpToolDefinition{}, false
	}

	initProfile := func(t *testing.T, srv *Server, bearer, profile string) (string, string) {
		t.Helper()

		path := "/mcp"
		if profile == mcpProfileCore {
			path = "/mcp?profile=core"
		}

		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Authorization", "Bearer "+bearer)

		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("initialize %s = %d %s", path, rec.Code, rec.Body.String())
		}

		var body struct {
			Result struct {
				Instructions string `json:"instructions"`
			} `json:"result"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)

		return rec.Header().Get(headerMCPSessionID), body.Result.Instructions
	}

	writeTools := []string{"workit_apply", "gmail_send", "calendar_create_event", "workit_artifact_upload"}

	// Matrix: full/core x google on/off x readOnly on/off x read/write claims.
	for _, profile := range []string{mcpProfileFull, mcpProfileCore} {
		for _, googleOn := range []bool{true, false} {
			for _, readOnly := range []bool{false, true} {
				for _, hasWriteClaim := range []bool{true, false} {
					name := profile
					if googleOn {
						name += "_google"
					} else {
						name += "_nogoogle"
					}

					if readOnly {
						name += "_ro"
					} else {
						name += "_rw"
					}

					if hasWriteClaim {
						name += "_writeclaim"
					} else {
						name += "_readclaim"
					}

					t.Run(name, func(t *testing.T) {
						t.Parallel()

						srv, priv, store := makeSrv(t, googleOn, true, readOnly)
						_ = store.Put(context.Background(), StoredCredential{
							Tenant:          TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
							Provider:        ProviderGoogle,
							Account:         "acc-1@example.com",
							Scopes:          []string{"https://www.googleapis.com/auth/presentations"},
							ConfirmedScopes: []string{"https://www.googleapis.com/auth/presentations"},
							RefreshToken:    "ref-1",
						})

						scopeStr := scopeRead
						if hasWriteClaim {
							scopeStr = scopeRead + " " + scopeWrite
						}

						tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, scopeStr)
						sess, instructions := initProfile(t, srv, tok, profile)
						defs := listMCPTools(t, srv, tok, sess)

						eligibleWriter := googleOn && !readOnly && hasWriteClaim

						// 1. tools/list expectations.
						_, hasApply := hasToolName(defs, "workit_apply")
						if hasApply != eligibleWriter {
							t.Fatalf("workit_apply in tools/list = %v, want %v", hasApply, eligibleWriter)
						}

						if readOnly || !hasWriteClaim {
							for _, wt := range writeTools {
								if _, found := hasToolName(defs, wt); found {
									t.Fatalf("IsWrite tool %q leaked in tools/list (ro=%v writeClaim=%v)", wt, readOnly, hasWriteClaim)
								}
							}
						}

						// workit_connect_provider and local DOCX behavior remain intact!
						if _, hasConnect := hasToolName(defs, "workit_connect_provider"); !hasConnect {
							t.Fatal("workit_connect_provider must remain listed")
						}

						if profile == mcpProfileFull {
							if _, hasDocx := hasToolName(defs, "workit_docx_track_replace"); !hasDocx {
								t.Fatal("workit_docx_track_replace must remain listed in full profile")
							}
						}

						// Exact core/full counts when Google+M365 enabled.
						if googleOn && profile == mcpProfileCore {
							wantCount := 4
							if eligibleWriter {
								wantCount = 5
							}

							if len(defs) != wantCount {
								t.Fatalf("core tool count = %d, want %d", len(defs), wantCount)
							}
						}

						if googleOn && profile == mcpProfileFull {
							wantCount := 18
							if eligibleWriter {
								wantCount = 22
							}

							if len(defs) != wantCount {
								t.Fatalf("full tool count = %d, want %d", len(defs), wantCount)
							}
						}

						// workit_describe keeps read-only description for ineligible callers.
						if descDef, ok := hasToolName(defs, "workit_describe"); ok {
							mentionsApply := strings.Contains(descDef.Description, "workit_apply")
							if mentionsApply != eligibleWriter {
								t.Fatalf("workit_describe description mentions workit_apply = %v, want %v (%q)", mentionsApply, eligibleWriter, descDef.Description)
							}
						}

						// 2. initialize.instructions expectations.
						if eligibleWriter {
							for _, frag := range []string{"workit_describe", "workit_apply", "dry_run=true", "dry_run=false"} {
								if !strings.Contains(instructions, frag) {
									t.Errorf("eligible writer instructions missing %q: %q", frag, instructions)
								}
							}
						} else if strings.Contains(instructions, "workit_apply") {
							t.Errorf("ineligible instructions must not mention workit_apply: %q", instructions)
						}

						// 3. Direct tools/call on workit_apply enforcement.
						directResp := callMCPTool(t, srv, tok, sess, "workit_apply", map[string]any{
							"op":      "slides.presentations.create",
							"body":    map[string]any{"title": "Deck"},
							"dry_run": true,
						})

						switch {
						case readOnly || !hasWriteClaim:
							if directResp.Error == nil || directResp.Error.Code != -32003 {
								t.Fatalf("expected JSON-RPC -32003 for workit_apply (ro=%v writeClaim=%v), got %+v", readOnly, hasWriteClaim, directResp)
							}
						case !googleOn:
							sc, _ := decodeApplyError(t, directResp)

							errObj, _ := sc["error"].(map[string]any)
							if sc["outcome"] != outcomeNotSent ||
								errObj["code"] != applyErrConfigError ||
								errObj["retryable"] != false {
								t.Fatalf("expected structured provider_not_configured error, got %+v", sc)
							}
						default:
							sc := decodeStructuredResult(t, directResp)
							if sc["authorized"] != true {
								t.Fatalf("expected authorized preview, got %+v", sc)
							}
						}

						// 4. workit_describe visibility & zero write leakage for ineligible callers.
						if googleOn {
							writeSearchResp := callMCPTool(t, srv, tok, sess, "workit_describe", map[string]any{
								"kind":  "write",
								"query": "slides",
							})
							writeSearchSC := decodeStructuredResult(t, writeSearchResp)

							ops := writeSearchSC["operations"].([]any)
							if eligibleWriter {
								if len(ops) == 0 || writeSearchSC["catalog_hash"] == nil || writeSearchSC["services"] == nil {
									t.Fatalf("eligible writer write search failed: %+v", writeSearchSC)
								}

								first := ops[0].(map[string]any)
								if first["kind"] != "write" || first["tool"] != "workit_apply" {
									t.Fatalf("write search item missing kind/tool tags: %+v", first)
								}
							} else {
								if len(ops) != 0 || writeSearchSC["total_matches"] != float64(0) {
									t.Fatalf("ineligible write search must be empty: %+v", writeSearchSC)
								}

								for _, forbidden := range []string{"catalog_hash", "services", "dedicated_tools"} {
									if _, exists := writeSearchSC[forbidden]; exists {
										t.Fatalf("ineligible write search must not leak %q: %+v", forbidden, writeSearchSC)
									}
								}
							}

							exactWriteResp := callMCPTool(t, srv, tok, sess, "workit_describe", map[string]any{
								"op": "slides.presentations.batchUpdate",
							})
							if eligibleWriter {
								detailSC := decodeStructuredResult(t, exactWriteResp)
								if detailSC["kind"] != "write" || detailSC["tool"] != "workit_apply" ||
									detailSC["authorized"] != true || detailSC["request_ref"] != "BatchUpdatePresentationRequest" ||
									detailSC["body_schema"] == nil || detailSC["url_template"] == "" {
									t.Fatalf("unexpected eligible write detail: %+v", detailSC)
								}
							} else {
								rawRes, _ := json.Marshal(exactWriteResp.Result)
								if !strings.Contains(string(rawRes), "unknown operation") || strings.Contains(string(rawRes), "slides.presentations.create") {
									t.Fatalf("ineligible exact write describe must return unknown operation without write suggestions: %s", rawRes)
								}
							}
						}
					})
				}
			}
		}
	}

	// Dynamic scope change on the same session uses current request claims!
	t.Run("same session reflects current request token claims", func(t *testing.T) {
		t.Parallel()

		srv, priv, _ := makeSrv(t, true, false, false)
		tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		tokRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")

		sess, _ := initProfile(t, srv, tokWrite, mcpProfileCore)

		if defsWrite := listMCPTools(t, srv, tokWrite, sess); len(defsWrite) != 5 {
			t.Fatalf("expected 5 core tools with write token, got %d", len(defsWrite))
		}

		if defsRead := listMCPTools(t, srv, tokRead, sess); len(defsRead) != 4 {
			t.Fatalf("expected 4 core tools on same session with downgraded read token, got %d", len(defsRead))
		}
	})

	// workit_describe evaluates ConfirmedScopes (not legacy Scopes) for write ops.
	t.Run("workit_describe write authorization uses ConfirmedScopes only", func(t *testing.T) {
		t.Parallel()

		srv, priv, store := makeSrv(t, true, false, false)
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:          TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
			Provider:        ProviderGoogle,
			Account:         "acc-1@example.com",
			Scopes:          []string{"https://www.googleapis.com/auth/presentations"},
			ConfirmedScopes: nil, // Legacy row with empty ConfirmedScopes!
			RefreshToken:    "ref-1",
		})

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess, _ := initProfile(t, srv, tok, mcpProfileCore)

		detailSC := decodeStructuredResult(t, callMCPTool(t, srv, tok, sess, "workit_describe", map[string]any{
			"op": "slides.presentations.create",
		}))
		if detailSC["authorized"] != false || detailSC["remediation"] == nil {
			t.Fatalf("legacy row must show authorized=false with remediation in describe, got %+v", detailSC)
		}
	})

	// Public discovery (/llms.txt, /llms-full.txt, server cards) filters IsWrite on read-only servers.
	t.Run("public discovery filters write tools on read-only server", func(t *testing.T) {
		t.Parallel()

		srvRO, _, _ := makeSrv(t, true, true, true)
		for _, path := range []string{"/.well-known/mcp.json", "/.well-known/mcp/server-card.json"} {
			rec := tokenBrokerRequest(srvRO, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, rec.Code)
			}

			var card mcpServerCard
			if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}

			if len(card.Tools) != 18 {
				t.Fatalf("RO %s tools count = %d, want 18", path, len(card.Tools))
			}

			for _, tool := range card.Tools {
				for _, wt := range writeTools {
					if tool.Name == wt {
						t.Errorf("RO %s leaked IsWrite tool %q", path, wt)
					}
				}
			}
		}

		llmsFullRec := tokenBrokerRequest(srvRO, http.MethodGet, "/llms-full.txt", "")
		llmsFull := llmsFullRec.Body.String()

		for _, wt := range writeTools {
			if strings.Contains(llmsFull, "`"+wt+"`") {
				t.Errorf("RO /llms-full.txt leaked IsWrite tool %q", wt)
			}
		}

		if !strings.Contains(llmsFull, "Disabled on this server (running in read-only mode)") {
			t.Errorf("RO /llms-full.txt missing read-only writes notice")
		}
	})

	// Public discovery (?profile=core summaries in /llms.txt and /llms-full.txt) matches
	// s.tools.list(mcpProfileCore) across read-only/writable x leases off/on combinations.
	t.Run("public discovery compact core profile matches registered core tools across read-only and lease modes", func(t *testing.T) {
		t.Parallel()

		extractCompactSummaries := func(t *testing.T, path, body string) (string, string) {
			t.Helper()

			prose := body
			if path == "/llms-full.txt" {
				before, _, found := strings.Cut(body, "\n## Registered MCP Tools\n")
				if !found {
					t.Fatalf("%s missing Registered MCP Tools section", path)
				}

				prose = before
			}

			var bulletLine string

			for _, line := range strings.Split(prose, "\n") {
				if strings.HasPrefix(line, "- **Compact Tool Profile (`?profile=core`)**:") {
					bulletLine = line
					break
				}
			}

			if bulletLine == "" {
				t.Fatalf("%s missing Compact Tool Profile bullet summary", path)
			}

			_, afterHeading, found := strings.Cut(prose, "### Compact Tool Profile (`?profile=core`)\n\n")
			if !found {
				t.Fatalf("%s missing Compact Tool Profile section heading", path)
			}

			sectionPara, _, _ := strings.Cut(afterHeading, "\n\n")
			if sectionPara == "" {
				t.Fatalf("%s missing Compact Tool Profile section paragraph", path)
			}

			return bulletLine, sectionPara
		}

		cases := []struct {
			name          string
			readOnly      bool
			leasesOn      bool
			wantCoreCount int
			wantROLabel   string
		}{
			{name: "rw_leases_off", readOnly: false, leasesOn: false, wantCoreCount: 5},
			{name: "rw_leases_on", readOnly: false, leasesOn: true, wantCoreCount: 6},
			{name: "ro_leases_off", readOnly: true, leasesOn: false, wantCoreCount: 4, wantROLabel: "4 core"},
			{name: "ro_leases_on", readOnly: true, leasesOn: true, wantCoreCount: 5, wantROLabel: "5 core"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				pub, _, _ := generateTestEdDSAKey(t, "test-k1")

				store, err := NewMemoryTokenStore(nil)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				srv, err := NewServer(Config{
					BaseURL:               DefaultResourceURL,
					ResourceURL:           DefaultResourceURL,
					UpstreamIssuer:        DefaultUpstreamIssuer,
					GoogleClientID:        "cid-1",
					GoogleClientSecret:    "val-1",
					M365ClientID:          "m365-cid-1",
					ReadOnly:              tc.readOnly,
					EnableDelegatedLeases: tc.leasesOn,
					MasterKey:             testMasterKey(t),
					TokenStore:            store,
					UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
						StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
					}),
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				t.Cleanup(func() { _ = srv.Close() })

				coreDefs := srv.tools.list(mcpProfileCore)
				if len(coreDefs) != tc.wantCoreCount {
					t.Fatalf("s.tools.list(mcpProfileCore) count = %d, want %d", len(coreDefs), tc.wantCoreCount)
				}

				for _, path := range []string{"/llms.txt", "/llms-full.txt"} {
					rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
					if rec.Code != http.StatusOK {
						t.Fatalf("GET %s = %d, want 200", path, rec.Code)
					}

					body := rec.Body.String()
					bulletLine, sectionPara := extractCompactSummaries(t, path, body)

					for _, summary := range []string{bulletLine, sectionPara} {
						for _, def := range coreDefs {
							if !strings.Contains(summary, "`"+def.Name+"`") {
								t.Errorf("%s compact summary missing registered core tool %q: %s", path, def.Name, summary)
							}
						}

						hasLeaseMention := strings.Contains(summary, "`workit_lease_request`")
						if hasLeaseMention != tc.leasesOn {
							t.Errorf("%s compact summary mentions workit_lease_request = %v, want %v: %s", path, hasLeaseMention, tc.leasesOn, summary)
						}

						if tc.wantROLabel != "" && !strings.Contains(summary, tc.wantROLabel) {
							t.Errorf("%s compact summary missing %q: %s", path, tc.wantROLabel, summary)
						}
					}

					if tc.readOnly {
						for _, wt := range writeTools {
							if strings.Contains(body, "`"+wt+"`") {
								t.Errorf("RO %s leaked write tool %q", path, wt)
							}
						}
					} else {
						if strings.Contains(strings.ToLower(body), "mandatory `dry_run` preview") || strings.Contains(strings.ToLower(body), "mandatory dry_run preview") {
							t.Errorf("%s must not claim mandatory dry_run preview", path)
						}

						if !strings.Contains(body, "without a server-side check requiring a prior preview") {
							t.Errorf("%s missing accurate dry_run note", path)
						}
					}
				}
			})
		}
	})
}

func TestWorkitApply_TasksDueStrictRFC3339Validation(t *testing.T) {
	t.Parallel()

	h := newApplyTestHarness(t)
	h.seedGoogleCred(t, "acc-1@example.com",
		[]string{"https://www.googleapis.com/auth/tasks"},
		[]string{"https://www.googleapis.com/auth/tasks"},
	)

	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sess := initializeTestSession(t, h.srv, tok)

	invalidDues := []string{
		"2026-12-20T9:00:00Z",
		"2026-12-20T09:00:00+01:60",
		"2026-12-20T09:00:00+24:00",
		"2026-12-20",
	}

	taskOps := []struct {
		op   string
		args map[string]any
		body func(due string) map[string]any
	}{
		{
			op:   "tasks.tasks.insert",
			args: map[string]any{"tasklist": "@default"},
			body: func(due string) map[string]any {
				return map[string]any{"title": "Ship R1", "due": due}
			},
		},
		{
			op:   "tasks.tasks.patch",
			args: map[string]any{"tasklist": "@default", "task": "task-1"},
			body: func(due string) map[string]any {
				return map[string]any{"due": due}
			},
		},
	}

	for _, taskOp := range taskOps {
		for _, badDue := range invalidDues {
			for _, dryRun := range []bool{true, false} {
				sc, _ := decodeApplyError(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
					"op":      taskOp.op,
					"args":    taskOp.args,
					"body":    taskOp.body(badDue),
					"dry_run": dryRun,
				}))

				errObj, _ := sc["error"].(map[string]any)
				if sc["outcome"] != outcomeNotSent ||
					errObj["code"] != errCodeInvalidArguments ||
					errObj["retryable"] != false {
					t.Fatalf("op=%s due=%q dry_run=%v: expected invalid_arguments/not_sent/retryable=false, got %+v",
						taskOp.op, badDue, dryRun, sc)
				}
			}
		}
	}

	if h.refreshCalls.Load() != 0 || h.apiCalls.Load() != 0 {
		t.Fatalf("invalid due timestamps must make 0 refresh and 0 API calls, got refresh=%d api=%d",
			h.refreshCalls.Load(), h.apiCalls.Load())
	}

	// Valid RFC 3339 timestamps (Z, fractional seconds, positive/negative offsets) must succeed.
	validDues := []string{
		"2026-12-20T09:00:00Z",
		"2026-12-20T09:00:00.123456Z",
		"2026-12-20T09:00:00+05:30",
		"2026-12-20T09:00:00-03:00",
	}

	h.apiFn = func(_ *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, map[string]any{"id": "task-1"}), nil
	}

	for _, taskOp := range taskOps {
		for _, goodDue := range validDues {
			previewSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
				"op":      taskOp.op,
				"args":    taskOp.args,
				"body":    taskOp.body(goodDue),
				"dry_run": true,
			}))
			if previewSC["dry_run"] != true || previewSC["authorized"] != true {
				t.Fatalf("op=%s due=%q preview failed: %+v", taskOp.op, goodDue, previewSC)
			}

			liveSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", map[string]any{
				"op":      taskOp.op,
				"args":    taskOp.args,
				"body":    taskOp.body(goodDue),
				"dry_run": false,
			}))
			if liveSC["outcome"] != outcomeApplied {
				t.Fatalf("op=%s due=%q live apply failed: %+v", taskOp.op, goodDue, liveSC)
			}
		}
	}
}

func TestWorkitApply_GoogleDisabledReturnsStructuredSafeError(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		M365ClientID:   "m365-cid-1",
		M365TenantID:   "common",
		MasterKey:      testMasterKey(t),
		TokenStore:     store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	var upstreamCalls atomic.Int32
	srv.tools.providers.googleWriteBaseTransport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		upstreamCalls.Add(1)
		return jsonHTTPResponse(http.StatusOK, map[string]any{}), nil
	})

	tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sess := initializeTestSession(t, srv, tokWrite)

	for _, dryRun := range []bool{true, false} {
		sc, _ := decodeApplyError(t, callMCPTool(t, srv, tokWrite, sess, "workit_apply", map[string]any{
			"op":      "slides.presentations.create",
			"body":    map[string]any{"title": "Deck"},
			"dry_run": dryRun,
		}))

		errObj, _ := sc["error"].(map[string]any)
		if sc["outcome"] != outcomeNotSent ||
			errObj["code"] != applyErrConfigError ||
			errObj["retryable"] != false {
			t.Fatalf("dry_run=%v: expected provider_not_configured/not_sent/retryable=false, got %+v", dryRun, sc)
		}
	}

	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls when Google is disabled, got %d", upstreamCalls.Load())
	}

	// Read-only scope denial still returns JSON-RPC -32003 before provider check.
	tokRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")

	deniedResp := callMCPTool(t, srv, tokRead, sess, "workit_apply", map[string]any{
		"op":      "slides.presentations.create",
		"body":    map[string]any{"title": "Deck"},
		"dry_run": true,
	})
	if deniedResp.Error == nil || deniedResp.Error.Code != -32003 {
		t.Fatalf("expected JSON-RPC -32003 for read-only token, got %+v", deniedResp)
	}

	// Other Google tools keep their existing plain-text provider-disabled response.
	driveResp := callMCPTool(t, srv, tokWrite, sess, "drive_list", map[string]any{})
	if driveResp.Error != nil {
		t.Fatalf("drive_list unexpected JSON-RPC error: %+v", driveResp.Error)
	}

	rawDrive, _ := json.Marshal(driveResp.Result)
	if !strings.Contains(string(rawDrive), "not enabled") || strings.Contains(string(rawDrive), "structuredContent") {
		t.Fatalf("expected plain-text provider disabled error for drive_list, got %s", rawDrive)
	}
}

func TestWorkitApply_SheetsQuotedRangeWithConsecutivePeriods(t *testing.T) {
	t.Parallel()

	quotedRange := "'Jan..Mar'!A1:B2"

	cases := []struct {
		op              string
		wantMethod      string
		wantEscapedPath string
		mockResp        map[string]any
	}{
		{
			op:              "sheets.spreadsheets.values.update",
			wantMethod:      http.MethodPut,
			wantEscapedPath: "/v4/spreadsheets/sheet-1/values/%27Jan..Mar%27%21A1:B2",
			mockResp: map[string]any{
				"spreadsheetId": "sheet-1",
				"updatedRange":  "'Jan..Mar'!A1:B2",
				"updatedCells":  2,
			},
		},
		{
			op:              "sheets.spreadsheets.values.append",
			wantMethod:      http.MethodPost,
			wantEscapedPath: "/v4/spreadsheets/sheet-1/values/%27Jan..Mar%27%21A1:B2:append",
			mockResp: map[string]any{
				"spreadsheetId": "sheet-1",
				"updates": map[string]any{
					"updatedRange": "'Jan..Mar'!A3:B3",
					"updatedRows":  1,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			t.Parallel()

			h := newApplyTestHarness(t)
			h.seedGoogleCred(t, "acc-1@example.com",
				[]string{"https://www.googleapis.com/auth/spreadsheets"},
				[]string{"https://www.googleapis.com/auth/spreadsheets"},
			)

			tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read workit:write")
			sess := initializeTestSession(t, h.srv, tok)

			h.apiFn = func(_ *http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, tc.mockResp), nil
			}

			payload := map[string]any{
				"op": tc.op,
				"args": map[string]any{
					"spreadsheetId":    "sheet-1",
					"range":            quotedRange,
					"valueInputOption": "RAW",
				},
				"body": map[string]any{
					"values":         []any{[]any{"Metric", 10}},
					"majorDimension": "ROWS",
				},
				"dry_run": true,
			}

			previewSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", payload))
			if previewSC["dry_run"] != true || previewSC["authorized"] != true {
				t.Fatalf("%s preview failed for %q: %+v", tc.op, quotedRange, previewSC)
			}

			paramsMap, _ := previewSC["params"].(map[string]any)
			if paramsMap["range"] != quotedRange {
				t.Fatalf("%s preview params.range = %v, want %q", tc.op, paramsMap["range"], quotedRange)
			}

			payload["dry_run"] = false

			liveSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "workit_apply", payload))
			if liveSC["outcome"] != outcomeApplied {
				t.Fatalf("%s live apply failed for %q: %+v", tc.op, quotedRange, liveSC)
			}

			h.mu.Lock()
			captured := h.lastAPIReq
			h.mu.Unlock()

			if captured == nil {
				t.Fatalf("%s did not capture HTTP request", tc.op)
			}

			if captured.Method != tc.wantMethod || captured.EscapedPath != tc.wantEscapedPath {
				t.Fatalf("%s request = %s %q, want %s %q",
					tc.op, captured.Method, captured.EscapedPath, tc.wantMethod, tc.wantEscapedPath)
			}
		})
	}
}
