package mcp

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type catalogTestHarness struct {
	srv       *Server
	priv      ed25519.PrivateKey
	store     *MemoryTokenStore
	nowMu     sync.Mutex
	now       time.Time
	googleSrv *httptest.Server
}

func newCatalogTestHarness(t *testing.T, googleHandler http.HandlerFunc) *catalogTestHarness {
	t.Helper()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	googleSrv := httptest.NewServer(googleHandler)
	t.Cleanup(googleSrv.Close)

	h := &catalogTestHarness{
		priv:      priv,
		store:     store,
		now:       time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
		googleSrv: googleSrv,
	}

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "mcp-google-cid",
		GoogleClientSecret: "mcp-google-csec",
		GoogleTokenURL:     googleSrv.URL + "/token",
		GoogleAPIEndpoint:  googleSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		Now: func() time.Time {
			h.nowMu.Lock()
			defer h.nowMu.Unlock()

			return h.now
		},
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	h.srv = srv

	return h
}

func (h *catalogTestHarness) advanceTime(d time.Duration) {
	h.nowMu.Lock()
	h.now = h.now.Add(d)
	h.nowMu.Unlock()
}

func (h *catalogTestHarness) seedGoogle(t *testing.T, subject, account string, scopes []string) {
	t.Helper()

	if err := h.store.Put(context.Background(), StoredCredential{
		Tenant:       TenantKey{Issuer: DefaultUpstreamIssuer, Subject: subject},
		Provider:     ProviderGoogle,
		Account:      account,
		Scopes:       scopes,
		RefreshToken: "rt-" + subject,
	}); err != nil {
		t.Fatalf("seedGoogle: %v", err)
	}
}

func decodeStructuredResult(t *testing.T, resp jsonRPCResponse) map[string]any {
	t.Helper()

	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}

	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}

	var toolRes struct {
		StructuredContent map[string]any   `json:"structuredContent"`
		Content           []mcpToolContent `json:"content"`
		IsError           bool             `json:"isError"`
	}
	if err := json.Unmarshal(raw, &toolRes); err != nil {
		t.Fatalf("unmarshal tool result: %v", err)
	}

	if toolRes.IsError {
		t.Fatalf("expected non-error tool result, got isError=true: %+v", toolRes.Content)
	}

	return toolRes.StructuredContent
}

func decodeReadEnvelope(t *testing.T, resp jsonRPCResponse) readEnvelopeResponse {
	t.Helper()

	sc := decodeStructuredResult(t, resp)

	raw, err := json.Marshal(sc)
	if err != nil {
		t.Fatalf("marshal structuredContent: %v", err)
	}

	var out readEnvelopeResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal readEnvelopeResponse: %v", err)
	}

	return out
}

func allCoreReadScopes() []string {
	return []string{
		"https://www.googleapis.com/auth/drive.readonly",
		"https://www.googleapis.com/auth/gmail.readonly",
		"https://www.googleapis.com/auth/calendar.readonly",
		"https://www.googleapis.com/auth/documents.readonly",
		"https://www.googleapis.com/auth/spreadsheets.readonly",
		"https://www.googleapis.com/auth/presentations.readonly",
		"https://www.googleapis.com/auth/tasks.readonly",
		"https://www.googleapis.com/auth/contacts.readonly",
	}
}

func TestWorkitRead_AllEightServicesAndZeroHandlerTasksProof(t *testing.T) {
	t.Parallel()

	var tokenRequests atomic.Int32

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			tokenRequests.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "batch-at",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case "/drive/v3/files":
			_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]any{{"id": "f1", "name": "Spec.md"}}})
		case "/gmail/v1/users/me/messages":
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": "m1", "threadId": "t1"}}})
		case "/calendar/v3/calendars/primary/events":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"id": "ev1", "summary": "Planning"}}})
		case "/v1/documents/doc-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"documentId": "doc-1", "title": "Architecture"})
		case "/v4/spreadsheets/sheet-1/values:batchGet":
			ranges := r.URL.Query()["ranges"]
			if len(ranges) != 2 || ranges[0] != "Sheet1!A1:B2" || ranges[1] != "Sheet2!A1:A5" {
				t.Errorf("unexpected sheets ranges query: %v", ranges)
			}

			_ = json.NewEncoder(w).Encode(map[string]any{"spreadsheetId": "sheet-1", "valueRanges": []map[string]any{{"range": "Sheet1!A1:B2"}}})
		case "/v1/presentations/deck-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"presentationId": "deck-1", "title": "Q4 Deck"})
		case "/tasks/v1/lists/@default/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"id": "task-1", "title": "Ship Bet 1"}}})
		case "/v1/people/me/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": []map[string]any{{"resourceName": "people/c1"}}})
		default:
			t.Errorf("unexpected upstream request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			http.NotFound(w, r)
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", allCoreReadScopes())
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// Zero-handler proof for tasks: verify no legacy tasks_* tool exists in tools/list.
	for _, def := range h.srv.tools.list(mcpProfileFull) {
		if strings.HasPrefix(def.Name, "tasks_") {
			t.Fatalf("expected zero dedicated tasks_* tool handler, found %q", def.Name)
		}
	}

	// Describe tasks.tasks.list directly and verify live authorization = true.
	descResp := callMCPTool(t, h.srv, tok, sess, "workit_describe", map[string]any{
		"op": "tasks.tasks.list",
	})

	descSC := decodeStructuredResult(t, descResp)
	if descSC["op"] != "tasks.tasks.list" || descSC["authorized"] != true || descSC["account"] != "alice@example.com" {
		t.Fatalf("unexpected describe response for tasks.tasks.list: %+v", descSC)
	}

	// Dispatch all 8 services in a single 8-call batch!
	readResp := callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "c-drive", "op": "drive.files.list", "args": map[string]any{"pageSize": 5}},
			{"id": "c-gmail", "op": "gmail.users.messages.list", "args": map[string]any{"q": "newer_than:7d", "maxResults": 5}},
			{"id": "c-cal", "op": "calendar.events.list", "args": map[string]any{"calendarId": "primary", "singleEvents": true}},
			{"id": "c-docs", "op": "docs.documents.get", "args": map[string]any{"documentId": "doc-1"}},
			{"id": "c-sheets", "op": "sheets.spreadsheets.values.batchGet", "args": map[string]any{"spreadsheetId": "sheet-1", "ranges": []string{"Sheet1!A1:B2", "Sheet2!A1:A5"}}},
			{"id": "c-slides", "op": "slides.presentations.get", "args": map[string]any{"presentationId": "deck-1"}},
			{"id": "c-tasks", "op": "tasks.tasks.list", "args": map[string]any{"tasklist": "@default", "maxResults": 10}},
			{"id": "c-people", "op": "people.people.connections.list", "args": map[string]any{"resourceName": "people/me", "personFields": "names,emailAddresses"}},
		},
	})

	env := decodeReadEnvelope(t, readResp)
	if env.Account != "alice@example.com" || len(env.CatalogHash) != 64 {
		t.Fatalf("unexpected envelope header: account=%q hash=%q", env.Account, env.CatalogHash)
	}

	wantOrder := []string{"c-drive", "c-gmail", "c-cal", "c-docs", "c-sheets", "c-slides", "c-tasks", "c-people"}
	if len(env.Results) != len(wantOrder) {
		t.Fatalf("expected %d results, got %d", len(wantOrder), len(env.Results))
	}

	for i, wantID := range wantOrder {
		res := env.Results[i]
		if res.ID != wantID {
			t.Fatalf("result[%d].id = %q, want %q", i, res.ID, wantID)
		}

		if res.Error != nil {
			t.Fatalf("result[%d] (%s) unexpected error: %+v", i, res.Op, res.Error)
		}

		if !res.Complete || res.Data == nil || res.Source == nil || res.Source.Provider != "google" {
			t.Fatalf("result[%d] (%s) incomplete or missing metadata: %+v", i, res.Op, res)
		}
	}

	// One shared TokenSource per envelope means only 1 /token refresh for all 8 concurrent calls.
	if got := tokenRequests.Load(); got != 1 {
		t.Fatalf("expected 1 shared /token exchange per batch, got %d", got)
	}
}

func TestWorkitDescribe_SearchAndGrantStatus(t *testing.T) {
	t.Parallel()

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("workit_describe must never hit upstream Google APIs: %s", r.URL.Path)
		http.NotFound(w, r)
	})

	// Alice has only drive.readonly; Bob has no connected account.
	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/drive.readonly"})
	tokAlice := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	tokBob := mintTestDirectToken(t, h.priv, "bob", DefaultResourceURL, "workit:read")
	sessAlice := initializeTestSession(t, h.srv, tokAlice)
	sessBob := initializeTestSession(t, h.srv, tokBob)

	// Search by query + service with limit clamping.
	searchResp := callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_describe", map[string]any{
		"query":   "messages",
		"service": "gmail",
		"limit":   50,
	})
	sc := decodeStructuredResult(t, searchResp)

	ops, ok := sc["operations"].([]any)
	if !ok || len(ops) == 0 || len(ops) > maxDescribeLimit {
		t.Fatalf("unexpected search operations count: %v", sc["operations"])
	}

	firstOp := ops[0].(map[string]any)
	if firstOp["authorized"] != false {
		t.Fatalf("expected gmail op unauthorized for drive-only caller, got %+v", firstOp)
	}

	// Unconnected user gets authorized=false, reason="no_connected_account".
	bobResp := callMCPTool(t, h.srv, tokBob, sessBob, "workit_describe", map[string]any{
		"op": "drive.files.list",
	})

	bobSC := decodeStructuredResult(t, bobResp)
	if bobSC["authorized"] != false || bobSC["reason"] != "no_connected_account" {
		t.Fatalf("expected unconnected status for bob, got %+v", bobSC)
	}

	// Unknown op returns MCP error with closest permitted ops hint.
	unkResp := callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_describe", map[string]any{
		"op": "gmail.users.messages.delete",
	})

	unkRaw, _ := json.Marshal(unkResp.Result)
	if !strings.Contains(string(unkRaw), `"isError":true`) || !strings.Contains(string(unkRaw), "closest permitted ops") {
		t.Fatalf("expected closest permitted ops hint on unknown op, got %s", unkRaw)
	}
}

func TestWorkitRead_EnvelopeBudgetsAndValidation(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	})

	h.seedGoogle(t, "alice", "alice@example.com", allCoreReadScopes())
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	tooMany := make([]map[string]any, 0, maxWorkitReadCalls+1)
	for i := 0; i < maxWorkitReadCalls+1; i++ {
		tooMany = append(tooMany, map[string]any{"id": "c" + string(rune('a'+i)), "op": "drive.about.get"})
	}

	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"empty_calls", map[string]any{"calls": []map[string]any{}}},
		{"too_many_calls", map[string]any{"calls": tooMany}},
		{"duplicate_ids", map[string]any{"calls": []map[string]any{
			{"id": "dup", "op": "drive.about.get"},
			{"id": "dup", "op": "drive.files.list"},
		}}},
		{"empty_id", map[string]any{"calls": []map[string]any{
			{"id": "", "op": "drive.about.get"},
		}}},
		{"empty_op", map[string]any{"calls": []map[string]any{
			{"id": "a", "op": ""},
		}}},
	} {
		resp := callMCPTool(t, h.srv, tok, sess, "workit_read", tc.args)

		raw, _ := json.Marshal(resp.Result)
		if !strings.Contains(string(raw), `"isError":true`) {
			t.Fatalf("%s: expected envelope isError=true, got %s", tc.name, raw)
		}
	}

	if hits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits on invalid envelopes, got %d", hits.Load())
	}
}

func TestWorkitRead_PreflightMissingScopeZeroUpstreamCalls(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		http.NotFound(w, r)
	})

	// Alice only has drive.readonly; no Gmail or Tasks scopes.
	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/drive.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	resp := callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "g1", "op": "gmail.users.messages.list"},
			{"id": "t1", "op": "tasks.tasks.list", "args": map[string]any{"tasklist": "@default"}},
		},
	})

	env := decodeReadEnvelope(t, resp)
	for _, res := range env.Results {
		if res.Error == nil || res.Error.Code != "insufficient_grant" || res.Error.Retryable || len(res.Error.MissingScopes) == 0 {
			t.Fatalf("expected preflight insufficient_grant for %s, got %+v", res.Op, res)
		}
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream HTTP calls on preflight denial, got %d", hits)
	}
}

func TestWorkitRead_GmailMIMEDecodePreservesQuotedText(t *testing.T) {
	t.Parallel()

	plainBody := "Confirmed for Friday.\n\nOn Thu, Dec 10, 2026 Alice wrote:\n> Please keep this quoted approval verbatim.\n> Ref: INV-9042"
	htmlBody := "<p>Confirmed for Friday.</p><blockquote>Please keep this quoted approval verbatim.</blockquote>"

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
		case "/gmail/v1/users/me/messages/msg-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "msg-1",
				"threadId": "thr-1",
				"snippet":  "Confirmed for Friday.",
				"payload": map[string]any{
					"mimeType": "multipart/mixed",
					"headers": []map[string]any{
						{"name": "From", "value": "bob@example.com"},
						{"name": "Subject", "value": "Re: Approval"},
					},
					"parts": []map[string]any{
						{
							"partId":   "0",
							"mimeType": "multipart/alternative",
							"parts": []map[string]any{
								{
									"partId":   "0.0",
									"mimeType": "text/plain",
									"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte(plainBody))},
								},
								{
									"partId":   "0.1",
									"mimeType": "text/html",
									"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte(htmlBody))},
								},
							},
						},
						{
							"partId":   "1",
							"mimeType": "application/pdf",
							"filename": "invoice.pdf",
							"body":     map[string]any{"attachmentId": "att-1", "size": 4096},
						},
					},
				},
			})
		case "/gmail/v1/users/me/threads/thr-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "thr-1",
				"messages": []map[string]any{
					{
						"id":       "msg-1",
						"threadId": "thr-1",
						"payload": map[string]any{
							"mimeType": "text/plain",
							"headers":  []map[string]any{{"name": "Subject", "value": "Re: Approval"}},
							"body":     map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte(plainBody))},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	resp := callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "m-dec", "op": "gmail.users.messages.get", "args": map[string]any{"id": "msg-1", "format": "full"}},
			{"id": "m-raw", "op": "gmail.users.messages.get", "args": map[string]any{"id": "msg-1", "format": "full"}, "decode": false},
			{"id": "t-dec", "op": "gmail.users.threads.get", "args": map[string]any{"id": "thr-1", "format": "full"}},
		},
	})

	env := decodeReadEnvelope(t, resp)

	// 1. Default decode=true preserves quoted text verbatim + attachments + raw data.
	if env.Results[0].Data == nil || env.Results[0].Decoded == nil {
		t.Fatalf("expected both data and decoded on gmail message get: %+v", env.Results[0])
	}

	decMap := env.Results[0].Decoded.(map[string]any)
	if decMap["text_plain"] != plainBody {
		t.Fatalf("text_plain mismatch:\ngot:  %q\nwant: %q", decMap["text_plain"], plainBody)
	}

	if decMap["text_html"] != htmlBody {
		t.Fatalf("text_html mismatch: %q", decMap["text_html"])
	}

	atts := decMap["attachments"].([]any)
	if len(atts) != 1 || atts[0].(map[string]any)["filename"] != "invoice.pdf" || atts[0].(map[string]any)["attachment_id"] != "att-1" {
		t.Fatalf("unexpected attachments: %+v", atts)
	}

	// 2. decode=false omits decoded.
	if env.Results[1].Decoded != nil || env.Results[1].Data == nil {
		t.Fatalf("expected decode=false to omit decoded and keep data, got %+v", env.Results[1])
	}

	// 3. Thread decode returns decoded.messages.
	thrDec := env.Results[2].Decoded.(map[string]any)

	thrMsgs := thrDec["messages"].([]any)
	if len(thrMsgs) != 1 || thrMsgs[0].(map[string]any)["text_plain"] != plainBody {
		t.Fatalf("unexpected decoded thread: %+v", thrDec)
	}
}

func TestWorkitRead_BoundedParallelismAndPartialFailureIsolation(t *testing.T) {
	t.Parallel()

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
			return
		}

		cur := inFlight.Add(1)

		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}

		defer inFlight.Add(-1)

		time.Sleep(40 * time.Millisecond)

		switch r.URL.Path {
		case "/drive/v3/files/f-429":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "Rate limit exceeded"}})
		case "/drive/v3/files/f-503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "Backend temporarily unavailable"}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")})
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/drive.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	resp := callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "ok-1", "op": "drive.files.get", "args": map[string]any{"fileId": "f-1"}},
			{"id": "bad-op", "op": "drive.files.delete", "args": map[string]any{"fileId": "f-1"}},
			{"id": "err-429", "op": "drive.files.get", "args": map[string]any{"fileId": "f-429"}},
			{"id": "ok-2", "op": "drive.files.get", "args": map[string]any{"fileId": "f-2"}},
			{"id": "err-503", "op": "drive.files.get", "args": map[string]any{"fileId": "f-503"}},
			{"id": "ok-3", "op": "drive.files.get", "args": map[string]any{"fileId": "f-3"}},
			{"id": "ok-4", "op": "drive.files.get", "args": map[string]any{"fileId": "f-4"}},
			{"id": "ok-5", "op": "drive.files.get", "args": map[string]any{"fileId": "f-5"}},
		},
	})

	env := decodeReadEnvelope(t, resp)
	if len(env.Results) != 8 {
		t.Fatalf("expected 8 ordered results, got %d", len(env.Results))
	}

	if peak := maxInFlight.Load(); peak < 2 || peak > maxConcurrentReads {
		t.Fatalf("expected concurrent reads in [2, %d], observed peak=%d", maxConcurrentReads, peak)
	}

	if env.Results[0].ID != "ok-1" || env.Results[0].Error != nil {
		t.Fatalf("expected ok-1 success, got %+v", env.Results[0])
	}

	if env.Results[1].Error == nil || env.Results[1].Error.Code != "unknown_operation" {
		t.Fatalf("expected unknown_operation for drive.files.delete, got %+v", env.Results[1])
	}

	if env.Results[2].Error == nil || env.Results[2].Error.Code != "rate_limited" || !env.Results[2].Error.Retryable || env.Results[2].Error.RetryAfterSec == nil || *env.Results[2].Error.RetryAfterSec != 7 {
		t.Fatalf("expected 429 rate_limited with retry_after_sec=7, got %+v", env.Results[2])
	}

	if env.Results[4].Error == nil || env.Results[4].Error.Code != "upstream_error" || env.Results[4].Error.Status != 503 || !env.Results[4].Error.Retryable {
		t.Fatalf("expected 503 upstream_error retryable, got %+v", env.Results[4])
	}

	if env.Results[7].ID != "ok-5" || env.Results[7].Error != nil {
		t.Fatalf("expected ok-5 preserved at index 7, got %+v", env.Results[7])
	}
}

func TestWorkitRead_SealedCursorRoundTripAndSecurityRejections(t *testing.T) {
	t.Parallel()

	var lastFieldsSeen atomic.Value

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
			return
		}

		if r.URL.Path == "/gmail/v1/users/me/messages" {
			lastFieldsSeen.Store(r.URL.Query().Get("fields"))

			switch r.URL.Query().Get("pageToken") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"messages":      []map[string]any{{"id": "m1"}},
					"nextPageToken": "tok-page-2",
				})
			case "tok-page-2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"messages": []map[string]any{{"id": "m2"}},
				})
			case "tok-loop":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"messages":      []map[string]any{{"id": "m-loop"}},
					"nextPageToken": "tok-loop",
				})
			default:
				http.Error(w, "unexpected token", http.StatusBadRequest)
			}

			return
		}

		http.NotFound(w, r)
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	h.seedGoogle(t, "bob", "bob@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})

	tokAlice := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	tokBob := mintTestDirectToken(t, h.priv, "bob", DefaultResourceURL, "workit:read")
	sessAlice := initializeTestSession(t, h.srv, tokAlice)
	sessBob := initializeTestSession(t, h.srv, tokBob)

	// Page 1 with fields omitting nextPageToken -> server auto-preserves nextPageToken!
	page1Resp := callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_read", map[string]any{
		"calls": []map[string]any{
			{
				"id":     "p1",
				"op":     "gmail.users.messages.list",
				"args":   map[string]any{"q": "label:inbox", "maxResults": 1},
				"fields": "messages(id)",
			},
		},
	})

	env1 := decodeReadEnvelope(t, page1Resp)
	if env1.Results[0].Complete || env1.Results[0].NextCursor == "" {
		t.Fatalf("expected incomplete page 1 with sealed next_cursor, got %+v", env1.Results[0])
	}

	if gotFields, _ := lastFieldsSeen.Load().(string); gotFields != "nextPageToken,messages(id)" {
		t.Fatalf("expected auto-preserved nextPageToken in fields, got %q", gotFields)
	}

	if p1Data, ok := env1.Results[0].Data.(map[string]any); ok {
		if _, dup := p1Data["nextPageToken"]; dup {
			t.Fatalf("expected raw nextPageToken stripped from data when not explicitly requested, got %+v", p1Data)
		}
	}

	cursor := env1.Results[0].NextCursor

	// Page 2 succeeds with matching args/fields/tenant/op.
	page2Resp := callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_read", map[string]any{
		"calls": []map[string]any{
			{
				"id":     "p2",
				"op":     "gmail.users.messages.list",
				"args":   map[string]any{"maxResults": 1, "q": "label:inbox"},
				"fields": "messages(id)",
				"cursor": cursor,
			},
		},
	})

	env2 := decodeReadEnvelope(t, page2Resp)
	if env2.Results[0].Error != nil || !env2.Results[0].Complete || env2.Results[0].NextCursor != "" {
		t.Fatalf("expected complete page 2, got %+v", env2.Results[0])
	}

	// Reject tampered, non-canonical trailing base64url bits, cross-op, args-mismatch, fields-mismatch, cursor+pageToken combo.
	tamperPos := len(cursor) - 10

	tamperChar := byte('A')
	if cursor[tamperPos] == tamperChar {
		tamperChar = 'B'
	}

	tampered := cursor[:tamperPos] + string(tamperChar) + cursor[tamperPos+1:]

	const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	lastIdx := strings.IndexByte(base64URLAlphabet, cursor[len(cursor)-1])
	if lastIdx < 0 {
		t.Fatalf("unexpected non-base64url trailing cursor char %q", cursor[len(cursor)-1])
	}

	malleable := cursor[:len(cursor)-1] + string(base64URLAlphabet[lastIdx^1])

	badCalls := []map[string]any{
		{"id": "tamper", "op": "gmail.users.messages.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1}, "fields": "messages(id)", "cursor": tampered},
		{"id": "malleable", "op": "gmail.users.messages.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1}, "fields": "messages(id)", "cursor": malleable},
		{"id": "x-op", "op": "gmail.users.threads.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1}, "fields": "messages(id)", "cursor": cursor},
		{"id": "x-args", "op": "gmail.users.messages.list", "args": map[string]any{"q": "different", "maxResults": 1}, "fields": "messages(id)", "cursor": cursor},
		{"id": "x-fields", "op": "gmail.users.messages.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1}, "fields": "messages(id,threadId)", "cursor": cursor},
		{"id": "both-tok", "op": "gmail.users.messages.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1, "pageToken": "raw"}, "fields": "messages(id)", "cursor": cursor},
	}

	badEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_read", map[string]any{"calls": badCalls}))
	for _, res := range badEnv.Results {
		if res.Error == nil || res.Error.Code != "invalid_cursor" {
			t.Fatalf("expected invalid_cursor for %s, got %+v", res.ID, res)
		}
	}

	// Reject cross-tenant replay (Bob using Alice's cursor).
	bobEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tokBob, sessBob, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "x-tenant", "op": "gmail.users.messages.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1}, "fields": "messages(id)", "cursor": cursor},
		},
	}))
	if bobEnv.Results[0].Error == nil || bobEnv.Results[0].Error.Code != "invalid_cursor" {
		t.Fatalf("expected cross-tenant invalid_cursor, got %+v", bobEnv.Results[0])
	}

	// Reject expired cursor after advancing time past 30m TTL.
	h.advanceTime(31 * time.Minute)

	expEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "expired", "op": "gmail.users.messages.list", "args": map[string]any{"q": "label:inbox", "maxResults": 1}, "fields": "messages(id)", "cursor": cursor},
		},
	}))
	if expEnv.Results[0].Error == nil || expEnv.Results[0].Error.Code != "invalid_cursor" || !strings.Contains(expEnv.Results[0].Error.Hint, "expired") {
		t.Fatalf("expected expired invalid_cursor, got %+v", expEnv.Results[0])
	}

	// Detect cursor loop when upstream returns identical pageToken.
	loopArgsHash, _ := hashCanonicalArgs(map[string]any{})

	loopCursor, err := h.srv.tools.cursors.seal(sealedCursorPayload{
		V:           cursorVersion,
		Iss:         DefaultUpstreamIssuer,
		Sub:         "alice",
		Acct:        "alice@example.com",
		Op:          "gmail.users.messages.list",
		ArgsHash:    loopArgsHash,
		Fields:      "",
		CatalogHash: h.srv.tools.catalog.CatalogHash,
		Tok:         "tok-loop",
		Exp:         h.now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("seal loop cursor: %v", err)
	}

	loopEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tokAlice, sessAlice, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "loop", "op": "gmail.users.messages.list", "cursor": loopCursor},
		},
	}))
	if loopEnv.Results[0].Error == nil || loopEnv.Results[0].Error.Code != "cursor_loop" {
		t.Fatalf("expected cursor_loop error, got %+v", loopEnv.Results[0])
	}
}

func TestWorkitRead_PathTraversalUserIDSpoofAndRedirectDefense(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})

			return
		}

		hits.Add(1)

		if r.URL.Path == "/drive/v3/files/redirect-evil" {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
			return
		}

		http.NotFound(w, r)
	})

	h.seedGoogle(t, "alice", "alice@example.com", allCoreReadScopes())
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// Path traversal & Gmail userId override rejected BEFORE any upstream HTTP call.
	badPathEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "p1", "op": "drive.files.get", "args": map[string]any{"fileId": "../other"}},
			{"id": "p2", "op": "drive.files.get", "args": map[string]any{"fileId": "a/b"}},
			{"id": "p3", "op": "drive.files.get", "args": map[string]any{"fileId": "a%2fb"}},
			{"id": "p4", "op": "drive.files.get", "args": map[string]any{"fileId": "a%2eb"}},
			{"id": "p5", "op": "drive.files.get", "args": map[string]any{"fileId": "bad\x00id"}},
			{"id": "p6", "op": "people.people.get", "args": map[string]any{"resourceName": "people/me/../secret", "personFields": "names"}},
			{"id": "p7", "op": "gmail.users.messages.list", "args": map[string]any{"userId": "victim@example.com"}},
			{"id": "p8", "op": "drive.files.list", "args": map[string]any{"pageSize": 1.5}},
		},
	}))

	for _, res := range badPathEnv.Results {
		if res.Error == nil || res.Error.Code != "invalid_arguments" {
			t.Fatalf("expected invalid_arguments for %s, got %+v", res.ID, res)
		}
	}

	if got := hits.Load(); got != 0 {
		t.Fatalf("expected 0 upstream hits on rejected path/arg calls, got %d", got)
	}

	// Cross-host redirect must be rejected.
	redirEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "r1", "op": "drive.files.get", "args": map[string]any{"fileId": "redirect-evil"}},
		},
	}))
	if redirEnv.Results[0].Error == nil || redirEnv.Results[0].Error.Code != "disallowed_redirect" {
		t.Fatalf("expected disallowed_redirect, got %+v", redirEnv.Results[0])
	}
}

func TestWorkitRead_CapPlusOneTruncationArtifactRef(t *testing.T) {
	t.Parallel()

	oversized := `{"files":[{"blob":"` + strings.Repeat("A", maxReadResponseBytes+128) + `"}]}`

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
			return
		}

		_, _ = w.Write([]byte(oversized))
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/drive.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "big", "op": "drive.files.list", "args": map[string]any{"pageSize": 100}},
		},
	}))

	res := env.Results[0]
	if res.Error != nil || res.Complete || !res.Truncated || res.Data != nil || res.ArtifactRef == nil {
		t.Fatalf("expected explicit truncation + artifact_ref without corrupted data, got %+v", res)
	}

	ref := res.ArtifactRef
	if ref.Schema != artifactRefSchema || len(ref.SHA256) != 64 || ref.SizeBytesRead != maxReadResponseBytes+1 || ref.ExceededCapBytes != maxReadResponseBytes || ref.SourceOp != "drive.files.list" {
		t.Fatalf("unexpected artifact_ref: %+v", ref)
	}
}

func TestWorkitRead_FieldUnavailableRejectedExplicitly(t *testing.T) {
	t.Parallel()

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream call: %s", r.URL.Path)
		http.NotFound(w, r)
	})

	// Clone catalog with a test op having SupportsFields=false to verify explicit error path.
	catCopy := *h.srv.tools.catalog

	catCopy.byID = make(map[string]*catalogOp, len(h.srv.tools.catalog.byID)+1)
	for k, v := range h.srv.tools.catalog.byID {
		catCopy.byID[k] = v
	}

	noFieldsOp := &catalogOp{
		ID:             "test.nofields.get",
		Service:        "drive",
		Version:        "v3",
		RootURL:        "https://www.googleapis.com/",
		ServicePath:    "drive/v3/",
		Path:           "about",
		HTTPMethod:     "GET",
		Scopes:         []string{"https://www.googleapis.com/auth/drive.readonly"},
		SupportsFields: false,
		paramsByName:   map[string]*catalogParam{},
		patternCache:   map[string]*regexp.Regexp{},
	}
	catCopy.byID[noFieldsOp.ID] = noFieldsOp
	h.srv.tools.catalog = &catCopy

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/drive.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "nf", "op": "test.nofields.get", "fields": "user"},
		},
	}))
	if env.Results[0].Error == nil || env.Results[0].Error.Code != "field_unavailable" {
		t.Fatalf("expected field_unavailable error, got %+v", env.Results[0])
	}
}

func TestServer_MCPSessionProfilesCoreAndFull(t *testing.T) {
	t.Parallel()

	srv, priv := newTestServerWithDirectKeys(t, false)
	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

	initWith := func(target, headerVal string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Authorization", "Bearer "+tok)

		if headerVal != "" {
			req.Header.Set(headerMCPProfile, headerVal)
		}

		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		return rec
	}

	// 1. Unknown profile -> HTTP 400 + JSON-RPC -32602.
	badRec := initWith("/mcp?profile=invalid", "")
	if badRec.Code != http.StatusBadRequest || !strings.Contains(badRec.Body.String(), "-32602") {
		t.Fatalf("expected 400/-32602 for unknown profile, got %d %s", badRec.Code, badRec.Body.String())
	}

	// 2. Conflicting header + query -> HTTP 400 + JSON-RPC -32602.
	conflictRec := initWith("/mcp?profile=full", "core")
	if conflictRec.Code != http.StatusBadRequest || !strings.Contains(conflictRec.Body.String(), "-32602") {
		t.Fatalf("expected 400/-32602 for conflicting profiles, got %d %s", conflictRec.Code, conflictRec.Body.String())
	}

	// 3. Header X-Workit-MCP-Profile: core -> 5 core tools for eligible Google writer, listChanged=false, legacy tool rejected with -32601.
	coreRec := initWith("/mcp", "core")
	if coreRec.Code != http.StatusOK || !strings.Contains(coreRec.Body.String(), `"listChanged":false`) {
		t.Fatalf("unexpected core initialize: %d %s", coreRec.Code, coreRec.Body.String())
	}

	coreSess := coreRec.Header().Get(headerMCPSessionID)
	listReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listReq.Header.Set(headerMCPSessionID, coreSess)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, listReq)

	var listResp struct {
		Result struct {
			Tools []mcpToolDefinition `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)

	if len(listResp.Result.Tools) != 5 {
		t.Fatalf("expected 5 core tools for eligible Google writer, got %d: %+v", len(listResp.Result.Tools), listResp.Result.Tools)
	}

	gotNames := map[string]bool{}
	for _, tool := range listResp.Result.Tools {
		gotNames[tool.Name] = true
	}

	for _, want := range []string{"workit_connection_status", "workit_connect_provider", "workit_describe", "workit_read", "workit_apply"} {
		if !gotNames[want] {
			t.Fatalf("missing core tool %q in core profile: %+v", want, gotNames)
		}
	}

	// Unlisted legacy tool rejected with -32601 in core session.
	legacyCall := callMCPTool(t, srv, tok, coreSess, "drive_list", map[string]any{})
	if legacyCall.Error == nil || legacyCall.Error.Code != -32601 {
		t.Fatalf("expected -32601 for drive_list in core profile, got %+v", legacyCall)
	}

	// 4. Query ?profile=core also binds core profile.
	qryCoreRec := initWith("/mcp?profile=core", "")
	if qryCoreRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?profile=core, got %d", qryCoreRec.Code)
	}

	qrySess := qryCoreRec.Header().Get(headerMCPSessionID)

	qryCall := callMCPTool(t, srv, tok, qrySess, "gmail_search", map[string]any{})
	if qryCall.Error == nil || qryCall.Error.Code != -32601 {
		t.Fatalf("expected -32601 for gmail_search in ?profile=core session, got %+v", qryCall)
	}
}

func TestLegacyTools_DriveListSearchGmailGetAndDriveReadGolden(t *testing.T) {
	t.Parallel()

	var capturedQueries []string
	var queryMu sync.Mutex

	quotedPlain := "Thanks!\n\nOn Wed Alice wrote:\n> Keep this quoted text"
	quotedHTML := "<p>Thanks!</p><blockquote>Keep this quoted text</blockquote>"
	rawRFC822 := "From: sender@example.com\r\nSubject: Raw Subject\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nRaw body\n> Quoted line"

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
		case "/files", "/drive/v3/files":
			queryMu.Lock()

			capturedQueries = append(capturedQueries, r.URL.Query().Get("q"))

			queryMu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nextPageToken": "nxt-1",
				"files":         []map[string]any{{"id": "f1", "name": "O'Reilly.pdf", "mimeType": "application/pdf"}},
			})
		case "/files/f-big", "/drive/v3/files/f-big":
			if r.URL.Query().Get("alt") == "media" {
				_, _ = w.Write([]byte(strings.Repeat("Z", maxDriveReadBytes+64)))
				return
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "f-big", "name": "large.txt", "mimeType": "text/plain"})
		case "/gmail/v1/users/me/messages/m-full", "/users/me/messages/m-full":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-full",
				"threadId": "t-full",
				"snippet":  "Thanks!",
				"payload": map[string]any{
					"mimeType": "multipart/mixed",
					"headers":  []map[string]any{{"name": "Subject", "value": "Full Body Test"}},
					"parts": []map[string]any{
						{"partId": "0", "mimeType": "text/plain", "body": map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte(quotedPlain))}},
						{"partId": "1", "mimeType": "text/html", "body": map[string]any{"data": base64.RawURLEncoding.EncodeToString([]byte(quotedHTML))}},
						{"partId": "2", "mimeType": "text/csv", "filename": "data.csv", "body": map[string]any{"attachmentId": "att-csv", "size": 128}},
					},
				},
			})
		case "/gmail/v1/users/me/messages/m-raw", "/users/me/messages/m-raw":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m-raw",
				"threadId": "t-raw",
				"snippet":  "Raw body",
				"raw":      base64.RawURLEncoding.EncodeToString([]byte(rawRFC822)),
			})
		default:
			http.NotFound(w, r)
		}
	})

	h.seedGoogle(t, "alice", "alice@example.com", allCoreReadScopes())
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. drive_list default query + exact keys (account, next_page_token, files).
	dlSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "drive_list", map[string]any{}))
	if dlSC["account"] != "alice@example.com" || dlSC["next_page_token"] != "nxt-1" {
		t.Fatalf("unexpected drive_list result: %+v", dlSC)
	}

	// 2. drive_search escaping single quote + raw query passthrough + exact keys (no next_page_token).
	dsSC := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "drive_search", map[string]any{"query": "O'Reilly"}))
	if _, hasNPT := dsSC["next_page_token"]; hasNPT {
		t.Fatalf("drive_search must preserve legacy keys without next_page_token: %+v", dsSC)
	}

	_ = decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "drive_search", map[string]any{"query": "fullText contains 'budget'"}))

	queryMu.Lock()

	gotQueries := append([]string(nil), capturedQueries...)

	queryMu.Unlock()

	if len(gotQueries) != 3 ||
		gotQueries[0] != "trashed = false" ||
		gotQueries[1] != `name contains 'O\'Reilly' and trashed = false` ||
		gotQueries[2] != "fullText contains 'budget'" {
		t.Fatalf("unexpected drive queries: %#v", gotQueries)
	}

	// 3. gmail_get format=full returns decoded body_text, body_html, attachments without losing legacy keys.
	gmFull := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{"message_id": "m-full", "format": "full"}))
	if gmFull["body_text"] != quotedPlain || gmFull["body_html"] != quotedHTML || gmFull["id"] != "m-full" {
		t.Fatalf("unexpected gmail_get format=full result: %+v", gmFull)
	}

	atts := gmFull["attachments"].([]any)
	if len(atts) != 1 || atts[0].(map[string]any)["filename"] != "data.csv" {
		t.Fatalf("unexpected gmail_get attachments: %+v", atts)
	}

	// 4. gmail_get format=raw decodes RFC 822 body + headers.
	gmRaw := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "gmail_get", map[string]any{"message_id": "m-raw", "format": "raw"}))
	if !strings.Contains(gmRaw["body_text"].(string), "> Quoted line") {
		t.Fatalf("expected raw RFC 822 decoded body preserving quote, got %+v", gmRaw)
	}

	// 5. drive_read > 1 MiB reports truncated=true, size_bytes, and artifact_ref.
	drBig := decodeStructuredResult(t, callMCPTool(t, h.srv, tok, sess, "drive_read", map[string]any{"file_id": "f-big"}))
	if drBig["truncated"] != true || len(drBig["content"].(string)) != maxDriveReadBytes || drBig["artifact_ref"] == nil {
		t.Fatalf("expected explicit truncation metadata on oversized drive_read, got truncated=%v len=%d ref=%v", drBig["truncated"], len(drBig["content"].(string)), drBig["artifact_ref"])
	}
}

func TestWorkitRead_PeopleMasksAndRuntimeRequiredParams(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600})
			return
		}

		upstreamHits.Add(1)

		switch r.URL.Path {
		case "/v1/people/me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resourceName": "people/me",
				"personFields": r.URL.Query().Get("personFields"),
				"includeField": r.URL.Query().Get("requestMask.includeField"),
			})
		case "/v1/people/me/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections":  []map[string]any{{"resourceName": "people/c1"}},
				"personFields": r.URL.Query().Get("personFields"),
				"includeField": r.URL.Query().Get("requestMask.includeField"),
			})
		case "/v1/otherContacts":
			_ = json.NewEncoder(w).Encode(map[string]any{"otherContacts": []map[string]any{}})
		case "/v1/otherContacts:search":
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{}, "query": r.URL.Query().Get("query")})
		case "/v1/people:listDirectoryPeople":
			_ = json.NewEncoder(w).Encode(map[string]any{"people": []map[string]any{}})
		case "/v1/people:searchDirectoryPeople":
			_ = json.NewEncoder(w).Encode(map[string]any{"people": []map[string]any{}})
		case "/v4/spreadsheets/sheet-1/values:batchGet":
			_ = json.NewEncoder(w).Encode(map[string]any{"spreadsheetId": "sheet-1", "valueRanges": []map[string]any{}})
		case "/drive/v3/about":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"emailAddress": "alice@example.com"}})
		case "/drive/v3/files/f1/comments/c1/replies/r1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "r1", "content": "ok"})
		default:
			t.Errorf("unexpected upstream request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			http.NotFound(w, r)
		}
	})

	scopes := append(allCoreReadScopes(),
		"https://www.googleapis.com/auth/contacts.other.readonly",
		"https://www.googleapis.com/auth/directory.readonly",
	)
	h.seedGoogle(t, "alice", "alice@example.com", scopes)
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. Missing or empty runtime-required / mask-group params fail fast with ZERO upstream calls.
	failBatch := []struct {
		call     map[string]any
		wantHint string
	}{
		{
			call:     map[string]any{"id": "p-get-nomask", "op": "people.people.get", "args": map[string]any{"resourceName": "people/me"}},
			wantHint: "preferred: personFields; alternatives: requestMask.includeField",
		},
		{
			call:     map[string]any{"id": "p-conn-nomask", "op": "people.people.connections.list", "args": map[string]any{"resourceName": "people/me"}},
			wantHint: "preferred: personFields; alternatives: requestMask.includeField",
		},
		{
			call:     map[string]any{"id": "p-other-list", "op": "people.otherContacts.list", "args": map[string]any{}},
			wantHint: "readMask",
		},
		{
			call:     map[string]any{"id": "p-other-search", "op": "people.otherContacts.search", "args": map[string]any{"query": "alice"}},
			wantHint: "readMask",
		},
		{
			call:     map[string]any{"id": "p-dir-list-nosrc", "op": "people.people.listDirectoryPeople", "args": map[string]any{"readMask": "names", "sources": []string{}}},
			wantHint: "sources",
		},
		{
			call:     map[string]any{"id": "p-dir-search", "op": "people.people.searchDirectoryPeople", "args": map[string]any{"readMask": "names"}},
			wantHint: "query, sources",
		},
		{
			call:     map[string]any{"id": "s-batch-empty", "op": "sheets.spreadsheets.values.batchGet", "args": map[string]any{"spreadsheetId": "sheet-1", "ranges": []string{}}},
			wantHint: "ranges",
		},
		{
			call:     map[string]any{"id": "d-replies-nofields", "op": "drive.replies.get", "args": map[string]any{"fileId": "f1", "commentId": "c1", "replyId": "r1"}},
			wantHint: "fields",
		},
	}

	failCalls := make([]map[string]any, 0, len(failBatch))
	for _, tc := range failBatch {
		failCalls = append(failCalls, tc.call)
	}

	failEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": failCalls,
	}))

	for i, res := range failEnv.Results {
		if res.Error == nil || res.Error.Code != errCodeMissingRequiredParam || !strings.Contains(res.Error.Hint, failBatch[i].wantHint) {
			t.Fatalf("failBatch[%d] (%s) expected %s containing %q, got %+v", i, res.ID, errCodeMissingRequiredParam, failBatch[i].wantHint, res)
		}
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits on preflight validation failures, got %d", hits)
	}

	// 2. Satisfied calls succeed, including preferred personFields, deprecated requestMask.includeField alias, and empty-query warmup.
	okBatch1 := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "get-pref", "op": "people.people.get", "args": map[string]any{"resourceName": "people/me", "personFields": "names,emailAddresses"}},
			{"id": "get-alias", "op": "people.people.get", "args": map[string]any{"resourceName": "people/me", "requestMask.includeField": "person.names"}},
			{"id": "conn-pref", "op": "people.people.connections.list", "args": map[string]any{"resourceName": "people/me", "personFields": "names"}},
			{"id": "conn-alias", "op": "people.people.connections.list", "args": map[string]any{"resourceName": "people/me", "requestMask.includeField": "person.names"}},
			{"id": "other-list", "op": "people.otherContacts.list", "args": map[string]any{"readMask": "names,emailAddresses"}},
			{"id": "other-search", "op": "people.otherContacts.search", "args": map[string]any{"query": "alice", "readMask": "names"}},
			{"id": "other-warmup", "op": "people.otherContacts.search", "args": map[string]any{"query": "", "readMask": "names"}},
			{"id": "dir-list", "op": "people.people.listDirectoryPeople", "args": map[string]any{"readMask": "names", "sources": []string{"DIRECTORY_SOURCE_TYPE_DOMAIN_PROFILE"}}},
		},
	}))

	for _, res := range okBatch1.Results {
		if res.Error != nil || !res.Complete || res.Data == nil {
			t.Fatalf("okBatch1 (%s) unexpected failure: %+v", res.ID, res)
		}
	}

	okBatch2 := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "dir-search", "op": "people.people.searchDirectoryPeople", "args": map[string]any{"query": "alice", "readMask": "names", "sources": []string{"DIRECTORY_SOURCE_TYPE_DOMAIN_PROFILE"}}},
			{"id": "sheets-batch", "op": "sheets.spreadsheets.values.batchGet", "args": map[string]any{"spreadsheetId": "sheet-1", "ranges": []string{"Sheet1!A1:B2"}}},
			{"id": "drive-about", "op": "drive.about.get", "fields": "user"},
			{"id": "drive-reply", "op": "drive.replies.get", "args": map[string]any{"fileId": "f1", "commentId": "c1", "replyId": "r1"}, "fields": "id,content"},
		},
	}))

	for _, res := range okBatch2.Results {
		if res.Error != nil || !res.Complete || res.Data == nil {
			t.Fatalf("okBatch2 (%s) unexpected failure: %+v", res.ID, res)
		}
	}

	if hits := upstreamHits.Load(); hits != 12 {
		t.Fatalf("expected 12 upstream hits across satisfied batches, got %d", hits)
	}
}

func TestWorkitRead_DeduplicatesNextPageTokenWhenNotExplicitlyRequested(t *testing.T) {
	t.Parallel()

	var (
		fieldsMu       sync.Mutex
		capturedFields []string
	)

	h := newCatalogTestHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})

			return
		}

		if r.URL.Path == "/gmail/v1/users/me/messages" {
			fieldsMu.Lock()

			capturedFields = append(capturedFields, r.URL.Query().Get("fields"))

			fieldsMu.Unlock()

			switch r.URL.Query().Get("pageToken") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"messages":        []map[string]any{{"id": "m1", "threadId": "t1"}},
					"items":           []map[string]any{{"nextPageToken": "nested-keep"}},
					"myNextPageToken": "unrelated-keep",
					"nextPageToken":   "tok-page-2",
				})
			case "tok-page-2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"messages":      []map[string]any{{"id": "m2", "threadId": "t2"}},
					"nextPageToken": "tok-page-3",
				})
			case "tok-page-3":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"messages": []map[string]any{{"id": "m3", "threadId": "t3"}},
				})
			default:
				http.Error(w, "unexpected pageToken", http.StatusBadRequest)
			}

			return
		}

		http.NotFound(w, r)
	})

	h.seedGoogle(t, "alice", "alice@example.com", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	tok := mintTestDirectToken(t, h.priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, h.srv, tok)

	// 1. Omitted fields -> next_cursor returned AND data has NO nextPageToken.
	omittedEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{"id": "omitted", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": 1}},
		},
	}))

	omittedRes := omittedEnv.Results[0]
	if omittedRes.Error != nil || omittedRes.Complete || omittedRes.NextCursor == "" {
		t.Fatalf("omitted fields: expected incomplete result with next_cursor, got %+v", omittedRes)
	}

	omittedData := omittedRes.Data.(map[string]any)
	if _, hasRaw := omittedData["nextPageToken"]; hasRaw {
		t.Fatalf("omitted fields: expected raw nextPageToken stripped from data, got %+v", omittedData)
	}

	// 2. Projected fields without nextPageToken -> upstream receives auto-injected nextPageToken,
	//    next_cursor is returned, AND raw nextPageToken is stripped from data.
	fieldsMu.Lock()
	capturedFields = nil

	fieldsMu.Unlock()

	projEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{
				"id":     "proj",
				"op":     "gmail.users.messages.list",
				"args":   map[string]any{"q": "label:inbox", "maxResults": 1},
				"fields": "messages(id,threadId)",
			},
		},
	}))

	projRes := projEnv.Results[0]
	if projRes.Error != nil || projRes.Complete || projRes.NextCursor == "" {
		t.Fatalf("projected fields: expected incomplete result with next_cursor, got %+v", projRes)
	}

	projData := projRes.Data.(map[string]any)
	if _, hasRaw := projData["nextPageToken"]; hasRaw {
		t.Fatalf("projected fields: expected raw nextPageToken stripped from data, got %+v", projData)
	}

	fieldsMu.Lock()

	gotProjFields := append([]string(nil), capturedFields...)

	fieldsMu.Unlock()

	if len(gotProjFields) != 1 || gotProjFields[0] != "nextPageToken,messages(id,threadId)" {
		t.Fatalf("projected fields: expected upstream fields nextPageToken,messages(id,threadId), got %v", gotProjFields)
	}

	// 5. Verify next_cursor round-trips cleanly onto page 2 (still strips raw nextPageToken) and page 3 (complete).
	page2Env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{
				"id":     "proj-p2",
				"op":     "gmail.users.messages.list",
				"args":   map[string]any{"q": "label:inbox", "maxResults": 1},
				"fields": "messages(id,threadId)",
				"cursor": projRes.NextCursor,
			},
		},
	}))

	page2Res := page2Env.Results[0]
	if page2Res.Error != nil || page2Res.Complete || page2Res.NextCursor == "" {
		t.Fatalf("page 2: expected incomplete result with next_cursor, got %+v", page2Res)
	}

	page2Data := page2Res.Data.(map[string]any)
	if _, hasRaw := page2Data["nextPageToken"]; hasRaw {
		t.Fatalf("page 2: expected raw nextPageToken stripped from data, got %+v", page2Data)
	}

	page3Env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
		"calls": []map[string]any{
			{
				"id":     "proj-p3",
				"op":     "gmail.users.messages.list",
				"args":   map[string]any{"q": "label:inbox", "maxResults": 1},
				"fields": "messages(id,threadId)",
				"cursor": page2Res.NextCursor,
			},
		},
	}))

	page3Res := page3Env.Results[0]
	if page3Res.Error != nil || !page3Res.Complete || page3Res.NextCursor != "" {
		t.Fatalf("page 3: expected complete final page, got %+v", page3Res)
	}

	// 3. Explicit nextPageToken in fields -> BOTH next_cursor AND data["nextPageToken"] preserved.
	for _, explicitSpec := range []string{"nextPageToken,messages(id)", "messages(id), nextPageToken", "nextPageToken"} {
		explicitEnv := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
			"calls": []map[string]any{
				{
					"id":     "explicit",
					"op":     "gmail.users.messages.list",
					"args":   map[string]any{"maxResults": 1},
					"fields": explicitSpec,
				},
			},
		}))

		res := explicitEnv.Results[0]
		if res.Error != nil || res.Complete || res.NextCursor == "" {
			t.Fatalf("explicit %q: expected next_cursor, got %+v", explicitSpec, res)
		}

		data := res.Data.(map[string]any)
		if data["nextPageToken"] != "tok-page-2" {
			t.Fatalf("explicit %q: expected raw nextPageToken preserved in data, got %+v", explicitSpec, data)
		}
	}

	// 4. False substring, nested field, slash sub-selector, and wildcard "*" still strip top-level nextPageToken
	//    while leaving unrelated/nested fields intact.
	for _, tc := range []struct {
		name         string
		fields       string
		wantUpstream string
	}{
		{
			name:         "substring",
			fields:       "myNextPageToken,messages(id)",
			wantUpstream: "nextPageToken,myNextPageToken,messages(id)",
		},
		{
			name:         "nested_parens",
			fields:       "items(nextPageToken),messages(id)",
			wantUpstream: "nextPageToken,items(nextPageToken),messages(id)",
		},
		{
			name:         "nested_slash",
			fields:       "items/nextPageToken,messages(id)",
			wantUpstream: "nextPageToken,items/nextPageToken,messages(id)",
		},
		{
			name:         "wildcard",
			fields:       "*",
			wantUpstream: "*",
		},
	} {
		fieldsMu.Lock()
		capturedFields = nil

		fieldsMu.Unlock()

		env := decodeReadEnvelope(t, callMCPTool(t, h.srv, tok, sess, "workit_read", map[string]any{
			"calls": []map[string]any{
				{
					"id":     tc.name,
					"op":     "gmail.users.messages.list",
					"args":   map[string]any{"maxResults": 1},
					"fields": tc.fields,
				},
			},
		}))

		res := env.Results[0]
		if res.Error != nil || res.Complete || res.NextCursor == "" {
			t.Fatalf("%s: expected next_cursor, got %+v", tc.name, res)
		}

		data := res.Data.(map[string]any)
		if _, hasRaw := data["nextPageToken"]; hasRaw {
			t.Fatalf("%s: expected top-level nextPageToken stripped, got %+v", tc.name, data)
		}

		if data["myNextPageToken"] != "unrelated-keep" {
			t.Fatalf("%s: expected unrelated myNextPageToken untouched, got %+v", tc.name, data)
		}

		nestedItems := data["items"].([]any)
		if nestedItems[0].(map[string]any)["nextPageToken"] != "nested-keep" {
			t.Fatalf("%s: expected nested items[0].nextPageToken untouched, got %+v", tc.name, data)
		}

		fieldsMu.Lock()

		gotUp := append([]string(nil), capturedFields...)

		fieldsMu.Unlock()

		if len(gotUp) != 1 || gotUp[0] != tc.wantUpstream {
			t.Fatalf("%s: upstream fields = %v, want [%q]", tc.name, gotUp, tc.wantUpstream)
		}
	}
}

func TestWorkitDescribe_DedicatedToolSuggestionsAndCoverage(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	makeSrv := func(readOnly, enableM365 bool) *Server {
		t.Helper()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		cfg := Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			ReadOnly:           readOnly,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		}
		if enableM365 {
			cfg.M365ClientID = "mcp-m365-cid"
		}

		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		return srv
	}

	dedicatedToolNames := func(sc map[string]any) []string {
		raw, ok := sc["dedicated_tools"].([]any)
		if !ok {
			return nil
		}

		names := make([]string, 0, len(raw))
		for _, item := range raw {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}

			name, _ := m["name"].(string)
			desc, _ := m["description"].(string)

			if name == "" || desc == "" {
				t.Fatalf("dedicated_tools item missing name or description: %+v", m)
			}

			names = append(names, name)
		}

		return names
	}

	containsName := func(names []string, want string) bool {
		for _, n := range names {
			if n == want {
				return true
			}
		}

		return false
	}

	tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	tokRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")

	// 1. Google-only RW server: send email surfaces gmail_send for workit:write, omits it for workit:read.
	srvGoogleOnly := makeSrv(false, false)
	sessWrite := initializeTestSession(t, srvGoogleOnly, tokWrite)
	sessRead := initializeTestSession(t, srvGoogleOnly, tokRead)

	sendWriteSC := decodeStructuredResult(t, callMCPTool(t, srvGoogleOnly, tokWrite, sessWrite, "workit_describe", map[string]any{
		"query": "send email",
	}))
	if names := dedicatedToolNames(sendWriteSC); !containsName(names, "gmail_send") {
		t.Fatalf("expected gmail_send in dedicated_tools for query='send email' with workit:write, got %v", names)
	}

	sendReadSC := decodeStructuredResult(t, callMCPTool(t, srvGoogleOnly, tokRead, sessRead, "workit_describe", map[string]any{
		"query": "send email",
	}))
	if names := dedicatedToolNames(sendReadSC); containsName(names, "gmail_send") {
		t.Fatalf("expected gmail_send omitted for workit:read caller, got %v", names)
	}

	// 2. ReadOnly server omits gmail_send even with workit:write token.
	srvReadOnly := makeSrv(true, false)
	sessRO := initializeTestSession(t, srvReadOnly, tokWrite)

	sendROSC := decodeStructuredResult(t, callMCPTool(t, srvReadOnly, tokWrite, sessRO, "workit_describe", map[string]any{
		"query": "send email",
	}))
	if names := dedicatedToolNames(sendROSC); containsName(names, "gmail_send") {
		t.Fatalf("expected gmail_send omitted on ReadOnly server, got %v", names)
	}

	// 3. ?profile=core session omits full-profile-only tools (gmail_send, workit_docx_*).
	coreInitReq := httptest.NewRequest(http.MethodPost, "/mcp?profile=core", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	coreInitReq.Header.Set("Authorization", "Bearer "+tokWrite)
	coreInitRec := httptest.NewRecorder()
	srvGoogleOnly.Handler().ServeHTTP(coreInitRec, coreInitReq)

	if coreInitRec.Code != http.StatusOK {
		t.Fatalf("core initialize failed: %d %s", coreInitRec.Code, coreInitRec.Body.String())
	}

	sessCore := coreInitRec.Header().Get(headerMCPSessionID)

	coreSendSC := decodeStructuredResult(t, callMCPTool(t, srvGoogleOnly, tokWrite, sessCore, "workit_describe", map[string]any{
		"query": "send email",
	}))
	if names := dedicatedToolNames(coreSendSC); containsName(names, "gmail_send") {
		t.Fatalf("expected gmail_send omitted in ?profile=core, got %v", names)
	}

	// 4. query: "outlook" with M365 unconfigured -> operations=[], catalog_coverage, note, no m365_*.
	outlookUnconfSC := decodeStructuredResult(t, callMCPTool(t, srvGoogleOnly, tokWrite, sessWrite, "workit_describe", map[string]any{
		"query": "outlook",
	}))
	if ops, ok := outlookUnconfSC["operations"].([]any); !ok || len(ops) != 0 {
		t.Fatalf("expected operations=[] for outlook, got %+v", outlookUnconfSC["operations"])
	}

	if outlookUnconfSC["catalog_coverage"] != workitDescribeCatalogCoverage {
		t.Fatalf("catalog_coverage = %v, want %q", outlookUnconfSC["catalog_coverage"], workitDescribeCatalogCoverage)
	}

	if outlookUnconfSC["note"] != m365NotConfiguredDescribeNote {
		t.Fatalf("note = %v, want %q", outlookUnconfSC["note"], m365NotConfiguredDescribeNote)
	}

	for _, name := range dedicatedToolNames(outlookUnconfSC) {
		if strings.HasPrefix(name, "m365_") {
			t.Fatalf("unexpected m365_* suggestion when M365 is unconfigured: %q", name)
		}
	}

	// 5. query: "outlook" with M365 configured -> suggests m365_outlook_search & m365_outlook_get, no unconfigured note.
	srvWithM365 := makeSrv(false, true)
	sessM365 := initializeTestSession(t, srvWithM365, tokWrite)

	outlookConfSC := decodeStructuredResult(t, callMCPTool(t, srvWithM365, tokWrite, sessM365, "workit_describe", map[string]any{
		"query": "outlook",
	}))

	m365Names := dedicatedToolNames(outlookConfSC)
	if !containsName(m365Names, "m365_outlook_search") || !containsName(m365Names, "m365_outlook_get") {
		t.Fatalf("expected m365_outlook_search and m365_outlook_get in dedicated_tools, got %v", m365Names)
	}

	if _, hasNote := outlookConfSC["note"]; hasNote {
		t.Fatalf("expected no unconfigured note when M365 is configured, got %v", outlookConfSC["note"])
	}

	// 6. query: "docx tracked changes" -> suggests workit_docx_track_replace and workit_docx_inspect.
	docxSC := decodeStructuredResult(t, callMCPTool(t, srvGoogleOnly, tokWrite, sessWrite, "workit_describe", map[string]any{
		"query": "docx tracked changes",
	}))

	docxNames := dedicatedToolNames(docxSC)
	if !containsName(docxNames, "workit_docx_track_replace") || !containsName(docxNames, "workit_docx_inspect") {
		t.Fatalf("expected workit_docx_track_replace and workit_docx_inspect, got %v", docxNames)
	}

	// 7. query: "nonexistent_xyz" -> operations=[] plus catalog_coverage, no note.
	noneSC := decodeStructuredResult(t, callMCPTool(t, srvGoogleOnly, tokWrite, sessWrite, "workit_describe", map[string]any{
		"query": "nonexistent_xyz",
	}))
	if ops, ok := noneSC["operations"].([]any); !ok || len(ops) != 0 {
		t.Fatalf("expected operations=[] for nonexistent_xyz, got %+v", noneSC["operations"])
	}

	if noneSC["catalog_coverage"] != workitDescribeCatalogCoverage {
		t.Fatalf("catalog_coverage = %v, want %q", noneSC["catalog_coverage"], workitDescribeCatalogCoverage)
	}

	if _, hasNote := noneSC["note"]; hasNote {
		t.Fatalf("expected no note for nonexistent_xyz, got %v", noneSC["note"])
	}
}
