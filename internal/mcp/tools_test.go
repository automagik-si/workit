package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gapi "google.golang.org/api/googleapi"
)

func callMCPTool(
	t *testing.T,
	srv *Server,
	token string,
	sessionID string,
	toolName string,
	args map[string]any,
) jsonRPCResponse {
	t.Helper()

	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatalf("marshal tool call: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(string(payload)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(headerMCPSessionID, sessionID)
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call %s HTTP %d: %s", toolName, rec.Code, rec.Body.String())
	}

	var resp jsonRPCResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode tools/call response: %v", err)
	}

	return resp
}

func initializeTestSession(t *testing.T, srv *Server, token string) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d %s", rec.Code, rec.Body.String())
	}

	return rec.Header().Get(headerMCPSessionID)
}

func TestTools_EndToEndGoogleAndM365AndScopeAndReadOnlyEnforcement(t *testing.T) {
	// Deliberately point HOME to a poisoned local config dir to ensure MCP never reads ~/.config/workit.
	poisonHome := t.TempDir()
	workitCfgDir := filepath.Join(poisonHome, ".config", "workit")
	_ = os.MkdirAll(workitCfgDir, 0o700)
	_ = os.WriteFile(filepath.Join(workitCfgDir, "credentials.json"), []byte(`{"installed":{"client_id":"LOCAL_POISON"}}`), 0o600)

	t.Setenv("HOME", poisonHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(poisonHome, ".config"))

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	// Mock Google token + Google Drive/Gmail/Calendar APIs
	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("parse google token form: %v", parseErr)
			}

			if r.Form.Get("client_id") != "mcp-google-cid" {
				t.Fatalf("expected server google client_id, got %q (local config leaked?)", r.Form.Get("client_id"))
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "g-at",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case r.URL.Path == "/files" || r.URL.Path == "/drive/v3/files":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{
					{"id": "f1", "name": "Roadmap.txt", "mimeType": "text/plain"},
				},
			})
		case (r.URL.Path == "/files/f1" || r.URL.Path == "/drive/v3/files/f1") && r.URL.Query().Get("alt") == "media":
			_, _ = w.Write([]byte("Hello Drive Content"))
		case r.URL.Path == "/files/f1" || r.URL.Path == "/drive/v3/files/f1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "f1",
				"name":     "Roadmap.txt",
				"mimeType": "text/plain",
			})
		case r.URL.Path == "/users/me/messages" || r.URL.Path == "/gmail/v1/users/me/messages":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{{"id": "m1", "threadId": "t1"}},
			})
		case r.URL.Path == "/users/me/messages/m1" || r.URL.Path == "/gmail/v1/users/me/messages/m1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m1",
				"threadId": "t1",
				"snippet":  "Quarterly update",
				"payload": map[string]any{
					"headers": []map[string]any{
						{"name": "From", "value": "boss@example.com"},
						{"name": "Subject", "value": "Q4 Update"},
						{"name": "Date", "value": "Mon, 14 Dec 2026 09:00:00 +0000"},
					},
				},
			})
		case (r.URL.Path == "/users/me/messages/send" || r.URL.Path == "/gmail/v1/users/me/messages/send") && r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "sent-1",
				"threadId": "t-sent-1",
			})
		case (r.URL.Path == "/calendars/primary/events" || r.URL.Path == "/calendar/v3/calendars/primary/events") && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"id": "ev1", "summary": "Standup", "start": map[string]any{"dateTime": "2026-12-09T09:00:00Z"}},
				},
			})
		case (r.URL.Path == "/calendars/primary/events" || r.URL.Path == "/calendar/v3/calendars/primary/events") && r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "ev-created",
				"summary": "Sync Meeting",
				"start":   map[string]any{"dateTime": "2026-12-10T10:00:00Z"},
				"end":     map[string]any{"dateTime": "2026-12-10T11:00:00Z"},
			})
		default:
			t.Logf("unhandled google path: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	// Mock M365 Entra token + Microsoft Graph APIs
	m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/organizations/oauth2/v2.0/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "m365-at",
				"refresh_token": "m365-rt-rotated",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/v1.0/me/messages":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": "om1", "subject": "M365 Hello"}},
			})
		case "/v1.0/me/messages/om1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "om1",
				"subject":     "M365 Hello",
				"bodyPreview": "Hello from Outlook",
			})
		case "/v1.0/me/events":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": "mev1", "subject": "M365 Review"}},
			})
		case "/v1.0/me/calendar/getSchedule":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"scheduleId": "alice@contoso.com", "availabilityView": "0020"}},
			})
		default:
			t.Logf("unhandled google path: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			http.NotFound(w, r)
		}
	}))
	defer m365Srv.Close()

	// Pre-seed credentials ONLY for Alice
	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@gmail.com",
		Scopes:       []string{googleDriveFileScope},
		RefreshToken: "alice-g-rt",
	})
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderM365,
		Account:      "alice@contoso.com",
		Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
		RefreshToken: "alice-m365-rt",
	})

	makeServer := func(readOnly bool) *Server {
		s, srvErr := NewServer(Config{
			BaseURL:            "https://workit.automagik.si",
			ResourceURL:        "https://workit.automagik.si",
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			ReadOnly:           readOnly,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if srvErr != nil {
			t.Fatalf("NewServer: %v", srvErr)
		}

		t.Cleanup(func() { _ = s.Close() })

		return s
	}

	srvRW := makeServer(false)
	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	tokAliceWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	tokBobWrite := mintTestDirectToken(t, priv, "bob", DefaultResourceURL, "workit:read workit:write")

	sessRead := initializeTestSession(t, srvRW, tokAliceRead)
	sessWrite := initializeTestSession(t, srvRW, tokAliceWrite)
	sessBob := initializeTestSession(t, srvRW, tokBobWrite)

	// Verify tools/list is claims-aware: workit:read omits the 4 IsWrite tools (18), while workit:write sees all 22.
	listReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	listReq.Header.Set("Authorization", "Bearer "+tokAliceRead)
	listReq.Header.Set(headerMCPSessionID, sessRead)
	listRec := httptest.NewRecorder()
	srvRW.Handler().ServeHTTP(listRec, listReq)

	var listResp struct {
		Result struct {
			Tools []mcpToolDefinition `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)

	if len(listResp.Result.Tools) != 18 {
		t.Fatalf("expected 18 tools for workit:read caller, got %d", len(listResp.Result.Tools))
	}

	writeListReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	writeListReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	writeListReq.Header.Set(headerMCPSessionID, sessWrite)
	writeListRec := httptest.NewRecorder()
	srvRW.Handler().ServeHTTP(writeListRec, writeListReq)

	var writeListResp struct {
		Result struct {
			Tools []mcpToolDefinition `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(writeListRec.Body.Bytes(), &writeListResp)

	if len(writeListResp.Result.Tools) != 22 {
		t.Fatalf("expected 22 tools for workit:write caller, got %d", len(writeListResp.Result.Tools))
	}

	// Execute all read tools with workit:read token
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"workit_connection_status", map[string]any{}, "alice@gmail.com"},
		{"drive_list", map[string]any{}, "Roadmap.txt"},
		{"drive_search", map[string]any{"query": "Roadmap"}, "Roadmap.txt"},
		{"drive_get", map[string]any{"file_id": "f1"}, "Roadmap.txt"},
		{"drive_read", map[string]any{"file_id": "f1"}, "Hello Drive Content"},
		{"gmail_search", map[string]any{"query": "is:unread"}, "m1"},
		{"gmail_get", map[string]any{"message_id": "m1"}, "Q4 Update"},
		{"calendar_list_events", map[string]any{}, "Standup"},
		{"m365_outlook_search", map[string]any{"query": "hello"}, "M365 Hello"},
		{"m365_outlook_get", map[string]any{"message_id": "om1"}, "Hello from Outlook"},
		{"m365_calendar_events", map[string]any{}, "M365 Review"},
		{"m365_calendar_freebusy", map[string]any{"users": []string{"alice@contoso.com"}, "from": "2026-12-09T00:00:00Z", "to": "2026-12-10T00:00:00Z"}, "0020"},
	} {
		resp := callMCPTool(t, srvRW, tokAliceRead, sessRead, tc.name, tc.args)
		if resp.Error != nil {
			t.Fatalf("%s returned JSON-RPC error: %+v", tc.name, resp.Error)
		}

		raw, _ := json.Marshal(resp.Result)
		if !strings.Contains(string(raw), tc.want) {
			t.Fatalf("%s result %s did not contain %q", tc.name, raw, tc.want)
		}
	}

	// workit_connect_provider needs workit:write, like POST /connections/{provider}/start.
	connectArgs := map[string]any{"provider": "google", "services": []string{"drive_file"}}

	connectRead := callMCPTool(t, srvRW, tokAliceRead, sessRead, "workit_connect_provider", connectArgs)
	if connectRead.Error == nil || connectRead.Error.Code != -32003 ||
		!strings.Contains(connectRead.Error.Message, "workit_connect_provider requires workit:write") {
		t.Fatalf("expected workit:write scope error for workit_connect_provider with read token, got %+v", connectRead)
	}

	connectWrite := callMCPTool(t, srvRW, tokAliceWrite, sessWrite, "workit_connect_provider", connectArgs)
	if connectWrite.Error != nil {
		t.Fatalf("workit_connect_provider with write token returned JSON-RPC error: %+v", connectWrite.Error)
	}

	connectRaw, _ := json.Marshal(connectWrite.Result)
	if !strings.Contains(string(connectRaw), "/connections/google/begin?ticket=") {
		t.Fatalf("workit_connect_provider result %s did not contain a begin URL", connectRaw)
	}

	// Write tools rejected with workit:read token
	for _, writeTool := range []struct {
		name string
		args map[string]any
	}{
		{"gmail_send", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body"}},
		{"calendar_create_event", map[string]any{"summary": "Sync", "start": "2026-12-10T10:00:00Z", "end": "2026-12-10T11:00:00Z"}},
	} {
		resp := callMCPTool(t, srvRW, tokAliceRead, sessRead, writeTool.name, writeTool.args)
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "insufficient scope") {
			t.Fatalf("expected insufficient scope error for %s with read token, got %+v", writeTool.name, resp)
		}
	}

	// Write tools succeed with workit:write token when server is NOT read-only
	sendResp := callMCPTool(t, srvRW, tokAliceWrite, sessWrite, "gmail_send", map[string]any{
		"to":      "bob@example.com",
		"subject": "Hi",
		"body":    "Hello Bob",
	})
	if sendResp.Error != nil {
		t.Fatalf("gmail_send failed: %+v", sendResp.Error)
	}

	calResp := callMCPTool(t, srvRW, tokAliceWrite, sessWrite, "calendar_create_event", map[string]any{
		"summary": "Sync Meeting",
		"start":   "2026-12-10T10:00:00Z",
		"end":     "2026-12-10T11:00:00Z",
	})
	if calResp.Error != nil {
		t.Fatalf("calendar_create_event failed: %+v", calResp.Error)
	}

	// ReadOnly server rejects write tools EVEN with workit:write token!
	srvRO := makeServer(true)
	sessRO := initializeTestSession(t, srvRO, tokAliceWrite)

	roResp := callMCPTool(t, srvRO, tokAliceWrite, sessRO, "gmail_send", map[string]any{
		"to":      "bob@example.com",
		"subject": "Hi",
		"body":    "Blocked",
	})
	if roResp.Error == nil || !strings.Contains(roResp.Error.Message, "read-only") {
		t.Fatalf("expected read-only rejection, got %+v", roResp)
	}

	// Linking an account is not a workspace write: --read-only leaves it available
	// to a workit:write caller, as it does for POST /connections/{provider}/start.
	roConnect := callMCPTool(t, srvRO, tokAliceWrite, sessRO, "workit_connect_provider", connectArgs)
	if roConnect.Error != nil {
		t.Fatalf("workit_connect_provider on read-only server returned JSON-RPC error: %+v", roConnect.Error)
	}

	// Cross-tenant isolation: Bob cannot access Alice's Google/M365 accounts!
	bobDrive := callMCPTool(t, srvRW, tokBobWrite, sessBob, "drive_list", map[string]any{"account": "alice@gmail.com"})
	bobRaw, _ := json.Marshal(bobDrive.Result)

	if !strings.Contains(string(bobRaw), `"isError":true`) {
		t.Fatalf("expected Bob tool call against Alice's account to fail, got %s", bobRaw)
	}
}

func TestToolGmailSend_SharedMIMEUnicodeThreadingAndInjectionGuards(t *testing.T) {
	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	var sentPayloads []struct {
		Raw      string `json:"raw"`
		ThreadID string `json:"threadId"`
	}

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "g-at",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case (r.URL.Path == "/users/me/messages/send" || r.URL.Path == "/gmail/v1/users/me/messages/send") && r.Method == http.MethodPost:
			var body struct {
				Raw      string `json:"raw"`
				ThreadID string `json:"threadId"`
			}
			if decErr := json.NewDecoder(r.Body).Decode(&body); decErr != nil {
				t.Errorf("decode send body: %v", decErr)
				http.Error(w, "bad body", http.StatusBadRequest)

				return
			}
			sentPayloads = append(sentPayloads, body)

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "sent-mime-1",
				"threadId": "thr-42",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.modify"},
		RefreshToken: "alice-g-rt",
	})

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
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sess := initializeTestSession(t, srv, tokWrite)

	// 1. Unicode subject & display names + Cc + threading headers.
	resp := callMCPTool(t, srv, tokWrite, sess, "gmail_send", map[string]any{
		"to":          "José Silva <jose@example.com>, plain@example.com",
		"cc":          "Alice Müller <muller@example.com>",
		"subject":     "Grüße — Q4 résumé",
		"body":        "Line 1\nLine 2",
		"thread_id":   "thr-42",
		"in_reply_to": "<parent-1@example.com>",
		"references":  "<root-0@example.com> <parent-1@example.com>",
	})
	if resp.Error != nil {
		t.Fatalf("gmail_send returned JSON-RPC error: %+v", resp.Error)
	}

	resRaw, _ := json.Marshal(resp.Result)
	if strings.Contains(string(resRaw), `"isError":true`) {
		t.Fatalf("gmail_send failed: %s", resRaw)
	}

	for _, wantKey := range []string{`"account":"alice@example.com"`, `"message_id":"sent-mime-1"`, `"thread_id":"thr-42"`} {
		if !strings.Contains(string(resRaw), wantKey) {
			t.Fatalf("gmail_send response %s missing %s", resRaw, wantKey)
		}
	}

	if len(sentPayloads) != 1 {
		t.Fatalf("expected 1 Gmail send request, got %d", len(sentPayloads))
	}

	if sentPayloads[0].ThreadID != "thr-42" {
		t.Fatalf("expected threadId thr-42, got %q", sentPayloads[0].ThreadID)
	}

	decodedRaw, err := base64.RawURLEncoding.DecodeString(sentPayloads[0].Raw)
	if err != nil {
		t.Fatalf("decode raw RFC822: %v", err)
	}

	msgStr := string(decodedRaw)
	for _, want := range []string{
		"From: alice@example.com\r\n",
		"plain@example.com",
		"In-Reply-To: <parent-1@example.com>\r\n",
		"References: <root-0@example.com> <parent-1@example.com>\r\n",
		"\r\nMessage-ID: <",
		"MIME-Version: 1.0\r\n",
		"\r\n\r\nLine 1\r\nLine 2\r\n",
	} {
		if !strings.Contains(msgStr, want) {
			t.Fatalf("raw RFC822 missing %q:\n%s", want, msgStr)
		}
	}

	lowerMsg := strings.ToLower(msgStr)
	for _, hdr := range []string{"subject: =?utf-8?", "to: =?utf-8?", "cc: =?utf-8?"} {
		if !strings.Contains(lowerMsg, hdr) {
			t.Fatalf("expected RFC 2047 encoded %q in raw RFC822:\n%s", hdr, msgStr)
		}
	}

	// 2. Quoted local-part recipients in To and Cc must survive RFC 5322 round-trip parsing.
	quotedResp := callMCPTool(t, srv, tokWrite, sess, "gmail_send", map[string]any{
		"to":      `"Case Study"@example.com`,
		"cc":      `"Case Study"@example.com, Alice Müller <"Team Lead"@example.com>`,
		"subject": "Quoted local-part",
		"body":    "Body",
	})
	if quotedResp.Error != nil {
		t.Fatalf("quoted local-part gmail_send returned JSON-RPC error: %+v", quotedResp.Error)
	}

	quotedResRaw, _ := json.Marshal(quotedResp.Result)
	if strings.Contains(string(quotedResRaw), `"isError":true`) {
		t.Fatalf("quoted local-part gmail_send failed: %s", quotedResRaw)
	}

	if len(sentPayloads) != 2 {
		t.Fatalf("expected 2 Gmail send requests, got %d", len(sentPayloads))
	}

	quotedRaw, err := base64.RawURLEncoding.DecodeString(sentPayloads[1].Raw)
	if err != nil {
		t.Fatalf("decode quoted raw RFC822: %v", err)
	}

	quotedMsg, err := mail.ReadMessage(bytes.NewReader(quotedRaw))
	if err != nil {
		t.Fatalf("mail.ReadMessage quoted RFC822: %v\n%s", err, quotedRaw)
	}

	quotedTo, err := quotedMsg.Header.AddressList("To")
	if err != nil || len(quotedTo) != 1 || quotedTo[0].Address != "Case Study@example.com" {
		t.Fatalf("unexpected quoted To round-trip: %+v (err=%v, header=%q)", quotedTo, err, quotedMsg.Header.Get("To"))
	}

	quotedCc, err := quotedMsg.Header.AddressList("Cc")
	if err != nil || len(quotedCc) != 2 || quotedCc[0].Address != "Case Study@example.com" || quotedCc[1].Address != "Team Lead@example.com" || quotedCc[1].Name != "Alice Müller" {
		t.Fatalf("unexpected quoted Cc round-trip: %+v (err=%v, header=%q)", quotedCc, err, quotedMsg.Header.Get("Cc"))
	}

	// 3. CRLF/NUL header injection (including leading/trailing whitespace before trim) and invalid Cc must be rejected before calling Gmail API.
	invalidCases := []struct {
		name string
		args map[string]any
	}{
		{"to CRLF", map[string]any{"to": "bob@example.com\r\nBcc: evil@example.com", "subject": "Hi", "body": "Body"}},
		{"to trailing CRLF", map[string]any{"to": "bob@example.com\r\n", "subject": "Hi", "body": "Body"}},
		{"to NUL", map[string]any{"to": "bob\x00@example.com", "subject": "Hi", "body": "Body"}},
		{"cc LF", map[string]any{"to": "bob@example.com", "cc": "c@example.com\nBcc: evil@example.com", "subject": "Hi", "body": "Body"}},
		{"cc whitespace-only CRLF", map[string]any{"to": "bob@example.com", "cc": "\r\n", "subject": "Hi", "body": "Body"}},
		{"cc NUL", map[string]any{"to": "bob@example.com", "cc": "c\x00@example.com", "subject": "Hi", "body": "Body"}},
		{"subject CRLF", map[string]any{"to": "bob@example.com", "subject": "Hi\r\nBcc: evil@example.com", "body": "Body"}},
		{"subject trailing LF", map[string]any{"to": "bob@example.com", "subject": "Hi\n", "body": "Body"}},
		{"subject NUL", map[string]any{"to": "bob@example.com", "subject": "Hi\x00", "body": "Body"}},
		{"in_reply_to CRLF", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body", "in_reply_to": "<id>\r\nX-Evil: 1"}},
		{"in_reply_to trailing CR", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body", "in_reply_to": "\r"}},
		{"in_reply_to NUL", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body", "in_reply_to": "<id\x00>"}},
		{"references LF", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body", "references": "<id>\nX-Evil: 1"}},
		{"references trailing LF", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body", "references": "\n"}},
		{"references NUL", map[string]any{"to": "bob@example.com", "subject": "Hi", "body": "Body", "references": "<id\x00>"}},
		{"invalid cc", map[string]any{"to": "bob@example.com", "cc": "not-an-address", "subject": "Hi", "body": "Body"}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			r := callMCPTool(t, srv, tokWrite, sess, "gmail_send", tc.args)

			raw, _ := json.Marshal(r.Result)
			if !strings.Contains(string(raw), `"isError":true`) {
				t.Fatalf("expected isError for %s, got %s", tc.name, raw)
			}
		})
	}

	if len(sentPayloads) != 2 {
		t.Fatalf("expected rejected requests not to invoke Gmail send API, got %d total sends", len(sentPayloads))
	}
}

func listMCPTools(t *testing.T, srv *Server, token, sessionID string) []mcpToolDefinition {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(headerMCPSessionID, sessionID)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list HTTP %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Result struct {
			Tools []mcpToolDefinition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}

	return resp.Result.Tools
}

func TestTools_ProviderConfigurationGating(t *testing.T) {
	t.Parallel()

	const (
		wantM365DisabledMsg   = "Microsoft 365 is not enabled on this Workit server. Reconnecting will not help; contact the server operator."
		wantGoogleDisabledMsg = "Google Workspace is not enabled on this Workit server. Reconnecting will not help; contact the server operator."
	)

	m365Tools := []string{
		"m365_outlook_search",
		"m365_outlook_get",
		"m365_calendar_events",
		"m365_calendar_freebusy",
	}

	makeConfiguredServer := func(t *testing.T, googleClientID, googleClientSecret, m365ClientID string) (*Server, ed25519.PrivateKey) {
		t.Helper()

		pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     googleClientID,
			GoogleClientSecret: googleClientSecret,
			M365ClientID:       m365ClientID,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		return srv, priv
	}

	findTool := func(defs []mcpToolDefinition, name string) (mcpToolDefinition, bool) {
		for _, def := range defs {
			if def.Name == name {
				return def, true
			}
		}

		return mcpToolDefinition{}, false
	}

	extractProviderEnum := func(t *testing.T, connectTool mcpToolDefinition) ([]string, bool) {
		t.Helper()

		props, ok := connectTool.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("workit_connect_provider missing properties: %+v", connectTool.InputSchema)
		}

		providerProp, ok := props["provider"].(map[string]any)
		if !ok {
			t.Fatalf("workit_connect_provider missing provider property: %+v", props)
		}

		rawEnum, hasEnum := providerProp["enum"]
		if !hasEnum {
			return nil, false
		}

		items, ok := rawEnum.([]any)
		if !ok {
			t.Fatalf("unexpected provider enum type: %T (%+v)", rawEnum, rawEnum)
		}

		out := make([]string, 0, len(items))
		for _, item := range items {
			str, ok := item.(string)
			if !ok {
				t.Fatalf("unexpected provider enum entry: %T (%+v)", item, item)
			}

			out = append(out, str)
		}

		return out, true
	}

	t.Run("google configured and m365 unconfigured", func(t *testing.T) {
		t.Parallel()

		srv, priv := makeConfiguredServer(t, "google-cid", "google-csec", "")
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		// 1. tools/list omits all 4 m365_* tools and keeps the 18 remaining tools.
		defs := listMCPTools(t, srv, tok, sess)
		if len(defs) != 18 {
			t.Fatalf("expected 18 tools without M365, got %d", len(defs))
		}

		for _, m365Name := range m365Tools {
			if _, found := findTool(defs, m365Name); found {
				t.Errorf("tools/list must omit %q when M365ClientID is empty", m365Name)
			}
		}

		// 2. workit_connect_provider enum omits "m365" and keeps only ["google"].
		connectDef, ok := findTool(defs, "workit_connect_provider")
		if !ok {
			t.Fatal("workit_connect_provider missing from tools/list")
		}

		enumVals, hasEnum := extractProviderEnum(t, connectDef)
		if !hasEnum || len(enumVals) != 1 || enumVals[0] != "google" {
			t.Fatalf("workit_connect_provider enum = %v (hasEnum=%v), want [google]", enumVals, hasEnum)
		}

		// 3. Server cards omit all 4 m365_* tools.
		for _, path := range []string{"/.well-known/mcp.json", "/.well-known/mcp/server-card.json"} {
			rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, rec.Code)
			}

			var card mcpServerCard
			if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}

			if len(card.Tools) != 18 {
				t.Fatalf("%s tools count = %d, want 18", path, len(card.Tools))
			}

			for _, tool := range card.Tools {
				if strings.HasPrefix(tool.Name, "m365_") {
					t.Errorf("%s advertised unconfigured M365 tool %q", path, tool.Name)
				}
			}
		}

		// 4. workit_connection_status reports providers map accurately alongside connections.
		statusResp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{})
		if statusResp.Error != nil {
			t.Fatalf("workit_connection_status JSON-RPC error: %+v", statusResp.Error)
		}

		statusRaw, _ := json.Marshal(statusResp.Result)

		var statusEnvelope struct {
			StructuredContent struct {
				Connections []any             `json:"connections"`
				Providers   map[string]string `json:"providers"`
			} `json:"structuredContent"`
		}
		if err := json.Unmarshal(statusRaw, &statusEnvelope); err != nil {
			t.Fatalf("decode workit_connection_status: %v", err)
		}

		if statusEnvelope.StructuredContent.Providers["google"] != providerStatusAvailable ||
			statusEnvelope.StructuredContent.Providers["m365"] != providerStatusUnavailable {
			t.Fatalf("unexpected providers availability: %+v", statusEnvelope.StructuredContent.Providers)
		}

		// 5. Direct call to m365_outlook_search and workit_connect_provider(m365) return actionable error.
		for _, tc := range []struct {
			name string
			args map[string]any
		}{
			{"m365_outlook_search", map[string]any{"query": "hello"}},
			{"m365_outlook_get", map[string]any{"message_id": "m1"}},
			{"m365_calendar_events", map[string]any{}},
			{"m365_calendar_freebusy", map[string]any{"users": []string{"a@b.com"}, "from": "2026-12-09T00:00:00Z", "to": "2026-12-10T00:00:00Z"}},
			{"workit_connect_provider", map[string]any{"provider": "m365"}},
		} {
			resp := callMCPTool(t, srv, tok, sess, tc.name, tc.args)
			if resp.Error != nil {
				t.Fatalf("%s returned JSON-RPC error instead of MCP tool error: %+v", tc.name, resp.Error)
			}

			raw, _ := json.Marshal(resp.Result)

			var res mcpToolResult
			if err := json.Unmarshal(raw, &res); err != nil {
				t.Fatalf("decode %s result: %v", tc.name, err)
			}

			if !res.IsError || len(res.Content) == 0 || res.Content[0].Text != wantM365DisabledMsg {
				t.Fatalf("%s result = %+v, want isError=true text=%q", tc.name, res, wantM365DisabledMsg)
			}
		}

		// 6. POST /connections/m365/start returns 503 with the actionable error description.
		startReq := httptest.NewRequest(http.MethodPost, "/connections/m365/start", strings.NewReader(`{}`))
		startReq.Header.Set("Authorization", "Bearer "+tok)

		startRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(startRec, startReq)

		if startRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("POST /connections/m365/start = %d, want 503 (%s)", startRec.Code, startRec.Body.String())
		}

		if !strings.Contains(startRec.Body.String(), wantM365DisabledMsg) {
			t.Fatalf("POST /connections/m365/start body = %q, want %q", startRec.Body.String(), wantM365DisabledMsg)
		}
	})

	t.Run("google and m365 both configured", func(t *testing.T) {
		t.Parallel()

		srv, priv := makeConfiguredServer(t, "google-cid", "google-csec", "m365-cid")
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		defs := listMCPTools(t, srv, tok, sess)
		if len(defs) != 22 {
			t.Fatalf("expected 22 tools with both providers configured, got %d", len(defs))
		}

		for _, m365Name := range m365Tools {
			if _, found := findTool(defs, m365Name); !found {
				t.Errorf("tools/list missing %q when M365ClientID is configured", m365Name)
			}
		}

		connectDef, ok := findTool(defs, "workit_connect_provider")
		if !ok {
			t.Fatal("workit_connect_provider missing from tools/list")
		}

		enumVals, hasEnum := extractProviderEnum(t, connectDef)
		if !hasEnum || len(enumVals) != 2 || enumVals[0] != "google" || enumVals[1] != "m365" {
			t.Fatalf("workit_connect_provider enum = %v (hasEnum=%v), want [google m365]", enumVals, hasEnum)
		}

		for _, path := range []string{"/.well-known/mcp.json", "/.well-known/mcp/server-card.json"} {
			rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, rec.Code)
			}

			var card mcpServerCard
			if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}

			if len(card.Tools) != 22 {
				t.Fatalf("%s tools count = %d, want 22", path, len(card.Tools))
			}
		}

		statusResp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{})
		if statusResp.Error != nil {
			t.Fatalf("workit_connection_status JSON-RPC error: %+v", statusResp.Error)
		}

		statusRaw, _ := json.Marshal(statusResp.Result)

		var statusEnvelope struct {
			StructuredContent struct {
				Providers map[string]string `json:"providers"`
			} `json:"structuredContent"`
		}
		if err := json.Unmarshal(statusRaw, &statusEnvelope); err != nil {
			t.Fatalf("decode workit_connection_status: %v", err)
		}

		if statusEnvelope.StructuredContent.Providers["google"] != providerStatusAvailable ||
			statusEnvelope.StructuredContent.Providers["m365"] != providerStatusAvailable {
			t.Fatalf("unexpected providers availability: %+v", statusEnvelope.StructuredContent.Providers)
		}
	})

	t.Run("google unconfigured and m365 configured", func(t *testing.T) {
		t.Parallel()

		srv, priv := makeConfiguredServer(t, "", "", "m365-cid")
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		defs := listMCPTools(t, srv, tok, sess)
		// 2 connection tools + 4 m365 tools + 2 local docx tools = 8 tools
		if len(defs) != 8 {
			t.Fatalf("expected 8 tools on M365-only server, got %d: %+v", len(defs), defs)
		}

		for _, googleTool := range []string{"workit_describe", "workit_read", "drive_list", "gmail_search", "workit_artifact_fetch", "workit_artifact_upload"} {
			if _, found := findTool(defs, googleTool); found {
				t.Errorf("tools/list must omit Google tool %q when Google credentials are unconfigured", googleTool)
			}
		}

		connectDef, ok := findTool(defs, "workit_connect_provider")
		if !ok {
			t.Fatal("workit_connect_provider missing from tools/list")
		}

		enumVals, hasEnum := extractProviderEnum(t, connectDef)
		if !hasEnum || len(enumVals) != 1 || enumVals[0] != "m365" {
			t.Fatalf("workit_connect_provider enum = %v (hasEnum=%v), want [m365]", enumVals, hasEnum)
		}

		for _, tc := range []struct {
			name string
			args map[string]any
		}{
			{"drive_list", map[string]any{}},
			{"workit_connect_provider", map[string]any{"provider": "google"}},
		} {
			resp := callMCPTool(t, srv, tok, sess, tc.name, tc.args)
			if resp.Error != nil {
				t.Fatalf("%s returned JSON-RPC error: %+v", tc.name, resp.Error)
			}

			raw, _ := json.Marshal(resp.Result)

			var res mcpToolResult
			if err := json.Unmarshal(raw, &res); err != nil {
				t.Fatalf("decode %s result: %v", tc.name, err)
			}

			if !res.IsError || len(res.Content) == 0 || res.Content[0].Text != wantGoogleDisabledMsg {
				t.Fatalf("%s result = %+v, want isError=true text=%q", tc.name, res, wantGoogleDisabledMsg)
			}
		}
	})

	t.Run("neither provider configured omits enum", func(t *testing.T) {
		t.Parallel()

		srv, priv := makeConfiguredServer(t, "", "", "")
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		defs := listMCPTools(t, srv, tok, sess)

		connectDef, ok := findTool(defs, "workit_connect_provider")
		if !ok {
			t.Fatal("workit_connect_provider missing from tools/list")
		}

		if enumVals, hasEnum := extractProviderEnum(t, connectDef); hasEnum {
			t.Fatalf("expected provider enum to be omitted when no providers are configured, got %v", enumVals)
		}

		statusResp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{})
		if statusResp.Error != nil {
			t.Fatalf("workit_connection_status JSON-RPC error: %+v", statusResp.Error)
		}

		statusRaw, _ := json.Marshal(statusResp.Result)

		var statusEnvelope struct {
			StructuredContent struct {
				Providers map[string]string `json:"providers"`
			} `json:"structuredContent"`
		}
		if err := json.Unmarshal(statusRaw, &statusEnvelope); err != nil {
			t.Fatalf("decode workit_connection_status: %v", err)
		}

		if statusEnvelope.StructuredContent.Providers["google"] != providerStatusUnavailable ||
			statusEnvelope.StructuredContent.Providers["m365"] != providerStatusUnavailable {
			t.Fatalf("unexpected providers availability: %+v", statusEnvelope.StructuredContent.Providers)
		}
	})
}

func TestTools_AllParametersDescribedAndAnnotated(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:            DefaultResourceURL,
		ResourceURL:        DefaultResourceURL,
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "google-cid",
		GoogleClientSecret: "google-csec",
		M365ClientID:       "m365-cid",
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sess := initializeTestSession(t, srv, tok)

	listReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listReq.Header.Set(headerMCPSessionID, sess)

	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, listReq)

	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list HTTP %d: %s", listRec.Code, listRec.Body.String())
	}

	var rawListResp struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &rawListResp); err != nil {
		t.Fatalf("decode raw tools/list: %v", err)
	}

	var typedListResp struct {
		Result struct {
			Tools []mcpToolDefinition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &typedListResp); err != nil {
		t.Fatalf("decode typed tools/list: %v", err)
	}

	defs := typedListResp.Result.Tools
	if len(defs) != 22 || len(rawListResp.Result.Tools) != 22 {
		t.Fatalf("expected 22 registered tools with Google + M365 enabled, got typed=%d raw=%d", len(defs), len(rawListResp.Result.Tools))
	}

	type wantHint struct {
		readOnly    bool
		destructive bool
		idempotent  bool
		openWorld   bool
	}

	expectedAnnotations := map[string]wantHint{
		"workit_connection_status":  {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"workit_connect_provider":   {readOnly: false, destructive: false, idempotent: false, openWorld: true},
		"workit_describe":           {readOnly: true, destructive: false, idempotent: true, openWorld: false},
		"workit_read":               {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"workit_apply":              {readOnly: false, destructive: true, idempotent: false, openWorld: true},
		"drive_list":                {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"drive_search":              {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"drive_get":                 {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"drive_read":                {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"gmail_search":              {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"gmail_get":                 {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"calendar_list_events":      {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"m365_outlook_search":       {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"m365_outlook_get":          {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"m365_calendar_events":      {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"m365_calendar_freebusy":    {readOnly: true, destructive: false, idempotent: true, openWorld: true},
		"gmail_send":                {readOnly: false, destructive: true, idempotent: false, openWorld: true},
		"calendar_create_event":     {readOnly: false, destructive: true, idempotent: false, openWorld: true},
		"workit_artifact_fetch":     {readOnly: false, destructive: false, idempotent: false, openWorld: true},
		"workit_docx_inspect":       {readOnly: true, destructive: false, idempotent: true, openWorld: false},
		"workit_docx_track_replace": {readOnly: false, destructive: false, idempotent: false, openWorld: false},
		"workit_artifact_upload":    {readOnly: false, destructive: false, idempotent: false, openWorld: true},
	}

	var checkSchemaProps func(toolName, path string, schema map[string]any)
	checkSchemaProps = func(toolName, path string, schema map[string]any) {
		if schema == nil {
			return
		}

		if rawProps, ok := schema["properties"]; ok {
			props, ok := rawProps.(map[string]any)
			if !ok {
				t.Errorf("%s%s: properties is %T, want object", toolName, path, rawProps)
				return
			}

			for propName, rawProp := range props {
				propPath := path + "." + propName

				propSchema, ok := rawProp.(map[string]any)
				if !ok {
					t.Errorf("%s%s: property schema is %T, want object", toolName, propPath, rawProp)
					continue
				}

				desc, _ := propSchema["description"].(string)
				if strings.TrimSpace(desc) == "" {
					t.Errorf("%s%s: missing non-empty description", toolName, propPath)
				}

				checkSchemaProps(toolName, propPath, propSchema)
			}
		}

		if rawItems, ok := schema["items"]; ok {
			if itemSchema, ok := rawItems.(map[string]any); ok {
				checkSchemaProps(toolName, path+"[]", itemSchema)
			}
		}

		if rawAddl, ok := schema["additionalProperties"]; ok {
			if addlSchema, ok := rawAddl.(map[string]any); ok {
				checkSchemaProps(toolName, path+".*", addlSchema)
			}
		}
	}

	rawToolsByName := make(map[string]map[string]any, len(rawListResp.Result.Tools))
	for _, rawTool := range rawListResp.Result.Tools {
		name, _ := rawTool["name"].(string)
		rawToolsByName[name] = rawTool
	}

	seen := make(map[string]bool, len(defs))
	for _, def := range defs {
		seen[def.Name] = true

		if strings.TrimSpace(def.Description) == "" {
			t.Errorf("%s: missing tool description", def.Name)
		}

		if def.Annotations == nil {
			t.Errorf("%s: missing MCP annotations", def.Name)
		} else {
			if def.Annotations.ReadOnlyHint == nil || def.Annotations.DestructiveHint == nil ||
				def.Annotations.IdempotentHint == nil || def.Annotations.OpenWorldHint == nil {
				t.Errorf("%s: annotations must explicitly set all four boolean hints, got %+v", def.Name, def.Annotations)
			} else if want, ok := expectedAnnotations[def.Name]; !ok {
				t.Errorf("%s: unexpected tool not listed in expectedAnnotations", def.Name)
			} else {
				if *def.Annotations.ReadOnlyHint != want.readOnly ||
					*def.Annotations.DestructiveHint != want.destructive ||
					*def.Annotations.IdempotentHint != want.idempotent ||
					*def.Annotations.OpenWorldHint != want.openWorld {
					t.Errorf(
						"%s: annotations = {readOnly:%v destructive:%v idempotent:%v openWorld:%v}, want %+v",
						def.Name,
						*def.Annotations.ReadOnlyHint,
						*def.Annotations.DestructiveHint,
						*def.Annotations.IdempotentHint,
						*def.Annotations.OpenWorldHint,
						want,
					)
				}

				// Verify the exact MCP 2025-03-26 camelCase keys on the raw JSON wire payload.
				rawAnn, ok := rawToolsByName[def.Name]["annotations"].(map[string]any)
				if !ok {
					t.Errorf("%s: raw wire annotations is %T, want JSON object", def.Name, rawToolsByName[def.Name]["annotations"])
				} else {
					wantWire := map[string]bool{
						"readOnlyHint":    want.readOnly,
						"destructiveHint": want.destructive,
						"idempotentHint":  want.idempotent,
						"openWorldHint":   want.openWorld,
					}
					if len(rawAnn) != len(wantWire) {
						t.Errorf("%s: raw wire annotations has %d keys (%v), want exactly %d", def.Name, len(rawAnn), rawAnn, len(wantWire))
					}

					for wireKey, wantVal := range wantWire {
						gotRaw, exists := rawAnn[wireKey]
						if !exists {
							t.Errorf("%s: raw wire annotations missing JSON key %q", def.Name, wireKey)
							continue
						}

						gotBool, isBool := gotRaw.(bool)
						if !isBool || gotBool != wantVal {
							t.Errorf("%s: raw wire annotations[%q] = %#v, want %v", def.Name, wireKey, gotRaw, wantVal)
						}
					}
				}
			}
		}

		checkSchemaProps(def.Name, "", def.InputSchema)

		if def.Name == "workit_read" {
			if strings.Contains(def.Description, "nextPageToken,messages") {
				t.Errorf("workit_read description should not ask callers to include nextPageToken in fields example: %s", def.Description)
			}

			if !strings.Contains(def.Description, "next_cursor") {
				t.Errorf("workit_read description should document automatic next_cursor pagination: %s", def.Description)
			}
		}

		if def.Name == "gmail_search" {
			props, _ := def.InputSchema["properties"].(map[string]any)

			maxProp, _ := props["max_results"].(map[string]any)
			if gotMax, _ := maxProp["maximum"].(float64); gotMax != maxToolListLimit {
				t.Errorf("gmail_search.max_results schema maximum = %v, want %d", maxProp["maximum"], maxToolListLimit)
			}
		}
	}

	for wantName := range expectedAnnotations {
		if !seen[wantName] {
			t.Errorf("expected tool %q missing from tools/list", wantName)
		}
	}
}

func TestClassifyGmailMetadataError(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{
			name: "404 not found",
			err:  &gapi.Error{Code: http.StatusNotFound, Message: "sensitive 404 body", Body: "sensitive 404 body"},
			want: "not_found",
		},
		{
			name: "403 permission denied wrapped",
			err:  fmt.Errorf("wrapped: %w", &gapi.Error{Code: http.StatusForbidden, Body: "sensitive 403 body"}),
			want: "permission_denied",
		},
		{
			name: "429 rate limited",
			err:  &gapi.Error{Code: http.StatusTooManyRequests, Body: "sensitive 429 body"},
			want: "rate_limited",
		},
		{
			name: "502 bad gateway fallback",
			err:  &gapi.Error{Code: http.StatusBadGateway, Body: "raw html or plaintext body"},
			want: "metadata_unavailable",
		},
		{
			name: "non-googleapi error fallback",
			err:  fmt.Errorf("raw transport secret details: %w", errInvalidToolArgs),
			want: "metadata_unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := classifyGmailMetadataError(tc.err); got != tc.want {
				t.Fatalf("classifyGmailMetadataError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestToolGmailSearch_MetadataEnrichmentConcurrencyAndGracefulDegradation(t *testing.T) {
	t.Parallel()

	var (
		tokenRequests atomic.Int32
		metaRequests  atomic.Int32
		inFlight      atomic.Int32
		maxInFlight   atomic.Int32
		lastMaxRes    atomic.Value
	)

	msgOrder := []string{"m-01", "m-02", "m-03", "m-04", "m-05", "m-06", "m-07", "m-08"}

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/token":
			tokenRequests.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "g-at",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case r.URL.Path == "/users/me/messages" || r.URL.Path == "/gmail/v1/users/me/messages":
			lastMaxRes.Store(r.URL.Query().Get("maxResults"))

			msgs := make([]map[string]any, 0, len(msgOrder))
			for _, id := range msgOrder {
				msgs = append(msgs, map[string]any{
					"id":       id,
					"threadId": "thr-" + id,
				})
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages":           msgs,
				"nextPageToken":      "npt-search-2",
				"resultSizeEstimate": 42,
			})
		case strings.HasPrefix(r.URL.Path, "/users/me/messages/") || strings.HasPrefix(r.URL.Path, "/gmail/v1/users/me/messages/"):
			metaRequests.Add(1)

			cur := inFlight.Add(1)

			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}

			defer inFlight.Add(-1)

			if gotFmt := r.URL.Query().Get("format"); gotFmt != "metadata" {
				t.Errorf("expected format=metadata, got %q", gotFmt)
			}

			if gotFields := r.URL.Query().Get("fields"); gotFields != "id,threadId,snippet,payload/headers" {
				t.Errorf("expected concise metadata fields, got %q", gotFields)
			}

			hdrs := r.URL.Query()["metadataHeaders"]
			for _, wantHdr := range []string{"From", "Subject", "Date"} {
				if !slices.Contains(hdrs, wantHdr) {
					t.Errorf("metadataHeaders %v missing %q", hdrs, wantHdr)
				}
			}

			time.Sleep(25 * time.Millisecond)

			const (
				rawJSON404Body      = "SENSITIVE_UPSTREAM_404_JSON_DETAIL"
				rawPlainText502Body = "SENSITIVE_UPSTREAM_502_PLAINTEXT_BODY"
			)

			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			if id == "m-04" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": 404, "message": "Requested entity was not found: " + rawJSON404Body},
				})

				return
			}

			if id == "m-06" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(rawPlainText502Body))

				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       id,
				"threadId": "thr-" + id,
				"snippet":  "Snippet for " + id,
				"payload": map[string]any{
					"headers": []map[string]any{
						{"name": "From", "value": "sender-" + id + "@example.com"},
						{"name": "Subject", "value": "Subject " + id},
						{"name": "Date", "value": "Mon, 14 Dec 2026 10:00:00 +0000"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: "alice-g-rt",
	})

	srv, err := NewServer(Config{
		BaseURL:            DefaultResourceURL,
		ResourceURL:        DefaultResourceURL,
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "mcp-google-cid",
		GoogleClientSecret: "mcp-google-csec",
		GoogleTokenURL:     googleSrv.URL + "/token",
		GoogleAPIEndpoint:  googleSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	sess := initializeTestSession(t, srv, tok)

	// 1. Default include_metadata=true: enriches all messages concurrently, preserves order,
	//    reuses 1 OAuth token exchange, clamps max_results to 25, and degrades gracefully on
	//    JSON 404 and plain-text 502 failures without leaking upstream response bodies.
	resp := callMCPTool(t, srv, tok, sess, "gmail_search", map[string]any{
		"query":       "is:unread",
		"max_results": 50,
	})

	rawResultBytes, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal gmail_search result: %v", err)
	}

	var toolRes mcpToolResult
	if unmarshalErr := json.Unmarshal(rawResultBytes, &toolRes); unmarshalErr != nil {
		t.Fatalf("unmarshal gmail_search mcpToolResult: %v", unmarshalErr)
	}

	if toolRes.IsError || len(toolRes.Content) == 0 {
		t.Fatalf("expected non-error gmail_search result with text content, got %+v", toolRes)
	}

	textContent := toolRes.Content[0].Text
	sc := decodeStructuredResult(t, resp)

	structuredJSON, err := json.Marshal(sc)
	if err != nil {
		t.Fatalf("marshal structuredContent: %v", err)
	}

	for _, leaked := range []string{
		"SENSITIVE_UPSTREAM_404_JSON_DETAIL",
		"Requested entity was not found",
		"SENSITIVE_UPSTREAM_502_PLAINTEXT_BODY",
		"googleapi:",
	} {
		if strings.Contains(textContent, leaked) {
			t.Fatalf("MCP text content leaked upstream error text %q: %s", leaked, textContent)
		}

		if strings.Contains(string(structuredJSON), leaked) {
			t.Fatalf("structuredContent leaked upstream error text %q: %s", leaked, string(structuredJSON))
		}
	}

	for _, wantCodeJSON := range []string{`"metadata_error":"not_found"`, `"metadata_error":"metadata_unavailable"`} {
		if !strings.Contains(textContent, wantCodeJSON) {
			t.Fatalf("MCP text content missing expected sanitized code %s: %s", wantCodeJSON, textContent)
		}
	}

	if sc["account"] != "alice@example.com" || sc["next_page_token"] != "npt-search-2" || sc["result_size_estimate"] != float64(42) {
		t.Fatalf("unexpected gmail_search envelope: %+v", sc)
	}

	if gotMax, _ := lastMaxRes.Load().(string); gotMax != "25" {
		t.Fatalf("expected max_results=50 clamped to 25 when include_metadata=true, got %q", gotMax)
	}

	if gotTok := tokenRequests.Load(); gotTok != 1 {
		t.Fatalf("expected 1 shared /token exchange across list + metadata fan-out, got %d", gotTok)
	}

	if peak := maxInFlight.Load(); peak < 2 || peak > gmailSearchMetadataWorkers {
		t.Fatalf("expected bounded metadata concurrency in [2, %d], observed peak=%d", gmailSearchMetadataWorkers, peak)
	}

	rawMsgs, ok := sc["messages"].([]any)
	if !ok || len(rawMsgs) != len(msgOrder) {
		t.Fatalf("expected %d messages, got %+v", len(msgOrder), sc["messages"])
	}

	wantFailedCodes := map[string]string{
		"m-04": "not_found",
		"m-06": "metadata_unavailable",
	}

	for i, wantID := range msgOrder {
		msg, ok := rawMsgs[i].(map[string]any)
		if !ok {
			t.Fatalf("messages[%d] not an object: %+v", i, rawMsgs[i])
		}

		if msg["id"] != wantID || msg["thread_id"] != "thr-"+wantID {
			t.Fatalf("messages[%d] order/id mismatch: got %+v, want id=%s", i, msg, wantID)
		}

		if wantCode, failed := wantFailedCodes[wantID]; failed {
			errMsg, _ := msg["metadata_error"].(string)
			if errMsg != wantCode {
				t.Fatalf("expected %s metadata_error=%q, got %q (%+v)", wantID, wantCode, errMsg, msg)
			}

			for _, omitted := range []string{"from", "subject", "date", "snippet"} {
				if _, exists := msg[omitted]; exists {
					t.Fatalf("expected failed %s to omit %q, got %+v", wantID, omitted, msg)
				}
			}

			continue
		}

		if msg["from"] != "sender-"+wantID+"@example.com" ||
			msg["subject"] != "Subject "+wantID ||
			msg["date"] != "Mon, 14 Dec 2026 10:00:00 +0000" ||
			msg["snippet"] != "Snippet for "+wantID {
			t.Fatalf("messages[%d] metadata mismatch: %+v", i, msg)
		}

		if _, hasErr := msg["metadata_error"]; hasErr {
			t.Fatalf("messages[%d] unexpected metadata_error: %+v", i, msg)
		}
	}

	// 2. include_metadata=false skips all per-message metadata GETs and preserves max_results up to 100.
	beforeMeta := metaRequests.Load()
	noMetaResp := callMCPTool(t, srv, tok, sess, "gmail_search", map[string]any{
		"query":            "is:unread",
		"max_results":      50,
		"include_metadata": false,
	})
	noMetaSC := decodeStructuredResult(t, noMetaResp)

	if gotMax, _ := lastMaxRes.Load().(string); gotMax != "50" {
		t.Fatalf("expected max_results=50 preserved when include_metadata=false, got %q", gotMax)
	}

	if metaRequests.Load() != beforeMeta {
		t.Fatalf("expected zero metadata GETs with include_metadata=false, got %d new calls", metaRequests.Load()-beforeMeta)
	}

	_ = callMCPTool(t, srv, tok, sess, "gmail_search", map[string]any{
		"query":            "is:unread",
		"max_results":      150,
		"include_metadata": false,
	})

	if gotMax, _ := lastMaxRes.Load().(string); gotMax != "100" {
		t.Fatalf("expected max_results=150 clamped to 100 when include_metadata=false, got %q", gotMax)
	}

	if metaRequests.Load() != beforeMeta {
		t.Fatalf("expected zero metadata GETs on second include_metadata=false call, got %d new calls", metaRequests.Load()-beforeMeta)
	}

	noMetaMsgs := noMetaSC["messages"].([]any)
	if len(noMetaMsgs) != len(msgOrder) {
		t.Fatalf("expected %d messages with include_metadata=false, got %d", len(msgOrder), len(noMetaMsgs))
	}

	first := noMetaMsgs[0].(map[string]any)
	if first["id"] != "m-01" || first["thread_id"] != "thr-m-01" {
		t.Fatalf("unexpected minimal message: %+v", first)
	}

	for _, absent := range []string{"from", "subject", "date", "snippet"} {
		if _, exists := first[absent]; exists {
			t.Fatalf("expected %q omitted when include_metadata=false, got %+v", absent, first)
		}
	}

	// 3. Context cancellation synchronizes on active concurrent workers with queued work,
	//    aborts promptly with clean worker exit, and surfaces a context cancellation error.
	slowMsgs := []map[string]any{
		{"id": "slow-1", "threadId": "thr-1"},
		{"id": "slow-2", "threadId": "thr-2"},
		{"id": "slow-3", "threadId": "thr-3"},
		{"id": "slow-4", "threadId": "thr-4"},
		{"id": "slow-5", "threadId": "thr-5"},
		{"id": "slow-6", "threadId": "thr-6"},
		{"id": "slow-7", "threadId": "thr-7"},
		{"id": "slow-8", "threadId": "thr-8"},
	}

	var (
		cancelMetaStarted atomic.Int32
		cancelHandlersWG  sync.WaitGroup
	)

	reqStartedCh := make(chan struct{}, len(slowMsgs))

	cancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "g-at", "token_type": "Bearer", "expires_in": 3600})
		case "/users/me/messages", "/gmail/v1/users/me/messages":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": slowMsgs,
			})
		default:
			cancelHandlersWG.Add(1)
			defer cancelHandlersWG.Done()

			cancelMetaStarted.Add(1)

			reqStartedCh <- struct{}{}

			<-r.Context().Done()
		}
	}))
	defer cancelSrv.Close()

	cancelServer, err := NewServer(Config{
		BaseURL:            DefaultResourceURL,
		ResourceURL:        DefaultResourceURL,
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "mcp-google-cid",
		GoogleClientSecret: "mcp-google-csec",
		GoogleTokenURL:     cancelSrv.URL + "/token",
		GoogleAPIEndpoint:  cancelSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer cancel: %v", err)
	}

	t.Cleanup(func() { _ = cancelServer.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	claims := TokenClaims{
		Issuer:  DefaultUpstreamIssuer,
		Subject: "alice",
		Scopes:  []string{scopeRead},
	}

	type cancelCallOutcome struct {
		res     mcpToolResult
		rpcCode int
		err     error
	}

	doneCh := make(chan cancelCallOutcome, 1)

	go func() {
		res, rpcCode, callErr := cancelServer.tools.call(ctx, claims, mcpProfileFull, "gmail_search", json.RawMessage(`{"query":"slow"}`))
		doneCh <- cancelCallOutcome{res: res, rpcCode: rpcCode, err: callErr}
	}()

	// Wait until all worker slots are actively in-flight while the remaining messages sit queued.
	for i := range gmailSearchMetadataWorkers {
		select {
		case <-reqStartedCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for concurrent metadata request %d/%d to start", i+1, gmailSearchMetadataWorkers)
		}
	}

	cancel()

	var outcome cancelCallOutcome

	select {
	case outcome = <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled gmail_search workers to exit")
	}

	if outcome.err != nil || outcome.rpcCode != 0 || !outcome.res.IsError {
		t.Fatalf("expected cancelled gmail_search to return MCP tool error, got res=%+v rpcCode=%d err=%v", outcome.res, outcome.rpcCode, outcome.err)
	}

	if len(outcome.res.Content) == 0 || !strings.Contains(outcome.res.Content[0].Text, context.Canceled.Error()) {
		t.Fatalf("expected context cancellation error text, got %+v", outcome.res.Content)
	}

	handlersDone := make(chan struct{})

	go func() {
		cancelHandlersWG.Wait()
		close(handlersDone)
	}()

	select {
	case <-handlersDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cancelled upstream metadata handlers to finish")
	}

	if started := cancelMetaStarted.Load(); started != gmailSearchMetadataWorkers {
		t.Fatalf("expected queued metadata jobs to be skipped after cancel (started=%d, want %d of %d)", started, gmailSearchMetadataWorkers, len(slowMsgs))
	}
}

func TestWorkitConnectionStatus_DoctorMode(t *testing.T) {
	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	const (
		probeEmailMarker  = "aaa-mail@aaa.test"
		probeFileMarker   = "mm-file-999"
		probeCalMarker    = "mm-cal-888"
		probeSubjMarker   = "mm-subj-777"
		upstream401Marker = "err-401-marker"
		upstream403Marker = "err-403-marker"
		upstream429Marker = "err-429-marker"
		upstream500Marker = "err-500-marker"
	)

	t.Run("default_false_and_healthy_google_with_unconfigured_m365", func(t *testing.T) {
		var (
			tokenCalls atomic.Int32
			gmailCalls atomic.Int32
			driveCalls atomic.Int32
			calCalls   atomic.Int32
		)

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				tokenCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "acc-1",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
			case "/gmail/v1/users/me/profile", "/users/me/profile":
				gmailCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"emailAddress":  probeEmailMarker,
					"messagesTotal": 42,
				})
			case "/drive/v3/files", "/files":
				driveCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"files": []map[string]any{{"id": probeFileMarker, "name": probeSubjMarker}},
				})
			case "/calendar/v3/users/me/calendarList", "/users/me/calendarList":
				calCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items": []map[string]any{{"id": probeCalMarker, "summary": probeSubjMarker}},
				})
			default:
				t.Errorf("unexpected google probe path: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   aliceTenant,
			Provider: ProviderGoogle,
			Account:  "alice@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			RefreshToken: "tok-1",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sessWrite := initializeTestSession(t, srv, tokWrite)

		// 1. Default check=false makes zero upstream calls and preserves legacy shape.
		defaultResp := callMCPTool(t, srv, tokWrite, sessWrite, "workit_connection_status", map[string]any{})
		defaultSC := decodeStructuredResult(t, defaultResp)

		if tokenCalls.Load() != 0 || gmailCalls.Load() != 0 || driveCalls.Load() != 0 || calCalls.Load() != 0 {
			t.Fatalf("expected 0 upstream calls when check omitted, got token=%d gmail=%d drive=%d cal=%d",
				tokenCalls.Load(), gmailCalls.Load(), driveCalls.Load(), calCalls.Load())
		}

		for _, absent := range []string{"google", "m365", "writes", "next"} {
			if _, ok := defaultSC[absent]; ok {
				t.Fatalf("expected %q omitted when check is false, got %+v", absent, defaultSC)
			}
		}

		// 2. check=true probes all 3 granted Google services with 1 shared OAuth token exchange and zero content leakage.
		checkResp := callMCPTool(t, srv, tokWrite, sessWrite, "workit_connection_status", map[string]any{"check": true})
		checkRaw, _ := json.Marshal(checkResp.Result)

		var toolRes mcpToolResult
		if unmarshalErr := json.Unmarshal(checkRaw, &toolRes); unmarshalErr != nil {
			t.Fatalf("unmarshal check toolRes: %v", unmarshalErr)
		}

		if toolRes.IsError || len(toolRes.Content) == 0 {
			t.Fatalf("expected non-error doctor result, got %+v", toolRes)
		}

		sc := decodeStructuredResult(t, checkResp)
		scJSON, _ := json.Marshal(sc)

		for _, leaked := range []string{probeEmailMarker, probeFileMarker, probeCalMarker, probeSubjMarker} {
			if strings.Contains(toolRes.Content[0].Text, leaked) || strings.Contains(string(scJSON), leaked) {
				t.Fatalf("doctor output leaked user content %q: %s", leaked, toolRes.Content[0].Text)
			}
		}

		if tokenCalls.Load() != 1 {
			t.Fatalf("expected 1 shared Google /token exchange across 3 parallel probes, got %d", tokenCalls.Load())
		}

		if gmailCalls.Load() != 1 || driveCalls.Load() != 1 || calCalls.Load() != 1 {
			t.Fatalf("expected 1 probe per service, got gmail=%d drive=%d cal=%d", gmailCalls.Load(), driveCalls.Load(), calCalls.Load())
		}

		gMap, ok := sc["google"].(map[string]any)
		if !ok || gMap["gmail"] != "ok" || gMap["drive"] != "ok" || gMap["calendar"] != "ok" {
			t.Fatalf("unexpected google doctor map: %+v", sc["google"])
		}

		if sc["m365"] != providerStatusUnavailable {
			t.Fatalf("m365 = %v, want %q", sc["m365"], providerStatusUnavailable)
		}

		if sc["writes"] != doctorWritesAllowedUntested {
			t.Fatalf("writes = %v, want %q", sc["writes"], doctorWritesAllowedUntested)
		}

		if nextStr, _ := sc["next"].(string); !strings.Contains(nextStr, "calendar") {
			t.Fatalf("expected calendar suggestion in next, got %q", nextStr)
		}

		// 3. Missing workit:write scope reports writes=missing_write_scope.
		tokRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
		sessRead := initializeTestSession(t, srv, tokRead)
		readResp := callMCPTool(t, srv, tokRead, sessRead, "workit_connection_status", map[string]any{"check": true})
		readSC := decodeStructuredResult(t, readResp)

		if readSC["writes"] != doctorWritesMissingScope {
			t.Fatalf("writes with workit:read only = %v, want %q", readSC["writes"], doctorWritesMissingScope)
		}
	})

	t.Run("partial_scopes_skip_ungranted_services", func(t *testing.T) {
		var (
			gmailCalls atomic.Int32
			driveCalls atomic.Int32
			calCalls   atomic.Int32
		)

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-1", "token_type": "Bearer", "expires_in": 3600})
			case "/drive/v3/files", "/files":
				driveCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]any{}})
			case "/gmail/v1/users/me/profile", "/users/me/profile":
				gmailCalls.Add(1)
				http.Error(w, "should not be called", http.StatusForbidden)
			case "/calendar/v3/users/me/calendarList", "/users/me/calendarList":
				calCalls.Add(1)
				http.Error(w, "should not be called", http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
			Provider:     ProviderGoogle,
			Account:      "alice@example.com",
			Scopes:       []string{googleDriveFileScope},
			RefreshToken: "tok-1",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			ReadOnly:           true,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		resp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		sc := decodeStructuredResult(t, resp)

		if gmailCalls.Load() != 0 || calCalls.Load() != 0 || driveCalls.Load() != 1 {
			t.Fatalf("expected only drive probe to execute, got gmail=%d drive=%d cal=%d",
				gmailCalls.Load(), driveCalls.Load(), calCalls.Load())
		}

		gMap := sc["google"].(map[string]any)
		if gMap["drive"] != "ok" || gMap["gmail"] != "missing_scope" || gMap["calendar"] != "missing_scope" {
			t.Fatalf("unexpected partial-scope google map: %+v", gMap)
		}

		if sc["writes"] != doctorWritesDisabledReadOnly {
			t.Fatalf("writes on read-only server = %v, want %q", sc["writes"], doctorWritesDisabledReadOnly)
		}

		if nextStr, _ := sc["next"].(string); !strings.Contains(nextStr, "Drive") {
			t.Fatalf("expected Drive suggestion in next, got %q", nextStr)
		}
	})

	t.Run("sanitizes_upstream_401_403_429_500_plaintext_errors", func(t *testing.T) {
		var mode atomic.Int32 // 0 = 401/403/429, 1 = 500

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-1", "token_type": "Bearer", "expires_in": 3600})
			case "/gmail/v1/users/me/profile", "/users/me/profile":
				if mode.Load() == 0 {
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(upstream401Marker))

					return
				}

				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(upstream500Marker))
			case "/drive/v3/files", "/files":
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(upstream403Marker))
			case "/calendar/v3/users/me/calendarList", "/users/me/calendarList":
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(upstream429Marker))
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
			Provider: ProviderGoogle,
			Account:  "alice@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			RefreshToken: "tok-1",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		resp1 := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		raw1, _ := json.Marshal(resp1.Result)
		sc1 := decodeStructuredResult(t, resp1)

		for _, leaked := range []string{upstream401Marker, upstream403Marker, upstream429Marker, upstream500Marker, "googleapi:"} {
			if strings.Contains(string(raw1), leaked) {
				t.Fatalf("doctor output leaked raw upstream error %q: %s", leaked, raw1)
			}
		}

		gMap1 := sc1["google"].(map[string]any)
		if gMap1["gmail"] != "auth_error" || gMap1["drive"] != "missing_scope" || gMap1["calendar"] != "rate_limited" {
			t.Fatalf("unexpected sanitized error map (pass 1): %+v", gMap1)
		}

		mode.Store(1)

		resp2 := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		raw2, _ := json.Marshal(resp2.Result)
		sc2 := decodeStructuredResult(t, resp2)

		if strings.Contains(string(raw2), upstream500Marker) {
			t.Fatalf("doctor output leaked 500 body: %s", raw2)
		}

		gMap2 := sc2["google"].(map[string]any)
		if gMap2["gmail"] != "unavailable" {
			t.Fatalf("expected gmail=unavailable on 500, got %+v", gMap2)
		}
	})

	t.Run("unlinked_ambiguous_multi_account_and_m365", func(t *testing.T) {
		var m365TokenCalls atomic.Int32

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-1", "token_type": "Bearer", "expires_in": 3600})
			case "/drive/v3/files", "/files":
				_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]any{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/organizations/oauth2/v2.0/token":
				m365TokenCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-2",
					"refresh_token": "tok-7",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			case "/v1.0/me/messages":
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"id": probeFileMarker}}})
			case "/v1.0/me/events":
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"id": probeCalMarker}}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer m365Srv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		// Bob has no linked accounts.
		tokBob := mintTestDirectToken(t, priv, "bob", DefaultResourceURL, "workit:read workit:write")
		sessBob := initializeTestSession(t, srv, tokBob)

		bobResp := callMCPTool(t, srv, tokBob, sessBob, "workit_connection_status", map[string]any{"check": true})
		bobSC := decodeStructuredResult(t, bobResp)

		if bobSC["google"] != doctorStatusNotConnected || bobSC["m365"] != doctorStatusNotConnected {
			t.Fatalf("expected both providers not_connected for bob, got google=%v m365=%v", bobSC["google"], bobSC["m365"])
		}

		if nextStr, _ := bobSC["next"].(string); !strings.Contains(nextStr, "workit_connect_provider") {
			t.Fatalf("expected workit_connect_provider hint for unlinked bob, got %q", nextStr)
		}

		// Carol has 2 Google accounts and 1 M365 account.
		carolTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "carol"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       carolTenant,
			Provider:     ProviderGoogle,
			Account:      "carol-1@example.com",
			Scopes:       []string{googleDriveFileScope},
			RefreshToken: "tok-3",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       carolTenant,
			Provider:     ProviderGoogle,
			Account:      "carol-2@example.com",
			Scopes:       []string{googleDriveFileScope},
			RefreshToken: "tok-4",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       carolTenant,
			Provider:     ProviderM365,
			Account:      "carol@contoso.com",
			Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
			RefreshToken: "tok-5",
		})

		tokCarol := mintTestDirectToken(t, priv, "carol", DefaultResourceURL, "workit:read workit:write")
		sessCarol := initializeTestSession(t, srv, tokCarol)

		// Without account: google is ambiguous_account, m365 probes cleanly with 1 token exchange.
		ambigResp := callMCPTool(t, srv, tokCarol, sessCarol, "workit_connection_status", map[string]any{"check": true})
		ambigRaw, _ := json.Marshal(ambigResp.Result)
		ambigSC := decodeStructuredResult(t, ambigResp)

		if strings.Contains(string(ambigRaw), probeFileMarker) || strings.Contains(string(ambigRaw), probeCalMarker) {
			t.Fatalf("m365 doctor output leaked IDs: %s", ambigRaw)
		}

		if ambigSC["google"] != doctorStatusAmbiguousAccount {
			t.Fatalf("expected google=ambiguous_account, got %v", ambigSC["google"])
		}

		m365Map, ok := ambigSC["m365"].(map[string]any)
		if !ok || m365Map["outlook"] != "ok" || m365Map["calendar"] != "ok" {
			t.Fatalf("expected m365 ok map, got %+v", ambigSC["m365"])
		}

		if m365TokenCalls.Load() != 1 {
			t.Fatalf("expected 1 M365 token refresh across 2 probes, got %d", m365TokenCalls.Load())
		}

		if nextStr, _ := ambigSC["next"].(string); !strings.Contains(nextStr, "account") {
			t.Fatalf("expected account hint for ambiguous google account, got %q", nextStr)
		}

		// With explicit Google account: resolves Google cleanly and still probes sole M365 account.
		targetedResp := callMCPTool(t, srv, tokCarol, sessCarol, "workit_connection_status", map[string]any{
			"check":   true,
			"account": "carol-2@example.com",
		})
		targetedSC := decodeStructuredResult(t, targetedResp)

		gMap, ok := targetedSC["google"].(map[string]any)
		if !ok || gMap["drive"] != "ok" || gMap["gmail"] != "missing_scope" || gMap["calendar"] != "missing_scope" {
			t.Fatalf("expected targeted google probe result, got %+v", targetedSC["google"])
		}

		t.Run("mixed_shared_and_sealed_custody", func(t *testing.T) {
			now := time.Now().UTC()

			// 1. Google sealed-only + M365 shared-only.
			daveTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "dave-mixed-1"}
			daveSealedGoogle := makeTestGrantHead(CustodyClient, 0xe1, 0x11, 0x22, 0x33, now.Add(time.Hour).Unix(), now.Add(5*time.Minute).Unix())

			davePending, err := store.CreatePendingGrant(context.Background(), daveTenant, "dave-sealed@example.com", daveSealedGoogle)
			if err != nil {
				t.Fatalf("CreatePendingGrant dave: %v", err)
			}

			if _, commitErr := store.CommitGrant(context.Background(), expectedFromHead(daveTenant, davePending), davePending.BlobHash, davePending.BindingHash); commitErr != nil {
				t.Fatalf("CommitGrant dave: %v", commitErr)
			}

			if putErr := store.Put(context.Background(), StoredCredential{
				Tenant:       daveTenant,
				Provider:     ProviderM365,
				Account:      "dave@contoso.com",
				Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
				RefreshToken: "tok-6",
			}); putErr != nil {
				t.Fatalf("Put dave m365: %v", putErr)
			}

			tokDave := mintTestDirectToken(t, priv, daveTenant.Subject, DefaultResourceURL, "workit:read workit:write")
			sessDave := initializeTestSession(t, srv, tokDave)

			// Omitted account: Google sealed-only => locked, M365 shared-only => ok.
			daveOmit := decodeStructuredResult(t, callMCPTool(t, srv, tokDave, sessDave, "workit_connection_status", map[string]any{
				"check": true,
			}))
			if daveOmit["google"] != doctorStatusLocked {
				t.Fatalf("dave omitted account google = %v, want %q", daveOmit["google"], doctorStatusLocked)
			}

			if mMap, ok := daveOmit["m365"].(map[string]any); !ok || mMap["outlook"] != doctorStatusOK || mMap["calendar"] != doctorStatusOK {
				t.Fatalf("dave omitted account m365 = %+v, want ok map", daveOmit["m365"])
			}

			// Explicit M365 account: M365 => ok, Google sealed-only => locked.
			daveExplicitM365 := decodeStructuredResult(t, callMCPTool(t, srv, tokDave, sessDave, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "dave@contoso.com",
			}))
			if daveExplicitM365["google"] != doctorStatusLocked {
				t.Fatalf("dave explicit m365 google = %v, want %q", daveExplicitM365["google"], doctorStatusLocked)
			}

			if mMap, ok := daveExplicitM365["m365"].(map[string]any); !ok || mMap["outlook"] != doctorStatusOK {
				t.Fatalf("dave explicit m365 = %+v, want ok map", daveExplicitM365["m365"])
			}

			// Explicit Google sealed account: Google => locked, M365 sole shared => ok.
			daveExplicitSealed := decodeStructuredResult(t, callMCPTool(t, srv, tokDave, sessDave, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "dave-sealed@example.com",
			}))
			if daveExplicitSealed["google"] != doctorStatusLocked {
				t.Fatalf("dave explicit sealed google = %v, want %q", daveExplicitSealed["google"], doctorStatusLocked)
			}

			if mMap, ok := daveExplicitSealed["m365"].(map[string]any); !ok || mMap["outlook"] != doctorStatusOK {
				t.Fatalf("dave explicit sealed m365 = %+v, want ok map", daveExplicitSealed["m365"])
			}

			// 2. Google shared + Google sealed (same provider!) + M365 shared.
			erinTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "erin-mixed-2"}
			erinSealedGoogle := makeTestGrantHead(CustodyClient, 0xe2, 0x11, 0x22, 0x33, now.Add(time.Hour).Unix(), now.Add(5*time.Minute).Unix())

			erinPending, err := store.CreatePendingGrant(context.Background(), erinTenant, "erin-sealed@example.com", erinSealedGoogle)
			if err != nil {
				t.Fatalf("CreatePendingGrant erin: %v", err)
			}

			if _, commitErr := store.CommitGrant(context.Background(), expectedFromHead(erinTenant, erinPending), erinPending.BlobHash, erinPending.BindingHash); commitErr != nil {
				t.Fatalf("CommitGrant erin: %v", commitErr)
			}

			if putErr := store.Put(context.Background(), StoredCredential{
				Tenant:       erinTenant,
				Provider:     ProviderGoogle,
				Account:      "erin-shared@example.com",
				Scopes:       []string{googleDriveFileScope},
				RefreshToken: "tok-7",
			}); putErr != nil {
				t.Fatalf("Put erin google shared: %v", putErr)
			}

			if putErr := store.Put(context.Background(), StoredCredential{
				Tenant:       erinTenant,
				Provider:     ProviderM365,
				Account:      "erin@contoso.com",
				Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
				RefreshToken: "tok-8",
			}); putErr != nil {
				t.Fatalf("Put erin m365 shared: %v", putErr)
			}

			tokErin := mintTestDirectToken(t, priv, erinTenant.Subject, DefaultResourceURL, "workit:read workit:write")
			sessErin := initializeTestSession(t, srv, tokErin)

			// Omitted account: Google has shared + sealed => ambiguous_account (NEVER silently picks shared sibling!).
			erinOmit := decodeStructuredResult(t, callMCPTool(t, srv, tokErin, sessErin, "workit_connection_status", map[string]any{
				"check": true,
			}))
			if erinOmit["google"] != doctorStatusAmbiguousAccount {
				t.Fatalf("erin omitted account google = %v, want %q", erinOmit["google"], doctorStatusAmbiguousAccount)
			}

			if mMap, ok := erinOmit["m365"].(map[string]any); !ok || mMap["outlook"] != doctorStatusOK {
				t.Fatalf("erin omitted account m365 = %+v, want ok map", erinOmit["m365"])
			}

			// Explicit M365 account: Google MUST STILL be ambiguous_account (NEVER silently selects Google shared sibling!).
			erinOtherProv := decodeStructuredResult(t, callMCPTool(t, srv, tokErin, sessErin, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "erin@contoso.com",
			}))
			if erinOtherProv["google"] != doctorStatusAmbiguousAccount {
				t.Fatalf("erin explicit m365 google = %v, want %q", erinOtherProv["google"], doctorStatusAmbiguousAccount)
			}

			if mMap, ok := erinOtherProv["m365"].(map[string]any); !ok || mMap["outlook"] != doctorStatusOK {
				t.Fatalf("erin explicit m365 = %+v, want ok map", erinOtherProv["m365"])
			}

			// Explicit Google shared account: probes Google shared cleanly.
			erinExplicitShared := decodeStructuredResult(t, callMCPTool(t, srv, tokErin, sessErin, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "erin-shared@example.com",
			}))
			if gMap, ok := erinExplicitShared["google"].(map[string]any); !ok || gMap["drive"] != doctorStatusOK {
				t.Fatalf("erin explicit google shared = %+v, want drive=ok", erinExplicitShared["google"])
			}

			// Explicit Google sealed account: returns locked.
			erinExplicitSealed := decodeStructuredResult(t, callMCPTool(t, srv, tokErin, sessErin, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "erin-sealed@example.com",
			}))
			if erinExplicitSealed["google"] != doctorStatusLocked {
				t.Fatalf("erin explicit google sealed = %v, want %q", erinExplicitSealed["google"], doctorStatusLocked)
			}

			// 3. Reverse direction: M365 shared + M365 sealed (same provider!) + Google shared.
			frankTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "frank-mixed-3"}
			frankSealedM365 := makeTestGrantHead(CustodyClient, 0xe3, 0x11, 0x22, 0x33, now.Add(time.Hour).Unix(), now.Add(5*time.Minute).Unix())
			frankSealedM365.Provider = ProviderM365

			frankPending, err := store.CreatePendingGrant(context.Background(), frankTenant, "frank-sealed@contoso.com", frankSealedM365)
			if err != nil {
				t.Fatalf("CreatePendingGrant frank: %v", err)
			}

			if _, commitErr := store.CommitGrant(context.Background(), expectedFromHead(frankTenant, frankPending), frankPending.BlobHash, frankPending.BindingHash); commitErr != nil {
				t.Fatalf("CommitGrant frank: %v", commitErr)
			}

			if putErr := store.Put(context.Background(), StoredCredential{
				Tenant:       frankTenant,
				Provider:     ProviderM365,
				Account:      "frank-shared@contoso.com",
				Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
				RefreshToken: "tok-9",
			}); putErr != nil {
				t.Fatalf("Put frank m365 shared: %v", putErr)
			}

			if putErr := store.Put(context.Background(), StoredCredential{
				Tenant:       frankTenant,
				Provider:     ProviderGoogle,
				Account:      "frank@example.com",
				Scopes:       []string{googleDriveFileScope},
				RefreshToken: "tok-10",
			}); putErr != nil {
				t.Fatalf("Put frank google shared: %v", putErr)
			}

			tokFrank := mintTestDirectToken(t, priv, frankTenant.Subject, DefaultResourceURL, "workit:read workit:write")
			sessFrank := initializeTestSession(t, srv, tokFrank)

			// Explicit Google account: M365 has shared + sealed => ambiguous_account (NEVER silently selects M365 shared!).
			frankOtherProv := decodeStructuredResult(t, callMCPTool(t, srv, tokFrank, sessFrank, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "frank@example.com",
			}))
			if frankOtherProv["m365"] != doctorStatusAmbiguousAccount {
				t.Fatalf("frank explicit google m365 = %v, want %q", frankOtherProv["m365"], doctorStatusAmbiguousAccount)
			}

			if gMap, ok := frankOtherProv["google"].(map[string]any); !ok || gMap["drive"] != doctorStatusOK {
				t.Fatalf("frank explicit google = %+v, want drive=ok", frankOtherProv["google"])
			}

			// Explicit M365 sealed account => locked.
			frankSealed := decodeStructuredResult(t, callMCPTool(t, srv, tokFrank, sessFrank, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "frank-sealed@contoso.com",
			}))
			if frankSealed["m365"] != doctorStatusLocked {
				t.Fatalf("frank explicit m365 sealed = %v, want %q", frankSealed["m365"], doctorStatusLocked)
			}
		})
	})

	t.Run("respects_context_cancellation", func(t *testing.T) {
		probeStarted := make(chan struct{}, 3)

		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-1", "token_type": "Bearer", "expires_in": 3600})

				return
			}

			probeStarted <- struct{}{}

			<-r.Context().Done()
		}))
		defer slowSrv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
			Provider: ProviderGoogle,
			Account:  "alice@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			RefreshToken: "tok-1",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     slowSrv.URL + "/token",
			GoogleAPIEndpoint:  slowSrv.URL,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		claims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "alice",
			Scopes:  []string{scopeRead},
		}

		doneCh := make(chan mcpToolResult, 1)

		go func() {
			res, _, _ := srv.tools.call(ctx, claims, mcpProfileFull, "workit_connection_status", json.RawMessage(`{"check":true}`))
			doneCh <- res
		}()

		select {
		case <-probeStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for doctor probe to start")
		}

		cancel()

		select {
		case res := <-doneCh:
			if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, context.Canceled.Error()) {
				t.Fatalf("expected context cancellation error result, got %+v", res)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for cancelled doctor check to return")
		}
	})

	t.Run("failed_token_exchange_runs_once_per_provider_with_zero_api_calls", func(t *testing.T) {
		var (
			googleTokenCalls atomic.Int32
			googleAPICalls   atomic.Int32
			m365TokenCalls   atomic.Int32
			m365APICalls     atomic.Int32
		)

		const upstreamGrantMarker = "err-grant-marker"

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			if r.URL.Path == "/token" {
				googleTokenCalls.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "invalid_grant",
					"error_description": upstreamGrantMarker,
				})

				return
			}

			googleAPICalls.Add(1)
			http.Error(w, "upstream api should not be called", http.StatusInternalServerError)
		}))
		defer googleSrv.Close()

		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			if r.URL.Path == "/organizations/oauth2/v2.0/token" {
				m365TokenCalls.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "invalid_grant",
					"error_description": upstreamGrantMarker,
				})

				return
			}

			m365APICalls.Add(1)
			http.Error(w, "upstream api should not be called", http.StatusInternalServerError)
		}))
		defer m365Srv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   aliceTenant,
			Provider: ProviderGoogle,
			Account:  "alice@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			RefreshToken: "tok-1",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       aliceTenant,
			Provider:     ProviderM365,
			Account:      "alice@contoso.com",
			Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
			RefreshToken: "tok-2",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		resp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		raw, _ := json.Marshal(resp.Result)
		sc := decodeStructuredResult(t, resp)

		if strings.Contains(string(raw), upstreamGrantMarker) {
			t.Fatalf("doctor output leaked raw token error: %s", raw)
		}

		if googleTokenCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 Google token POST on invalid_grant, got %d", googleTokenCalls.Load())
		}

		if m365TokenCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 M365 token POST on invalid_grant, got %d", m365TokenCalls.Load())
		}

		if googleAPICalls.Load() != 0 || m365APICalls.Load() != 0 {
			t.Fatalf("expected 0 upstream API calls on token failure, got google=%d m365=%d",
				googleAPICalls.Load(), m365APICalls.Load())
		}

		gMap := sc["google"].(map[string]any)
		if gMap["gmail"] != doctorStatusAuthError || gMap["drive"] != doctorStatusAuthError || gMap["calendar"] != doctorStatusAuthError {
			t.Fatalf("expected all Google services auth_error, got %+v", gMap)
		}

		mMap := sc["m365"].(map[string]any)
		if mMap["outlook"] != doctorStatusAuthError || mMap["calendar"] != doctorStatusAuthError {
			t.Fatalf("expected all M365 services auth_error, got %+v", mMap)
		}
	})

	t.Run("zero_granted_services_make_zero_token_requests", func(t *testing.T) {
		var (
			googleTokenCalls atomic.Int32
			m365TokenCalls   atomic.Int32
		)

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			googleTokenCalls.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		}))
		defer googleSrv.Close()

		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m365TokenCalls.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		}))
		defer m365Srv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       aliceTenant,
			Provider:     ProviderGoogle,
			Account:      "alice@example.com",
			Scopes:       []string{"openid", "email"},
			RefreshToken: "tok-1",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       aliceTenant,
			Provider:     ProviderM365,
			Account:      "alice@contoso.com",
			Scopes:       []string{"offline_access", "User.Read"},
			RefreshToken: "tok-2",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		resp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		sc := decodeStructuredResult(t, resp)

		if googleTokenCalls.Load() != 0 || m365TokenCalls.Load() != 0 {
			t.Fatalf("expected 0 token POSTs when no supported services are granted, got google=%d m365=%d",
				googleTokenCalls.Load(), m365TokenCalls.Load())
		}

		gMap := sc["google"].(map[string]any)
		if gMap["gmail"] != doctorStatusMissingScope || gMap["drive"] != doctorStatusMissingScope || gMap["calendar"] != doctorStatusMissingScope {
			t.Fatalf("expected all Google services missing_scope, got %+v", gMap)
		}

		mMap := sc["m365"].(map[string]any)
		if mMap["outlook"] != doctorStatusMissingScope || mMap["calendar"] != doctorStatusMissingScope {
			t.Fatalf("expected all M365 services missing_scope, got %+v", mMap)
		}
	})

	t.Run("slow_token_exchange_bounded_by_probe_deadline", func(t *testing.T) {
		var (
			googleTokenCalls atomic.Int32
			m365TokenCalls   atomic.Int32
		)

		releaseGoogle := make(chan struct{})
		releaseM365 := make(chan struct{})

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)

			googleTokenCalls.Add(1)

			select {
			case <-releaseGoogle:
			case <-r.Context().Done():
			}
		}))
		defer googleSrv.Close()
		defer close(releaseGoogle)

		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)

			m365TokenCalls.Add(1)

			select {
			case <-releaseM365:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-3",
					"refresh_token": "tok-8",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			case <-r.Context().Done():
			}
		}))
		defer m365Srv.Close()
		defer close(releaseM365)

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		m365Lock := srv.tools.providers.credentialLock(aliceTenant, ProviderM365, "alice@contoso.com")
		googleAccount := "alice@example.com"

		for i := 0; srv.tools.providers.credentialLock(aliceTenant, ProviderGoogle, googleAccount) == m365Lock; i++ {
			googleAccount = fmt.Sprintf("alice-%d@example.com", i)
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   aliceTenant,
			Provider: ProviderGoogle,
			Account:  googleAccount,
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
			},
			RefreshToken: "tok-1",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       aliceTenant,
			Provider:     ProviderM365,
			Account:      "alice@contoso.com",
			Scopes:       []string{"offline_access", "User.Read", "Mail.Read"},
			RefreshToken: "tok-2",
		})

		srv.tools.doctorTimeout = 120 * time.Millisecond

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		start := time.Now()
		resp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		elapsed := time.Since(start)

		if elapsed > 1*time.Second {
			t.Fatalf("slow token exchange exceeded bounded doctor deadline: took %v", elapsed)
		}

		sc := decodeStructuredResult(t, resp)

		if googleTokenCalls.Load() != 1 || m365TokenCalls.Load() != 1 {
			t.Fatalf("expected 1 token POST per provider, got google=%d m365=%d",
				googleTokenCalls.Load(), m365TokenCalls.Load())
		}

		gMap := sc["google"].(map[string]any)
		if gMap["gmail"] != doctorStatusUnavailable || gMap["drive"] != doctorStatusUnavailable || gMap["calendar"] != doctorStatusMissingScope {
			t.Fatalf("unexpected google timeout map: %+v", gMap)
		}

		mMap := sc["m365"].(map[string]any)
		if mMap["outlook"] != doctorStatusUnavailable || mMap["calendar"] != doctorStatusMissingScope {
			t.Fatalf("unexpected m365 timeout map: %+v", mMap)
		}
	})

	t.Run("canceled_context_during_slow_token_exchange_returns_promptly", func(t *testing.T) {
		googleStarted := make(chan struct{}, 1)
		m365Started := make(chan struct{}, 1)
		releaseGoogle := make(chan struct{})
		releaseM365 := make(chan struct{})

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)

			select {
			case googleStarted <- struct{}{}:
			default:
			}

			select {
			case <-releaseGoogle:
			case <-r.Context().Done():
			}
		}))
		defer googleSrv.Close()
		defer close(releaseGoogle)

		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)

			select {
			case m365Started <- struct{}{}:
			default:
			}

			select {
			case <-releaseM365:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-3",
					"refresh_token": "tok-9",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			case <-r.Context().Done():
			}
		}))
		defer m365Srv.Close()
		defer close(releaseM365)

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		m365Lock := srv.tools.providers.credentialLock(aliceTenant, ProviderM365, "alice@contoso.com")
		googleAccount := "alice@example.com"

		for i := 0; srv.tools.providers.credentialLock(aliceTenant, ProviderGoogle, googleAccount) == m365Lock; i++ {
			googleAccount = fmt.Sprintf("alice-%d@example.com", i)
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       aliceTenant,
			Provider:     ProviderGoogle,
			Account:      googleAccount,
			Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
			RefreshToken: "tok-1",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       aliceTenant,
			Provider:     ProviderM365,
			Account:      "alice@contoso.com",
			Scopes:       []string{"offline_access", "User.Read", "Mail.Read"},
			RefreshToken: "tok-2",
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		claims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "alice",
			Scopes:  []string{scopeRead},
		}

		doneCh := make(chan mcpToolResult, 1)

		go func() {
			res, _, _ := srv.tools.call(ctx, claims, mcpProfileFull, "workit_connection_status", json.RawMessage(`{"check":true}`))
			doneCh <- res
		}()

		for _, ch := range []chan struct{}{googleStarted, m365Started} {
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for token exchanges to start")
			}
		}

		cancelStart := time.Now()

		cancel()

		select {
		case res := <-doneCh:
			if elapsed := time.Since(cancelStart); elapsed > 500*time.Millisecond {
				t.Fatalf("canceled doctor token exchange took too long to return: %v", elapsed)
			}

			if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, context.Canceled.Error()) {
				t.Fatalf("expected context cancellation error result, got %+v", res)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for canceled doctor token exchange to return")
		}
	})

	t.Run("google_403_classifies_disabled_api_missing_scope_and_rate_limit_without_leaking_text", func(t *testing.T) {
		const (
			upstreamDisabledMarker = "err-off-marker"
			upstreamScopeMarker    = "err-scp-marker"
			upstreamQuotaMarker    = "err-qta-marker"
		)

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-1", "token_type": "Bearer", "expires_in": 3600})
			case "/gmail/v1/users/me/profile", "/users/me/profile":
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{
						"code":    403,
						"message": upstreamDisabledMarker,
						"errors": []map[string]any{
							{"domain": "usageLimits", "reason": "accessNotConfigured", "message": upstreamDisabledMarker},
						},
					},
				})
			case "/drive/v3/files", "/files":
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{
						"code":    403,
						"message": upstreamScopeMarker,
						"errors": []map[string]any{
							{"domain": "global", "reason": "insufficientPermissions", "message": upstreamScopeMarker},
						},
					},
				})
			case "/calendar/v3/users/me/calendarList", "/users/me/calendarList":
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{
						"code":    403,
						"message": upstreamQuotaMarker,
						"errors": []map[string]any{
							{"domain": "usageLimits", "reason": "userRateLimitExceeded", "message": upstreamQuotaMarker},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
			Provider: ProviderGoogle,
			Account:  "alice@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			RefreshToken: "tok-1",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		sess := initializeTestSession(t, srv, tok)

		resp := callMCPTool(t, srv, tok, sess, "workit_connection_status", map[string]any{"check": true})
		raw, _ := json.Marshal(resp.Result)
		sc := decodeStructuredResult(t, resp)
		scJSON, _ := json.Marshal(sc)

		for _, leaked := range []string{upstreamDisabledMarker, upstreamScopeMarker, upstreamQuotaMarker, "accessNotConfigured", "insufficientPermissions"} {
			if strings.Contains(string(raw), leaked) || strings.Contains(string(scJSON), leaked) {
				t.Fatalf("doctor 403 output leaked raw error detail %q: %s", leaked, raw)
			}
		}

		gMap := sc["google"].(map[string]any)
		if gMap["gmail"] != doctorStatusUnavailable {
			t.Fatalf("expected gmail=unavailable for accessNotConfigured, got %+v", gMap)
		}

		if gMap["drive"] != doctorStatusMissingScope {
			t.Fatalf("expected drive=missing_scope for insufficientPermissions, got %+v", gMap)
		}

		if gMap["calendar"] != doctorStatusRateLimited {
			t.Fatalf("expected calendar=rate_limited for userRateLimitExceeded, got %+v", gMap)
		}

		// Also verify SERVICE_DISABLED in google.rpc.ErrorInfo details maps to unavailable
		// even if Errors[].Reason is "forbidden".
		disabledWithDetails := &gapi.Error{
			Code: http.StatusForbidden,
			Errors: []gapi.ErrorItem{
				{Reason: "forbidden", Message: upstreamDisabledMarker},
			},
			Details: []any{
				map[string]any{
					"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
					"reason": "SERVICE_DISABLED",
				},
			},
		}
		if got := classifyDoctorError(disabledWithDetails); got != doctorStatusUnavailable {
			t.Fatalf("classifyDoctorError(SERVICE_DISABLED detail) = %q, want %q", got, doctorStatusUnavailable)
		}
	})

	t.Run("next_guidance_gates_by_caller_scope_and_session_profile", func(t *testing.T) {
		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/organizations/oauth2/v2.0/token":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "acc-2",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
			case "/v1.0/me/messages":
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{}})
			case "/v1.0/me/events":
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer m365Srv.Close()

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-1", "token_type": "Bearer", "expires_in": 3600})
			case "/calendar/v3/users/me/calendarList", "/users/me/calendarList":
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		// 1. workit:read-only unlinked caller must NOT be told to call workit_connect_provider.
		storeUnlinked, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		srvBoth, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         storeUnlinked,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer (both): %v", err)
		}

		t.Cleanup(func() { _ = srvBoth.Close() })

		readOnlyClaims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "bob",
			Scopes:  []string{scopeRead},
		}

		unlinkedRes, rpcCode, callErr := srvBoth.tools.call(
			context.Background(),
			readOnlyClaims,
			mcpProfileFull,
			"workit_connection_status",
			json.RawMessage(`{"check":true}`),
		)
		if callErr != nil || rpcCode != 0 || unlinkedRes.IsError {
			t.Fatalf("unlinked read-only check failed: code=%d err=%v res=%+v", rpcCode, callErr, unlinkedRes)
		}

		unlinkedSC := unlinkedRes.StructuredContent.(map[string]any)
		unlinkedNext, _ := unlinkedSC["next"].(string)

		if strings.Contains(unlinkedNext, "workit_connect_provider") {
			t.Fatalf("read-only unlinked caller must not be told to call workit_connect_provider, got %q", unlinkedNext)
		}

		if !strings.Contains(unlinkedNext, scopeWrite) {
			t.Fatalf("expected workit:write guidance for read-only unlinked caller, got %q", unlinkedNext)
		}

		// 2. M365-only healthy account in ?profile=core must NOT suggest unavailable M365 tools.
		storeM365Only, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		_ = storeM365Only.Put(context.Background(), StoredCredential{
			Tenant:       TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "carol"},
			Provider:     ProviderM365,
			Account:      "carol@contoso.com",
			Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
			RefreshToken: "tok-5",
		})

		srvM365Only, err := NewServer(Config{
			BaseURL:          DefaultResourceURL,
			ResourceURL:      DefaultResourceURL,
			UpstreamIssuer:   DefaultUpstreamIssuer,
			M365ClientID:     "mcp-m365-cid",
			M365TenantID:     "organizations",
			M365AuthBaseURL:  m365Srv.URL,
			M365GraphBaseURL: m365Srv.URL + "/v1.0",
			MasterKey:        testMasterKey(t),
			TokenStore:       storeM365Only,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer (m365 only): %v", err)
		}

		t.Cleanup(func() { _ = srvM365Only.Close() })

		carolClaims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "carol",
			Scopes:  []string{scopeRead, scopeWrite},
		}

		coreM365Res, rpcCode, callErr := srvM365Only.tools.call(
			context.Background(),
			carolClaims,
			mcpProfileCore,
			"workit_connection_status",
			json.RawMessage(`{"check":true}`),
		)
		if callErr != nil || rpcCode != 0 || coreM365Res.IsError {
			t.Fatalf("m365 core check failed: code=%d err=%v res=%+v", rpcCode, callErr, coreM365Res)
		}

		coreM365SC := coreM365Res.StructuredContent.(map[string]any)
		coreM365Next, _ := coreM365SC["next"].(string)

		if !strings.Contains(coreM365Next, "?profile=core") || strings.Contains(coreM365Next, "Try:") {
			t.Fatalf("expected full-profile guidance without M365 Try prompt in core profile, got %q", coreM365Next)
		}

		// Same M365-only account in full profile still suggests reading Microsoft 365 calendar.
		fullM365Res, rpcCode, callErr := srvM365Only.tools.call(
			context.Background(),
			carolClaims,
			mcpProfileFull,
			"workit_connection_status",
			json.RawMessage(`{"check":true}`),
		)
		if callErr != nil || rpcCode != 0 || fullM365Res.IsError {
			t.Fatalf("m365 full check failed: code=%d err=%v res=%+v", rpcCode, callErr, fullM365Res)
		}

		fullM365SC := fullM365Res.StructuredContent.(map[string]any)
		if fullNext, _ := fullM365SC["next"].(string); !strings.Contains(fullNext, "Microsoft 365 calendar") {
			t.Fatalf("expected Microsoft 365 calendar prompt in full profile, got %q", fullNext)
		}

		// 3. Healthy Google account in ?profile=core still suggests Google calendar (workit_read is core).
		_ = storeUnlinked.Put(context.Background(), StoredCredential{
			Tenant:       TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "dave"},
			Provider:     ProviderGoogle,
			Account:      "dave@example.com",
			Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
			RefreshToken: "tok-6",
		})

		daveClaims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "dave",
			Scopes:  []string{scopeRead},
		}

		coreGoogleRes, rpcCode, callErr := srvBoth.tools.call(
			context.Background(),
			daveClaims,
			mcpProfileCore,
			"workit_connection_status",
			json.RawMessage(`{"check":true}`),
		)
		if callErr != nil || rpcCode != 0 || coreGoogleRes.IsError {
			t.Fatalf("google core check failed: code=%d err=%v res=%+v", rpcCode, callErr, coreGoogleRes)
		}

		coreGoogleSC := coreGoogleRes.StructuredContent.(map[string]any)
		if gNext, _ := coreGoogleSC["next"].(string); !strings.Contains(gNext, "calendar tomorrow") {
			t.Fatalf("expected Google calendar prompt in core profile, got %q", gNext)
		}
	})

	t.Run("shared_mutex_m365_rotation_does_not_block_google_doctor", func(t *testing.T) {
		var (
			googleTokenCalls atomic.Int32
			m365TokenCalls   atomic.Int32
			releaseOnce      sync.Once
		)

		m365Started := make(chan struct{}, 1)
		releaseM365 := make(chan struct{})
		releaseGate := func() {
			releaseOnce.Do(func() {
				close(releaseM365)
			})
		}

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				googleTokenCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "acc-10",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
			case "/gmail/v1/users/me/profile", "/users/me/profile":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"emailAddress":  probeEmailMarker,
					"messagesTotal": 1,
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)

			if r.URL.Path != "/organizations/oauth2/v2.0/token" {
				http.NotFound(w, r)
				return
			}

			m365TokenCalls.Add(1)

			select {
			case m365Started <- struct{}{}:
			default:
			}

			select {
			case <-releaseM365:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-11",
					"refresh_token": "tok-11",
					"token_type":    "Bearer",
					"expires_in":    3600,
				})
			case <-r.Context().Done():
			}
		}))
		defer m365Srv.Close()
		defer releaseGate()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			M365ClientID:       "mcp-m365-cid",
			M365TenantID:       "organizations",
			M365AuthBaseURL:    m365Srv.URL,
			M365GraphBaseURL:   m365Srv.URL + "/v1.0",
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		m365Tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		googleTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "bob"}
		m365Account := "alice@contoso.com"
		targetLock := srv.tools.providers.credentialLock(m365Tenant, ProviderM365, m365Account)

		var googleAccount string

		for i := 0; i < 4096; i++ {
			candidate := fmt.Sprintf("bob-%d@example.com", i)
			if srv.tools.providers.credentialLock(googleTenant, ProviderGoogle, candidate) == targetLock {
				googleAccount = candidate
				break
			}
		}

		if googleAccount == "" {
			t.Fatal("failed to find colliding Google account on shared credentialLock stripe")
		}

		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       m365Tenant,
			Provider:     ProviderM365,
			Account:      m365Account,
			Scopes:       []string{"offline_access", "User.Read", "Mail.Read"},
			RefreshToken: "tok-10",
		})
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:       googleTenant,
			Provider:     ProviderGoogle,
			Account:      googleAccount,
			Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
			RefreshToken: "tok-12",
		})

		m365Claims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "alice",
			Scopes:  []string{scopeRead},
		}
		googleClaims := TokenClaims{
			Issuer:  DefaultUpstreamIssuer,
			Subject: "bob",
			Scopes:  []string{scopeRead},
		}

		// 1. Start M365 doctor refresh holding the shared mutex, then cancel caller so detached refresh stays blocked.
		m365Ctx, cancelM365 := context.WithCancel(context.Background())
		m365Done := make(chan mcpToolResult, 1)

		go func() {
			res, _, _ := srv.tools.call(m365Ctx, m365Claims, mcpProfileFull, "workit_connection_status", json.RawMessage(`{"check":true}`))
			m365Done <- res
		}()

		select {
		case <-m365Started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for M365 token refresh to start")
		}

		cancelM365()

		select {
		case res := <-m365Done:
			if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, context.Canceled.Error()) {
				t.Fatalf("expected canceled M365 doctor call, got %+v", res)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for canceled M365 doctor call to return")
		}

		// 2. Case A: Google doctor on the colliding mutex MUST honor short doctorTimeout BEFORE releaseM365 opens.
		srv.tools.doctorTimeout = 120 * time.Millisecond

		type callOutcome struct {
			res     mcpToolResult
			rpcCode int
			err     error
		}

		caseADone := make(chan callOutcome, 1)
		caseAStart := time.Now()

		go func() {
			res, code, callErr := srv.tools.call(
				context.Background(),
				googleClaims,
				mcpProfileFull,
				"workit_connection_status",
				json.RawMessage(`{"check":true}`),
			)
			caseADone <- callOutcome{res: res, rpcCode: code, err: callErr}
		}()

		select {
		case out := <-caseADone:
			if elapsed := time.Since(caseAStart); elapsed > 1*time.Second {
				t.Fatalf("Google doctor deadline case exceeded budget: took %v", elapsed)
			}

			if out.err != nil || out.rpcCode != 0 || out.res.IsError {
				t.Fatalf("Google doctor deadline case returned unexpected error: code=%d err=%v res=%+v", out.rpcCode, out.err, out.res)
			}

			sc := out.res.StructuredContent.(map[string]any)
			gMap, ok := sc["google"].(map[string]string)

			if !ok || gMap["gmail"] != doctorStatusUnavailable || gMap["drive"] != doctorStatusUnavailable || gMap["calendar"] != doctorStatusUnavailable {
				t.Fatalf("expected unavailable google map on lock deadline, got %+v", sc["google"])
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Google doctor blocked on shared M365 mutex past deadline")
		}

		// 3. Case B: Google doctor on the colliding mutex MUST honor caller cancellation after 30ms BEFORE releaseM365 opens.
		srv.tools.doctorTimeout = 5 * time.Second

		cancelCtx, cancelGoogle := context.WithCancel(context.Background())
		defer cancelGoogle()

		caseBDone := make(chan callOutcome, 1)

		go func() {
			res, code, callErr := srv.tools.call(
				cancelCtx,
				googleClaims,
				mcpProfileFull,
				"workit_connection_status",
				json.RawMessage(`{"check":true}`),
			)
			caseBDone <- callOutcome{res: res, rpcCode: code, err: callErr}
		}()

		time.Sleep(30 * time.Millisecond)

		cancelStart := time.Now()

		cancelGoogle()

		select {
		case out := <-caseBDone:
			if elapsed := time.Since(cancelStart); elapsed > 500*time.Millisecond {
				t.Fatalf("Google doctor cancel case took too long: %v", elapsed)
			}

			if !out.res.IsError || len(out.res.Content) == 0 || !strings.Contains(out.res.Content[0].Text, context.Canceled.Error()) {
				t.Fatalf("expected canceled Google doctor result, got %+v", out.res)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Google doctor blocked on shared M365 mutex after caller cancellation")
		}

		if googleTokenCalls.Load() != 0 {
			t.Fatalf("expected 0 Google token POSTs while mutex held, got %d", googleTokenCalls.Load())
		}

		// 4. Release the M365 gate and verify rotated token persistence, clean lock release, and zero stale Google calls.
		releaseGate()

		deadline := time.Now().Add(2 * time.Second)

		for {
			stored, getErr := store.Get(context.Background(), m365Tenant, ProviderM365, m365Account)
			if getErr == nil && stored.RefreshToken == "tok-11" {
				break
			}

			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for rotated M365 refresh token persistence (err=%v token=%q)", getErr, stored.RefreshToken)
			}

			time.Sleep(10 * time.Millisecond)
		}

		if m365TokenCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 M365 token POST, got %d", m365TokenCalls.Load())
		}

		if googleTokenCalls.Load() != 0 {
			t.Fatalf("expired Google doctor waiters must not exchange tokens after lock release, got %d", googleTokenCalls.Load())
		}

		// Follow-up healthy Google doctor check proves the shared mutex was released cleanly.
		srv.tools.doctorTimeout = 2 * time.Second

		healthyRes, rpcCode, callErr := srv.tools.call(
			context.Background(),
			googleClaims,
			mcpProfileFull,
			"workit_connection_status",
			json.RawMessage(`{"check":true}`),
		)
		if callErr != nil || rpcCode != 0 || healthyRes.IsError {
			t.Fatalf("post-rotation Google doctor check failed: code=%d err=%v res=%+v", rpcCode, callErr, healthyRes)
		}

		healthySC := healthyRes.StructuredContent.(map[string]any)
		gMap, ok := healthySC["google"].(map[string]string)

		if !ok || gMap["gmail"] != doctorStatusOK || gMap["drive"] != doctorStatusMissingScope || gMap["calendar"] != doctorStatusMissingScope {
			t.Fatalf("unexpected post-rotation Google doctor map: %+v", healthySC["google"])
		}

		if googleTokenCalls.Load() != 1 {
			t.Fatalf("expected 1 Google token POST on follow-up healthy check, got %d", googleTokenCalls.Load())
		}
	})

	t.Run("google_confirmed_scopes_control_doctor_probes", func(t *testing.T) {
		var (
			tokenCalls atomic.Int32
			gmailCalls atomic.Int32
			driveCalls atomic.Int32
			calCalls   atomic.Int32
		)

		googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				tokenCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "acc-10",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
			case "/gmail/v1/users/me/profile", "/users/me/profile":
				gmailCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"emailAddress": probeEmailMarker})
			case "/drive/v3/files", "/files":
				driveCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]any{}})
			case "/calendar/v3/users/me/calendarList", "/users/me/calendarList":
				calCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer googleSrv.Close()

		store, err := NewMemoryTokenStore(nil)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		// 1. Partial consent: Drive + Slides requested, only openid/email/presentations confirmed.
		partialTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "partial-none"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   partialTenant,
			Provider: ProviderGoogle,
			Account:  "partial-none@example.com",
			Scopes: []string{
				"openid",
				"email",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/presentations",
			},
			ConfirmedScopes: []string{
				"openid",
				"email",
				"https://www.googleapis.com/auth/presentations",
			},
			RefreshToken: "tok-10",
		})

		// 2. Mixed partial consent: Gmail + Drive + Calendar requested, only Gmail confirmed.
		mixedTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "partial-mixed"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   mixedTenant,
			Provider: ProviderGoogle,
			Account:  "partial-mixed@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			ConfirmedScopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
			},
			RefreshToken: "tok-11",
		})

		// 3. Legacy credential: ConfirmedScopes == nil falls back to Scopes.
		legacyTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "legacy-nil"}
		_ = store.Put(context.Background(), StoredCredential{
			Tenant:   legacyTenant,
			Provider: ProviderGoogle,
			Account:  "legacy-nil@example.com",
			Scopes: []string{
				"https://www.googleapis.com/auth/gmail.readonly",
				"https://www.googleapis.com/auth/drive.readonly",
				"https://www.googleapis.com/auth/calendar.readonly",
			},
			RefreshToken: "tok-12",
		})

		srv, err := NewServer(Config{
			BaseURL:            DefaultResourceURL,
			ResourceURL:        DefaultResourceURL,
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "mcp-google-cid",
			GoogleClientSecret: "mcp-google-csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		resetCounters := func() {
			tokenCalls.Store(0)
			gmailCalls.Store(0)
			driveCalls.Store(0)
			calCalls.Store(0)
		}

		// Case 1: None of gmail/drive/calendar confirmed -> 0 token POSTs and 0 API requests.
		tokPartial := mintTestDirectToken(t, priv, "partial-none", DefaultResourceURL, "workit:read workit:write")
		sessPartial := initializeTestSession(t, srv, tokPartial)
		respPartial := callMCPTool(t, srv, tokPartial, sessPartial, "workit_connection_status", map[string]any{"check": true})
		scPartial := decodeStructuredResult(t, respPartial)

		if tokenCalls.Load() != 0 || gmailCalls.Load() != 0 || driveCalls.Load() != 0 || calCalls.Load() != 0 {
			t.Fatalf("partial consent with no doctor services confirmed should make 0 requests, got token=%d gmail=%d drive=%d cal=%d",
				tokenCalls.Load(), gmailCalls.Load(), driveCalls.Load(), calCalls.Load())
		}

		gPartial := scPartial["google"].(map[string]any)
		if gPartial["gmail"] != doctorStatusMissingScope || gPartial["drive"] != doctorStatusMissingScope || gPartial["calendar"] != doctorStatusMissingScope {
			t.Fatalf("unexpected partial-consent google map: %+v", gPartial)
		}

		// Case 2: Mixed partial consent -> 1 token POST and ONLY 1 Gmail probe (0 Drive, 0 Calendar).
		resetCounters()

		tokMixed := mintTestDirectToken(t, priv, "partial-mixed", DefaultResourceURL, "workit:read workit:write")
		sessMixed := initializeTestSession(t, srv, tokMixed)
		respMixed := callMCPTool(t, srv, tokMixed, sessMixed, "workit_connection_status", map[string]any{"check": true})
		scMixed := decodeStructuredResult(t, respMixed)

		if tokenCalls.Load() != 1 || gmailCalls.Load() != 1 || driveCalls.Load() != 0 || calCalls.Load() != 0 {
			t.Fatalf("mixed partial consent should make 1 token POST and 1 Gmail probe, got token=%d gmail=%d drive=%d cal=%d",
				tokenCalls.Load(), gmailCalls.Load(), driveCalls.Load(), calCalls.Load())
		}

		gMixed := scMixed["google"].(map[string]any)
		if gMixed["gmail"] != doctorStatusOK || gMixed["drive"] != doctorStatusMissingScope || gMixed["calendar"] != doctorStatusMissingScope {
			t.Fatalf("unexpected mixed partial-consent google map: %+v", gMixed)
		}

		// Case 3: Legacy credential (ConfirmedScopes == nil) falls back to Scopes and probes all 3 services.
		resetCounters()

		tokLegacy := mintTestDirectToken(t, priv, "legacy-nil", DefaultResourceURL, "workit:read workit:write")
		sessLegacy := initializeTestSession(t, srv, tokLegacy)
		respLegacy := callMCPTool(t, srv, tokLegacy, sessLegacy, "workit_connection_status", map[string]any{"check": true})
		scLegacy := decodeStructuredResult(t, respLegacy)

		if tokenCalls.Load() != 1 || gmailCalls.Load() != 1 || driveCalls.Load() != 1 || calCalls.Load() != 1 {
			t.Fatalf("legacy nil ConfirmedScopes should fall back to Scopes and probe all 3, got token=%d gmail=%d drive=%d cal=%d",
				tokenCalls.Load(), gmailCalls.Load(), driveCalls.Load(), calCalls.Load())
		}

		gLegacy := scLegacy["google"].(map[string]any)
		if gLegacy["gmail"] != doctorStatusOK || gLegacy["drive"] != doctorStatusOK || gLegacy["calendar"] != doctorStatusOK {
			t.Fatalf("unexpected legacy google map: %+v", gLegacy)
		}
	})
}
