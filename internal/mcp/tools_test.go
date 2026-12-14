package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
					"headers": []map[string]any{{"name": "Subject", "value": "Q4 Update"}},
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

	// Verify tools/list returns all 21 tools (15 legacy + workit_describe + workit_read + 4 artifact/docx tools)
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

	if len(listResp.Result.Tools) != 21 {
		t.Fatalf("expected 21 tools, got %d", len(listResp.Result.Tools))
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
