package mcp

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServerWithDirectKeys(t *testing.T, readOnly bool, allowedOrigins ...string) (*Server, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "test-google-cid",
		GoogleClientSecret: "test-google-csec",
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		ReadOnly:           readOnly,
		AllowedOrigins:     allowedOrigins,
		HeartbeatInterval:  20 * time.Millisecond,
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

// assertNoStoreUnbuffered checks the headers every dynamic route must send so
// caches never keep a response and buffering proxies flush SSE immediately.
func assertNoStoreUnbuffered(t *testing.T, where string, h http.Header) {
	t.Helper()

	if got := h.Values("Cache-Control"); len(got) != 1 || got[0] != "no-store" {
		t.Fatalf("%s: Cache-Control = %q, want exactly no-store", where, got)
	}

	if got := h.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("%s: X-Accel-Buffering = %q, want no", where, got)
	}
}

// assertFramingDenied checks the anti-clickjacking headers of an approval page.
func assertFramingDenied(t *testing.T, where string, h http.Header) {
	t.Helper()

	if got := h.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("%s: X-Frame-Options = %q, want DENY", where, got)
	}

	if got := h.Get("Content-Security-Policy"); got != "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; "+
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'" {
		t.Fatalf("%s: Content-Security-Policy = %q, want the strict browser policy", where, got)
	}
}

func TestServer_DynamicRoutesAreNoStoreAndUnbuffered(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServerWithDirectKeys(t, false)

	// Every dynamic route sends the headers on any outcome, including the
	// unauthenticated and malformed requests used here.
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodPost, "/mcp"},
		{http.MethodGet, "/mcp"},
		{http.MethodPost, "/oauth/register"},
		{http.MethodGet, "/oauth/authorize"},
		{http.MethodGet, "/oauth/callback"},
		{http.MethodPost, "/oauth/token"},
		{http.MethodGet, "/oauth/jwks"},
		{http.MethodGet, "/connections"},
		{http.MethodPost, "/connections/google/start"},
		{http.MethodGet, "/connections/google/begin"},
		{http.MethodGet, "/connections/google/callback"},
		{http.MethodDelete, "/connections/google/alice@example.com"},
	} {
		req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(""))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		assertNoStoreUnbuffered(t, tc.method+" "+tc.target, rec.Header())
	}
}

func mintTestDirectToken(t *testing.T, priv ed25519.PrivateKey, sub, aud, scopes string) string {
	t.Helper()

	now := time.Now().UTC()

	tok, err := signEdDSAJWT(priv, map[string]string{
		"alg": "EdDSA",
		"typ": "at+jwt",
		"kid": "test-k1",
	}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   sub,
		"aud":   aud,
		"scope": scopes,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}

	return tok
}

func TestServer_HealthzAndOfficialLegalPages(t *testing.T) {
	t.Parallel()

	store, _ := NewMemoryTokenStore(nil)

	srv, err := NewServer(Config{
		BaseURL:      "https://workit.automagik.si",
		MasterKey:    testMasterKey(t),
		TokenStore:   store,
		AppName:      "Workit Cloud",
		SupportEmail: "help@automagik.dev",
		OperatorName: "Automagik",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// /healthz
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("unexpected /healthz: %d %s", rec.Code, rec.Body.String())
	}

	// /
	recRoot := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "/", nil))

	if recRoot.Code != http.StatusOK ||
		!strings.Contains(recRoot.Body.String(), "Workit Cloud") ||
		!strings.Contains(recRoot.Body.String(), "/privacy") ||
		!strings.Contains(recRoot.Body.String(), "/terms") {
		t.Fatalf("unexpected / response: %d %s", recRoot.Code, recRoot.Body.String())
	}

	// /privacy must include Google API Services User Data Policy & Limited Use disclosure
	recPrivacy := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPrivacy, httptest.NewRequest(http.MethodGet, "/privacy", nil))

	if recPrivacy.Code != http.StatusOK ||
		!strings.Contains(recPrivacy.Body.String(), "Google API Services User Data Policy") ||
		!strings.Contains(recPrivacy.Body.String(), "Limited Use") ||
		!strings.Contains(recPrivacy.Body.String(), "help@automagik.dev") {
		t.Fatalf("unexpected /privacy response: %d %s", recPrivacy.Code, recPrivacy.Body.String())
	}

	// /terms
	recTerms := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recTerms, httptest.NewRequest(http.MethodGet, "/terms", nil))

	if recTerms.Code != http.StatusOK || !strings.Contains(recTerms.Body.String(), "Terms of Service") {
		t.Fatalf("unexpected /terms response: %d", recTerms.Code)
	}

	for _, page := range []*httptest.ResponseRecorder{recRoot, recPrivacy, recTerms} {
		assertBrowserPage(t, page, http.StatusOK, false)
		assertBrowserBody(t, page.Body.String(), `class="column doc"`, "Namastex Labs",
			`href="https://automagik.si"`)
	}

	assertBrowserBody(t, recPrivacy.Body.String(), `href="https://automagik.si/privacy/"`)
	assertBrowserBody(t, recTerms.Body.String(), `href="https://automagik.si/terms/"`)
}

func TestServer_MCPAuthOriginAndStreamableHTTPSessionIsolation(t *testing.T) {
	t.Parallel()

	srv, priv := newTestServerWithDirectKeys(t, false, "https://allowed.example")

	tokAlice := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	tokBob := mintTestDirectToken(t, priv, "bob", DefaultResourceURL, "workit:read")
	tokWrongAud := mintTestDirectToken(t, priv, "alice", "https://wrong.example", "workit:read")

	// 1. Missing bearer -> 401 + WWW-Authenticate
	unauthReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)

	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRec.Code)
	}

	assertNoStoreUnbuffered(t, "POST /mcp without bearer", unauthRec.Header())

	wwwAuth := unauthRec.Header().Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, `resource_metadata="https://workit.automagik.si/.well-known/oauth-protected-resource"`) {
		t.Fatalf("unexpected WWW-Authenticate header: %q", wwwAuth)
	}

	// 2. Wrong audience (even with workit scopes), missing aud, typ=JWT, or opaque token -> 401
	idJWTTok, _ := signEdDSAJWT(priv, map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": "test-k1"}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "alice",
		"aud":   DefaultResourceURL,
		"scope": "workit:read workit:write",
		"exp":   time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	missingAudTok, _ := signEdDSAJWT(priv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "test-k1"}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "alice",
		"scope": "workit:read workit:write",
		"exp":   time.Now().UTC().Add(5 * time.Minute).Unix(),
	})

	for _, badTok := range []string{tokWrongAud, idJWTTok, missingAudTok, "opaque-non-jwt-token"} {
		badTokReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		badTokReq.Header.Set("Authorization", "Bearer "+badTok)
		badTokRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badTokRec, badTokReq)

		if badTokRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on invalid bearer token %q, got %d", badTok, badTokRec.Code)
		}
	}

	// 3. Disallowed & spoofed Origins -> 403; Allowed Origin -> 200
	for _, badOrigin := range []string{
		"https://evil.example",
		"https://evil.com@workit.automagik.si",
		"https://workit.automagik.si/evil",
		"https://workit.automagik.si?foo=bar",
		"https://workit.automagik.si#frag",
		"https://allowed.example/path",
		"",
	} {
		badOrigReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		badOrigReq.Header.Set("Authorization", "Bearer "+tokAlice)
		badOrigReq.Header.Set("Origin", badOrigin)
		badOrigRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badOrigRec, badOrigReq)

		if badOrigRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on spoofed/disallowed Origin %q, got %d", badOrigin, badOrigRec.Code)
		}
	}

	// Duplicate Origin headers -> 403
	dupOrigReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	dupOrigReq.Header.Set("Authorization", "Bearer "+tokAlice)
	dupOrigReq.Header.Add("Origin", "https://allowed.example")
	dupOrigReq.Header.Add("Origin", "https://evil.example")
	dupOrigRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dupOrigRec, dupOrigReq)

	if dupOrigRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on duplicate Origin headers, got %d", dupOrigRec.Code)
	}

	// 4. Initialize with allowed Origin returns 200 + Mcp-Session-Id
	initReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	initReq.Header.Set("Authorization", "Bearer "+tokAlice)
	initReq.Header.Set("Origin", "https://allowed.example")
	initRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(initRec, initReq)

	if initRec.Code != http.StatusOK {
		t.Fatalf("expected 200 initialize, got %d (%s)", initRec.Code, initRec.Body.String())
	}

	assertNoStoreUnbuffered(t, "POST /mcp initialize", initRec.Header())

	sessionID := initRec.Header().Get(headerMCPSessionID)
	if sessionID == "" {
		t.Fatalf("expected non-empty Mcp-Session-Id header")
	}

	// 5. Non-initialize missing Mcp-Session-Id -> 400 Bad Request
	missingSessReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	missingSessReq.Header.Set("Authorization", "Bearer "+tokAlice)
	missingSessRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingSessRec, missingSessReq)

	if missingSessRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing Mcp-Session-Id, got %d", missingSessRec.Code)
	}

	// 6. Unknown Mcp-Session-Id -> 404 Not Found
	unknownSessReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	unknownSessReq.Header.Set("Authorization", "Bearer "+tokAlice)
	unknownSessReq.Header.Set(headerMCPSessionID, "nonexistent-session")
	unknownSessRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unknownSessRec, unknownSessReq)

	if unknownSessRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown session, got %d", unknownSessRec.Code)
	}

	// 7. Cross-tenant Mcp-Session-Id (Bob using Alice's session) -> strictly 404 Not Found on POST, GET, DELETE
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		var body *strings.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
		} else {
			body = strings.NewReader("")
		}

		crossReq := httptest.NewRequest(method, "/mcp", body)
		crossReq.Header.Set("Authorization", "Bearer "+tokBob)
		crossReq.Header.Set(headerMCPSessionID, sessionID)
		crossRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(crossRec, crossReq)

		if crossRec.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant %s /mcp expected strictly 404, got %d", method, crossRec.Code)
		}
	}

	// 8. Notification (notifications/initialized, no id) -> 202 Accepted with empty body
	notifReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	notifReq.Header.Set("Authorization", "Bearer "+tokAlice)
	notifReq.Header.Set(headerMCPSessionID, sessionID)
	notifRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(notifRec, notifReq)

	if notifRec.Code != http.StatusAccepted || notifRec.Body.Len() != 0 {
		t.Fatalf("expected 202 empty body for notification, got %d body=%q", notifRec.Code, notifRec.Body.String())
	}

	// 9. Accept: text/event-stream on POST /mcp returns SSE response
	ssePostReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"ping"}`))
	ssePostReq.Header.Set("Authorization", "Bearer "+tokAlice)
	ssePostReq.Header.Set(headerMCPSessionID, sessionID)
	ssePostReq.Header.Set("Accept", "text/event-stream")
	ssePostRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ssePostRec, ssePostReq)

	if ssePostRec.Code != http.StatusOK ||
		!strings.Contains(ssePostRec.Header().Get("Content-Type"), "text/event-stream") ||
		!strings.Contains(ssePostRec.Body.String(), "event: message\ndata: ") {
		t.Fatalf("unexpected SSE POST response: %d ct=%q body=%q",
			ssePostRec.Code, ssePostRec.Header().Get("Content-Type"), ssePostRec.Body.String())
	}

	assertNoStoreUnbuffered(t, "POST /mcp SSE response", ssePostRec.Header())

	// 10. Request body > 1 MiB -> 413 Request Entity Too Large
	oversized := strings.Repeat("a", maxMCPRequestBodySize+64)
	bigReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(oversized))
	bigReq.Header.Set("Authorization", "Bearer "+tokAlice)
	bigReq.Header.Set(headerMCPSessionID, sessionID)
	bigRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bigRec, bigReq)

	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1MiB request, got %d", bigRec.Code)
	}

	// 11. Live GET /mcp SSE stream & DELETE /mcp 204 termination
	liveSrv := httptest.NewServer(srv.Handler())
	defer liveSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, liveSrv.URL+"/mcp", nil)
	getReq.Header.Set("Authorization", "Bearer "+tokAlice)
	getReq.Header.Set(headerMCPSessionID, sessionID)

	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /mcp: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected GET /mcp status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	assertNoStoreUnbuffered(t, "GET /mcp SSE stream", resp.Header)

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')

	if err != nil || !strings.Contains(line, ": connected") {
		t.Fatalf("expected SSE connected comment, got %q (err=%v)", line, err)
	}

	delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, liveSrv.URL+"/mcp", nil)
	delReq.Header.Set("Authorization", "Bearer "+tokAlice)
	delReq.Header.Set(headerMCPSessionID, sessionID)

	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /mcp: %v", err)
	}

	_ = delResp.Body.Close()

	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE /mcp, got %d", delResp.StatusCode)
	}

	// Subsequent use of deleted session returns 404
	afterDelReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"ping"}`))
	afterDelReq.Header.Set("Authorization", "Bearer "+tokAlice)
	afterDelReq.Header.Set(headerMCPSessionID, sessionID)
	afterDelRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(afterDelRec, afterDelReq)

	if afterDelRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE /mcp, got %d", afterDelRec.Code)
	}

	// Sanity check JSON response on tools/list if new session initialized
	var listCheck map[string]any

	_ = json.Unmarshal(initRec.Body.Bytes(), &listCheck)
	if listCheck["result"] == nil {
		t.Fatalf("missing initialize result")
	}
}

func TestServer_MCPInitializeInstructions(t *testing.T) {
	t.Parallel()

	decodeInstructions := func(t *testing.T, srv *Server, token, profile string) string {
		t.Helper()

		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Authorization", "Bearer "+token)

		if profile != "" {
			req.Header.Set(headerMCPProfile, profile)
		}

		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("POST /mcp initialize = %d (%s)", rec.Code, rec.Body.String())
		}

		var resp struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
				Instructions    string `json:"instructions"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode initialize response: %v", err)
		}

		if resp.Result.ProtocolVersion != mcpProtocolVersion {
			t.Fatalf("protocolVersion = %q, want %q", resp.Result.ProtocolVersion, mcpProtocolVersion)
		}

		return resp.Result.Instructions
	}

	newCustomInitServer := func(t *testing.T, readOnly, withGoogle, withM365 bool) (*Server, ed25519.PrivateKey) {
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

		if withGoogle {
			cfg.GoogleClientID = "test-google-cid"
			cfg.GoogleClientSecret = "test-google-csec"
		}

		if withM365 {
			cfg.M365ClientID = "m365-only-cid"
		}

		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		return srv, priv
	}

	t.Run("read-write google enabled", func(t *testing.T) {
		t.Parallel()

		srv, priv := newTestServerWithDirectKeys(t, false)
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

		got := decodeInstructions(t, srv, tok, "")

		want := "Call workit_connection_status first to check linked accounts and available providers. " +
			"If no account is linked, call workit_connect_provider and share the authorization link with the user. " +
			"Use dedicated tools for simple requests, workit_read to batch up to 8 Google Workspace reads, and workit_describe to discover compiled operations. " +
			"For compiled Google Workspace writes, call workit_describe with kind=\"write\", preview with workit_apply (dry_run=true), confirm with the user, and only then execute with workit_apply (dry_run=false). " +
			"Ask the user before sending email, creating calendar events, or uploading files."
		if got != want {
			t.Fatalf("read-write instructions =\n%q\nwant:\n%q", got, want)
		}
	})

	t.Run("read-only google enabled with write scope", func(t *testing.T) {
		t.Parallel()

		srv, priv := newTestServerWithDirectKeys(t, true)
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

		got := decodeInstructions(t, srv, tok, "")
		for _, wantFragment := range []string{
			"workit_connection_status",
			"workit_connect_provider",
			"workit_read",
			"workit_describe",
			"read-only mode",
		} {
			if !strings.Contains(got, wantFragment) {
				t.Errorf("read-only instructions %q missing %q", got, wantFragment)
			}
		}

		if strings.Contains(got, "Ask the user before sending email") {
			t.Errorf("read-only instructions must omit write confirmation sentence: %q", got)
		}
	})

	t.Run("google enabled with read-scoped token omits connect instruction", func(t *testing.T) {
		t.Parallel()

		for _, readOnly := range []bool{false, true} {
			srv, priv := newTestServerWithDirectKeys(t, readOnly)
			tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")

			got := decodeInstructions(t, srv, tok, "")
			for _, wantFragment := range []string{
				"workit_connection_status",
				"workit:write",
				"workit_read",
				"workit_describe",
			} {
				if !strings.Contains(got, wantFragment) {
					t.Errorf("readOnly=%v read-scoped instructions %q missing %q", readOnly, got, wantFragment)
				}
			}

			for _, forbidden := range []string{
				"workit_connect_provider",
				"Ask the user before sending email",
			} {
				if strings.Contains(got, forbidden) {
					t.Errorf("readOnly=%v read-scoped instructions %q must not contain %q", readOnly, got, forbidden)
				}
			}
		}
	})

	t.Run("google core profile omits dedicated tools and write confirmation", func(t *testing.T) {
		t.Parallel()

		srv, priv := newTestServerWithDirectKeys(t, false)
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

		got := decodeInstructions(t, srv, tok, mcpProfileCore)
		if !strings.Contains(got, "workit_read") || !strings.Contains(got, "workit_describe") {
			t.Fatalf("core instructions missing batch/describe guidance: %q", got)
		}

		for _, forbidden := range []string{
			"dedicated tools",
			"Ask the user before sending email",
		} {
			if strings.Contains(got, forbidden) {
				t.Errorf("core profile instructions %q must not contain %q", got, forbidden)
			}
		}
	})

	t.Run("m365-only full profile", func(t *testing.T) {
		t.Parallel()

		srv, priv := newCustomInitServer(t, false, false, true)
		tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
		gotWrite := decodeInstructions(t, srv, tokWrite, "")

		for _, wantFragment := range []string{
			"workit_connection_status",
			"workit_connect_provider",
			"Microsoft 365 Outlook and Calendar",
		} {
			if !strings.Contains(gotWrite, wantFragment) {
				t.Errorf("m365-only full instructions %q missing %q", gotWrite, wantFragment)
			}
		}

		for _, forbidden := range []string{
			"Google Workspace",
			"workit_read",
			"workit_describe",
			"Ask the user before sending email",
		} {
			if strings.Contains(gotWrite, forbidden) {
				t.Errorf("m365-only full instructions %q must not contain %q", gotWrite, forbidden)
			}
		}

		tokRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")

		gotRead := decodeInstructions(t, srv, tokRead, "")
		if strings.Contains(gotRead, "workit_connect_provider") || !strings.Contains(gotRead, "workit:write") {
			t.Errorf("m365-only read-scoped instructions %q should explain workit:write without recommending connect", gotRead)
		}
	})

	t.Run("m365-only core profile does not recommend hidden tools", func(t *testing.T) {
		t.Parallel()

		srv, priv := newCustomInitServer(t, false, false, true)
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

		got := decodeInstructions(t, srv, tok, mcpProfileCore)
		for _, wantFragment := range []string{
			"workit_connection_status",
			"workit_connect_provider",
			"?profile=core",
			"Microsoft 365 tools require the default/full profile",
		} {
			if !strings.Contains(got, wantFragment) {
				t.Errorf("m365-only core instructions %q missing %q", got, wantFragment)
			}
		}

		for _, forbidden := range []string{
			"Outlook",
			"Calendar",
			"Google Workspace",
			"workit_read",
			"workit_describe",
		} {
			if strings.Contains(got, forbidden) {
				t.Errorf("m365-only core instructions %q must not contain %q", got, forbidden)
			}
		}
	})

	t.Run("zero providers configured tells user operator must enable a provider", func(t *testing.T) {
		t.Parallel()

		srv, priv := newCustomInitServer(t, false, false, false)
		tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

		for _, profile := range []string{"", mcpProfileCore} {
			got := decodeInstructions(t, srv, tok, profile)
			for _, wantFragment := range []string{
				"No workspace providers are enabled on this server",
				"server operator",
			} {
				if !strings.Contains(got, wantFragment) {
					t.Errorf("zero-provider profile=%q instructions %q missing %q", profile, got, wantFragment)
				}
			}

			for _, forbidden := range []string{
				"workit_connect_provider",
				"workit_read",
				"workit_describe",
				"Google Workspace",
				"Microsoft 365",
				"Outlook",
				"Calendar",
			} {
				if strings.Contains(got, forbidden) {
					t.Errorf("zero-provider profile=%q instructions %q must not contain %q", profile, got, forbidden)
				}
			}
		}
	})
}
