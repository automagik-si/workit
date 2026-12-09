package mcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func completeBeginFlow(
	t *testing.T,
	srv *Server,
	beginURL string,
) (providerRedirect *url.URL, bindCookie *http.Cookie) {
	t.Helper()

	const expectedSubject = "alice"
	const expectedIssuer = DefaultUpstreamIssuer

	parsedBegin, err := url.Parse(beginURL)
	if err != nil {
		t.Fatalf("parse begin url: %v", err)
	}

	getReq := httptest.NewRequest(http.MethodGet, parsedBegin.RequestURI(), nil)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 HTML confirmation page on GET %s, got %d (%s)", parsedBegin.Path, getRec.Code, getRec.Body.String())
	}

	assertFramingDenied(t, "GET "+parsedBegin.Path+" confirmation page", getRec.Header())
	assertNoStoreUnbuffered(t, "GET "+parsedBegin.Path+" confirmation page", getRec.Header())

	bodyHTML := getRec.Body.String()
	if !strings.Contains(bodyHTML, expectedSubject) || !strings.Contains(bodyHTML, expectedIssuer) {
		t.Fatalf("begin page did not display target tenant identity %q / %q: %s", expectedSubject, expectedIssuer, bodyHTML)
	}

	cookies := getRec.Result().Cookies()
	bindCookie = findCookie(cookies, connBindCookieName)
	csrfCookie := findCookie(cookies, connCSRFCookieName)

	if bindCookie == nil || !bindCookie.HttpOnly || bindCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %+v", connBindCookieName, bindCookie)
	}

	if csrfCookie == nil || !csrfCookie.HttpOnly {
		t.Fatalf("expected HttpOnly %s cookie, got %+v", connCSRFCookieName, csrfCookie)
	}

	form := url.Values{
		"ticket":     {extractHTMLInputValue(t, bodyHTML, "ticket")},
		"csrf_token": {extractHTMLInputValue(t, bodyHTML, "csrf_token")},
		"decision":   {"continue"},
	}

	postReq := httptest.NewRequest(http.MethodPost, parsedBegin.Path, strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(bindCookie)
	postReq.AddCookie(csrfCookie)
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)

	if postRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect to provider on POST %s, got %d (%s)", parsedBegin.Path, postRec.Code, postRec.Body.String())
	}

	redirectURL, err := url.Parse(postRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse provider redirect url: %v", err)
	}

	return redirectURL, bindCookie
}

func TestConnections_GoogleStartTriStateBrowserBindingAndScopeEnforcement(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	var googleTokenCalls int

	googleOAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			googleTokenCalls++

			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("parse google token form: %v", parseErr)
			}

			if r.Form.Get("client_id") != "g-cid" || r.Form.Get("client_secret") != "g-csec" {
				t.Fatalf("unexpected google client creds: %v", r.Form)
			}

			if r.Form.Get("code_verifier") == "" {
				t.Fatalf("missing PKCE code_verifier")
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "google-access-token",
				"refresh_token": "google-refresh-token-alice",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/userinfo":
			if got := r.Header.Get("Authorization"); got != "Bearer google-access-token" {
				t.Fatalf("unexpected userinfo auth: %q", got)
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"email": "alice.workspace@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleOAuthSrv.Close()

	m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/organizations/oauth2/v2.0/token":
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("parse m365 token form: %v", parseErr)
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "m365-access-token",
				"refresh_token": "m365-refresh-token-alice",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/v1.0/me":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mail": "alice.m365@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer m365Srv.Close()

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "g-cid",
		GoogleClientSecret: "g-csec",
		GoogleTokenURL:     googleOAuthSrv.URL + "/token",
		GoogleUserinfoURL:  googleOAuthSrv.URL + "/userinfo",
		M365ClientID:       "m365-cid",
		M365TenantID:       "organizations",
		M365AuthBaseURL:    m365Srv.URL,
		M365GraphMeURL:     m365Srv.URL + "/v1.0/me",
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tokAliceNoScope := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "")
	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	tokAliceWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	tokBobWrite := mintTestDirectToken(t, priv, "bob", DefaultResourceURL, "workit:read workit:write")

	// 0. Scope enforcement on /connections (M3):
	// GET /connections with empty scope -> 403
	noScopeListReq := httptest.NewRequest(http.MethodGet, "/connections", nil)
	noScopeListReq.Header.Set("Authorization", "Bearer "+tokAliceNoScope)
	noScopeListRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noScopeListRec, noScopeListReq)

	if noScopeListRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /connections without scope, got %d", noScopeListRec.Code)
	}

	// POST /connections/google/start with read-only or empty scope -> 403
	for _, tok := range []string{tokAliceNoScope, tokAliceRead} {
		roStartReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{}`))
		roStartReq.Header.Set("Authorization", "Bearer "+tok)
		roStartRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(roStartRec, roStartReq)

		if roStartRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on POST /connections/google/start without workit:write, got %d", roStartRec.Code)
		}

		roDelReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice@example.com", nil)
		roDelReq.Header.Set("Authorization", "Bearer "+tok)
		roDelRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(roDelRec, roDelReq)

		if roDelRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on DELETE /connections without workit:write, got %d", roDelRec.Code)
		}
	}

	// 1. drive_file + omitted readonly -> start returns /connections/google/begin?ticket=...,
	//    GET/POST /begin sets browser-binding cookie and redirects with drive.file + access_type=offline + include_granted_scopes=true
	startReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{"services":["drive_file"]}`))
	startReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, startReq)

	if startRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on drive_file start, got %d (%s)", startRec.Code, startRec.Body.String())
	}

	var startBody struct {
		AuthURL   string   `json:"auth_url"`
		ExpiresAt string   `json:"expires_at"`
		Scopes    []string `json:"scopes"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startBody)

	if !strings.Contains(startBody.AuthURL, "/connections/google/begin?ticket=") {
		t.Fatalf("expected /connections/google/begin ticket URL, got %q", startBody.AuthURL)
	}

	authParsed, bindCookie := completeBeginFlow(t, srv, startBody.AuthURL)

	q := authParsed.Query()
	if q.Get("access_type") != "offline" ||
		q.Get("include_granted_scopes") != "true" ||
		q.Get("code_challenge_method") != "S256" ||
		!strings.Contains(q.Get("scope"), googleDriveFileScope) ||
		strings.Contains(q.Get("scope"), "drive.readonly") {
		t.Fatalf("unexpected google start query params: %v", q)
	}

	// 2. drive_file + readonly: true -> 400 Bad Request
	conflictReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{"services":["drive_file"],"readonly":true}`))
	conflictReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	conflictRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(conflictRec, conflictReq)

	if conflictRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on drive_file + readonly=true, got %d", conflictRec.Code)
	}

	// 3. drive with omitted readonly -> drive.readonly (least-privilege default)
	driveReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{"services":["drive"]}`))
	driveReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	driveRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(driveRec, driveReq)

	if driveRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on drive start, got %d", driveRec.Code)
	}

	var driveBody struct {
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(driveRec.Body.Bytes(), &driveBody)
	driveParsed, _ := completeBeginFlow(t, srv, driveBody.AuthURL)

	if !strings.Contains(driveParsed.Query().Get("scope"), "https://www.googleapis.com/auth/drive.readonly") {
		t.Fatalf("expected drive.readonly when readonly omitted, got %q", driveParsed.Query().Get("scope"))
	}

	// 4a. Callback WITHOUT browser-binding cookie MUST fail with 400 and store ZERO tokens.
	noCookieCB := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=g-code-1&state="+url.QueryEscape(q.Get("state")),
		nil,
	)
	noCookieRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noCookieRec, noCookieCB)

	if noCookieRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on callback missing browser-binding cookie, got %d", noCookieRec.Code)
	}

	// 4b. Callback with MISMATCHED browser-binding cookie MUST fail with 400 and store ZERO tokens.
	badCookieCB := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=g-code-1&state="+url.QueryEscape(q.Get("state")),
		nil,
	)
	badCookieCB.AddCookie(&http.Cookie{Name: connBindCookieName, Value: "wrong-browser-binding-cookie"})
	badCookieRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badCookieRec, badCookieCB)

	if badCookieRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on callback with mismatched browser-binding cookie, got %d", badCookieRec.Code)
	}

	if googleTokenCalls != 0 {
		t.Fatalf("expected 0 token exchanges after missing/mismatched cookie, got %d", googleTokenCalls)
	}

	// 4c. Callback WITH matching browser-binding cookie succeeds and stores encrypted token under Alice's TenantKey.
	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=g-code-1&state="+url.QueryEscape(q.Get("state")),
		nil,
	)
	cbReq.AddCookie(bindCookie)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusOK || googleTokenCalls != 1 {
		t.Fatalf("expected 200 callback, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	// Replay of same callback state even with cookie MUST fail with 400
	replayReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=g-code-1&state="+url.QueryEscape(q.Get("state")),
		nil,
	)
	replayReq.AddCookie(bindCookie)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)

	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replayed callback state, got %d", replayRec.Code)
	}

	// 5. Connect M365 for Alice via full begin + callback flow
	m365StartReq := httptest.NewRequest(http.MethodPost, "/connections/m365/start", strings.NewReader(`{}`))
	m365StartReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	m365StartRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(m365StartRec, m365StartReq)

	if m365StartRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on m365 start, got %d (%s)", m365StartRec.Code, m365StartRec.Body.String())
	}

	var m365StartBody struct {
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(m365StartRec.Body.Bytes(), &m365StartBody)
	m365Parsed, m365BindCookie := completeBeginFlow(t, srv, m365StartBody.AuthURL)

	m365CBReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/m365/callback?code=m-code-1&state="+url.QueryEscape(m365Parsed.Query().Get("state")),
		nil,
	)
	m365CBReq.AddCookie(m365BindCookie)
	m365CBRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(m365CBRec, m365CBReq)

	if m365CBRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on m365 callback, got %d (%s)", m365CBRec.Code, m365CBRec.Body.String())
	}

	// 6. GET /connections works with workit:read and is redacted & tenant-isolated
	listAliceReq := httptest.NewRequest(http.MethodGet, "/connections", nil)
	listAliceReq.Header.Set("Authorization", "Bearer "+tokAliceRead)
	listAliceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listAliceRec, listAliceReq)

	if listAliceRec.Code != http.StatusOK {
		t.Fatalf("GET /connections alice = %d", listAliceRec.Code)
	}

	if strings.Contains(listAliceRec.Body.String(), "google-refresh-token-alice") ||
		strings.Contains(listAliceRec.Body.String(), "m365-refresh-token-alice") {
		t.Fatalf("GET /connections leaked refresh token: %s", listAliceRec.Body.String())
	}

	if !strings.Contains(listAliceRec.Body.String(), "alice.workspace@example.com") ||
		!strings.Contains(listAliceRec.Body.String(), "alice.m365@example.com") {
		t.Fatalf("GET /connections missing connected accounts: %s", listAliceRec.Body.String())
	}

	// Bob (even with workit:write) sees empty connections and cannot delete Alice's connection
	listBobReq := httptest.NewRequest(http.MethodGet, "/connections", nil)
	listBobReq.Header.Set("Authorization", "Bearer "+tokBobWrite)
	listBobRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listBobRec, listBobReq)

	if strings.Contains(listBobRec.Body.String(), "alice") {
		t.Fatalf("Bob saw Alice's connections: %s", listBobRec.Body.String())
	}

	delBobReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice.workspace@example.com", nil)
	delBobReq.Header.Set("Authorization", "Bearer "+tokBobWrite)
	delBobRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delBobRec, delBobReq)

	if delBobRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when Bob tries to delete Alice's connection, got %d", delBobRec.Code)
	}

	// Alice deletes her Google connection -> 204
	delAliceReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice.workspace@example.com", nil)
	delAliceReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	delAliceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delAliceRec, delAliceReq)

	if delAliceRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 when Alice deletes her connection, got %d", delAliceRec.Code)
	}

	if _, getErr := store.Get(context.Background(), TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}, ProviderGoogle, "alice.workspace@example.com"); getErr == nil {
		t.Fatalf("expected Google credential to be deleted")
	}
}

func TestConnections_ExpiredStateRejected(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	clock := now

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")
	store, _ := NewMemoryTokenStore(nil)

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "g-cid",
		GoogleClientSecret: "g-csec",
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		Now:                func() time.Time { return clock },
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			Now:        func() time.Time { return clock },
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

	startReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{}`))
	startReq.Header.Set("Authorization", "Bearer "+tok)
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, startReq)

	var body struct {
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &body)

	parsed, bindCookie := completeBeginFlow(t, srv, body.AuthURL)

	// Advance clock past 10m state TTL.
	clock = now.Add(15 * time.Minute)

	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=c1&state="+url.QueryEscape(parsed.Query().Get("state")),
		nil,
	)
	cbReq.AddCookie(bindCookie)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on expired callback state, got %d", cbRec.Code)
	}
}
