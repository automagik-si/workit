package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveGoogleConnectionScopesGmailAndContacts(t *testing.T) {
	readOnly, readWrite := true, false
	for _, tc := range []struct {
		name     string
		readonly *bool
		contacts string
		gmail    string
	}{
		{"write", &readWrite, "contacts", "gmail.modify"},
		{"read-only", &readOnly, "contacts.readonly", "gmail.readonly"},
		{"unspecified", nil, "contacts.readonly", "gmail.readonly"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "https://www.googleapis.com/auth/"
			want := []string{"email", prefix + tc.contacts, prefix + tc.gmail, prefix + "userinfo.email", "openid"}

			got, err := resolveGoogleConnectionScopes([]string{"gmail", "contacts"}, tc.readonly)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("scopes = %v, want %v, err=%v", got, want, err)
			}
		})
	}
}

func TestWorkitConnectProvider_SchemaMatchesDefaultAndReadonlySemantics(t *testing.T) {
	t.Parallel()

	// 1. Runtime distinction:
	//    - omitted services + omitted readonly -> defaults to drive_file (write-capable drive.file scope)
	//    - omitted services + explicit readonly=true -> conflicts with default drive_file
	//    - services=["drive"] + explicit readonly=true -> read-only drive.readonly scope
	defaultScopes, err := resolveGoogleConnectionScopes(nil, nil)
	if err != nil {
		t.Fatalf("resolveGoogleConnectionScopes(nil, nil) unexpected error: %v", err)
	}

	if !slices.Contains(defaultScopes, googleDriveFileScope) {
		t.Fatalf("expected omitted services/readonly to include %q, got %v", googleDriveFileScope, defaultScopes)
	}

	readOnly := true
	if _, conflictErr := resolveGoogleConnectionScopes(nil, &readOnly); !errors.Is(conflictErr, errDriveFileReadonlyConflict) {
		t.Fatalf("resolveGoogleConnectionScopes(nil, true) err = %v, want %v", conflictErr, errDriveFileReadonlyConflict)
	}

	driveReadOnlyScopes, err := resolveGoogleConnectionScopes([]string{"drive"}, &readOnly)
	if err != nil {
		t.Fatalf("resolveGoogleConnectionScopes([drive], true) unexpected error: %v", err)
	}

	if !slices.Contains(driveReadOnlyScopes, "https://www.googleapis.com/auth/drive.readonly") ||
		slices.Contains(driveReadOnlyScopes, googleDriveFileScope) {
		t.Fatalf("unexpected read-only drive scopes: %v", driveReadOnlyScopes)
	}

	// 2. Tool schema descriptions must accurately reflect this runtime distinction.
	reg, err := newToolRegistry(false, testMasterKey(t), time.Now, nil, nil)
	if err != nil {
		t.Fatalf("newToolRegistry: %v", err)
	}

	var connectDef *mcpToolDefinition

	for i := range reg.defs {
		if reg.defs[i].Name == "workit_connect_provider" {
			connectDef = &reg.defs[i]
			break
		}
	}

	if connectDef == nil {
		t.Fatal("workit_connect_provider definition not found")
	}

	props, ok := connectDef.InputSchema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("workit_connect_provider properties = %T, want map[string]any", connectDef.InputSchema["properties"])
	}

	servicesDesc, _ := props["services"].(map[string]any)["description"].(string)
	readonlyDesc, _ := props["readonly"].(map[string]any)["description"].(string)

	const wantReadOnlyExample = `{"provider":"google","services":["drive"],"readonly":true}`

	if strings.Contains(strings.ToLower(readonlyDesc), "defaults to true when omitted") {
		t.Fatalf("readonly description must not claim omitted readonly defaults to true: %q", readonlyDesc)
	}

	for _, wantSubstr := range []string{"drive_file", "drive.file", "omitted", "true", wantReadOnlyExample} {
		if !strings.Contains(readonlyDesc, wantSubstr) {
			t.Errorf("readonly description missing %q: %q", wantSubstr, readonlyDesc)
		}
	}

	for _, wantSubstr := range []string{"drive_file", "drive.file", "readonly=true", wantReadOnlyExample} {
		if !strings.Contains(servicesDesc, wantSubstr) {
			t.Errorf("services description missing %q: %q", wantSubstr, servicesDesc)
		}
	}
}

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

func TestConnectionsTokenBrokerAuthorizationAndIsolation(t *testing.T) {
	t.Parallel()

	const (
		account    = "workspace+primary@example.test"
		second     = "workspace+second@example.test"
		writeScope = "https://www.googleapis.com/auth/gmail.modify"
		readScope  = "https://www.googleapis.com/auth/gmail.readonly"
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "refresh_token" {
			t.Errorf("expected refresh grant, got %v and %v", r.Form, err)
			http.Error(w, "bad grant", http.StatusBadRequest)

			return
		}
		var scope string

		switch r.Form.Get("refresh_token") {
		case "fixture-google-read":
			scope = readScope
		case "fixture-google-write":
			scope = writeScope
		case "fixture-google-failure":
			http.Error(w, "fixture-provider-secret", http.StatusBadGateway)
			return
		default:
			t.Error("unexpected grant reached provider")
			http.Error(w, "bad grant", http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fixture-access", "refresh_token": "fixture-provider-refresh",
			"client_secret": "fixture-provider-secret", "expires_in": 120, "token_type": "Bearer", "scope": scope,
		})
	}))
	defer upstream.Close()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, priv := newTokenBrokerTestServer(t, store, upstream.URL)
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "subject-1"}
	explicit := "/connections/google/" + url.PathEscape("WorkSpace+primary@Example.test") + "/token"
	implicit := "/connections/google/token"
	sign := func(scopes string) string {
		return mintTestDirectToken(t, priv, "subject-1", DefaultResourceURL, scopes)
	}
	write := sign("workit:write")
	read := sign("workit:read")
	ctx := context.Background()

	seed := func(tenant TenantKey, account, scope, refresh string) {
		t.Helper()

		if putErr := store.Put(ctx, StoredCredential{
			Tenant: tenant, Provider: ProviderGoogle, Account: account, Scopes: []string{scope}, RefreshToken: refresh,
		}); putErr != nil {
			t.Fatal(putErr)
		}
	}
	seed(TenantKey{Issuer: "https://other.example.test", Subject: tenant.Subject}, account, readScope, "fixture-other-issuer")
	seed(TenantKey{Issuer: tenant.Issuer, Subject: "other-subject"}, account, readScope, "fixture-other-subject")

	request := func(method, path, bearer string, want int) *httptest.ResponseRecorder {
		t.Helper()

		rec := tokenBrokerRequest(srv, method, path, bearer)
		if rec.Code != want {
			t.Fatalf("%s %s got %d, want %d: %s", method, path, rec.Code, want, rec.Body)
		}

		assertNoStoreUnbuffered(t, path, rec.Header())

		if rec.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("missing no-cache pragma: %v", rec.Header())
		}

		return rec
	}
	request(http.MethodPost, implicit, "", http.StatusUnauthorized)
	request(http.MethodPost, implicit, sign("openid"), http.StatusForbidden)
	request(http.MethodPost, explicit, write, http.StatusNotFound)
	request(http.MethodPost, implicit, write, http.StatusNotFound)
	request(http.MethodGet, implicit, read, http.StatusMethodNotAllowed)
	request(http.MethodPost, "/connections/missing/token", write, http.StatusBadRequest)

	directWithIssuerHint, signErr := signEdDSAJWT(priv, map[string]string{
		"alg": "EdDSA", "typ": "at+jwt", "kid": "test-k1",
	}, map[string]any{
		"iss": tenant.Issuer, "upstream_iss": "https://other.example.test", "sub": tenant.Subject,
		"aud": DefaultResourceURL, "scope": scopeWrite, "exp": time.Now().Add(time.Minute).Unix(),
	})
	if signErr != nil {
		t.Fatal(signErr)
	}

	request(http.MethodPost, explicit, directWithIssuerHint, http.StatusNotFound)

	seed(tenant, "Workspace+Primary@example.test", readScope, "fixture-google-read")

	brokerBearer := issueTestLiveBrokerToken(t, srv, "test-client", tenant, []string{scopeRead, scopeWrite})

	brokerRec := request(http.MethodPost, implicit, brokerBearer, http.StatusForbidden)
	if !strings.Contains(brokerRec.Body.String(), `"insufficient_scope"`) {
		t.Fatalf("expected insufficient_scope for broker token export rejection, got: %s", brokerRec.Body)
	}

	for _, rec := range []*httptest.ResponseRecorder{
		request(http.MethodPost, explicit, read, http.StatusOK),
		request(http.MethodPost, implicit, read, http.StatusOK),
	} {
		var response connectionTokenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}

		if response.Provider != ProviderGoogle || response.Account != account || response.AccessToken != "fixture-access" ||
			response.TokenType != "Bearer" || time.Until(response.ExpiresAt) <= time.Minute ||
			!slices.Equal(response.Scopes, []string{readScope}) {
			t.Fatalf("unexpected response: %+v", response)
		}

		if strings.Contains(rec.Body.String(), "refresh") || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("unexpected credential material in response: %s", rec.Body)
		}
	}

	seed(tenant, second, writeScope, "fixture-google-write")
	rec := request(http.MethodPost, implicit, write, http.StatusConflict)

	var conflict struct {
		Accounts []string `json:"accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &conflict); err != nil || !slices.Equal(conflict.Accounts, []string{account, second}) {
		t.Fatalf("unexpected conflict: %s (%v)", rec.Body, err)
	}

	request(http.MethodPost, "/connections/google/"+second+"/token", read, http.StatusForbidden)
	request(http.MethodPost, "/connections/google/"+second+"/token", write, http.StatusOK)

	// Incremental consent can return a broader grant than the recorded scopes.
	seed(tenant, account, readScope, "fixture-google-write")
	request(http.MethodPost, explicit, read, http.StatusForbidden)
	seed(tenant, account, readScope, "fixture-google-failure")

	badGateway := request(http.MethodPost, explicit, write, http.StatusBadGateway)
	if strings.Contains(badGateway.Body.String(), "fixture-provider-secret") {
		t.Fatal("provider error included credential material")
	}
}

func TestConnectionsM365TokenRotationIsSerializedAndEncrypted(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)

		if err := r.ParseForm(); err != nil {
			t.Error(err)
			http.Error(w, "bad grant", http.StatusBadRequest)

			return
		}

		if r.Form.Get("refresh_token") != fmt.Sprintf("fixture-rotation-%d", n-1) ||
			r.Form.Get("grant_type") != "refresh_token" ||
			r.Form.Get("scope") != "offline_access User.Read Mail.Read Calendars.Read" {
			t.Errorf("request %d has wrong refresh token or scope: %v", n, r.Form)
			http.Error(w, "bad grant", http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("fixture-access-%d", n), "refresh_token": fmt.Sprintf("fixture-rotation-%d", n),
			"expires_in": 120, "token_type": "Bearer", "scope": "User.Read Mail.Read Calendars.Read",
		})
	}))
	defer upstream.Close()

	ctx := context.Background()

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "tokens.db"), testMasterKey(t))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = store.Close() }()
	srv, priv := newTokenBrokerTestServer(t, store, upstream.URL)
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "subject-1"}
	const account = "workspace@example.test"

	updated := time.Now().UTC()
	if putErr := store.Put(ctx, StoredCredential{
		Tenant: tenant, Provider: ProviderM365, Account: "WorkSpace@Example.test", RefreshToken: "fixture-rotation-0", UpdatedAt: updated,
		Scopes: []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
	}); putErr != nil {
		t.Fatal(putErr)
	}
	bearer := mintTestDirectToken(t, priv, tenant.Subject, DefaultResourceURL, "workit:read")
	const implicitRequestCount = 6
	const requestCount = implicitRequestCount + 2
	results := make(chan *httptest.ResponseRecorder, requestCount)

	for i := range requestCount {
		path := "/connections/m365/token"
		if i >= implicitRequestCount {
			path = "/connections/m365/" + account + "/token"
		}

		go func() { results <- tokenBrokerRequest(srv, http.MethodPost, path, bearer) }()
	}
	seen := make(map[string]bool)

	for range requestCount {
		rec := <-results

		var resp connectionTokenResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil ||
			resp.Provider != ProviderM365 || resp.Account != account || resp.AccessToken == "" ||
			strings.Contains(rec.Body.String(), "fixture-rotation-") {
			t.Fatalf("unexpected broker response: %d %s", rec.Code, rec.Body)
		}
		seen[resp.AccessToken] = true
	}

	if len(seen) != requestCount || calls.Load() != requestCount {
		t.Fatalf("expected %d fresh access tokens, got %v after %d refreshes", requestCount, seen, calls.Load())
	}

	cred, err := store.Get(ctx, tenant, ProviderM365, account)
	if err != nil || cred.RefreshToken != fmt.Sprintf("fixture-rotation-%d", requestCount) || !cred.UpdatedAt.Equal(updated) {
		t.Fatalf("rotation not persisted or changed connection timestamp: %+v (%v)", cred, err)
	}

	var ciphertext []byte
	if err := store.DB().QueryRowContext(ctx, "SELECT refresh_token_ct FROM mcp_provider_tokens").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}

	if len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte(cred.RefreshToken)) {
		t.Fatal("rotated token was not stored as ciphertext")
	}
}

func TestConnectionsSQLiteLegacyAccountCase(t *testing.T) {
	t.Parallel()

	for _, encoding := range []string{"UTF-8", "UTF-16le"} {
		t.Run(encoding, func(t *testing.T) {
			t.Parallel()
			checkSQLiteLegacyAccountCase(t, encoding)
		})
	}
}

func checkSQLiteLegacyAccountCase(t *testing.T, encoding string) {
	t.Helper()

	ctx := context.Background()
	dsn := url.URL{
		Scheme:   "file",
		Path:     filepath.Join(t.TempDir(), "tokens.db"),
		RawQuery: url.Values{"_pragma": {"encoding('" + encoding + "')"}}.Encode(),
	}

	store, err := NewSQLiteTokenStore(ctx, dsn.String(), testMasterKey(t))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = store.Close() }()

	var storedEncoding string
	if scanErr := store.DB().QueryRowContext(ctx, "PRAGMA encoding").Scan(&storedEncoding); scanErr != nil || storedEncoding != encoding {
		t.Fatalf("database encoding = %q, want %q (%v)", storedEncoding, encoding, scanErr)
	}

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "subject-1"}
	const legacyAccount = "WorkSp\u00c1ce@Example.test"
	const account = "worksp\u00e1ce@example.test"
	const refresh = "fixture-legacy-refresh"

	ct, err := encryptWithAAD(store.masterKey, credentialAAD(tenant, ProviderM365, legacyAccount), []byte(refresh))
	if err != nil {
		t.Fatal(err)
	}

	if _, insertErr := store.DB().ExecContext(ctx, `INSERT INTO mcp_provider_tokens
		(issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at)
		VALUES (?, ?, ?, ?, '[]', ?, ?)`, tenant.Issuer, tenant.Subject, ProviderM365, legacyAccount,
		ct, time.Now().UTC().Format(time.RFC3339Nano)); insertErr != nil {
		t.Fatal(insertErr)
	}

	cred, err := store.Get(ctx, tenant, ProviderM365, "  WORKSP\u00c1CE@example.test  ")
	if err != nil || cred.Account != account || cred.RefreshToken != refresh {
		t.Fatalf("legacy credential did not resolve: %v", err)
	}

	listed, err := store.List(ctx, tenant)
	if err != nil || len(listed) != 1 || listed[0].Account != account || listed[0].RefreshToken != refresh {
		t.Fatalf("legacy credential did not list: %v", err)
	}

	cred.RefreshToken = "fixture-replacement-refresh"
	if putErr := store.Put(ctx, cred); putErr != nil {
		t.Fatal(putErr)
	}

	listed, err = store.List(ctx, tenant)
	if err != nil || len(listed) != 1 || listed[0].Account != account || listed[0].RefreshToken != cred.RefreshToken {
		t.Fatalf("replacement credential did not supersede legacy account: %v", err)
	}

	var rowCount int
	if scanErr := store.DB().QueryRowContext(ctx, "SELECT count(*) FROM mcp_provider_tokens").Scan(&rowCount); scanErr != nil || rowCount != 1 {
		t.Fatalf("expected exactly one physical row after replacement, got %d (%v)", rowCount, scanErr)
	}

	if delErr := store.Delete(ctx, tenant, ProviderM365, legacyAccount); delErr != nil {
		t.Fatal(delErr)
	}

	if _, getErr := store.Get(ctx, tenant, ProviderM365, account); !errors.Is(getErr, ErrCredentialNotFound) {
		t.Fatalf("expected no credential after deletion, got %v", getErr)
	}

	cred.Account = account + "\x00suffix"
	if putErr := store.Put(ctx, cred); putErr != nil {
		t.Fatal(putErr)
	}

	if _, getErr := store.Get(ctx, tenant, ProviderM365, account); !errors.Is(getErr, ErrCredentialNotFound) {
		t.Fatalf("account prefix matched a distinct stored key: %v", getErr)
	}

	if got, getErr := store.Get(ctx, tenant, ProviderM365, cred.Account); getErr != nil || got.Account != cred.Account {
		t.Fatalf("full account did not match its stored key: %v", getErr)
	}
}

func newTokenBrokerTestServer(t *testing.T, store ProviderTokenStore, upstream string) (*Server, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	srv, err := NewServer(Config{
		MasterKey: testMasterKey(t), TokenStore: store,
		GoogleClientID: "fixture-google-client", GoogleClientSecret: "fixture-google-secret", GoogleTokenURL: upstream,
		M365ClientID: "fixture-m365-client", M365AuthBaseURL: upstream,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub}}),
	})
	if err != nil {
		t.Fatal(err)
	}

	return srv, priv
}

func tokenBrokerRequest(srv *Server, method, path, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	return rec
}

func TestConnectionsToken_BrokerTokenExecutionOnlyIsolation(t *testing.T) {
	t.Parallel()

	const (
		googleAccount = "alice@example.test"
		m365Account   = "alice@contoso.test"
		googleScope   = "https://www.googleapis.com/auth/gmail.readonly"
	)

	var upstreamCalls atomic.Int64

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)

		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")

		if strings.Contains(r.URL.Path, "oauth2/v2.0/token") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "direct-m365-access",
				"refresh_token": "direct-m365-refresh-next",
				"expires_in":    120,
				"token_type":    "Bearer",
				"scope":         "User.Read Mail.Read Calendars.Read",
			})

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "direct-google-access",
			"expires_in":   120,
			"token_type":   "Bearer",
			"scope":        googleScope,
		})
	}))
	defer upstream.Close()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatal(err)
	}

	srv, priv := newTokenBrokerTestServer(t, store, upstream.URL)
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	ctx := context.Background()

	if putErr := store.Put(ctx, StoredCredential{
		Tenant:       tenant,
		Provider:     ProviderGoogle,
		Account:      googleAccount,
		Scopes:       []string{googleScope},
		RefreshToken: "google-rt",
	}); putErr != nil {
		t.Fatal(putErr)
	}

	if putErr := store.Put(ctx, StoredCredential{
		Tenant:       tenant,
		Provider:     ProviderM365,
		Account:      m365Account,
		Scopes:       []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"},
		RefreshToken: "m365-rt",
	}); putErr != nil {
		t.Fatal(putErr)
	}

	brokerToken := issueTestLiveBrokerToken(t, srv, "mcp-host-client", tenant, []string{scopeRead, scopeWrite})

	directToken := mintTestDirectToken(t, priv, tenant.Subject, DefaultResourceURL, "workit:read workit:write")

	// 1. Broker-issued MCP token MUST be rejected with 403 insufficient_scope on all raw token export paths.
	for _, path := range []string{
		"/connections/google/token",
		"/connections/google/" + url.PathEscape(googleAccount) + "/token",
		"/connections/m365/token",
		"/connections/m365/" + url.PathEscape(m365Account) + "/token",
	} {
		rec := tokenBrokerRequest(srv, http.MethodPost, path, brokerToken)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST %s with broker token = %d, want 403 (%s)", path, rec.Code, rec.Body)
		}

		var errResp struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		if decErr := json.Unmarshal(rec.Body.Bytes(), &errResp); decErr != nil {
			t.Fatalf("decode error response for %s: %v", path, decErr)
		}

		if errResp.Error != "insufficient_scope" || !strings.Contains(errResp.ErrorDescription, "direct Automagik ID CLI tokens") {
			t.Fatalf("unexpected error payload for %s: %+v", path, errResp)
		}
	}

	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("expected 0 upstream token refreshes for rejected broker tokens, got %d", got)
	}

	// 2. The exact same broker-issued MCP token still succeeds on GET /connections and POST /mcp.
	listRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", brokerToken)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), googleAccount) || !strings.Contains(listRec.Body.String(), m365Account) {
		t.Fatalf("expected GET /connections to succeed for broker token, got %d: %s", listRec.Code, listRec.Body)
	}

	sessID := initializeTestSession(t, srv, brokerToken)

	toolResp := callMCPTool(t, srv, brokerToken, sessID, "workit_connection_status", map[string]any{})
	if toolResp.Error != nil {
		t.Fatalf("expected POST /mcp workit_connection_status to succeed for broker token, got error: %+v", toolResp.Error)
	}

	toolRaw, _ := json.Marshal(toolResp.Result)
	if !strings.Contains(string(toolRaw), googleAccount) || !strings.Contains(string(toolRaw), m365Account) {
		t.Fatalf("unexpected workit_connection_status output for broker token: %s", toolRaw)
	}

	// 3. Direct id.automagik.si CLI token succeeds on both Google and M365 raw token export.
	for _, tc := range []struct {
		path      string
		wantToken string
	}{
		{"/connections/google/token", "direct-google-access"},
		{"/connections/m365/token", "direct-m365-access"},
	} {
		rec := tokenBrokerRequest(srv, http.MethodPost, tc.path, directToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s with direct token = %d, want 200 (%s)", tc.path, rec.Code, rec.Body)
		}

		var tokResp connectionTokenResponse
		if decErr := json.Unmarshal(rec.Body.Bytes(), &tokResp); decErr != nil {
			t.Fatalf("decode direct token response: %v", decErr)
		}

		if tokResp.AccessToken != tc.wantToken {
			t.Fatalf("POST %s access_token = %q, want %q", tc.path, tokResp.AccessToken, tc.wantToken)
		}
	}
}

func TestResolveGoogleConnectionScopes_AllD1ServiceRows(t *testing.T) {
	t.Parallel()

	const prefix = "https://www.googleapis.com/auth/"

	readOnly := true
	readWrite := false

	withBase := func(extra ...string) []string {
		out := make([]string, 0, 3+len(extra))
		out = append(out, "email", prefix+"userinfo.email", "openid")

		for _, s := range extra {
			out = append(out, prefix+s)
		}

		slices.Sort(out)

		return out
	}

	cases := []struct {
		name     string
		services []string
		readonly *bool
		want     []string
		wantErr  error
	}{
		// slides
		{name: "slides/readonly_false", services: []string{"slides"}, readonly: &readWrite, want: withBase("presentations", "drive")},
		{name: "slides/readonly_nil", services: []string{"slides"}, readonly: nil, want: withBase("presentations.readonly", "drive.readonly")},
		{name: "slides/readonly_true", services: []string{"slides"}, readonly: &readOnly, want: withBase("presentations.readonly", "drive.readonly")},

		// docs
		{name: "docs/readonly_false", services: []string{"docs"}, readonly: &readWrite, want: withBase("documents", "drive")},
		{name: "docs/readonly_nil", services: []string{"docs"}, readonly: nil, want: withBase("documents.readonly", "drive.readonly")},
		{name: "docs/readonly_true", services: []string{"docs"}, readonly: &readOnly, want: withBase("documents.readonly", "drive.readonly")},

		// sheets
		{name: "sheets/readonly_false", services: []string{"sheets"}, readonly: &readWrite, want: withBase("spreadsheets", "drive")},
		{name: "sheets/readonly_nil", services: []string{"sheets"}, readonly: nil, want: withBase("spreadsheets.readonly", "drive.readonly")},
		{name: "sheets/readonly_true", services: []string{"sheets"}, readonly: &readOnly, want: withBase("spreadsheets.readonly", "drive.readonly")},

		// tasks
		{name: "tasks/readonly_false", services: []string{"tasks"}, readonly: &readWrite, want: withBase("tasks")},
		{name: "tasks/readonly_nil", services: []string{"tasks"}, readonly: nil, want: withBase("tasks.readonly")},
		{name: "tasks/readonly_true", services: []string{"tasks"}, readonly: &readOnly, want: withBase("tasks.readonly")},

		// gmail
		{name: "gmail/readonly_false", services: []string{"gmail"}, readonly: &readWrite, want: withBase("gmail.modify")},
		{name: "gmail/readonly_nil", services: []string{"gmail"}, readonly: nil, want: withBase("gmail.readonly")},
		{name: "gmail/readonly_true", services: []string{"gmail"}, readonly: &readOnly, want: withBase("gmail.readonly")},

		// drive
		{name: "drive/readonly_false", services: []string{"drive"}, readonly: &readWrite, want: withBase("drive")},
		{name: "drive/readonly_nil", services: []string{"drive"}, readonly: nil, want: withBase("drive.readonly")},
		{name: "drive/readonly_true", services: []string{"drive"}, readonly: &readOnly, want: withBase("drive.readonly")},

		// drive_file
		{name: "drive_file/readonly_false", services: []string{"drive_file"}, readonly: &readWrite, want: withBase("drive.file")},
		{name: "drive_file/readonly_nil", services: []string{"drive_file"}, readonly: nil, want: withBase("drive.file")},
		{name: "drive_file/readonly_true", services: []string{"drive_file"}, readonly: &readOnly, wantErr: errDriveFileReadonlyConflict},

		// omitted services (nil and empty slice)
		{name: "omitted_nil/readonly_false", services: nil, readonly: &readWrite, want: withBase("drive.file")},
		{name: "omitted_nil/readonly_nil", services: nil, readonly: nil, want: withBase("drive.file")},
		{name: "omitted_nil/readonly_true", services: nil, readonly: &readOnly, wantErr: errDriveFileReadonlyConflict},
		{name: "omitted_empty/readonly_false", services: []string{}, readonly: &readWrite, want: withBase("drive.file")},
		{name: "omitted_empty/readonly_nil", services: []string{}, readonly: nil, want: withBase("drive.file")},
		{name: "omitted_empty/readonly_true", services: []string{}, readonly: &readOnly, wantErr: errDriveFileReadonlyConflict},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := resolveGoogleConnectionScopes(tc.services, tc.readonly)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("resolveGoogleConnectionScopes(%v, %v) err = %v, want %v", tc.services, tc.readonly, err, tc.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("resolveGoogleConnectionScopes(%v, %v) unexpected error: %v", tc.services, tc.readonly, err)
			}

			if !slices.Equal(got, tc.want) {
				t.Fatalf("resolveGoogleConnectionScopes(%v, %v) =\n  %v\nwant:\n  %v", tc.services, tc.readonly, got, tc.want)
			}
		})
	}
}

func makeSyntheticIDToken(t *testing.T, email string) string {
	t.Helper()

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))

	rawPayload, err := json.Marshal(map[string]string{"email": email})
	if err != nil {
		t.Fatalf("marshal synthetic id_token payload: %v", err)
	}

	payload := base64.RawURLEncoding.EncodeToString(rawPayload)

	return hdr + "." + payload + ".sig"
}

func TestConnections_GoogleConfirmedGrantsCallbackFlows(t *testing.T) {
	t.Parallel()

	const (
		prefix             = "https://www.googleapis.com/auth/"
		scopeUserinfoEmail = prefix + "userinfo.email"
		scopePresentations = prefix + "presentations"
		scopePresRO        = prefix + "presentations.readonly"
		scopeDrive         = prefix + "drive"
		scopeDriveRO       = prefix + "drive.readonly"
		scopeGmailModify   = prefix + "gmail.modify"
		scopeSpreadsheets  = prefix + "spreadsheets"
	)

	type tokenReply struct {
		AccessToken  string
		RefreshToken string
		IDToken      string
		Scope        string
		IncludeScope bool
		UserinfoMail string
	}

	stores := []struct {
		name string
		open func(t *testing.T, key []byte) (ProviderTokenStore, func() ProviderTokenStore, func())
	}{
		{
			name: "memory",
			open: func(t *testing.T, key []byte) (ProviderTokenStore, func() ProviderTokenStore, func()) {
				t.Helper()

				st, err := NewMemoryTokenStore(key)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				return st, nil, func() {}
			},
		},
		{
			name: "sqlite",
			open: func(t *testing.T, key []byte) (ProviderTokenStore, func() ProviderTokenStore, func()) {
				t.Helper()

				ctx := context.Background()
				dbPath := filepath.Join(t.TempDir(), "grants.db")

				open := func() *SQLiteTokenStore {
					st, err := NewSQLiteTokenStore(ctx, dbPath, key)
					if err != nil {
						t.Fatalf("NewSQLiteTokenStore: %v", err)
					}

					return st
				}

				current := open()

				return current, func() ProviderTokenStore {
						if err := current.Close(); err != nil {
							t.Fatalf("close sqlite store: %v", err)
						}

						current = open()

						return current
					}, func() {
						_ = current.Close()
					}
			},
		},
	}

	for _, stCase := range stores {
		t.Run(stCase.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			key := testMasterKey(t)
			pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

			store, reopen, cleanup := stCase.open(t, key)
			defer cleanup()

			var (
				replyMu   sync.Mutex
				nextReply tokenReply
			)

			setReply := func(r tokenReply) {
				replyMu.Lock()
				defer replyMu.Unlock()

				nextReply = r
			}

			getReply := func() tokenReply {
				replyMu.Lock()
				defer replyMu.Unlock()

				return nextReply
			}

			googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cur := getReply()

				w.Header().Set("Content-Type", "application/json")

				switch r.URL.Path {
				case "/token":
					if err := r.ParseForm(); err != nil {
						http.Error(w, "bad form", http.StatusBadRequest)
						return
					}

					if r.Form.Get("grant_type") == "refresh_token" {
						// Used by broker token export checks at the end.
						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token": "acc-ref",
							"token_type":   "Bearer",
							"expires_in":   120,
							"scope":        cur.Scope,
						})

						return
					}

					payload := map[string]any{
						"access_token":  cur.AccessToken,
						"refresh_token": cur.RefreshToken,
						"token_type":    "Bearer",
						"expires_in":    3600,
					}
					if cur.IDToken != "" {
						payload["id_token"] = cur.IDToken
					}

					if cur.IncludeScope {
						payload["scope"] = cur.Scope
					}

					_ = json.NewEncoder(w).Encode(payload)
				case "/userinfo":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"email": cur.UserinfoMail,
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer googleSrv.Close()

			m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				switch r.URL.Path {
				case "/organizations/oauth2/v2.0/token":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "m365-acc",
						"refresh_token": "m365-rt",
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "offline_access User.Read Mail.Read Calendars.Read",
					})
				case "/v1.0/me":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"mail": "m365@example.test",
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
				GoogleTokenURL:     googleSrv.URL + "/token",
				GoogleUserinfoURL:  googleSrv.URL + "/userinfo",
				M365ClientID:       "m365-cid",
				M365TenantID:       "organizations",
				M365AuthBaseURL:    m365Srv.URL,
				M365GraphMeURL:     m365Srv.URL + "/v1.0/me",
				MasterKey:          key,
				TokenStore:         store,
				UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
					StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
				}),
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
			tokRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
			tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}

			connectProvider := func(provider Provider, body string, code string) []string {
				t.Helper()

				startReq := httptest.NewRequest(http.MethodPost, "/connections/"+string(provider)+"/start", strings.NewReader(body))
				startReq.Header.Set("Authorization", "Bearer "+tokWrite)
				startRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(startRec, startReq)

				if startRec.Code != http.StatusOK {
					t.Fatalf("POST /connections/%s/start = %d (%s)", provider, startRec.Code, startRec.Body.String())
				}

				var startResp startConnectionResponse
				if decErr := json.Unmarshal(startRec.Body.Bytes(), &startResp); decErr != nil {
					t.Fatalf("decode start response: %v", decErr)
				}

				authParsed, bindCookie := completeBeginFlow(t, srv, startResp.AuthURL)

				cbReq := httptest.NewRequest(
					http.MethodGet,
					"/connections/"+string(provider)+"/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(authParsed.Query().Get("state")),
					nil,
				)
				cbReq.AddCookie(bindCookie)
				cbRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(cbRec, cbReq)

				if cbRec.Code != http.StatusOK {
					t.Fatalf("GET /connections/%s/callback = %d (%s)", provider, cbRec.Code, cbRec.Body.String())
				}

				return startResp.Scopes
			}

			// 1. Full consent via userinfo email path (unsorted + duplicated returned scopes).
			setReply(tokenReply{
				AccessToken:  "acc-1",
				RefreshToken: "rt-1",
				IncludeScope: true,
				Scope: strings.Join([]string{
					scopePresentations,
					"openid",
					scopeDrive,
					"email",
					scopeUserinfoEmail,
					scopeDrive,
				}, "  "),
				UserinfoMail: "full@example.test",
			})
			reqFull := connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":false}`, "code-full")

			credFull, err := store.Get(ctx, tenant, ProviderGoogle, "full@example.test")
			if err != nil {
				t.Fatalf("Get full: %v", err)
			}

			wantFull := []string{"email", scopeDrive, scopePresentations, scopeUserinfoEmail, "openid"}

			if !slices.Equal(credFull.Scopes, reqFull) {
				t.Fatalf("full Scopes = %v, want %v", credFull.Scopes, reqFull)
			}

			if !slices.Equal(credFull.ConfirmedScopes, wantFull) {
				t.Fatalf("full ConfirmedScopes = %v, want %v", credFull.ConfirmedScopes, wantFull)
			}

			// 2. Partial consent via id_token email path (user unchecks drive; only presentations returned).
			setReply(tokenReply{
				AccessToken:  "acc-2",
				RefreshToken: "rt-2",
				IDToken:      makeSyntheticIDToken(t, "partial@example.test"),
				IncludeScope: true,
				Scope:        strings.Join([]string{"openid", "email", scopeUserinfoEmail, scopePresentations}, " "),
			})
			reqPartial := connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":false}`, "code-partial")

			credPartial, err := store.Get(ctx, tenant, ProviderGoogle, "partial@example.test")
			if err != nil {
				t.Fatalf("Get partial: %v", err)
			}

			wantPartial := []string{"email", scopePresentations, scopeUserinfoEmail, "openid"}

			if !slices.Equal(credPartial.Scopes, reqPartial) {
				t.Fatalf("partial Scopes = %v, want %v", credPartial.Scopes, reqPartial)
			}

			if !slices.Equal(credPartial.ConfirmedScopes, wantPartial) {
				t.Fatalf("partial ConfirmedScopes = %v, want %v", credPartial.ConfirmedScopes, wantPartial)
			}

			// 3. Extra incremental scopes + wrong-cased scope:
			//    Google returns gmail.modify and spreadsheets (unrequested) and Presentations (wrong case).
			//    ConfirmedScopes MUST contain ONLY exact requested ∩ returned.
			setReply(tokenReply{
				AccessToken:  "acc-3",
				RefreshToken: "rt-3",
				IncludeScope: true,
				Scope: strings.Join([]string{
					"openid",
					"email",
					scopeUserinfoEmail,
					scopeDrive,
					prefix + "Presentations",
					scopeGmailModify,
					scopeSpreadsheets,
				}, " "),
				UserinfoMail: "incremental@example.test",
			})
			connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":false}`, "code-incr")

			credIncr, err := store.Get(ctx, tenant, ProviderGoogle, "incremental@example.test")
			if err != nil {
				t.Fatalf("Get incremental: %v", err)
			}

			wantIncr := []string{"email", scopeDrive, scopeUserinfoEmail, "openid"}
			if !slices.Equal(credIncr.ConfirmedScopes, wantIncr) {
				t.Fatalf("incremental ConfirmedScopes = %v, want %v", credIncr.ConfirmedScopes, wantIncr)
			}

			// 4a. Absent "scope" field in token response -> callback succeeds AND ConfirmedScopes is nil.
			setReply(tokenReply{
				AccessToken:  "acc-4",
				RefreshToken: "rt-4",
				IncludeScope: false,
				UserinfoMail: "absent@example.test",
			})
			reqAbsent := connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":false}`, "code-absent")

			credAbsent, err := store.Get(ctx, tenant, ProviderGoogle, "absent@example.test")
			if err != nil {
				t.Fatalf("Get absent: %v", err)
			}

			if !slices.Equal(credAbsent.Scopes, reqAbsent) {
				t.Fatalf("absent Scopes = %v, want %v", credAbsent.Scopes, reqAbsent)
			}

			if credAbsent.ConfirmedScopes != nil {
				t.Fatalf("absent ConfirmedScopes = %#v, want nil (never backfill from pending.Scopes)", credAbsent.ConfirmedScopes)
			}

			// 4b. Empty whitespace "scope" field -> callback succeeds AND ConfirmedScopes is nil.
			setReply(tokenReply{
				AccessToken:  "acc-5",
				RefreshToken: "rt-5",
				IncludeScope: true,
				Scope:        "   \t  ",
				UserinfoMail: "empty@example.test",
			})
			connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":false}`, "code-empty")

			credEmpty, err := store.Get(ctx, tenant, ProviderGoogle, "empty@example.test")
			if err != nil {
				t.Fatalf("Get empty: %v", err)
			}

			if credEmpty.ConfirmedScopes != nil {
				t.Fatalf("empty ConfirmedScopes = %#v, want nil", credEmpty.ConfirmedScopes)
			}

			// 4c. Disjoint "scope" field -> callback succeeds AND ConfirmedScopes is nil.
			setReply(tokenReply{
				AccessToken:  "acc-6",
				RefreshToken: "rt-6",
				IncludeScope: true,
				Scope:        scopeGmailModify,
				UserinfoMail: "disjoint@example.test",
			})
			connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":false}`, "code-disjoint")

			credDisjoint, err := store.Get(ctx, tenant, ProviderGoogle, "disjoint@example.test")
			if err != nil {
				t.Fatalf("Get disjoint: %v", err)
			}

			if credDisjoint.ConfirmedScopes != nil {
				t.Fatalf("disjoint ConfirmedScopes = %#v, want nil", credDisjoint.ConfirmedScopes)
			}

			// 5. Reconnect replacement on same account: narrowed scopes replace old grants atomically,
			//    then absent scope clears ConfirmedScopes completely.
			setReply(tokenReply{
				AccessToken:  "acc-7",
				RefreshToken: "rt-7",
				IncludeScope: true,
				Scope:        strings.Join([]string{"openid", "email", scopeUserinfoEmail, scopePresRO}, " "),
				UserinfoMail: "full@example.test",
			})
			connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":true}`, "code-reconn-ro")

			credReconnRO, err := store.Get(ctx, tenant, ProviderGoogle, "full@example.test")
			if err != nil {
				t.Fatalf("Get reconnected RO: %v", err)
			}

			if credReconnRO.RefreshToken != "rt-7" {
				t.Fatalf("reconnected RO RefreshToken = %q, want %q", credReconnRO.RefreshToken, "rt-7")
			}

			wantReconnRO := []string{"email", scopePresRO, scopeUserinfoEmail, "openid"}
			if !slices.Equal(credReconnRO.ConfirmedScopes, wantReconnRO) {
				t.Fatalf("reconnected RO ConfirmedScopes = %v, want %v", credReconnRO.ConfirmedScopes, wantReconnRO)
			}

			if slices.Contains(credReconnRO.ConfirmedScopes, scopePresentations) || slices.Contains(credReconnRO.ConfirmedScopes, scopeDrive) {
				t.Fatalf("old write scopes lingered after reconnect: %v", credReconnRO.ConfirmedScopes)
			}

			// Verify direct read-only token export succeeds while ConfirmedScopes is populated on an RO grant.
			setReply(tokenReply{Scope: scopeDriveRO + " " + scopePresRO})

			directROPopulated := tokenBrokerRequest(srv, http.MethodPost, "/connections/google/"+url.PathEscape("full@example.test")+"/token", tokRead)
			if directROPopulated.Code != http.StatusOK {
				t.Fatalf("direct read-only token export on populated RO grant = %d, want 200 (%s)", directROPopulated.Code, directROPopulated.Body.String())
			}

			// Reconnect again with absent scope -> ConfirmedScopes cleared to nil.
			setReply(tokenReply{
				AccessToken:  "acc-8",
				RefreshToken: "rt-8",
				IncludeScope: false,
				UserinfoMail: "full@example.test",
			})
			connectProvider(ProviderGoogle, `{"services":["slides"],"readonly":true}`, "code-reconn-nil")

			credReconnNil, err := store.Get(ctx, tenant, ProviderGoogle, "full@example.test")
			if err != nil {
				t.Fatalf("Get reconnected nil: %v", err)
			}

			if credReconnNil.RefreshToken != "rt-8" {
				t.Fatalf("reconnected nil RefreshToken = %q, want %q", credReconnNil.RefreshToken, "rt-8")
			}

			if credReconnNil.ConfirmedScopes != nil {
				t.Fatalf("reconnected nil ConfirmedScopes = %#v, want nil", credReconnNil.ConfirmedScopes)
			}

			// 6. M365 unchanged: ConfirmedScopes remains nil even when token response contains scope.
			connectProvider(ProviderM365, `{}`, "m365-code-1")

			credM365, err := store.Get(ctx, tenant, ProviderM365, "m365@example.test")
			if err != nil {
				t.Fatalf("Get m365: %v", err)
			}

			if credM365.ConfirmedScopes != nil {
				t.Fatalf("M365 ConfirmedScopes = %#v, want nil", credM365.ConfirmedScopes)
			}

			// 7. GET /connections JSON contract unchanged (must NOT expose confirmed_scopes).
			listRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", tokRead)
			if listRec.Code != http.StatusOK {
				t.Fatalf("GET /connections = %d (%s)", listRec.Code, listRec.Body.String())
			}

			if strings.Contains(listRec.Body.String(), "confirmed_scopes") {
				t.Fatalf("GET /connections unexpectedly exposed confirmed_scopes: %s", listRec.Body.String())
			}

			// 8. Broker token export & read-only behavior unchanged when ConfirmedScopes is populated.
			setReply(tokenReply{Scope: scopeDriveRO + " " + scopePresRO})

			brokerTok := issueTestLiveBrokerToken(t, srv, "mcp-client", tenant, []string{scopeRead, scopeWrite})

			brokerRec := tokenBrokerRequest(srv, http.MethodPost, "/connections/google/"+url.PathEscape("partial@example.test")+"/token", brokerTok)
			if brokerRec.Code != http.StatusForbidden {
				t.Fatalf("broker token export = %d, want 403 (%s)", brokerRec.Code, brokerRec.Body.String())
			}

			directRO := tokenBrokerRequest(srv, http.MethodPost, "/connections/google/"+url.PathEscape("full@example.test")+"/token", tokRead)
			if directRO.Code != http.StatusOK {
				t.Fatalf("direct read-only token export on RO grant = %d, want 200 (%s)", directRO.Code, directRO.Body.String())
			}

			directROOnWrite := tokenBrokerRequest(srv, http.MethodPost, "/connections/google/"+url.PathEscape("partial@example.test")+"/token", tokRead)
			if directROOnWrite.Code != http.StatusForbidden {
				t.Fatalf("direct read-only token export on write grant = %d, want 403 (%s)", directROOnWrite.Code, directROOnWrite.Body.String())
			}

			// 9. SQLite reopen check: persisted confirmed grants and cleared reconnect survive restart.
			if reopen != nil {
				reopened := reopen()

				gotPartial, err := reopened.Get(ctx, tenant, ProviderGoogle, "partial@example.test")
				if err != nil || !slices.Equal(gotPartial.ConfirmedScopes, wantPartial) {
					t.Fatalf("reopened partial ConfirmedScopes = %#v (err=%v), want %v", gotPartial.ConfirmedScopes, err, wantPartial)
				}

				gotCleared, err := reopened.Get(ctx, tenant, ProviderGoogle, "full@example.test")
				if err != nil || gotCleared.ConfirmedScopes != nil || gotCleared.RefreshToken != "rt-8" {
					t.Fatalf("reopened cleared credential = %+v (err=%v), want nil ConfirmedScopes and RefreshToken %q", gotCleared, err, "rt-8")
				}
			}
		})
	}
}

func TestConnections_CustodyDefaultModeAndExplicitSharedOptIn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	newMockGoogle := func(t *testing.T) *httptest.Server {
		t.Helper()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/token":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-custody-default",
					"refresh_token": "rt-custody-default",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/drive.readonly",
				})
			case "/userinfo":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"email": "alice@example.test",
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		return srv
	}

	modes := []struct {
		name              string
		defaultMode       CustodyMode
		sealedOnly        bool
		enableClient      bool
		enableBrowserVolt bool
		wantDefaultCode   string
		wantSharedAllowed bool
	}{
		{
			name:              "client default non-sealed rejects unspecified and allows explicit shared",
			defaultMode:       CustodyClient,
			sealedOnly:        false,
			enableClient:      true,
			wantDefaultCode:   "custody_mode_conflict",
			wantSharedAllowed: true,
		},
		{
			name:              "vault default non-sealed rejects unspecified and allows explicit shared",
			defaultMode:       CustodyVault,
			sealedOnly:        false,
			enableBrowserVolt: true,
			wantDefaultCode:   "custody_mode_conflict",
			wantSharedAllowed: true,
		},
		{
			name:              "client default sealed-only rejects both unspecified and explicit shared",
			defaultMode:       CustodyClient,
			sealedOnly:        true,
			enableClient:      true,
			wantDefaultCode:   "shared_custody_disabled",
			wantSharedAllowed: false,
		},
		{
			name:              "vault default sealed-only rejects both unspecified and explicit shared",
			defaultMode:       CustodyVault,
			sealedOnly:        true,
			enableBrowserVolt: true,
			wantDefaultCode:   "shared_custody_disabled",
			wantSharedAllowed: false,
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key := testMasterKey(t)
			pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

			_, guestPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(guest): %v", err)
			}

			dbPath := filepath.Join(t.TempDir(), "custody-default.db")

			store, err := NewSQLiteTokenStore(ctx, dbPath, key)
			if err != nil {
				t.Fatalf("NewSQLiteTokenStore: %v", err)
			}

			defer func() { _ = store.Close() }()

			googleSrv := newMockGoogle(t)

			cfg := Config{
				BaseURL:            "https://workit.automagik.si",
				ResourceURL:        "https://workit.automagik.si",
				UpstreamIssuer:     DefaultUpstreamIssuer,
				GoogleClientID:     "g-cid",
				GoogleClientSecret: "g-csec",
				GoogleTokenURL:     googleSrv.URL + "/token",
				GoogleUserinfoURL:  googleSrv.URL + "/userinfo",
				MasterKey:          key,
				TokenStore:         store,
				CustodyPolicy: CustodyPolicy{
					DefaultMode: tc.defaultMode,
					SealedOnly:  tc.sealedOnly,
				},
				EnableClientCustody: tc.enableClient,
				EnableBrowserVault:  tc.enableBrowserVolt,
				GuestSignerKey:      guestPriv,
				GuestSignerID:       []byte("signer-custody-default"),
				UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
					StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
				}),
			}
			if tc.enableBrowserVolt {
				cfg.UpstreamClientID = "workit-mcp"
				cfg.UpstreamClientSecret = "test"
			}

			srv, err := NewServer(cfg)
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			defer func() { _ = srv.Close() }()

			tokWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
			tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}

			postStart := func(body string) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/google/start", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+tokWrite)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)

				return rec
			}

			// 1. Unspecified start MUST fail closed with 403 and write ZERO shared credentials.
			unspecRec := postStart(`{"services":["drive"],"readonly":true}`)
			if unspecRec.Code != http.StatusForbidden {
				t.Fatalf("unspecified POST /connections/google/start status = %d, want 403 (body=%s)", unspecRec.Code, unspecRec.Body.String())
			}

			var errBody map[string]string
			if decErr := json.Unmarshal(unspecRec.Body.Bytes(), &errBody); decErr != nil {
				t.Fatalf("decode error JSON: %v", decErr)
			}

			if errBody["error"] != tc.wantDefaultCode {
				t.Fatalf("unspecified error code = %q, want %q (body=%s)", errBody["error"], tc.wantDefaultCode, unspecRec.Body.String())
			}

			// 2. MCP workit_connect_provider tool without custody_mode MUST also fail closed.
			toolRes, rpcCode, rpcErr := srv.tools.call(
				ctx,
				TokenClaims{Issuer: DefaultUpstreamIssuer, Subject: "alice", Scopes: []string{scopeRead, scopeWrite}},
				mcpProfileFull,
				"workit_connect_provider",
				json.RawMessage(`{"provider":"google","services":["drive"],"readonly":true}`),
			)
			if rpcErr != nil || rpcCode != 0 || !toolRes.IsError {
				t.Fatalf("unspecified workit_connect_provider = (isError=%v, rpcCode=%d, rpcErr=%v), want IsError=true", toolRes.IsError, rpcCode, rpcErr)
			}

			// 3. Unknown custody_mode fails cleanly (400 when !sealedOnly, 403 when sealedOnly).
			bogusRec := postStart(`{"services":["drive"],"readonly":true,"custody_mode":"bogus"}`)

			wantBogusStatus := http.StatusBadRequest
			if tc.sealedOnly {
				wantBogusStatus = http.StatusForbidden
			}

			if bogusRec.Code != wantBogusStatus {
				t.Fatalf("bogus custody_mode status = %d, want %d (body=%s)", bogusRec.Code, wantBogusStatus, bogusRec.Body.String())
			}

			// Verify zero shared credentials exist in SQLite so far.
			credsBefore, err := store.List(ctx, tenant)
			if err != nil {
				t.Fatalf("store.List before explicit shared: %v", err)
			}

			if len(credsBefore) != 0 {
				t.Fatalf("expected 0 shared credentials after rejected starts, got %d", len(credsBefore))
			}

			// 4. Explicit {"custody_mode": "shared"}: succeeds ONLY when !sealedOnly; rejected (403) when sealedOnly.
			sharedRec := postStart(`{"services":["drive"],"readonly":true,"custody_mode":"shared"}`)
			if !tc.wantSharedAllowed {
				if sharedRec.Code != http.StatusForbidden {
					t.Fatalf("explicit shared start under sealedOnly status = %d, want 403 (body=%s)", sharedRec.Code, sharedRec.Body.String())
				}

				var sealedErr map[string]string
				if decErr := json.Unmarshal(sharedRec.Body.Bytes(), &sealedErr); decErr != nil {
					t.Fatalf("decode sealed error JSON: %v", decErr)
				}

				if sealedErr["error"] != "shared_custody_disabled" {
					t.Fatalf("sealed explicit shared error = %q, want shared_custody_disabled", sealedErr["error"])
				}

				credsAfter, listErr := store.List(ctx, tenant)
				if listErr != nil {
					t.Fatalf("store.List after sealed reject: %v", listErr)
				}

				if len(credsAfter) != 0 {
					t.Fatalf("expected 0 shared credentials under sealedOnly, got %d", len(credsAfter))
				}

				return
			}

			if sharedRec.Code != http.StatusOK {
				t.Fatalf("explicit shared POST /connections/google/start status = %d, want 200 (body=%s)", sharedRec.Code, sharedRec.Body.String())
			}

			var startResp startConnectionResponse
			if decErr := json.Unmarshal(sharedRec.Body.Bytes(), &startResp); decErr != nil {
				t.Fatalf("decode start response: %v", decErr)
			}

			authParsed, bindCookie := completeBeginFlow(t, srv, startResp.AuthURL)

			cbReq := httptest.NewRequestWithContext(
				ctx,
				http.MethodGet,
				"/connections/google/callback?code=code-explicit-shared&state="+url.QueryEscape(authParsed.Query().Get("state")),
				nil,
			)
			cbReq.AddCookie(bindCookie)
			cbRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(cbRec, cbReq)

			if cbRec.Code != http.StatusOK {
				t.Fatalf("explicit shared callback status = %d, want 200 (body=%s)", cbRec.Code, cbRec.Body.String())
			}

			stored, err := store.Get(ctx, tenant, ProviderGoogle, "alice@example.test")
			if err != nil {
				t.Fatalf("store.Get after explicit shared callback: %v", err)
			}

			if stored.RefreshToken != "rt-custody-default" {
				t.Fatalf("stored RefreshToken = %q, want %q", stored.RefreshToken, "rt-custody-default")
			}
		})
	}
}
