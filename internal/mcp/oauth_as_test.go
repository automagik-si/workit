package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestOAuthAS_MetadataEndpoints(t *testing.T) {
	t.Parallel()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:     "https://workit.automagik.si",
		ResourceURL: "https://workit.automagik.si",
		MasterKey:   testMasterKey(t),
		TokenStore:  store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, rec.Code)
		}

		var body struct {
			Resource               string   `json:"resource"`
			AuthorizationServers   []string `json:"authorization_servers"`
			ScopesSupported        []string `json:"scopes_supported"`
			BearerMethodsSupported []string `json:"bearer_methods_supported"`
		}

		if unmarshalErr := json.Unmarshal(rec.Body.Bytes(), &body); unmarshalErr != nil {
			t.Fatalf("%s decode: %v", path, unmarshalErr)
		}

		if body.Resource != "https://workit.automagik.si" {
			t.Fatalf("%s unexpected resource %q", path, body.Resource)
		}

		if len(body.AuthorizationServers) != 2 ||
			body.AuthorizationServers[0] != "https://workit.automagik.si" ||
			body.AuthorizationServers[1] != DefaultUpstreamIssuer {
			t.Fatalf("%s unexpected authorization_servers %v", path, body.AuthorizationServers)
		}

		if len(body.ScopesSupported) != 2 || body.ScopesSupported[0] != scopeRead || body.ScopesSupported[1] != scopeWrite {
			t.Fatalf("%s unexpected scopes_supported %v", path, body.ScopesSupported)
		}

		if len(body.BearerMethodsSupported) != 1 || body.BearerMethodsSupported[0] != "header" {
			t.Fatalf("%s unexpected bearer_methods_supported %v", path, body.BearerMethodsSupported)
		}
	}

	// RFC 8414 Authorization Server Metadata
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("as metadata status = %d", rec.Code)
	}

	var asMeta map[string]any
	if unmarshalErr := json.Unmarshal(rec.Body.Bytes(), &asMeta); unmarshalErr != nil {
		t.Fatalf("decode as metadata: %v", unmarshalErr)
	}

	if asMeta["issuer"] != "https://workit.automagik.si" ||
		asMeta["authorization_endpoint"] != "https://workit.automagik.si/oauth/authorize" ||
		asMeta["token_endpoint"] != "https://workit.automagik.si/oauth/token" ||
		asMeta["registration_endpoint"] != "https://workit.automagik.si/oauth/register" ||
		asMeta["jwks_uri"] != "https://workit.automagik.si/oauth/jwks" ||
		asMeta["client_id_metadata_document_supported"] != true {
		t.Fatalf("unexpected AS metadata: %+v", asMeta)
	}

	// JWKS endpoint
	jwksReq := httptest.NewRequest(http.MethodGet, "/oauth/jwks", nil)
	jwksRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(jwksRec, jwksReq)

	if jwksRec.Code != http.StatusOK {
		t.Fatalf("jwks status = %d", jwksRec.Code)
	}

	keys, err := parseEdDSAJWKS(jwksRec.Body.Bytes())
	if err != nil || len(keys) != 1 {
		t.Fatalf("expected 1 EdDSA key in JWKS, got len=%d err=%v", len(keys), err)
	}
}

func TestOAuthAS_DCRValidationAndCIMDSSRFGuard(t *testing.T) {
	t.Parallel()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:     "https://workit.automagik.si",
		ResourceURL: "https://workit.automagik.si",
		MasterKey:   testMasterKey(t),
		TokenStore:  store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Valid DCR redirect URIs
	for _, uri := range []string{
		"https://claude.ai/api/mcp/auth_callback",
		"https://sub-1.example.com:8443/callback",
		"https://[2001:db8::1]:8443/callback",
		"https://client.example./cb",
		"https://client.example:000443/cb",
		"http://127.0.0.1:49152/callback",
		"http://127.0.0.1/callback",
		"http://[::1]:8080/callback",
		"http://[::1]/callback",
		"http://localhost:3000/callback",
		"http://localhost/callback",
	} {
		payload, _ := json.Marshal(map[string]any{
			"client_name":   "Test Client",
			"redirect_uris": []string{uri},
		})
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 for valid redirect_uri %q, got %d (%s)", uri, rec.Code, rec.Body.String())
		}

		var registered struct {
			RedirectURIs []string `json:"redirect_uris"`
		}
		if unmarshalErr := json.Unmarshal(rec.Body.Bytes(), &registered); unmarshalErr != nil {
			t.Fatalf("decode DCR response for %q: %v", uri, unmarshalErr)
		}

		if len(registered.RedirectURIs) != 1 || registered.RedirectURIs[0] != uri {
			t.Fatalf("expected verbatim redirect_uri %q, got %v", uri, registered.RedirectURIs)
		}
	}

	// Invalid DCR redirect URIs (including adversarial host payloads)
	for _, badURI := range []string{
		"http://evil.example/callback",
		"http://10.0.0.5:8080/callback",
		"https://client.example/cb#fragment",
		"javascript:alert(1)",
		`https://evil.example"onclick="alert(1)/cb`,
		`https://evil.example<script>/cb`,
		`https://evil.example>foo/cb`,
		"https://evil.example foo/cb",
		"https://evil.example\tfoo/cb",
		"https://evil.example\r\nfoo/cb",
		"https://evil.example\x00/cb",
		"https://evil.example\x7f/cb",
		"https://evil.example%22/cb",
		"https://evil.example%20foo/cb",
		"https://ex%61mple.com/cb",
		"https://evil.example%0d%0a/cb",
		"https://user@evil.example/cb",
		"https://evil.example:/cb",
		"https://evil.example:0/cb",
		"https://evil.example:70000/cb",
		"https://./cb",
		"https://client.example../cb",
		"https://client.example:00000/cb",
		"https://client.example:000065536/cb",
		"https://-bad.example/cb",
		"https://bad-.example/cb",
		"https://bad..example/cb",
		"https://999.999.999.999/cb",
		"https://2130706433/cb",
		"https://[127.0.0.1]/cb",
		"https://[::1%25eth0]/cb",
		"https://[evil\"host]/cb",
		"http://localhost\"x/cb",
	} {
		payload, _ := json.Marshal(map[string]any{
			"redirect_uris": []string{badURI},
		})
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid redirect_uri %q, got %d", badURI, rec.Code)
		}
	}

	// SSRF guard IP checks (including expanded NAT64/6to4/Teredo/benchmark/reserved ranges)
	for _, blocked := range []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"169.254.169.254",
		"fe80::1",
		"100.64.0.1",
		"0.0.0.0",
		"0.1.2.3",
		"192.0.0.1",
		"198.18.0.1",
		"198.19.255.254",
		"240.0.0.1",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"2001::1",
		"2002:7f00:1::1",
	} {
		ip := netip.MustParseAddr(blocked)
		if !isDisallowedIP(ip) {
			t.Fatalf("expected IP %s to be blocked by SSRF guard", blocked)
		}
	}

	if isDisallowedIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatalf("public IP should not be blocked")
	}

	// Reject CIMD pointing to loopback or metadata IP even before dialing
	for _, ssrfClientID := range []string{
		"https://127.0.0.1/client.json",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1/client.json",
	} {
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {ssrfClientID},
			"redirect_uri":          {"https://app.example/cb"},
			"code_challenge":        {"abc"},
			"code_challenge_method": {"S256"},
			"state":                 {"s1"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 SSRF rejection for %q, got %d", ssrfClientID, rec.Code)
		}
	}
}

func TestOAuthAS_EndToEndBrokerFlowAndRFC0032Rotation(t *testing.T) {
	t.Parallel()

	upstreamPub, upstreamPriv, upstreamJWK := generateTestEdDSAKey(t, "up-k1")

	var lastUpstreamAuthQuery url.Values
	var upstreamTokenCalls int

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwksDocument{Keys: []jwkEntry{upstreamJWK}})
		case "/oauth2/token":
			upstreamTokenCalls++
			user, pass, ok := r.BasicAuth()

			if !ok || user != "workit-mcp" || pass != "workit-mcp-secret" {
				t.Fatalf("unexpected upstream basic auth: %q / %q (ok=%v)", user, pass, ok)
			}

			if err := r.ParseForm(); err != nil {
				t.Fatalf("parse upstream token form: %v", err)
			}

			if !verifyPKCES256(r.Form.Get("code_verifier"), lastUpstreamAuthQuery.Get("code_challenge")) {
				t.Fatalf("upstream PKCE verification failed")
			}

			now := time.Now().UTC()
			idTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{
				"alg": "EdDSA",
				"typ": "JWT",
				"kid": "up-k1",
			}, map[string]any{
				"iss": "https://id.automagik.si/api/auth",
				"sub": "tenant-alice",
				"aud": "workit-mcp",
				"iat": now.Unix(),
				"exp": now.Add(5 * time.Minute).Unix(),
			})

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "up-at",
				"id_token":     idTok,
				"token_type":   "Bearer",
				"expires_in":   300,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(context.Background(), filepath.Join(t.TempDir(), "full_flow.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

	cimdClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != "https://external.example/oauth-client.json" {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}

			doc, _ := json.Marshal(cimdDocument{
				ClientID:     "https://external.example/oauth-client.json",
				ClientName:   "External CIMD MCP Client",
				RedirectURIs: []string{"http://127.0.0.1:49152/cb"},
			})

			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(doc)),
			}, nil
		}),
	}

	srv, err := NewServer(Config{
		BaseURL:              "https://workit.automagik.si",
		ResourceURL:          "https://workit.automagik.si",
		UpstreamIssuer:       DefaultUpstreamIssuer,
		UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
		UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
		UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
		UpstreamClientID:     "workit-mcp",
		UpstreamClientSecret: "workit-mcp-secret",
		MasterKey:            masterKey,
		TokenStore:           store,
		CIMDClient:           cimdClient,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// Step 1: GET /oauth/authorize renders HTML consent interstitial (never redirects directly upstream!)
	clientVerifier, clientChallenge, _ := newPKCEPair()
	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {"https://external.example/oauth-client.json"},
		"redirect_uri":          {"http://127.0.0.1:49152/cb"},
		"code_challenge":        {clientChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"client-state-xyz"},
		"scope":                 {"workit:read workit:write"},
	}

	approveConsent := func() *httptest.ResponseRecorder {
		getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
		getRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(getRec, getReq)

		if getRec.Code != http.StatusOK {
			t.Fatalf("expected 200 HTML consent page on GET /oauth/authorize, got %d (%s)", getRec.Code, getRec.Body.String())
		}

		assertFramingDenied(t, "GET /oauth/authorize consent page", getRec.Header())
		assertNoStoreUnbuffered(t, "GET /oauth/authorize consent page", getRec.Header())

		assertBrowserPage(t, getRec, http.StatusOK, true)
		bodyHTML := getRec.Body.String()
		assertBrowserBody(t, bodyHTML, "Read workspace data", "Read and make changes")
		if !strings.Contains(bodyHTML, "External CIMD MCP Client") ||
			!strings.Contains(bodyHTML, "127.0.0.1:49152") ||
			!strings.Contains(bodyHTML, "workit:read") ||
			!strings.Contains(bodyHTML, "workit:write") {
			t.Fatalf("consent page missing client/redirect/scopes details: %s", bodyHTML)
		}

		csrfCookie := findCookie(getRec.Result().Cookies(), oauthCSRFCookieName)
		if csrfCookie == nil || !csrfCookie.HttpOnly || csrfCookie.SameSite != http.SameSiteLaxMode || !csrfCookie.Secure {
			t.Fatalf("expected HttpOnly SameSite=Lax Secure CSRF cookie, got %+v", csrfCookie)
		}

		consentToken := extractHTMLInputValue(t, bodyHTML, "consent_token")
		csrfToken := extractHTMLInputValue(t, bodyHTML, "csrf_token")

		// POST without CSRF cookie MUST fail with 403 Forbidden.
		noCookieForm := url.Values{
			"consent_token": {consentToken},
			"csrf_token":    {csrfToken},
			"decision":      {"approve"},
		}
		noCookieReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(noCookieForm.Encode()))
		noCookieReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		noCookieRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(noCookieRec, noCookieReq)

		if noCookieRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on POST /oauth/authorize without CSRF cookie, got %d", noCookieRec.Code)
		}

		// POST with matching CSRF cookie and decision=approve redirects upstream.
		postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(noCookieForm.Encode()))
		postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		postReq.AddCookie(csrfCookie)
		postRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(postRec, postReq)

		return postRec
	}

	// Verify decision=deny redirects to client redirect_uri with error=access_denied
	denyGetReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
	denyGetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(denyGetRec, denyGetReq)

	denyCSRFCookie := findCookie(denyGetRec.Result().Cookies(), oauthCSRFCookieName)
	denyForm := url.Values{
		"consent_token": {extractHTMLInputValue(t, denyGetRec.Body.String(), "consent_token")},
		"csrf_token":    {extractHTMLInputValue(t, denyGetRec.Body.String(), "csrf_token")},
		"decision":      {"deny"},
	}
	denyPostReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(denyForm.Encode()))
	denyPostReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denyPostReq.AddCookie(denyCSRFCookie)
	denyPostRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(denyPostRec, denyPostReq)

	if denyPostRec.Code != http.StatusFound || !strings.Contains(denyPostRec.Header().Get("Location"), "error=access_denied") {
		t.Fatalf("expected 302 access_denied redirect on deny, got %d %q", denyPostRec.Code, denyPostRec.Header().Get("Location"))
	}

	authRec := approveConsent()

	if authRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect upstream after consent approval, got %d (%s)", authRec.Code, authRec.Body.String())
	}

	upRedirect, err := url.Parse(authRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse upstream location: %v", err)
	}

	lastUpstreamAuthQuery = upRedirect.Query()
	if lastUpstreamAuthQuery.Get("client_id") != "workit-mcp" ||
		lastUpstreamAuthQuery.Get("code_challenge_method") != "S256" ||
		lastUpstreamAuthQuery.Get("resource") != "https://workit.automagik.si" {
		t.Fatalf("unexpected upstream authorize query: %v", lastUpstreamAuthQuery)
	}

	// Step 2a: Callback rejects missing/wrong RFC 9207 iss
	badIssCB := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-code&state="+url.QueryEscape(lastUpstreamAuthQuery.Get("state"))+"&iss=https://evil.example",
		nil,
	)
	badIssRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badIssRec, badIssCB)

	if badIssRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong RFC 9207 iss, got %d", badIssRec.Code)
	}

	// Re-start authorize+consent since state nonce was consumed on callback attempt.
	authRec2 := approveConsent()
	upRedirect2, _ := url.Parse(authRec2.Header().Get("Location"))
	lastUpstreamAuthQuery = upRedirect2.Query()
	stateParam := lastUpstreamAuthQuery.Get("state")

	// Step 2b: Valid callback with RFC 9207 iss
	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-code-1&state="+url.QueryEscape(stateParam)+"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 to client redirect_uri, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	// Replaying the same upstream callback state must fail.
	cbReplayReq := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-code-1&state="+url.QueryEscape(stateParam)+"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	)
	cbReplayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbReplayRec, cbReplayReq)

	if cbReplayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replayed callback state, got %d", cbReplayRec.Code)
	}

	clientRedirect, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse client redirect: %v", err)
	}

	downstreamCode := clientRedirect.Query().Get("code")
	if downstreamCode == "" || clientRedirect.Query().Get("state") != "client-state-xyz" {
		t.Fatalf("unexpected client redirect query: %v", clientRedirect.Query())
	}

	// Step 3: Exchange downstream code for 300s EdDSA at+jwt + rotating refresh token
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"https://external.example/oauth-client.json"},
		"code":          {downstreamCode},
		"redirect_uri":  {"http://127.0.0.1:49152/cb"},
		"code_verifier": {clientVerifier},
	}

	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tokRec, tokReq)

	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/token, got %d (%s)", tokRec.Code, tokRec.Body.String())
	}

	var tokBody struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}

	if unmarshalErr := json.Unmarshal(tokRec.Body.Bytes(), &tokBody); unmarshalErr != nil {
		t.Fatalf("decode token response: %v", unmarshalErr)
	}

	if tokBody.ExpiresIn != 300 || tokBody.TokenType != "Bearer" || tokBody.RefreshToken == "" {
		t.Fatalf("unexpected token response: %+v", tokBody)
	}

	// Broker token validates and shares exact same TenantKey as direct id.automagik.si token.
	claims, err := srv.validator.ValidateBearer(context.Background(), tokBody.AccessToken)
	if err != nil {
		t.Fatalf("validate broker access token: %v", err)
	}

	if claims.TenantKey() != (TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-alice"}) {
		t.Fatalf("unexpected broker tenant key: %+v", claims.TenantKey())
	}

	// Broker token works on /mcp initialize
	initPayload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(initPayload))
	mcpReq.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mcpRec, mcpReq)

	if mcpRec.Code != http.StatusOK {
		t.Fatalf("expected /mcp initialize 200 with broker token, got %d (%s)", mcpRec.Code, mcpRec.Body.String())
	}

	// Step 4: RFC 0032 Refresh Rotation & Reuse Revocation
	rt1 := tokBody.RefreshToken
	rotForm1 := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"https://external.example/oauth-client.json"},
		"refresh_token": {rt1},
	}

	rotReq1 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rotForm1.Encode()))
	rotReq1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotRec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rotRec1, rotReq1)

	if rotRec1.Code != http.StatusOK {
		t.Fatalf("expected 200 on first refresh rotation, got %d", rotRec1.Code)
	}

	var rotBody1 struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rotRec1.Body.Bytes(), &rotBody1)
	rt2 := rotBody1.RefreshToken

	if rt2 == "" || rt2 == rt1 {
		t.Fatalf("expected new rotated refresh token")
	}

	// Reusing already-rotated rt1 MUST fail AND revoke the family!
	reuseReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rotForm1.Encode()))
	reuseReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reuseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reuseRec, reuseReq)

	if reuseRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on refresh token reuse, got %d", reuseRec.Code)
	}

	// Even rt2 must now be revoked because the family was compromised!
	rotForm2 := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"https://external.example/oauth-client.json"},
		"refresh_token": {rt2},
	}

	revokedReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rotForm2.Encode()))
	revokedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revokedRec, revokedReq)

	if revokedRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on revoked family refresh token rt2, got %d", revokedRec.Code)
	}

	// Sanity check unused upstreamPub / upstreamTokenCalls
	if len(upstreamPub) != ed25519.PublicKeySize || upstreamTokenCalls != 1 {
		t.Fatalf("unexpected upstream calls=%d", upstreamTokenCalls)
	}
}

// Sanity check that sha256 is exercised in helper test if needed.
func TestPKCES256Helper(t *testing.T) {
	t.Parallel()

	v, c, err := newPKCEPair()
	if err != nil {
		t.Fatalf("newPKCEPair: %v", err)
	}

	sum := sha256.Sum256([]byte(v))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != c {
		t.Fatalf("challenge mismatch")
	}

	if !verifyPKCES256(v, c) {
		t.Fatalf("expected verifyPKCES256 true")
	}
}

func TestOAuthAS_ExchangeUpstreamCodePublicClientAccurateContentLength(t *testing.T) {
	t.Parallel()

	upstreamPub, upstreamPriv, upstreamJWK := generateTestEdDSAKey(t, "up-pub-k1")

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwksDocument{Keys: []jwkEntry{upstreamJWK}})
		case "/oauth2/token":
			bodyBytes, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				t.Fatalf("read upstream token body: %v", readErr)
			}

			if r.ContentLength != int64(len(bodyBytes)) {
				t.Fatalf("ContentLength mismatch: header=%d actual=%d", r.ContentLength, len(bodyBytes))
			}

			vals, parseErr := url.ParseQuery(string(bodyBytes))
			if parseErr != nil {
				t.Fatalf("parse form body: %v", parseErr)
			}

			if vals.Get("client_id") != "workit-public" {
				t.Fatalf("expected client_id=workit-public in form body, got %q", vals.Get("client_id"))
			}

			now := time.Now().UTC()
			idTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{
				"alg": "EdDSA",
				"typ": "JWT",
				"kid": "up-pub-k1",
			}, map[string]any{
				"iss": DefaultUpstreamIssuer,
				"sub": "user-pub",
				"aud": "workit-public",
				"iat": now.Unix(),
				"exp": now.Add(5 * time.Minute).Unix(),
			})

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "up-at",
				"id_token":     idTok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	as, err := newOAuthAS(oauthASConfig{
		BaseURL:          "https://workit.automagik.si",
		ResourceURL:      "https://workit.automagik.si",
		UpstreamIssuer:   DefaultUpstreamIssuer,
		UpstreamTokenURL: upstreamSrv.URL + "/oauth2/token",
		UpstreamClientID: "workit-public",
		MasterKey:        testMasterKey(t),
		StateStore:       newMemoryOAuthStateStore(),
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"up-pub-k1": upstreamPub},
		}),
	})
	if err != nil {
		t.Fatalf("newOAuthAS: %v", err)
	}

	sub, err := as.exchangeUpstreamCode(context.Background(), "auth-code-1", "verifier-1")
	if err != nil {
		t.Fatalf("exchangeUpstreamCode: %v", err)
	}

	if sub != "user-pub" {
		t.Fatalf("expected sub=user-pub, got %q", sub)
	}
}

func TestOAuthAS_DeterministicSubkeysRestartContinuity(t *testing.T) {
	t.Parallel()

	masterKey := testMasterKey(t)
	store, _ := NewMemoryTokenStore(masterKey)

	srv1, err := NewServer(Config{
		BaseURL:     "https://workit.automagik.si",
		ResourceURL: "https://workit.automagik.si",
		MasterKey:   masterKey,
		TokenStore:  store,
	})
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}

	srv2, err := NewServer(Config{
		BaseURL:     "https://workit.automagik.si",
		ResourceURL: "https://workit.automagik.si",
		MasterKey:   masterKey,
		TokenStore:  store,
	})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}

	jwks1 := httptest.NewRecorder()
	srv1.Handler().ServeHTTP(jwks1, httptest.NewRequest(http.MethodGet, "/oauth/jwks", nil))

	jwks2 := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(jwks2, httptest.NewRequest(http.MethodGet, "/oauth/jwks", nil))

	if jwks1.Body.String() != jwks2.Body.String() {
		t.Fatalf("expected deterministic JWKS across restarts: %s != %s", jwks1.Body.String(), jwks2.Body.String())
	}

	famID := mustCanonicalTestFamilyID(t, 1)

	now := time.Now().UTC()
	if createErr := store.createOAuthRefreshToken(context.Background(), famID, "rt-restart-1", refreshTokenRecord{
		ClientID:       "mcp-c1",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(time.Hour),
	}, now); createErr != nil {
		t.Fatalf("createOAuthRefreshToken: %v", createErr)
	}

	tok, err := srv1.oauthAS.signAccessToken("mcp-c1", "alice", DefaultUpstreamIssuer, famID, []string{scopeRead})
	if err != nil {
		t.Fatalf("signAccessToken: %v", err)
	}

	claims, err := srv2.validator.ValidateBearer(context.Background(), tok)
	if err != nil {
		t.Fatalf("expected srv2 to validate token signed by srv1 after restart: %v", err)
	}

	if claims.TenantKey() != (TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}) {
		t.Fatalf("unexpected tenant key after restart: %+v", claims.TenantKey())
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}

	return nil
}

func extractHTMLInputValue(t *testing.T, body, name string) string {
	t.Helper()

	needle := `name="` + name + `" value="`
	idx := strings.Index(body, needle)

	if idx < 0 {
		t.Fatalf("input %q not found in HTML: %s", name, body)
	}

	rest := body[idx+len(needle):]
	end := strings.Index(rest, `"`)

	if end < 0 {
		t.Fatalf("unterminated input %q in HTML", name)
	}

	return rest[:end]
}

func TestMatchesRegisteredRedirectURI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		registered []string
		candidate  string
		want       bool
	}{
		{
			name:       "localhost dynamic port match",
			registered: []string{"http://localhost:11111/callback"},
			candidate:  "http://localhost:22222/callback",
			want:       true,
		},
		{
			name:       "localhost min and max canonical ports",
			registered: []string{"http://localhost:11111/callback"},
			candidate:  "http://localhost:65535/callback",
			want:       true,
		},
		{
			name:       "localhost registered without port matches ephemeral port",
			registered: []string{"http://localhost/callback"},
			candidate:  "http://localhost:54321/callback",
			want:       true,
		},
		{
			name:       "ipv4 loopback without port matches ephemeral port",
			registered: []string{"http://127.0.0.1/callback"},
			candidate:  "http://127.0.0.1:49152/callback",
			want:       true,
		},
		{
			name:       "ipv4 loopback with port matches without port",
			registered: []string{"http://127.0.0.1:49152/callback"},
			candidate:  "http://127.0.0.1/callback",
			want:       true,
		},
		{
			name:       "ipv6 loopback dynamic port match",
			registered: []string{"http://[::1]:1111/cb"},
			candidate:  "http://[::1]:2222/cb",
			want:       true,
		},
		{
			name:       "ipv6 loopback without port matches with port",
			registered: []string{"http://[::1]/cb"},
			candidate:  "http://[::1]:2222/cb",
			want:       true,
		},
		{
			name:       "loopback preserves exact query match",
			registered: []string{"http://localhost:1111/cb?mode=mcp&v=1"},
			candidate:  "http://localhost:2222/cb?mode=mcp&v=1",
			want:       true,
		},
		{
			name:       "reject cross-host localhost vs 127.0.0.1",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://127.0.0.1:1111/callback",
			want:       false,
		},
		{
			name:       "reject cross-host 127.0.0.1 vs localhost",
			registered: []string{"http://127.0.0.1:1111/callback"},
			candidate:  "http://localhost:2222/callback",
			want:       false,
		},
		{
			name:       "reject cross-host ipv6 vs ipv4",
			registered: []string{"http://[::1]:1111/callback"},
			candidate:  "http://127.0.0.1:2222/callback",
			want:       false,
		},
		{
			name:       "reject path mismatch other",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:2222/other",
			want:       false,
		},
		{
			name:       "reject path mismatch suffix",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:2222/callback/extra",
			want:       false,
		},
		{
			name:       "reject escaped path mismatch",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:2222/%63allback",
			want:       false,
		},
		{
			name:       "reject empty path vs slash path",
			registered: []string{"http://localhost:1111"},
			candidate:  "http://localhost:2222/",
			want:       false,
		},
		{
			name:       "reject query added",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:2222/callback?a=1",
			want:       false,
		},
		{
			name:       "reject query mismatch",
			registered: []string{"http://localhost:1111/callback?a=1"},
			candidate:  "http://localhost:2222/callback?a=2",
			want:       false,
		},
		{
			name:       "reject trailing empty question mark mismatch",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:2222/callback?",
			want:       false,
		},
		{
			name:       "reject port zero",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:0/callback",
			want:       false,
		},
		{
			name:       "reject port 65536",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:65536/callback",
			want:       false,
		},
		{
			name:       "reject non-canonical leading-zero port",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:08080/callback",
			want:       false,
		},
		{
			name:       "exact match preserved for registered leading-zero port",
			registered: []string{"http://localhost:08080/callback"},
			candidate:  "http://localhost:08080/callback",
			want:       true,
		},
		{
			name:       "reject dynamic canonical port change from registered leading-zero port",
			registered: []string{"http://localhost:08080/callback"},
			candidate:  "http://localhost:9090/callback",
			want:       false,
		},
		{
			name:       "reject dynamic leading-zero port change from registered leading-zero port",
			registered: []string{"http://localhost:08080/callback"},
			candidate:  "http://localhost:09090/callback",
			want:       false,
		},
		{
			name:       "reject canonical equivalent of registered leading-zero port",
			registered: []string{"http://localhost:08080/callback"},
			candidate:  "http://localhost:8080/callback",
			want:       false,
		},
		{
			name:       "reject trailing colon empty port",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:/callback",
			want:       false,
		},
		{
			name:       "reject userinfo on loopback",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://user@localhost:2222/callback",
			want:       false,
		},
		{
			name:       "reject fragment on loopback",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "http://localhost:2222/callback#frag",
			want:       false,
		},
		{
			name:       "https exact match allowed",
			registered: []string{"https://app.example:8443/callback"},
			candidate:  "https://app.example:8443/callback",
			want:       true,
		},
		{
			name:       "reject https port variation on public host",
			registered: []string{"https://app.example:8443/callback"},
			candidate:  "https://app.example:9443/callback",
			want:       false,
		},
		{
			name:       "reject https adding default port",
			registered: []string{"https://app.example/callback"},
			candidate:  "https://app.example:443/callback",
			want:       false,
		},
		{
			name:       "reject https port variation even on localhost",
			registered: []string{"https://localhost:8443/callback"},
			candidate:  "https://localhost:9443/callback",
			want:       false,
		},
		{
			name:       "reject https port variation even on 127.0.0.1",
			registered: []string{"https://127.0.0.1:8443/callback"},
			candidate:  "https://127.0.0.1:9443/callback",
			want:       false,
		},
		{
			name:       "reject scheme downgrade from https to http",
			registered: []string{"https://localhost:1111/callback"},
			candidate:  "http://localhost:1111/callback",
			want:       false,
		},
		{
			name:       "reject scheme upgrade from http to https",
			registered: []string{"http://localhost:1111/callback"},
			candidate:  "https://localhost:1111/callback",
			want:       false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := matchesRegisteredRedirectURI(tc.registered, tc.candidate)
			if got != tc.want {
				t.Fatalf("matchesRegisteredRedirectURI(%v, %q) = %v, want %v", tc.registered, tc.candidate, got, tc.want)
			}
		})
	}
}

func newTestUpstreamIDP(t *testing.T, subject string) (*httptest.Server, func(url.Values)) {
	t.Helper()

	_, upstreamPriv, upstreamJWK := generateTestEdDSAKey(t, "up-k1")

	var (
		mu            sync.Mutex
		lastAuthQuery url.Values
	)

	setAuthQuery := func(q url.Values) {
		mu.Lock()
		lastAuthQuery = q

		mu.Unlock()
	}

	getAuthQuery := func() url.Values {
		mu.Lock()
		defer mu.Unlock()

		return lastAuthQuery
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwksDocument{Keys: []jwkEntry{upstreamJWK}})
		case "/oauth2/token":
			if err := r.ParseForm(); err != nil {
				t.Fatalf("parse upstream token form: %v", err)
			}

			authQuery := getAuthQuery()
			if authQuery != nil && !verifyPKCES256(r.Form.Get("code_verifier"), authQuery.Get("code_challenge")) {
				t.Fatalf("upstream PKCE verification failed")
			}

			now := time.Now().UTC()
			idTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{
				"alg": "EdDSA",
				"typ": "JWT",
				"kid": "up-k1",
			}, map[string]any{
				"iss": DefaultUpstreamIssuer,
				"sub": subject,
				"aud": "workit-mcp",
				"iat": now.Unix(),
				"exp": now.Add(5 * time.Minute).Unix(),
			})

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "up-at",
				"id_token":     idTok,
				"token_type":   "Bearer",
				"expires_in":   300,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	return srv, setAuthQuery
}

func registerTestDCRClient(t *testing.T, srv *Server, redirectURIs []string, authMethod string) (clientID, clientSecret string) {
	t.Helper()

	payload, err := json.Marshal(map[string]any{
		"client_name":                "Loopback Test Client",
		"redirect_uris":              redirectURIs,
		"token_endpoint_auth_method": authMethod,
	})
	if err != nil {
		t.Fatalf("marshal DCR payload: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 from /oauth/register, got %d (%s)", rec.Code, rec.Body.String())
	}

	var resp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal DCR response: %v", err)
	}

	if resp.ClientID == "" {
		t.Fatalf("empty client_id in DCR response")
	}

	return resp.ClientID, resp.ClientSecret
}

func approveTestConsent(t *testing.T, srv *Server, authQuery url.Values) url.Values {
	t.Helper()

	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 HTML consent page, got %d (%s)", getRec.Code, getRec.Body.String())
	}

	csrfCookie := findCookie(getRec.Result().Cookies(), oauthCSRFCookieName)
	if csrfCookie == nil {
		t.Fatalf("missing CSRF cookie on GET /oauth/authorize")
	}

	bodyHTML := getRec.Body.String()
	form := url.Values{
		"consent_token": {extractHTMLInputValue(t, bodyHTML, "consent_token")},
		"csrf_token":    {extractHTMLInputValue(t, bodyHTML, "csrf_token")},
		"decision":      {"approve"},
	}

	postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(csrfCookie)
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)

	if postRec.Code != http.StatusFound {
		t.Fatalf("expected 302 after consent approval, got %d (%s)", postRec.Code, postRec.Body.String())
	}

	upRedirect, err := url.Parse(postRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse upstream redirect: %v", err)
	}

	return upRedirect.Query()
}

func TestOAuthAS_DynamicLoopbackPortAndExactTokenBinding(t *testing.T) {
	t.Parallel()

	upstreamSrv, setAuthQuery := newTestUpstreamIDP(t, "tenant-loopback")
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(context.Background(), filepath.Join(t.TempDir(), "loopback.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Config{
		BaseURL:              "https://workit.automagik.si",
		ResourceURL:          "https://workit.automagik.si",
		UpstreamIssuer:       DefaultUpstreamIssuer,
		UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
		UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
		UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
		UpstreamClientID:     "workit-mcp",
		UpstreamClientSecret: "workit-mcp-secret",
		MasterKey:            masterKey,
		TokenStore:           store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	clientID, _ := registerTestDCRClient(t, srv, []string{"http://localhost:11111/callback"}, "none")

	// Reject cross-host and path mismatch at /oauth/authorize.
	for _, badRedirect := range []string{
		"http://127.0.0.1:22222/callback",
		"http://localhost:22222/other",
		"http://localhost:22222/callback/extra",
		"http://localhost:22222/callback?extra=1",
		"http://localhost:0/callback",
		"http://localhost:65536/callback",
		"https://localhost:22222/callback",
	} {
		_, challenge, _ := newPKCEPair()
		badQuery := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {badRedirect},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"state":                 {"s-bad"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+badQuery.Encode(), nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_redirect_uri") {
			t.Fatalf("expected 400 invalid_redirect_uri for %q, got %d (%s)", badRedirect, rec.Code, rec.Body.String())
		}
	}

	// Reject HTTPS port variations at /oauth/authorize.
	httpsClientID, _ := registerTestDCRClient(t, srv, []string{"https://app.example:8443/callback"}, "none")
	_, httpsChallenge, _ := newPKCEPair()
	httpsBadQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {httpsClientID},
		"redirect_uri":          {"https://app.example:9443/callback"},
		"code_challenge":        {httpsChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s-https"},
	}
	httpsReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+httpsBadQuery.Encode(), nil)
	httpsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(httpsRec, httpsReq)

	if httpsRec.Code != http.StatusBadRequest || !strings.Contains(httpsRec.Body.String(), "invalid_redirect_uri") {
		t.Fatalf("expected 400 invalid_redirect_uri for https port change, got %d (%s)", httpsRec.Code, httpsRec.Body.String())
	}

	// Helper to run authorize+consent+callback on ephemeral port 22222.
	issueCodeForPort22222 := func() (verifier, code string) {
		v, c, _ := newPKCEPair()
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {"http://localhost:22222/callback"},
			"code_challenge":        {c},
			"code_challenge_method": {"S256"},
			"state":                 {"state-port-22222"},
			"scope":                 {"workit:read"},
		}
		upQuery := approveTestConsent(t, srv, q)
		setAuthQuery(upQuery)

		cbReq := httptest.NewRequest(
			http.MethodGet,
			"/oauth/callback?code=up-code&state="+url.QueryEscape(upQuery.Get("state"))+
				"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
			nil,
		)
		cbRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cbRec, cbReq)

		if cbRec.Code != http.StatusFound {
			t.Fatalf("expected 302 on callback, got %d (%s)", cbRec.Code, cbRec.Body.String())
		}

		clientRedirect, parseErr := url.Parse(cbRec.Header().Get("Location"))
		if parseErr != nil {
			t.Fatalf("parse client redirect: %v", parseErr)
		}

		if clientRedirect.Host != "localhost:22222" || clientRedirect.Path != "/callback" {
			t.Fatalf("unexpected callback redirect target: %s", clientRedirect.String())
		}

		return v, clientRedirect.Query().Get("code")
	}

	// RFC 6749 §4.1.3: /oauth/token MUST reject registered port 11111 when authorize used port 22222!
	verifier1, code1 := issueCodeForPort22222()
	mismatchForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code1},
		"redirect_uri":  {"http://localhost:11111/callback"},
		"code_verifier": {verifier1},
	}
	mismatchReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(mismatchForm.Encode()))
	mismatchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mismatchRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mismatchRec, mismatchReq)

	if mismatchRec.Code != http.StatusBadRequest || !strings.Contains(mismatchRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("expected 400 invalid_grant on token redirect_uri port mismatch, got %d (%s)", mismatchRec.Code, mismatchRec.Body.String())
	}

	// Exact port 22222 at /oauth/token MUST succeed!
	verifier2, code2 := issueCodeForPort22222()
	matchForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code2},
		"redirect_uri":  {"http://localhost:22222/callback"},
		"code_verifier": {verifier2},
	}
	matchReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(matchForm.Encode()))
	matchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	matchRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(matchRec, matchReq)

	if matchRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/token with exact port 22222, got %d (%s)", matchRec.Code, matchRec.Body.String())
	}
}

func TestOAuthAS_ExactMatchCompatibilityForLeadingZeroPort(t *testing.T) {
	t.Parallel()

	upstreamSrv, _ := newTestUpstreamIDP(t, "tenant-exact-compat")
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(context.Background(), filepath.Join(t.TempDir(), "exact_compat.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Config{
		BaseURL:              "https://workit.automagik.si",
		ResourceURL:          "https://workit.automagik.si",
		UpstreamIssuer:       DefaultUpstreamIssuer,
		UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
		UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
		UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
		UpstreamClientID:     "workit-mcp",
		UpstreamClientSecret: "workit-mcp-secret",
		MasterKey:            masterKey,
		TokenStore:           store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// POST /oauth/register with leading-zero port returns 201.
	clientID, _ := registerTestDCRClient(t, srv, []string{"http://localhost:08080/callback"}, "none")

	// GET /oauth/authorize with identical redirect_uri returns 200 (consent page).
	_, challenge, _ := newPKCEPair()
	exactQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:08080/callback"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s-exact-08080"},
	}

	exactReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+exactQuery.Encode(), nil)
	exactRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(exactRec, exactReq)

	if exactRec.Code != http.StatusOK {
		t.Fatalf("expected 200 consent page for exact registered redirect_uri, got %d (%s)", exactRec.Code, exactRec.Body.String())
	}

	_ = extractHTMLInputValue(t, exactRec.Body.String(), "consent_token")
	_ = extractHTMLInputValue(t, exactRec.Body.String(), "csrf_token")

	// GET /oauth/authorize with any different port MUST still return 400 invalid_redirect_uri.
	for _, differentPortURI := range []string{
		"http://localhost:9090/callback",
		"http://localhost:09090/callback",
		"http://localhost:8080/callback",
	} {
		_, diffChallenge, _ := newPKCEPair()
		diffQuery := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {differentPortURI},
			"code_challenge":        {diffChallenge},
			"code_challenge_method": {"S256"},
			"state":                 {"s-diff-port"},
		}

		diffReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+diffQuery.Encode(), nil)
		diffRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(diffRec, diffReq)

		if diffRec.Code != http.StatusBadRequest || !strings.Contains(diffRec.Body.String(), "invalid_redirect_uri") {
			t.Fatalf("expected 400 invalid_redirect_uri for %q, got %d (%s)", differentPortURI, diffRec.Code, diffRec.Body.String())
		}
	}
}

func TestOAuthAS_SQLiteScaleToZeroRestartPersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mcp_tokens.db")
	masterKey := testMasterKey(t)
	upstreamSrv, setAuthQuery := newTestUpstreamIDP(t, "tenant-persistent")

	bootServer := func() (*Server, *SQLiteTokenStore) {
		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		srv, err := NewServer(Config{
			BaseURL:              "https://workit.automagik.si",
			ResourceURL:          "https://workit.automagik.si",
			UpstreamIssuer:       DefaultUpstreamIssuer,
			UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
			UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
			UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
			UpstreamClientID:     "workit-mcp",
			UpstreamClientSecret: "workit-mcp-secret",
			MasterKey:            masterKey,
			TokenStore:           store,
		})
		if err != nil {
			_ = store.Close()

			t.Fatalf("NewServer: %v", err)
		}

		return srv, store
	}

	// Server 1: Register DCR client with client_secret_post and loopback redirect URI, then shut down.
	srv1, store1 := bootServer()

	clientID, clientSecret := registerTestDCRClient(
		t,
		srv1,
		[]string{"http://localhost:11111/callback"},
		"client_secret_post",
	)
	if err := store1.Close(); err != nil {
		t.Fatalf("close store1: %v", err)
	}

	// Server 2: Fresh instance boots on same SQLite DB; authorize on DIFFERENT loopback port 22222,
	// approve consent, and complete callback (consuming upstream nonce and persisting downstream auth code).
	srv2, store2 := bootServer()
	clientVerifier, clientChallenge, _ := newPKCEPair()
	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:22222/callback"},
		"code_challenge":        {clientChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {"persist-state-1"},
		"scope":                 {"workit:read workit:write"},
	}

	upQuery := approveTestConsent(t, srv2, authQuery)
	setAuthQuery(upQuery)
	consumedState := upQuery.Get("state")

	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-code-persist&state="+url.QueryEscape(consumedState)+
			"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	)
	cbRec := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("Server 2 callback expected 302, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	clientRedirect, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse client redirect: %v", err)
	}

	downstreamCode := clientRedirect.Query().Get("code")
	if downstreamCode == "" {
		t.Fatalf("expected downstream code from Server 2 callback")
	}

	if err := store2.Close(); err != nil {
		t.Fatalf("close store2: %v", err)
	}

	// Server 3: Fresh instance boots on same SQLite DB.
	// (a) Replaying already-consumed upstream state nonce MUST fail.
	// (b) Exchanging downstreamCode MUST succeed ONCE and second replay MUST fail with invalid_grant.
	srv3, store3 := bootServer()

	replayCBReq := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-code-persist&state="+url.QueryEscape(consumedState)+
			"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	)
	replayCBRec := httptest.NewRecorder()
	srv3.Handler().ServeHTTP(replayCBRec, replayCBReq)

	if replayCBRec.Code != http.StatusBadRequest {
		t.Fatalf("Server 3 expected 400 on replayed upstream state nonce, got %d (%s)", replayCBRec.Code, replayCBRec.Body.String())
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code":          {downstreamCode},
		"redirect_uri":  {"http://localhost:22222/callback"},
		"code_verifier": {clientVerifier},
	}

	tokReq1 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec1 := httptest.NewRecorder()
	srv3.Handler().ServeHTTP(tokRec1, tokReq1)

	if tokRec1.Code != http.StatusOK {
		t.Fatalf("Server 3 expected 200 on first code exchange, got %d (%s)", tokRec1.Code, tokRec1.Body.String())
	}

	var tokResp1 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if unmarshalErr := json.Unmarshal(tokRec1.Body.Bytes(), &tokResp1); unmarshalErr != nil {
		t.Fatalf("decode token response 1: %v", unmarshalErr)
	}

	if tokResp1.AccessToken == "" || tokResp1.RefreshToken == "" {
		t.Fatalf("expected non-empty access_token and refresh_token, got %+v", tokResp1)
	}

	// Replay the same authorization code on Server 3 -> MUST fail with invalid_grant!
	tokReq2 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec2 := httptest.NewRecorder()
	srv3.Handler().ServeHTTP(tokRec2, tokReq2)

	if tokRec2.Code != http.StatusBadRequest || !strings.Contains(tokRec2.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("Server 3 expected 400 invalid_grant on auth code replay, got %d (%s)", tokRec2.Code, tokRec2.Body.String())
	}

	if err := store3.Close(); err != nil {
		t.Fatalf("close store3: %v", err)
	}

	// Server 4: Rotate refresh token rt1 -> rt2 across restart!
	srv4, store4 := bootServer()
	rt1 := tokResp1.RefreshToken

	rotForm1 := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {rt1},
	}
	rotReq1 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rotForm1.Encode()))
	rotReq1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotRec1 := httptest.NewRecorder()
	srv4.Handler().ServeHTTP(rotRec1, rotReq1)

	if rotRec1.Code != http.StatusOK {
		t.Fatalf("Server 4 expected 200 rotating persisted refresh token, got %d (%s)", rotRec1.Code, rotRec1.Body.String())
	}

	var rotResp1 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if unmarshalErr := json.Unmarshal(rotRec1.Body.Bytes(), &rotResp1); unmarshalErr != nil {
		t.Fatalf("decode rotated token response: %v", unmarshalErr)
	}

	rt2 := rotResp1.RefreshToken
	if rt2 == "" || rt2 == rt1 {
		t.Fatalf("expected new rotated refresh token rt2 != rt1")
	}

	if err := store4.Close(); err != nil {
		t.Fatalf("close store4: %v", err)
	}

	// Server 5: Replaying old rotated rt1 across another restart revokes the entire family!
	srv5, store5 := bootServer()

	reuseReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rotForm1.Encode()))
	reuseReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reuseRec := httptest.NewRecorder()
	srv5.Handler().ServeHTTP(reuseRec, reuseReq)

	if reuseRec.Code != http.StatusBadRequest || !strings.Contains(reuseRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("Server 5 expected 400 invalid_grant on rt1 replay, got %d (%s)", reuseRec.Code, reuseRec.Body.String())
	}

	if err := store5.Close(); err != nil {
		t.Fatalf("close store5: %v", err)
	}

	// Server 6: Family revocation persisted across restart — rt2 MUST also be rejected!
	srv6, store6 := bootServer()

	defer func() { _ = store6.Close() }()

	rotForm2 := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {rt2},
	}
	revokedReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rotForm2.Encode()))
	revokedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokedRec := httptest.NewRecorder()
	srv6.Handler().ServeHTTP(revokedRec, revokedReq)

	if revokedRec.Code != http.StatusBadRequest || !strings.Contains(revokedRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("Server 6 expected 400 invalid_grant on revoked family rt2, got %d (%s)", revokedRec.Code, revokedRec.Body.String())
	}
}

func TestSQLiteOAuthStateStore_EncryptionAADEvictionPruningAndConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "oauth_state.db")
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	// 1. Verify ciphertext encryption & AAD non-transplantability for clients.
	clientA := registeredClient{
		ClientID:                "mcp_client_a",
		ClientSecret:            "mcs_super_secret_value",
		ClientName:              "Secret Client A",
		RedirectURIs:            []string{"http://localhost:12345/callback"},
		TokenEndpointAuthMethod: "client_secret_post",
		Scopes:                  []string{scopeRead},
		IssuedAt:                t0.Unix(),
	}
	if saveErr := store.saveOAuthClient(ctx, clientA, t0); saveErr != nil {
		t.Fatalf("saveOAuthClient: %v", saveErr)
	}

	var clientCT []byte
	if scanErr := store.DB().QueryRowContext(
		ctx,
		`SELECT ciphertext FROM mcp_oauth_clients WHERE client_id = ?`,
		clientA.ClientID,
	).Scan(&clientCT); scanErr != nil {
		t.Fatalf("scan client ciphertext: %v", scanErr)
	}

	if strings.Contains(string(clientCT), "mcs_super_secret_value") ||
		strings.Contains(string(clientCT), "Secret Client A") {
		t.Fatalf("mcp_oauth_clients ciphertext leaked plaintext")
	}

	// Transplant clientA ciphertext to mcp_client_b -> AAD mismatch MUST fail!
	if _, execErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_clients (client_id, ciphertext, created_at, last_used_at) VALUES (?, ?, ?, ?)`,
		"mcp_client_b",
		clientCT,
		t0.UnixNano(),
		t0.UnixNano(),
	); execErr != nil {
		t.Fatalf("transplant client ciphertext: %v", execErr)
	}

	if _, _, getErr := store.getOAuthClient(ctx, "mcp_client_b", t0); getErr == nil {
		t.Fatalf("expected decrypt failure on transplanted client ciphertext")
	}

	// Clean up transplanted row before eviction test.
	_, _ = store.DB().ExecContext(ctx, `DELETE FROM mcp_oauth_clients`)

	// 2. Verify LRU eviction when DCR client cap is exceeded.
	store.maxOAuthClients = 3

	for i, id := range []string{"c1", "c2", "c3"} {
		rec := registeredClient{
			ClientID:                id,
			RedirectURIs:            []string{"http://localhost:1111/cb"},
			TokenEndpointAuthMethod: "none",
		}
		if saveErr := store.saveOAuthClient(ctx, rec, t0.Add(time.Duration(i)*time.Second)); saveErr != nil {
			t.Fatalf("save client %s: %v", id, saveErr)
		}
	}

	// Touch c1 so c2 becomes the oldest unused client.
	if _, ok, getErr := store.getOAuthClient(ctx, "c1", t0.Add(10*time.Second)); getErr != nil || !ok {
		t.Fatalf("touch c1 failed: ok=%v err=%v", ok, getErr)
	}

	// Save c4 -> must evict c2 while keeping c1, c3, c4.
	if saveErr := store.saveOAuthClient(ctx, registeredClient{
		ClientID:                "c4",
		RedirectURIs:            []string{"http://localhost:1111/cb"},
		TokenEndpointAuthMethod: "none",
	}, t0.Add(11*time.Second)); saveErr != nil {
		t.Fatalf("save c4: %v", saveErr)
	}

	if _, ok, getErr := store.getOAuthClient(ctx, "c2", t0.Add(12*time.Second)); getErr != nil || ok {
		t.Fatalf("expected c2 to be evicted, ok=%v err=%v", ok, getErr)
	}

	for _, kept := range []string{"c1", "c3", "c4"} {
		gotClient, ok, getErr := store.getOAuthClient(ctx, kept, t0.Add(12*time.Second))
		if getErr != nil || !ok || gotClient.ClientID != kept {
			t.Fatalf("expected %s to remain after eviction, got=%+v ok=%v err=%v", kept, gotClient, ok, getErr)
		}
	}

	// 3. Verify lazy pruning of expired auth codes, nonces, and refresh tokens.
	if saveErr := store.saveOAuthAuthCode(ctx, "expired-code", authCodeRecord{
		ClientID:       "c1",
		RedirectURI:    "http://localhost:1111/cb",
		CodeChallenge:  "ch",
		Subject:        "user-subject-1",
		UpstreamIssuer: DefaultUpstreamIssuer,
		ExpiresAt:      t0.Add(1 * time.Minute),
	}, t0); saveErr != nil {
		t.Fatalf("save expired auth code: %v", saveErr)
	}

	if saveErr := store.saveOAuthAuthCode(ctx, "fresh-code", authCodeRecord{
		ClientID:       "c1",
		RedirectURI:    "http://localhost:1111/cb",
		CodeChallenge:  "ch",
		Subject:        "user-subject-1",
		UpstreamIssuer: DefaultUpstreamIssuer,
		ExpiresAt:      t0.Add(10 * time.Minute),
	}, t0.Add(2*time.Minute)); saveErr != nil {
		t.Fatalf("save fresh auth code: %v", saveErr)
	}

	var codeCount int
	if countErr := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_auth_codes`).Scan(&codeCount); countErr != nil {
		t.Fatalf("count auth codes: %v", countErr)
	}

	if codeCount != 1 {
		t.Fatalf("expected expired auth code to be lazily pruned, got count=%d", codeCount)
	}

	ok, err := store.consumeOAuthNonce(ctx, "nonce-old", t0.Add(1*time.Minute), t0)
	if err != nil || !ok {
		t.Fatalf("consume old nonce: ok=%v err=%v", ok, err)
	}

	ok, err = store.consumeOAuthNonce(ctx, "nonce-new", t0.Add(10*time.Minute), t0.Add(2*time.Minute))
	if err != nil || !ok {
		t.Fatalf("consume new nonce: ok=%v err=%v", ok, err)
	}

	var nonceCount int
	if countErr := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_used_nonces`).Scan(&nonceCount); countErr != nil {
		t.Fatalf("count nonces: %v", countErr)
	}

	if nonceCount != 1 {
		t.Fatalf("expected expired nonce to be lazily pruned, got count=%d", nonceCount)
	}

	// 4. Verify refresh token ciphertext encryption + AAD family_id binding + schema opacity.
	wantRefreshKeys := []string{
		"client_id",
		"expires_at",
		"family_id",
		"scopes",
		"subject",
		"upstream_issuer",
	}

	assertRefreshTokenCiphertext := func(rawToken, familyID, expectedSubject string) []byte {
		t.Helper()

		tokenHash := sha256Hex(rawToken)

		var ct []byte
		if scanErr := store.DB().QueryRowContext(
			ctx,
			`SELECT ciphertext FROM mcp_oauth_refresh_tokens WHERE token_hash = ? AND family_id = ?`,
			tokenHash,
			familyID,
		).Scan(&ct); scanErr != nil {
			t.Fatalf("scan refresh ciphertext for %s: %v", rawToken, scanErr)
		}

		if strings.Contains(string(ct), expectedSubject) || strings.Contains(string(ct), rawToken) {
			t.Fatalf("mcp_oauth_refresh_tokens ciphertext leaked plaintext for %s", rawToken)
		}

		plain, decErr := decryptWithAAD(store.oauthRefreshKey, oauthRefreshTokenAAD(tokenHash, familyID), ct)
		if decErr != nil {
			t.Fatalf("decrypt refresh ciphertext for %s: %v", rawToken, decErr)
		}

		var decoded map[string]any
		if unmarshalErr := json.Unmarshal(plain, &decoded); unmarshalErr != nil {
			t.Fatalf("unmarshal decrypted refresh payload for %s: %v", rawToken, unmarshalErr)
		}

		gotKeys := make([]string, 0, len(decoded))
		for k := range decoded {
			gotKeys = append(gotKeys, k)
		}

		slices.Sort(gotKeys)

		if !slices.Equal(gotKeys, wantRefreshKeys) {
			t.Fatalf("unexpected decrypted refresh token keys for %s: got %v, want %v", rawToken, gotKeys, wantRefreshKeys)
		}

		return ct
	}

	if createErr := store.createOAuthRefreshToken(ctx, "fam-a", "rt-secret-a", refreshTokenRecord{
		Token:          "rt-secret-a",
		FamilyID:       "fam-a",
		ClientID:       "c1",
		Subject:        "secret-subject-1",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      t0.Add(30 * 24 * time.Hour),
	}, t0); createErr != nil {
		t.Fatalf("createOAuthRefreshToken: %v", createErr)
	}

	rtCT := assertRefreshTokenCiphertext("rt-secret-a", "fam-a", "secret-subject-1")

	// Transplant refresh token row to a different family_id -> AAD MUST reject!
	_, _ = store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at) VALUES (?, 0, ?)`,
		"fam-b",
		t0.UnixNano(),
	)
	_, _ = store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_refresh_tokens (token_hash, family_id, ciphertext, expires_at, used) VALUES (?, ?, ?, ?, 0)`,
		sha256Hex("rt-transplanted"),
		"fam-b",
		rtCT,
		t0.Add(24*time.Hour).UnixNano(),
	)

	if _, _, rotErr := store.rotateOAuthRefreshToken(
		ctx,
		"rt-transplanted",
		"c1",
		"rt-next",
		t0.Add(48*time.Hour),
		t0.Add(time.Minute),
	); rotErr == nil {
		t.Fatalf("expected decrypt failure on transplanted refresh token ciphertext")
	}

	// 5. Verify concurrent single-use auth code consumption & concurrent refresh rotation atomicity.
	if saveErr := store.saveOAuthAuthCode(ctx, "race-code", authCodeRecord{
		ClientID:       "c1",
		RedirectURI:    "http://localhost:1111/cb",
		CodeChallenge:  "ch",
		Subject:        "user-subject-1",
		UpstreamIssuer: DefaultUpstreamIssuer,
		ExpiresAt:      t0.Add(10 * time.Minute),
	}, t0); saveErr != nil {
		t.Fatalf("save race auth code: %v", saveErr)
	}

	var (
		codeWins int
		codeErrs []error
		codeMu   sync.Mutex
		wg       sync.WaitGroup
	)

	for range 8 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			_, consumed, consumeErr := store.consumeOAuthAuthCode(ctx, "race-code", t0.Add(time.Second))

			codeMu.Lock()

			if consumeErr != nil {
				codeErrs = append(codeErrs, consumeErr)
			} else if consumed {
				codeWins++
			}

			codeMu.Unlock()
		}()
	}

	wg.Wait()

	if len(codeErrs) != 0 {
		t.Fatalf("unexpected errors during concurrent auth code consumption: %v", codeErrs)
	}

	if codeWins != 1 {
		t.Fatalf("expected exactly 1 winner for concurrent auth code consumption, got %d", codeWins)
	}

	// Concurrent refresh rotation on rt-secret-a: exactly 1 succeeds, loser detects reuse and revokes family!
	var (
		rotWins      int
		rotRevoked   int
		rotatedToken string
		rotMu        sync.Mutex
	)

	for i := range 2 {
		wg.Add(1)

		go func(idx int) {
			defer wg.Done()

			nextTok := "rt-race-next-a"
			if idx == 1 {
				nextTok = "rt-race-next-b"
			}

			gotRec, st, rotErr := store.rotateOAuthRefreshToken(
				ctx,
				"rt-secret-a",
				"c1",
				nextTok,
				t0.Add(48*time.Hour),
				t0.Add(2*time.Second),
			)
			if rotErr != nil {
				t.Errorf("concurrent rotate error: %v", rotErr)
				return
			}

			rotMu.Lock()

			switch st {
			case refreshRotateOK:
				if gotRec.Subject != "secret-subject-1" {
					t.Errorf("unexpected rotated subject %q", gotRec.Subject)
				}

				rotatedToken = nextTok
				rotWins++
			case refreshRotateReusedOrRevoked:
				rotRevoked++
			}

			rotMu.Unlock()
		}(i)
	}

	wg.Wait()

	if rotWins != 1 || rotRevoked != 1 {
		t.Fatalf("expected 1 rotation win and 1 reuse revocation, got wins=%d revoked=%d", rotWins, rotRevoked)
	}

	if rotatedToken == "" {
		t.Fatalf("expected non-empty winning rotated refresh token")
	}

	_ = assertRefreshTokenCiphertext(rotatedToken, "fam-a", "secret-subject-1")

	var famRevoked int
	if revErr := store.DB().QueryRowContext(
		ctx,
		`SELECT revoked FROM mcp_oauth_refresh_families WHERE family_id = ?`,
		"fam-a",
	).Scan(&famRevoked); revErr != nil {
		t.Fatalf("query fam-a revoked: %v", revErr)
	}

	if famRevoked != 1 {
		t.Fatalf("expected fam-a to be revoked after concurrent refresh token replay, got %d", famRevoked)
	}
}

func TestOAuthAS_SignAccessTokenAndServerWiringGuards(t *testing.T) {
	t.Parallel()

	masterKey := testMasterKey(t)

	// 1. newOAuthAS rejects nil StateStore (no silent memory fallback).
	if _, err := newOAuthAS(oauthASConfig{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      masterKey,
	}); !errors.Is(err, errMissingOAuthStateStore) {
		t.Fatalf("newOAuthAS without StateStore = %v, want errMissingOAuthStateStore", err)
	}

	as, err := newOAuthAS(oauthASConfig{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      masterKey,
		StateStore:     newMemoryOAuthStateStore(),
	})
	if err != nil {
		t.Fatalf("newOAuthAS: %v", err)
	}

	validSID := mustCanonicalTestFamilyID(t, 55)

	// 2. signAccessToken rejects missing/non-canonical familyID and empty/padded clientID.
	for _, tc := range []struct {
		name     string
		clientID string
		famID    string
		wantErr  error
	}{
		{name: "empty_family", clientID: "c1", famID: "", wantErr: errInvalidBrokerSessionID},
		{name: "short_family", clientID: "c1", famID: "fam-short", wantErr: errInvalidBrokerSessionID},
		{name: "padded_family", clientID: "c1", famID: " " + validSID, wantErr: errInvalidBrokerSessionID},
		{name: "empty_client", clientID: "", famID: validSID, wantErr: errMissingBrokerClientID},
		{name: "whitespace_client", clientID: " c1 ", famID: validSID, wantErr: errMissingBrokerClientID},
	} {
		if _, signErr := as.signAccessToken(tc.clientID, "alice", DefaultUpstreamIssuer, tc.famID, []string{scopeRead}); !errors.Is(signErr, tc.wantErr) {
			t.Fatalf("%s: signAccessToken = %v, want %v", tc.name, signErr, tc.wantErr)
		}
	}

	// 3. NewServer rejects equal BaseURL and UpstreamIssuer.
	memStore, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	if _, srvErr := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		UpstreamIssuer: DefaultResourceURL,
		MasterKey:      masterKey,
		TokenStore:     memStore,
	}); !errors.Is(srvErr, errEqualTokenIssuers) {
		t.Fatalf("NewServer equal issuers = %v, want errEqualTokenIssuers", srvErr)
	}

	// 4. NewServer rejects TokenStore without oauthStateStore.
	type bareTokenStore struct{ ProviderTokenStore }

	if _, srvErr := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      masterKey,
		TokenStore:     bareTokenStore{ProviderTokenStore: memStore},
	}); !errors.Is(srvErr, errMissingOAuthStateStore) {
		t.Fatalf("NewServer bare TokenStore = %v, want errMissingOAuthStateStore", srvErr)
	}

	ctx := context.Background()

	sqliteMemStore, err := NewSQLiteTokenStore(ctx, ":memory:", masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore(:memory:): %v", err)
	}

	t.Cleanup(func() { _ = sqliteMemStore.Close() })

	sqliteURIMemStore, err := NewSQLiteTokenStore(ctx, "file::memory:?cache=shared", masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore(file::memory:): %v", err)
	}

	t.Cleanup(func() { _ = sqliteURIMemStore.Close() })

	sqliteModeMemStore, err := NewSQLiteTokenStore(ctx, "file:hosted-guard-ephemeral?mode=memory", masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore(mode=memory): %v", err)
	}

	t.Cleanup(func() { _ = sqliteModeMemStore.Close() })

	sqliteDiskStore, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "hosted_guard.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore(disk): %v", err)
	}

	t.Cleanup(func() { _ = sqliteDiskStore.Close() })

	// 5. NewServer rejects non-persistent TokenStores (MemoryTokenStore and ephemeral SQLite DSNs)
	// in hosted mode — both when RequireEphemeralArtifacts=true AND when UpstreamClientID!="" alone.
	ephemeralStores := []struct {
		name  string
		store ProviderTokenStore
	}{
		{"memory_store", memStore},
		{"sqlite_memory_dsn", sqliteMemStore},
		{"sqlite_uri_memory_dsn", sqliteURIMemStore},
		{"sqlite_mode_memory_dsn", sqliteModeMemStore},
	}

	for _, st := range ephemeralStores {
		if _, srvErr := NewServer(Config{
			BaseURL:                   DefaultResourceURL,
			UpstreamIssuer:            DefaultUpstreamIssuer,
			MasterKey:                 masterKey,
			TokenStore:                st.store,
			RequireEphemeralArtifacts: true,
		}); !errors.Is(srvErr, errPersistentTokenStoreRequired) {
			t.Fatalf("NewServer RequireEphemeralArtifacts with %s = %v, want errPersistentTokenStoreRequired", st.name, srvErr)
		}

		if _, srvErr := NewServer(Config{
			BaseURL:          DefaultResourceURL,
			UpstreamIssuer:   DefaultUpstreamIssuer,
			UpstreamClientID: "workit-mcp",
			MasterKey:        masterKey,
			TokenStore:       st.store,
		}); !errors.Is(srvErr, errPersistentTokenStoreRequired) {
			t.Fatalf("NewServer UpstreamClientID with %s = %v, want errPersistentTokenStoreRequired", st.name, srvErr)
		}
	}

	// 6. NewServer rejects custom BearerValidator in hosted mode (both UpstreamClientID and RequireEphemeralArtifacts).
	dummyValidator := bearerValidatorFunc(func(_ context.Context, _ string) (TokenClaims, error) {
		return TokenClaims{}, ErrInvalidToken
	})
	if _, srvErr := NewServer(Config{
		BaseURL:          DefaultResourceURL,
		UpstreamIssuer:   DefaultUpstreamIssuer,
		UpstreamClientID: "workit-mcp",
		MasterKey:        masterKey,
		TokenStore:       sqliteDiskStore,
		BearerValidator:  dummyValidator,
	}); !errors.Is(srvErr, errCustomValidatorDisallowed) {
		t.Fatalf("NewServer hosted UpstreamClientID custom validator = %v, want errCustomValidatorDisallowed", srvErr)
	}

	if _, srvErr := NewServer(Config{
		BaseURL:                   DefaultResourceURL,
		UpstreamIssuer:            DefaultUpstreamIssuer,
		MasterKey:                 masterKey,
		TokenStore:                sqliteDiskStore,
		RequireEphemeralArtifacts: true,
		BearerValidator:           dummyValidator,
	}); !errors.Is(srvErr, errCustomValidatorDisallowed) {
		t.Fatalf("NewServer hosted RequireEphemeralArtifacts custom validator = %v, want errCustomValidatorDisallowed", srvErr)
	}

	// 7. Hosted mode with a file-backed SQLiteTokenStore SUCCEEDS.
	hostedSrv, err := NewServer(Config{
		BaseURL:          DefaultResourceURL,
		UpstreamIssuer:   DefaultUpstreamIssuer,
		UpstreamClientID: "workit-mcp",
		MasterKey:        masterKey,
		TokenStore:       sqliteDiskStore,
	})
	if err != nil {
		t.Fatalf("NewServer hosted with file-backed SQLiteTokenStore = %v, want nil", err)
	}

	_ = hostedSrv.Close()

	// 8. Non-hosted embedder/test configurations still allow MemoryTokenStore and :memory: SQLite.
	for _, st := range []struct {
		name  string
		store ProviderTokenStore
	}{
		{"memory_store", memStore},
		{"sqlite_memory_dsn", sqliteMemStore},
	} {
		embedSrv, srvErr := NewServer(Config{
			BaseURL:        DefaultResourceURL,
			UpstreamIssuer: DefaultUpstreamIssuer,
			MasterKey:      masterKey,
			TokenStore:     st.store,
		})
		if srvErr != nil {
			t.Fatalf("NewServer non-hosted embedder with %s = %v, want nil", st.name, srvErr)
		}

		_ = embedSrv.Close()
	}
}
