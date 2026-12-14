package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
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

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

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
		MasterKey:            testMasterKey(t),
		TokenStore:           store,
		CIMDClient:           cimdClient,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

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

	tok, err := srv1.oauthAS.signAccessToken("mcp-c1", "alice", DefaultUpstreamIssuer, []string{scopeRead})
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
