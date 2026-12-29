package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/googleauth"
)

func TestBrowserAssets(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServerWithDirectKeys(t, false)
	for _, asset := range []struct {
		name, contentType, sample string
	}{
		{"workit.css", "text/css; charset=utf-8", "--stage:"},
		{"icon.png", "image/png", "\x89PNG\r\n\x1a\n"},
		{"automagik-lockup-three-colours-ink-header.svg", "image/svg+xml", "<svg"},
		{"automagik-lockup-three-colours-cream-header.svg", "image/svg+xml", "<svg"},
		{"manrope-latin.woff2", "font/woff2", "wOF2"},
		{"dm-sans-latin.woff2", "font/woff2", "wOF2"},
	} {
		t.Run(asset.name, func(t *testing.T) {
			t.Parallel()

			rec := tokenBrokerRequest(srv, http.MethodGet, "/assets/"+asset.name, "")
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), asset.sample) {
				t.Fatalf("asset %s status = %d, bytes = %d", asset.name, rec.Code, rec.Body.Len())
			}

			assertBrowserHeaders(t, rec.Header(), map[string]string{
				"Content-Type":           asset.contentType,
				"X-Content-Type-Options": "nosniff",
				"Cache-Control":          "public, max-age=86400",
			})
		})
	}

	t.Run("versioned workit.css", func(t *testing.T) {
		t.Parallel()

		digest, ok := strings.CutPrefix(workitCSSHref, "/assets/workit.css?v=")
		if !ok || len(digest) != stylesheetDigestLen {
			t.Fatalf("workitCSSHref = %q, want %d-char digest suffix", workitCSSHref, stylesheetDigestLen)
		}

		rec := tokenBrokerRequest(srv, http.MethodGet, workitCSSHref, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "--stage:") {
			t.Fatalf("GET %s status = %d, bytes = %d", workitCSSHref, rec.Code, rec.Body.Len())
		}

		sum := sha256.Sum256(rec.Body.Bytes())

		wantDigest := hex.EncodeToString(sum[:])[:stylesheetDigestLen]
		if digest != wantDigest {
			t.Fatalf("workitCSSHref digest = %q, want %q", digest, wantDigest)
		}

		assertBrowserHeaders(t, rec.Header(), map[string]string{
			"Content-Type":           "text/css; charset=utf-8",
			"X-Content-Type-Options": "nosniff",
			"Cache-Control":          "public, max-age=86400",
		})
	})

	for _, path := range []string{
		"/assets/unknown.svg",
		"/assets/",
		"/assets/ui/templates/layout.html",
		"/assets/../privacy",
		"/assets/../assets/workit.css",
		"/assets/./workit.css",
		"/assets//workit.css",
		"/assets/%2e%2e%2fprivacy",
		"/assets/%77orkit.css",
		"/assets/sub%2fworkit.css",
		"/assets/%5cworkit.css",
	} {
		rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}

	rec := tokenBrokerRequest(srv, http.MethodPost, "/assets/workit.css", "")
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST asset = %d, Allow = %q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestBrowserStageCSS(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServerWithDirectKeys(t, false)
	rec := tokenBrokerRequest(srv, http.MethodGet, "/assets/workit.css", "")

	day, nightAndRest, ok := strings.Cut(rec.Body.String(), "@media (prefers-color-scheme: dark)")
	if rec.Code != http.StatusOK || !ok {
		t.Fatal("missing dark color scheme")
	}

	assertBrowserBody(t, day,
		"color-scheme: light", "--bg: #f6eee2", "--paper: #fffdf9", "--ring: #a73d83",
		"--stage: linear-gradient(170deg,#d3eff4 0%,#e4dcf5 52%,#f7d9ea 100%)",
		"font-family: Manrope", `font-family: "DM Sans"`)
	assertBrowserBody(t, nightAndRest,
		"color-scheme: dark", "--bg: #1e1923", "--paper: #2b2431", "--ring: #f2a6dc",
		"--stage: linear-gradient(170deg,#173840 0%,#2a2440 52%,#3d2234 100%)",
		"prefers-reduced-motion: reduce", ".column.doc", ".tick::after", ".tech-details")
}

func TestBrowserConnectionConsent(t *testing.T) {
	t.Parallel()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatal(err)
	}

	srv, _ := newTokenBrokerTestServer(t, store, "")
	readOnly, readWrite := true, false

	for _, tc := range []struct {
		name, label, capability, absent string
		provider                        Provider
		readonly                        *bool
		scopes                          []string
	}{
		{
			"google-read", "Google", "Read Gmail", "Manage Gmail", ProviderGoogle, &readOnly,
			[]string{"https://www.googleapis.com/auth/gmail.readonly"},
		},
		{
			"google-write", "Google", "Manage Gmail", "Read Gmail", ProviderGoogle, &readWrite,
			[]string{"https://www.googleapis.com/auth/gmail.modify"},
		},
		{
			"microsoft-read", "Microsoft 365", "Read Outlook mail", "Manage Outlook mail", ProviderM365, &readOnly,
			[]string{"Mail.Read", "Calendars.Read"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := startConnectionRequest{Readonly: tc.readonly}
			if tc.provider == ProviderGoogle {
				req.Services = []string{"gmail"}
			}

			start, err := srv.connections.startConnection(TenantKey{
				Issuer: "https://issuer.example", Subject: "test-subject",
			}, tc.provider, req)
			if err != nil {
				t.Fatal(err)
			}

			link, err := url.Parse(start.AuthURL)
			if err != nil {
				t.Fatal(err)
			}

			rec := tokenBrokerRequest(srv, http.MethodGet, link.RequestURI(), "")
			assertBrowserPage(t, rec, http.StatusOK, true)
			body := rec.Body.String()
			assertBrowserBody(t, body,
				"<title>Connect "+tc.label+"</title>",
				`Connect <span class="product">`+tc.label+`</span>`,
				"Continue to "+tc.label,
				`method="POST" action="`+link.Path+`"`,
				`name="decision" value="continue"`, `name="decision" value="cancel">Cancel`,
				`<ul class="asks"`, `class="tick"`, `<details class="tech-details">`,
				"Technical details", "https://issuer.example", "test-subject", tc.capability)

			for _, scope := range tc.scopes {
				assertBrowserBody(t, body, "<code>"+scope+"</code>")
			}

			if strings.Contains(body, tc.absent) {
				t.Fatalf("page misstates the granted access as %q", tc.absent)
			}

			if got := extractHTMLInputValue(t, body, "ticket"); got != link.Query().Get("ticket") {
				t.Fatal("confirmation changed the connection ticket")
			}

			cookies := rec.Result().Cookies()
			if csrf := findCookie(cookies, connCSRFCookieName); csrf == nil ||
				csrf.Value != extractHTMLInputValue(t, body, "csrf_token") {
				t.Fatal("confirmation CSRF token does not match its cookie")
			}

			decision := "continue"
			if tc.name == "google-read" {
				decision = "cancel"
			}

			form := url.Values{
				"ticket":     {link.Query().Get("ticket")},
				"csrf_token": {extractHTMLInputValue(t, body, "csrf_token")},
				"decision":   {decision},
			}
			post := browserConsentPost(srv, link.Path, form, cookies)
			assertBrowserPage(t, post, http.StatusOK, true)

			if decision == "cancel" {
				assertBrowserBody(t, post.Body.String(),
					"Connection Cancelled", "No account was connected.", "result-error")
			} else {
				buttonText := "Continue to " + tc.label

				target := assertBrowserHandoff(t, post.Body.String(), buttonText, "https")
				if target.Query().Get("state") == "" || target.Query().Get("code_challenge") == "" {
					t.Fatal("provider handoff is missing state or PKCE")
				}
			}
		})
	}
}

func TestBrowserConnectionScopeDescriptionsCoverSupportedGrants(t *testing.T) {
	t.Parallel()

	for _, service := range googleauth.AllServices() {
		for _, readonly := range []bool{true, false} {
			scopes, err := resolveGoogleConnectionScopes([]string{string(service)}, &readonly)
			if err != nil {
				t.Fatal(err)
			}

			for _, item := range connectionCapabilities(ProviderGoogle, scopes) {
				if item.Title == "Additional provider permission" {
					t.Errorf("no description for %s (readonly=%t)", item.Description, readonly)
				}
			}
		}
	}
}

func TestBrowserEscapesConsentClient(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServerWithDirectKeys(t, false)
	const clientName = `Example <fixture> & "client"`
	const redirectHost = "127.0.0.1:49152"
	const redirectURI = "http://" + redirectHost + "/cb"
	const clientState = "fixture-state"

	payload, err := json.Marshal(map[string]any{
		"client_name": clientName, "redirect_uris": []string{redirectURI},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		t.Fatal(err)
	}

	reg := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(string(payload)))
	reg.Header.Set("Content-Type", "application/json")
	registered := httptest.NewRecorder()
	srv.Handler().ServeHTTP(registered, reg)

	var client struct {
		ID string `json:"client_id"`
	}

	if decodeErr := json.Unmarshal(registered.Body.Bytes(), &client); decodeErr != nil || registered.Code != http.StatusCreated {
		t.Fatalf("registration = %d, decode error = %v", registered.Code, decodeErr)
	}

	_, challenge, err := newPKCEPair()
	if err != nil {
		t.Fatal(err)
	}

	query := url.Values{
		"client_id": {client.ID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {clientState},
		"scope": {scopeRead},
	}
	authorizeURL := "/oauth/authorize?" + query.Encode()
	rec := tokenBrokerRequest(srv, http.MethodGet, authorizeURL, "")
	assertBrowserPage(t, rec, http.StatusOK, true)
	body := rec.Body.String()
	assertBrowserBody(t, body,
		`Allow <span class="product">`+html.EscapeString(clientName)+`</span>`,
		`<ul class="asks"`, "Read workspace data", `<details class="tech-details">`,
		"Redirect URI", redirectURI, "Resource URI", srv.cfg.ResourceURL,
		`method="POST" action="/oauth/authorize"`,
		`name="decision" value="approve">Allow`, `name="decision" value="deny">Cancel`,
	)

	beforeDetails, _, found := strings.Cut(body, "<details")
	if !found {
		t.Fatal("consent is missing technical details")
	}

	assertBrowserBody(t, beforeDetails,
		"<strong>"+redirectHost+"</strong>", "Client ID <code>"+client.ID+"</code>")

	if strings.Contains(body, clientName) || strings.Contains(body, "Read and make changes") {
		t.Fatal("consent rendered unescaped text or advertised unrequested write access")
	}

	form := url.Values{
		"consent_token": {extractHTMLInputValue(t, body, "consent_token")},
		"csrf_token":    {extractHTMLInputValue(t, body, "csrf_token")},
		"decision":      {"approve"},
	}
	handoff := browserConsentPost(srv, "/oauth/authorize", form, rec.Result().Cookies())
	assertBrowserPage(t, handoff, http.StatusOK, true)
	target := assertBrowserHandoff(t, handoff.Body.String(), "Continue to Automagik ID", "https")

	if target.Query().Get("scope") != "openid profile workit:read" ||
		target.Query().Get("state") == "" || target.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("OAuth handoff changed scope, state, or PKCE")
	}

	t.Run("deny", func(t *testing.T) {
		t.Parallel()

		rec := tokenBrokerRequest(srv, http.MethodGet, authorizeURL, "")
		assertBrowserPage(t, rec, http.StatusOK, true)
		body := rec.Body.String()
		form := url.Values{
			"consent_token": {extractHTMLInputValue(t, body, "consent_token")},
			"csrf_token":    {extractHTMLInputValue(t, body, "csrf_token")},
			"decision":      {"deny"},
		}
		handoff := browserConsentPost(srv, "/oauth/authorize", form, rec.Result().Cookies())
		assertBrowserPage(t, handoff, http.StatusOK, true)
		target := assertBrowserHandoff(t, handoff.Body.String(), "Return to your app", "http")

		want := redirectURI + "?error=access_denied&state=" + clientState
		if target.String() != want {
			t.Errorf("deny handoff = %q, want %q", target, want)
		}
	})
}

func TestBrowserEscapesProviderAccountAndError(t *testing.T) {
	t.Parallel()

	const account = `account<fixture>&@example.com`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/userinfo" {
			_ = json.NewEncoder(w).Encode(map[string]string{"email": account})
			return
		}

		_, _ = fmt.Fprint(w, `{"access_token":"fixture","refresh_token":"fixture","token_type":"Bearer"}`)
	}))
	defer upstream.Close()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatal(err)
	}

	srv, _ := newTokenBrokerTestServer(t, store, upstream.URL)
	srv.connections.googleUserinfoURL = upstream.URL + "/userinfo"
	// Seal state as the begin route does. The callback still verifies its binding
	// and exchanges the code before the account is rendered.
	state, err := srv.connections.sealState(connectionPendingState{
		Tenant:   TenantKey{Issuer: "https://issuer.example", Subject: "test-subject"},
		Provider: ProviderGoogle, PKCEVerifier: "test-verifier", Nonce: "test-nonce",
		BindingHash: sha256Base64URL("test-binding"),
		ExpiresAt:   srv.connections.nowFn().Add(defaultConnStateTTL),
	})
	if err != nil {
		t.Fatal(err)
	}

	const providerError = `denied <fixture> & "error"`
	for _, tc := range []struct {
		query                  url.Values
		status                 int
		title, untrusted, html string
	}{
		{
			url.Values{"code": {"test-code"}, "state": {state}},
			http.StatusOK,
			"Google connected", account, `<p class="who">` + html.EscapeString(account) + `</p>`,
		},
		{
			url.Values{"error": {providerError}},
			http.StatusBadRequest,
			"Authorization Denied", providerError, html.EscapeString(providerError),
		},
	} {
		req := httptest.NewRequest(http.MethodGet, "/connections/google/callback?"+tc.query.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: connBindCookieName, Value: "test-binding"})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertBrowserPage(t, rec, tc.status, true)
		body := rec.Body.String()
		assertBrowserBody(t, body, "<title>"+tc.title+"</title>", tc.html)

		if strings.Contains(body, tc.untrusted) {
			t.Fatalf("callback injected an unescaped value %q", tc.untrusted)
		}
	}
}

func TestBrowserLandingHero(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://workit.automagik.si", "https://workit.automagik.si")
	rec := tokenBrokerRequest(srv, http.MethodGet, "/", "")
	assertBrowserPage(t, rec, http.StatusOK, false)

	body := rec.Body.String()
	assertBrowserBody(t, body,
		`<title>Workit MCP</title>`,
		`class="hero-eyebrow"`,
		`Open Source`,
		`Apache-2.0`,
		`id="page-title"`,
		`<span class="product">`+DefaultAppName+`</span>`,
		`Google Workspace`,
		`Microsoft 365`,
		`DOCX Redlines`,
		`Remote MCP &amp; CLI`,
		`<a class="button primary" href="https://id.automagik.si/account">Sign in with Automagik ID</a>`,
		`<a class="button secondary" href="https://github.com/automagik-si/workit">GitHub</a>`,
		`Connect in seconds`,
		`<div class="connect-tabs" role="group" aria-label="Choose your AI client or CLI">`,
		`<div class="connect-bar">`,
		`id="tab-claude" checked`,
		`id="tab-codex"`,
		`id="tab-cursor"`,
		`id="tab-web"`,
		`id="tab-cli"`,
		`for="tab-claude"`,
		`for="tab-codex"`,
		`for="tab-cursor"`,
		`for="tab-web"`,
		`for="tab-cli"`,
		`claude mcp add --transport http workit https://workit.automagik.si/mcp`,
		`codex mcp add workit --url https://workit.automagik.si/mcp`,
		`~/.cursor/mcp.json`,
		`wk auth id-login`,
		`wk auth connect google`,
		`Settings &gt; Apps`,
		`@automagik/workit-dsh`,
		`href="https://github.com/automagik-si/workit/tree/dev/plugins/workit-dsh"`,
		`href="https://automagik.si"`,
		`href="https://id.automagik.si"`,
		`<a href="https://glama.ai/mcp/connectors/io.github.automagik-si/workit">Glama</a>`,
		`href="/privacy"`,
		`href="/terms"`,
		`href="mailto:`+DefaultSupportEmail+`"`,
		`Operated by `+DefaultOperatorName,
		`For LLMs &amp; agents`,
		`href="/llms.txt"`,
		`href="/llms-full.txt"`,
		`href="/.well-known/mcp.json"`,
		`href="/.well-known/oauth-protected-resource"`,
	)

	_, bodyHTML, ok := strings.Cut(body, "<body>")
	if !ok {
		t.Fatal("landing page missing <body>")
	}

	if strings.Contains(bodyHTML, "<script") {
		t.Fatal("landing page <body> must not contain any <script> tags")
	}

	// Ensure the LLM/agent metadata strip sits at the bottom after the human connect section.
	connectIdx := strings.Index(bodyHTML, "Connect in seconds")

	agentsIdx := strings.Index(bodyHTML, "For LLMs &amp; agents")
	if connectIdx < 0 || agentsIdx < 0 || agentsIdx <= connectIdx {
		t.Fatalf("expected For LLMs & agents strip (%d) after Connect in seconds (%d)", agentsIdx, connectIdx)
	}

	assertNoSecretLeakage(t, "/", body)
}

func TestBrowserLandingHeroCustomConfig(t *testing.T) {
	t.Parallel()

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{
		BaseURL:              "https://workit.selfhost.example",
		ResourceURL:          "https://workit.selfhost.example",
		AppName:              "Example Workspace",
		OperatorName:         "Example Operator",
		SupportEmail:         "support@example.com",
		UpstreamClientSecret: testSentinelUpstreamSecret,
		MasterKey:            testMasterKey(t),
		TokenStore:           store,
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := tokenBrokerRequest(srv, http.MethodGet, "/", "")
	assertBrowserPage(t, rec, http.StatusOK, false)

	fullHTML := rec.Body.String()

	headHTML, bodyHTML, ok := strings.Cut(fullHTML, "<body>")
	if !ok || !strings.Contains(headHTML, "</head>") {
		t.Fatal("landing page missing expected <head>/<body> structure")
	}

	assertBrowserBody(t, headHTML, `<title>Example Workspace</title>`)
	assertBrowserBody(t, bodyHTML,
		`<span class="product">Example Workspace</span>`,
		"Example Workspace",
		"Operated by Example Operator",
		"Example Operator",
		`href="mailto:support@example.com"`,
		"mailto:support@example.com",
	)
	assertNoSecretLeakage(t, "/", fullHTML)
}

func TestBrowserLandingHeroLoginURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		issuer string
		want   string
	}{
		{
			name:   "default automagik id issuer with api path",
			issuer: DefaultUpstreamIssuer,
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "custom self-hosted issuer origin",
			issuer: "https://id.selfhost.example/",
			want:   "https://id.selfhost.example/account",
		},
		{
			name:   "custom self-hosted issuer with subpath and query stripped",
			issuer: "https://id.selfhost.example/api/auth?secret=topsecret#frag",
			want:   "https://id.selfhost.example/account",
		},
		{
			name:   "custom port is preserved",
			issuer: "https://id.example:8443/api/auth",
			want:   "https://id.example:8443/account",
		},
		{
			name:   "ipv6 literal with custom port is preserved",
			issuer: "https://[::1]:8443/api/auth",
			want:   "https://[::1]:8443/account",
		},
		{
			name:   "ipv6 literal without port is preserved",
			issuer: "https://[::1]/api/auth",
			want:   "https://[::1]/account",
		},
		{
			name:   "empty hostname with port falls back",
			issuer: "https://:443/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "port above 65535 falls back",
			issuer: "https://id.example:65536/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "port zero falls back",
			issuer: "https://id.example:0/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "non-numeric port falls back",
			issuer: "https://id.example:abc/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "trailing empty port falls back",
			issuer: "https://id.example:/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "ipv6 trailing empty port falls back",
			issuer: "https://[::1]:/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "non-https issuer falls back",
			issuer: "http://id.selfhost.example/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "javascript scheme falls back",
			issuer: "javascript:alert(1)",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "issuer with embedded credentials falls back",
			issuer: "https://user:supersecret@id.selfhost.example/api/auth",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "malformed issuer falls back",
			issuer: "://not-a-valid-url",
			want:   "https://id.automagik.si/account",
		},
		{
			name:   "empty issuer falls back",
			issuer: "",
			want:   "https://id.automagik.si/account",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := accountLoginURL(tc.issuer); got != tc.want {
				t.Errorf("accountLoginURL(%q) = %q, want %q", tc.issuer, got, tc.want)
			}
		})
	}

	t.Run("rendered home page uses custom issuer without leaking secrets", func(t *testing.T) {
		t.Parallel()

		masterKey := testMasterKey(t)

		store, err := NewSQLiteTokenStore(context.Background(), filepath.Join(t.TempDir(), "ui_tokens.db"), masterKey)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = store.Close() })

		srv, err := NewServer(Config{
			BaseURL:              "https://workit.selfhost.example",
			ResourceURL:          "https://workit.selfhost.example",
			UpstreamIssuer:       "https://id.selfhost.example/api/auth",
			UpstreamClientID:     "workit-mcp",
			UpstreamClientSecret: testSentinelUpstreamSecret,
			MasterKey:            masterKey,
			TokenStore:           store,
		})
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		rec := tokenBrokerRequest(srv, http.MethodGet, "/", "")
		assertBrowserPage(t, rec, http.StatusOK, false)

		body := rec.Body.String()
		assertBrowserBody(t, body, `<a class="button primary" href="https://id.selfhost.example/account">Sign in with Automagik ID</a>`)
		assertNoSecretLeakage(t, "/", body)
	})

	for _, tc := range []struct {
		name   string
		issuer string
	}{
		{name: "non-https issuer", issuer: "http://insecure.example/api/auth"},
		{name: "empty hostname with port", issuer: "https://:443/api/auth"},
		{name: "port above 65535", issuer: "https://id.example:65536/api/auth"},
		{name: "port zero", issuer: "https://id.example:0/api/auth"},
		{name: "non-numeric port", issuer: "https://id.example:abc/api/auth"},
		{name: "trailing empty port", issuer: "https://id.example:/api/auth"},
	} {
		t.Run("rendered home page falls back on "+tc.name, func(t *testing.T) {
			t.Parallel()

			store, err := NewMemoryTokenStore(nil)
			if err != nil {
				t.Fatal(err)
			}

			srv, err := NewServer(Config{
				BaseURL:        "https://workit.selfhost.example",
				ResourceURL:    "https://workit.selfhost.example",
				UpstreamIssuer: tc.issuer,
				MasterKey:      testMasterKey(t),
				TokenStore:     store,
			})
			if err != nil {
				t.Fatal(err)
			}

			rec := tokenBrokerRequest(srv, http.MethodGet, "/", "")
			assertBrowserPage(t, rec, http.StatusOK, false)
			assertBrowserBody(t, rec.Body.String(), `<a class="button primary" href="https://id.automagik.si/account">Sign in with Automagik ID</a>`)
		})
	}
}

func assertBrowserBody(t *testing.T, body string, expected ...string) {
	t.Helper()

	for _, value := range expected {
		if !strings.Contains(body, value) {
			t.Errorf("browser response missing %q", value)
		}
	}
}

func assertBrowserHeaders(t *testing.T, h http.Header, expected map[string]string) {
	t.Helper()

	for name, value := range expected {
		if got := h.Values(name); len(got) != 1 || got[0] != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
}

func assertBrowserPage(t *testing.T, rec *httptest.ResponseRecorder, status int, interactive bool) {
	t.Helper()

	if rec.Code != status {
		t.Fatalf("browser response status %d, want %d: %s", rec.Code, status, rec.Body.String())
	}

	assertBrowserHeaders(t, rec.Header(), map[string]string{
		"Content-Type": "text/html; charset=utf-8",
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; " +
			"form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		"Referrer-Policy":        "no-referrer",
		"X-Content-Type-Options": "nosniff",
	})

	if interactive {
		assertFramingDenied(t, "interactive page", rec.Header())
		assertNoStoreUnbuffered(t, "interactive page", rec.Header())
	}

	body := rec.Body.String()
	assertBrowserBody(t, body, `href="`+workitCSSHref+`"`, `href="/assets/icon.png"`, `<picture>`,
		"/assets/automagik-lockup-three-colours-cream-header.svg",
		"/assets/automagik-lockup-three-colours-ink-header.svg",
		`class="sky sky-left"`, `class="sky sky-right"`, `class="card"`)

	for _, forbidden := range []string{"<style", " style="} {
		if strings.Contains(body, forbidden) {
			t.Errorf("browser response contains %q", forbidden)
		}
	}

	if interactive {
		if strings.Contains(body, "<script") {
			t.Errorf("interactive browser response contains %q", "<script")
		}
	} else {
		// Document pages may embed only non-executable JSON-LD metadata blocks.
		stripped := strings.ReplaceAll(body, `<script type="application/ld+json">`, "")
		if strings.Contains(stripped, "<script") {
			t.Errorf("document browser response contains executable %q", "<script")
		}
	}
}

func browserConsentPost(srv *Server, path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Mode", "navigate")

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	return rec
}

func assertBrowserHandoff(t *testing.T, body, buttonText, wantScheme string) *url.URL {
	t.Helper()

	_, rest, ok := strings.Cut(body, `<meta http-equiv="refresh" content="0; url=`)
	if !ok {
		t.Fatal("browser handoff is missing its navigation")
	}

	escaped, _, _ := strings.Cut(rest, `"`)

	target, err := url.Parse(html.UnescapeString(escaped))
	if err != nil || target.Scheme != wantScheme || target.Host == "" {
		t.Fatalf("invalid handoff URL: %v", err)
	}

	assertBrowserBody(t, body, `<a class="button primary" href="`+escaped+`">`+buttonText+`</a>`)

	return target
}

func TestBrowserPrivacyPolicyDisclosures(t *testing.T) {
	t.Parallel()

	// Guard against silent drift between code constants and /privacy copy.
	if defaultAuthCodeTTL != 2*time.Minute ||
		defaultUpstreamStateTTL != 10*time.Minute ||
		defaultArtifactTTL != 30*time.Minute ||
		defaultBrokerTokenTTL != 300*time.Second ||
		defaultClockSkew != 30*time.Second ||
		defaultRefreshTokenTTL != 30*24*time.Hour ||
		maxPersistedOAuthClients != 10_000 {
		t.Fatal("MCP retention/TTL constants drifted from /privacy policy disclosures")
	}

	srv := newGEOTestServer(t, "https://workit.automagik.si", "https://workit.automagik.si")
	t.Cleanup(func() { _ = srv.Close() })

	rec := tokenBrokerRequest(srv, http.MethodGet, "/privacy", "")
	assertBrowserPage(t, rec, http.StatusOK, false)

	body := rec.Body.String()
	assertBrowserBody(t, body,
		`<title>Privacy Policy for `+DefaultAppName+`</title>`,
		`Operated by `+DefaultOperatorName,
		`href="mailto:`+DefaultSupportEmail+`"`,
		`returns tool outputs directly to the calling MCP client or CLI`,
		`that client may forward tool outputs to its AI provider under that provider's terms and privacy policy`,
		`use and transfer to any other app of information received from Google APIs will adhere to the`,
		`https://developers.google.com/terms/api-services-user-data-policy`,
		`Google API Services User Data Policy`,
		`including the Limited Use requirements`,
		`requested scopes`,
		`mcp_tokens.db`,
		`AES-256-GCM`,
		`until you disconnect the account in `+DefaultAppName,
		`mcp_oauth_clients`,
		`10,000 entries`,
		`2 minutes`,
		`10 minutes`,
		`indexed by a SHA-256 digest`,
		`encrypted record payloads at rest, with family IDs, expiry timestamps, and usage flags stored as separate columns`,
		`30-day`,
		`5 minutes`,
		`300 seconds`,
		`30 seconds`,
		`330 seconds`,
		`verified against the live session family on each new request`,
		`30-minute access lifetime`,
		`new opens stop at expiry or immediately on account disconnect/invalidation`,
		`physical file removal on disk is asynchronous`,
		`deferred while active readers finish`,
		`background reaping`,
		`marked artifact directory on restart`,
		`workit_artifact_fetch`,
		`workit_docx_*`,
		`DELETE /connections/{provider}/{account}`,
		`wk auth connections disconnect`,
		`does not itself delete `+DefaultAppName+`'s stored copy`,
		`DELETE /oauth/sessions`,
		`wk auth sessions revoke`,
		`workit:write`,
		`Once revocation commits, `+DefaultAppName+` rejects new requests using those broker sessions. Work already accepted may finish.`,
		`does not revoke direct Automagik ID tokens or upstream Google or Microsoft grants`,
		`Operational copies such as infrastructure logs or backups`,
		`https://automagik.si/privacy/`,
		`class="document-nav"`,
	)

	for _, forbidden := range []string{
		"<script",
		"<style",
		" style=",
		"granted scopes",
		"SHA-256 keyed",
		"metadata encrypted",
		"retained for up to 30 minutes",
		"until you disconnect or revoke it",
		"expire within 5 minutes",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("/privacy contains forbidden or stale text %q", forbidden)
		}
	}

	assertNoSecretLeakage(t, "/privacy", body)
}

func TestBrowserPrivacyPolicyCustomOperator(t *testing.T) {
	t.Parallel()

	const (
		appName      = `Acme <Workspace> & "Docs"`
		operatorName = `Acme <Security> & "Ops" Team`
		supportEmail = "privacy@acme.example"
	)

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{
		BaseURL:              "https://workit.selfhost.example",
		ResourceURL:          "https://workit.selfhost.example",
		AppName:              appName,
		OperatorName:         operatorName,
		SupportEmail:         supportEmail,
		UpstreamClientSecret: testSentinelUpstreamSecret,
		MasterKey:            testMasterKey(t),
		TokenStore:           store,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	rec := tokenBrokerRequest(srv, http.MethodGet, "/privacy", "")
	assertBrowserPage(t, rec, http.StatusOK, false)

	body := rec.Body.String()
	escapedApp := html.EscapeString(appName)
	escapedOperator := html.EscapeString(operatorName)
	assertBrowserBody(t, body,
		`<title>Privacy Policy for `+escapedApp+`</title>`,
		`<span class="product">`+escapedApp+`</span>`,
		`Operated by `+escapedOperator,
		`until you disconnect the account in `+escapedApp,
		`href="mailto:`+supportEmail+`"`,
		`Contact <a href="mailto:`+supportEmail+`">`+supportEmail+`</a>`,
	)

	for _, forbidden := range []string{"<script", "<style", " style=", appName, operatorName} {
		if strings.Contains(body, forbidden) {
			t.Errorf("custom /privacy contains unescaped or forbidden markup %q", forbidden)
		}
	}

	assertNoSecretLeakage(t, "/privacy", body)
}

func TestRepoSecurityPolicyFile(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")

	raw, err := os.ReadFile(filepath.Join(repoRoot, "SECURITY.md"))
	if err != nil {
		t.Fatalf("read SECURITY.md: %v", err)
	}

	content := string(raw)
	for _, want := range []string{
		"privacidade@namastex.ai",
		"https://github.com/automagik-si/workit/security/advisories/new",
		"Rules of Engagement",
		"MUST be performed against a local instance",
		"NEVER",
		"live production",
		"https://workit.automagik.si",
		"https://id.automagik.si",
		"EdDSA",
		"at+jwt",
		"RS256",
		"AES-256-GCM",
		"HMAC-SHA-256",
		"OAuth record payloads",
		"family IDs, expiry timestamps, and usage flags as separate columns",
		"indexed by a SHA-256 digest",
		"POST /connections/{provider}/token",
		"POST /connections/{provider}/{account}/token",
		"insufficient_scope",
		"DELETE /oauth/sessions",
		"direct_token_required",
		"GET /connections",
		"POST /connections/{provider}/start",
		"DELETE /connections/{provider}/{account}",
		"workit:read",
		"workit:write",
		"30-minute access lifetime",
		"asynchronous and deferred while active readers finish",
		"background reaping",
		"marked artifact directory on restart",
		"does not itself delete Workit's stored copy",
		"default-src 'none'",
		"Current Trust Boundary",
		"go test -race -shuffle=on -run '^TestSecurityMutation' ./internal/mcp",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("SECURITY.md missing %q", want)
		}
	}

	for _, forbidden := range []string{
		"/home/",
		"/Users/",
		"/var/tmp/",
		".ts.net",
		".internal",
		".local",
		"BEGIN PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
		"restricted to MCP tool execution",
		"limited to MCP tool execution",
		"retained for up to 30 minutes",
		"OAuth metadata",
		"SHA-256 keyed",
		"granted scopes",
	} {
		if strings.Contains(content, forbidden) {
			t.Errorf("SECURITY.md contains forbidden or stale string %q", forbidden)
		}
	}

	assertNoSecretLeakage(t, "SECURITY.md", content)
}

func TestBrowserVaultIsolatedShellAndZeroJSBoundaries(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x42}, masterKeyLen)

	store, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatal(err)
	}

	// Default EnableBrowserVault=false: vault UI and hashed script MUST return 404.
	disabledSrv, err := NewServer(Config{
		BaseURL:     "https://workit.automagik.si",
		ResourceURL: "https://workit.automagik.si",
		MasterKey:   masterKey,
		TokenStore:  store,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = disabledSrv.Close() }()

	for _, path := range []string{"/vault", "/unlock", vaultBundle.assetPath, "/assets/vault.js"} {
		rec := tokenBrokerRequest(disabledSrv, http.MethodGet, path, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("disabled GET %s = %d, want 404", path, rec.Code)
		}
	}

	// Enabled server: existing pages stay strictly zero-JS browserCSP while /vault & /unlock get CSP3 external hash.
	enabledSrv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		MasterKey:          masterKey,
		TokenStore:         store,
		EnableBrowserVault: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = enabledSrv.Close() }()

	for _, legacyPath := range []string{"/", "/privacy", "/terms"} {
		rec := tokenBrokerRequest(enabledSrv, http.MethodGet, legacyPath, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", legacyPath, rec.Code)
		}

		if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != browserCSP {
			t.Fatalf("GET %s CSP = %q, want exact zero-JS browserCSP %q", legacyPath, gotCSP, browserCSP)
		}

		if strings.Contains(rec.Header().Get("Content-Security-Policy"), "sha384-") {
			t.Fatalf("legacy page %s CSP unexpectedly contains sha384 hash", legacyPath)
		}
	}

	// Verify served vault.js bytes match SHA-384 integrity and immutable headers.
	jsRec := tokenBrokerRequest(enabledSrv, http.MethodGet, vaultBundle.assetPath, "")
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", vaultBundle.assetPath, jsRec.Code)
	}

	assertBrowserHeaders(t, jsRec.Header(), map[string]string{
		"Content-Type":           "text/javascript; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "public, max-age=31536000, immutable",
	})

	if jsRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("vault.js must never emit CORS headers")
	}

	sum384 := sha512.Sum384(jsRec.Body.Bytes())
	wantIntegrity := "sha384-" + base64.StdEncoding.EncodeToString(sum384[:])
	wantCSP := "default-src 'none'; script-src '" + wantIntegrity + "'; script-src-attr 'none'; " +
		"style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
		"worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

	// Non-GET/HEAD 405 on /assets/vault.<digest>.js MUST emit full vault isolation and no-store headers!
	jsPostRec := tokenBrokerRequest(enabledSrv, http.MethodPost, vaultBundle.assetPath, "")
	if jsPostRec.Code != http.StatusMethodNotAllowed || jsPostRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST %s = %d, Allow = %q, want 405 GET, HEAD", vaultBundle.assetPath, jsPostRec.Code, jsPostRec.Header().Get("Allow"))
	}

	assertBrowserHeaders(t, jsPostRec.Header(), map[string]string{
		"Content-Security-Policy":    wantCSP,
		"Cache-Control":              "no-store",
		"Pragma":                     "no-cache",
		"Referrer-Policy":            "no-referrer",
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Permissions-Policy":         "publickey-credentials-get=(self)",
	})

	if jsPostRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("405 on vault.js must never emit CORS headers")
	}

	// Wrong digest or raw /assets/vault.js MUST return 404.
	for _, badAsset := range []string{"/assets/vault.js", "/assets/vault.0000000000000000.js", "/assets/../assets/vault.js"} {
		rec := tokenBrokerRequest(enabledSrv, http.MethodGet, badAsset, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", badAsset, rec.Code)
		}
	}

	for _, vaultPath := range []string{"/vault", "/unlock"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rec := tokenBrokerRequest(enabledSrv, method, vaultPath, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s = %d, want 200", method, vaultPath, rec.Code)
			}

			assertBrowserHeaders(t, rec.Header(), map[string]string{
				"Content-Security-Policy":    wantCSP,
				"Cache-Control":              "no-store",
				"Referrer-Policy":            "no-referrer",
				"X-Content-Type-Options":     "nosniff",
				"X-Frame-Options":            "DENY",
				"Cross-Origin-Opener-Policy": "same-origin",
				"Permissions-Policy":         "publickey-credentials-get=(self)",
				"Content-Type":               "text/html; charset=utf-8",
			})

			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("%s %s must never emit CORS headers", method, vaultPath)
			}

			if method == http.MethodGet {
				body := rec.Body.String()

				wantTag := `<script src="` + vaultBundle.assetPath + `" integrity="` + wantIntegrity + `" defer></script>`
				if !strings.Contains(body, wantTag) {
					t.Fatalf("%s missing exact hashed script tag %q", vaultPath, wantTag)
				}

				if strings.Count(body, "<script") != 1 {
					t.Fatalf("%s must contain exactly 1 <script> tag", vaultPath)
				}

				for _, forbidden := range []string{"onclick=", "onload=", "onerror=", "javascript:"} {
					if strings.Contains(strings.ToLower(body), forbidden) {
						t.Fatalf("%s contains forbidden inline handler %q", vaultPath, forbidden)
					}
				}
			}
		}

		postRec := tokenBrokerRequest(enabledSrv, http.MethodPost, vaultPath, "")
		if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST %s = %d, Allow = %q", vaultPath, postRec.Code, postRec.Header().Get("Allow"))
		}
	}
}

func TestBrowserVaultReadOptionsAcceptedByCompiledPolicy(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x44}, masterKeyLen)

	store, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		MasterKey:          masterKey,
		TokenStore:         store,
		EnableBrowserVault: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	rec := tokenBrokerRequest(srv, http.MethodGet, "/vault", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /vault = %d, want 200", rec.Code)
	}

	body := rec.Body.String()

	_, afterSelect, ok := strings.Cut(body, `<select id="vault-exec-op-select">`)
	if !ok {
		t.Fatal("rendered /vault HTML missing #vault-exec-op-select")
	}

	selectBody, _, ok := strings.Cut(afterSelect, `</select>`)
	if !ok {
		t.Fatal("rendered /vault HTML missing closing </select> for #vault-exec-op-select")
	}

	var ops []string

	rest := selectBody
	for {
		_, afterVal, found := strings.Cut(rest, `<option value="`)
		if !found {
			break
		}

		val, tail, foundEnd := strings.Cut(afterVal, `"`)
		if !foundEnd {
			t.Fatal("malformed <option> tag in #vault-exec-op-select")
		}

		if val == "" {
			t.Fatal("empty <option> value in #vault-exec-op-select")
		}

		ops = append(ops, val)
		rest = tail
	}

	if len(ops) < 5 {
		t.Fatalf("expected at least 5 rendered read options in vault.html, got %v", ops)
	}

	catalog, err := loadGoogleReadCatalog()
	if err != nil {
		t.Fatal(err)
	}

	policyEngine := &guestCustodyEngine{catalog: catalog}
	seen := make(map[string]bool, len(ops))

	for _, op := range ops {
		seen[op] = true

		provider := ProviderGoogle
		if strings.HasPrefix(op, "m365_") {
			provider = ProviderM365
		}

		constraints := map[string]string{
			custodyConstraintProvider: string(provider),
			custodyConstraintAccount:  "user@example.test",
			custodyConstraintTool:     op,
		}
		if err := policyEngine.validateReadOpsAndConstraints(provider, "user@example.test", []string{op}, constraints); err != nil {
			t.Errorf("rendered vault.html option %q (provider %s) rejected by compiled read policy: %v", op, provider, err)
		}
	}

	if !seen[toolCalendarListEvents] || !seen[toolM365CalendarEvents] {
		t.Fatalf("expected %q and %q in vault.html options, got %v", toolCalendarListEvents, toolM365CalendarEvents, ops)
	}

	// Prove unsupported calendar names remain rejected by compiled policy.
	if err := policyEngine.validateReadOpsAndConstraints(ProviderGoogle, "user@example.test", []string{"calendar_list"}, map[string]string{
		custodyConstraintProvider: string(ProviderGoogle),
		custodyConstraintAccount:  "user@example.test",
		custodyConstraintTool:     "calendar_list",
	}); err == nil {
		t.Fatal("expected unsupported Google op calendar_list to be rejected by compiled policy")
	}

	if err := policyEngine.validateReadOpsAndConstraints(ProviderM365, "user@example.test", []string{"m365_calendar_list"}, map[string]string{
		custodyConstraintProvider: string(ProviderM365),
		custodyConstraintAccount:  "user@example.test",
		custodyConstraintTool:     "m365_calendar_list",
	}); err == nil {
		t.Fatal("expected unsupported M365 op m365_calendar_list to be rejected by compiled policy")
	}
}
