package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/secrets"
)

const (
	testSentinelUpstreamSecret = "SENTINEL_UPSTREAM_SECRET_999"
	testSentinelGoogleSecret   = "SENTINEL_GOOGLE_SECRET_888"
	testSentinelM365Tenant     = "SENTINEL_M365_TENANT_777"
	testSentinelInternalHost   = "internal-secret-host.local"
)

func newGEOTestServer(t *testing.T, baseURL, resourceURL string) *Server {
	t.Helper()

	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(context.Background(), filepath.Join(t.TempDir(), "geo_tokens.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

	srv, err := NewServer(Config{
		BaseURL:              baseURL,
		ResourceURL:          resourceURL,
		UpstreamIssuer:       DefaultUpstreamIssuer,
		UpstreamClientID:     "workit-mcp",
		UpstreamClientSecret: testSentinelUpstreamSecret,
		GoogleClientID:       "google-client-id-sentinel",
		GoogleClientSecret:   testSentinelGoogleSecret,
		GoogleAPIEndpoint:    "https://" + testSentinelInternalHost,
		M365ClientID:         "m365-client-id-sentinel",
		M365TenantID:         testSentinelM365Tenant,
		MasterKey:            masterKey,
		TokenStore:           store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	return srv
}

func assertNoSecretLeakage(t *testing.T, endpoint, body string) {
	t.Helper()

	for _, secret := range []string{
		testSentinelUpstreamSecret,
		testSentinelGoogleSecret,
		testSentinelM365Tenant,
		testSentinelInternalHost,
		"google-client-id-sentinel",
		"m365-client-id-sentinel",
	} {
		if strings.Contains(body, secret) {
			t.Errorf("%s leaked secret/internal value %q", endpoint, secret)
		}
	}
}

func TestGEO_RobotsTxt(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://selfhost.example.com", "https://selfhost.example.com")

	rec := tokenBrokerRequest(srv, http.MethodGet, "/robots.txt", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt = %d, want 200", rec.Code)
	}

	assertBrowserHeaders(t, rec.Header(), map[string]string{
		"Content-Type":           "text/plain; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          geoPublicCacheValue,
	})

	body := rec.Body.String()
	for _, want := range []string{
		"User-agent: *",
		"User-agent: Googlebot",
		"User-agent: Google-Extended",
		"User-agent: OAI-SearchBot",
		"User-agent: GPTBot",
		"User-agent: ChatGPT-User",
		"User-agent: ClaudeBot",
		"User-agent: Claude-SearchBot",
		"User-agent: PerplexityBot",
		"User-agent: Applebot",
		"Allow: /",
		"Disallow: /oauth/",
		"Disallow: /connections/",
		"Disallow: /mcp",
		"Disallow: /token",
		"Disallow: /register",
		"Sitemap: https://selfhost.example.com/sitemap.xml",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/robots.txt missing %q", want)
		}
	}

	assertNoSecretLeakage(t, "/robots.txt", body)

	headRec := tokenBrokerRequest(srv, http.MethodHead, "/robots.txt", "")
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /robots.txt = %d len=%d, want 200 empty body", headRec.Code, headRec.Body.Len())
	}

	postRec := tokenBrokerRequest(srv, http.MethodPost, "/robots.txt", "")
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /robots.txt = %d Allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}
}

func TestGEO_SitemapXML(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://selfhost.example.com", "https://selfhost.example.com")

	rec := tokenBrokerRequest(srv, http.MethodGet, "/sitemap.xml", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sitemap.xml = %d, want 200", rec.Code)
	}

	assertBrowserHeaders(t, rec.Header(), map[string]string{
		"Content-Type":           "application/xml; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          geoPublicCacheValue,
	})

	var parsed sitemapURLSet
	if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid sitemap XML: %v\n%s", err, rec.Body.String())
	}

	if parsed.XMLNS != "http://www.sitemaps.org/schemas/sitemap/0.9" {
		t.Fatalf("sitemap xmlns = %q", parsed.XMLNS)
	}

	wantLocs := []string{
		"https://selfhost.example.com/",
		"https://selfhost.example.com/llms.txt",
		"https://selfhost.example.com/llms-full.txt",
		"https://selfhost.example.com/privacy",
		"https://selfhost.example.com/terms",
	}

	if len(parsed.URLs) != len(wantLocs) {
		t.Fatalf("sitemap URL count = %d, want %d", len(parsed.URLs), len(wantLocs))
	}

	for i, want := range wantLocs {
		if parsed.URLs[i].Loc != want {
			t.Errorf("sitemap URL[%d] = %q, want %q", i, parsed.URLs[i].Loc, want)
		}
	}

	headRec := tokenBrokerRequest(srv, http.MethodHead, "/sitemap.xml", "")
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /sitemap.xml = %d len=%d", headRec.Code, headRec.Body.Len())
	}

	postRec := tokenBrokerRequest(srv, http.MethodPost, "/sitemap.xml", "")
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /sitemap.xml = %d, want 405", postRec.Code)
	}
}

func TestGEO_LLMsTxtAndFull(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://selfhost.example.com", "https://mcp.example.com")

	rec := tokenBrokerRequest(srv, http.MethodGet, "/llms.txt", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /llms.txt = %d, want 200", rec.Code)
	}

	assertBrowserHeaders(t, rec.Header(), map[string]string{
		"Content-Type":           "text/plain; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          geoPublicCacheValue,
	})

	body := rec.Body.String()
	for _, want := range []string{
		"# Workit by Automagik",
		"Apache-2.0",
		"we unfold",
		"https://mcp.example.com/mcp",
		"https://mcp.example.com/mcp?profile=core",
		"?profile=core",
		"https://mcp.example.com/.well-known/oauth-protected-resource",
		"https://selfhost.example.com/.well-known/oauth-authorization-server",
		"https://id.automagik.si",
		"### Automagik",
		"Settings > Apps",
		"@automagik/workit-dsh",
		"plugins/workit-dsh/",
		"claude mcp add --transport http workit https://mcp.example.com/mcp",
		"Claude Web & Desktop Connectors",
		"ChatGPT Connectors",
		"codex mcp add workit --url https://mcp.example.com/mcp",
		`"serverUrl":"https://mcp.example.com/mcp"`,
		`"url":"https://mcp.example.com/mcp"`,
		"VS Code",
		"~/.cursor/mcp.json",
		"~/.gemini/config/mcp_config.json",
		".agents/mcp_config.json",
		".vscode/mcp.json",
		"Hosted MCP — Read",
		"51 compiled Google Workspace ops",
		"workit_describe",
		"workit_read",
		"slides.presentations.get",
		"slides.presentations.pages.get",
		"Gmail, Drive, Calendar, Docs, Sheets, Slides, Tasks, People",
		"Microsoft 365 (read-only pilot)",
		"Hosted MCP — Remote Workspace Writes",
		"Hosted MCP — Staged Artifact Editing",
		"Hosted MCP — Account Linking",
		"gmail_send",
		"calendar_create_event",
		"workit_docx_track_replace",
		"workit_artifact_upload",
		"workit_connect_provider",
		"workit_apply",
		"10 compiled Google Workspace ops",
		"Microsoft 365 remains read-only",
		"Native CLI (`wk`) — Extended Workspace & Local Tools",
		"read-only Groups and Time",
		"PDF conversion via LibreOffice",
		"`wk slides`",
		"`create-from-markdown`",
		"`list-slides`",
		"`read-slide`",
		"`add-slide`",
		"`replace-slide`",
		"`update-notes`",
		"`delete-slide`",
		"`export`",
		"OOXML DOCX",
		"RFC 8628",
		"wk auth id-login --resource https://mcp.example.com",
		"wk auth id-login --device-code --resource https://mcp.example.com",
		"requires `BaseURL` and `ResourceURL` to share the same origin",
		"does not print a raw bearer token",
		"starts browser provider consent",
		"at+jwt",
		"resource=https://mcp.example.com",
		"Authorization: Bearer <token>",
		"https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh",
		"wk auth id-login",
		"wk auth connect google",
		"ghcr.io/automagik-si/workit",
		"https://automagik.si/llms.txt",
		"https://weunfold.ai/llms.txt",
		"https://selfhost.example.com/privacy",
		"https://selfhost.example.com/terms",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/llms.txt missing %q", want)
		}
	}

	for _, forbidden := range []string{
		"~/.gemini/antigravity-cli/mcp_config.json",
		"Native CLI (`wk`) — Full Read & Write",
		"--server https://selfhost.example.com",
		"NOT yet exposed as hosted MCP write tools",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("/llms.txt must not contain %q", forbidden)
		}
	}

	assertNoSecretLeakage(t, "/llms.txt", body)

	fullRec := tokenBrokerRequest(srv, http.MethodGet, "/llms-full.txt", "")
	if fullRec.Code != http.StatusOK {
		t.Fatalf("GET /llms-full.txt = %d, want 200", fullRec.Code)
	}

	fullBody := fullRec.Body.String()
	if len(fullBody) <= len(body) {
		t.Fatalf("/llms-full.txt (%d bytes) should expand beyond /llms.txt (%d bytes)", len(fullBody), len(body))
	}

	for _, tool := range srv.tools.list(mcpProfileFull) {
		if !strings.Contains(fullBody, "`"+tool.Name+"`") {
			t.Errorf("/llms-full.txt missing tool %q", tool.Name)
		}
	}

	for _, want := range []string{
		"--read-only",
		"--dry-run",
		"does not block offline local `wk docx` file writes",
		"does not prevent offline local `wk docx` file writes",
		"--command-tier",
		"Allowlists specific top-level command groups",
		"WK_MCP_RESOURCE_URL",
		"WK_MCP_MASTER_KEY",
		"WK_MCP_SECRETS_DIR",
		"Hosted MCP — Read",
		"Hosted MCP — Remote Workspace Writes",
		"Hosted MCP — Staged Artifact Editing",
		"Hosted MCP — Account Linking",
		"Native CLI (`wk`) — Extended Workspace & Local Tools",
		"### Automagik",
		"Settings > Apps",
		"@automagik/workit-dsh",
		"plugins/workit-dsh/",
		"wk auth id-login --resource https://mcp.example.com",
		"wk auth id-login --device-code --resource https://mcp.example.com",
		"resource=https://mcp.example.com",
	} {
		if !strings.Contains(fullBody, want) {
			t.Errorf("/llms-full.txt missing %q", want)
		}
	}

	assertNoSecretLeakage(t, "/llms-full.txt", fullBody)

	for _, path := range []string{"/llms.txt", "/llms-full.txt"} {
		headRec := tokenBrokerRequest(srv, http.MethodHead, path, "")
		if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
			t.Fatalf("HEAD %s = %d len=%d", path, headRec.Code, headRec.Body.Len())
		}

		postRec := tokenBrokerRequest(srv, http.MethodPost, path, "")
		if postRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d, want 405", path, postRec.Code)
		}
	}

	t.Run("default hosted resource omits --resource flag", func(t *testing.T) {
		t.Parallel()

		defaultSrv := newGEOTestServer(t, DefaultResourceURL, DefaultResourceURL)

		defaultRec := tokenBrokerRequest(defaultSrv, http.MethodGet, "/llms.txt", "")
		if defaultRec.Code != http.StatusOK {
			t.Fatalf("GET /llms.txt = %d, want 200", defaultRec.Code)
		}

		defaultBody := defaultRec.Body.String()
		if strings.Contains(defaultBody, "--resource "+DefaultResourceURL) {
			t.Errorf("default deployment /llms.txt should not repeat --resource %s", DefaultResourceURL)
		}

		if strings.Contains(defaultBody, "--server ") {
			t.Error("default deployment /llms.txt should not add --server flag")
		}
	})

	t.Run("path-based self-hosted resource includes --resource and --server", func(t *testing.T) {
		t.Parallel()

		pathSrv := newGEOTestServer(t, "https://api.example", "https://api.example/mcp")

		pathRec := tokenBrokerRequest(pathSrv, http.MethodGet, "/llms.txt", "")
		if pathRec.Code != http.StatusOK {
			t.Fatalf("GET /llms.txt = %d, want 200", pathRec.Code)
		}

		pathBody := pathRec.Body.String()
		for _, want := range []string{
			"wk auth id-login --resource https://api.example/mcp",
			"wk auth id-login --device-code --resource https://api.example/mcp",
			"\nwk auth connect google --server https://api.example\n",
			"\nwk auth connect google --server https://api.example # starts browser provider consent\n",
		} {
			if !strings.Contains(pathBody, want) {
				t.Errorf("path-based /llms.txt missing %q", want)
			}
		}
	})

	connectCases := []struct {
		name        string
		baseURL     string
		resourceURL string
		wantLines   []string
		forbid      []string
	}{
		{
			name:        "identical default urls omit --server",
			baseURL:     DefaultResourceURL,
			resourceURL: DefaultResourceURL,
			wantLines: []string{
				"\nwk auth id-login               # interactive browser login\n",
				"\nwk auth id-login --device-code # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google\n",
				"\nwk auth connect google # starts browser provider consent\n",
			},
			forbid: []string{
				"--server ",
				"requires `BaseURL` and `ResourceURL` to share the same origin",
			},
		},
		{
			name:        "identical custom urls omit --server",
			baseURL:     "https://api.example",
			resourceURL: "https://api.example",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google\n",
				"\nwk auth connect google # starts browser provider consent\n",
			},
			forbid: []string{
				"--server ",
				"requires `BaseURL` and `ResourceURL` to share the same origin",
			},
		},
		{
			name:        "same-path https default port in resource emits --server",
			baseURL:     "https://api.example",
			resourceURL: "https://api.example:443",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example:443               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example:443 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://api.example\n",
				"\nwk auth connect google --server https://api.example # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path https default port in base emits --server",
			baseURL:     "https://api.example:443",
			resourceURL: "https://api.example",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://api.example:443\n",
				"\nwk auth connect google --server https://api.example:443 # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path http loopback default port in resource emits --server",
			baseURL:     "http://127.0.0.1",
			resourceURL: "http://127.0.0.1:80",
			wantLines: []string{
				"\nwk auth id-login --resource http://127.0.0.1:80               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource http://127.0.0.1:80 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server http://127.0.0.1\n",
				"\nwk auth connect google --server http://127.0.0.1 # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path http loopback default port in base emits --server",
			baseURL:     "http://127.0.0.1:80",
			resourceURL: "http://127.0.0.1",
			wantLines: []string{
				"\nwk auth id-login --resource http://127.0.0.1               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource http://127.0.0.1 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server http://127.0.0.1:80\n",
				"\nwk auth connect google --server http://127.0.0.1:80 # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path leading-zero port in resource emits --server",
			baseURL:     "https://api.example:8443",
			resourceURL: "https://api.example:08443",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example:08443               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example:08443 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://api.example:8443\n",
				"\nwk auth connect google --server https://api.example:8443 # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path leading-zero port in base emits --server",
			baseURL:     "https://api.example:08443",
			resourceURL: "https://api.example:8443",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example:8443               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example:8443 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://api.example:08443\n",
				"\nwk auth connect google --server https://api.example:08443 # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path equivalent ipv6 loopback spellings emit --server",
			baseURL:     "http://[::1]",
			resourceURL: "http://[0:0:0:0:0:0:0:1]:80",
			wantLines: []string{
				"\nwk auth id-login --resource http://[0:0:0:0:0:0:0:1]:80               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource http://[0:0:0:0:0:0:0:1]:80 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server http://[::1]\n",
				"\nwk auth connect google --server http://[::1] # starts browser provider consent\n",
			},
		},
		{
			name:        "same-path equivalent idna host spellings emit --server",
			baseURL:     "https://xn--bcher-kva.example",
			resourceURL: "https://b\u00fccher.example",
			wantLines: []string{
				"\nwk auth id-login --resource https://b\u00fccher.example               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://b\u00fccher.example # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://xn--bcher-kva.example\n",
				"\nwk auth connect google --server https://xn--bcher-kva.example # starts browser provider consent\n",
			},
		},
		{
			name:        "default port resource with mcp path",
			baseURL:     "https://api.example",
			resourceURL: "https://api.example:443/mcp",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example:443/mcp               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example:443/mcp # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://api.example\n",
				"\nwk auth connect google --server https://api.example # starts browser provider consent\n",
			},
		},
		{
			name:        "base url with path prefix and root resource",
			baseURL:     "https://api.example/workit",
			resourceURL: "https://api.example",
			wantLines: []string{
				"\nwk auth id-login --resource https://api.example               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://api.example # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google --server https://api.example/workit\n",
				"\nwk auth connect google --server https://api.example/workit # starts browser provider consent\n",
			},
		},
		{
			name:        "cross-origin base and resource omits --server and notes requirement",
			baseURL:     "https://api.example",
			resourceURL: "https://other.example",
			wantLines: []string{
				"\nwk auth id-login --resource https://other.example               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://other.example # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google\n",
				"\nwk auth connect google # starts browser provider consent\n",
				"requires `BaseURL` and `ResourceURL` to share the same origin",
			},
			forbid: []string{
				"--server https://api.example",
				"--server ",
			},
		},
		{
			name:        "mixed ip literal and numeric idna host omits --server and notes requirement",
			baseURL:     "https://192.0.2.1",
			resourceURL: "https://192%E3%80%820%E3%80%822%E3%80%821/mcp",
			wantLines: []string{
				"\nwk auth id-login --resource https://192%E3%80%820%E3%80%822%E3%80%821/mcp               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://192%E3%80%820%E3%80%822%E3%80%821/mcp # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google\n",
				"\nwk auth connect google # starts browser provider consent\n",
				"requires `BaseURL` and `ResourceURL` to share the same origin",
			},
			forbid: []string{
				"--server https://192.0.2.1",
				"--server ",
			},
		},
		{
			name:        "mixed numeric idna host and ip literal omits --server and notes requirement",
			baseURL:     "https://192%E3%80%820%E3%80%822%E3%80%821",
			resourceURL: "https://192.0.2.1/mcp",
			wantLines: []string{
				"\nwk auth id-login --resource https://192.0.2.1/mcp               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource https://192.0.2.1/mcp # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google\n",
				"\nwk auth connect google # starts browser provider consent\n",
				"requires `BaseURL` and `ResourceURL` to share the same origin",
			},
			forbid: []string{
				"--server https://192%E3%80%820%E3%80%822%E3%80%821",
				"--server ",
			},
		},
		{
			name:        "ipv4-mapped ipv6 and ipv4 omits --server and notes requirement",
			baseURL:     "http://[::ffff:127.0.0.1]",
			resourceURL: "http://127.0.0.1",
			wantLines: []string{
				"\nwk auth id-login --resource http://127.0.0.1               # interactive browser login\n",
				"\nwk auth id-login --device-code --resource http://127.0.0.1 # headless / server agents (RFC 8628)\n",
				"\nwk auth connect google\n",
				"\nwk auth connect google # starts browser provider consent\n",
				"requires `BaseURL` and `ResourceURL` to share the same origin",
			},
			forbid: []string{
				"--server ",
			},
		},
	}

	for _, tc := range connectCases {
		t.Run("connect commands/"+tc.name, func(t *testing.T) {
			t.Parallel()

			caseSrv := newGEOTestServer(t, tc.baseURL, tc.resourceURL)

			for _, docPath := range []string{"/llms.txt", "/llms-full.txt"} {
				docRec := tokenBrokerRequest(caseSrv, http.MethodGet, docPath, "")
				if docRec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", docPath, docRec.Code)
				}

				docBody := docRec.Body.String()
				for _, want := range tc.wantLines {
					if !strings.Contains(docBody, want) {
						t.Errorf("%s missing %q", docPath, want)
					}
				}

				for _, forbidden := range tc.forbid {
					if strings.Contains(docBody, forbidden) {
						t.Errorf("%s must not contain %q", docPath, forbidden)
					}
				}
			}

			mdReq := httptest.NewRequest(http.MethodGet, "/", nil)
			mdReq.Header.Set("Accept", "text/markdown")

			mdRec := httptest.NewRecorder()
			caseSrv.Handler().ServeHTTP(mdRec, mdReq)

			if mdRec.Code != http.StatusOK {
				t.Fatalf("GET / (markdown) = %d, want 200", mdRec.Code)
			}

			mdBody := mdRec.Body.String()
			for _, want := range tc.wantLines {
				if !strings.Contains(mdBody, want) {
					t.Errorf("GET / (markdown) missing %q", want)
				}
			}

			for _, forbidden := range tc.forbid {
				if strings.Contains(mdBody, forbidden) {
					t.Errorf("GET / (markdown) must not contain %q", forbidden)
				}
			}
		})
	}
}

func TestGEO_MCPServerCard(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://selfhost.example.com", "https://mcp.example.com")
	registered := srv.tools.list(mcpProfileFull)

	for _, path := range []string{"/.well-known/mcp.json", "/.well-known/mcp/server-card.json"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, rec.Code)
			}

			assertBrowserHeaders(t, rec.Header(), map[string]string{
				"Content-Type":                "application/json; charset=utf-8",
				"Access-Control-Allow-Origin": "*",
				"X-Content-Type-Options":      "nosniff",
				"Cache-Control":               geoPublicCacheValue,
			})

			assertNoSecretLeakage(t, path, rec.Body.String())

			var card mcpServerCard
			if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
				t.Fatalf("GET %s invalid JSON: %v", path, err)
			}

			if card.Name != serverCardName || card.Title != serverCardTitle {
				t.Errorf("card identity = %q / %q", card.Name, card.Title)
			}

			if card.ProtocolVersion != mcpProtocolVersion || card.Transport != "streamable-http" {
				t.Errorf("card protocol/transport = %q / %q", card.ProtocolVersion, card.Transport)
			}

			if card.Endpoint != "https://mcp.example.com/mcp" {
				t.Errorf("card endpoint = %q, want https://mcp.example.com/mcp", card.Endpoint)
			}

			if card.Authentication.Type != "oauth2.1" ||
				card.Authentication.ProtectedResourceMetadata != "https://mcp.example.com/.well-known/oauth-protected-resource" ||
				card.Authentication.AuthorizationServerMetadata != "https://selfhost.example.com/.well-known/oauth-authorization-server" {
				t.Errorf("unexpected auth metadata: %+v", card.Authentication)
			}

			if card.DocumentationURL != "https://selfhost.example.com/" ||
				card.LLMsTxtURL != "https://selfhost.example.com/llms.txt" ||
				card.RepositoryURL != workitRepoURL ||
				card.License != "Apache-2.0" {
				t.Errorf("unexpected links/license: %+v", card)
			}

			if len(card.Tools) != len(registered) || len(card.Tools) == 0 {
				t.Fatalf("card tools count = %d, want %d", len(card.Tools), len(registered))
			}

			for i, tool := range card.Tools {
				if tool.Name != registered[i].Name || tool.Description != registered[i].Description {
					t.Errorf("tool[%d] = %+v, want %q", i, tool, registered[i].Name)
				}
			}

			headRec := tokenBrokerRequest(srv, http.MethodHead, path, "")
			if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 ||
				headRec.Header().Get("Access-Control-Allow-Origin") != "*" {
				t.Fatalf("HEAD %s = %d len=%d cors=%q", path, headRec.Code, headRec.Body.Len(),
					headRec.Header().Get("Access-Control-Allow-Origin"))
			}

			postRec := tokenBrokerRequest(srv, http.MethodPost, path, "")
			if postRec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST %s = %d, want 405", path, postRec.Code)
			}
		})
	}
}

func TestGEO_ProtectedResourceMetadataURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		resourceURL string
		want        string
	}{
		{
			name:        "origin only",
			resourceURL: "https://workit.automagik.si",
			want:        "https://workit.automagik.si/.well-known/oauth-protected-resource",
		},
		{
			name:        "origin with trailing slash",
			resourceURL: "https://workit.automagik.si/",
			want:        "https://workit.automagik.si/.well-known/oauth-protected-resource",
		},
		{
			name:        "mcp path",
			resourceURL: "https://api.example/mcp",
			want:        "https://api.example/.well-known/oauth-protected-resource/mcp",
		},
		{
			name:        "mcp path with trailing slash",
			resourceURL: "https://api.example/mcp/",
			want:        "https://api.example/.well-known/oauth-protected-resource/mcp",
		},
		{
			name:        "nested path with trailing slash",
			resourceURL: "https://api.example/v1/mcp/",
			want:        "https://api.example/.well-known/oauth-protected-resource/v1/mcp",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := protectedResourceMetadataURL(tc.resourceURL)
			if got != tc.want {
				t.Errorf("protectedResourceMetadataURL(%q) = %q, want %q", tc.resourceURL, got, tc.want)
			}
		})
	}
}

func TestGEO_FollowPublishedProtectedResourceMetadata(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		baseURL      string
		resourceURL  string
		wantMetadata string
		wantResource string
	}{
		{
			name:         "origin only",
			baseURL:      "https://workit.automagik.si",
			resourceURL:  "https://workit.automagik.si",
			wantMetadata: "https://workit.automagik.si/.well-known/oauth-protected-resource",
			wantResource: "https://workit.automagik.si",
		},
		{
			name:         "path bearing mcp",
			baseURL:      "https://api.example",
			resourceURL:  "https://api.example/mcp",
			wantMetadata: "https://api.example/.well-known/oauth-protected-resource/mcp",
			wantResource: "https://api.example/mcp",
		},
		{
			name:         "path bearing mcp trailing slash",
			baseURL:      "https://api.example",
			resourceURL:  "https://api.example/mcp/",
			wantMetadata: "https://api.example/.well-known/oauth-protected-resource/mcp",
			wantResource: "https://api.example/mcp",
		},
		{
			name:         "custom nested path",
			baseURL:      "https://api.example",
			resourceURL:  "https://api.example/v1/mcp",
			wantMetadata: "https://api.example/.well-known/oauth-protected-resource/v1/mcp",
			wantResource: "https://api.example/v1/mcp",
		},
	}

	followAndVerify := func(t *testing.T, srv *Server, publishedURL, wantMetadata, wantResource string) {
		t.Helper()

		if publishedURL != wantMetadata {
			t.Fatalf("published protectedResourceMetadata = %q, want %q", publishedURL, wantMetadata)
		}

		parsed, err := url.Parse(publishedURL)
		if err != nil {
			t.Fatalf("parse published URL %q: %v", publishedURL, err)
		}

		metaRec := tokenBrokerRequest(srv, http.MethodGet, parsed.RequestURI(), "")
		if metaRec.Code != http.StatusOK {
			t.Fatalf("GET %s (from %q) = %d, want 200", parsed.RequestURI(), publishedURL, metaRec.Code)
		}

		var meta struct {
			Resource string `json:"resource"`
		}
		if err := json.Unmarshal(metaRec.Body.Bytes(), &meta); err != nil {
			t.Fatalf("decode %s JSON: %v", parsed.RequestURI(), err)
		}

		if meta.Resource != wantResource {
			t.Errorf("protected resource metadata resource = %q, want %q", meta.Resource, wantResource)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := newGEOTestServer(t, tc.baseURL, tc.resourceURL)

			// Follow published URL from both MCP server card endpoints.
			for _, cardPath := range []string{"/.well-known/mcp.json", "/.well-known/mcp/server-card.json"} {
				rec := tokenBrokerRequest(srv, http.MethodGet, cardPath, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", cardPath, rec.Code)
				}

				var card mcpServerCard
				if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
					t.Fatalf("decode %s: %v", cardPath, err)
				}

				followAndVerify(t, srv, card.Authentication.ProtectedResourceMetadata, tc.wantMetadata, tc.wantResource)
			}

			// Extract and follow published URL from /llms.txt and /llms-full.txt.
			const prefix = "- **Protected Resource Metadata**: `"

			for _, docPath := range []string{"/llms.txt", "/llms-full.txt"} {
				rec := tokenBrokerRequest(srv, http.MethodGet, docPath, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", docPath, rec.Code)
				}

				_, after, ok := strings.Cut(rec.Body.String(), prefix)
				if !ok {
					t.Fatalf("%s missing %q", docPath, prefix)
				}

				publishedURL, _, ok := strings.Cut(after, "`")
				if !ok {
					t.Fatalf("%s missing closing backtick for Protected Resource Metadata", docPath)
				}

				followAndVerify(t, srv, publishedURL, tc.wantMetadata, tc.wantResource)
			}
		})
	}
}

func TestGEO_LandingHeadJSONLDAndCSP(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://workit.automagik.si", "https://workit.automagik.si")

	rec := tokenBrokerRequest(srv, http.MethodGet, "/", "")
	assertBrowserPage(t, rec, http.StatusOK, false)

	body := rec.Body.String()
	assertBrowserBody(t, body,
		`<meta name="description" content="`,
		`<link rel="canonical" href="https://workit.automagik.si/">`,
		`<meta property="og:type" content="website">`,
		`<meta property="og:site_name" content="Workit by Automagik">`,
		`<meta property="og:title" content="Workit MCP">`,
		`<meta property="og:description" content="`,
		`<meta property="og:url" content="https://workit.automagik.si/">`,
		`<meta property="og:image" content="https://workit.automagik.si/assets/icon.png">`,
		`<meta name="twitter:card" content="summary">`,
		`<meta name="twitter:title" content="Workit MCP">`,
		`<meta name="twitter:description" content="`,
		`claude mcp add --transport http workit https://workit.automagik.si/mcp`,
		`codex mcp add workit --url https://workit.automagik.si/mcp`,
		`https://github.com/automagik-si/workit`,
		`href="/llms.txt"`,
		`href="/.well-known/mcp.json"`,
		`href="/privacy"`,
		`href="/terms"`,
	)

	if strings.Contains(body, `noindex`) {
		t.Fatal("landing page must not include noindex")
	}

	assertNoSecretLeakage(t, "/", body)

	const marker = `<script type="application/ld+json">`

	_, after, ok := strings.Cut(body, marker)
	if !ok {
		t.Fatal("landing page missing application/ld+json block")
	}

	rawJSON, _, ok := strings.Cut(after, `</script>`)
	if !ok {
		t.Fatal("landing page missing closing </script> for JSON-LD")
	}

	var doc struct {
		Context string           `json:"@context"`
		Graph   []map[string]any `json:"@graph"`
	}

	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		t.Fatalf("invalid JSON-LD on /: %v\n%s", err, rawJSON)
	}

	if doc.Context != "https://schema.org" {
		t.Fatalf("JSON-LD @context = %q, want https://schema.org", doc.Context)
	}

	types := make(map[string]map[string]any, len(doc.Graph))
	for _, node := range doc.Graph {
		if typ, isStr := node["@type"].(string); isStr {
			types[typ] = node
		}
	}

	org, hasOrg := types["Organization"]
	if !hasOrg || org["name"] != "Automagik" || org["legalName"] != "Namastex Labs" {
		t.Fatalf("JSON-LD missing expected Organization node: %+v", org)
	}

	soft, hasSoft := types["SoftwareApplication"]
	if !hasSoft || soft["name"] != "Workit" || soft["applicationCategory"] != "DeveloperApplication" ||
		soft["codeRepository"] != workitRepoURL {
		t.Fatalf("JSON-LD missing expected SoftwareApplication node: %+v", soft)
	}

	faq, hasFAQ := types["FAQPage"]
	if !hasFAQ {
		t.Fatal("JSON-LD missing FAQPage node")
	}

	entities, ok := faq["mainEntity"].([]any)
	if !ok || len(entities) != 4 {
		t.Fatalf("JSON-LD FAQPage mainEntity count = %d, want 4", len(entities))
	}

	for _, path := range []string{"/privacy", "/terms"} {
		pageRec := tokenBrokerRequest(srv, http.MethodGet, path, "")
		assertBrowserPage(t, pageRec, http.StatusOK, false)

		pageBody := pageRec.Body.String()
		assertBrowserBody(t, pageBody,
			`<meta name="description" content="`,
			`<link rel="canonical" href="https://workit.automagik.si`+path+`">`,
			`<link rel="alternate" type="text/markdown" href="/llms.txt" title="LLM Documentation">`,
			`<link rel="service-desc" type="application/json" href="/.well-known/mcp.json" title="MCP Server Card">`,
			`<meta property="og:title" content="`,
		)

		if strings.Contains(pageBody, "<script") {
			t.Errorf("%s should not embed script tags", path)
		}

		if strings.Contains(pageBody, "noindex") {
			t.Errorf("%s should not include noindex", path)
		}
	}
}

func TestGEO_HomeContentNegotiationAndDiscoveryLinks(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, "https://workit.automagik.si", "https://workit.automagik.si")

	llmsRec := tokenBrokerRequest(srv, http.MethodGet, "/llms.txt", "")
	if llmsRec.Code != http.StatusOK {
		t.Fatalf("GET /llms.txt = %d, want 200", llmsRec.Code)
	}

	wantMarkdownBody := llmsRec.Body.String()

	homeRequest := func(method string, acceptHeaders ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/", nil)
		for _, hdr := range acceptHeaders {
			req.Header.Add("Accept", hdr)
		}

		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		return rec
	}

	// 1. Default and browser Accept headers return HTML with Vary: Accept and <link> discovery tags.
	htmlCases := []struct {
		name   string
		accept []string
	}{
		{name: "no accept header"},
		{name: "browser default", accept: []string{"text/html,application/xhtml+xml,*/*;q=0.8"}},
		{name: "wildcard only", accept: []string{"*/*"}},
		{name: "text wildcard only", accept: []string{"text/*"}},
		{name: "html higher weight than markdown", accept: []string{"text/html;q=1.0, text/markdown;q=0.5"}},
		{name: "xhtml higher weight than markdown", accept: []string{"application/xhtml+xml;q=0.9, text/markdown;q=0.5"}},
		{name: "markdown rejected with q=0", accept: []string{"text/markdown;q=0"}},
		{name: "markdown rejected with q=0.000", accept: []string{"text/markdown;q=0.000"}},
		{name: "markdown rejected with q=0.", accept: []string{"text/markdown;q=0."}},
		{name: "markdown invalid q ignored", accept: []string{"text/markdown;q=invalid"}},
		{name: "markdown q above 1 ignored", accept: []string{"text/markdown;q=1.5"}},
		{name: "markdown negative q ignored", accept: []string{"text/markdown;q=-0.5"}},
		{name: "markdown NaN q ignored", accept: []string{"text/markdown;q=NaN"}},
		{name: "markdown invalid qvalue leading zero 01", accept: []string{"text/markdown;q=01"}},
		{name: "markdown invalid qvalue 4 digits 0.1234", accept: []string{"text/markdown;q=0.1234"}},
		{name: "markdown invalid qvalue float rounding 1.00000000000000001", accept: []string{"text/markdown;q=1.00000000000000001"}},
		{name: "markdown invalid quoted qvalue", accept: []string{`text/markdown;q="0.9"`}},
		{name: "quoted comma before q=0", accept: []string{`text/markdown;note="a,b";q=0, text/html;q=0.8`}},
		{name: "quoted semicolon q=1 before q=0", accept: []string{`text/markdown;note="a;q=1;b";q=0, text/html;q=0.8`}},
		{name: "quoted text/markdown inside application/json", accept: []string{`application/json;note="x,text/markdown,y", text/html`}},
		{name: "escaped quote inside quoted parameter hides markdown", accept: []string{`application/json;note="a\"b,text/markdown", text/html`}},
		{name: "escaped quote inside quoted parameter hides semicolon q=1", accept: []string{`text/markdown;note="a\"b;q=1";q=0, text/html;q=0.8`}},
		{name: "escaped backslash before closing quote", accept: []string{`text/markdown;note="a\\";q=0, text/html;q=0.8`}},
		{name: "text wildcard higher weight than markdown", accept: []string{"text/markdown;q=0.3, text/*;q=0.8"}},
		{name: "any wildcard higher weight than markdown", accept: []string{"text/markdown;q=0.3, */*;q=0.8"}},
		{name: "markdown non-utf8 charset rejected alongside html", accept: []string{"text/html, text/markdown;charset=iso-8859-1"}},
		{name: "markdown non-utf8 charset alone rejected", accept: []string{"text/markdown;charset=iso-8859-1"}},
		{name: "markdown non-utf8 charset after q rejected", accept: []string{"text/markdown;q=1;charset=iso-8859-1, text/html;q=0.8"}},
		{name: "specific utf-8 markdown q=0 overrides bare markdown", accept: []string{"text/markdown;charset=utf-8;q=0, text/markdown;q=0.9"}},
		{name: "specific utf-8 markdown after q=0 overrides bare markdown", accept: []string{"text/markdown;q=0;charset=utf-8, text/markdown;q=1, text/html;q=0.8"}},
		{name: "unadvertised markdown variant parameter ignored", accept: []string{"text/markdown;q=0, text/markdown;variant=GFM;q=1, text/html;q=0.8"}},
	}

	for _, tc := range htmlCases {
		t.Run("html/"+tc.name, func(t *testing.T) {
			t.Parallel()

			rec := homeRequest(http.MethodGet, tc.accept...)
			assertBrowserPage(t, rec, http.StatusOK, false)

			if gotVary := rec.Header().Get("Vary"); gotVary != "Accept" {
				t.Errorf("Vary = %q, want %q", gotVary, "Accept")
			}

			body := rec.Body.String()
			assertBrowserBody(t, body,
				`<link rel="alternate" type="text/markdown" href="/llms.txt" title="LLM Documentation">`,
				`<link rel="service-desc" type="application/json" href="/.well-known/mcp.json" title="MCP Server Card">`,
			)

			if strings.Contains(body, "noindex") {
				t.Error("HTML home response must not include noindex")
			}

			assertNoSecretLeakage(t, "GET / (html)", body)

			headRec := homeRequest(http.MethodHead, tc.accept...)
			if headRec.Code != http.StatusOK {
				t.Fatalf("HEAD / (html) = %d, want 200", headRec.Code)
			}

			assertBrowserHeaders(t, headRec.Header(), map[string]string{
				"Content-Type":           "text/html; charset=utf-8",
				"X-Content-Type-Options": "nosniff",
				"Vary":                   "Accept",
			})
		})
	}

	// 2. Explicit text/markdown requests with q >= html q return /llms.txt body as text/markdown.
	markdownCases := []struct {
		name   string
		accept []string
	}{
		{name: "exact text/markdown", accept: []string{"text/markdown"}},
		{name: "markdown preferred over html", accept: []string{"text/markdown;q=0.9, text/html;q=0.5"}},
		{name: "equal weight markdown and html", accept: []string{"text/markdown, text/html"}},
		{name: "markdown with html q=0", accept: []string{"text/markdown;q=0.5, text/html;q=0"}},
		{name: "uppercase media type and params", accept: []string{"TEXT/MARKDOWN; charset=utf-8; Q=0.8, text/html;q=0.7"}},
		{name: "quoted uppercase utf-8 charset", accept: []string{`text/markdown;charset="UTF-8"`}},
		{name: "utf-8 charset after q selects markdown", accept: []string{"text/markdown;q=1;charset=utf-8, text/html;q=0.8"}},
		{name: "explicit html lower weight overrides higher text wildcard", accept: []string{"text/markdown;q=0.5, text/html;q=0.2, text/*;q=0.8"}},
		{name: "markdown q=1.000", accept: []string{"text/markdown;q=1.000, text/html;q=0.9"}},
		{name: "markdown q=1.", accept: []string{"text/markdown;q=1., text/html;q=0.9"}},
		{name: "multiple accept headers", accept: []string{"text/html;q=0.5", "text/markdown;q=0.9"}},
		{name: "highest markdown q wins", accept: []string{"text/markdown;q=0.2, text/markdown;q=0.9, text/html;q=0.8"}},
	}

	for _, tc := range markdownCases {
		t.Run("markdown/"+tc.name, func(t *testing.T) {
			t.Parallel()

			rec := homeRequest(http.MethodGet, tc.accept...)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET / (markdown) = %d, want 200", rec.Code)
			}

			assertBrowserHeaders(t, rec.Header(), map[string]string{
				"Content-Type":           "text/markdown; charset=utf-8",
				"X-Content-Type-Options": "nosniff",
				"Cache-Control":          homeMarkdownCacheValue,
				"Vary":                   "Accept",
			})

			body := rec.Body.String()
			if body != wantMarkdownBody {
				t.Errorf("GET / markdown body does not match /llms.txt (got %d bytes, want %d bytes)", len(body), len(wantMarkdownBody))
			}

			assertNoSecretLeakage(t, "GET / (markdown)", body)

			headRec := homeRequest(http.MethodHead, tc.accept...)
			if headRec.Code != http.StatusOK {
				t.Fatalf("HEAD / (markdown) = %d, want 200", headRec.Code)
			}

			assertBrowserHeaders(t, headRec.Header(), map[string]string{
				"Content-Type":           "text/markdown; charset=utf-8",
				"X-Content-Type-Options": "nosniff",
				"Cache-Control":          homeMarkdownCacheValue,
				"Vary":                   "Accept",
			})

			if headRec.Body.Len() != 0 {
				t.Errorf("HEAD / (markdown) body len = %d, want 0", headRec.Body.Len())
			}
		})
	}

	// 3. HEAD / with Accept: text/markdown returns 200, markdown headers, Vary: Accept, and empty body.
	headRec := homeRequest(http.MethodHead, "text/markdown")
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD / (markdown) = %d, want 200", headRec.Code)
	}

	assertBrowserHeaders(t, headRec.Header(), map[string]string{
		"Content-Type":           "text/markdown; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          homeMarkdownCacheValue,
		"Vary":                   "Accept",
	})

	if headRec.Body.Len() != 0 {
		t.Errorf("HEAD / (markdown) body len = %d, want 0", headRec.Body.Len())
	}

	// 4. POST / returns 405 Method Not Allowed with Allow: GET, HEAD.
	postRec := homeRequest(http.MethodPost, "text/markdown")
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST / = %d Allow=%q, want 405 Allow=GET, HEAD", postRec.Code, postRec.Header().Get("Allow"))
	}

	// 5. Preexisting Vary header tokens are preserved across GET and HEAD for both HTML and Markdown.
	varyCases := []struct {
		name     string
		seedVary []string
		wantVary []string
	}{
		{
			name:     "preserves Origin and Accept-Encoding",
			seedVary: []string{"Origin", "Accept-Encoding"},
			wantVary: []string{"Origin", "Accept-Encoding", "Accept"},
		},
		{
			name:     "preserves wildcard",
			seedVary: []string{"*"},
			wantVary: []string{"*"},
		},
		{
			name:     "deduplicates case-insensitive accept",
			seedVary: []string{"Origin, accept"},
			wantVary: []string{"Origin, accept"},
		},
	}

	for _, tc := range varyCases {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, format := range []struct {
				name            string
				accept          string
				wantContentType string
			}{
				{name: "html", accept: "text/html", wantContentType: "text/html; charset=utf-8"},
				{name: "markdown", accept: "text/markdown", wantContentType: "text/markdown; charset=utf-8"},
			} {
				subName := fmt.Sprintf("vary/%s/%s/%s", tc.name, method, format.name)
				t.Run(subName, func(t *testing.T) {
					t.Parallel()

					req := httptest.NewRequest(method, "/", nil)
					req.Header.Set("Accept", format.accept)

					rec := httptest.NewRecorder()
					for _, v := range tc.seedVary {
						rec.Header().Add("Vary", v)
					}

					srv.Handler().ServeHTTP(rec, req)

					if rec.Code != http.StatusOK {
						t.Fatalf("%s / = %d, want 200", method, rec.Code)
					}

					if gotCT := rec.Header().Get("Content-Type"); gotCT != format.wantContentType {
						t.Errorf("Content-Type = %q, want %q", gotCT, format.wantContentType)
					}

					if gotVary := rec.Header().Values("Vary"); !slices.Equal(gotVary, tc.wantVary) {
						t.Errorf("Header.Values(Vary) = %q, want %q", gotVary, tc.wantVary)
					}
				})
			}
		}
	}

	t.Run("addVaryHeader helper edge cases", func(t *testing.T) {
		t.Parallel()

		h := http.Header{}
		addVaryHeader(h, "Origin")
		addVaryHeader(h, "Accept-Encoding")
		addVaryHeader(h, "accept-encoding")
		addVaryHeader(h, "")

		want := []string{"Origin", "Accept-Encoding"}
		if got := h.Values("Vary"); !slices.Equal(got, want) {
			t.Errorf("addVaryHeader Values(Vary) = %q, want %q", got, want)
		}
	})
}

func TestGEO_AuthPagesNoIndex(t *testing.T) {
	t.Parallel()

	srv := newGEOTestServer(t, DefaultResourceURL, DefaultResourceURL)

	// 1. /oauth/authorize consent screen must have noindex, nofollow.
	const redirectURI = "http://127.0.0.1:49153/cb"

	payload, err := json.Marshal(map[string]any{
		"client_name":                "Test Client",
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		t.Fatal(err)
	}

	regReq := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(string(payload)))
	regReq.Header.Set("Content-Type", "application/json")

	regRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(regRec, regReq)

	var client struct {
		ID string `json:"client_id"`
	}

	if decodeErr := json.Unmarshal(regRec.Body.Bytes(), &client); decodeErr != nil || regRec.Code != http.StatusCreated {
		t.Fatalf("register = %d err=%v", regRec.Code, decodeErr)
	}

	_, challenge, err := newPKCEPair()
	if err != nil {
		t.Fatal(err)
	}

	authQuery := url.Values{
		"client_id":             {client.ID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"state-noindex"},
		"scope":                 {scopeRead},
	}

	authRec := tokenBrokerRequest(srv, http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), "")
	assertBrowserPage(t, authRec, http.StatusOK, true)
	assertBrowserBody(t, authRec.Body.String(), `<meta name="robots" content="noindex, nofollow">`)

	// 2. /connections/google/begin consent screen must have noindex, nofollow.
	ro := true

	start, err := srv.connections.startConnection(
		TenantKey{Issuer: "https://issuer.example", Subject: "sub-noindex"},
		ProviderGoogle,
		startConnectionRequest{Services: []string{"gmail"}, Readonly: &ro},
	)
	if err != nil {
		t.Fatal(err)
	}

	beginURL, err := url.Parse(start.AuthURL)
	if err != nil {
		t.Fatal(err)
	}

	beginRec := tokenBrokerRequest(srv, http.MethodGet, beginURL.RequestURI(), "")
	assertBrowserPage(t, beginRec, http.StatusOK, true)
	assertBrowserBody(t, beginRec.Body.String(), `<meta name="robots" content="noindex, nofollow">`)

	// 3. /connections/google/callback result/error page must have noindex, nofollow.
	cbRec := tokenBrokerRequest(srv, http.MethodGet, "/connections/google/callback?error=access_denied", "")
	assertBrowserPage(t, cbRec, http.StatusBadRequest, true)
	assertBrowserBody(t, cbRec.Body.String(), `<meta name="robots" content="noindex, nofollow">`)

	for name, body := range map[string]string{
		"/oauth/authorize":             authRec.Body.String(),
		"/connections/google/begin":    beginRec.Body.String(),
		"/connections/google/callback": cbRec.Body.String(),
	} {
		for _, forbidden := range []string{`rel="alternate"`, `rel="service-desc"`} {
			if strings.Contains(body, forbidden) {
				t.Errorf("%s noindex auth page must not emit %s", name, forbidden)
			}
		}
	}
}

func TestGEO_RepoMetadataAndLicense(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")

	// 1. Validate server.json manifest.
	serverJSONBytes, err := os.ReadFile(filepath.Join(repoRoot, "server.json"))
	if err != nil {
		t.Fatalf("read server.json: %v", err)
	}

	var manifest struct {
		Schema      string `json:"$schema"`
		Name        string `json:"name"`
		Title       string `json:"title"`
		Description string `json:"description"`
		WebsiteURL  string `json:"websiteUrl"`
		Version     string `json:"version"`
		Icons       []struct {
			Src      string   `json:"src"`
			MimeType string   `json:"mimeType"`
			Sizes    []string `json:"sizes"`
		} `json:"icons"`
		Repository struct {
			URL    string `json:"url"`
			Source string `json:"source"`
		} `json:"repository"`
		Remotes []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"remotes"`
		Packages []struct {
			RegistryType string `json:"registryType"`
			Identifier   string `json:"identifier"`
			Transport    struct {
				Type string `json:"type"`
			} `json:"transport"`
		} `json:"packages"`
	}

	if unmarshalErr := json.Unmarshal(serverJSONBytes, &manifest); unmarshalErr != nil {
		t.Fatalf("parse server.json: %v", unmarshalErr)
	}

	if manifest.Schema != "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json" {
		t.Errorf("server.json $schema = %q", manifest.Schema)
	}

	iconBytes, err := os.ReadFile(filepath.Join(repoRoot, "internal", "mcp", "ui", "assets", "icon.png"))
	if err != nil {
		t.Fatalf("read icon.png: %v", err)
	}

	iconCfg, err := png.DecodeConfig(bytes.NewReader(iconBytes))
	if err != nil {
		t.Fatalf("decode icon.png config: %v", err)
	}

	wantIconSize := fmt.Sprintf("%dx%d", iconCfg.Width, iconCfg.Height)
	if len(manifest.Icons) != 1 ||
		manifest.Icons[0].Src != DefaultResourceURL+"/assets/icon.png" ||
		manifest.Icons[0].MimeType != "image/png" ||
		!slices.Equal(manifest.Icons[0].Sizes, []string{wantIconSize}) {
		t.Errorf("server.json icons = %+v, want src=%q mimeType=image/png sizes=[%q]",
			manifest.Icons, DefaultResourceURL+"/assets/icon.png", wantIconSize)
	}

	if manifest.Name != serverCardName || manifest.Title != serverCardTitle {
		t.Errorf("server.json name/title = %q / %q", manifest.Name, manifest.Title)
	}

	if manifest.Version != serverCardVersion {
		t.Errorf("server.json version = %q, want %q", manifest.Version, serverCardVersion)
	}

	if len(manifest.Description) == 0 || len(manifest.Description) > 100 {
		t.Errorf("server.json description length = %d, want 1..100", len(manifest.Description))
	}

	if manifest.WebsiteURL != DefaultResourceURL ||
		manifest.Repository.URL != workitRepoURL ||
		manifest.Repository.Source != "github" {
		t.Errorf("server.json website/repo = %+v", manifest)
	}

	if len(manifest.Remotes) == 0 ||
		manifest.Remotes[0].Type != "streamable-http" ||
		manifest.Remotes[0].URL != "https://workit.automagik.si/mcp" {
		t.Errorf("server.json remotes = %+v", manifest.Remotes)
	}

	if len(manifest.Packages) != 0 {
		t.Errorf("server.json must be remote-only until labeled OCI release exists; got packages = %+v", manifest.Packages)
	}

	var rawManifest map[string]any
	if unmarshalErr := json.Unmarshal(serverJSONBytes, &rawManifest); unmarshalErr != nil {
		t.Fatalf("parse raw server.json: %v", unmarshalErr)
	}

	if _, hasPackages := rawManifest["packages"]; hasPackages {
		t.Error("server.json should omit packages key until labeled OCI release exists")
	}

	// 2. Validate root LICENSE is verbatim Apache-2.0.
	licenseBytes, err := os.ReadFile(filepath.Join(repoRoot, "LICENSE"))
	if err != nil {
		t.Fatalf("read LICENSE: %v", err)
	}

	licenseText := string(licenseBytes)
	trimmedLicense := strings.TrimSpace(licenseText)

	if !strings.HasPrefix(trimmedLicense, "Apache License") ||
		!strings.Contains(licenseText, "Version 2.0, January 2004") ||
		!strings.Contains(licenseText, "Copyright 2026 Namastex Labs") {
		t.Fatal("LICENSE is not Apache License 2.0 with Namastex Labs copyright")
	}

	// 3. Validate root NOTICE preserves upstream MIT attribution.
	noticeBytes, err := os.ReadFile(filepath.Join(repoRoot, "NOTICE"))
	if err != nil {
		t.Fatalf("read NOTICE: %v", err)
	}

	noticeText := string(noticeBytes)
	for _, want := range []string{
		"Workit",
		"Copyright 2026 Namastex Labs",
		"https://automagik.si",
		"Copyright (c) 2025-2026 Peter Steinberger",
		"Permission is hereby granted, free of charge",
		"THE SOFTWARE IS PROVIDED \"AS IS\"",
	} {
		if !strings.Contains(noticeText, want) {
			t.Errorf("NOTICE missing %q", want)
		}
	}

	// 4. Verify stale docs/CNAME is deleted.
	if _, statErr := os.Stat(filepath.Join(repoRoot, "docs", "CNAME")); !os.IsNotExist(statErr) {
		t.Errorf("stale docs/CNAME should be removed (err=%v)", statErr)
	}

	// 5. Validate plugin manifests parse as valid JSON, declare Apache-2.0, carry mcpServers, and stay version-synced.
	type mcpServerManifestEntry struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}

	pluginBytes, err := os.ReadFile(filepath.Join(repoRoot, "plugins", "workit", "plugin.json"))
	if err != nil {
		t.Fatalf("read plugin.json: %v", err)
	}

	var pluginMeta struct {
		Version    string                            `json:"version"`
		License    string                            `json:"license"`
		Keywords   []string                          `json:"keywords"`
		Skills     string                            `json:"skills"`
		MCPServers map[string]mcpServerManifestEntry `json:"mcpServers"`
	}

	if unmarshalErr := json.Unmarshal(pluginBytes, &pluginMeta); unmarshalErr != nil {
		t.Fatalf("parse plugin.json: %v", unmarshalErr)
	}

	if pluginMeta.License != "Apache-2.0" {
		t.Errorf("plugin.json license = %q, want Apache-2.0", pluginMeta.License)
	}

	if pluginMeta.Version != serverCardVersion {
		t.Errorf("plugins/workit/plugin.json version = %q, want %q", pluginMeta.Version, serverCardVersion)
	}

	if pluginMeta.Skills != "./skills" {
		t.Errorf("plugins/workit/plugin.json skills = %q, want ./skills", pluginMeta.Skills)
	} else {
		pluginSkillsDir := filepath.Join(repoRoot, "plugins", "workit", filepath.FromSlash(pluginMeta.Skills))
		for _, wantSkill := range []string{"SKILL.md", "mcp-vs-cli.md"} {
			if _, statErr := os.Stat(filepath.Join(pluginSkillsDir, wantSkill)); statErr != nil {
				t.Errorf("plugins/workit/plugin.json skills path %q missing %s: %v", pluginMeta.Skills, wantSkill, statErr)
			}
		}
	}

	if entry := pluginMeta.MCPServers["workit"]; entry.Type != "http" || entry.URL != "https://workit.automagik.si/mcp" {
		t.Errorf("plugins/workit/plugin.json mcpServers.workit = %+v, want http https://workit.automagik.si/mcp", entry)
	}

	for _, rel := range []string{
		filepath.Join("plugins", "workit", "openclaw.plugin.json"),
		filepath.Join("plugins", "workit", "package.json"),
	} {
		raw, readErr := os.ReadFile(filepath.Join(repoRoot, rel))
		if readErr != nil {
			t.Fatalf("read %s: %v", rel, readErr)
		}

		var obj struct {
			Version string `json:"version"`
		}
		if parseErr := json.Unmarshal(raw, &obj); parseErr != nil {
			t.Fatalf("parse %s: %v", rel, parseErr)
		}

		if obj.Version != serverCardVersion {
			t.Errorf("%s version = %q, want %q", rel, obj.Version, serverCardVersion)
		}
	}

	marketplaceBytes, err := os.ReadFile(filepath.Join(repoRoot, ".claude-plugin", "marketplace.json"))
	if err != nil {
		t.Fatalf("read .claude-plugin/marketplace.json: %v", err)
	}

	var marketplaceMeta struct {
		Plugins []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"plugins"`
	}

	if parseErr := json.Unmarshal(marketplaceBytes, &marketplaceMeta); parseErr != nil {
		t.Fatalf("parse .claude-plugin/marketplace.json: %v", parseErr)
	}

	if len(marketplaceMeta.Plugins) == 0 || marketplaceMeta.Plugins[0].Version != serverCardVersion {
		t.Errorf(".claude-plugin/marketplace.json plugins = %+v, want version %q", marketplaceMeta.Plugins, serverCardVersion)
	}

	claudePluginBytes, err := os.ReadFile(filepath.Join(repoRoot, ".claude-plugin", "plugin.json"))
	if err != nil {
		t.Fatalf("read .claude-plugin/plugin.json: %v", err)
	}

	var claudePluginMeta struct {
		Version    string                            `json:"version"`
		License    string                            `json:"license"`
		Keywords   []string                          `json:"keywords"`
		Skills     []string                          `json:"skills"`
		Commands   []string                          `json:"commands"`
		MCPServers map[string]mcpServerManifestEntry `json:"mcpServers"`
	}

	if unmarshalErr := json.Unmarshal(claudePluginBytes, &claudePluginMeta); unmarshalErr != nil {
		t.Fatalf("parse .claude-plugin/plugin.json: %v", unmarshalErr)
	}

	if claudePluginMeta.License != "Apache-2.0" {
		t.Errorf(".claude-plugin/plugin.json license = %q, want Apache-2.0", claudePluginMeta.License)
	}

	if claudePluginMeta.Version != serverCardVersion {
		t.Errorf(".claude-plugin/plugin.json version = %q, want %q", claudePluginMeta.Version, serverCardVersion)
	}

	if entry := claudePluginMeta.MCPServers["workit"]; entry.Type != "http" || entry.URL != "https://workit.automagik.si/mcp" {
		t.Errorf(".claude-plugin/plugin.json mcpServers.workit = %+v, want http https://workit.automagik.si/mcp", entry)
	}

	if !slices.Contains(claudePluginMeta.Keywords, "mcp") || len(claudePluginMeta.Skills) == 0 || len(claudePluginMeta.Commands) == 0 {
		t.Errorf(".claude-plugin/plugin.json missing expected MCP keywords or skills/commands: %+v", claudePluginMeta)
	}

	var resolvedRouterPath, resolvedMCPVsCLIPath string

	for _, skillEntry := range claudePluginMeta.Skills {
		if !strings.HasPrefix(skillEntry, "./") {
			t.Errorf(".claude-plugin/plugin.json skills entry %q must start with ./", skillEntry)
		}

		resolvedPath := filepath.Join(repoRoot, filepath.FromSlash(skillEntry))

		info, statErr := os.Stat(resolvedPath)
		if statErr != nil {
			t.Errorf(".claude-plugin/plugin.json skills entry %q does not exist on disk: %v", skillEntry, statErr)
			continue
		}

		if info.IsDir() {
			routerCandidate := filepath.Join(resolvedPath, "SKILL.md")
			if _, routerStatErr := os.Stat(routerCandidate); routerStatErr == nil {
				resolvedRouterPath = routerCandidate
			}

			mcpVsCLICandidate := filepath.Join(resolvedPath, "mcp-vs-cli.md")
			if _, mcpStatErr := os.Stat(mcpVsCLICandidate); mcpStatErr == nil {
				resolvedMCPVsCLIPath = mcpVsCLICandidate
			}
		} else {
			switch filepath.Base(resolvedPath) {
			case "SKILL.md":
				resolvedRouterPath = resolvedPath
			case "mcp-vs-cli.md":
				resolvedMCPVsCLIPath = resolvedPath
			}
		}
	}

	if resolvedRouterPath == "" {
		t.Fatalf(".claude-plugin/plugin.json skills %v did not resolve to SKILL.md", claudePluginMeta.Skills)
	}

	if resolvedMCPVsCLIPath == "" {
		t.Fatalf(".claude-plugin/plugin.json skills %v did not resolve to mcp-vs-cli.md", claudePluginMeta.Skills)
	}

	mcpVsCLISkillBytes, err := os.ReadFile(resolvedMCPVsCLIPath)
	if err != nil {
		t.Fatalf("read %s: %v", resolvedMCPVsCLIPath, err)
	}

	mcpVsCLIText := string(mcpVsCLISkillBytes)
	for _, wantFragment := range []string{"?profile=core", "wk sync start <local-path>", "wk auth id-status", "4 running concurrently"} {
		if !strings.Contains(mcpVsCLIText, wantFragment) {
			t.Errorf("mcp-vs-cli.md should document %q", wantFragment)
		}
	}

	if strings.Contains(mcpVsCLIText, "wk drive sync") {
		t.Errorf("mcp-vs-cli.md should not reference invalid command 'wk drive sync'")
	}

	routerSkillBytes, err := os.ReadFile(resolvedRouterPath)
	if err != nil {
		t.Fatalf("read %s: %v", resolvedRouterPath, err)
	}

	if !strings.Contains(string(routerSkillBytes), "`mcp-vs-cli.md`") {
		t.Errorf("SKILL.md missing routing entry for mcp-vs-cli.md")
	}

	// Verify no duplicate .mcp.json exists alongside plugin.json.
	for _, dupRel := range []string{".mcp.json", filepath.Join("plugins", "workit", ".mcp.json")} {
		if _, statErr := os.Stat(filepath.Join(repoRoot, dupRel)); !os.IsNotExist(statErr) {
			t.Errorf("unexpected duplicate %s (err=%v)", dupRel, statErr)
		}
	}

	// 6. Validate .goreleaser.yaml bundles LICENSE and NOTICE and stamps plugin versions before archiving.
	goreleaserBytes, err := os.ReadFile(filepath.Join(repoRoot, ".goreleaser.yaml"))
	if err != nil {
		t.Fatalf("read .goreleaser.yaml: %v", err)
	}

	var goreleaserCfg struct {
		Before struct {
			Hooks []string `yaml:"hooks"`
		} `yaml:"before"`
		Archives []struct {
			ID    string   `yaml:"id"`
			Files []string `yaml:"files"`
		} `yaml:"archives"`
	}

	if unmarshalErr := yaml.Unmarshal(goreleaserBytes, &goreleaserCfg); unmarshalErr != nil {
		t.Fatalf("parse .goreleaser.yaml: %v", unmarshalErr)
	}

	if len(goreleaserCfg.Archives) == 0 {
		t.Fatal(".goreleaser.yaml missing archives config")
	}

	for _, archive := range goreleaserCfg.Archives {
		for _, wantFile := range []string{"LICENSE", "NOTICE", "README.md"} {
			if !slices.Contains(archive.Files, wantFile) {
				t.Errorf(".goreleaser.yaml archive %q files %v missing %q", archive.ID, archive.Files, wantFile)
			}
		}
	}

	hooksJoined := strings.Join(goreleaserCfg.Before.Hooks, "\n")
	for _, wantHookFragment := range []string{
		"workit-plugin_{{ .Version }}.tar.gz",
		".github/scripts/stamp-plugin-version.sh",
		"LICENSE",
		"NOTICE",
	} {
		if !strings.Contains(hooksJoined, wantHookFragment) {
			t.Errorf(".goreleaser.yaml before.hooks missing %q", wantHookFragment)
		}
	}

	stampIdx := -1
	tarIdx := -1

	for i, hook := range goreleaserCfg.Before.Hooks {
		if strings.Contains(hook, ".github/scripts/stamp-plugin-version.sh") {
			stampIdx = i
		}

		if strings.Contains(hook, "tar -czf") {
			tarIdx = i
		}
	}

	if stampIdx < 0 || tarIdx < 0 || stampIdx >= tarIdx {
		t.Errorf(".goreleaser.yaml before.hooks must run stamp-plugin-version.sh before tar -czf (stampIdx=%d, tarIdx=%d)", stampIdx, tarIdx)
	}

	// Execute .github/scripts/stamp-plugin-version.sh against a temporary copy of plugins/workit.
	stampScript := filepath.Join(repoRoot, ".github", "scripts", "stamp-plugin-version.sh")
	stageDir := filepath.Join(t.TempDir(), "workit")

	if mkErr := os.MkdirAll(stageDir, 0o755); mkErr != nil {
		t.Fatalf("mkdir stageDir: %v", mkErr)
	}

	stagedManifests := []string{"plugin.json", "package.json", "openclaw.plugin.json"}
	for _, name := range stagedManifests {
		src, readErr := os.ReadFile(filepath.Join(repoRoot, "plugins", "workit", name))
		if readErr != nil {
			t.Fatalf("read source %s: %v", name, readErr)
		}

		if writeErr := os.WriteFile(filepath.Join(stageDir, name), src, 0o600); writeErr != nil {
			t.Fatalf("write staged %s: %v", name, writeErr)
		}
	}

	stampCmd := exec.CommandContext(t.Context(), stampScript, "v2.261215.99", stageDir)
	if out, runErr := stampCmd.CombinedOutput(); runErr != nil {
		t.Fatalf("stamp-plugin-version.sh failed: %v\n%s", runErr, out)
	}

	for _, name := range stagedManifests {
		stampedPath := filepath.Join(stageDir, name)

		info, statErr := os.Stat(stampedPath)
		if statErr != nil {
			t.Fatalf("stat stamped %s: %v", name, statErr)
		}

		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Errorf("stamped %s mode = %#o, want 0644", name, perm)
		}

		raw, readErr := os.ReadFile(stampedPath)
		if readErr != nil {
			t.Fatalf("read stamped %s: %v", name, readErr)
		}

		var obj struct {
			Version string `json:"version"`
		}
		if parseErr := json.Unmarshal(raw, &obj); parseErr != nil {
			t.Fatalf("parse stamped %s: %v", name, parseErr)
		}

		if obj.Version != "2.261215.99" {
			t.Errorf("stamped %s version = %q, want 2.261215.99", name, obj.Version)
		}
	}

	for _, validVersion := range []string{"v2.261215.99-rc.1+build.01", "1.2.3-0a.1"} {
		okCmd := exec.CommandContext(t.Context(), stampScript, validVersion, stageDir)
		if out, runErr := okCmd.CombinedOutput(); runErr != nil {
			t.Errorf("expected stamp-plugin-version.sh to accept valid semver %q, failed: %v\n%s", validVersion, runErr, out)
		}
	}

	for _, badVersion := range []string{
		"not-a-version",
		"01.2.3",
		"",
		"1.2.3-01",
		"1.2.3-alpha.01",
		"1.2.3-alpha..1",
		"1.2.3-",
		"1.2.3+",
		"1.2.3+build..1",
	} {
		badCmd := exec.CommandContext(t.Context(), stampScript, badVersion, stageDir)
		if out, runErr := badCmd.CombinedOutput(); runErr == nil {
			t.Errorf("expected stamp-plugin-version.sh to reject invalid version %q, succeeded with: %s", badVersion, out)
		}
	}

	// 7. Validate Dockerfile copies LICENSE & NOTICE and declares Apache-2.0 + MCP OCI ownership label.
	dockerfileBytes, err := os.ReadFile(filepath.Join(repoRoot, "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}

	dockerfileText := string(dockerfileBytes)
	for _, wantLine := range []string{
		`org.opencontainers.image.licenses="Apache-2.0"`,
		`io.modelcontextprotocol.server.name="io.github.automagik-si/workit"`,
		`COPY --from=builder /src/LICENSE /LICENSE`,
		`COPY --from=builder /src/NOTICE /NOTICE`,
	} {
		if !strings.Contains(dockerfileText, wantLine) {
			t.Errorf("Dockerfile missing %q", wantLine)
		}
	}

	if strings.Contains(dockerfileText, `org.opencontainers.image.licenses="MIT"`) {
		t.Error("Dockerfile still declares stale MIT license label")
	}

	// 8. Validate OCI workflow mirrors Apache-2.0 and MCP OCI ownership labels.
	ociWorkflowBytes, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "oci.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/oci.yml: %v", err)
	}

	ociWorkflowText := string(ociWorkflowBytes)
	for _, wantFragment := range []string{
		"org.opencontainers.image.licenses=Apache-2.0",
		"io.modelcontextprotocol.server.name=io.github.automagik-si/workit",
	} {
		if !strings.Contains(ociWorkflowText, wantFragment) {
			t.Errorf(".github/workflows/oci.yml missing %q", wantFragment)
		}
	}
}

func TestGEO_ServerVersionSyncAndOverride(t *testing.T) {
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
		ServerVersion:  "v2.261214.9",
		MasterKey:      testMasterKey(t),
		TokenStore:     store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. /.well-known/mcp.json reflects injected version without leading 'v'.
	cardRec := tokenBrokerRequest(srv, http.MethodGet, "/.well-known/mcp.json", "")
	if cardRec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/mcp.json = %d, want 200", cardRec.Code)
	}

	var card mcpServerCard
	if unmarshalErr := json.Unmarshal(cardRec.Body.Bytes(), &card); unmarshalErr != nil {
		t.Fatalf("decode server card: %v", unmarshalErr)
	}

	if card.Version != "2.261214.9" {
		t.Fatalf("server card version = %q, want 2.261214.9", card.Version)
	}

	// 2. Landing page JSON-LD softwareVersion matches injected version.
	homeRec := tokenBrokerRequest(srv, http.MethodGet, "/", "")
	if homeRec.Code != http.StatusOK || !strings.Contains(homeRec.Body.String(), `"softwareVersion":"2.261214.9"`) {
		t.Fatalf("landing JSON-LD missing injected softwareVersion 2.261214.9")
	}

	// 3. MCP initialize serverInfo.version matches injected version.
	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	initReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	initReq.Header.Set("Authorization", "Bearer "+tok)

	initRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(initRec, initReq)

	if initRec.Code != http.StatusOK {
		t.Fatalf("POST /mcp initialize = %d (%s)", initRec.Code, initRec.Body.String())
	}

	var initResp struct {
		Result struct {
			ServerInfo struct {
				Version string `json:"version"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if unmarshalErr := json.Unmarshal(initRec.Body.Bytes(), &initResp); unmarshalErr != nil {
		t.Fatalf("decode initialize response: %v", unmarshalErr)
	}

	if initResp.Result.ServerInfo.Version != "2.261214.9" {
		t.Fatalf("initialize serverInfo.version = %q, want 2.261214.9", initResp.Result.ServerInfo.Version)
	}
}

func TestGEO_ReleaseWorkflowMCPRegistry(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")

	workflowBytes, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/release.yml: %v", err)
	}

	var workflow struct {
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Needs       []string          `yaml:"needs"`
			RunsOn      string            `yaml:"runs-on"`
			Permissions map[string]string `yaml:"permissions"`
			Concurrency struct {
				Group            string `yaml:"group"`
				CancelInProgress *bool  `yaml:"cancel-in-progress"`
			} `yaml:"concurrency"`
			TimeoutMinutes int               `yaml:"timeout-minutes"`
			Env            map[string]string `yaml:"env"`
			Steps          []struct {
				Name string            `yaml:"name"`
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
				Run  string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}

	if unmarshalErr := yaml.Unmarshal(workflowBytes, &workflow); unmarshalErr != nil {
		t.Fatalf("parse .github/workflows/release.yml: %v", unmarshalErr)
	}

	if workflow.Permissions["contents"] != "write" || workflow.Permissions["id-token"] != "" {
		t.Errorf("workflow top-level permissions = %v, want only contents: write", workflow.Permissions)
	}

	job, ok := workflow.Jobs["mcp-registry"]
	if !ok {
		t.Fatal(".github/workflows/release.yml missing mcp-registry job")
	}

	if !slices.Equal(job.Needs, []string{"test"}) {
		t.Errorf("mcp-registry needs = %v, want [test]", job.Needs)
	}

	if job.RunsOn != "blacksmith-4vcpu-ubuntu-2404" {
		t.Errorf("mcp-registry runs-on = %q, want blacksmith-4vcpu-ubuntu-2404", job.RunsOn)
	}

	if len(job.Permissions) != 2 ||
		job.Permissions["contents"] != "read" ||
		job.Permissions["id-token"] != "write" {
		t.Errorf("mcp-registry permissions = %v, want contents: read and id-token: write", job.Permissions)
	}

	wantGroup := "release-mcp-registry-${{ inputs.tag || github.ref_name }}"
	if job.Concurrency.Group != wantGroup ||
		job.Concurrency.CancelInProgress == nil ||
		*job.Concurrency.CancelInProgress {
		t.Errorf("mcp-registry concurrency = %+v, want group=%q cancel-in-progress=false", job.Concurrency, wantGroup)
	}

	if job.TimeoutMinutes != 10 {
		t.Errorf("mcp-registry timeout-minutes = %d, want 10", job.TimeoutMinutes)
	}

	if job.Env["MCP_PUBLISHER_VERSION"] != "1.8.31" {
		t.Errorf("mcp-registry MCP_PUBLISHER_VERSION = %q, want 1.8.31", job.Env["MCP_PUBLISHER_VERSION"])
	}

	if job.Env["MCP_PUBLISHER_SHA256"] != "ad97f2a32da996c6844e8c3d2b93973a6b1970cb5353cf902c94f7283877c88f" {
		t.Errorf("mcp-registry MCP_PUBLISHER_SHA256 = %q, want pinned SHA-256", job.Env["MCP_PUBLISHER_SHA256"])
	}

	if job.Env["RELEASE_TAG"] != "${{ inputs.tag || github.ref_name }}" {
		t.Errorf("mcp-registry RELEASE_TAG = %q", job.Env["RELEASE_TAG"])
	}

	var (
		hasCheckoutTag bool
		runScript      strings.Builder
	)

	for _, step := range job.Steps {
		if step.Uses == "actions/checkout@v4" && step.With["ref"] == "${{ inputs.tag || github.ref_name }}" {
			hasCheckoutTag = true
		}

		if step.Run != "" {
			runScript.WriteString(step.Run)
			runScript.WriteByte('\n')
		}
	}

	if !hasCheckoutTag {
		t.Error("mcp-registry job missing actions/checkout@v4 with ref ${{ inputs.tag || github.ref_name }}")
	}

	joinedRun := runScript.String()
	for _, wantFragment := range []string{
		"https://github.com/modelcontextprotocol/registry/releases/download/v${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_amd64.tar.gz",
		`echo "${MCP_PUBLISHER_SHA256}  ${ARCHIVE}" | sha256sum -c -`,
		`VER="${RELEASE_TAG#v}"`,
		"mcp-publisher validate",
		"mcp-publisher login github-oidc",
		`mcp-publisher publish --skip-existing "${MANIFEST}"`,
	} {
		if !strings.Contains(joinedRun, wantFragment) {
			t.Errorf("mcp-registry steps missing %q", wantFragment)
		}
	}

	for _, forbiddenFragment := range []string{
		"registry.modelcontextprotocol.io/v0/servers",
		"%{http_code}",
	} {
		if strings.Contains(joinedRun, forbiddenFragment) {
			t.Errorf("mcp-registry steps must not include custom curl preflight %q", forbiddenFragment)
		}
	}

	if strings.Index(joinedRun, "sha256sum -c -") >= strings.Index(joinedRun, "tar -xzf") {
		t.Error("mcp-registry must verify sha256sum before extracting tarball")
	}
}

func TestGEO_ReleaseWorkflowSemVerRegex(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")

	workflowBytes, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/release.yml: %v", err)
	}

	const wantPattern = `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`

	_, after, ok := strings.Cut(string(workflowBytes), "SEMVER_RE='")
	if !ok {
		t.Fatal(".github/workflows/release.yml missing SEMVER_RE assignment")
	}

	pattern, _, ok := strings.Cut(after, "'")
	if !ok {
		t.Fatal(".github/workflows/release.yml missing closing quote for SEMVER_RE")
	}

	if pattern != wantPattern {
		t.Fatalf("release.yml SEMVER_RE = %q, want %q", pattern, wantPattern)
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("compile SEMVER_RE %q: %v", pattern, err)
	}

	cases := []struct {
		name string
		tag  string
		want bool
	}{
		{name: "zero triple", tag: "v0.0.0", want: true},
		{name: "standard release", tag: "v2.261214.5", want: true},
		{name: "prerelease", tag: "v1.2.3-rc.1", want: true},
		{name: "build metadata", tag: "v1.2.3+build.42", want: true},
		{name: "prerelease and build", tag: "v1.2.3-alpha.1+exp.sha.5114f85", want: true},
		{name: "leading zero major", tag: "v01.2.3", want: false},
		{name: "leading zero minor", tag: "v1.02.3", want: false},
		{name: "leading zero patch", tag: "v1.2.03", want: false},
		{name: "four parts", tag: "v1.2.3.4", want: false},
		{name: "two parts", tag: "v1.2", want: false},
		{name: "empty prerelease", tag: "v1.2.3-", want: false},
		{name: "empty build metadata", tag: "v1.2.3+", want: false},
		{name: "double v prefix", tag: "vv1.2.3", want: false},
		{name: "empty tag", tag: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ver := strings.TrimPrefix(tc.tag, "v")
			if got := re.MatchString(ver); got != tc.want {
				t.Errorf("SEMVER_RE.MatchString(%q) (from tag %q) = %v, want %v", ver, tc.tag, got, tc.want)
			}
		})
	}
}

type geoRoundTripFunc func(*http.Request) (*http.Response, error)

func (f geoRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func extractGEOConnectServer(t *testing.T, surface, body string) string {
	t.Helper()

	re := regexp.MustCompile(`(?m)^wk auth connect google(?: --server (\S+))?(?: # starts browser provider consent)?$`)
	matches := re.FindAllStringSubmatch(body, -1)

	if len(matches) < 2 {
		t.Fatalf("%s expected at least 2 connect command lines, got %d", surface, len(matches))
	}

	server := matches[0][1]
	for i := 1; i < len(matches); i++ {
		if matches[i][1] != server {
			t.Fatalf("%s inconsistent --server across quick starts: %q vs %q", surface, server, matches[i][1])
		}
	}

	return server
}

func TestGEO_ConnectCommandsMatchCloudConn(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "fixture-keyring-password")
	t.Setenv("WK_ID_SUBJECT", "")

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatalf("secrets.OpenDefault: %v", err)
	}

	cases := []struct {
		name           string
		baseURL        string
		resourceURL    string
		wantSameOrigin bool
		wantServer     string
	}{
		{
			name:           "identical default urls",
			baseURL:        DefaultResourceURL,
			resourceURL:    DefaultResourceURL,
			wantSameOrigin: true,
			wantServer:     "",
		},
		{
			name:           "identical custom urls",
			baseURL:        "https://api.example",
			resourceURL:    "https://api.example",
			wantSameOrigin: true,
			wantServer:     "",
		},
		{
			name:           "case-only host difference stays flag-free",
			baseURL:        "https://API.example",
			resourceURL:    "https://api.example",
			wantSameOrigin: true,
			wantServer:     "",
		},
		{
			name:           "https default port in resource",
			baseURL:        "https://api.example",
			resourceURL:    "https://api.example:443",
			wantSameOrigin: true,
			wantServer:     "https://api.example",
		},
		{
			name:           "https default port in base",
			baseURL:        "https://api.example:443",
			resourceURL:    "https://api.example",
			wantSameOrigin: true,
			wantServer:     "https://api.example:443",
		},
		{
			name:           "http loopback default port in resource",
			baseURL:        "http://127.0.0.1",
			resourceURL:    "http://127.0.0.1:80",
			wantSameOrigin: true,
			wantServer:     "http://127.0.0.1",
		},
		{
			name:           "http loopback default port in base",
			baseURL:        "http://127.0.0.1:80",
			resourceURL:    "http://127.0.0.1",
			wantSameOrigin: true,
			wantServer:     "http://127.0.0.1:80",
		},
		{
			name:           "leading-zero port in resource",
			baseURL:        "https://api.example:8443",
			resourceURL:    "https://api.example:08443",
			wantSameOrigin: true,
			wantServer:     "https://api.example:8443",
		},
		{
			name:           "leading-zero port in base",
			baseURL:        "https://api.example:08443",
			resourceURL:    "https://api.example:8443",
			wantSameOrigin: true,
			wantServer:     "https://api.example:08443",
		},
		{
			name:           "equivalent ipv6 loopback spellings",
			baseURL:        "http://[::1]",
			resourceURL:    "http://[0:0:0:0:0:0:0:1]:80",
			wantSameOrigin: true,
			wantServer:     "http://[::1]",
		},
		{
			name:           "equivalent idna host spellings",
			baseURL:        "https://xn--bcher-kva.example",
			resourceURL:    "https://b\u00fccher.example",
			wantSameOrigin: true,
			wantServer:     "https://xn--bcher-kva.example",
		},
		{
			name:           "default port resource with mcp path",
			baseURL:        "https://api.example",
			resourceURL:    "https://api.example:443/mcp",
			wantSameOrigin: true,
			wantServer:     "https://api.example",
		},
		{
			name:           "prefixed base url with root resource",
			baseURL:        "https://api.example/workit",
			resourceURL:    "https://api.example",
			wantSameOrigin: true,
			wantServer:     "https://api.example/workit",
		},
		{
			name:           "cross-origin hosts",
			baseURL:        "https://api.example",
			resourceURL:    "https://other.example",
			wantSameOrigin: false,
			wantServer:     "",
		},
		{
			name:           "mixed ip literal and numeric idna",
			baseURL:        "https://192.0.2.1",
			resourceURL:    "https://192%E3%80%820%E3%80%822%E3%80%821/mcp",
			wantSameOrigin: false,
			wantServer:     "",
		},
		{
			name:           "mixed numeric idna and ip literal",
			baseURL:        "https://192%E3%80%820%E3%80%822%E3%80%821",
			resourceURL:    "https://192.0.2.1/mcp",
			wantSameOrigin: false,
			wantServer:     "",
		},
		{
			name:           "ipv4-mapped ipv6 and ipv4",
			baseURL:        "http://[::ffff:127.0.0.1]",
			resourceURL:    "http://127.0.0.1",
			wantSameOrigin: false,
			wantServer:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newGEOTestServer(t, tc.baseURL, tc.resourceURL)
			baseClean := strings.TrimRight(tc.baseURL, "/")

			// Verify all three discovery surfaces agree on the emitted --server choice.
			surfaces := map[string]string{}

			for _, docPath := range []string{"/llms.txt", "/llms-full.txt"} {
				rec := tokenBrokerRequest(srv, http.MethodGet, docPath, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", docPath, rec.Code)
				}

				surfaces[docPath] = rec.Body.String()
			}

			mdReq := httptest.NewRequest(http.MethodGet, "/", nil)
			mdReq.Header.Set("Accept", "text/markdown")

			mdRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(mdRec, mdReq)

			if mdRec.Code != http.StatusOK {
				t.Fatalf("GET / (markdown) = %d, want 200", mdRec.Code)
			}

			surfaces["GET / (markdown)"] = mdRec.Body.String()

			var chosenServer string

			first := true

			for surface, body := range surfaces {
				gotServer := extractGEOConnectServer(t, surface, body)
				if gotServer != tc.wantServer {
					t.Errorf("%s emitted --server %q, want %q", surface, gotServer, tc.wantServer)
				}

				if first {
					chosenServer = gotServer
					first = false
				}
			}

			if _, saveErr := automagikid.SaveSession(store, automagikid.LoginResult{
				Issuer:      DefaultUpstreamIssuer,
				Subject:     "fixture-subject",
				Resource:    tc.resourceURL,
				AccessToken: "fixture-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
			}); saveErr != nil {
				t.Fatalf("SaveSession: %v", saveErr)
			}

			ro := true

			startResp, err := srv.connections.startConnection(
				TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "fixture-subject"},
				ProviderGoogle,
				startConnectionRequest{Services: []string{"gmail"}, Readonly: &ro},
			)
			if err != nil {
				t.Fatalf("startConnection: %v", err)
			}

			startBody, err := json.Marshal(startResp)
			if err != nil {
				t.Fatalf("marshal startConnection response: %v", err)
			}

			baseURLParsed, err := url.Parse(baseClean)
			if err != nil {
				t.Fatalf("parse baseURL %q: %v", baseClean, err)
			}

			wantStartPath := strings.TrimRight(baseURLParsed.EscapedPath(), "/") + "/connections/google/start"

			hc := &http.Client{
				Transport: geoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodPost || req.URL.EscapedPath() != wantStartPath {
						return &http.Response{
							StatusCode: http.StatusNotFound,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("not found")),
							Request:    req,
						}, nil
					}

					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(bytes.NewReader(startBody)),
						Request:    req,
					}, nil
				}),
			}

			if !tc.wantSameOrigin {
				if _, crossErr := cloudconn.New(t.Context(), store, baseClean, hc); crossErr == nil {
					t.Fatalf("cloudconn.New(%q) unexpectedly succeeded for cross-origin resource %q", baseClean, tc.resourceURL)
				}

				return
			}

			client, err := cloudconn.New(t.Context(), store, chosenServer, hc)
			if err != nil {
				t.Fatalf("cloudconn.New(server=%q) failed: %v", chosenServer, err)
			}

			gotStart, err := client.Start(t.Context(), cloudconn.Google, cloudconn.StartRequest{})
			if err != nil {
				t.Fatalf("cloudconn.Client.Start(server=%q) failed: %v", chosenServer, err)
			}

			if gotStart.AuthURL != startResp.AuthURL {
				t.Errorf("Start().AuthURL = %q, want %q", gotStart.AuthURL, startResp.AuthURL)
			}

			if chosenServer != "" {
				implicitClient, implicitErr := cloudconn.New(t.Context(), store, "", hc)
				if implicitErr == nil {
					if _, startErr := implicitClient.Start(t.Context(), cloudconn.Google, cloudconn.StartRequest{}); startErr == nil {
						t.Errorf("omitting --server unexpectedly succeeded for base=%q resource=%q", tc.baseURL, tc.resourceURL)
					}
				}
			}
		})
	}
}

func TestGEO_UnconfiguredM365OmittedFromDiscoveryAndServerCard(t *testing.T) {
	t.Parallel()

	m365Tools := []string{
		"m365_outlook_search",
		"m365_outlook_get",
		"m365_calendar_events",
		"m365_calendar_freebusy",
	}
	googleHostedTools := []string{
		"drive_list",
		"drive_search",
		"drive_get",
		"drive_read",
		"gmail_search",
		"gmail_get",
		"gmail_send",
		"calendar_list_events",
		"calendar_create_event",
		"workit_artifact_fetch",
		"workit_artifact_upload",
		"workit_read",
		"workit_apply",
		"workit_describe",
	}

	cases := []struct {
		name               string
		googleID           string
		googleSecret       string
		m365ID             string
		wantCardTools      int
		wantCardDesc       []string
		forbidCardDesc     []string
		forbidCardTools    []string
		wantProse          []string
		forbidProse        []string
		forbidAllFullTools []string
	}{
		{
			name:            "google only omits m365",
			googleID:        "google-cid",
			googleSecret:    "google-csec",
			wantCardTools:   18,
			wantCardDesc:    []string{"Google Workspace", "WK_M365_CLIENT_ID"},
			forbidCardTools: m365Tools,
			wantProse: []string{
				"Microsoft 365",
				"not enabled on this server yet",
				"WK_M365_CLIENT_ID",
				"wk auth connect google",
			},
			forbidProse:        append(append([]string(nil), m365Tools...), "wk auth connect m365"),
			forbidAllFullTools: m365Tools,
		},
		{
			name:            "m365 only omits google",
			m365ID:          "m365-cid",
			wantCardTools:   8,
			wantCardDesc:    []string{"Microsoft 365"},
			forbidCardDesc:  []string{"Google Workspace", "GCP"},
			forbidCardTools: googleHostedTools,
			wantProse: []string{
				"Microsoft 365 (read-only pilot)",
				"m365_outlook_search",
				"wk auth connect m365",
				"Google Workspace is not enabled on this server",
			},
			forbidProse:        append(append([]string(nil), googleHostedTools...), "wk auth connect google"),
			forbidAllFullTools: googleHostedTools,
		},
		{
			name:            "neither provider enabled omits google and m365",
			wantCardTools:   4,
			wantCardDesc:    []string{"no hosted workspace provider is enabled on this server"},
			forbidCardDesc:  []string{"Google Workspace", "Microsoft 365", "GCP"},
			forbidCardTools: append(append([]string(nil), googleHostedTools...), m365Tools...),
			wantProse: []string{
				"no hosted workspace provider is enabled on this server",
				"workit_connection_status",
				"workit_docx_inspect",
			},
			forbidProse: append(
				append(append([]string(nil), googleHostedTools...), m365Tools...),
				"wk auth connect google",
				"wk auth connect m365",
				"wk auth connect",
			),
			forbidAllFullTools: append(append([]string(nil), googleHostedTools...), m365Tools...),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store, err := NewMemoryTokenStore(nil)
			if err != nil {
				t.Fatalf("NewMemoryTokenStore: %v", err)
			}

			srv, err := NewServer(Config{
				BaseURL:            DefaultResourceURL,
				ResourceURL:        DefaultResourceURL,
				UpstreamIssuer:     DefaultUpstreamIssuer,
				GoogleClientID:     tc.googleID,
				GoogleClientSecret: tc.googleSecret,
				M365ClientID:       tc.m365ID,
				MasterKey:          testMasterKey(t),
				TokenStore:         store,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			// 1. Both server card endpoints filter tools and match description to configured providers.
			for _, path := range []string{"/.well-known/mcp.json", "/.well-known/mcp/server-card.json"} {
				rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", path, rec.Code)
				}

				body := rec.Body.String()
				for _, toolName := range tc.forbidCardTools {
					if strings.Contains(body, toolName) {
						t.Errorf("%s must not advertise unconfigured tool %q", path, toolName)
					}
				}

				var card mcpServerCard
				if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
					t.Fatalf("decode %s: %v", path, err)
				}

				if len(card.Tools) != tc.wantCardTools {
					t.Fatalf("%s tools count = %d, want %d", path, len(card.Tools), tc.wantCardTools)
				}

				for _, want := range tc.wantCardDesc {
					if !strings.Contains(card.Description, want) {
						t.Errorf("%s description %q missing %q", path, card.Description, want)
					}
				}

				for _, forbidden := range tc.forbidCardDesc {
					if strings.Contains(card.Description, forbidden) {
						t.Errorf("%s description %q must not contain %q", path, card.Description, forbidden)
					}
				}
			}

			// 2. /llms.txt and /llms-full.txt prose before ## Registered MCP Tools omits disabled providers.
			for _, path := range []string{"/llms.txt", "/llms-full.txt"} {
				rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", path, rec.Code)
				}

				body := rec.Body.String()

				prose := body
				if path == "/llms-full.txt" {
					before, _, found := strings.Cut(body, "\n## Registered MCP Tools\n")
					if !found {
						t.Fatalf("%s missing Registered MCP Tools section", path)
					}

					prose = before
				}

				for _, want := range tc.wantProse {
					if !strings.Contains(prose, want) {
						t.Errorf("%s prose missing %q", path, want)
					}
				}

				for _, forbidden := range tc.forbidProse {
					if strings.Contains(prose, forbidden) {
						t.Errorf("%s prose must not contain %q", path, forbidden)
					}
				}

				for _, toolName := range tc.forbidAllFullTools {
					if strings.Contains(body, toolName) {
						t.Errorf("%s must not list unconfigured tool %q", path, toolName)
					}
				}
			}
		})
	}
}
