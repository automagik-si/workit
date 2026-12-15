package mcp

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

//go:embed ui/assets/* ui/templates/*.html
var browserFiles embed.FS

const stylesheetDigestLen = 12

var (
	workitCSSHref = buildWorkitCSSHref()
	browserPages  = template.Must(template.New("").Funcs(template.FuncMap{
		"stylesheetHref": func() string { return workitCSSHref },
	}).ParseFS(browserFiles, "ui/templates/*.html"))
)

func buildWorkitCSSHref() string {
	data, err := browserFiles.ReadFile("ui/assets/workit.css")
	if err != nil {
		panic("mcp: missing embedded ui/assets/workit.css: " + err.Error())
	}

	sum := sha256.Sum256(data)

	return "/assets/workit.css?v=" + hex.EncodeToString(sum[:])[:stylesheetDigestLen]
}

const browserCSP = "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

var assetTypes = map[string]string{
	"workit.css": "text/css; charset=utf-8",
	"icon.png":   "image/png",
	"automagik-lockup-three-colours-ink-header.svg":   "image/svg+xml",
	"automagik-lockup-three-colours-cream-header.svg": "image/svg+xml",
	"manrope-latin.woff2":                             "font/woff2",
	"dm-sans-latin.woff2":                             "font/woff2",
}

func serveAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.EscapedPath(), "/assets/")
	contentType, allowed := assetTypes[name]

	if !allowed {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

		return
	}

	data, err := browserFiles.ReadFile("ui/assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)

	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

type pageHeading struct {
	Title        string
	Document     bool
	NoIndex      bool
	RefreshURL   string
	Description  string
	CanonicalURL string
	OGImageURL   string
	JSONLD       template.JS
}

type providerConsentPage struct {
	pageHeading
	ProviderName string
	Provider     Provider
	Capabilities []capability
	Issuer       string
	Subject      string
	Services     string
	Scopes       []string
	Ticket       string
	CSRF         string
}

type oauthConsentPage struct {
	pageHeading
	ClientName   string
	ClientID     string
	RedirectHost string
	RedirectURI  string
	ResourceURI  string
	Scopes       []string
	Capabilities []capability
	ConsentToken string
	CSRF         string
}

type connectionResultPage struct {
	pageHeading
	ProviderName string
	Account      string
	Message      string
	Guidance     string
}

type documentPage struct {
	pageHeading
	AppName      string
	BaseURL      string
	ResourceURL  string
	MCPEndpoint  string
	LoginURL     string
	OperatorName string
	SupportEmail string
}

func writeBrowserPage(w http.ResponseWriter, status int, name string, data any, interactive bool) {
	header := w.Header()
	header.Set("Content-Security-Policy", browserCSP)
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")

	if interactive {
		header.Set("X-Frame-Options", "DENY")
		header.Set("Cache-Control", "no-store")
	}

	var body bytes.Buffer
	if err := browserPages.ExecuteTemplate(&body, name, data); err != nil {
		http.Error(w, "Failed to render page.", http.StatusInternalServerError)
		return
	}

	header.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

type consentHandoffPage struct {
	pageHeading
	Button string
}

// Chrome applies form-action to every HTTP redirect in a form submission.
// Commit a same-origin document so its onward navigation starts as a new GET.
func redirectAfterConsent(w http.ResponseWriter, r *http.Request, destination, title, button string) {
	if r.Header.Get("Sec-Fetch-Mode") != "navigate" && !strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, destination, http.StatusFound)
		return
	}

	target, err := url.Parse(destination)
	if err != nil || target.Host == "" || (target.Scheme != "https" && target.Scheme != "http") {
		writeBrowserPage(w, http.StatusInternalServerError, "connection-result", connectionResultPage{
			pageHeading: pageHeading{Title: "Unable to continue"},
			Guidance:    "Return to your terminal or assistant and restart authorization.",
		}, true)

		return
	}

	writeBrowserPage(w, http.StatusOK, "consent-handoff", consentHandoffPage{
		pageHeading: pageHeading{Title: title, RefreshURL: target.String()},
		Button:      button,
	}, true)
}
