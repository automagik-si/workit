package mcp

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const (
	serverCardName                 = "io.github.automagik-si/workit"
	serverCardTitle                = "Workit by Automagik"
	serverCardVersion              = "2.261216.1"
	serverCardLicense              = "Apache-2.0"
	workitRepoURL                  = "https://github.com/automagik-si/workit"
	workitOCIImage                 = "ghcr.io/automagik-si/workit"
	workitDescription              = "Hosted Streamable HTTP MCP server (OAuth 2.1, zero GCP setup) and native Go CLI for Google Workspace, Microsoft 365 (read-only pilot), and offline DOCX editing."
	privacyDescription             = "Privacy policy and Google API Services Limited Use disclosure for Workit by Automagik."
	termsDescription               = "Terms of service for Workit by Automagik MCP server and workspace connections."
	geoPublicCacheValue            = "public, max-age=300"
	homeMarkdownCacheValue         = "public, max-age=3600"
	protectedResourceWellKnownPath = "/.well-known/oauth-protected-resource"
	defaultAccountLoginURL         = "https://id.automagik.si/account"
	httpsScheme                    = "https"
	mimeTypeTextMarkdown           = "text/markdown"
	mimeTypeTextHTML               = "text/html"
	mimeTypeXHTML                  = "application/xhtml+xml"
	mimeTypeTextWildcard           = "text/*"
	mimeTypeAnyWildcard            = "*/*"
	acceptCharsetUTF8              = "utf-8"
)

type sitemapURLSet struct {
	XMLName xml.Name     `xml:"urlset"`
	XMLNS   string       `xml:"xmlns,attr"`
	URLs    []sitemapURL `xml:"url"`
}

type sitemapURL struct {
	Loc string `xml:"loc"`
}

type mcpServerCard struct {
	Name             string            `json:"name"`
	Title            string            `json:"title"`
	Description      string            `json:"description"`
	Version          string            `json:"version"`
	ProtocolVersion  string            `json:"protocolVersion"` //nolint:tagliatelle // MCP Server Card schema.
	Endpoint         string            `json:"endpoint"`
	Transport        string            `json:"transport"`
	Authentication   mcpServerCardAuth `json:"authentication"`
	DocumentationURL string            `json:"documentationUrl"` //nolint:tagliatelle // MCP Server Card schema.
	LLMsTxtURL       string            `json:"llmsTxtUrl"`       //nolint:tagliatelle // MCP Server Card schema.
	RepositoryURL    string            `json:"repositoryUrl"`    //nolint:tagliatelle // MCP Server Card schema.
	License          string            `json:"license"`
	Tools            []mcpPublicTool   `json:"tools"`
}

type mcpServerCardAuth struct {
	Type                        string   `json:"type"`
	ProtectedResourceMetadata   string   `json:"protectedResourceMetadata"`   //nolint:tagliatelle // MCP Server Card schema.
	AuthorizationServerMetadata string   `json:"authorizationServerMetadata"` //nolint:tagliatelle // MCP Server Card schema.
	Scopes                      []string `json:"scopes"`
	PKCE                        []string `json:"pkce"`
}

type mcpPublicTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (s *Server) registerGEORoutes(mux *http.ServeMux) {
	mux.HandleFunc("/robots.txt", s.handleRobotsTxt)
	mux.HandleFunc("/sitemap.xml", s.handleSitemapXML)
	mux.HandleFunc("/llms.txt", s.handleLLMsTxt)
	mux.HandleFunc("/llms-full.txt", s.handleLLMsFullTxt)
	mux.HandleFunc("/.well-known/mcp.json", s.handleMCPServerCard)
	mux.HandleFunc("/.well-known/mcp/server-card.json", s.handleMCPServerCard)
}

func (s *Server) serverVersion() string {
	if v := strings.TrimPrefix(strings.TrimSpace(s.cfg.ServerVersion), "v"); v != "" {
		return v
	}

	return serverCardVersion
}

func (s *Server) mcpEndpointURL() string {
	res := strings.TrimRight(s.cfg.ResourceURL, "/")
	if strings.HasSuffix(res, "/mcp") {
		return res
	}

	return res + "/mcp"
}

// protectedResourceMetadataURL builds the RFC 9728 section 3.1 well-known
// metadata URL by inserting /.well-known/oauth-protected-resource before any
// non-empty path component of resourceURL, matching Server.registerRoutes.
func protectedResourceMetadataURL(resourceURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(resourceURL), "/")
	if trimmed == "" {
		return protectedResourceWellKnownPath
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return trimmed + protectedResourceWellKnownPath
	}

	cleanPath := strings.TrimRight(u.Path, "/")
	if cleanPath != "" && !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}

	wellKnown := url.URL{
		Scheme: u.Scheme,
		User:   u.User,
		Host:   u.Host,
		Path:   protectedResourceWellKnownPath + cleanPath,
	}

	return wellKnown.String()
}

func (s *Server) protectedResourceMetadataURL() string {
	return protectedResourceMetadataURL(s.cfg.ResourceURL)
}

func accountLoginURL(issuer string) string {
	trimmed := strings.TrimSpace(issuer)
	if trimmed == "" {
		return defaultAccountLoginURL
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != httpsScheme || u.User != nil {
		return defaultAccountLoginURL
	}

	host := u.Hostname()
	if host == "" {
		return defaultAccountLoginURL
	}

	canonicalHost := host
	if strings.Contains(host, ":") {
		canonicalHost = "[" + host + "]"
	}

	if port := u.Port(); port != "" {
		portNum, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || portNum == 0 {
			return defaultAccountLoginURL
		}

		canonicalHost = net.JoinHostPort(host, port)
	}

	if u.Host != canonicalHost {
		return defaultAccountLoginURL
	}

	return (&url.URL{
		Scheme: httpsScheme,
		Host:   canonicalHost,
		Path:   "/account",
	}).String()
}

func (s *Server) newDocumentPage(name, title string) documentPage {
	baseURL := strings.TrimRight(s.cfg.BaseURL, "/")
	page := documentPage{
		pageHeading: pageHeading{
			Title:      title,
			Document:   true,
			OGImageURL: baseURL + "/assets/icon.png",
		},
		AppName:      s.cfg.AppName,
		BaseURL:      baseURL,
		ResourceURL:  strings.TrimRight(s.cfg.ResourceURL, "/"),
		MCPEndpoint:  s.mcpEndpointURL(),
		LoginURL:     accountLoginURL(s.cfg.UpstreamIssuer),
		OperatorName: s.cfg.OperatorName,
		SupportEmail: s.cfg.SupportEmail,
	}

	switch name {
	case "home":
		page.Description = workitDescription
		page.CanonicalURL = baseURL + "/"
		page.JSONLD = s.buildHomeJSONLD()
	case "privacy":
		page.Description = privacyDescription
		page.CanonicalURL = baseURL + "/privacy"
	case "terms":
		page.Description = termsDescription
		page.CanonicalURL = baseURL + "/terms"
	default:
		page.Description = workitDescription
		page.CanonicalURL = baseURL + "/"
	}

	return page
}

func (s *Server) buildHomeJSONLD() template.JS {
	baseURL := strings.TrimRight(s.cfg.BaseURL, "/")
	orgID := "https://automagik.si/#organization"

	graph := map[string]any{
		"@context": "https://schema.org",
		"@graph": []any{
			map[string]any{
				"@type":     "Organization",
				"@id":       orgID,
				"name":      "Automagik",
				"legalName": "Namastex Labs",
				"url":       "https://automagik.si",
				"sameAs": []string{
					"https://automagik.si",
					"https://namastex.ai",
					"https://weunfold.ai",
					"https://github.com/automagik-si",
				},
			},
			map[string]any{
				"@type":               "SoftwareApplication",
				"@id":                 baseURL + "/#software",
				"name":                "Workit",
				"alternateName":       serverCardTitle,
				"applicationCategory": "DeveloperApplication",
				"operatingSystem":     "Linux, macOS, Windows, Web",
				"softwareVersion":     s.serverVersion(),
				"license":             "https://www.apache.org/licenses/LICENSE-2.0",
				"url":                 baseURL,
				"codeRepository":      workitRepoURL,
				"description":         workitDescription,
				"offers": map[string]any{
					"@type":         "Offer",
					"price":         "0",
					"priceCurrency": "USD",
				},
				"publisher": map[string]any{
					"@id": orgID,
				},
			},
			map[string]any{
				"@type": "FAQPage",
				"@id":   baseURL + "/#faq",
				"mainEntity": []map[string]any{
					{
						"@type": "Question",
						"name":  "How do I connect Google Workspace to Claude, ChatGPT, or Cursor without creating a Google Cloud project?",
						"acceptedAnswer": map[string]any{
							"@type": "Answer",
							"text":  "Point your MCP client to " + s.mcpEndpointURL() + " over Streamable HTTP. Sign in with Automagik ID using OAuth 2.1 and link your Google Workspace account through the consent flow—no Google Cloud Console setup or static API keys required.",
						},
					},
					{
						"@type": "Question",
						"name":  "Which Google Workspace, Microsoft 365, and DOCX capabilities does Workit support?",
						"acceptedAnswer": map[string]any{
							"@type": "Answer",
							"text":  "Workit supports Gmail, Drive, Calendar, Docs, Sheets, Slides, Tasks, People, and 18+ CLI services, a read-only Microsoft 365 pilot (Outlook mail and Calendar), and offline OOXML DOCX editing with tracked changes, comments, tables, and Markdown rewrites.",
						},
					},
					{
						"@type": "Question",
						"name":  "How does Workit secure OAuth 2.1 tokens and isolate multi-tenant sessions?",
						"acceptedAnswer": map[string]any{
							"@type": "Answer",
							"text":  "Workit implements OAuth 2.1 with RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, DCR, CIMD, and mandatory S256 PKCE. Provider refresh tokens are encrypted at rest with AES-256-GCM bound to each authenticated (issuer, subject) tenant and never shared across tenants.",
						},
					},
					{
						"@type": "Question",
						"name":  "Can I self-host the Workit MCP server?",
						"acceptedAnswer": map[string]any{
							"@type": "Answer",
							"text":  "Yes. Workit is Apache-2.0 licensed and ships as a multi-arch scratch OCI container image at " + workitOCIImage + " (linux/amd64 and linux/arm64) that runs unprivileged with a read-only root filesystem and encrypted SQLite token storage.",
						},
					},
				},
			},
		},
	}

	encoded, err := json.Marshal(graph)
	if err != nil {
		return ""
	}

	// json.Marshal escapes '<', '>', and '&' as Unicode escapes so this value
	// cannot break out of a <script type="application/ld+json"> element.
	return template.JS(encoded) //nolint:gosec // JSON-marshaled structured data with HTML-safe escaping.
}

func requireReadOnlyMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}

	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

	return false
}

func writeGEOResponse(w http.ResponseWriter, r *http.Request, contentType string, body []byte, allowCORS bool) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", geoPublicCacheValue)

	if allowCORS {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}

	w.WriteHeader(http.StatusOK)

	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// isValidAcceptQValue validates an RFC 9110 §12.4.2 qvalue grammar strictly:
//
//	qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )
func isValidAcceptQValue(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}

	switch s[0] {
	case '0':
		if len(s) == 1 {
			return true
		}

		if s[1] != '.' {
			return false
		}

		for i := 2; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}

		return true
	case '1':
		if len(s) == 1 {
			return true
		}

		if s[1] != '.' {
			return false
		}

		for i := 2; i < len(s); i++ {
			if s[i] != '0' {
				return false
			}
		}

		return true
	default:
		return false
	}
}

// parseAcceptQValue parses a strict RFC 9110 §12.4.2 quality weight in [0, 1].
func parseAcceptQValue(raw string) (float64, bool) {
	trimmed := strings.TrimSpace(raw)
	if !isValidAcceptQValue(trimmed) {
		return 0, false
	}

	q, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || q < 0 || q > 1 {
		return 0, false
	}

	return q, true
}

// splitAcceptQuoted splits s on sep bytes that appear outside RFC 9110
// quoted-string literals, honoring backslash-escaped characters inside quotes.
func splitAcceptQuoted(s string, sep byte) []string {
	var parts []string

	inQuotes := false
	escaped := false
	start := 0

	for i := range len(s) {
		ch := s[i]

		if inQuotes {
			if escaped {
				escaped = false
				continue
			}

			if ch == '\\' {
				escaped = true
				continue
			}

			if ch == '"' {
				inQuotes = false
			}

			continue
		}

		if ch == '"' {
			inQuotes = true
			continue
		}

		if ch == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}

	parts = append(parts, s[start:])

	return parts
}

func isHTTPTokenChar(ch byte) bool {
	if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
		return true
	}

	switch ch {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		if !isHTTPTokenChar(s[i]) {
			return false
		}
	}

	return true
}

// parseAcceptParamValue parses an RFC 9110 parameter value (token or quoted-string).
func parseAcceptParamValue(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}

	if trimmed[0] != '"' {
		if !isHTTPToken(trimmed) {
			return "", false
		}

		return trimmed, true
	}

	if len(trimmed) < 2 {
		return "", false
	}

	var out strings.Builder

	escaped := false

	for i := 1; i < len(trimmed); i++ {
		ch := trimmed[i]
		if escaped {
			out.WriteByte(ch)

			escaped = false

			continue
		}

		if ch == '\\' {
			escaped = true
			continue
		}

		if ch == '"' {
			if i != len(trimmed)-1 {
				return "", false
			}

			return out.String(), true
		}

		out.WriteByte(ch)
	}

	return "", false
}

type acceptMediaRange struct {
	mediaType     string
	charset       string
	hasCharset    bool
	hasOtherParam bool
	q             float64
}

func parseAcceptMediaRange(item string) (acceptMediaRange, bool) {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" {
		return acceptMediaRange{}, false
	}

	segments := splitAcceptQuoted(trimmed, ';')

	mediaType := strings.ToLower(strings.TrimSpace(segments[0]))

	mainType, subType, hasSlash := strings.Cut(mediaType, "/")
	if !hasSlash || !isHTTPToken(mainType) || !isHTTPToken(subType) {
		return acceptMediaRange{}, false
	}

	if mainType == "*" && subType != "*" {
		return acceptMediaRange{}, false
	}

	parsed := acceptMediaRange{
		mediaType: mediaType,
		q:         1.0,
	}
	seenQ := false

	for _, rawParam := range segments[1:] {
		param := strings.TrimSpace(rawParam)
		if param == "" {
			continue
		}

		keyRaw, valRaw, hasEq := strings.Cut(param, "=")
		if !hasEq {
			return acceptMediaRange{}, false
		}

		key := strings.ToLower(strings.TrimSpace(keyRaw))
		if !isHTTPToken(key) {
			return acceptMediaRange{}, false
		}

		if key == "q" {
			if seenQ {
				return acceptMediaRange{}, false
			}

			parsedQ, ok := parseAcceptQValue(valRaw)
			if !ok {
				return acceptMediaRange{}, false
			}

			parsed.q = parsedQ
			seenQ = true

			continue
		}

		val, ok := parseAcceptParamValue(valRaw)
		if !ok {
			return acceptMediaRange{}, false
		}

		if key == "charset" {
			lowerCharset := strings.ToLower(strings.TrimSpace(val))
			if parsed.hasCharset && parsed.charset != lowerCharset {
				return acceptMediaRange{}, false
			}

			parsed.charset = lowerCharset
			parsed.hasCharset = true

			continue
		}

		parsed.hasOtherParam = true
	}

	return parsed, true
}

func matchAcceptSpecificity(r acceptMediaRange, exactTypes []string, allowWildcards bool) int {
	if r.hasOtherParam {
		return 0
	}

	if r.hasCharset && r.charset != acceptCharsetUTF8 {
		return 0
	}

	baseSpec := 0

	for _, exact := range exactTypes {
		if r.mediaType == exact {
			baseSpec = 3
			break
		}
	}

	if baseSpec == 0 && allowWildcards {
		switch r.mediaType {
		case mimeTypeTextWildcard:
			baseSpec = 2
		case mimeTypeAnyWildcard:
			baseSpec = 1
		}
	}

	if baseSpec == 0 {
		return 0
	}

	paramCount := 0
	if r.hasCharset {
		paramCount = 1
	}

	return baseSpec*2 + paramCount
}

// prefersMarkdown reports whether an RFC 9110 Accept header explicitly opts
// into text/markdown (compatible with charset=utf-8) with q > 0 at a weight
// greater than or equal to the effective weight for text/html (considering
// exact text/html or application/xhtml+xml > text/* > */* specificity).
func prefersMarkdown(acceptHeader string) bool {
	if strings.TrimSpace(acceptHeader) == "" {
		return false
	}

	mdSpec := 0
	mdQ := -1.0
	htmlSpec := 0
	htmlQ := -1.0

	mdTypes := []string{mimeTypeTextMarkdown}
	htmlTypes := []string{mimeTypeTextHTML, mimeTypeXHTML}

	for _, item := range splitAcceptQuoted(acceptHeader, ',') {
		parsed, ok := parseAcceptMediaRange(item)
		if !ok {
			continue
		}

		if spec := matchAcceptSpecificity(parsed, mdTypes, false); spec > 0 {
			if spec > mdSpec || (spec == mdSpec && parsed.q > mdQ) {
				mdSpec = spec
				mdQ = parsed.q
			}
		}

		if spec := matchAcceptSpecificity(parsed, htmlTypes, true); spec > 0 {
			if spec > htmlSpec || (spec == htmlSpec && parsed.q > htmlQ) {
				htmlSpec = spec
				htmlQ = parsed.q
			}
		}
	}

	return mdQ > 0 && mdQ >= htmlQ
}

func (s *Server) writeHomeMarkdown(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", homeMarkdownCacheValue)
	w.WriteHeader(http.StatusOK)

	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(s.renderLLMsTxt()))
	}
}

func (s *Server) handleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}

	agents := []string{
		"*",
		"Googlebot",
		"Google-Extended",
		"OAI-SearchBot",
		"GPTBot",
		"ChatGPT-User",
		"ClaudeBot",
		"Claude-SearchBot",
		"PerplexityBot",
		"Applebot",
	}

	var b strings.Builder

	for _, agent := range agents {
		fmt.Fprintf(&b, "User-agent: %s\n", agent)
		b.WriteString("Allow: /\n")
		b.WriteString("Disallow: /oauth/\n")
		b.WriteString("Disallow: /connections/\n")
		b.WriteString("Disallow: /mcp\n")
		b.WriteString("Disallow: /token\n")
		b.WriteString("Disallow: /register\n\n")
	}

	fmt.Fprintf(&b, "Sitemap: %s/sitemap.xml\n", strings.TrimRight(s.cfg.BaseURL, "/"))

	writeGEOResponse(w, r, "text/plain; charset=utf-8", []byte(b.String()), false)
}

func (s *Server) handleSitemapXML(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}

	baseURL := strings.TrimRight(s.cfg.BaseURL, "/")
	doc := sitemapURLSet{
		XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9",
		URLs: []sitemapURL{
			{Loc: baseURL + "/"},
			{Loc: baseURL + "/llms.txt"},
			{Loc: baseURL + "/llms-full.txt"},
			{Loc: baseURL + "/privacy"},
			{Loc: baseURL + "/terms"},
		},
	}

	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		http.Error(w, "failed to render sitemap", http.StatusInternalServerError)
		return
	}

	body := append([]byte(xml.Header), encoded...)
	body = append(body, '\n')

	writeGEOResponse(w, r, "application/xml; charset=utf-8", body, false)
}

func effectiveURLPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return strings.TrimLeft(port, "0")
	}

	if strings.EqualFold(u.Scheme, httpsScheme) {
		return "443"
	}

	return "80"
}

func parseCloudConnURL(raw string) (*url.URL, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return nil, false
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.User != nil {
		return nil, false
	}

	return u, true
}

func sameCloudConnOrigin(a, b *url.URL) bool {
	if !strings.EqualFold(a.Scheme, b.Scheme) || effectiveURLPort(a) != effectiveURLPort(b) {
		return false
	}

	aHost := strings.Trim(a.Hostname(), "[]")
	bHost := strings.Trim(b.Hostname(), "[]")

	aIP, errA := netip.ParseAddr(aHost)
	bIP, errB := netip.ParseAddr(bHost)

	if errA == nil || errB == nil {
		return errA == nil && errB == nil && aIP == bIP
	}

	asciiA, errA := idna.Lookup.ToASCII(aHost)
	asciiB, errB := idna.Lookup.ToASCII(bHost)

	return errA == nil && errB == nil && strings.EqualFold(asciiA, asciiB)
}

func (s *Server) cliAuthCommands() (loginCmd, deviceLoginCmd, connectCmd, connectNote string) {
	baseClean := strings.TrimRight(s.cfg.BaseURL, "/")
	resClean := strings.TrimRight(s.cfg.ResourceURL, "/")
	issuer := strings.TrimRight(s.cfg.UpstreamIssuer, "/")

	var extraFlags strings.Builder
	if resClean != "" && resClean != DefaultResourceURL {
		fmt.Fprintf(&extraFlags, " --resource %s", resClean)
	}

	if issuer != "" && issuer != DefaultUpstreamIssuer {
		fmt.Fprintf(&extraFlags, " --issuer %s", issuer)
	}

	flags := extraFlags.String()
	loginCmd = "wk auth id-login" + flags
	deviceLoginCmd = "wk auth id-login --device-code" + flags

	var connectProvider string

	switch {
	case s.providerConfigured(ProviderGoogle):
		connectProvider = string(ProviderGoogle)
	case s.providerConfigured(ProviderM365):
		connectProvider = string(ProviderM365)
	default:
		return loginCmd, deviceLoginCmd, "", ""
	}

	baseConnect := "wk auth connect " + connectProvider
	connectCmd = baseConnect

	baseU, baseOK := parseCloudConnURL(baseClean)
	resU, resOK := parseCloudConnURL(resClean)

	if baseOK && resOK {
		if sameCloudConnOrigin(baseU, resU) {
			samePath := strings.TrimRight(baseU.EscapedPath(), "/") == strings.TrimRight(resU.EscapedPath(), "/")
			sameQuery := baseU.ForceQuery == resU.ForceQuery && baseU.RawQuery == resU.RawQuery

			if !samePath || !sameQuery || !strings.EqualFold(baseU.Host, resU.Host) {
				connectCmd = baseConnect + " --server " + baseClean
				connectNote = fmt.Sprintf(" (`--server %s` targets the connection server base URL when it differs from the resource URI)", baseClean)
			}
		} else {
			connectNote = fmt.Sprintf(" (`%s` requires `BaseURL` and `ResourceURL` to share the same origin)", baseConnect)
		}
	}

	return loginCmd, deviceLoginCmd, connectCmd, connectNote
}

func (s *Server) renderLLMsTxt() string {
	baseURL := strings.TrimRight(s.cfg.BaseURL, "/")
	resourceURL := strings.TrimRight(s.cfg.ResourceURL, "/")
	upstreamIssuer := strings.TrimRight(s.cfg.UpstreamIssuer, "/")
	endpoint := s.mcpEndpointURL()
	loginCmd, deviceLoginCmd, connectCmd, connectNote := s.cliAuthCommands()
	googleEnabled := s.providerConfigured(ProviderGoogle)
	m365Enabled := s.providerConfigured(ProviderM365)
	leasesEnabled := s.cfg.EnableDelegatedLeases && s.leases != nil

	var b strings.Builder

	b.WriteString("# Workit by Automagik\n\n")

	switch {
	case googleEnabled && m365Enabled:
		b.WriteString("> Workit is an Apache-2.0 open-source Google Workspace & Microsoft 365 (read-only pilot) ")
		b.WriteString("Streamable HTTP MCP server and native Go CLI (`wk`) built by Automagik (Namastex Labs), ")
		b.WriteString("part of the `we unfold` Open Intelligence ecosystem.\n\n")
	case googleEnabled:
		b.WriteString("> Workit is an Apache-2.0 open-source Google Workspace ")
		b.WriteString("Streamable HTTP MCP server and native Go CLI (`wk`) built by Automagik (Namastex Labs), ")
		b.WriteString("part of the `we unfold` Open Intelligence ecosystem ")
		b.WriteString("(Microsoft 365 read-only pilot is not enabled on this server yet; available for self-hosted deployments with `WK_M365_CLIENT_ID`).\n\n")
	case m365Enabled:
		b.WriteString("> Workit is an Apache-2.0 open-source Microsoft 365 (read-only pilot) ")
		b.WriteString("Streamable HTTP MCP server and native Go CLI (`wk`) built by Automagik (Namastex Labs), ")
		b.WriteString("part of the `we unfold` Open Intelligence ecosystem ")
		b.WriteString("(Google Workspace is not enabled on this server).\n\n")
	default:
		b.WriteString("> Workit is an Apache-2.0 open-source ")
		b.WriteString("Streamable HTTP MCP server and native Go CLI (`wk`) built by Automagik (Namastex Labs), ")
		b.WriteString("part of the `we unfold` Open Intelligence ecosystem ")
		b.WriteString("(no hosted workspace provider is enabled on this server; staged DOCX tools remain available).\n\n")
	}

	b.WriteString("## Hosted Streamable HTTP MCP Server\n\n")
	fmt.Fprintf(&b, "- **Endpoint**: `%s`\n", endpoint)

	switch {
	case googleEnabled && !s.cfg.ReadOnly && leasesEnabled:
		fmt.Fprintf(&b, "- **Compact Tool Profile (`?profile=core`)**: `%s?profile=core` — recommended for clients with tighter context budgets or models that perform better with a smaller tool list (exposes the core `workit_*` router/status/catalog/lease tools — `workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, `workit_lease_request`, plus `workit_apply` for eligible `workit:write` callers on this non-read-only server — instead of all dedicated service and DOCX tools, while retaining 51 compiled Google Workspace reads via `workit_read` and 10 compiled writes via `workit_apply`).\n", endpoint)
	case googleEnabled && !s.cfg.ReadOnly:
		fmt.Fprintf(&b, "- **Compact Tool Profile (`?profile=core`)**: `%s?profile=core` — recommended for clients with tighter context budgets or models that perform better with a smaller tool list (exposes the core `workit_*` router/status/catalog tools — `workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, plus `workit_apply` for eligible `workit:write` callers on this non-read-only server — instead of all dedicated service and DOCX tools, while retaining 51 compiled Google Workspace reads via `workit_read` and 10 compiled writes via `workit_apply`).\n", endpoint)
	case googleEnabled && leasesEnabled:
		fmt.Fprintf(&b, "- **Compact Tool Profile (`?profile=core`)**: `%s?profile=core` — recommended for clients with tighter context budgets or models that perform better with a smaller tool list (read-only server: exposes the 5 core `workit_*` router/status/catalog/lease tools — `workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, `workit_lease_request` — instead of all dedicated service and DOCX tools, while retaining full read access across all 8 Google Workspace services via `workit_read`).\n", endpoint)
	case googleEnabled:
		fmt.Fprintf(&b, "- **Compact Tool Profile (`?profile=core`)**: `%s?profile=core` — recommended for clients with tighter context budgets or models that perform better with a smaller tool list (read-only server: exposes the 4 core `workit_*` router/status/catalog tools — `workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read` — instead of all dedicated service and DOCX tools, while retaining full read access across all 8 Google Workspace services via `workit_read`).\n", endpoint)
	case leasesEnabled:
		fmt.Fprintf(&b, "- **Compact Tool Profile (`?profile=core`)**: `%s?profile=core` — recommended for clients with tighter context budgets or models that perform better with a smaller tool list (exposes only the 3 core `workit_*` status, account-linking, and lease tools — `workit_connection_status`, `workit_connect_provider`, `workit_lease_request`).\n", endpoint)
	default:
		fmt.Fprintf(&b, "- **Compact Tool Profile (`?profile=core`)**: `%s?profile=core` — recommended for clients with tighter context budgets or models that perform better with a smaller tool list (exposes only the core `workit_*` status and account-linking tools).\n", endpoint)
	}

	b.WriteString("- **Protocol**: MCP 2025-03-26+ (`streamable-http`)\n")

	if googleEnabled {
		fmt.Fprintf(&b, "- **Authentication (Interactive Desktop / IDE Clients)**: OAuth 2.1 Authorization Code + mandatory `S256` PKCE, RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (DCR), and Client ID Metadata Documents (CIMD) federated via Automagik ID / configured upstream issuer (`%s`) — zero Google Cloud project setup required.\n", upstreamIssuer)
	} else {
		fmt.Fprintf(&b, "- **Authentication (Interactive Desktop / IDE Clients)**: OAuth 2.1 Authorization Code + mandatory `S256` PKCE, RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (DCR), and Client ID Metadata Documents (CIMD) federated via Automagik ID / configured upstream issuer (`%s`).\n", upstreamIssuer)
	}

	if connectCmd != "" {
		fmt.Fprintf(&b, "- **Authentication (CLI & Headless Agents — RFC 8628 Device Flow)**: Sign in interactively with `%s` or headlessly without a local browser callback via `%s`. Login stores the Automagik ID session locally (returning session metadata; it does not print a raw bearer token), and `%s` starts browser provider consent%s. Direct `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` also authenticate directly as `Authorization: Bearer <token>` on `POST %s`.\n", loginCmd, deviceLoginCmd, connectCmd, connectNote, upstreamIssuer, resourceURL, endpoint)
	} else {
		fmt.Fprintf(&b, "- **Authentication (CLI & Headless Agents — RFC 8628 Device Flow)**: Sign in interactively with `%s` or headlessly without a local browser callback via `%s`. Login stores the Automagik ID session locally (returning session metadata; it does not print a raw bearer token); no hosted workspace provider is enabled on this server for account linking. Direct `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` also authenticate directly as `Authorization: Bearer <token>` on `POST %s`.\n", loginCmd, deviceLoginCmd, upstreamIssuer, resourceURL, endpoint)
	}
	fmt.Fprintf(&b, "- **Protected Resource Metadata**: `%s`\n", s.protectedResourceMetadataURL())
	fmt.Fprintf(&b, "- **Authorization Server Metadata**: `%s/.well-known/oauth-authorization-server`\n", baseURL)
	fmt.Fprintf(&b, "- **MCP Server Card**: `%s/.well-known/mcp.json`\n\n", baseURL)

	b.WriteString("## Connect an MCP Client\n\n")
	b.WriteString("### Automagik\n\n")
	fmt.Fprintf(&b, "Enable the built-in Workit connector in **Settings > Apps** (`%s`, OAuth 2.1 via Automagik ID). Install the `@automagik/workit-dsh` visual DSH 0.3 plugin (`plugins/workit-dsh/`) for rich Gmail, Calendar, Drive, Microsoft 365, tracked-change DOCX diff, and dry-run write preview cards, plus native DSH sidebar preview for workspace-mirrored `.workit/docs/` files.\n\n", endpoint)

	b.WriteString("### Claude Code\n\n```bash\n")
	fmt.Fprintf(&b, "claude mcp add --transport http workit %s\n", endpoint)
	b.WriteString("```\n\n")

	b.WriteString("### Claude Web & Desktop Connectors\n\n")
	fmt.Fprintf(&b, "Open **Settings -> Connectors -> Add custom connector**, name it `Workit`, and enter `%s`.\n\n", endpoint)

	b.WriteString("### ChatGPT Connectors\n\n")
	fmt.Fprintf(&b, "Open **Settings -> Apps & Connectors -> Create**, set the MCP server URL to `%s`, and select OAuth authentication.\n\n", endpoint)

	b.WriteString("### Codex\n\n```bash\n")
	fmt.Fprintf(&b, "codex mcp add workit --url %s\n", endpoint)
	b.WriteString("```\n\n")

	b.WriteString("### Antigravity\n\n")
	b.WriteString("Config file: `~/.gemini/config/mcp_config.json` (or workspace `.agents/mcp_config.json`).\n\n```json\n")
	fmt.Fprintf(&b, "{\"mcpServers\":{\"workit\":{\"serverUrl\":\"%s\"}}}\n", endpoint)
	b.WriteString("```\n\n")

	b.WriteString("### Cursor\n\n")
	b.WriteString("Config file: `~/.cursor/mcp.json` (or project `.cursor/mcp.json`).\n\n```json\n")
	fmt.Fprintf(&b, "{\"mcpServers\":{\"workit\":{\"url\":\"%s\"}}}\n", endpoint)
	b.WriteString("```\n\n")

	b.WriteString("### VS Code\n\n")
	b.WriteString("Config file: `.vscode/mcp.json` (or user `mcp.json`).\n\n```json\n")
	fmt.Fprintf(&b, "{\"servers\":{\"workit\":{\"type\":\"http\",\"url\":\"%s\"}}}\n", endpoint)
	b.WriteString("```\n\n")

	b.WriteString("### Compact Tool Profile (`?profile=core`)\n\n")

	switch {
	case googleEnabled && !s.cfg.ReadOnly && leasesEnabled:
		fmt.Fprintf(&b, "Use `%s?profile=core` for clients with tighter context budgets or models that perform better with a smaller tool list — it exposes the core `workit_*` tools (`workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, `workit_lease_request`, plus `workit_apply` for eligible `workit:write` callers on this non-read-only server) while retaining 51 compiled Google Workspace reads via `workit_read` and 10 compiled writes via `workit_apply`.\n\n", endpoint)
	case googleEnabled && !s.cfg.ReadOnly:
		fmt.Fprintf(&b, "Use `%s?profile=core` for clients with tighter context budgets or models that perform better with a smaller tool list — it exposes the core `workit_*` tools (`workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, plus `workit_apply` for eligible `workit:write` callers on this non-read-only server) while retaining 51 compiled Google Workspace reads via `workit_read` and 10 compiled writes via `workit_apply`.\n\n", endpoint)
	case googleEnabled && leasesEnabled:
		fmt.Fprintf(&b, "Use `%s?profile=core` for clients with tighter context budgets or models that perform better with a smaller tool list — on this read-only server it exposes the 5 core `workit_*` tools (`workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`, `workit_lease_request`) while retaining full read access across all 8 Google Workspace services via `workit_read`.\n\n", endpoint)
	case googleEnabled:
		fmt.Fprintf(&b, "Use `%s?profile=core` for clients with tighter context budgets or models that perform better with a smaller tool list — on this read-only server it exposes the 4 core `workit_*` tools (`workit_connection_status`, `workit_connect_provider`, `workit_describe`, `workit_read`) while retaining full read access across all 8 Google Workspace services via `workit_read`.\n\n", endpoint)
	case leasesEnabled:
		fmt.Fprintf(&b, "Use `%s?profile=core` for clients with tighter context budgets or models that perform better with a smaller tool list — it exposes only the 3 core `workit_*` status, account-linking, and lease tools (`workit_connection_status`, `workit_connect_provider`, `workit_lease_request`).\n\n", endpoint)
	default:
		fmt.Fprintf(&b, "Use `%s?profile=core` for clients with tighter context budgets or models that perform better with a smaller tool list — it exposes only the core `workit_*` status and account-linking tools (`workit_connection_status`, `workit_connect_provider`).\n\n", endpoint)
	}

	b.WriteString("## Headless Agent Self-Connect (RFC 8628 Device Flow)\n\n")
	b.WriteString("Interactive desktop/IDE clients use OAuth 2.1 Authorization Code + PKCE (`S256`) + Dynamic Client Registration (`/.well-known/oauth-authorization-server`).\n\n")

	if connectCmd != "" {
		connectProviderLabel := "Google Workspace"
		if !googleEnabled {
			connectProviderLabel = "Microsoft 365"
		}

		b.WriteString("For CLI and headless / server agents, choose either interactive browser login or the RFC 8628 Device Authorization Grant (no local browser callback required), then link a workspace provider:\n\n```bash\n")
		b.WriteString("# Choose one login method:\n")
		fmt.Fprintf(&b, "%s               # interactive browser login\n", loginCmd)
		b.WriteString("# or:\n")
		fmt.Fprintf(&b, "%s # headless / server agents (RFC 8628)\n\n", deviceLoginCmd)
		fmt.Fprintf(&b, "# Then start browser provider consent to link %s:\n", connectProviderLabel)
		fmt.Fprintf(&b, "%s\n", connectCmd)
		b.WriteString("```\n\n")
		fmt.Fprintf(&b, "Login stores the Automagik ID session locally and returns session metadata (it does not print a raw bearer token), and `%s` opens or prints a browser consent URL%s. Direct `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` also authenticate directly as `Authorization: Bearer <token>` on `POST %s`.\n\n", connectCmd, connectNote, upstreamIssuer, resourceURL, endpoint)
	} else {
		b.WriteString("For CLI and headless / server agents, choose either interactive browser login or the RFC 8628 Device Authorization Grant (no local browser callback required):\n\n```bash\n")
		b.WriteString("# Choose one login method:\n")
		fmt.Fprintf(&b, "%s               # interactive browser login\n", loginCmd)
		b.WriteString("# or:\n")
		fmt.Fprintf(&b, "%s # headless / server agents (RFC 8628)\n", deviceLoginCmd)
		b.WriteString("# No hosted workspace provider is enabled on this server.\n")
		b.WriteString("```\n\n")
		fmt.Fprintf(&b, "Login stores the Automagik ID session locally and returns session metadata (it does not print a raw bearer token). No hosted workspace provider is enabled on this server for account linking. Direct `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` also authenticate directly as `Authorization: Bearer <token>` on `POST %s`.\n\n", upstreamIssuer, resourceURL, endpoint)
	}

	b.WriteString("## Capabilities (Hosted MCP vs Native CLI)\n\n")

	switch {
	case googleEnabled && m365Enabled:
		b.WriteString("- **Hosted MCP — Read (51 compiled Google Workspace ops + Microsoft 365 (read-only pilot))**: `workit_describe` + `workit_read` across Gmail, Drive, Calendar, Docs, Sheets, Slides, Tasks, People (including `slides.presentations.get` and `slides.presentations.pages.get`), plus legacy read tools (`drive_list`, `drive_search`, `drive_get`, `drive_read`, `gmail_search`, `gmail_get`, `calendar_list_events`, `workit_connection_status`, `workit_artifact_fetch`, `workit_docx_inspect`) and Microsoft 365 Outlook/Calendar read tools (`m365_outlook_search`, `m365_outlook_get`, `m365_calendar_events`, `m365_calendar_freebusy`).\n")
	case googleEnabled:
		b.WriteString("- **Hosted MCP — Read (51 compiled Google Workspace ops)**: `workit_describe` + `workit_read` across Gmail, Drive, Calendar, Docs, Sheets, Slides, Tasks, People (including `slides.presentations.get` and `slides.presentations.pages.get`), plus legacy read tools (`drive_list`, `drive_search`, `drive_get`, `drive_read`, `gmail_search`, `gmail_get`, `calendar_list_events`, `workit_connection_status`, `workit_artifact_fetch`, `workit_docx_inspect`). Microsoft 365 (read-only pilot) is not enabled on this server yet; it is available for self-hosted deployments configured with `WK_M365_CLIENT_ID`.\n")
	case m365Enabled:
		b.WriteString("- **Hosted MCP — Read (Microsoft 365 (read-only pilot))**: Microsoft 365 Outlook/Calendar read tools (`m365_outlook_search`, `m365_outlook_get`, `m365_calendar_events`, `m365_calendar_freebusy`), plus `workit_connection_status` and `workit_docx_inspect`. Google Workspace is not enabled on this server.\n")
	default:
		b.WriteString("- **Hosted MCP — Read (staged artifacts & status)**: `workit_connection_status` and `workit_docx_inspect`. No hosted workspace provider is enabled on this server.\n")
	}

	switch {
	case googleEnabled && !s.cfg.ReadOnly:
		b.WriteString("- **Hosted MCP — Remote Workspace Writes (10 compiled Google Workspace ops + 3 dedicated tools; requires `workit:write`, non-read-only server, and confirmed Google write consent)**: `workit_apply` (requires the explicit `dry_run` boolean — `true` to preview, `false` to execute; callers should preview and confirm before setting `dry_run: false`, without a server-side check requiring a prior preview) for 10 compiled Slides, Docs, Sheets, and Tasks write operations, plus dedicated tools `gmail_send`, `calendar_create_event`, and `workit_artifact_upload` (creates a NEW Google Drive file; never overwrites). Microsoft 365 remains read-only. Use the native `wk` CLI for extended services and additional write operations.\n")
	case googleEnabled:
		b.WriteString("- **Hosted MCP — Remote Workspace Writes**: Disabled on this server (running in read-only mode).\n")
	default:
		b.WriteString("- **Hosted MCP — Remote Workspace Writes**: None enabled on this server.\n")
	}

	b.WriteString("- **Hosted MCP — Staged Artifact Editing (`workit:read`)**: `workit_docx_track_replace` (creates a derived staged DOCX artifact with tracked changes without mutating remote files).\n")

	switch {
	case googleEnabled && m365Enabled:
		b.WriteString("- **Hosted MCP — Account Linking (`workit:write`)**: `workit_connect_provider` (starts an OAuth connection flow for Google Workspace or Microsoft 365).\n")
	case googleEnabled:
		b.WriteString("- **Hosted MCP — Account Linking (`workit:write`)**: `workit_connect_provider` (starts an OAuth connection flow for Google Workspace; Microsoft 365 is not enabled on this server yet and is available for self-hosted deployments with `WK_M365_CLIENT_ID`).\n")
	case m365Enabled:
		b.WriteString("- **Hosted MCP — Account Linking (`workit:write`)**: `workit_connect_provider` (starts an OAuth connection flow for Microsoft 365; Google Workspace is not enabled on this server).\n")
	default:
		b.WriteString("- **Hosted MCP — Account Linking**: No hosted workspace provider is enabled on this server; contact the server operator to configure a provider.\n")
	}
	b.WriteString("- **Native CLI (`wk`) — Extended Workspace & Local Tools (18+ services + offline OOXML DOCX editing)**: includes read/write support for `wk slides` (`create`, `create-from-markdown`, `list-slides`, `read-slide`, `add-slide`, `replace-slide`, `update-notes`, `delete-slide`, `export`), `wk docs`, `wk sheets`, `wk drive`, `wk gmail`, `wk calendar`, `wk tasks`, `wk contacts`, and extended services (Chat, Classroom, Forms, Apps Script, Keep, Drive Sync, Templates; plus read-only Groups and Time), alongside offline `wk docx` (local OOXML DOCX read, find/replace, paragraph insertion, tracked changes, comments, tables, Markdown rewrite, and PDF conversion via LibreOffice with zero network or Google account required).\n\n")

	b.WriteString("## CLI Install & Quick Start\n\n```bash\n")
	b.WriteString("curl -sSL https://raw.githubusercontent.com/automagik-si/workit/dev/install.sh | sh\n")
	b.WriteString("# Choose one login method (stores Automagik ID session locally):\n")
	fmt.Fprintf(&b, "%s               # interactive browser login\n", loginCmd)
	fmt.Fprintf(&b, "# or: %s # headless / server agents (RFC 8628)\n", deviceLoginCmd)

	if connectCmd != "" {
		fmt.Fprintf(&b, "%s # starts browser provider consent\n", connectCmd)
	} else {
		b.WriteString("# No hosted workspace provider is enabled on this server.\n")
	}
	b.WriteString("```\n\n")

	b.WriteString("## Self-Hosting\n\n")
	fmt.Fprintf(&b, "Run your own `wk mcp serve` instance with the multi-arch `scratch` OCI image `%s` (`linux/amd64`, `linux/arm64`), running unprivileged (`10001:10001`) with a read-only root filesystem and AES-256-GCM encrypted SQLite token state.\n\n", workitOCIImage)

	b.WriteString("## FAQ\n\n")

	if googleEnabled {
		b.WriteString("- **Do I need a Google Cloud project?** No. Hosted Workit handles OAuth 2.1 via Automagik ID with zero GCP setup. Local BYO OAuth credentials remain optional in the CLI.\n")
	}

	switch {
	case googleEnabled:
		fmt.Fprintf(&b, "- **How do headless agents authenticate without a local browser callback?** Run `%s` (RFC 8628 Device Flow) to store an Automagik ID session locally, then link Google via `%s` (use `--no-browser` on headless hosts to print the provider consent URL). For direct MCP HTTP requests, `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` authenticate directly via `Authorization: Bearer <token>`.\n", deviceLoginCmd, connectCmd, upstreamIssuer, resourceURL)
	case m365Enabled:
		fmt.Fprintf(&b, "- **How do headless agents authenticate without a local browser callback?** Run `%s` (RFC 8628 Device Flow) to store an Automagik ID session locally, then link Microsoft 365 via `%s` (use `--no-browser` on headless hosts to print the provider consent URL). For direct MCP HTTP requests, `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` authenticate directly via `Authorization: Bearer <token>`.\n", deviceLoginCmd, connectCmd, upstreamIssuer, resourceURL)
	default:
		fmt.Fprintf(&b, "- **How do headless agents authenticate without a local browser callback?** Run `%s` (RFC 8628 Device Flow) to store an Automagik ID session locally (no hosted workspace provider is enabled on this server for account linking). For direct MCP HTTP requests, `at+jwt` Bearer tokens issued by the configured upstream issuer (`%s`) and scoped to `resource=%s` authenticate directly via `Authorization: Bearer <token>`.\n", deviceLoginCmd, upstreamIssuer, resourceURL)
	}
	b.WriteString("- **How is multi-tenant data isolated?** Provider refresh tokens are encrypted at rest with AES-256-GCM bound to each authenticated `(issuer, subject)` tenant and never shared across tenants.\n")
	b.WriteString("- **What license is Workit under?** Apache License 2.0 (`LICENSE` and `NOTICE` in the repository).\n")
	b.WriteString("- **Does Workit work offline for DOCX files?** Yes. `wk docx` edits local OOXML files including tracked changes without any cloud account.\n\n")

	b.WriteString("## Links\n\n")
	fmt.Fprintf(&b, "- [Workit Home](%s/)\n", baseURL)
	fmt.Fprintf(&b, "- [Full LLM Reference](%s/llms-full.txt)\n", baseURL)
	fmt.Fprintf(&b, "- [MCP Server Card](%s/.well-known/mcp.json)\n", baseURL)
	fmt.Fprintf(&b, "- [GitHub Repository](%s)\n", workitRepoURL)
	b.WriteString("- [Automagik llms.txt](https://automagik.si/llms.txt)\n")
	b.WriteString("- [we unfold llms.txt](https://weunfold.ai/llms.txt)\n")
	fmt.Fprintf(&b, "- [Privacy Policy](%s/privacy)\n", baseURL)
	fmt.Fprintf(&b, "- [Terms of Service](%s/terms)\n", baseURL)

	return b.String()
}

func (s *Server) handleLLMsTxt(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}

	writeGEOResponse(w, r, "text/plain; charset=utf-8", []byte(s.renderLLMsTxt()), false)
}

func (s *Server) renderLLMsFullTxt() string {
	var b strings.Builder

	b.WriteString(s.renderLLMsTxt())
	b.WriteString("\n## Registered MCP Tools\n\n")

	for _, tool := range s.publicTools() {
		fmt.Fprintf(&b, "- `%s`: %s\n", tool.Name, tool.Description)
	}

	b.WriteString("\n## Agent Safety Flags (CLI)\n\n")
	b.WriteString("- `--read-only`: Blocks write, delete, and send operations on supported workspace commands at runtime (does not block offline local `wk docx` file writes).\n")
	b.WriteString("- `--dry-run`: Previews supported mutating workspace commands without executing requests (does not prevent offline local `wk docx` file writes).\n")
	b.WriteString("- `--command-tier core|extended|complete`: Restricts available CLI commands by capability tier.\n")
	b.WriteString("- `--enable-commands <list>`: Allowlists specific top-level command groups.\n")
	b.WriteString("- `--no-input`: Fails instead of prompting interactively.\n")
	b.WriteString("- `--generate-input`: Emits a JSON input template for the selected command.\n")
	b.WriteString("- `--json` / `--select <fields>`: Deterministic JSON output with field projection and discovery (`--select \"\"`).\n")

	b.WriteString("\n## Self-Hosting Environment Variables & Secrets\n\n")
	b.WriteString("Runtime configuration flags/env vars for `wk mcp serve`:\n\n")
	b.WriteString("- `WK_MCP_ADDR`: HTTP listen address (default `:8080`).\n")
	b.WriteString("- `WK_MCP_RESOURCE_URL`: Canonical public MCP resource URL (default `https://workit.automagik.si`).\n")
	b.WriteString("- `WK_MCP_BASE_URL`: Public base URL for OAuth endpoints and metadata (defaults to `WK_MCP_RESOURCE_URL`).\n")
	b.WriteString("- `WK_MCP_ISSUER`: Upstream OIDC issuer URL (default `https://id.automagik.si/api/auth`).\n")
	b.WriteString("- `WK_MCP_DB_PATH`: Path to AES-256-GCM encrypted SQLite token store (e.g. `/var/lib/workit/mcp_tokens.db`).\n")
	b.WriteString("- `WK_MCP_ALLOWED_ORIGINS`: Comma-separated allowed browser `Origin` URLs.\n")
	b.WriteString("- `WK_MCP_APP_NAME`: Public application name shown on landing and legal pages.\n")
	b.WriteString("- `WK_MCP_SUPPORT_EMAIL`: Public support contact email shown on legal pages.\n")
	b.WriteString("- `WK_MCP_OPERATOR_NAME`: Public operator name shown on legal pages.\n")
	b.WriteString("- `WK_MCP_WORKIT_CLIENT_ID`: Upstream OIDC client ID (default `workit-mcp`).\n")
	b.WriteString("- `WK_MCP_SECRETS_DIR`: Directory holding one file per secret key (default `/run/arca-secrets`; file wins over env var).\n\n")
	b.WriteString("Secret keys (read file-first from `WK_MCP_SECRETS_DIR/<KEY>`, fallback to env var):\n\n")
	b.WriteString("- `WK_MCP_MASTER_KEY`: Required 32-byte hex or base64 master encryption key.\n")
	b.WriteString("- `WK_MCP_WORKIT_CLIENT_SECRET`: Upstream OIDC client secret.\n")
	b.WriteString("- `WK_CLIENT_ID` / `WK_CLIENT_SECRET`: Google OAuth 2.0 client credentials.\n")
	b.WriteString("- `WK_M365_CLIENT_ID` / `WK_M365_TENANT_ID`: Optional Microsoft 365 read-only pilot app credentials.\n")

	return b.String()
}

func (s *Server) handleLLMsFullTxt(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}

	writeGEOResponse(w, r, "text/plain; charset=utf-8", []byte(s.renderLLMsFullTxt()), false)
}

func (s *Server) publicTools() []mcpPublicTool {
	if s.tools == nil {
		return []mcpPublicTool{}
	}

	defs := s.tools.list(mcpProfileFull)
	out := make([]mcpPublicTool, 0, len(defs))

	for _, def := range defs {
		out = append(out, mcpPublicTool{
			Name:        def.Name,
			Description: def.Description,
		})
	}

	return out
}

func (s *Server) serverCardDescription() string {
	googleEnabled := s.providerConfigured(ProviderGoogle)
	m365Enabled := s.providerConfigured(ProviderM365)

	switch {
	case googleEnabled && m365Enabled:
		return workitDescription
	case googleEnabled:
		return "Hosted Streamable HTTP MCP server (OAuth 2.1, zero GCP setup) and native Go CLI for Google Workspace and offline DOCX editing (Microsoft 365 read-only pilot available for self-hosted deployments with WK_M365_CLIENT_ID)."
	case m365Enabled:
		return "Hosted Streamable HTTP MCP server (OAuth 2.1) for Microsoft 365 (read-only pilot) and staged DOCX editing, plus native Go CLI."
	default:
		return "Hosted Streamable HTTP MCP server (OAuth 2.1) for staged DOCX editing (no hosted workspace provider is enabled on this server), plus native Go CLI."
	}
}

func (s *Server) handleMCPServerCard(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}

	baseURL := strings.TrimRight(s.cfg.BaseURL, "/")

	card := mcpServerCard{
		Name:            serverCardName,
		Title:           serverCardTitle,
		Description:     s.serverCardDescription(),
		Version:         s.serverVersion(),
		ProtocolVersion: mcpProtocolVersion,
		Endpoint:        s.mcpEndpointURL(),
		Transport:       "streamable-http",
		Authentication: mcpServerCardAuth{
			Type:                        "oauth2.1",
			ProtectedResourceMetadata:   s.protectedResourceMetadataURL(),
			AuthorizationServerMetadata: baseURL + "/.well-known/oauth-authorization-server",
			Scopes:                      []string{scopeRead, scopeWrite},
			PKCE:                        []string{"S256"},
		},
		DocumentationURL: baseURL + "/",
		LLMsTxtURL:       baseURL + "/llms.txt",
		RepositoryURL:    workitRepoURL,
		License:          serverCardLicense,
		Tools:            s.publicTools(),
	}

	encoded, err := json.MarshalIndent(card, "", "  ")
	if err != nil {
		http.Error(w, "failed to encode server card", http.StatusInternalServerError)
		return
	}

	encoded = append(encoded, '\n')

	writeGEOResponse(w, r, "application/json; charset=utf-8", encoded, true)
}
