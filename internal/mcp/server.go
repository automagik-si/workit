package mcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultResourceURL is the canonical public Workit MCP resource URL.
	DefaultResourceURL = "https://workit.automagik.si"
	// DefaultUpstreamIssuer is the canonical id.automagik.si OIDC issuer.
	DefaultUpstreamIssuer = defaultUpstreamIssuer
	// DefaultAppName is the default public application name shown on legal pages.
	DefaultAppName = "Workit MCP"
	// DefaultSupportEmail is the default public support email shown on legal pages.
	DefaultSupportEmail = "support@automagik.dev"
	// DefaultOperatorName is the default public operator name shown on legal pages.
	DefaultOperatorName = "Automagik"

	mcpProtocolVersion    = "2025-03-26"
	maxMCPRequestBodySize = 1 << 20 // 1 MiB
	defaultSessionTTL     = 1 * time.Hour
	defaultHeartbeat      = 15 * time.Second
	sessionIDRandomBytes  = 32
	headerMCPSessionID    = "Mcp-Session-Id"
)

var (
	errMissingTokenStore = errors.New("mcp: token store is required")
	errInvalidJSONRPC    = errors.New("mcp: invalid json-rpc request")
)

// Config configures the Streamable HTTP MCP server and OAuth 2.1 AS/broker.
type Config struct {
	Addr                 string
	BaseURL              string
	ResourceURL          string
	UpstreamIssuer       string
	UpstreamAuthURL      string
	UpstreamTokenURL     string
	UpstreamJWKSURL      string
	UpstreamClientID     string
	UpstreamClientSecret string
	GoogleClientID       string
	GoogleClientSecret   string
	GoogleAuthURL        string
	GoogleTokenURL       string
	GoogleUserinfoURL    string
	GoogleAPIEndpoint    string
	M365ClientID         string
	M365TenantID         string
	M365AuthBaseURL      string
	M365GraphMeURL       string
	M365GraphBaseURL     string
	MasterKey            []byte
	TokenStore           ProviderTokenStore
	BearerValidator      BearerValidator
	UpstreamJWKS         *EdDSAJWKSValidator
	BrokerSigningKey     ed25519.PrivateKey
	HTTPClient           *http.Client
	CIMDClient           *http.Client
	AllowedOrigins       []string
	ReadOnly             bool
	AppName              string
	SupportEmail         string
	OperatorName         string
	SessionTTL           time.Duration
	HeartbeatInterval    time.Duration
	Now                  func() time.Time
}

type mcpSession struct {
	ID         string
	Tenant     TenantKey
	CreatedAt  time.Time
	LastSeenAt time.Time
	done       chan struct{}
	closeOnce  sync.Once
}

func (s *mcpSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

// Server serves the Streamable HTTP MCP endpoint, OAuth 2.1 AS/broker, per-tenant
// workspace connections, and official Google OAuth verification pages.
type Server struct {
	cfg           Config
	baseOrigin    string
	allowedOrigin map[string]struct{}
	validator     BearerValidator
	oauthAS       *oauthAS
	connections   *connectionManager
	tools         *toolRegistry
	mux           *http.ServeMux
	nowFn         func() time.Time

	sessionMu sync.RWMutex
	sessions  map[string]*mcpSession

	httpServerMu sync.Mutex
	httpServer   *http.Server
}

// NewServer constructs a configured Streamable HTTP MCP Server.
func NewServer(cfg Config) (*Server, error) {
	cfg = normalizeServerConfig(cfg)

	if len(cfg.MasterKey) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	if cfg.TokenStore == nil {
		return nil, errMissingTokenStore
	}

	upstreamJWKS := cfg.UpstreamJWKS
	if upstreamJWKS == nil {
		upstreamJWKS = NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			JWKSURL:    cfg.UpstreamJWKSURL,
			HTTPClient: cfg.HTTPClient,
			Now:        cfg.Now,
		})
	}

	as, err := newOAuthAS(oauthASConfig{
		BaseURL:              cfg.BaseURL,
		ResourceURL:          cfg.ResourceURL,
		UpstreamIssuer:       cfg.UpstreamIssuer,
		UpstreamAuthURL:      cfg.UpstreamAuthURL,
		UpstreamTokenURL:     cfg.UpstreamTokenURL,
		UpstreamClientID:     cfg.UpstreamClientID,
		UpstreamClientSecret: cfg.UpstreamClientSecret,
		MasterKey:            cfg.MasterKey,
		SigningKey:           cfg.BrokerSigningKey,
		UpstreamJWKS:         upstreamJWKS,
		HTTPClient:           cfg.HTTPClient,
		CIMDClient:           cfg.CIMDClient,
		Now:                  cfg.Now,
	})
	if err != nil {
		return nil, err
	}

	validator := cfg.BearerValidator
	if validator == nil {
		validator = &DualBearerValidator{
			BrokerIssuer:    cfg.BaseURL,
			UpstreamIssuer:  cfg.UpstreamIssuer,
			ResourceURL:     cfg.ResourceURL,
			BrokerValidator: as.brokerValidator(),
			UpstreamJWKS:    upstreamJWKS,
		}
	}

	conns, err := newConnectionManager(connectionManagerConfig{
		BaseURL:            cfg.BaseURL,
		MasterKey:          cfg.MasterKey,
		TokenStore:         cfg.TokenStore,
		GoogleClientID:     cfg.GoogleClientID,
		GoogleClientSecret: cfg.GoogleClientSecret,
		GoogleAuthURL:      cfg.GoogleAuthURL,
		GoogleTokenURL:     cfg.GoogleTokenURL,
		GoogleUserinfoURL:  cfg.GoogleUserinfoURL,
		M365ClientID:       cfg.M365ClientID,
		M365TenantID:       cfg.M365TenantID,
		M365AuthBaseURL:    cfg.M365AuthBaseURL,
		M365GraphMeURL:     cfg.M365GraphMeURL,
		HTTPClient:         cfg.HTTPClient,
		Now:                cfg.Now,
	})
	if err != nil {
		return nil, err
	}

	providers := newProviderFactory(providerFactoryConfig{
		TokenStore:         cfg.TokenStore,
		GoogleClientID:     cfg.GoogleClientID,
		GoogleClientSecret: cfg.GoogleClientSecret,
		GoogleTokenURL:     cfg.GoogleTokenURL,
		GoogleAPIEndpoint:  cfg.GoogleAPIEndpoint,
		M365ClientID:       cfg.M365ClientID,
		M365TenantID:       cfg.M365TenantID,
		M365AuthBaseURL:    cfg.M365AuthBaseURL,
		M365GraphBaseURL:   cfg.M365GraphBaseURL,
	})

	conns.providers = providers

	tools := newToolRegistry(cfg.ReadOnly, conns, providers)

	allowedOrigin := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, orig := range cfg.AllowedOrigins {
		if norm := normalizeOrigin(orig); norm != "" {
			allowedOrigin[norm] = struct{}{}
		}
	}

	srv := &Server{
		cfg:           cfg,
		baseOrigin:    originFromBaseURL(cfg.BaseURL),
		allowedOrigin: allowedOrigin,
		validator:     validator,
		oauthAS:       as,
		connections:   conns,
		tools:         tools,
		mux:           http.NewServeMux(),
		nowFn:         cfg.Now,
		sessions:      make(map[string]*mcpSession),
	}

	srv.registerRoutes()

	return srv, nil
}

func normalizeServerConfig(cfg Config) Config {
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = ":8080"
	}

	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = DefaultResourceURL
	}

	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")

	if strings.TrimSpace(cfg.ResourceURL) == "" {
		cfg.ResourceURL = cfg.BaseURL
	}

	cfg.ResourceURL = strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/")

	if strings.TrimSpace(cfg.UpstreamIssuer) == "" {
		cfg.UpstreamIssuer = DefaultUpstreamIssuer
	}

	cfg.UpstreamIssuer = strings.TrimRight(strings.TrimSpace(cfg.UpstreamIssuer), "/")

	if strings.TrimSpace(cfg.UpstreamAuthURL) == "" {
		cfg.UpstreamAuthURL = cfg.UpstreamIssuer + "/oauth2/authorize"
	}

	if strings.TrimSpace(cfg.UpstreamTokenURL) == "" {
		cfg.UpstreamTokenURL = cfg.UpstreamIssuer + "/oauth2/token"
	}

	if strings.TrimSpace(cfg.UpstreamJWKSURL) == "" {
		cfg.UpstreamJWKSURL = cfg.UpstreamIssuer + "/jwks"
	}

	if strings.TrimSpace(cfg.AppName) == "" {
		cfg.AppName = DefaultAppName
	}

	if strings.TrimSpace(cfg.SupportEmail) == "" {
		cfg.SupportEmail = DefaultSupportEmail
	}

	if strings.TrimSpace(cfg.OperatorName) == "" {
		cfg.OperatorName = DefaultOperatorName
	}

	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}

	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultHeartbeat
	}

	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return cfg
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/privacy", s.handlePrivacyPage)
	s.mux.HandleFunc("/terms", s.handleTermsPage)
	s.mux.HandleFunc("/", s.handleRootOrNotFound)

	s.mux.HandleFunc("/.well-known/oauth-protected-resource", s.oauthAS.handleProtectedResourceMetadata)
	s.mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.oauthAS.handleProtectedResourceMetadata)

	if u, err := url.Parse(s.cfg.ResourceURL); err == nil {
		cleanPath := strings.TrimRight(u.Path, "/")
		if cleanPath != "" && cleanPath != "/mcp" {
			s.mux.HandleFunc("/.well-known/oauth-protected-resource"+cleanPath, s.oauthAS.handleProtectedResourceMetadata)
		}
	}

	s.mux.HandleFunc("/.well-known/oauth-authorization-server", s.oauthAS.handleAuthorizationServerMetadata)
	s.mux.HandleFunc("/oauth/register", noStoreUnbuffered(s.oauthAS.handleRegister))
	s.mux.HandleFunc("/oauth/authorize", noStoreUnbuffered(s.oauthAS.handleAuthorize))
	s.mux.HandleFunc("/oauth/callback", noStoreUnbuffered(s.oauthAS.handleCallback))
	s.mux.HandleFunc("/oauth/token", noStoreUnbuffered(s.oauthAS.handleToken))
	s.mux.HandleFunc("/oauth/jwks", noStoreUnbuffered(s.oauthAS.handleJWKS))

	s.mux.HandleFunc("/mcp", noStoreUnbuffered(s.handleMCP))
	s.mux.HandleFunc("/connections", noStoreUnbuffered(s.handleConnectionsRoot))
	s.mux.HandleFunc("/connections/", noStoreUnbuffered(s.handleConnectionsSubpath))
}

// noStoreUnbuffered marks every response of a dynamic route (MCP, OAuth,
// provider connections) as uncacheable and tells buffering reverse proxies to
// pass bytes through as written, so SSE frames reach the client immediately.
func noStoreUnbuffered(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		next(w, r)
	}
}

// denyFraming forbids rendering an interactive approval page inside a frame.
func denyFraming(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
}

// Handler returns the root HTTP handler for the MCP server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// BrokerJWKSURL returns the broker's local JWKS endpoint path/URL.
func (s *Server) BrokerJWKSURL() string {
	return s.cfg.BaseURL + "/oauth/jwks"
}

// ListenAndServe starts the HTTP server on cfg.Addr until Shutdown or error.
func (s *Server) ListenAndServe() error {
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.httpServerMu.Lock()
	s.httpServer = srv
	s.httpServerMu.Unlock()

	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("mcp server listen: %w", err)
	}

	return nil
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.httpServerMu.Lock()
	srv := s.httpServer
	s.httpServerMu.Unlock()

	if srv == nil {
		return nil
	}

	if err := srv.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown mcp server: %w", err)
	}

	return nil
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writeJSONResponse(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRootOrNotFound(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	body := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>%s</title></head>
<body>
  <main>
    <h1>%s</h1>
    <p>%s provides a multi-tenant Model Context Protocol (MCP) server for Google Workspace and Microsoft 365.</p>
    <ul>
      <li>MCP Endpoint: <code>%s/mcp</code></li>
      <li>Protected Resource Metadata: <a href="/.well-known/oauth-protected-resource">/.well-known/oauth-protected-resource</a></li>
      <li><a href="/privacy">Privacy Policy</a></li>
      <li><a href="/terms">Terms of Service</a></li>
    </ul>
    <p>Operated by %s. Support: <a href="mailto:%s">%s</a></p>
  </main>
</body>
</html>`,
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.BaseURL),
		html.EscapeString(s.cfg.OperatorName),
		html.EscapeString(s.cfg.SupportEmail),
		html.EscapeString(s.cfg.SupportEmail),
	)

	_, _ = w.Write([]byte(body))
}

func (s *Server) handlePrivacyPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	body := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Privacy Policy — %s</title></head>
<body>
  <main>
    <h1>Privacy Policy for %s</h1>
    <p>Operator: %s | Contact: <a href="mailto:%s">%s</a></p>
    <h2>1. Data Accessed</h2>
    <p>When you connect a Google Workspace or Microsoft 365 account, %s accesses only the OAuth scopes you explicitly authorize (such as Drive, Gmail, or Calendar) on your behalf during authenticated MCP tool calls.</p>
    <h2>2. Google API Services User Data Policy &amp; Limited Use</h2>
    <p>%s's use and transfer to any other app of information received from Google APIs will adhere to the <a href="https://developers.google.com/terms/api-services-user-data-policy">Google API Services User Data Policy</a>, including the Limited Use requirements.</p>
    <p>Workspace data is never sold, used for advertising, or used to train generalized AI/ML models.</p>
    <h2>3. Token Storage &amp; Isolation</h2>
    <p>OAuth refresh tokens are encrypted at rest using AES-256-GCM bound to your authenticated identity (issuer and subject) and are never shared across tenants.</p>
    <h2>4. Retention &amp; Revocation</h2>
    <p>You may disconnect any linked account at any time via <code>DELETE /connections/{provider}/{account}</code> or revoke access directly in your Google Account permissions or Microsoft Account consent settings.</p>
  </main>
</body>
</html>`,
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.OperatorName),
		html.EscapeString(s.cfg.SupportEmail),
		html.EscapeString(s.cfg.SupportEmail),
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.AppName),
	)

	_, _ = w.Write([]byte(body))
}

func (s *Server) handleTermsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	body := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Terms of Service — %s</title></head>
<body>
  <main>
    <h1>Terms of Service for %s</h1>
    <p>Operated by %s (<a href="mailto:%s">%s</a>).</p>
    <p>By authenticating to %s and connecting third-party workspace accounts, you confirm you are authorized to grant access to those accounts and agree to use the service in compliance with applicable laws and provider terms.</p>
    <p>The service is provided as-is without warranty. You may revoke workspace access at any time; see our <a href="/privacy">Privacy Policy</a>.</p>
  </main>
</body>
</html>`,
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.AppName),
		html.EscapeString(s.cfg.OperatorName),
		html.EscapeString(s.cfg.SupportEmail),
		html.EscapeString(s.cfg.SupportEmail),
		html.EscapeString(s.cfg.AppName),
	)

	_, _ = w.Write([]byte(body))
}

func (s *Server) handleConnectionsRoot(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "workit:read or workit:write scope required")
		return
	}

	s.connections.handleListConnections(w, r, claims)
}

func (s *Server) handleConnectionsSubpath(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.EscapedPath(), "/connections/")
	parts := strings.Split(trimmed, "/")

	if len(parts) == 2 && parts[1] == "begin" {
		s.connections.handleBegin(w, r, Provider(strings.ToLower(parts[0])))
		return
	}

	if len(parts) == 2 && parts[1] == "callback" {
		s.connections.handleCallback(w, r, Provider(strings.ToLower(parts[0])))
		return
	}

	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	if len(parts) == 2 && parts[1] == "start" {
		if !claims.HasScope(scopeWrite) {
			writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "workit:write scope required")
			return
		}

		s.connections.handleStartConnection(w, r, claims, Provider(strings.ToLower(parts[0])))

		return
	}

	if (len(parts) == 2 && parts[1] == "token" && r.Method != http.MethodDelete) ||
		(len(parts) == 3 && parts[2] == "token") {
		var account string
		if len(parts) == 3 {
			account, _ = url.PathUnescape(parts[1])
			if strings.TrimSpace(account) == "" {
				writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "account is required")
				return
			}
		}

		s.connections.handleConnectionToken(w, r, claims, Provider(strings.ToLower(parts[0])), account, s.cfg.ReadOnly)

		return
	}

	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		if !claims.HasScope(scopeWrite) {
			writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "workit:write scope required")
			return
		}

		account, err := url.PathUnescape(parts[1])
		if err != nil {
			account = parts[1]
		}

		s.connections.handleDeleteConnection(w, r, claims, Provider(strings.ToLower(parts[0])), account)

		return
	}

	http.NotFound(w, r)
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !s.validateOrigin(w, r) {
		return
	}

	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleMCPPost(w, r, claims)
	case http.MethodGet:
		s.handleMCPGet(w, r, claims)
	case http.MethodDelete:
		s.handleMCPDelete(w, r, claims)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) validateOrigin(w http.ResponseWriter, r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}

	if len(origins) > 1 {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return false
	}

	norm := normalizeOrigin(origins[0])
	if norm == "" {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return false
	}

	if _, ok := s.allowedOrigin[norm]; ok {
		return true
	}

	if s.baseOrigin != "" && norm == s.baseOrigin {
		return true
	}

	http.Error(w, "forbidden origin", http.StatusForbidden)

	return false
}

func (s *Server) authenticateBearer(w http.ResponseWriter, r *http.Request) (TokenClaims, bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		s.writeUnauthorized(w)
		return TokenClaims{}, false
	}

	rawToken := strings.TrimSpace(authHeader[len("bearer "):])
	if rawToken == "" {
		s.writeUnauthorized(w)
		return TokenClaims{}, false
	}

	claims, err := s.validator.ValidateBearer(r.Context(), rawToken)
	if err != nil {
		s.writeUnauthorized(w)
		return TokenClaims{}, false
	}

	if tenantErr := claims.TenantKey().Validate(); tenantErr != nil {
		s.writeUnauthorized(w)
		return TokenClaims{}, false
	}

	return claims, true
}

func (s *Server) writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set(
		"WWW-Authenticate",
		fmt.Sprintf(
			`Bearer resource_metadata="%s/.well-known/oauth-protected-resource", scope="%s"`,
			s.cfg.BaseURL,
			scopeRead,
		),
	)
	writeJSONResponse(w, http.StatusUnauthorized, map[string]string{
		"error":             "unauthorized",
		"error_description": "valid bearer token required",
	})
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request, claims TokenClaims) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPRequestBodySize)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body exceeds 1 MiB limit", http.StatusRequestEntityTooLarge)
			return
		}

		writeJSONResponse(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "unreadable request body"},
		})

		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC payload"},
		})

		return
	}

	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeJSONResponse(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      nonEmptyID(req.ID),
			Error:   &jsonRPCError{Code: -32600, Message: errInvalidJSONRPC.Error()},
		})

		return
	}

	tenant := claims.TenantKey()

	if req.Method == "initialize" {
		if !hasJSONRPCID(req.ID) {
			writeJSONResponse(w, http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32600, Message: "initialize requires request id"},
			})

			return
		}

		sess, sessErr := s.createSession(tenant)
		if sessErr != nil {
			http.Error(w, "failed to create session", http.StatusInternalServerError)
			return
		}

		w.Header().Set(headerMCPSessionID, sess.ID)
		s.writeMCPResponse(w, r, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": mcpProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    s.cfg.AppName,
					"version": "1.0.0",
				},
			},
		})

		return
	}

	if _, ok := s.requireOwnedSession(w, r, tenant); !ok {
		return
	}

	// JSON-RPC notification or client response: return 202 Accepted with empty body.
	if !hasJSONRPCID(req.ID) || strings.TrimSpace(req.Method) == "" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.dispatchJSONRPC(r.Context(), claims, req)
	s.writeMCPResponse(w, r, resp)
}

func (s *Server) handleMCPGet(w http.ResponseWriter, r *http.Request, claims TokenClaims) {
	sess, ok := s.requireOwnedSession(w, r, claims.TenantKey())
	if !ok {
		return
	}

	flusher, canFlush := w.(http.Flusher)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(w, ": connected\n\n")

	if canFlush {
		flusher.Flush()
	}

	ticker := time.NewTicker(s.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sess.done:
			return
		case <-ticker.C:
			_, _ = io.WriteString(w, ": ping\n\n")

			if canFlush {
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleMCPDelete(w http.ResponseWriter, r *http.Request, claims TokenClaims) {
	sess, ok := s.requireOwnedSession(w, r, claims.TenantKey())
	if !ok {
		return
	}

	s.deleteSession(sess.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) dispatchJSONRPC(ctx context.Context, claims TokenClaims, req jsonRPCRequest) jsonRPCResponse {
	switch req.Method {
	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.tools.list(),
			},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}

		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params"},
			}
		}

		res, errCode, err := s.tools.call(ctx, claims, strings.TrimSpace(params.Name), params.Arguments)
		if err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: errCode, Message: err.Error()},
			}
		}

		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) writeMCPResponse(w http.ResponseWriter, r *http.Request, resp jsonRPCResponse) {
	if prefersSSE(r.Header.Get("Accept")) {
		encoded, err := json.Marshal(resp)
		if err != nil {
			http.Error(w, "encode response", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", encoded)

		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		return
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (s *Server) createSession(tenant TenantKey) (*mcpSession, error) {
	id, err := randomURLToken(sessionIDRandomBytes)
	if err != nil {
		return nil, err
	}

	now := s.nowFn().UTC()
	sess := &mcpSession{
		ID:         id,
		Tenant:     tenant.normalized(),
		CreatedAt:  now,
		LastSeenAt: now,
		done:       make(chan struct{}),
	}

	s.sessionMu.Lock()
	s.pruneExpiredSessionsLocked(now)
	s.sessions[id] = sess
	s.sessionMu.Unlock()

	return sess, nil
}

func (s *Server) requireOwnedSession(w http.ResponseWriter, r *http.Request, caller TenantKey) (*mcpSession, bool) {
	sessionID := strings.TrimSpace(r.Header.Get(headerMCPSessionID))
	if sessionID == "" {
		http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
		return nil, false
	}

	now := s.nowFn().UTC()
	normCaller := caller.normalized()

	s.sessionMu.Lock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		s.sessionMu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)

		return nil, false
	}

	if now.Sub(sess.LastSeenAt) > s.cfg.SessionTTL {
		delete(s.sessions, sessionID)
		sess.close()
		s.sessionMu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)

		return nil, false
	}

	// Strictly return 404 (never 403) when another tenant probes a session ID.
	if sess.Tenant != normCaller {
		s.sessionMu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)

		return nil, false
	}

	sess.LastSeenAt = now

	s.sessionMu.Unlock()

	return sess, true
}

func (s *Server) deleteSession(sessionID string) {
	s.sessionMu.Lock()

	sess, ok := s.sessions[sessionID]
	if ok {
		delete(s.sessions, sessionID)
		sess.close()
	}

	s.sessionMu.Unlock()
}

func (s *Server) pruneExpiredSessionsLocked(now time.Time) {
	for id, sess := range s.sessions {
		if now.Sub(sess.LastSeenAt) > s.cfg.SessionTTL {
			delete(s.sessions, id)
			sess.close()
		}
	}
}

func hasJSONRPCID(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null"
}

func nonEmptyID(raw json.RawMessage) json.RawMessage {
	if hasJSONRPCID(raw) {
		return raw
	}

	return json.RawMessage("null")
}

func prefersSSE(accept string) bool {
	lower := strings.ToLower(accept)
	if !strings.Contains(lower, "text/event-stream") {
		return false
	}

	return !strings.Contains(lower, "application/json")
}

func originFromBaseURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}

	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func normalizeOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "?#") {
		return ""
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}

	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return ""
	}

	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}
