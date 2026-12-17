package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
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
	headerMCPProfile      = "X-Workit-MCP-Profile"
	mcpProfileFull        = "full"
	mcpProfileCore        = "core"
)

var (
	errMissingTokenStore            = errors.New("mcp: token store is required")
	errPersistentTokenStoreRequired = errors.New("mcp: hosted server requires persistent sqlite token store")
	errCustomValidatorDisallowed    = errors.New("mcp: custom bearer validator is not allowed in hosted oauth mode")
	errInvalidJSONRPC               = errors.New("mcp: invalid json-rpc request")
)

// Config configures the Streamable HTTP MCP server and OAuth 2.1 AS/broker.
type Config struct {
	Addr                       string
	BaseURL                    string
	ResourceURL                string
	UpstreamIssuer             string
	UpstreamAuthURL            string
	UpstreamTokenURL           string
	UpstreamJWKSURL            string
	UpstreamClientID           string
	UpstreamClientSecret       string
	GoogleClientID             string
	GoogleClientSecret         string
	GoogleAuthURL              string
	GoogleTokenURL             string
	GoogleUserinfoURL          string
	GoogleAPIEndpoint          string
	M365ClientID               string
	M365TenantID               string
	M365AuthBaseURL            string
	M365GraphMeURL             string
	M365GraphBaseURL           string
	MasterKey                  []byte
	TokenStore                 ProviderTokenStore
	GrantUseResolver           GrantUseResolver
	CustodyPolicy              CustodyPolicy
	EnableClientCustody        bool
	EnableBrowserVault         bool
	EnableDelegatedLeases      bool
	EnableDelegatedLeaseWrites bool
	VaultRPID                  string
	UpstreamPasskeyLookupURL   string
	UpstreamPasskeyCounterURL  string
	Environment                string
	GuestSignerKey             ed25519.PrivateKey
	GuestSignerID              []byte
	GuestTrustSet              map[string]ed25519.PublicKey
	BootID                     []byte
	CustodyExchangeTimeout     time.Duration
	BearerValidator            BearerValidator
	UpstreamJWKS               *EdDSAJWKSValidator
	BrokerSigningKey           ed25519.PrivateKey
	HTTPClient                 *http.Client
	CIMDClient                 *http.Client
	AllowedOrigins             []string
	ReadOnly                   bool
	AppName                    string
	ServerVersion              string
	SupportEmail               string
	OperatorName               string
	SessionTTL                 time.Duration
	HeartbeatInterval          time.Duration
	GrantPurgeInterval         time.Duration
	ArtifactDir                string
	ArtifactMaxTotalBytes      int64
	RequireEphemeralArtifacts  bool
	Now                        func() time.Time
}

type mcpSession struct {
	ID         string
	Tenant     TenantKey
	Profile    string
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
	custody       *guestCustodyEngine
	vaultAuth     *vaultAuthManager
	vaultGrants   *vaultGrantEngine
	leaseStore    LeaseStore
	leases        *leaseManager
	artifacts     *artifactStore
	tools         *toolRegistry
	mux           *http.ServeMux
	nowFn         func() time.Time

	sessionMu sync.RWMutex
	sessions  map[string]*mcpSession

	httpServerMu sync.Mutex
	httpServer   *http.Server

	closeOnce      sync.Once
	grantPurgeStop chan struct{}
	grantPurgeDone chan struct{}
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

	// Run shared pure configuration checks before mutating any persistent store
	// state (such as locking exchanging grants or lease audit hygiene).
	if err := validateServerConfig(cfg, false); err != nil {
		return nil, err
	}

	oauthState, ok := cfg.TokenStore.(oauthStateStore)
	if !ok {
		return nil, errMissingOAuthStateStore
	}

	grantStore, _ := cfg.TokenStore.(GrantStore)
	if (cfg.CustodyPolicy.SealedOnly || cfg.EnableClientCustody || cfg.EnableBrowserVault || cfg.EnableDelegatedLeases) && grantStore == nil {
		return nil, errMissingGrantStore
	}

	leaseStore, _ := cfg.TokenStore.(LeaseStore)
	if cfg.EnableDelegatedLeases && leaseStore == nil {
		return nil, errMissingLeaseStore
	}

	if grantStore != nil {
		if lockErr := lockStartupExchangingGrants(grantStore); lockErr != nil {
			return nil, fmt.Errorf("lock unresolved exchanging grants on startup: %w", lockErr)
		}
	}

	if leaseStore != nil {
		if bootErr := runStartupLeaseAuditHygiene(leaseStore, cfg.Now().UTC()); bootErr != nil {
			return nil, fmt.Errorf("run startup lease audit hygiene: %w", bootErr)
		}
	}

	providerStore := cfg.TokenStore
	if cfg.CustodyPolicy.SealedOnly {
		providerStore = sealedOnlyProviderStore{inner: cfg.TokenStore}
	}

	hostedOAuthMode := strings.TrimSpace(cfg.UpstreamClientID) != "" || cfg.RequireEphemeralArtifacts
	if hostedOAuthMode {
		sqliteStore, persistent := cfg.TokenStore.(*SQLiteTokenStore)
		if !persistent || !sqliteStore.isPersistentOAuthStateStore() {
			return nil, errPersistentTokenStoreRequired
		}

		if cfg.BearerValidator != nil {
			return nil, errCustomValidatorDisallowed
		}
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
		StateStore:           oauthState,
		Now:                  cfg.Now,
	})
	if err != nil {
		return nil, err
	}

	brokerDual, err := NewDualBearerValidator(DualBearerValidator{
		BrokerIssuer:        cfg.BaseURL,
		UpstreamIssuer:      cfg.UpstreamIssuer,
		ResourceURL:         cfg.ResourceURL,
		BrokerValidator:     as.brokerValidator(),
		UpstreamJWKS:        upstreamJWKS,
		brokerFamilyChecker: as.checkBrokerFamily,
	})
	if err != nil {
		return nil, err
	}

	var validator BearerValidator = brokerDual
	if cfg.BearerValidator != nil {
		validator = &brokerEnforcingValidator{
			brokerIssuer: cfg.BaseURL,
			broker:       brokerDual,
			custom:       cfg.BearerValidator,
		}
	}

	conns, err := newConnectionManager(connectionManagerConfig{
		BaseURL:            cfg.BaseURL,
		MasterKey:          cfg.MasterKey,
		TokenStore:         providerStore,
		GrantStore:         grantStore,
		CustodyPolicy:      cfg.CustodyPolicy,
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
		TokenStore:         providerStore,
		GrantStore:         grantStore,
		GrantUseResolver:   cfg.GrantUseResolver,
		CustodyPolicy:      cfg.CustodyPolicy,
		GoogleClientID:     cfg.GoogleClientID,
		GoogleClientSecret: cfg.GoogleClientSecret,
		GoogleTokenURL:     cfg.GoogleTokenURL,
		GoogleAPIEndpoint:  cfg.GoogleAPIEndpoint,
		M365ClientID:       cfg.M365ClientID,
		M365TenantID:       cfg.M365TenantID,
		M365AuthBaseURL:    cfg.M365AuthBaseURL,
		M365GraphBaseURL:   cfg.M365GraphBaseURL,
		Now:                cfg.Now,
	})

	conns.providers = providers

	artifacts, err := newArtifactStore(artifactStoreConfig{
		Dir:              cfg.ArtifactDir,
		MaxTotalBytes:    cfg.ArtifactMaxTotalBytes,
		RequireEphemeral: cfg.RequireEphemeralArtifacts,
		Now:              cfg.Now,
	})
	if err != nil {
		return nil, err
	}

	tools, err := newToolRegistry(cfg.ReadOnly, cfg.MasterKey, cfg.Now, conns, providers)
	if err != nil {
		_ = artifacts.Close()
		return nil, err
	}

	tools.registerArtifactTools(artifacts)

	var custodyEngine *guestCustodyEngine
	if cfg.EnableClientCustody || ((cfg.EnableBrowserVault || cfg.EnableDelegatedLeases) && len(cfg.GuestSignerKey) > 0) {
		custodyEngine, err = newGuestCustodyEngine(guestCustodyConfig{
			Environment:         cfg.Environment,
			ResourceURL:         cfg.ResourceURL,
			SignerKey:           cfg.GuestSignerKey,
			SignerID:            cfg.GuestSignerID,
			TrustSet:            cfg.GuestTrustSet,
			BrokerSigningKey:    as.signingKey,
			ConfiguredBrokerKey: cfg.BrokerSigningKey,
			MasterKey:           cfg.MasterKey,
			BootID:              cfg.BootID,
			Grants:              grantStore,
			Connections:         conns,
			Providers:           providers,
			Artifacts:           artifacts,
			Catalog:             tools.catalog,
			HTTPClient:          cfg.HTTPClient,
			ExchangeTimeout:     cfg.CustodyExchangeTimeout,
			Now:                 cfg.Now,
		})
		if err != nil {
			_ = artifacts.Close()
			return nil, err
		}

		if providers.grantUse == nil {
			providers.grantUse = custodyEngine
		}
	} else if len(cfg.GuestSignerKey) > 0 {
		validatedKey, _, valErr := validateGuestSignerIdentity(
			cfg.GuestSignerKey,
			cfg.GuestSignerID,
			cfg.GuestTrustSet,
			[]ed25519.PrivateKey{as.signingKey, cfg.BrokerSigningKey},
			cfg.MasterKey,
			false,
		)
		if valErr != nil {
			_ = artifacts.Close()
			return nil, valErr
		}

		clear(validatedKey)
	}

	var (
		vaultAuth   *vaultAuthManager
		vaultGrants *vaultGrantEngine
	)

	if cfg.EnableBrowserVault {
		vaultStore, _ := cfg.TokenStore.(VaultStore)

		vaultAuth, err = newVaultAuthManager(vaultAuthConfig{
			ResourceURL:       cfg.ResourceURL,
			UpstreamIssuer:    cfg.UpstreamIssuer,
			UpstreamAuthURL:   cfg.UpstreamAuthURL,
			UpstreamTokenURL:  cfg.UpstreamTokenURL,
			UpstreamClientID:  cfg.UpstreamClientID,
			UpstreamClientKey: cfg.UpstreamClientSecret,
			PasskeyLookupURL:  cfg.UpstreamPasskeyLookupURL,
			PasskeyCounterURL: cfg.UpstreamPasskeyCounterURL,
			RPID:              cfg.VaultRPID,
			UpstreamJWKS:      upstreamJWKS,
			VaultStore:        vaultStore,
			HTTPClient:        cfg.HTTPClient,
			Now:               cfg.Now,
		})
		if err != nil {
			if custodyEngine != nil {
				custodyEngine.Close()
			}

			_ = artifacts.Close()

			return nil, err
		}

		vaultGrants = newVaultGrantEngine(vaultGrantEngineConfig{
			Environment: cfg.Environment,
			ResourceURL: cfg.ResourceURL,
			VaultStore:  vaultStore,
			GrantStore:  grantStore,
			Custody:     custodyEngine,
			Connections: conns,
			Providers:   providers,
			Artifacts:   artifacts,
			Tools:       tools,
			Now:         cfg.Now,
		})
	}

	var leaseMgr *leaseManager

	if cfg.EnableDelegatedLeases {
		vaultStore, _ := cfg.TokenStore.(VaultStore)
		leaseMgr = newLeaseManager(leaseManagerConfig{
			Environment:                cfg.Environment,
			ResourceURL:                cfg.ResourceURL,
			BaseURL:                    cfg.BaseURL,
			LeaseStore:                 leaseStore,
			VaultStore:                 vaultStore,
			GrantStore:                 grantStore,
			OAuthAS:                    as,
			Custody:                    custodyEngine,
			VaultGrants:                vaultGrants,
			Providers:                  providers,
			Catalog:                    tools.catalog,
			WriteCatalog:               tools.writeCatalog,
			Tools:                      tools,
			EnableDelegatedLeaseWrites: cfg.EnableDelegatedLeaseWrites && !cfg.ReadOnly,
			ReadOnly:                   cfg.ReadOnly,
			Now:                        cfg.Now,
		})

		as.onFamilyRevoked = func(familyID string) {
			leaseMgr.RevokeByFamily(familyID, "family_reuse")
		}
		as.onTenantSessionsRevoked = func(tenant TenantKey) {
			leaseMgr.RevokeByTenant(tenant, "sessions_revoked")
		}
		conns.onDisconnect = func(tenant TenantKey, provider Provider, account string) {
			leaseMgr.RevokeByAccount(tenant, provider, account, "provider_disconnect")
		}

		if vaultGrants != nil {
			vaultGrants.onVaultCancel = func(tenant TenantKey, vaultID []byte) {
				leaseMgr.RevokeByVault(tenant, vaultID, "vault_changed")
			}
			vaultGrants.onGrantDeleted = func(tenant TenantKey, grantID []byte) {
				leaseMgr.RevokeByGrant(tenant, grantID, "grant_deleted")
			}
			vaultGrants.onGrantReplaced = func(tenant TenantKey, grantID []byte, newGen int64, ownerOpSeq uint64) {
				leaseMgr.NotifyGrantReplaced(tenant, grantID, newGen, ownerOpSeq)
			}
		}

		if custodyEngine != nil {
			custodyEngine.onGrantDeleted = func(tenant TenantKey, grantID []byte) {
				leaseMgr.RevokeByGrant(tenant, grantID, "grant_deleted")
			}
		}

		tools.registerLeaseTools(leaseMgr, cfg.BaseURL)
	}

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
		custody:       custodyEngine,
		vaultAuth:     vaultAuth,
		vaultGrants:   vaultGrants,
		leaseStore:    leaseStore,
		leases:        leaseMgr,
		artifacts:     artifacts,
		tools:         tools,
		mux:           http.NewServeMux(),
		nowFn:         cfg.Now,
		sessions:      make(map[string]*mcpSession),
	}

	srv.registerRoutes()
	srv.registerCustodyRoutes()
	srv.registerVaultRoutes()
	srv.registerLeaseRoutes()

	if grantStore != nil || leaseStore != nil {
		srv.grantPurgeStop = make(chan struct{})
		srv.grantPurgeDone = make(chan struct{})

		startGrantPurgeWorker(srv, grantStore, cfg.GrantPurgeInterval)
	}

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

	cfg.ServerVersion = strings.TrimPrefix(strings.TrimSpace(cfg.ServerVersion), "v")
	if cfg.ServerVersion == "" {
		cfg.ServerVersion = serverCardVersion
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

	if cfg.GrantPurgeInterval <= 0 {
		cfg.GrantPurgeInterval = defaultGrantPurgeInterval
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
	s.registerGEORoutes(s.mux)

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
	s.mux.HandleFunc("/oauth/sessions", noStoreUnbuffered(s.handleOAuthSessions))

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

// Handler returns the root HTTP handler for the MCP server.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	// Check assets before ServeMux can redirect dot segments to a cleaned URL.
	if strings.HasPrefix(r.URL.Path, "/assets/") || strings.HasPrefix(r.URL.EscapedPath(), "/assets/") {
		if s.serveVaultAsset(w, r) {
			return
		}

		serveAsset(w, r)

		return
	}

	s.mux.ServeHTTP(w, r)
}

// BrokerJWKSURL returns the broker's local JWKS endpoint path/URL.
func (s *Server) BrokerJWKSURL() string {
	return s.cfg.BaseURL + "/oauth/jwks"
}

// ListenAndServe starts the HTTP server on cfg.Addr until Shutdown or error.
func (s *Server) ListenAndServe() error {
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.Handler(),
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

// Shutdown gracefully stops the HTTP server and releases ephemeral resources.
func (s *Server) Shutdown(ctx context.Context) error {
	s.httpServerMu.Lock()
	srv := s.httpServer
	s.httpServerMu.Unlock()

	var shutdownErr error

	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil {
			shutdownErr = fmt.Errorf("shutdown mcp server: %w", err)
		}
	}

	closeErr := s.Close()

	if shutdownErr != nil {
		return shutdownErr
	}

	return closeErr
}

// Close releases background workers and ephemeral artifact storage.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		if s.grantPurgeStop != nil {
			close(s.grantPurgeStop)
		}

		if s.grantPurgeDone != nil {
			<-s.grantPurgeDone
		}

		if s.leases != nil {
			s.leases.Close()
		}

		if s.vaultGrants != nil {
			s.vaultGrants.Close()
		}

		if s.custody != nil {
			s.custody.Close()
		}

		if s.vaultAuth != nil {
			s.vaultAuth.Close()
		}

		if s.connections != nil {
			s.connections.Close()
		}
	})

	if s.artifacts != nil {
		return s.artifacts.Close()
	}

	return nil
}

// startGrantPurgeWorker launches the server-lifetime background grant purge worker.
// It is stopped deterministically by Server.Close rather than bound to a caller context.
var startGrantPurgeWorker = func(s *Server, grants GrantStore, interval time.Duration) {
	go s.runGrantPurgeLoop(grants, interval)
}

var lockStartupExchangingGrants = func(grants GrantStore) error {
	if _, err := grants.LockUnresolvedExchangingGrants(grantPurgeContext{}); err != nil {
		return fmt.Errorf("lock startup exchanging grants: %w", err)
	}

	return nil
}

var runStartupLeaseAuditHygiene = func(store LeaseStore, now time.Time) error {
	if _, err := store.MarkActiveLeasesInterruptedOnBoot(grantPurgeContext{}, now); err != nil {
		return fmt.Errorf("mark active leases interrupted on boot: %w", err)
	}

	cutoff := now.UTC().Add(-leaseAuditRetention).Unix()
	if _, err := store.PurgeExpiredLeaseEvents(grantPurgeContext{}, cutoff); err != nil {
		return fmt.Errorf("purge expired lease events on boot: %w", err)
	}

	return nil
}

func (s *Server) runGrantPurgeLoop(grants GrantStore, interval time.Duration) {
	defer close(s.grantPurgeDone)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.grantPurgeStop:
			return
		case <-ticker.C:
			s.sweepExpiredGrants(grants)
		}
	}
}

type grantPurgeContext struct {
	stop <-chan struct{}
}

func (c grantPurgeContext) Deadline() (time.Time, bool) { return time.Time{}, false }

func (c grantPurgeContext) Done() <-chan struct{} { return c.stop }

func (c grantPurgeContext) Err() error {
	select {
	case <-c.stop:
		return context.Canceled
	default:
		return nil
	}
}

func (c grantPurgeContext) Value(any) any { return nil }

func (s *Server) sweepExpiredGrants(grants GrantStore) {
	sweepCtx := grantPurgeContext{stop: s.grantPurgeStop}
	now := s.nowFn().UTC()

	if grants != nil {
		_, _ = grants.PurgeExpiredPendingGrants(sweepCtx, now)
		_, _ = grants.PurgeExpiredGrants(sweepCtx, now)
	}

	if s.leases != nil {
		s.leases.Sweep(now)
	}

	if s.leaseStore != nil {
		_, _ = s.leaseStore.PurgeExpiredLeaseEvents(sweepCtx, now.Add(-leaseAuditRetention).Unix())
	}

	if s.custody != nil {
		s.custody.Sweep(now)
	}

	if s.vaultAuth != nil {
		s.vaultAuth.Sweep(now)
	}

	if s.connections != nil {
		s.connections.Sweep(now)
	}
}

func (s *Server) providerConfigured(provider Provider) bool {
	return s.connections != nil && s.connections.providerConfigured(provider)
}

func (s *Server) initializeInstructions(profile string, claims TokenClaims) string {
	googleEnabled := s.providerConfigured(ProviderGoogle)
	m365Enabled := s.providerConfigured(ProviderM365)
	isCore := profile == mcpProfileCore

	if !googleEnabled && !m365Enabled {
		parts := []string{
			"No workspace providers are enabled on this server; contact the server operator to configure a provider.",
		}

		if !isCore {
			parts = append(parts, "Staged DOCX inspection and tracked-replacement tools remain available.")
		}

		if s.cfg.ReadOnly {
			parts = append(parts, "This server is running in read-only mode; remote workspace write tools are disabled.")
		}

		return strings.Join(parts, " ")
	}

	canWrite := claims.HasScope(scopeWrite)
	parts := []string{
		"Call workit_connection_status first to check linked accounts and available providers.",
	}

	if canWrite {
		parts = append(parts, "If no account is linked, call workit_connect_provider and share the authorization link with the user.")
	} else {
		parts = append(parts, "Linking a new account requires the workit:write scope.")
	}

	if googleEnabled {
		if isCore {
			parts = append(parts, "Use workit_read to batch up to 8 Google Workspace reads and workit_describe to discover compiled operations.")
		} else {
			parts = append(parts, "Use dedicated tools for simple requests, workit_read to batch up to 8 Google Workspace reads, and workit_describe to discover compiled operations.")
		}
	}

	if m365Enabled {
		if isCore {
			parts = append(parts, "Microsoft 365 tools require the default/full profile and are hidden in ?profile=core.")
		} else {
			parts = append(parts, "Use the Microsoft 365 Outlook and Calendar tools to read mail and schedule availability.")
		}
	}

	if s.cfg.ReadOnly {
		parts = append(parts, "This server is running in read-only mode; remote workspace write tools are disabled.")
	} else if googleEnabled && canWrite {
		parts = append(parts, "For compiled Google Workspace writes, call workit_describe with kind=\"write\", preview with workit_apply (dry_run=true), confirm with the user, and only then execute with workit_apply (dry_run=false).")
		if !isCore {
			parts = append(parts, "Ask the user before sending email, creating calendar events, or uploading files.")
		}
	}

	return strings.Join(parts, " ")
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

	if !requireReadOnlyMethod(w, r) {
		return
	}

	addVaryHeader(w.Header(), "Accept")

	if prefersMarkdown(strings.Join(r.Header.Values("Accept"), ", ")) {
		s.writeHomeMarkdown(w, r)
		return
	}

	s.writeDocument(w, r, "home", s.cfg.AppName)
}

func addVaryHeader(h http.Header, token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}

	for _, raw := range h.Values("Vary") {
		for part := range strings.SplitSeq(raw, ",") {
			existing := strings.TrimSpace(part)
			if existing == "*" || strings.EqualFold(existing, token) {
				return
			}
		}
	}

	h.Add("Vary", token)
}

func (s *Server) handlePrivacyPage(w http.ResponseWriter, r *http.Request) {
	s.writeDocument(w, r, "privacy", "Privacy Policy for "+s.cfg.AppName)
}

func (s *Server) handleTermsPage(w http.ResponseWriter, r *http.Request) {
	s.writeDocument(w, r, "terms", "Terms of Service for "+s.cfg.AppName)
}

func (s *Server) writeDocument(w http.ResponseWriter, r *http.Request, name, title string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writeBrowserPage(w, http.StatusOK, name, s.newDocumentPage(name, title), false)
}

func (s *Server) isLeaseBoundFamily(ctx context.Context, claims TokenClaims) (bool, error) {
	if !claims.IsBrokerIssued() || !isCanonicalBrokerSessionID(claims.SessionID) {
		return false, nil
	}

	if s.leases != nil && s.leases.HasActiveLeaseForFamily(claims.SessionID) {
		return true, nil
	}

	if s.leaseStore == nil {
		return false, nil
	}

	bound, err := s.leaseStore.IsLeaseFamilyBound(ctx, claims.SessionID)
	if err != nil {
		return false, fmt.Errorf("check lease family binding: %w", err)
	}

	return bound, nil
}

func (s *Server) rejectLeaseBoundManagementRoute(w http.ResponseWriter, r *http.Request, claims TokenClaims) bool {
	bound, err := s.isLeaseBoundFamily(r.Context(), claims)
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "lease family check unavailable")
		return true
	}

	if bound {
		writeOAuthError(w, http.StatusForbidden, errCodeLeasePolicyDenied, "management routes are not permitted on lease-bound broker families")
		return true
	}

	return false
}

func (s *Server) handleConnectionsRoot(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	if s.rejectLeaseBoundManagementRoute(w, r, claims) {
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

	if s.rejectLeaseBoundManagementRoute(w, r, claims) {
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

		provider := Provider(strings.ToLower(parts[0]))
		s.connections.handleDeleteConnection(w, r, claims, provider, account, func() {
			if s.leases != nil {
				s.leases.RevokeByAccount(claims.TenantKey(), provider, account, "provider_disconnect")
			}

			if s.artifacts != nil {
				s.artifacts.PurgeAccount(claims.TenantKey(), provider, account)
			}
		})

		return
	}

	http.NotFound(w, r)
}

// handleOAuthSessions implements DELETE /oauth/sessions for direct Automagik ID
// callers. It atomically revokes all persisted MCP OAuth refresh sessions for
// the authenticated tenant while leaving provider connections, upstream
// identity, and other tenants untouched. Once revocation commits, Workit
// rejects new requests using those broker sessions (including still-unexpired
// 300s + 30s skew broker access JWTs); work already accepted may finish.
func (s *Server) handleOAuthSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	if !s.validateOrigin(w, r) {
		return
	}

	claims, ok := s.authenticateBearerWithScope(w, r, scopeWrite)
	if !ok {
		return
	}

	if claims.IsBrokerIssued() {
		writeOAuthError(
			w,
			http.StatusForbidden,
			"direct_token_required",
			"direct Automagik ID token required to revoke MCP sessions",
		)

		return
	}

	if !claims.HasScope(scopeWrite) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", scope="%s"`, scopeWrite))
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "workit:write scope required")

		return
	}

	if err := s.oauthAS.revokeTenantSessions(r.Context(), claims.TenantKey()); err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to revoke oauth sessions")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	// Capture and strip Workit-Grant immediately so it never leaks to logs or downstream handlers.
	rawGrantHandle := strings.TrimSpace(r.Header.Get(headerWorkitGrant))
	r.Header.Del(headerWorkitGrant)

	if !s.validateOrigin(w, r) {
		return
	}

	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleMCPPost(w, r, claims, rawGrantHandle)
	case http.MethodGet:
		if rawGrantHandle != "" {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "Workit-Grant header is only permitted on POST /mcp tools/call")
			return
		}

		s.handleMCPGet(w, r, claims)
	case http.MethodDelete:
		if rawGrantHandle != "" {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "Workit-Grant header is only permitted on POST /mcp tools/call")
			return
		}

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
	return s.authenticateBearerWithScope(w, r, scopeRead)
}

func (s *Server) authenticateBearerWithScope(
	w http.ResponseWriter,
	r *http.Request,
	requiredScope string,
) (TokenClaims, bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		s.writeUnauthorizedWithScope(w, requiredScope)
		return TokenClaims{}, false
	}

	rawToken := strings.TrimSpace(authHeader[len("bearer "):])
	if rawToken == "" {
		s.writeUnauthorizedWithScope(w, requiredScope)
		return TokenClaims{}, false
	}

	claims, err := s.validator.ValidateBearer(r.Context(), rawToken)
	if err != nil {
		if errors.Is(err, errBrokerSessionUnavailable) {
			writeOAuthError(
				w,
				http.StatusServiceUnavailable,
				"temporarily_unavailable",
				"session verification temporarily unavailable",
			)

			return TokenClaims{}, false
		}

		s.writeUnauthorizedWithScope(w, requiredScope)

		return TokenClaims{}, false
	}

	if tenantErr := claims.TenantKey().Validate(); tenantErr != nil {
		s.writeUnauthorizedWithScope(w, requiredScope)
		return TokenClaims{}, false
	}

	return claims, true
}

// brokerEnforcingValidator wraps an embedder-supplied custom BearerValidator so
// broker-issued tokens or asserted delegation (UpstreamIssuer != "") always
// satisfy the server's broker verification profile and live-family check, while
// direct privileges require a verified non-broker issuer.
type brokerEnforcingValidator struct {
	brokerIssuer string
	broker       *DualBearerValidator
	custom       BearerValidator
}

func (v *brokerEnforcingValidator) ValidateBearer(ctx context.Context, token string) (TokenClaims, error) {
	if iss, err := unverifiedIssuer(token); err == nil && iss == v.brokerIssuer {
		return v.broker.ValidateBearer(ctx, token)
	}

	claims, err := v.custom.ValidateBearer(ctx, token)
	if err != nil {
		return TokenClaims{}, fmt.Errorf("validate custom bearer: %w", err)
	}

	normIss := strings.TrimRight(strings.TrimSpace(claims.Issuer), "/")
	if normIss == "" {
		return TokenClaims{}, ErrInvalidIssuer
	}

	if normIss == v.brokerIssuer || claims.IsBrokerIssued() {
		return v.broker.ValidateBearer(ctx, token)
	}

	claims.UpstreamIssuer = ""

	return claims, nil
}

func (s *Server) writeUnauthorizedWithScope(w http.ResponseWriter, requiredScope string) {
	w.Header().Set(
		"WWW-Authenticate",
		fmt.Sprintf(
			`Bearer resource_metadata="%s/.well-known/oauth-protected-resource", scope="%s"`,
			s.cfg.BaseURL,
			requiredScope,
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
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request, claims TokenClaims, rawGrantHandle string) {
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
		if rawGrantHandle != "" {
			writeJSONResponse(w, http.StatusForbidden, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      nonEmptyID(req.ID),
				Error:   &jsonRPCError{Code: -32003, Message: "Workit-Grant header is only permitted on tools/call"},
			})

			return
		}
		if !hasJSONRPCID(req.ID) {
			writeJSONResponse(w, http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32600, Message: "initialize requires request id"},
			})

			return
		}

		profile, profErr := resolveMCPProfile(r)
		if profErr != nil {
			writeJSONResponse(w, http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: profErr.Error()},
			})

			return
		}

		sess, sessErr := s.createSession(tenant, profile)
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
					"version": s.serverVersion(),
				},
				"instructions": s.initializeInstructions(profile, claims),
			},
		})

		return
	}

	sess, ok := s.requireOwnedSession(w, r, tenant)
	if !ok {
		return
	}

	// JSON-RPC notification or client response: return 202 Accepted with empty body.
	if !hasJSONRPCID(req.ID) || strings.TrimSpace(req.Method) == "" {
		if rawGrantHandle != "" {
			writeJSONResponse(w, http.StatusForbidden, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32003, Message: "Workit-Grant header is only permitted on tools/call"},
			})

			return
		}

		w.WriteHeader(http.StatusAccepted)

		return
	}

	dispatchCtx := r.Context()

	leaseBound, leaseBoundErr := s.isLeaseBoundFamily(dispatchCtx, claims)
	if leaseBoundErr != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "lease family check unavailable")
		return
	}

	if rawGrantHandle != "" {
		if leaseBound || req.Method != "tools/call" || s.custody == nil {
			writeJSONResponse(w, http.StatusForbidden, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32003, Message: errCustodyHandleInvalid.Error()},
			})

			return
		}

		bodyHash := sha256.Sum256(body)

		exec, handleErr := s.custody.consumeExecutionHandle(claims, rawGrantHandle, bodyHash)
		if handleErr != nil {
			writeJSONResponse(w, http.StatusForbidden, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32003, Message: handleErr.Error()},
			})

			return
		}

		defer func() {
			exec.accessToken = ""
		}()

		dispatchCtx = withResolvedGrantExecution(dispatchCtx, exec)
	}

	resp, deadFamily := s.dispatchJSONRPC(dispatchCtx, claims, sess.Profile, req, leaseBound)
	if deadFamily {
		s.writeUnauthorizedWithScope(w, scopeRead)
		return
	}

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

func (s *Server) dispatchJSONRPC(
	ctx context.Context,
	claims TokenClaims,
	profile string,
	req jsonRPCRequest,
	leaseBound bool,
) (jsonRPCResponse, bool) {
	switch req.Method {
	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, false
	case "tools/list":
		var toolList []mcpToolDefinition

		if leaseBound {
			var allowed map[string]struct{}
			if s.leases != nil {
				allowed = s.leases.ActiveLeaseAllowedTools(claims.SessionID)
			}

			toolList = s.tools.listForLeaseBoundFamily(profile, claims, allowed, s.cfg.EnableDelegatedLeases && s.leases != nil)
		} else {
			toolList = s.tools.listForClaims(profile, claims)
		}

		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolList,
			},
		}, false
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
			}, false
		}

		toolName := strings.TrimSpace(params.Name)
		callCtx := ctx

		if leaseBound && toolName != toolNameWorkitLeaseRequest {
			if toolName == toolNameWorkitApply && s.leases != nil && s.leases.writesEnabled() {
				callCtx = withLeaseBoundFamily(ctx)
			} else {
				if isForbiddenLeaseTool(toolName) && toolName != toolNameWorkitRead {
					return jsonRPCResponse{
						JSONRPC: "2.0",
						ID:      req.ID,
						Error: &jsonRPCError{
							Code:    -32003,
							Message: errLeaseOperationDenied.Error(),
							Data:    map[string]any{leaseFieldError: errCodeLeasePolicyDenied, custodyConstraintTool: toolName},
						},
					}, false
				}

				if s.leases == nil {
					return jsonRPCResponse{
						JSONRPC: "2.0",
						ID:      req.ID,
						Error: &jsonRPCError{
							Code:    -32003,
							Message: "unlock_required: delegated lease requires human unlock at /unlock",
							Data:    map[string]any{leaseFieldError: errCodeLeaseUnlockRequired, "unlock_url": vaultUnlockReturnPath},
						},
					}, false
				}

				leaseCtx, exec, releaseLease, prepErr := s.leases.PrepareDispatch(ctx, claims, toolName, params.Arguments)
				if prepErr != nil {
					if errors.Is(prepErr, errLeaseFamilyInactive) {
						return jsonRPCResponse{}, true
					}

					if errors.Is(prepErr, errLeaseUnlockRequired) {
						return jsonRPCResponse{
							JSONRPC: "2.0",
							ID:      req.ID,
							Error: &jsonRPCError{
								Code:    -32003,
								Message: "unlock_required: active delegated lease required; unlock at /unlock",
								Data:    map[string]any{leaseFieldError: errCodeLeaseUnlockRequired, "unlock_url": vaultUnlockReturnPath},
							},
						}, false
					}

					if errors.Is(prepErr, errLeaseOperationDenied) || errors.Is(prepErr, errLeaseCallCapExceeded) {
						return jsonRPCResponse{
							JSONRPC: "2.0",
							ID:      req.ID,
							Error: &jsonRPCError{
								Code:    -32003,
								Message: prepErr.Error(),
								Data:    map[string]any{leaseFieldError: errCodeLeasePolicyDenied},
							},
						}, false
					}

					return jsonRPCResponse{
						JSONRPC: "2.0",
						ID:      req.ID,
						Error: &jsonRPCError{
							Code:    -32000,
							Message: "temporarily_unavailable: " + prepErr.Error(),
							Data:    map[string]any{leaseFieldError: "temporarily_unavailable"},
						},
					}, false
				}

				defer releaseLease()

				callCtx = withResolvedGrantExecution(leaseCtx, exec)
			}
		}

		res, errCode, err := s.tools.call(callCtx, claims, profile, toolName, params.Arguments)
		if err != nil {
			if errors.Is(err, errLeaseFamilyInactive) {
				return jsonRPCResponse{}, true
			}

			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: errCode, Message: err.Error()},
			}, false
		}

		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}, false
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found: " + req.Method},
		}, false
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

func (s *Server) createSession(tenant TenantKey, profile string) (*mcpSession, error) {
	id, err := randomURLToken(sessionIDRandomBytes)
	if err != nil {
		return nil, err
	}

	if profile == "" {
		profile = mcpProfileFull
	}

	now := s.nowFn().UTC()
	sess := &mcpSession{
		ID:         id,
		Tenant:     tenant.normalized(),
		Profile:    profile,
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

var errInvalidMCPProfile = errors.New("mcp: invalid profile")

func resolveMCPProfile(r *http.Request) (string, error) {
	hdr := strings.ToLower(strings.TrimSpace(r.Header.Get(headerMCPProfile)))
	qry := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("profile")))

	if hdr != "" && qry != "" && hdr != qry {
		return "", fmt.Errorf("%w: conflicting header and query profile values", errInvalidMCPProfile)
	}

	chosen := hdr
	if chosen == "" {
		chosen = qry
	}

	if chosen == "" {
		return mcpProfileFull, nil
	}

	switch chosen {
	case mcpProfileFull, mcpProfileCore:
		return chosen, nil
	default:
		return "", fmt.Errorf("%w: %q (expected %q or %q)", errInvalidMCPProfile, chosen, mcpProfileFull, mcpProfileCore)
	}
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

// ValidateServerConfig runs all pure (non-I/O) server configuration checks
// before storage initialization or socket binding.
func ValidateServerConfig(cfg Config) error {
	return validateServerConfig(cfg, true)
}

func validateServerConfig(cfg Config, requireVaultClientCreds bool) error {
	cfg = normalizeServerConfig(cfg)

	if len(cfg.MasterKey) != masterKeyLen {
		return ErrInvalidMasterKey
	}

	if err := cfg.CustodyPolicy.Validate(); err != nil {
		return err
	}

	if cfg.BaseURL == cfg.UpstreamIssuer {
		return errEqualTokenIssuers
	}

	needCustodyEngine := cfg.EnableClientCustody || ((cfg.EnableBrowserVault || cfg.EnableDelegatedLeases) && len(cfg.GuestSignerKey) > 0)
	if needCustodyEngine || len(cfg.GuestSignerKey) > 0 {
		var brokerKeys []ed25519.PrivateKey
		if len(cfg.BrokerSigningKey) > 0 {
			brokerKeys = append(brokerKeys, cfg.BrokerSigningKey)
		} else {
			seed, seedErr := deriveSubkey(cfg.MasterKey, subkeyDomainBrokerEd25519)
			if seedErr != nil {
				return seedErr
			}

			derived := ed25519.NewKeyFromSeed(seed)
			defer clear(derived)

			brokerKeys = append(brokerKeys, derived)
		}

		validatedKey, _, err := validateGuestSignerIdentity(
			cfg.GuestSignerKey,
			cfg.GuestSignerID,
			cfg.GuestTrustSet,
			brokerKeys,
			cfg.MasterKey,
			needCustodyEngine,
		)
		if err != nil {
			return err
		}

		clear(validatedKey)

		if needCustodyEngine {
			env := strings.TrimSpace(cfg.Environment)
			if env == "" {
				env = defaultCustodyEnvironment
			}

			if err := validateCustodyEnvLabel(env); err != nil {
				return err
			}

			if len(cfg.BootID) != 0 && len(cfg.BootID) != grantseal.IDSize {
				return errInvalidBootID
			}
		}
	}

	if err := ValidateVaultRPID(cfg.VaultRPID); err != nil {
		return err
	}

	if cfg.EnableBrowserVault {
		isHTTPS, isLoopbackHTTP, _, urlErr := classifyVaultResourceURL(cfg.ResourceURL)
		if urlErr != nil {
			return urlErr
		}

		if !isHTTPS && !isLoopbackHTTP {
			return errVaultHTTPSRequired
		}

		if requireVaultClientCreds && (strings.TrimSpace(cfg.UpstreamClientID) == "" || strings.TrimSpace(cfg.UpstreamClientSecret) == "") {
			return errVaultClientAuthMissing
		}

		if _, _, err := ResolveAndValidateVaultPasskeyURLs(
			cfg.UpstreamIssuer,
			cfg.UpstreamPasskeyLookupURL,
			cfg.UpstreamPasskeyCounterURL,
		); err != nil {
			return err
		}
	} else {
		if err := ValidateVaultPasskeyURL(cfg.UpstreamPasskeyLookupURL); err != nil {
			return err
		}

		if err := ValidateVaultPasskeyURL(cfg.UpstreamPasskeyCounterURL); err != nil {
			return err
		}
	}

	return nil
}
