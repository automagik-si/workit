package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/googleapi"
	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/msauth"
)

const (
	defaultConnStateTTL       = 10 * time.Minute
	defaultGoogleAuthURL      = "https://accounts.google.com/o/oauth2/v2/auth"
	defaultGoogleTokenURL     = "https://oauth2.googleapis.com/token" //nolint:gosec // Public OAuth2 endpoint URL.
	defaultGoogleUserinfoURL  = "https://www.googleapis.com/oauth2/v2/userinfo"
	defaultM365AuthBaseURL    = "https://login.microsoftonline.com"
	defaultM365GraphMeURL     = "https://graph.microsoft.com/v1.0/me"
	defaultM365TenantID       = "organizations"
	googleDriveFileScope      = "https://www.googleapis.com/auth/drive.file"
	connStateAADPrefix        = "mcp-conn-state-v1:"
	connTicketAADPrefix       = "mcp-conn-ticket-v1:"
	connBindCookieName        = "workit_conn_bind"
	connCSRFCookieName        = "workit_conn_csrf"
	providerStatusAvailable   = "available"
	providerStatusUnavailable = "unavailable_on_this_server"
)

var (
	errDriveFileReadonlyConflict = errors.New("mcp: drive_file scope is write-capable and cannot be combined with readonly=true")
	errProviderNotConfigured     = errors.New("mcp: provider oauth credentials are not configured on server")
	errConnExchangeFailed        = errors.New("mcp: provider oauth code exchange failed")
	errConnMissingRefreshToken   = errors.New("mcp: provider did not return a refresh_token")
	errConnMissingAccountEmail   = errors.New("mcp: unable to resolve account email from provider")
	errM365ReadOnlyRequired      = errors.New("mcp: m365 connections only support read-only pilot scopes")
)

type providerNotConfiguredError struct {
	provider Provider
}

func (e *providerNotConfiguredError) Error() string {
	switch e.provider {
	case ProviderGoogle:
		return "Google Workspace is not enabled on this Workit server. Reconnecting will not help; contact the server operator."
	case ProviderM365:
		return "Microsoft 365 is not enabled on this Workit server. Reconnecting will not help; contact the server operator."
	default:
		return fmt.Sprintf(
			"%s is not enabled on this Workit server. Reconnecting will not help; contact the server operator.",
			providerDisplayName(e.provider),
		)
	}
}

func (e *providerNotConfiguredError) Unwrap() error {
	return errProviderNotConfigured
}

func providerNotConfiguredErr(provider Provider) error {
	return &providerNotConfiguredError{provider: provider}
}

type connectionManagerConfig struct {
	BaseURL            string
	MasterKey          []byte
	TokenStore         ProviderTokenStore
	GrantStore         GrantStore
	CustodyPolicy      CustodyPolicy
	GoogleClientID     string
	GoogleClientSecret string
	GoogleAuthURL      string
	GoogleTokenURL     string
	GoogleUserinfoURL  string
	M365ClientID       string
	M365TenantID       string
	M365AuthBaseURL    string
	M365GraphMeURL     string
	HTTPClient         *http.Client
	Now                func() time.Time
}

type disconnectWatermark struct {
	at  time.Time
	seq uint64
}

type refCountedMutex struct {
	mu   sync.Mutex
	refs int
}

type connectionManager struct {
	baseURL            string
	masterKey          []byte
	store              ProviderTokenStore
	grants             GrantStore
	policy             CustodyPolicy
	providers          *providerFactory
	googleClientID     string
	googleClientSecret string
	googleAuthURL      string
	googleTokenURL     string
	googleUserinfoURL  string
	m365ClientID       string
	m365TenantID       string
	m365AuthBaseURL    string
	m365GraphMeURL     string
	httpClient         *http.Client
	nowFn              func() time.Time

	mu                sync.Mutex
	closed            bool
	usedNonces        map[string]time.Time
	sealedBeginTxs    map[string]SealedPendingTx
	sealedCallbackTxs map[string]SealedPendingTx
	canceledGrants    map[string]time.Time
	disconnectSeq     uint64
	disconnectedAt    map[memoryCredKey]disconnectWatermark

	sealedGrantLocksMu          sync.Mutex
	sealedGrantLocks            map[string]*refCountedMutex
	onBeforeStoreSealedCallback func()
	onDisconnect                func(tenant TenantKey, provider Provider, account string)
}

type connectionStartTicket struct {
	Tenant    TenantKey `json:"tenant"`
	Provider  Provider  `json:"provider"`
	Services  []string  `json:"services,omitempty"`
	Readonly  *bool     `json:"readonly,omitempty"`
	Scopes    []string  `json:"scopes"`
	Nonce     string    `json:"nonce"`
	StartedAt time.Time `json:"started_at"`
	StartSeq  uint64    `json:"start_seq"`
	ExpiresAt time.Time `json:"expires_at"`
}

type connectionPendingState struct {
	Tenant       TenantKey `json:"tenant"`
	Provider     Provider  `json:"provider"`
	PKCEVerifier string    `json:"pkce_verifier"`
	Scopes       []string  `json:"scopes"`
	BindingHash  string    `json:"binding_hash"`
	Nonce        string    `json:"nonce"`
	StartedAt    time.Time `json:"started_at"`
	StartSeq     uint64    `json:"start_seq"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type startConnectionRequest struct {
	Services    []string    `json:"services,omitempty"`
	Readonly    *bool       `json:"readonly,omitempty"`
	CustodyMode CustodyMode `json:"custody_mode,omitempty"`
}

type startConnectionResponse struct {
	AuthURL   string    `json:"auth_url"`
	ExpiresAt time.Time `json:"expires_at"`
	Scopes    []string  `json:"scopes,omitempty"`
}

type redactedConnection struct {
	Provider  Provider  `json:"provider"`
	Account   string    `json:"account"`
	Scopes    []string  `json:"scopes,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type redactedSealedGrant struct {
	GrantID    string      `json:"grant_id"`
	Provider   Provider    `json:"provider"`
	Mode       CustodyMode `json:"mode"`
	State      GrantState  `json:"state"`
	Generation int64       `json:"generation"`
	ExpiresAt  time.Time   `json:"expires_at"`
}

// SealedStartRequest initiates a sealed-custody (client or vault) provider OAuth flow.
type SealedStartRequest struct {
	GrantID       []byte
	Mode          CustodyMode
	VaultID       []byte
	Epoch         int64
	Tenant        TenantKey
	Provider      Provider
	RecipientHash []byte
	Services      []string
	Readonly      *bool
	Sink          GrantSink
}

// SealedStartResponse returns the opaque begin handle and consent URL for a sealed flow.
type SealedStartResponse struct {
	GrantID     []byte
	BeginHandle string
	AuthURL     string
	ExpiresAt   time.Time
	Scopes      []string
}

func newConnectionManager(cfg connectionManagerConfig) (*connectionManager, error) {
	connKey, err := deriveSubkey(cfg.MasterKey, subkeyDomainConnections)
	if err != nil {
		return nil, err
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultJWKSHTTPTime}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	googleAuthURL := strings.TrimSpace(cfg.GoogleAuthURL)
	if googleAuthURL == "" {
		googleAuthURL = defaultGoogleAuthURL
	}

	googleTokenURL := strings.TrimSpace(cfg.GoogleTokenURL)
	if googleTokenURL == "" {
		googleTokenURL = defaultGoogleTokenURL
	}

	googleUserinfoURL := strings.TrimSpace(cfg.GoogleUserinfoURL)
	if googleUserinfoURL == "" {
		googleUserinfoURL = defaultGoogleUserinfoURL
	}

	m365TenantID := strings.TrimSpace(cfg.M365TenantID)
	if m365TenantID == "" {
		m365TenantID = defaultM365TenantID
	}

	m365AuthBaseURL := strings.TrimRight(strings.TrimSpace(cfg.M365AuthBaseURL), "/")
	if m365AuthBaseURL == "" {
		m365AuthBaseURL = defaultM365AuthBaseURL
	}

	m365GraphMeURL := strings.TrimSpace(cfg.M365GraphMeURL)
	if m365GraphMeURL == "" {
		m365GraphMeURL = defaultM365GraphMeURL
	}

	return &connectionManager{
		baseURL:            strings.TrimRight(cfg.BaseURL, "/"),
		masterKey:          connKey,
		store:              cfg.TokenStore,
		grants:             cfg.GrantStore,
		policy:             cfg.CustodyPolicy,
		googleClientID:     strings.TrimSpace(cfg.GoogleClientID),
		googleClientSecret: strings.TrimSpace(cfg.GoogleClientSecret),
		googleAuthURL:      googleAuthURL,
		googleTokenURL:     googleTokenURL,
		googleUserinfoURL:  googleUserinfoURL,
		m365ClientID:       strings.TrimSpace(cfg.M365ClientID),
		m365TenantID:       m365TenantID,
		m365AuthBaseURL:    m365AuthBaseURL,
		m365GraphMeURL:     m365GraphMeURL,
		httpClient:         httpClient,
		nowFn:              nowFn,
		usedNonces:         make(map[string]time.Time),
		sealedBeginTxs:     make(map[string]SealedPendingTx),
		sealedCallbackTxs:  make(map[string]SealedPendingTx),
		sealedGrantLocks:   make(map[string]*refCountedMutex),
		canceledGrants:     make(map[string]time.Time),
		disconnectedAt:     make(map[memoryCredKey]disconnectWatermark),
	}, nil
}

func (m *connectionManager) providerConfigured(provider Provider) bool {
	switch provider {
	case ProviderGoogle:
		return m.googleClientID != "" && m.googleClientSecret != ""
	case ProviderM365:
		return m.m365ClientID != ""
	default:
		return false
	}
}

func (m *connectionManager) providerAvailability() map[string]string {
	status := func(provider Provider) string {
		if m.providerConfigured(provider) {
			return providerStatusAvailable
		}

		return providerStatusUnavailable
	}

	return map[string]string{
		string(ProviderGoogle): status(ProviderGoogle),
		string(ProviderM365):   status(ProviderM365),
	}
}

func (m *connectionManager) listConnections(ctx context.Context, tenant TenantKey) ([]redactedConnection, error) {
	if m.policy.SealedOnly {
		return []redactedConnection{}, nil
	}

	creds, err := m.store.List(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("list tenant connections: %w", err)
	}

	out := make([]redactedConnection, 0, len(creds))
	for _, c := range creds {
		out = append(out, redactedConnection{
			Provider:  c.Provider,
			Account:   c.Account,
			Scopes:    append([]string(nil), c.Scopes...),
			UpdatedAt: c.UpdatedAt,
		})
	}

	return out, nil
}

func (m *connectionManager) listGrantHeads(ctx context.Context, tenant TenantKey) ([]GrantHead, error) {
	if m.grants == nil {
		return nil, nil
	}

	heads, err := m.grants.ListGrantsByOwner(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("list sealed grant heads: %w", err)
	}

	return heads, nil
}

func redactSealedGrantHeads(heads []GrantHead) []redactedSealedGrant {
	if len(heads) == 0 {
		return nil
	}

	out := make([]redactedSealedGrant, 0, len(heads))
	for _, head := range heads {
		out = append(out, redactedSealedGrant{
			GrantID:    base64.RawURLEncoding.EncodeToString(head.GrantID),
			Provider:   head.Provider,
			Mode:       head.Mode,
			State:      head.State,
			Generation: head.Generation,
			ExpiresAt:  time.Unix(head.ExpiresAt, 0).UTC(),
		})
	}

	return out
}

func (m *connectionManager) hasSealedGrantForAccount(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (bool, error) {
	if m.grants == nil {
		return false, nil
	}

	trimmed := strings.TrimSpace(account)
	if trimmed == "" {
		return false, nil
	}

	_, err := m.grants.GetGrantByAccount(ctx, tenant, provider, trimmed)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, errGrantNotFound) {
		return false, nil
	}

	return false, fmt.Errorf("check sealed grant for %s: %w", provider, err)
}

func (m *connectionManager) startSealedConnection(req SealedStartRequest) (SealedStartResponse, error) {
	normTenant := req.Tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return SealedStartResponse{}, err
	}

	if err := req.Provider.Validate(); err != nil {
		return SealedStartResponse{}, err
	}

	if err := validateSealedModeVaultEpoch(req.Mode, req.VaultID, req.Epoch); err != nil {
		return SealedStartResponse{}, err
	}

	if len(req.RecipientHash) != grantHashLen {
		return SealedStartResponse{}, fmt.Errorf("%w: recipient_hash must be %d bytes", errSealedTxInvalid, grantHashLen)
	}

	if req.Sink == nil {
		return SealedStartResponse{}, fmt.Errorf("%w: sink is required", errSealedTxInvalid)
	}

	grantID := cloneBytes(req.GrantID)
	if len(grantID) == 0 {
		var genErr error

		grantID, genErr = randomGrantID()
		if genErr != nil {
			return SealedStartResponse{}, genErr
		}
	} else if len(grantID) != grantIDLen {
		return SealedStartResponse{}, fmt.Errorf("%w: grant_id must be %d bytes", errSealedTxInvalid, grantIDLen)
	}

	scopes, err := m.resolveProviderScopes(req.Provider, req.Services, req.Readonly)
	if err != nil {
		return SealedStartResponse{}, err
	}

	rawHandle, err := randomURLToken(sealedPendingHandleBytes)
	if err != nil {
		return SealedStartResponse{}, err
	}

	nonce, err := randomURLToken(16)
	if err != nil {
		return SealedStartResponse{}, err
	}

	now := m.nowFn().UTC()
	expiresAt := now.Add(defaultSealedPendingTTL)
	beginHandle := sealedBeginPrefix + rawHandle

	tx := SealedPendingTx{
		GrantID:         grantID,
		Mode:            req.Mode,
		VaultID:         cloneBytes(req.VaultID),
		Epoch:           req.Epoch,
		Tenant:          normTenant,
		Provider:        req.Provider,
		RecipientHash:   cloneBytes(req.RecipientHash),
		Services:        cloneStringSlice(req.Services),
		RequestedScopes: cloneStringSlice(scopes),
		Readonly:        cloneBoolPtr(req.Readonly),
		Nonce:           nonce,
		CreatedAt:       now,
		ExpiresAt:       expiresAt,
		Sink:            req.Sink,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		wipeSealedPendingTx(&tx)

		return SealedStartResponse{}, errCustodyEngineClosed
	}

	m.pruneSealedMapsLocked(now)
	tx.StartSeq = m.disconnectSeq
	m.sealedBeginTxs[beginHandle] = cloneSealedPendingTx(tx)
	m.mu.Unlock()

	beginURL := fmt.Sprintf(
		"%s/connections/%s/begin?ticket=%s",
		m.baseURL,
		string(req.Provider),
		url.QueryEscape(beginHandle),
	)

	return SealedStartResponse{
		GrantID:     cloneBytes(grantID),
		BeginHandle: beginHandle,
		AuthURL:     beginURL,
		ExpiresAt:   expiresAt,
		Scopes:      scopes,
	}, nil
}

func (m *connectionManager) lockSealedGrant(grantID []byte) func() {
	grantHex := hex.EncodeToString(grantID)

	m.sealedGrantLocksMu.Lock()
	if m.sealedGrantLocks == nil {
		m.sealedGrantLocks = make(map[string]*refCountedMutex)
	}

	entry, ok := m.sealedGrantLocks[grantHex]
	if !ok {
		entry = &refCountedMutex{}
		m.sealedGrantLocks[grantHex] = entry
	}

	entry.refs++
	m.sealedGrantLocksMu.Unlock()

	entry.mu.Lock()

	var once sync.Once

	return func() {
		once.Do(func() {
			entry.mu.Unlock()

			m.sealedGrantLocksMu.Lock()

			entry.refs--
			if entry.refs == 0 && m.sealedGrantLocks[grantHex] == entry {
				delete(m.sealedGrantLocks, grantHex)
			}
			m.sealedGrantLocksMu.Unlock()
		})
	}
}

func (m *connectionManager) cancelSealedGrant(tenant TenantKey, grantID []byte) {
	if len(grantID) != grantIDLen {
		return
	}

	unlockGrant := m.lockSealedGrant(grantID)
	defer unlockGrant()

	normTenant := tenant.normalized()
	grantHex := hex.EncodeToString(grantID)
	now := m.nowFn().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return
	}

	m.pruneSealedMapsLocked(now)

	for handle, tx := range m.sealedBeginTxs {
		if tx.Tenant == normTenant && hex.EncodeToString(tx.GrantID) == grantHex {
			wipeSealedPendingTx(&tx)
			delete(m.sealedBeginTxs, handle)
		}
	}

	for handle, tx := range m.sealedCallbackTxs {
		if tx.Tenant == normTenant && hex.EncodeToString(tx.GrantID) == grantHex {
			wipeSealedPendingTx(&tx)
			delete(m.sealedCallbackTxs, handle)
		}
	}

	m.canceledGrants[grantHex] = now.Add(defaultConnStateTTL)
}

func (m *connectionManager) Close() {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.closed = true

	for h, tx := range m.sealedBeginTxs {
		wipeSealedPendingTx(&tx)
		delete(m.sealedBeginTxs, h)
	}

	for h, tx := range m.sealedCallbackTxs {
		wipeSealedPendingTx(&tx)
		delete(m.sealedCallbackTxs, h)
	}

	clear(m.canceledGrants)
	clear(m.usedNonces)
}

func (m *connectionManager) Sweep(now time.Time) {
	if m == nil {
		return
	}

	if now.IsZero() {
		now = m.nowFn()
	}

	nowUTC := now.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return
	}

	m.pruneSealedMapsLocked(nowUTC)
}

func wipeSealedPendingTx(tx *SealedPendingTx) {
	if tx == nil {
		return
	}

	clear(tx.GrantID)
	clear(tx.VaultID)
	clear(tx.RecipientHash)
	clear(tx.Services)
	clear(tx.RequestedScopes)

	*tx = SealedPendingTx{}
}

func (m *connectionManager) recordDisconnect(tenant TenantKey, provider Provider, account string) {
	normTenant := tenant.normalized()

	normAccount := normalizeAccount(account)
	if normTenant.Validate() != nil || provider.Validate() != nil || normAccount == "" {
		return
	}

	key := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: provider,
		account:  normAccount,
	}
	now := m.nowFn().UTC()

	m.mu.Lock()
	m.pruneSealedMapsLocked(now)
	m.disconnectSeq++
	m.disconnectedAt[key] = disconnectWatermark{
		at:  now,
		seq: m.disconnectSeq,
	}
	onDisconnect := m.onDisconnect
	m.mu.Unlock()

	if onDisconnect != nil {
		onDisconnect(normTenant, provider, normAccount)
	}
}

func (m *connectionManager) pruneSealedMapsLocked(now time.Time) {
	for h, tx := range m.sealedBeginTxs {
		if now.After(tx.ExpiresAt) {
			wipeSealedPendingTx(&tx)
			delete(m.sealedBeginTxs, h)
		}
	}

	for h, tx := range m.sealedCallbackTxs {
		if now.After(tx.ExpiresAt) {
			wipeSealedPendingTx(&tx)
			delete(m.sealedCallbackTxs, h)
		}
	}

	for id, exp := range m.canceledGrants {
		if now.After(exp) {
			delete(m.canceledGrants, id)
		}
	}

	cutoff := now.Add(-2 * defaultConnStateTTL)
	for k, wm := range m.disconnectedAt {
		if wm.at.Before(cutoff) {
			delete(m.disconnectedAt, k)
		}
	}
}

func (m *connectionManager) isAccountDisconnectedSince(
	tenant TenantKey,
	provider Provider,
	account string,
	startedAt time.Time,
	startSeq uint64,
) bool {
	normTenant := tenant.normalized()
	key := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: provider,
		account:  normalizeAccount(account),
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	wm, disconnected := m.disconnectedAt[key]
	if !disconnected {
		return false
	}

	if wm.seq > startSeq {
		return true
	}

	if !startedAt.IsZero() && wm.at.After(startedAt) {
		return true
	}

	return false
}

func (m *connectionManager) isSealedTxAborted(tx SealedPendingTx, provider Provider, account string) bool {
	grantHex := hex.EncodeToString(tx.GrantID)
	normTenant := tx.Tenant.normalized()
	key := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: provider,
		account:  normalizeAccount(account),
	}
	now := m.nowFn().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return true
	}

	if exp, canceled := m.canceledGrants[grantHex]; canceled && !now.After(exp) {
		return true
	}

	if wm, disconnected := m.disconnectedAt[key]; disconnected {
		if wm.seq > tx.StartSeq || wm.at.After(tx.CreatedAt) {
			return true
		}
	}

	return false
}

func (m *connectionManager) resolveProviderScopes(provider Provider, services []string, readonly *bool) ([]string, error) {
	switch provider {
	case ProviderGoogle:
		if !m.providerConfigured(ProviderGoogle) {
			return nil, providerNotConfiguredErr(ProviderGoogle)
		}

		return resolveGoogleConnectionScopes(services, readonly)
	case ProviderM365:
		if !m.providerConfigured(ProviderM365) {
			return nil, providerNotConfiguredErr(ProviderM365)
		}

		if readonly != nil && !*readonly {
			return nil, errM365ReadOnlyRequired
		}

		scopes, err := msauth.OAuthScopes(true)
		if err != nil {
			return nil, fmt.Errorf("resolve m365 scopes: %w", err)
		}

		return scopes, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidProvider, string(provider))
	}
}

func (m *connectionManager) startConnection(
	tenant TenantKey,
	provider Provider,
	req startConnectionRequest,
) (startConnectionResponse, error) {
	if m.policy.SealedOnly {
		return startConnectionResponse{}, errSharedCustodyDisabled
	}

	effectiveMode := m.policy.EffectiveDefaultMode()

	if rawMode := strings.ToLower(strings.TrimSpace(string(req.CustodyMode))); rawMode != "" {
		mode := CustodyMode(rawMode)
		if err := mode.Validate(); err != nil {
			return startConnectionResponse{}, err
		}

		effectiveMode = mode
	}

	if effectiveMode != CustodyShared {
		switch effectiveMode {
		case CustodyClient:
			return startConnectionResponse{}, fmt.Errorf(
				"%w: custody mode %q requires the sealed client connection flow (/custody/v1/grants/start) and does not write to shared storage; pass custody_mode=\"shared\" only to opt in to shared custody",
				errCustodyModeConflict,
				string(effectiveMode),
			)
		case CustodyVault:
			return startConnectionResponse{}, fmt.Errorf(
				"%w: custody mode %q requires the browser vault connection flow (/vault) and does not write to shared storage; pass custody_mode=\"shared\" only to opt in to shared custody",
				errCustodyModeConflict,
				string(effectiveMode),
			)
		default:
			return startConnectionResponse{}, fmt.Errorf("%w: %q", ErrInvalidCustodyMode, string(effectiveMode))
		}
	}

	if err := tenant.normalized().Validate(); err != nil {
		return startConnectionResponse{}, err
	}

	if err := provider.Validate(); err != nil {
		return startConnectionResponse{}, err
	}

	nonce, err := randomURLToken(16)
	if err != nil {
		return startConnectionResponse{}, err
	}

	now := m.nowFn().UTC()
	expiresAt := now.Add(defaultConnStateTTL)

	scopes, err := m.resolveProviderScopes(provider, req.Services, req.Readonly)
	if err != nil {
		return startConnectionResponse{}, err
	}

	m.mu.Lock()
	startSeq := m.disconnectSeq
	m.mu.Unlock()

	ticket := connectionStartTicket{
		Tenant:    tenant.normalized(),
		Provider:  provider,
		Services:  append([]string(nil), req.Services...),
		Readonly:  req.Readonly,
		Scopes:    scopes,
		Nonce:     nonce,
		StartedAt: now,
		StartSeq:  startSeq,
		ExpiresAt: expiresAt,
	}

	sealedTicket, err := m.sealTicket(ticket)
	if err != nil {
		return startConnectionResponse{}, err
	}

	beginURL := fmt.Sprintf("%s/connections/%s/begin?ticket=%s", m.baseURL, string(provider), url.QueryEscape(sealedTicket))

	return startConnectionResponse{
		AuthURL:   beginURL,
		ExpiresAt: expiresAt,
		Scopes:    scopes,
	}, nil
}

func resolveGoogleConnectionScopes(services []string, readonly *bool) ([]string, error) {
	if len(services) == 0 {
		services = []string{"drive_file"}
	}

	scopeSet := map[string]struct{}{
		"openid": {},
		"email":  {},
		"https://www.googleapis.com/auth/userinfo.email": {},
	}
	effectiveReadonly := readonly == nil || *readonly

	for _, rawSvc := range services {
		trimmed := strings.ToLower(strings.TrimSpace(rawSvc))
		if trimmed == "" {
			continue
		}

		if trimmed == "drive_file" {
			if readonly != nil && *readonly {
				return nil, errDriveFileReadonlyConflict
			}

			scopeSet[googleDriveFileScope] = struct{}{}

			continue
		}

		svc, err := googleauth.ParseService(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse google service %q: %w", trimmed, err)
		}

		switch {
		case svc == googleauth.ServiceGmail && !effectiveReadonly:
			scopeSet["https://www.googleapis.com/auth/gmail.modify"] = struct{}{}
			continue
		case svc == googleauth.ServiceContacts:
			scope := "https://www.googleapis.com/auth/contacts"
			if effectiveReadonly {
				scope = "https://www.googleapis.com/auth/contacts.readonly"
			}
			scopeSet[scope] = struct{}{}

			continue
		case svc == googleauth.ServiceKeep && effectiveReadonly:
			scopeSet["https://www.googleapis.com/auth/keep.readonly"] = struct{}{}
			continue
		}

		svcScopes, err := googleauth.ScopesForManageWithOptions(
			[]googleauth.Service{svc},
			googleauth.ScopeOptions{Readonly: effectiveReadonly},
		)
		if err != nil {
			return nil, fmt.Errorf("resolve google scopes for %s: %w", svc, err)
		}

		for _, s := range svcScopes {
			scopeSet[s] = struct{}{}
		}
	}

	out := make([]string, 0, len(scopeSet))
	for s := range scopeSet {
		out = append(out, s)
	}

	sort.Strings(out)

	return out, nil
}

func (m *connectionManager) buildProviderAuthURL(
	provider Provider,
	scopes []string,
	state string,
	challenge string,
) string {
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("state", state)
	params.Set("code_challenge", challenge)
	params.Set("code_challenge_method", "S256")
	params.Set("scope", strings.Join(scopes, " "))

	switch provider {
	case ProviderGoogle:
		params.Set("client_id", m.googleClientID)
		params.Set("redirect_uri", m.baseURL+"/connections/google/callback")
		params.Set("access_type", "offline")
		params.Set("include_granted_scopes", "true")
		params.Set("prompt", "consent")

		return m.googleAuthURL + "?" + params.Encode()
	case ProviderM365:
		params.Set("client_id", m.m365ClientID)
		params.Set("redirect_uri", m.baseURL+"/connections/m365/callback")
		params.Set("prompt", "consent")

		return m.m365AuthBaseURL + "/" + url.PathEscape(m.m365TenantID) + "/oauth2/v2.0/authorize?" + params.Encode()
	default:
		return ""
	}
}

func (m *connectionManager) handleListConnections(w http.ResponseWriter, r *http.Request, claims TokenClaims) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	list, err := m.listConnections(r.Context(), claims.TenantKey())
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to list connections")
		return
	}

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"connections": list,
	})
}

func (m *connectionManager) handleStartConnection(
	w http.ResponseWriter,
	r *http.Request,
	claims TokenClaims,
	provider Provider,
) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req startConnectionRequest

	if r.Body != nil {
		body, err := readLimitedBody(r.Body)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid request body")
			return
		}

		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid JSON payload")
				return
			}
		}
	}

	resp, err := m.startConnection(claims.TenantKey(), provider, req)
	if err != nil {
		switch {
		case errors.Is(err, errSharedCustodyDisabled):
			writeOAuthError(w, http.StatusForbidden, "shared_custody_disabled", err.Error())
		case errors.Is(err, errCustodyModeConflict):
			writeOAuthError(w, http.StatusForbidden, "custody_mode_conflict", err.Error())
		case errors.Is(err, errProviderNotConfigured):
			writeOAuthError(w, http.StatusServiceUnavailable, errCodeInvalidRequest, err.Error())
		default:
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
		}

		return
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (m *connectionManager) handleBegin(w http.ResponseWriter, r *http.Request, provider Provider) {
	if err := provider.Validate(); err != nil {
		writeConnectionHTML(w, http.StatusBadRequest, "Connection Failed", "Unsupported provider.")
		return
	}

	switch r.Method {
	case http.MethodGet:
		m.handleBeginGet(w, r, provider)
	case http.MethodPost:
		m.handleBeginPost(w, r, provider)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *connectionManager) handleBeginGet(w http.ResponseWriter, r *http.Request, provider Provider) {
	rawTicket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if rawTicket == "" {
		writeConnectionHTML(w, http.StatusBadRequest, "Invalid Connection Link", "Missing connection ticket.")
		return
	}

	if isSealedBeginHandle(rawTicket) {
		m.handleSealedBeginGet(w, provider, rawTicket)
		return
	}

	if m.policy.SealedOnly {
		writeConnectionHTML(w, http.StatusForbidden, "Shared Custody Disabled", "Shared custody connections are disabled on this server.")
		return
	}

	ticket, err := m.openTicket(provider, rawTicket, false)
	if err != nil {
		writeConnectionHTML(w, http.StatusBadRequest, "Expired Connection Link", "This connection link has expired or was already used.")
		return
	}

	m.issueBeginCookiesAndRender(w, provider, ticket, rawTicket)
}

func (m *connectionManager) handleSealedBeginGet(w http.ResponseWriter, provider Provider, rawHandle string) {
	tx, err := m.peekSealedBeginTx(provider, rawHandle)
	if err != nil {
		if errors.Is(err, errCustodyEngineClosed) {
			writeConnectionHTML(w, http.StatusServiceUnavailable, "Service Unavailable", "Server is shutting down; please restart your connection.")
			return
		}

		writeConnectionHTML(w, http.StatusBadRequest, "Expired Connection Link", "This connection link has expired or was already used.")

		return
	}

	ticket := connectionStartTicket{
		Tenant:    tx.Tenant,
		Provider:  tx.Provider,
		Services:  cloneStringSlice(tx.Services),
		Readonly:  cloneBoolPtr(tx.Readonly),
		Scopes:    cloneStringSlice(tx.RequestedScopes),
		Nonce:     tx.Nonce,
		ExpiresAt: tx.ExpiresAt,
	}

	m.issueBeginCookiesAndRender(w, provider, ticket, rawHandle)
}

func (m *connectionManager) issueBeginCookiesAndRender(
	w http.ResponseWriter,
	provider Provider,
	ticket connectionStartTicket,
	rawTicket string,
) {
	bindSecret, err := randomURLToken(32)
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize browser binding.")
		return
	}

	csrfToken, err := randomURLToken(32)
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize CSRF protection.")
		return
	}

	isHTTPS := strings.HasPrefix(strings.ToLower(m.baseURL), "https://")

	http.SetCookie(w, &http.Cookie{
		Name:     connBindCookieName,
		Value:    bindSecret,
		Path:     "/connections/" + string(provider),
		MaxAge:   int(defaultConnStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     connCSRFCookieName,
		Value:    csrfToken,
		Path:     "/connections/" + string(provider) + "/begin",
		MaxAge:   int(defaultConnStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})

	m.renderBeginConfirmationPage(w, provider, ticket, rawTicket, csrfToken)
}

func (m *connectionManager) handleBeginPost(w http.ResponseWriter, r *http.Request, provider Provider) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeConnectionHTML(w, http.StatusBadRequest, "Invalid Request", "Malformed confirmation form.")
		return
	}

	bindCookie, bindErr := r.Cookie(connBindCookieName)
	csrfCookie, csrfErr := r.Cookie(connCSRFCookieName)
	formCSRF := strings.TrimSpace(r.Form.Get("csrf_token"))

	if bindErr != nil || strings.TrimSpace(bindCookie.Value) == "" ||
		csrfErr != nil || strings.TrimSpace(csrfCookie.Value) == "" || formCSRF == "" ||
		subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(formCSRF)) != 1 {
		writeConnectionHTML(w, http.StatusForbidden, "Forbidden", "Missing or invalid browser-binding or CSRF cookie.")
		return
	}

	rawTicket := strings.TrimSpace(r.Form.Get("ticket"))
	if rawTicket == "" {
		writeConnectionHTML(w, http.StatusBadRequest, "Invalid Ticket", "Missing connection ticket.")
		return
	}

	if isSealedBeginHandle(rawTicket) {
		m.handleSealedBeginPost(w, r, provider, rawTicket, bindCookie.Value)
		return
	}

	if m.policy.SealedOnly {
		writeConnectionHTML(w, http.StatusForbidden, "Shared Custody Disabled", "Shared custody connections are disabled on this server.")
		return
	}

	ticket, err := m.openTicket(provider, rawTicket, true)
	if err != nil {
		writeConnectionHTML(w, http.StatusBadRequest, "Expired Connection Link", "This connection link has expired or was already used.")
		return
	}

	isHTTPS := strings.HasPrefix(strings.ToLower(m.baseURL), "https://")

	http.SetCookie(w, &http.Cookie{
		Name:     connCSRFCookieName,
		Value:    "",
		Path:     "/connections/" + string(provider) + "/begin",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})

	if strings.EqualFold(strings.TrimSpace(r.Form.Get("decision")), "cancel") {
		writeBrowserPage(w, http.StatusOK, "connection-result", connectionResultPage{
			pageHeading: pageHeading{Title: "Connection Cancelled"},
			Message:     "No account was connected.",
			Guidance:    "You can close this tab and start a new connection any time.",
		}, true)
		return
	}

	verifier, challenge, err := newPKCEPair()
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize PKCE.")
		return
	}

	stateNonce, err := randomURLToken(16)
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize OAuth state.")
		return
	}

	startedAt := ticket.StartedAt
	if startedAt.IsZero() {
		startedAt = m.nowFn().UTC()
	}

	pending := connectionPendingState{
		Tenant:       ticket.Tenant,
		Provider:     provider,
		PKCEVerifier: verifier,
		Scopes:       ticket.Scopes,
		BindingHash:  sha256Base64URL(bindCookie.Value),
		Nonce:        stateNonce,
		StartedAt:    startedAt,
		StartSeq:     ticket.StartSeq,
		ExpiresAt:    m.nowFn().UTC().Add(defaultConnStateTTL),
	}

	sealedState, err := m.sealState(pending)
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to seal OAuth state.")
		return
	}

	authURL := m.buildProviderAuthURL(provider, ticket.Scopes, sealedState, challenge)
	redirectAfterConsent(w, r, authURL, "Connection approved", "Continue to "+providerDisplayName(provider))
}

func (m *connectionManager) handleSealedBeginPost(
	w http.ResponseWriter,
	r *http.Request,
	provider Provider,
	rawHandle string,
	bindCookieValue string,
) {
	tx, err := m.consumeSealedBeginTx(provider, rawHandle)
	if err != nil {
		if errors.Is(err, errCustodyEngineClosed) {
			writeConnectionHTML(w, http.StatusServiceUnavailable, "Service Unavailable", "Server is shutting down; please restart your connection.")
			return
		}

		writeConnectionHTML(w, http.StatusBadRequest, "Expired Connection Link", "This connection link has expired or was already used.")

		return
	}

	isHTTPS := strings.HasPrefix(strings.ToLower(m.baseURL), "https://")

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure matches HTTPS baseURL; SameSite=Lax required for OAuth flow.
		Name:     connCSRFCookieName,
		Value:    "",
		Path:     "/connections/" + string(provider) + "/begin",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})

	if strings.EqualFold(strings.TrimSpace(r.Form.Get("decision")), "cancel") {
		m.cancelSealedGrant(tx.Tenant, tx.GrantID)
		writeBrowserPage(w, http.StatusOK, "connection-result", connectionResultPage{
			pageHeading: pageHeading{Title: "Connection Cancelled"},
			Message:     "No account was connected.",
			Guidance:    "You can close this tab and start a new connection any time.",
		}, true)

		return
	}

	verifier, challenge, err := newPKCEPair()
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize PKCE.")
		return
	}

	stateNonce, err := randomURLToken(16)
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize OAuth state.")
		return
	}

	rawCallbackHandle, err := randomURLToken(sealedPendingHandleBytes)
	if err != nil {
		writeConnectionHTML(w, http.StatusInternalServerError, "Server Error", "Failed to initialize OAuth state.")
		return
	}

	now := m.nowFn().UTC()

	cbExpiry := now.Add(defaultSealedPendingTTL)
	if tx.ExpiresAt.Before(cbExpiry) {
		cbExpiry = tx.ExpiresAt
	}

	cbTx := cloneSealedPendingTx(tx)
	cbTx.PKCEVerifier = verifier
	cbTx.BrowserBindHash = sha256Base64URL(bindCookieValue)
	cbTx.Nonce = stateNonce
	cbTx.ExpiresAt = cbExpiry

	callbackHandle := sealedCallbackPrefix + rawCallbackHandle

	if m.onBeforeStoreSealedCallback != nil {
		m.onBeforeStoreSealedCallback()
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		wipeSealedPendingTx(&cbTx)
		writeConnectionHTML(w, http.StatusServiceUnavailable, "Service Unavailable", "Server is shutting down; please restart your connection.")

		return
	}

	m.pruneSealedMapsLocked(now)
	m.sealedCallbackTxs[callbackHandle] = cloneSealedPendingTx(cbTx)
	m.mu.Unlock()

	authURL := m.buildProviderAuthURL(provider, cbTx.RequestedScopes, callbackHandle, challenge)
	redirectAfterConsent(w, r, authURL, "Connection approved", "Continue to "+providerDisplayName(provider))
}

func (m *connectionManager) renderBeginConfirmationPage(
	w http.ResponseWriter,
	provider Provider,
	ticket connectionStartTicket,
	rawTicket string,
	csrfToken string,
) {
	servicesText := "default"
	if len(ticket.Services) > 0 {
		servicesText = strings.Join(ticket.Services, ", ")
	}

	name := providerDisplayName(provider)
	writeBrowserPage(w, http.StatusOK, "provider-consent", providerConsentPage{
		pageHeading:  pageHeading{Title: "Connect " + name},
		ProviderName: name,
		Provider:     provider,
		Capabilities: connectionCapabilities(provider, ticket.Scopes),
		Issuer:       ticket.Tenant.Issuer,
		Subject:      ticket.Tenant.Subject,
		Services:     servicesText,
		Scopes:       ticket.Scopes,
		Ticket:       rawTicket,
		CSRF:         csrfToken,
	}, true)
}

func (m *connectionManager) handleCallback(w http.ResponseWriter, r *http.Request, provider Provider) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := provider.Validate(); err != nil {
		writeConnectionHTML(w, http.StatusBadRequest, "Connection Failed", "Unsupported provider.")
		return
	}

	bindCookie, bindErr := r.Cookie(connBindCookieName)
	if bindErr != nil || strings.TrimSpace(bindCookie.Value) == "" {
		writeConnectionHTML(w, http.StatusBadRequest, "Browser Binding Missing", "Connection callback requires the originating browser session cookie.")
		return
	}

	q := r.URL.Query()
	if oauthErr := strings.TrimSpace(q.Get("error")); oauthErr != "" {
		writeConnectionHTML(w, http.StatusBadRequest, "Authorization Denied", "Provider returned error: "+oauthErr)
		return
	}

	rawState := strings.TrimSpace(q.Get("state"))
	code := strings.TrimSpace(q.Get("code"))

	if rawState == "" || code == "" {
		writeConnectionHTML(w, http.StatusBadRequest, "Invalid Callback", "Missing state or authorization code.")
		return
	}

	if isSealedCallbackHandle(rawState) {
		m.handleSealedCallback(w, r, provider, rawState, code, bindCookie.Value)
		return
	}

	if m.policy.SealedOnly {
		writeConnectionHTML(w, http.StatusForbidden, "Shared Custody Disabled", "Shared custody connections are disabled on this server.")
		return
	}

	pending, err := m.openAndConsumeState(provider, rawState, bindCookie.Value)
	if err != nil {
		writeConnectionHTML(w, http.StatusBadRequest, "Invalid or Expired State", "The authorization session expired, mismatched browser binding, or was already used.")
		return
	}

	isHTTPS := strings.HasPrefix(strings.ToLower(m.baseURL), "https://")

	http.SetCookie(w, &http.Cookie{
		Name:     connBindCookieName,
		Value:    "",
		Path:     "/connections/" + string(provider),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})

	accountEmail, refreshToken, confirmedScopes, err := m.exchangeProviderCode(r.Context(), provider, code, pending.PKCEVerifier, pending.Scopes)
	if err != nil {
		writeConnectionHTML(w, http.StatusBadGateway, "Token Exchange Failed", "Could not complete provider connection.")
		return
	}

	cred := StoredCredential{
		Tenant:          pending.Tenant,
		Provider:        provider,
		Account:         accountEmail,
		Scopes:          pending.Scopes,
		ConfirmedScopes: confirmedScopes,
		RefreshToken:    refreshToken,
		UpdatedAt:       m.nowFn().UTC(),
	}

	lock := m.providers.credentialLock(cred.Tenant, provider, cred.Account)
	lock.Lock()

	if m.isAccountDisconnectedSince(cred.Tenant, provider, cred.Account, pending.StartedAt, pending.StartSeq) {
		err = errSealedTxCanceled
	} else {
		err = m.store.Put(r.Context(), cred)
	}

	lock.Unlock()

	if err != nil {
		switch {
		case errors.Is(err, errSealedTxCanceled):
			writeConnectionHTML(w, http.StatusConflict, "Connection Cancelled", "This connection was cancelled or disconnected before completion.")
		case errors.Is(err, errCustodyModeConflict):
			writeConnectionHTML(w, http.StatusConflict, "Custody Mode Conflict", "This account is already connected using another custody mode. Disconnect it before reconnecting.")
		case errors.Is(err, errSharedCustodyDisabled):
			writeConnectionHTML(w, http.StatusForbidden, "Shared Custody Disabled", "Shared custody connections are disabled on this server.")
		default:
			writeConnectionHTML(w, http.StatusInternalServerError, "Storage Failed", "Could not store encrypted credential.")
		}

		return
	}

	name := providerDisplayName(provider)
	writeBrowserPage(w, http.StatusOK, "connection-result", connectionResultPage{
		pageHeading:  pageHeading{Title: name + " connected"},
		ProviderName: name,
		Account:      accountEmail,
		Guidance:     "You can close this tab and return to your terminal or assistant.",
	}, true)
}

func (m *connectionManager) exchangeProviderCode(
	ctx context.Context,
	provider Provider,
	code string,
	pkceVerifier string,
	requestedScopes []string,
) (string, string, []string, error) {
	switch provider {
	case ProviderGoogle:
		res, err := m.exchangeGoogleCode(ctx, code, pkceVerifier)
		if err != nil {
			return "", "", nil, err
		}

		return res.Email, res.RefreshToken, intersectConfirmedScopes(requestedScopes, res.Scopes), nil
	case ProviderM365:
		accountEmail, refreshToken, err := m.exchangeM365Code(ctx, code, pkceVerifier)
		if err != nil {
			return "", "", nil, err
		}

		return accountEmail, refreshToken, nil, nil
	default:
		return "", "", nil, fmt.Errorf("%w: %q", ErrInvalidProvider, string(provider))
	}
}

func (m *connectionManager) handleSealedCallback(
	w http.ResponseWriter,
	r *http.Request,
	provider Provider,
	rawHandle string,
	code string,
	bindCookieValue string,
) {
	tx, err := m.consumeSealedCallbackTx(provider, rawHandle, bindCookieValue)
	if err != nil {
		if errors.Is(err, errCustodyEngineClosed) {
			writeConnectionHTML(w, http.StatusServiceUnavailable, "Service Unavailable", "Server is shutting down; please restart your connection.")
			return
		}

		writeConnectionHTML(w, http.StatusBadRequest, "Invalid or Expired State", "The authorization session expired, mismatched browser binding, or was already used.")

		return
	}

	isHTTPS := strings.HasPrefix(strings.ToLower(m.baseURL), "https://")

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure matches HTTPS baseURL; SameSite=Lax required for OAuth callback.
		Name:     connBindCookieName,
		Value:    "",
		Path:     "/connections/" + string(provider),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})

	codeRes, err := m.exchangeSealedProviderCode(
		r.Context(),
		provider,
		code,
		tx.PKCEVerifier,
		tx.RequestedScopes,
	)
	if err != nil {
		writeConnectionHTML(w, http.StatusBadGateway, "Token Exchange Failed", "Could not complete provider connection.")
		return
	}

	normAccount := normalizeAccount(codeRes.email)

	lock := m.providers.credentialLock(tx.Tenant, provider, normAccount)
	lock.Lock()

	unlockGrant := m.lockSealedGrant(tx.GrantID)

	var deliveryErr error

	if m.isSealedTxAborted(tx, provider, normAccount) {
		deliveryErr = errSealedTxCanceled
	} else {
		hasShared, checkErr := m.hasExistingSharedCredential(r.Context(), tx.Tenant, provider, normAccount)
		switch {
		case checkErr != nil:
			deliveryErr = checkErr
		case hasShared:
			deliveryErr = errCustodyModeConflict
		default:
			deliveryErr = tx.Sink.HandleSealedCallback(r.Context(), SealedCallbackResult{
				Transaction:           cloneSealedPendingTx(tx),
				Provider:              provider,
				Account:               normAccount,
				RefreshToken:          codeRes.refreshToken,
				RefreshTokenExpiresAt: codeRes.refreshTokenExpiresAt,
				RequestedScopes:       cloneStringSlice(tx.RequestedScopes),
				ConfirmedScopes:       cloneStringSlice(codeRes.confirmedScopes),
				CompletedAt:           m.nowFn().UTC(),
			})
		}
	}

	unlockGrant()
	lock.Unlock()

	if deliveryErr != nil {
		switch {
		case errors.Is(deliveryErr, errSealedTxCanceled):
			writeConnectionHTML(w, http.StatusConflict, "Connection Cancelled", "This connection was cancelled or disconnected before completion.")
		case errors.Is(deliveryErr, errCustodyModeConflict):
			writeConnectionHTML(w, http.StatusConflict, "Custody Mode Conflict", "This account is already connected using another custody mode. Disconnect it before reconnecting.")
		default:
			writeConnectionHTML(w, http.StatusInternalServerError, "Delivery Failed", "Could not complete sealed grant delivery.")
		}

		return
	}

	name := providerDisplayName(provider)
	writeBrowserPage(w, http.StatusOK, "connection-result", connectionResultPage{
		pageHeading:  pageHeading{Title: name + " authorized"},
		ProviderName: name,
		Guidance:     "Authorization completed. Return to your client to finish claiming the sealed grant.",
	}, true)
}

func (m *connectionManager) hasExistingSharedCredential(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (bool, error) {
	if m.store == nil {
		return false, nil
	}

	if checker, ok := m.store.(sharedCredentialExistenceChecker); ok {
		return checker.hasSharedCredential(ctx, tenant, provider, account)
	}

	if m.policy.SealedOnly {
		return false, fmt.Errorf("%w: metadata existence check unsupported", errSharedCustodyDisabled)
	}

	_, err := m.store.Get(ctx, tenant, provider, account)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, ErrCredentialNotFound) {
		return false, nil
	}

	return false, fmt.Errorf("check shared credential existence: %w", err)
}

func (m *connectionManager) handleDeleteConnection(
	w http.ResponseWriter,
	r *http.Request,
	claims TokenClaims,
	provider Provider,
	account string,
	beforeNoContent func(),
) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := provider.Validate(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
		return
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, ErrMissingAccount.Error())
		return
	}

	tenant := claims.TenantKey()
	lock := m.providers.credentialLock(tenant, provider, normAccount)
	lock.Lock()

	m.recordDisconnect(tenant, provider, normAccount)

	var (
		deleted   bool
		deleteErr error
	)

	if m.grants != nil {
		grantErr := m.grants.DeleteGrantByAccount(r.Context(), tenant, provider, normAccount)
		switch {
		case grantErr == nil:
			deleted = true
		case !errors.Is(grantErr, errGrantNotFound):
			deleteErr = grantErr
		}
	}

	if deleteErr == nil {
		sharedErr := m.store.Delete(r.Context(), tenant, provider, normAccount)
		switch {
		case sharedErr == nil:
			deleted = true
		case !errors.Is(sharedErr, ErrCredentialNotFound):
			deleteErr = sharedErr
		}
	}

	if deleteErr == nil && deleted && beforeNoContent != nil {
		beforeNoContent()
	}

	lock.Unlock()

	if deleteErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, deleteErr.Error())
		return
	}

	if !deleted {
		writeOAuthError(w, http.StatusNotFound, "not_found", "connection not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

type connectionTokenResponse struct {
	Provider    Provider  `json:"provider"`
	Account     string    `json:"account"`
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   time.Time `json:"expires_at"`
	Scopes      []string  `json:"scopes"`
}

var errWriteGrant = errors.New("provider grant requires workit:write and a write-enabled server")

func (m *connectionManager) handleConnectionToken(
	w http.ResponseWriter, r *http.Request, claims TokenClaims, provider Provider, account string, readOnly bool,
) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

		return
	}

	if claims.IsBrokerIssued() {
		writeOAuthError(
			w,
			http.StatusForbidden,
			"insufficient_scope",
			"provider token export is restricted to direct Automagik ID CLI tokens and unavailable to brokered MCP clients",
		)

		return
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "workit:read or workit:write scope required")
		return
	}

	if err := provider.Validate(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unsupported provider")
		return
	}

	resp, err := m.connectionToken(r.Context(), claims.TenantKey(), provider, account, !readOnly && claims.HasScope(scopeWrite))
	var conflict *ambiguousConnectionError

	switch {
	case err == nil:
		writeJSONResponse(w, http.StatusOK, resp)
	case errors.As(err, &conflict):
		writeJSONResponse(w, http.StatusConflict, map[string]any{
			"error": "account_required", "accounts": conflict.accounts,
		})
	case errors.Is(err, errSealedGrantUnlockRequired):
		writeOAuthError(w, http.StatusForbidden, "sealed_custody_export_denied", "raw provider token export is not permitted for sealed custody accounts")
	case errors.Is(err, errSharedCustodyDisabled):
		writeOAuthError(w, http.StatusForbidden, "shared_custody_disabled", errSharedCustodyDisabled.Error())
	case errors.Is(err, errNoConnectedAccount), errors.Is(err, ErrCredentialNotFound):
		writeOAuthError(w, http.StatusNotFound, "not_found", "connection not found")
	case errors.Is(err, errWriteGrant):
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", errWriteGrant.Error())
	case errors.Is(err, errProviderNotConfigured):
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeServerError, providerNotConfiguredErr(provider).Error())
	default:
		writeOAuthError(w, http.StatusBadGateway, errCodeServerError, "unable to mint a provider access token")
	}
}

func (m *connectionManager) connectionToken(
	ctx context.Context, tenant TenantKey, provider Provider, account string, allowWrite bool,
) (connectionTokenResponse, error) {
	cred, err := m.providers.resolveCredential(ctx, tenant, provider, account)
	if err != nil {
		return connectionTokenResponse{}, err
	}

	var tok *oauth2.Token
	if provider == ProviderM365 {
		cred, tok, err = m.providers.refreshM365(ctx, tenant, cred.Account)
	} else {
		if !m.providerConfigured(ProviderGoogle) {
			return connectionTokenResponse{}, providerNotConfiguredErr(ProviderGoogle)
		}

		if !allowWrite && !googleReadOnlyGrant(cred.Scopes) {
			return connectionTokenResponse{}, errWriteGrant
		}
		var source oauth2.TokenSource

		source, err = googleapi.NewRefreshTokenSource(
			ctx, m.googleClientID, m.googleClientSecret, cred.RefreshToken, cred.Scopes, googleapi.WithMCPTokenURL(m.googleTokenURL),
		)
		if err == nil {
			tok, err = source.Token()
		}
	}

	if err != nil {
		return connectionTokenResponse{}, fmt.Errorf("refresh provider access token: %w", err)
	}

	if strings.TrimSpace(tok.AccessToken) == "" || !strings.EqualFold(tok.Type(), "Bearer") || !tok.Expiry.After(m.nowFn()) {
		return connectionTokenResponse{}, errConnExchangeFailed
	}
	rawScope, _ := tok.Extra("scope").(string)

	scopes := strings.Fields(rawScope)
	if provider == ProviderM365 {
		if len(scopes) == 0 {
			scopes = cred.Scopes
		}

		scopes, err = m365GrantScopes(scopes)
		if err != nil {
			return connectionTokenResponse{}, err
		}
	} else {
		// Incremental consent can grant more than the stored request. Require
		// an explicit read-only response before exporting a token to read callers.
		if !allowWrite && !googleReadOnlyGrant(scopes) {
			return connectionTokenResponse{}, errWriteGrant
		}

		if len(scopes) == 0 {
			scopes = cred.Scopes
		}
	}

	if scopes == nil {
		scopes = []string{}
	}

	return connectionTokenResponse{
		Provider: provider, Account: cred.Account, AccessToken: tok.AccessToken, TokenType: "Bearer",
		ExpiresAt: tok.Expiry.UTC(), Scopes: scopes,
	}, nil
}

func googleReadOnlyGrant(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}

	for _, scope := range scopes {
		switch scope {
		case "https://www.googleapis.com/auth/classroom.profile.emails", "https://www.googleapis.com/auth/classroom.profile.photos":
			continue // These scopes only read Classroom profiles.
		}

		if !googleauth.IsReadOnlyScope(scope) {
			return false
		}
	}

	return true
}

func (m *connectionManager) sealTicket(t connectionStartTicket) (string, error) {
	raw, err := json.Marshal(t)
	if err != nil {
		return "", fmt.Errorf("marshal connection ticket: %w", err)
	}

	aad := []byte(connTicketAADPrefix + string(t.Provider))

	ct, err := encryptWithAAD(m.masterKey, aad, raw)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (m *connectionManager) openTicket(provider Provider, token string, consume bool) (connectionStartTicket, error) {
	if isSealedBeginHandle(token) || isSealedCallbackHandle(token) {
		return connectionStartTicket{}, errReplayState
	}

	ct, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return connectionStartTicket{}, errReplayState
	}

	aad := []byte(connTicketAADPrefix + string(provider))

	plain, err := decryptWithAAD(m.masterKey, aad, ct)
	if err != nil {
		return connectionStartTicket{}, errReplayState
	}

	var t connectionStartTicket
	if err := json.Unmarshal(plain, &t); err != nil {
		return connectionStartTicket{}, errReplayState
	}

	now := m.nowFn().UTC()
	if t.Provider != provider || t.Nonce == "" || now.After(t.ExpiresAt) {
		return connectionStartTicket{}, errReplayState
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for n, exp := range m.usedNonces {
		if now.After(exp) {
			delete(m.usedNonces, n)
		}
	}

	if _, used := m.usedNonces[t.Nonce]; used {
		return connectionStartTicket{}, errReplayState
	}

	if consume {
		m.usedNonces[t.Nonce] = t.ExpiresAt
	}

	return t, nil
}

func (m *connectionManager) sealState(st connectionPendingState) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("marshal connection state: %w", err)
	}

	aad := []byte(connStateAADPrefix + string(st.Provider))

	ct, err := encryptWithAAD(m.masterKey, aad, raw)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (m *connectionManager) openAndConsumeState(provider Provider, token, bindCookieValue string) (connectionPendingState, error) {
	if isSealedBeginHandle(token) || isSealedCallbackHandle(token) {
		return connectionPendingState{}, errReplayState
	}

	ct, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return connectionPendingState{}, errReplayState
	}

	aad := []byte(connStateAADPrefix + string(provider))

	plain, err := decryptWithAAD(m.masterKey, aad, ct)
	if err != nil {
		return connectionPendingState{}, errReplayState
	}

	var st connectionPendingState
	if err := json.Unmarshal(plain, &st); err != nil {
		return connectionPendingState{}, errReplayState
	}

	now := m.nowFn().UTC()
	if st.Provider != provider || st.Nonce == "" || now.After(st.ExpiresAt) {
		return connectionPendingState{}, errReplayState
	}

	actualBindHash := sha256Base64URL(bindCookieValue)
	if st.BindingHash == "" || subtle.ConstantTimeCompare([]byte(st.BindingHash), []byte(actualBindHash)) != 1 {
		return connectionPendingState{}, errReplayState
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for n, exp := range m.usedNonces {
		if now.After(exp) {
			delete(m.usedNonces, n)
		}
	}

	if _, used := m.usedNonces[st.Nonce]; used {
		return connectionPendingState{}, errReplayState
	}

	m.usedNonces[st.Nonce] = st.ExpiresAt

	return st, nil
}

func (m *connectionManager) peekSealedBeginTx(provider Provider, rawHandle string) (SealedPendingTx, error) {
	if !isSealedBeginHandle(rawHandle) {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	now := m.nowFn().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return SealedPendingTx{}, errCustodyEngineClosed
	}

	m.pruneSealedMapsLocked(now)

	tx, ok := m.sealedBeginTxs[rawHandle]
	if !ok || tx.Provider != provider || now.After(tx.ExpiresAt) {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	if exp, canceled := m.canceledGrants[hex.EncodeToString(tx.GrantID)]; canceled && !now.After(exp) {
		wipeSealedPendingTx(&tx)
		delete(m.sealedBeginTxs, rawHandle)

		return SealedPendingTx{}, errSealedTxCanceled
	}

	return cloneSealedPendingTx(tx), nil
}

func (m *connectionManager) consumeSealedBeginTx(provider Provider, rawHandle string) (SealedPendingTx, error) {
	if !isSealedBeginHandle(rawHandle) {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	now := m.nowFn().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return SealedPendingTx{}, errCustodyEngineClosed
	}

	m.pruneSealedMapsLocked(now)

	tx, ok := m.sealedBeginTxs[rawHandle]
	if !ok {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	if tx.Provider != provider || now.After(tx.ExpiresAt) {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	cloned := cloneSealedPendingTx(tx)
	wipeSealedPendingTx(&tx)
	delete(m.sealedBeginTxs, rawHandle)

	if exp, canceled := m.canceledGrants[hex.EncodeToString(cloned.GrantID)]; canceled && !now.After(exp) {
		wipeSealedPendingTx(&cloned)
		return SealedPendingTx{}, errSealedTxCanceled
	}

	return cloned, nil
}

func (m *connectionManager) consumeSealedCallbackTx(
	provider Provider,
	rawHandle string,
	bindCookieValue string,
) (SealedPendingTx, error) {
	if !isSealedCallbackHandle(rawHandle) {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	now := m.nowFn().UTC()
	actualBindHash := sha256Base64URL(bindCookieValue)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return SealedPendingTx{}, errCustodyEngineClosed
	}

	m.pruneSealedMapsLocked(now)

	tx, ok := m.sealedCallbackTxs[rawHandle]
	if !ok || tx.Provider != provider || now.After(tx.ExpiresAt) {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	if tx.BrowserBindHash == "" ||
		subtle.ConstantTimeCompare([]byte(tx.BrowserBindHash), []byte(actualBindHash)) != 1 {
		return SealedPendingTx{}, errSealedTxNotFound
	}

	cloned := cloneSealedPendingTx(tx)
	wipeSealedPendingTx(&tx)
	delete(m.sealedCallbackTxs, rawHandle)

	if exp, canceled := m.canceledGrants[hex.EncodeToString(cloned.GrantID)]; canceled && !now.After(exp) {
		wipeSealedPendingTx(&cloned)
		return SealedPendingTx{}, errSealedTxCanceled
	}

	return cloned, nil
}

type googleCodeExchangeResult struct {
	Email                 string
	RefreshToken          string
	RefreshTokenExpiresAt time.Time
	Scopes                []string
}

type sealedProviderCodeResult struct {
	email                 string
	refreshToken          string
	refreshTokenExpiresAt time.Time
	confirmedScopes       []string
}

func parseProviderRefreshExpiry(now time.Time, rawSec *int64) (time.Time, error) {
	if rawSec == nil {
		return time.Time{}, nil
	}

	secs := *rawSec
	if secs <= 0 {
		return time.Time{}, fmt.Errorf("%w: provider refresh_token_expires_in must be positive", errGrantExpired)
	}

	const maxGrantLifetimeSec = int64(defaultGrantMaxLifetime / time.Second)
	if secs > maxGrantLifetimeSec {
		secs = maxGrantLifetimeSec
	}

	return now.UTC().Add(time.Duration(secs) * time.Second), nil
}

func intersectConfirmedScopes(requested, returned []string) []string {
	if len(requested) == 0 || len(returned) == 0 {
		return nil
	}

	returnedSet := make(map[string]struct{}, len(returned))
	for _, raw := range returned {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		returnedSet[trimmed] = struct{}{}
	}

	if len(returnedSet) == 0 {
		return nil
	}

	var confirmed []string

	for _, raw := range requested {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		if _, ok := returnedSet[trimmed]; ok {
			confirmed = append(confirmed, trimmed)
		}
	}

	return normalizeConfirmedScopes(confirmed)
}

func (m *connectionManager) exchangeSealedProviderCode(
	ctx context.Context,
	provider Provider,
	code string,
	pkceVerifier string,
	requestedScopes []string,
) (sealedProviderCodeResult, error) {
	switch provider {
	case ProviderGoogle:
		res, err := m.exchangeGoogleCodeWithUserinfo(ctx, code, pkceVerifier, true)
		if err != nil {
			return sealedProviderCodeResult{}, err
		}

		return sealedProviderCodeResult{
			email:                 res.Email,
			refreshToken:          res.RefreshToken,
			refreshTokenExpiresAt: res.RefreshTokenExpiresAt,
			confirmedScopes:       intersectConfirmedScopes(requestedScopes, res.Scopes),
		}, nil
	case ProviderM365:
		accountEmail, refreshToken, confirmedScopes, refreshExpiresAt, err := m.exchangeM365CodeWithScopes(ctx, code, pkceVerifier)
		if err != nil {
			return sealedProviderCodeResult{}, err
		}

		return sealedProviderCodeResult{
			email:                 accountEmail,
			refreshToken:          refreshToken,
			refreshTokenExpiresAt: refreshExpiresAt,
			confirmedScopes:       confirmedScopes,
		}, nil
	default:
		return sealedProviderCodeResult{}, fmt.Errorf("%w: %q", ErrInvalidProvider, string(provider))
	}
}

func (m *connectionManager) exchangeGoogleCode(
	ctx context.Context,
	code string,
	verifier string,
) (googleCodeExchangeResult, error) {
	return m.exchangeGoogleCodeWithUserinfo(ctx, code, verifier, false)
}

func (m *connectionManager) exchangeGoogleCodeWithUserinfo(
	ctx context.Context,
	code string,
	verifier string,
	requireAuthenticatedUserinfo bool,
) (googleCodeExchangeResult, error) {
	if !m.providerConfigured(ProviderGoogle) {
		return googleCodeExchangeResult{}, providerNotConfiguredErr(ProviderGoogle)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", m.googleClientID)
	form.Set("client_secret", m.googleClientSecret)
	form.Set("redirect_uri", m.baseURL+"/connections/google/callback")
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.googleTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return googleCodeExchangeResult{}, fmt.Errorf("%w: %w", errConnExchangeFailed, err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return googleCodeExchangeResult{}, fmt.Errorf("%w: %w", errConnExchangeFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return googleCodeExchangeResult{}, fmt.Errorf("%w: %w", errConnExchangeFailed, err)
	}

	if resp.StatusCode != http.StatusOK {
		return googleCodeExchangeResult{}, fmt.Errorf("%w: status %d", errConnExchangeFailed, resp.StatusCode)
	}

	var tokResp struct {
		AccessToken           string `json:"access_token"`
		RefreshToken          string `json:"refresh_token"`
		IDToken               string `json:"id_token"`
		Scope                 string `json:"scope"`
		RefreshTokenExpiresIn *int64 `json:"refresh_token_expires_in"`
	}

	if unmarshalErr := json.Unmarshal(body, &tokResp); unmarshalErr != nil {
		return googleCodeExchangeResult{}, fmt.Errorf("%w: decode response: %w", errConnExchangeFailed, unmarshalErr)
	}

	if strings.TrimSpace(tokResp.RefreshToken) == "" {
		return googleCodeExchangeResult{}, errConnMissingRefreshToken
	}

	refreshExpiresAt, expErr := parseProviderRefreshExpiry(m.nowFn().UTC(), tokResp.RefreshTokenExpiresIn)
	if expErr != nil {
		return googleCodeExchangeResult{}, fmt.Errorf("%w: %w", errConnExchangeFailed, expErr)
	}

	returnedScopes := strings.Fields(tokResp.Scope)

	if !requireAuthenticatedUserinfo && strings.TrimSpace(tokResp.IDToken) != "" {
		if idEmail, idErr := unverifiedEmailFromIDToken(tokResp.IDToken); idErr == nil && idEmail != "" {
			return googleCodeExchangeResult{
				Email:                 idEmail,
				RefreshToken:          tokResp.RefreshToken,
				RefreshTokenExpiresAt: refreshExpiresAt,
				Scopes:                returnedScopes,
			}, nil
		}
	}

	if strings.TrimSpace(tokResp.AccessToken) == "" {
		return googleCodeExchangeResult{}, errConnMissingAccountEmail
	}

	email, err := m.fetchGoogleUserinfoEmail(ctx, tokResp.AccessToken)
	if err != nil {
		return googleCodeExchangeResult{}, err
	}

	return googleCodeExchangeResult{
		Email:                 email,
		RefreshToken:          tokResp.RefreshToken,
		RefreshTokenExpiresAt: refreshExpiresAt,
		Scopes:                returnedScopes,
	}, nil
}

func (m *connectionManager) fetchGoogleUserinfoEmail(ctx context.Context, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.googleUserinfoURL, nil)
	if err != nil {
		return "", fmt.Errorf("create google userinfo request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch google userinfo: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: userinfo status %d", errConnMissingAccountEmail, resp.StatusCode)
	}

	var info struct {
		Email string `json:"email"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRequestBodyBytes)).Decode(&info); err != nil {
		return "", fmt.Errorf("decode google userinfo: %w", err)
	}

	email := strings.TrimSpace(info.Email)
	if email == "" {
		return "", errConnMissingAccountEmail
	}

	return email, nil
}

func (m *connectionManager) exchangeM365Code(
	ctx context.Context,
	code string,
	verifier string,
) (email string, refreshToken string, err error) {
	email, refreshToken, _, _, err = m.exchangeM365CodeWithScopes(ctx, code, verifier)
	return email, refreshToken, err
}

func (m *connectionManager) exchangeM365CodeWithScopes(
	ctx context.Context,
	code string,
	verifier string,
) (email string, refreshToken string, confirmedScopes []string, refreshExpiresAt time.Time, err error) {
	if !m.providerConfigured(ProviderM365) {
		return "", "", nil, time.Time{}, providerNotConfiguredErr(ProviderM365)
	}

	tokenURL := m.m365AuthBaseURL + "/" + url.PathEscape(m.m365TenantID) + "/oauth2/v2.0/token"

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", m.m365ClientID)
	form.Set("code", code)
	form.Set("redirect_uri", m.baseURL+"/connections/m365/callback")
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", nil, time.Time{}, fmt.Errorf("%w: %w", errConnExchangeFailed, err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", "", nil, time.Time{}, fmt.Errorf("%w: %w", errConnExchangeFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return "", "", nil, time.Time{}, fmt.Errorf("%w: %w", errConnExchangeFailed, err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", "", nil, time.Time{}, fmt.Errorf("%w: status %d", errConnExchangeFailed, resp.StatusCode)
	}

	var tokResp struct {
		AccessToken           string `json:"access_token"`
		RefreshToken          string `json:"refresh_token"`
		Scope                 string `json:"scope"`
		RefreshTokenExpiresIn *int64 `json:"refresh_token_expires_in"`
	}

	if unmarshalErr := json.Unmarshal(body, &tokResp); unmarshalErr != nil {
		return "", "", nil, time.Time{}, fmt.Errorf("%w: decode response: %w", errConnExchangeFailed, unmarshalErr)
	}

	if strings.TrimSpace(tokResp.RefreshToken) == "" {
		return "", "", nil, time.Time{}, errConnMissingRefreshToken
	}

	refreshExpiresAt, expErr := parseProviderRefreshExpiry(m.nowFn().UTC(), tokResp.RefreshTokenExpiresIn)
	if expErr != nil {
		return "", "", nil, time.Time{}, fmt.Errorf("%w: %w", errConnExchangeFailed, expErr)
	}

	if rawScope := strings.TrimSpace(tokResp.Scope); rawScope != "" {
		guarded, guardErr := m365GrantScopes(strings.Fields(rawScope))
		if guardErr != nil {
			return "", "", nil, time.Time{}, guardErr
		}

		confirmedScopes = canonicalSortedUniqueScopes(guarded)
	}

	email, err = m.fetchM365ProfileEmail(ctx, tokResp.AccessToken)
	if err != nil {
		return "", "", nil, time.Time{}, err
	}

	return email, tokResp.RefreshToken, confirmedScopes, refreshExpiresAt, nil
}

func (m *connectionManager) fetchM365ProfileEmail(ctx context.Context, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.m365GraphMeURL, nil)
	if err != nil {
		return "", fmt.Errorf("create m365 profile request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch m365 profile: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: graph /me status %d", errConnMissingAccountEmail, resp.StatusCode)
	}

	var me struct {
		Mail              string `json:"mail"`
		UserPrincipalName string `json:"userPrincipalName"` //nolint:tagliatelle // Microsoft Graph API field.
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthRequestBodyBytes)).Decode(&me); err != nil {
		return "", fmt.Errorf("decode m365 profile: %w", err)
	}

	email := strings.TrimSpace(me.Mail)
	if email == "" {
		email = strings.TrimSpace(me.UserPrincipalName)
	}

	if email == "" {
		return "", errConnMissingAccountEmail
	}

	return email, nil
}

func unverifiedEmailFromIDToken(idToken string) (string, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return "", errConnMissingAccountEmail
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode id_token payload: %w", err)
	}

	var claims struct {
		Email string `json:"email"`
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("parse id_token claims: %w", err)
	}

	return strings.TrimSpace(claims.Email), nil
}

func writeConnectionHTML(w http.ResponseWriter, status int, title, bodyText string) {
	writeBrowserPage(w, status, "connection-result", connectionResultPage{
		pageHeading: pageHeading{Title: title},
		Message:     bodyText,
		Guidance:    "Return to your terminal or assistant and start a new connection.",
	}, true)
}
