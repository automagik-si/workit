package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	defaultBrokerTokenTTL       = 300 * time.Second
	defaultRefreshTokenTTL      = 30 * 24 * time.Hour
	defaultAuthCodeTTL          = 2 * time.Minute
	defaultUpstreamStateTTL     = 10 * time.Minute
	maxOAuthRequestBodyBytes    = 64 << 10
	maxCIMDResponseBytes        = 64 << 10
	cimdFetchTimeout            = 5 * time.Second
	upstreamStateAAD            = "mcp-oauth-upstream-state-v1"
	consentStateAAD             = "mcp-oauth-consent-v1"
	oauthCSRFCookieName         = "workit_oauth_csrf"
	errCodeInvalidRequest       = "invalid_request"
	errCodeInvalidClient        = "invalid_client"
	errCodeInvalidGrant         = "invalid_grant"
	errCodeInvalidScope         = "invalid_scope"
	errCodeUnsupportedGrantType = "unsupported_grant_type"
	errCodeServerError          = "server_error"
	authMethodNone              = "none"
)

var (
	errInvalidRedirectURI     = errors.New("mcp: invalid redirect_uri")
	errCIMDFetchBlocked       = errors.New("mcp: cimd url blocked by ssrf policy")
	errCIMDInvalidDocument    = errors.New("mcp: invalid client id metadata document")
	errReplayState            = errors.New("mcp: oauth state already used or expired")
	errUpstreamExchange       = errors.New("mcp: upstream oauth token exchange failed")
	errMissingOAuthStateStore = errors.New("mcp: authoritative oauth state store is required")
)

type oauthASConfig struct {
	BaseURL              string
	ResourceURL          string
	UpstreamIssuer       string
	UpstreamAuthURL      string
	UpstreamTokenURL     string
	UpstreamClientID     string
	UpstreamClientSecret string
	MasterKey            []byte
	SigningKey           ed25519.PrivateKey
	UpstreamJWKS         *EdDSAJWKSValidator
	HTTPClient           *http.Client
	CIMDClient           *http.Client
	StateStore           oauthStateStore
	Now                  func() time.Time
}

type oauthAS struct {
	baseURL                 string
	resourceURL             string
	upstreamIssuer          string
	upstreamAuthURL         string
	upstreamTokenURL        string
	upstreamClientID        string
	upstreamClientSecret    string
	masterKey               []byte
	signingKey              ed25519.PrivateKey
	publicKey               ed25519.PublicKey
	keyID                   string
	upstreamJWKS            *EdDSAJWKSValidator
	httpClient              *http.Client
	cimdClient              *http.Client
	nowFn                   func() time.Time
	stateStore              oauthStateStore
	onFamilyRevoked         func(familyID string)
	onTenantSessionsRevoked func(tenant TenantKey)
}

type registeredClient struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scopes                  []string `json:"scopes,omitempty"`
	IssuedAt                int64    `json:"issued_at"`
}

type consentPendingState struct {
	ClientID            string    `json:"client_id"`
	ClientName          string    `json:"client_name,omitempty"`
	RedirectURI         string    `json:"redirect_uri"`
	ClientState         string    `json:"client_state"`
	ClientCodeChallenge string    `json:"client_code_challenge"`
	Scopes              []string  `json:"scopes"`
	CSRFHash            string    `json:"csrf_hash"`
	Nonce               string    `json:"nonce"`
	ExpiresAt           time.Time `json:"expires_at"`
}

type upstreamPendingState struct {
	ClientID            string    `json:"client_id"`
	RedirectURI         string    `json:"redirect_uri"`
	ClientState         string    `json:"client_state"`
	ClientCodeChallenge string    `json:"client_code_challenge"`
	Scopes              []string  `json:"scopes"`
	UpstreamVerifier    string    `json:"upstream_verifier"`
	Nonce               string    `json:"nonce"`
	ExpiresAt           time.Time `json:"expires_at"`
}

type authCodeRecord struct {
	ClientID       string    `json:"client_id"`
	RedirectURI    string    `json:"redirect_uri"`
	CodeChallenge  string    `json:"code_challenge"`
	Scopes         []string  `json:"scopes,omitempty"`
	Subject        string    `json:"subject"`
	UpstreamIssuer string    `json:"upstream_issuer"`
	ExpiresAt      time.Time `json:"expires_at"`
	Used           bool      `json:"used,omitempty"`
}

type refreshTokenRecord struct {
	Token          string    `json:"token,omitempty"`
	FamilyID       string    `json:"family_id"`
	ClientID       string    `json:"client_id"`
	Subject        string    `json:"subject"`
	UpstreamIssuer string    `json:"upstream_issuer"`
	Scopes         []string  `json:"scopes,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	Used           bool      `json:"used,omitempty"`
}

func newOAuthAS(cfg oauthASConfig) (*oauthAS, error) {
	stateKey, err := deriveSubkey(cfg.MasterKey, subkeyDomainOAuthState)
	if err != nil {
		return nil, err
	}

	priv := cfg.SigningKey
	if len(priv) == 0 {
		seed, seedErr := deriveSubkey(cfg.MasterKey, subkeyDomainBrokerEd25519)
		if seedErr != nil {
			return nil, seedErr
		}

		priv = ed25519.NewKeyFromSeed(seed)
	}

	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalidMasterKey
	}

	thumb := sha256.Sum256(pub)
	kid := base64.RawURLEncoding.EncodeToString(thumb[:8])

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultJWKSHTTPTime}
	}

	cimdClient := cfg.CIMDClient
	if cimdClient == nil {
		cimdClient = newSSRFGuardedHTTPClient(cimdFetchTimeout)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	stateStore := cfg.StateStore
	if stateStore == nil {
		return nil, errMissingOAuthStateStore
	}

	return &oauthAS{
		baseURL:              strings.TrimRight(cfg.BaseURL, "/"),
		resourceURL:          strings.TrimRight(cfg.ResourceURL, "/"),
		upstreamIssuer:       strings.TrimRight(cfg.UpstreamIssuer, "/"),
		upstreamAuthURL:      strings.TrimSpace(cfg.UpstreamAuthURL),
		upstreamTokenURL:     strings.TrimSpace(cfg.UpstreamTokenURL),
		upstreamClientID:     strings.TrimSpace(cfg.UpstreamClientID),
		upstreamClientSecret: strings.TrimSpace(cfg.UpstreamClientSecret),
		masterKey:            stateKey,
		signingKey:           priv,
		publicKey:            pub,
		keyID:                kid,
		upstreamJWKS:         cfg.UpstreamJWKS,
		httpClient:           httpClient,
		cimdClient:           cimdClient,
		nowFn:                nowFn,
		stateStore:           stateStore,
	}, nil
}

func (a *oauthAS) brokerValidator() *EdDSAJWKSValidator {
	return NewEdDSAJWKSValidator(EdDSAJWKSConfig{
		StaticKeys: map[string]ed25519.PublicKey{
			a.keyID: a.publicKey,
		},
		Now: a.nowFn,
	})
}

func (a *oauthAS) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	payload := map[string]any{
		"resource":                 a.resourceURL,
		"authorization_servers":    []string{a.baseURL, a.upstreamIssuer},
		"scopes_supported":         []string{scopeRead, scopeWrite},
		"bearer_methods_supported": []string{"header"},
	}

	writeJSONResponse(w, http.StatusOK, payload)
}

func (a *oauthAS) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	payload := map[string]any{
		"issuer":                                a.baseURL,
		"authorization_endpoint":                a.baseURL + "/oauth/authorize",
		"token_endpoint":                        a.baseURL + "/oauth/token",
		"registration_endpoint":                 a.baseURL + "/oauth/register",
		"jwks_uri":                              a.baseURL + "/oauth/jwks",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{scopeRead, scopeWrite},
		"client_id_metadata_document_supported": true,
	}

	writeJSONResponse(w, http.StatusOK, payload)
}

func (a *oauthAS) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	doc := jwksDocument{
		Keys: []jwkEntry{
			{
				Kty: "OKP",
				Crv: "Ed25519",
				Kid: a.keyID,
				Use: "sig",
				Alg: "EdDSA",
				X:   base64.RawURLEncoding.EncodeToString(a.publicKey),
			},
		},
	}

	writeJSONResponse(w, http.StatusOK, doc)
}

type dcrRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
}

func (a *oauthAS) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := readLimitedBody(r.Body)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "request body too large or unreadable")
		return
	}

	var req dcrRequest
	if unmarshalErr := json.Unmarshal(body, &req); unmarshalErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid JSON registration payload")
		return
	}

	if len(req.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must be non-empty")
		return
	}

	cleanRedirects := make([]string, 0, len(req.RedirectURIs))
	for _, rawURI := range req.RedirectURIs {
		if validateErr := validateClientRedirectURI(rawURI); validateErr != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", validateErr.Error())
			return
		}

		cleanRedirects = append(cleanRedirects, strings.TrimSpace(rawURI))
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = authMethodNone
	}

	switch authMethod {
	case authMethodNone, "client_secret_post", "client_secret_basic":
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	scopes, scopeErr := parseAndValidateMCPScopes(req.Scope, true)
	if scopeErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidScope, "unsupported scope requested")
		return
	}

	clientIDSuffix, err := randomURLToken(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate client_id")
		return
	}

	clientID := "mcp_" + clientIDSuffix

	var clientSecret string

	if authMethod != authMethodNone {
		sec, secErr := randomURLToken(24)
		if secErr != nil {
			writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate client_secret")
			return
		}

		clientSecret = "mcs_" + sec
	}

	now := a.nowFn().UTC()
	issuedAt := now.Unix()
	rec := registeredClient{
		ClientID:                clientID,
		ClientSecret:            clientSecret,
		ClientName:              strings.TrimSpace(req.ClientName),
		RedirectURIs:            cleanRedirects,
		TokenEndpointAuthMethod: authMethod,
		Scopes:                  scopes,
		IssuedAt:                issuedAt,
	}

	if err := a.stateStore.saveOAuthClient(r.Context(), rec, now); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to persist client registration")
		return
	}

	resp := map[string]any{
		"client_id":                  rec.ClientID,
		"client_id_issued_at":        rec.IssuedAt,
		"redirect_uris":              rec.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": rec.TokenEndpointAuthMethod,
		"scope":                      strings.Join(rec.Scopes, " "),
	}

	if rec.ClientName != "" {
		resp["client_name"] = rec.ClientName
	}

	if rec.ClientSecret != "" {
		resp["client_secret"] = rec.ClientSecret
	}

	writeJSONResponse(w, http.StatusCreated, resp)
}

func (a *oauthAS) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.handleAuthorizeGet(w, r)
	case http.MethodPost:
		a.handleAuthorizePost(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *oauthAS) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	clientState := strings.TrimSpace(q.Get("state"))
	rawScope := strings.TrimSpace(q.Get("scope"))

	if clientID == "" || redirectURI == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "client_id and redirect_uri are required")
		return
	}

	clientRec, err := a.resolveClientForAuthorize(r.Context(), clientID)
	if err != nil {
		if errors.Is(err, errCIMDInvalidDocument) || errors.Is(err, errCIMDFetchBlocked) || errors.Is(err, errInvalidRedirectURI) {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidClient, err.Error())
			return
		}

		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to load client registration")
		return
	}

	if !matchesRegisteredRedirectURI(clientRec.RedirectURIs, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri is not registered for client")
		return
	}

	if responseType != "code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", "response_type must be code")
		return
	}

	if codeChallenge == "" || codeChallengeMethod != "S256" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "PKCE code_challenge with S256 is required")
		return
	}

	if clientState == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "state is required")
		return
	}

	scopes, err := parseAndValidateMCPScopes(rawScope, false)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidScope, "requested scope exceeds allowed scopes")
		return
	}

	csrfToken, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate csrf token")
		return
	}

	nonce, err := randomURLToken(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate consent nonce")
		return
	}

	now := a.nowFn().UTC()
	consent := consentPendingState{
		ClientID:            clientID,
		ClientName:          clientRec.ClientName,
		RedirectURI:         redirectURI,
		ClientState:         clientState,
		ClientCodeChallenge: codeChallenge,
		Scopes:              scopes,
		CSRFHash:            sha256Base64URL(csrfToken),
		Nonce:               nonce,
		ExpiresAt:           now.Add(defaultUpstreamStateTTL),
	}

	sealedConsent, err := a.sealConsentState(consent)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to seal consent payload")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oauthCSRFCookieName,
		Value:    csrfToken,
		Path:     "/oauth/authorize",
		MaxAge:   int(defaultUpstreamStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(a.baseURL), "https://"),
		SameSite: http.SameSiteLaxMode,
	})

	a.renderOAuthConsentPage(w, consent, sealedConsent, csrfToken)
}

func (a *oauthAS) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid consent form submission")
		return
	}

	csrfCookie, err := r.Cookie(oauthCSRFCookieName)
	formCSRF := strings.TrimSpace(r.Form.Get("csrf_token"))

	if err != nil || strings.TrimSpace(csrfCookie.Value) == "" || formCSRF == "" ||
		subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(formCSRF)) != 1 {
		writeOAuthError(w, http.StatusForbidden, errCodeInvalidRequest, "missing or invalid CSRF token")
		return
	}

	rawConsent := strings.TrimSpace(r.Form.Get("consent_token"))
	if rawConsent == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "missing consent_token")
		return
	}

	consent, err := a.openAndConsumeConsentState(r.Context(), rawConsent, formCSRF)
	if err != nil {
		if errors.Is(err, errReplayState) {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
			return
		}

		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to verify consent state")
		return
	}

	// Clear one-time CSRF cookie once consent form is processed.
	http.SetCookie(w, &http.Cookie{
		Name:     oauthCSRFCookieName,
		Value:    "",
		Path:     "/oauth/authorize",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(a.baseURL), "https://"),
		SameSite: http.SameSiteLaxMode,
	})

	decision := strings.ToLower(strings.TrimSpace(r.Form.Get("decision")))
	if decision == "deny" {
		denyRedirect := buildRedirectWithParams(consent.RedirectURI, map[string]string{
			"error": "access_denied",
			"state": consent.ClientState,
		})
		redirectAfterConsent(w, r, denyRedirect, "Access cancelled", "Return to your app")

		return
	}

	if decision != "approve" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "decision must be approve or deny")
		return
	}

	upstreamVerifier, upstreamChallenge, err := newPKCEPair()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate PKCE")
		return
	}

	nonce, err := randomURLToken(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate state nonce")
		return
	}

	now := a.nowFn().UTC()
	pending := upstreamPendingState{
		ClientID:            consent.ClientID,
		RedirectURI:         consent.RedirectURI,
		ClientState:         consent.ClientState,
		ClientCodeChallenge: consent.ClientCodeChallenge,
		Scopes:              consent.Scopes,
		UpstreamVerifier:    upstreamVerifier,
		Nonce:               nonce,
		ExpiresAt:           now.Add(defaultUpstreamStateTTL),
	}

	sealedState, err := a.sealUpstreamState(pending)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to seal upstream state")
		return
	}

	upstreamScopes := append([]string{"openid", "profile"}, consent.Scopes...)

	authParams := url.Values{}
	authParams.Set("response_type", "code")
	authParams.Set("client_id", a.upstreamClientID)
	authParams.Set("redirect_uri", a.baseURL+"/oauth/callback")
	authParams.Set("scope", strings.Join(upstreamScopes, " "))
	authParams.Set("state", sealedState)
	authParams.Set("code_challenge", upstreamChallenge)
	authParams.Set("code_challenge_method", "S256")
	authParams.Set("resource", a.resourceURL)

	target := a.upstreamAuthURL + "?" + authParams.Encode()
	redirectAfterConsent(w, r, target, "Access approved", "Continue to Automagik ID")
}

func (a *oauthAS) renderOAuthConsentPage(
	w http.ResponseWriter,
	consent consentPendingState,
	sealedConsent string,
	csrfToken string,
) {
	clientDisplay := consent.ClientName
	if strings.TrimSpace(clientDisplay) == "" {
		clientDisplay = consent.ClientID
	}

	redirectHost := consent.RedirectURI
	if parsed, err := url.Parse(consent.RedirectURI); err == nil && parsed.Host != "" {
		redirectHost = parsed.Host
	}

	writeBrowserPage(w, http.StatusOK, "oauth-consent", oauthConsentPage{
		pageHeading:  pageHeading{Title: "Allow " + clientDisplay},
		ClientName:   clientDisplay,
		ClientID:     consent.ClientID,
		RedirectHost: redirectHost,
		RedirectURI:  consent.RedirectURI,
		ResourceURI:  a.resourceURL,
		Capabilities: oauthCapabilities(consent.Scopes),
		Scopes:       consent.Scopes,
		ConsentToken: sealedConsent,
		CSRF:         csrfToken,
	}, true)
}

func (a *oauthAS) sealConsentState(st consentPendingState) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("marshal consent state: %w", err)
	}

	ct, err := encryptWithAAD(a.masterKey, []byte(consentStateAAD), raw)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (a *oauthAS) openAndConsumeConsentState(ctx context.Context, token, csrfToken string) (consentPendingState, error) {
	ct, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return consentPendingState{}, errReplayState
	}

	plain, err := decryptWithAAD(a.masterKey, []byte(consentStateAAD), ct)
	if err != nil {
		return consentPendingState{}, errReplayState
	}

	var st consentPendingState
	if err := json.Unmarshal(plain, &st); err != nil {
		return consentPendingState{}, errReplayState
	}

	expectedHash := sha256Base64URL(csrfToken)
	if subtle.ConstantTimeCompare([]byte(st.CSRFHash), []byte(expectedHash)) != 1 {
		return consentPendingState{}, errReplayState
	}

	now := a.nowFn().UTC()
	if st.Nonce == "" || now.After(st.ExpiresAt) {
		return consentPendingState{}, errReplayState
	}

	consumed, err := a.stateStore.consumeOAuthNonce(ctx, "consent:"+st.Nonce, st.ExpiresAt, now)
	if err != nil {
		return consentPendingState{}, err
	}

	if !consumed {
		return consentPendingState{}, errReplayState
	}

	return st, nil
}

func sha256Base64URL(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (a *oauthAS) handleCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	rawState := strings.TrimSpace(q.Get("state"))

	if rawState == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "missing state")
		return
	}

	pending, err := a.openAndConsumeUpstreamState(r.Context(), rawState)
	if err != nil {
		if errors.Is(err, errReplayState) {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
			return
		}

		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to verify upstream state")
		return
	}

	if errParam := strings.TrimSpace(q.Get("error")); errParam != "" {
		redirectErr := buildRedirectWithParams(pending.RedirectURI, map[string]string{
			"error":             errParam,
			"error_description": strings.TrimSpace(q.Get("error_description")),
			"state":             pending.ClientState,
		})

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Redirect(w, r, redirectErr, http.StatusFound)

		return
	}

	issParam := strings.TrimSpace(q.Get("iss"))
	if issParam == "" || issParam != a.upstreamIssuer {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid or missing RFC 9207 iss parameter")
		return
	}

	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "missing authorization code")
		return
	}

	subject, err := a.exchangeUpstreamCode(r.Context(), code, pending.UpstreamVerifier)
	if err != nil {
		writeOAuthError(w, http.StatusBadGateway, errCodeServerError, err.Error())
		return
	}

	downstreamCode, err := randomURLToken(24)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to issue authorization code")
		return
	}

	now := a.nowFn().UTC()
	codeRec := authCodeRecord{
		ClientID:       pending.ClientID,
		RedirectURI:    pending.RedirectURI,
		CodeChallenge:  pending.ClientCodeChallenge,
		Scopes:         pending.Scopes,
		Subject:        subject,
		UpstreamIssuer: a.upstreamIssuer,
		ExpiresAt:      now.Add(defaultAuthCodeTTL),
	}

	if err := a.stateStore.saveOAuthAuthCode(r.Context(), downstreamCode, codeRec, now); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to persist authorization code")
		return
	}

	redirectOK := buildRedirectWithParams(pending.RedirectURI, map[string]string{
		"code":  downstreamCode,
		"state": pending.ClientState,
		"iss":   a.baseURL,
	})

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Redirect(w, r, redirectOK, http.StatusFound)
}

func (a *oauthAS) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid form-encoded token request")
		return
	}

	clientID, clientSecret := extractClientCredentials(r)
	if clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidClient, "client_id is required")
		return
	}

	if err := a.authenticateTokenClient(r.Context(), clientID, clientSecret); err != nil {
		if errors.Is(err, errCIMDInvalidDocument) || errors.Is(err, ErrInvalidToken) {
			writeOAuthError(w, http.StatusUnauthorized, errCodeInvalidClient, err.Error())
			return
		}

		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to authenticate client")
		return
	}

	grantType := strings.TrimSpace(r.Form.Get("grant_type"))
	switch grantType {
	case "authorization_code":
		a.handleAuthorizationCodeGrant(w, r, clientID)
	case "refresh_token":
		a.handleRefreshTokenGrant(w, r, clientID)
	default:
		writeOAuthError(w, http.StatusBadRequest, errCodeUnsupportedGrantType, "unsupported grant_type")
	}
}

func (a *oauthAS) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request, clientID string) {
	code := strings.TrimSpace(r.Form.Get("code"))
	redirectURI := strings.TrimSpace(r.Form.Get("redirect_uri"))
	codeVerifier := strings.TrimSpace(r.Form.Get("code_verifier"))

	if code == "" || redirectURI == "" || codeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "code, redirect_uri, and code_verifier are required")
		return
	}

	now := a.nowFn().UTC()

	rec, ok, err := a.stateStore.consumeOAuthAuthCode(r.Context(), code, now)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to verify authorization code")
		return
	}

	if !ok || rec.Used || now.After(rec.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "invalid or expired authorization code")
		return
	}

	if rec.ClientID != clientID || rec.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "client_id or redirect_uri mismatch")
		return
	}

	if !verifyPKCES256(codeVerifier, rec.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "PKCE code_verifier mismatch")
		return
	}

	a.issueNewBrokerTokenPair(r.Context(), w, clientID, rec.Subject, rec.UpstreamIssuer, rec.Scopes)
}

func (a *oauthAS) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, clientID string) {
	rawRefresh := strings.TrimSpace(r.Form.Get("refresh_token"))
	if rawRefresh == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "refresh_token is required")
		return
	}

	newRefresh, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate refresh token")
		return
	}

	now := a.nowFn().UTC()

	rec, status, err := a.stateStore.rotateOAuthRefreshToken(
		r.Context(),
		rawRefresh,
		clientID,
		newRefresh,
		now.Add(defaultRefreshTokenTTL),
		now,
	)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to rotate refresh token")
		return
	}

	switch status {
	case refreshRotateNotFound:
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "invalid refresh_token")
		return
	case refreshRotateReusedOrRevoked:
		if a.onFamilyRevoked != nil && rec.FamilyID != "" {
			a.onFamilyRevoked(rec.FamilyID)
		}

		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "refresh_token reuse detected; family revoked")
		return
	case refreshRotateExpiredOrMismatch:
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidGrant, "refresh_token expired or client mismatch")
		return
	case refreshRotateOK:
	}

	accessToken, err := a.signAccessToken(clientID, rec.Subject, rec.UpstreamIssuer, rec.FamilyID, rec.Scopes)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to sign access token")
		return
	}

	writeBrokerTokenResponse(w, accessToken, newRefresh, rec.Scopes)
}

func (a *oauthAS) issueNewBrokerTokenPair(
	ctx context.Context,
	w http.ResponseWriter,
	clientID string,
	subject string,
	upstreamIssuer string,
	scopes []string,
) {
	familyID, err := randomURLToken(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to create token family")
		return
	}

	newRefresh, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to generate refresh token")
		return
	}

	accessToken, err := a.signAccessToken(clientID, subject, upstreamIssuer, familyID, scopes)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to sign access token")
		return
	}

	now := a.nowFn().UTC()
	rec := refreshTokenRecord{
		FamilyID:       familyID,
		ClientID:       clientID,
		Subject:        subject,
		UpstreamIssuer: upstreamIssuer,
		Scopes:         append([]string(nil), scopes...),
		ExpiresAt:      now.Add(defaultRefreshTokenTTL),
	}

	if err := a.stateStore.createOAuthRefreshToken(ctx, familyID, newRefresh, rec, now); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to persist refresh token")
		return
	}

	writeBrokerTokenResponse(w, accessToken, newRefresh, scopes)
}

func (a *oauthAS) checkBrokerFamily(ctx context.Context, claims TokenClaims) (bool, error) {
	if a == nil || a.stateStore == nil {
		return false, fmt.Errorf("%w: oauth state store unavailable", errBrokerSessionUnavailable)
	}

	if !isCanonicalBrokerSessionID(claims.SessionID) {
		return false, nil
	}

	if claims.ClientID == "" || strings.TrimSpace(claims.ClientID) != claims.ClientID {
		return false, nil
	}

	tenant := claims.TenantKey().normalized()
	if tenant.Validate() != nil {
		return false, nil //nolint:nilerr // Invalid tenant claims deny access (401) rather than 503.
	}

	var (
		live bool
		err  error
	)

	if clocked, ok := a.stateStore.(clockedOAuthStateStore); ok {
		live, err = clocked.liveOAuthFamilyNow(ctx, tenant, claims.SessionID, claims.ClientID, claims.Scopes, a.nowFn)
	} else {
		live, err = a.stateStore.liveOAuthFamily(ctx, tenant, claims.SessionID, claims.ClientID, claims.Scopes, a.nowFn().UTC())
	}

	if err != nil {
		if errors.Is(err, errBrokerSessionUnavailable) {
			return false, err
		}

		return false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, err)
	}

	if !live {
		return false, nil
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, ctxErr)
	}

	postNow := a.nowFn().UTC()
	if !claims.ExpiresAt.IsZero() && postNow.After(claims.ExpiresAt.Add(defaultClockSkew)) {
		return false, nil
	}

	return true, nil
}

func (a *oauthAS) revokeTenantSessions(ctx context.Context, tenant TenantKey) error {
	if a == nil || a.stateStore == nil {
		return errNilDatabase
	}

	if err := a.stateStore.RevokeTenantSessions(ctx, tenant); err != nil {
		return fmt.Errorf("revoke tenant oauth sessions: %w", err)
	}

	if a.onTenantSessionsRevoked != nil {
		a.onTenantSessionsRevoked(tenant)
	}

	return nil
}

func writeBrokerTokenResponse(w http.ResponseWriter, accessToken, refreshToken string, scopes []string) {
	resp := map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(defaultBrokerTokenTTL.Seconds()),
		"refresh_token": refreshToken,
		"scope":         strings.Join(scopes, " "),
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (a *oauthAS) signAccessToken(
	clientID string,
	subject string,
	upstreamIssuer string,
	familyID string,
	scopes []string,
) (string, error) {
	if !isCanonicalBrokerSessionID(familyID) {
		return "", errInvalidBrokerSessionID
	}

	if clientID == "" || strings.TrimSpace(clientID) != clientID {
		return "", errMissingBrokerClientID
	}

	if strings.TrimSpace(subject) == "" || strings.TrimSpace(upstreamIssuer) == "" {
		return "", ErrInvalidTenantKey
	}

	now := a.nowFn().UTC()

	jti, err := randomURLToken(16)
	if err != nil {
		return "", err
	}

	header := map[string]string{
		"alg": "EdDSA",
		"typ": "at+jwt",
		"kid": a.keyID,
	}

	claims := map[string]any{
		"iss":          a.baseURL,
		"upstream_iss": strings.TrimSpace(upstreamIssuer),
		"sub":          strings.TrimSpace(subject),
		"aud":          a.resourceURL,
		"scope":        strings.Join(scopes, " "),
		"client_id":    clientID,
		"sid":          familyID,
		"iat":          now.Unix(),
		"exp":          now.Add(defaultBrokerTokenTTL).Unix(),
		"jti":          jti,
	}

	return signEdDSAJWT(a.signingKey, header, claims)
}

func signEdDSAJWT(priv ed25519.PrivateKey, header any, claims any) (string, error) {
	hdrBytes, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}

	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)

	sig := ed25519.Sign(priv, []byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (a *oauthAS) resolveClientForAuthorize(ctx context.Context, clientID string) (registeredClient, error) {
	if strings.HasPrefix(clientID, "https://") {
		return a.fetchCIMDClient(ctx, clientID)
	}

	rec, ok, err := a.stateStore.getOAuthClient(ctx, clientID, a.nowFn().UTC())
	if err != nil {
		return registeredClient{}, err
	}

	if !ok {
		return registeredClient{}, errCIMDInvalidDocument
	}

	return rec, nil
}

func (a *oauthAS) authenticateTokenClient(ctx context.Context, clientID, clientSecret string) error {
	if strings.HasPrefix(clientID, "https://") {
		// CIMD clients are public clients authenticated via PKCE.
		return nil
	}

	rec, ok, err := a.stateStore.getOAuthClient(ctx, clientID, a.nowFn().UTC())
	if err != nil {
		return err
	}

	if !ok {
		return errCIMDInvalidDocument
	}

	if rec.TokenEndpointAuthMethod == authMethodNone {
		return nil
	}

	if subtle.ConstantTimeCompare([]byte(rec.ClientSecret), []byte(clientSecret)) != 1 {
		return ErrInvalidToken
	}

	return nil
}

type cimdDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
}

func (a *oauthAS) fetchCIMDClient(ctx context.Context, clientID string) (registeredClient, error) {
	parsed, err := url.Parse(clientID)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return registeredClient{}, errCIMDInvalidDocument
	}

	host := parsed.Hostname()
	if host == "" {
		return registeredClient{}, errCIMDInvalidDocument
	}

	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if isDisallowedIP(ip) {
			return registeredClient{}, errCIMDFetchBlocked
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return registeredClient{}, fmt.Errorf("%w: %w", errCIMDInvalidDocument, err)
	}

	req.Header.Set("Accept", "application/json")

	resp, err := a.cimdClient.Do(req)
	if err != nil {
		return registeredClient{}, fmt.Errorf("%w: %w", errCIMDFetchBlocked, err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return registeredClient{}, fmt.Errorf("%w: status %d", errCIMDInvalidDocument, resp.StatusCode)
	}

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return registeredClient{}, fmt.Errorf("%w: %w", errCIMDInvalidDocument, err)
	}

	var doc cimdDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return registeredClient{}, fmt.Errorf("%w: %w", errCIMDInvalidDocument, err)
	}

	if doc.ClientID != clientID || len(doc.RedirectURIs) == 0 {
		return registeredClient{}, errCIMDInvalidDocument
	}

	for _, uri := range doc.RedirectURIs {
		if err := validateClientRedirectURI(uri); err != nil {
			return registeredClient{}, err
		}
	}

	authMethod := strings.TrimSpace(doc.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = authMethodNone
	}

	return registeredClient{
		ClientID:                doc.ClientID,
		ClientName:              strings.TrimSpace(doc.ClientName),
		RedirectURIs:            doc.RedirectURIs,
		TokenEndpointAuthMethod: authMethod,
	}, nil
}

func (a *oauthAS) sealUpstreamState(st upstreamPendingState) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("marshal upstream state: %w", err)
	}

	ct, err := encryptWithAAD(a.masterKey, []byte(upstreamStateAAD), raw)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (a *oauthAS) openAndConsumeUpstreamState(ctx context.Context, token string) (upstreamPendingState, error) {
	ct, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return upstreamPendingState{}, errReplayState
	}

	plain, err := decryptWithAAD(a.masterKey, []byte(upstreamStateAAD), ct)
	if err != nil {
		return upstreamPendingState{}, errReplayState
	}

	var st upstreamPendingState
	if err := json.Unmarshal(plain, &st); err != nil {
		return upstreamPendingState{}, errReplayState
	}

	now := a.nowFn().UTC()
	if st.Nonce == "" || now.After(st.ExpiresAt) {
		return upstreamPendingState{}, errReplayState
	}

	consumed, err := a.stateStore.consumeOAuthNonce(ctx, "upstream:"+st.Nonce, st.ExpiresAt, now)
	if err != nil {
		return upstreamPendingState{}, err
	}

	if !consumed {
		return upstreamPendingState{}, errReplayState
	}

	return st, nil
}

func (a *oauthAS) exchangeUpstreamCode(ctx context.Context, code, codeVerifier string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", a.baseURL+"/oauth/callback")
	form.Set("code_verifier", codeVerifier)

	if a.upstreamClientSecret == "" {
		form.Set("client_id", a.upstreamClientID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.upstreamTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUpstreamExchange, err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	if a.upstreamClientSecret != "" {
		req.SetBasicAuth(a.upstreamClientID, a.upstreamClientSecret)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUpstreamExchange, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUpstreamExchange, err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: status %d", errUpstreamExchange, resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}

	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("%w: decode response: %w", errUpstreamExchange, err)
	}

	if a.upstreamJWKS == nil {
		return "", fmt.Errorf("%w: upstream jwks validator unavailable", errUpstreamExchange)
	}

	if strings.TrimSpace(tokenResp.IDToken) != "" {
		claims, verifyErr := a.upstreamJWKS.Verify(ctx, tokenResp.IDToken, VerifyOptions{
			ExpectedIssuer:   a.upstreamIssuer,
			ExpectedAudience: a.upstreamClientID,
			AllowedTypes:     []string{"JWT", ""},
		})
		if verifyErr != nil {
			return "", fmt.Errorf("%w: verify upstream id_token: %w", errUpstreamExchange, verifyErr)
		}

		return claims.Subject, nil
	}

	if strings.TrimSpace(tokenResp.AccessToken) != "" {
		claims, verifyErr := a.upstreamJWKS.Verify(ctx, tokenResp.AccessToken, VerifyOptions{
			ExpectedIssuer:   a.upstreamIssuer,
			ExpectedAudience: a.resourceURL,
			AllowedTypes:     []string{"at+jwt", "application/at+jwt"},
		})
		if verifyErr != nil {
			return "", fmt.Errorf("%w: verify upstream access_token: %w", errUpstreamExchange, verifyErr)
		}

		return claims.Subject, nil
	}

	return "", fmt.Errorf("%w: missing upstream tokens", errUpstreamExchange)
}

type loopbackRedirectURI struct {
	host        string
	path        string
	escapedPath string
	rawQuery    string
	forceQuery  bool
}

// matchesRegisteredRedirectURI matches a candidate redirect_uri against registered URIs.
// Exact string equality is checked first for every registered URI (preserving
// compatibility with previously accepted URIs, including non-canonical ports and https://).
// Per RFC 8252 §7.3, canonical loopback http:// redirect URIs additionally allow any
// canonical port while requiring exact matches on canonical loopback host, path, escaped
// path, and query.
func matchesRegisteredRedirectURI(registered []string, candidate string) bool {
	if candidate == "" || candidate != strings.TrimSpace(candidate) {
		return false
	}

	if err := validateClientRedirectURI(candidate); err != nil {
		return false
	}

	candLoopback, candIsLoopback := parseLoopbackRedirectURI(candidate)

	for _, reg := range registered {
		if reg == "" || reg != strings.TrimSpace(reg) {
			continue
		}

		if reg == candidate {
			return true
		}

		if !candIsLoopback {
			continue
		}

		regLoopback, ok := parseLoopbackRedirectURI(reg)
		if ok && regLoopback == candLoopback {
			return true
		}
	}

	return false
}

func parseLoopbackRedirectURI(raw string) (loopbackRedirectURI, bool) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.Contains(raw, "#") {
		return loopbackRedirectURI{}, false
	}

	if err := validateClientRedirectURI(raw); err != nil {
		return loopbackRedirectURI{}, false
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return loopbackRedirectURI{}, false
	}

	host := strings.ToLower(u.Hostname())
	switch host {
	case "127.0.0.1", "::1", "localhost":
	default:
		return loopbackRedirectURI{}, false
	}

	port := u.Port()
	if port != "" && (port[0] == '0' || !isValidRedirectPort(port)) {
		return loopbackRedirectURI{}, false
	}

	return loopbackRedirectURI{
		host:        host,
		path:        u.Path,
		escapedPath: u.EscapedPath(),
		rawQuery:    u.RawQuery,
		forceQuery:  u.ForceQuery,
	}, true
}

func validateClientRedirectURI(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "#") {
		return fmt.Errorf("%w: empty or contains fragment", errInvalidRedirectURI)
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidRedirectURI, err)
	}

	if u.Fragment != "" {
		return fmt.Errorf("%w: fragments are forbidden", errInvalidRedirectURI)
	}

	if u.User != nil {
		return fmt.Errorf("%w: userinfo is forbidden", errInvalidRedirectURI)
	}

	if err := validateRedirectHost(trimmed, u); err != nil {
		return err
	}

	host := strings.ToLower(u.Hostname())

	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if host == "127.0.0.1" || host == "::1" || host == "localhost" {
			return nil
		}

		return fmt.Errorf("%w: non-loopback http redirect_uri forbidden", errInvalidRedirectURI)
	default:
		return fmt.Errorf("%w: unsupported scheme %q", errInvalidRedirectURI, u.Scheme)
	}
}

func validateRedirectHost(trimmed string, u *url.URL) error {
	_, afterScheme, hasSchemeSep := strings.Cut(trimmed, "://")
	if !hasSchemeSep {
		return fmt.Errorf("%w: missing authority", errInvalidRedirectURI)
	}

	rawAuthority := afterScheme
	if cutIdx := strings.IndexAny(rawAuthority, "/?#"); cutIdx >= 0 {
		rawAuthority = rawAuthority[:cutIdx]
	}

	if rawAuthority == "" || rawAuthority != u.Host {
		return fmt.Errorf("%w: invalid host syntax", errInvalidRedirectURI)
	}

	rawHost := u.Host
	if strings.HasPrefix(rawHost, "[") {
		closeIdx := strings.IndexByte(rawHost, ']')
		if closeIdx < 0 {
			return fmt.Errorf("%w: malformed bracketed host", errInvalidRedirectURI)
		}

		ipLiteral := rawHost[1:closeIdx]

		rest := rawHost[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !isValidRedirectPort(rest[1:]) {
				return fmt.Errorf("%w: invalid port in host", errInvalidRedirectURI)
			}
		}

		addr, err := netip.ParseAddr(ipLiteral)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return fmt.Errorf("%w: invalid IPv6 literal host", errInvalidRedirectURI)
		}

		return nil
	}

	if strings.ContainsAny(rawHost, "[]") {
		return fmt.Errorf("%w: unexpected brackets in host", errInvalidRedirectURI)
	}

	hostPart := rawHost
	if colonIdx := strings.IndexByte(rawHost, ':'); colonIdx >= 0 {
		if strings.IndexByte(rawHost[colonIdx+1:], ':') >= 0 {
			return fmt.Errorf("%w: unbracketed IPv6 host", errInvalidRedirectURI)
		}

		hostPart = rawHost[:colonIdx]
		if !isValidRedirectPort(rawHost[colonIdx+1:]) {
			return fmt.Errorf("%w: invalid port in host", errInvalidRedirectURI)
		}
	}

	if hostPart == "" {
		return fmt.Errorf("%w: missing host", errInvalidRedirectURI)
	}

	if addr, err := netip.ParseAddr(hostPart); err == nil {
		if !addr.Is4() {
			return fmt.Errorf("%w: invalid IP literal host", errInvalidRedirectURI)
		}

		return nil
	}

	if !isValidRedirectHostname(hostPart) {
		return fmt.Errorf("%w: invalid hostname %q", errInvalidRedirectURI, hostPart)
	}

	return nil
}

func isValidRedirectPort(port string) bool {
	if port == "" {
		return false
	}

	val := 0

	for i := range len(port) {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}

		val = val*10 + int(c-'0')
		if val > 65535 {
			return false
		}
	}

	return val >= 1
}

func isValidRedirectHostname(host string) bool {
	// Per RFC 3986 §3.2.2, allow a single trailing dot (FQDN form) before
	// validating DNS labels; bare "." and double trailing dots ".." remain invalid.
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}

		if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
			return false
		}

		for i := range len(label) {
			c := label[i]
			if !isASCIIAlphaNum(c) && c != '-' {
				return false
			}
		}
	}

	// Reject all-numeric final labels (malformed IPv4 or decimal IP forms).
	if isAllASCIIDigits(labels[len(labels)-1]) {
		return false
	}

	return true
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

func parseAndValidateMCPScopes(raw string, defaultEmpty bool) ([]string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		if defaultEmpty {
			return []string{scopeRead, scopeWrite}, nil
		}

		return []string{scopeRead}, nil
	}

	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))

	for _, f := range fields {
		switch f {
		case scopeRead, scopeWrite:
			if _, ok := seen[f]; !ok {
				seen[f] = struct{}{}
				out = append(out, f)
			}
		default:
			return nil, fmt.Errorf("%w: %s", ErrInvalidToken, f)
		}
	}

	return out, nil
}

func newSSRFGuardedHTTPClient(timeout time.Duration) *http.Client {
	return newGuardedHTTPClientWithDialer(timeout)
}

func newGuardedHTTPClientWithDialer(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid address %q", errCIMDFetchBlocked, addr)
			}

			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("%w: dns lookup failed: %w", errCIMDFetchBlocked, err)
			}

			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: no ip addresses for %s", errCIMDFetchBlocked, host)
			}

			var safeIP netip.Addr

			for _, ip := range ips {
				if isDisallowedIP(ip) {
					return nil, fmt.Errorf("%w: resolved ip %s is blocked", errCIMDFetchBlocked, ip)
				}

				if !safeIP.IsValid() {
					safeIP = ip
				}
			}

			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, net.JoinHostPort(safeIP.String(), port))
		},
		ResponseHeaderTimeout: timeout,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errCIMDFetchBlocked
		},
	}
}

var disallowedIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func isDisallowedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}

	unmapped := ip.Unmap()

	if unmapped.IsLoopback() ||
		unmapped.IsPrivate() ||
		unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsMulticast() ||
		unmapped.IsUnspecified() {
		return true
	}

	for _, prefix := range disallowedIPPrefixes {
		if prefix.Contains(unmapped) {
			return true
		}
	}

	return false
}

func newPKCEPair() (verifier, challenge string, err error) {
	verifier, err = randomURLToken(32)
	if err != nil {
		return "", "", err
	}

	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])

	return verifier, challenge, nil
}

func verifyPKCES256(verifier, expectedChallenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}

	sum := sha256.Sum256([]byte(verifier))
	actual := base64.RawURLEncoding.EncodeToString(sum[:])

	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedChallenge)) == 1
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func extractClientCredentials(r *http.Request) (clientID, clientSecret string) {
	if user, pass, ok := r.BasicAuth(); ok {
		return strings.TrimSpace(user), strings.TrimSpace(pass)
	}

	return strings.TrimSpace(r.Form.Get("client_id")), strings.TrimSpace(r.Form.Get("client_secret"))
}

func buildRedirectWithParams(base string, params map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}

	q := u.Query()

	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}

	u.RawQuery = q.Encode()

	return u.String()
}

func readLimitedBody(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxOAuthRequestBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	if int64(len(data)) > maxOAuthRequestBodyBytes {
		return nil, ErrInvalidToken
	}

	return data, nil
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	writeJSONResponse(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}
