package mcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultVaultRPID           = "automagik.si"
	vaultSessionCookieHTTPS    = "__Host-wk-vault"
	vaultSessionCookieLoopback = "wk-vault"
	vaultLoginCookieHTTPS      = "__Host-wk-vault-login"
	vaultLoginCookieLoopback   = "wk-vault-login"
	vaultCSRFHeader            = "X-Workit-Vault-CSRF"

	vaultMaxSessionTTL      = 5 * time.Minute
	vaultLoginStateTTL      = 5 * time.Minute
	vaultChallengeTTL       = 120 * time.Second
	vaultPermitTTL          = 60 * time.Second
	vaultMaxRAMEntries      = 4096
	vaultMaxPasskeyRespSize = 256 << 10
	vaultProofJWSJWTTyp     = "id-passkey-lookup+jwt"
	vaultProofClockSkewSec  = 30

	vaultChallengeIDBytes     = 32
	vaultChallengeBytes       = 32
	vaultMaxClientDataBytes   = 8192
	vaultMinAuthDataBytes     = 37
	vaultMaxAuthDataBytes     = 8192
	vaultMaxSignatureBytes    = 1024
	vaultMaxUserHandleBytes   = 64
	vaultMaxCOSEKeyBytes      = 4096
	vaultMinRSAModulusBits    = 2048
	vaultMaxRSAModulusBits    = 8192
	vaultMaxCBORDepth         = 8
	vaultMaxCBORItems         = 64
	vaultMaxCBORTotalItems    = 256
	vaultMaxCBORExtKeyBytes   = 256
	vaultWebAuthnFlagUP       = 0x01
	vaultWebAuthnFlagUV       = 0x04
	vaultWebAuthnFlagBE       = 0x08
	vaultWebAuthnFlagBS       = 0x10
	vaultWebAuthnFlagAT       = 0x40
	vaultWebAuthnFlagED       = 0x80
	vaultCBORMajorUint        = 0
	vaultCBORMajorNegInt      = 1
	vaultCBORMajorBytes       = 2
	vaultCBORMajorText        = 3
	vaultCBORMajorArray       = 4
	vaultCBORMajorMap         = 5
	vaultCBORMajorSimple      = 7
	vaultCOSEKtyOKP           = 1
	vaultCOSEKtyEC2           = 2
	vaultCOSEKtyRSA           = 3
	vaultCOSEAlgES256         = -7
	vaultCOSEAlgEdDSA         = -8
	vaultCOSEAlgES384         = -35
	vaultCOSEAlgES512         = -36
	vaultCOSEAlgPS256         = -37
	vaultCOSEAlgRS256         = -257
	vaultCOSECrvP256          = 1
	vaultCOSECrvP384          = 2
	vaultCOSECrvP521          = 3
	vaultCOSECrvEd25519       = 6
	vaultAuthRedirectPath     = "/vault/auth/callback"
	vaultDefaultReturnPath    = "/vault"
	vaultUnlockReturnPath     = "/unlock"
	vaultLookupPath           = "/api/id/passkeys/v1/lookup"
	vaultCounterPath          = "/api/id/passkeys/v1/counter"
	vaultHTTPScheme           = "http"
	vaultLocalhostHost        = "localhost"
	vaultRPIDMaxLen           = 253
	vaultRPIDMaxLabelLen      = 63
	jwtTypeAppAccessToken     = "application/at+jwt"
	jwtAlgEdDSA               = "EdDSA"
	errCodeVaultUnauthorized  = "unauthorized"
	errCodeVaultForbiddenOrig = "forbidden_origin"
	errCodeVaultInvalidCSRF   = "invalid_csrf"
	errCodeVaultUnavailable   = "passkey_verification_unavailable"
	errCodeVaultPasskeyMiss   = "passkey_not_found" //nolint:gosec // Error code identifier, not a credential.
	errCodeVaultAssertionBad  = "assertion_invalid"
	errCodeVaultCounterConf   = "counter_conflict"
	errCodeVaultChallengeGone = "challenge_expired"
)

var (
	errVaultHTTPSRequired      = errors.New("mcp: browser vault requires https resource url or explicit loopback http")
	errVaultAuthClosed         = errors.New("mcp: browser vault auth manager is closed")
	errVaultSessionInactive    = errors.New("mcp: browser vault session is inactive or expired")
	errVaultRAMCapacity        = errors.New("mcp: browser vault RAM capacity exceeded")
	errVaultPermitNotFound     = errors.New("mcp: browser vault action permit not found or expired")
	errVaultPermitMismatch     = errors.New("mcp: browser vault action permit binding mismatch")
	errVaultPasskeyNotFound    = errors.New("mcp: passkey not found or inactive")
	errVaultPasskeyUnavailable = errors.New("mcp: passkey verification unavailable")
	errVaultProofInvalid       = errors.New("mcp: invalid passkey lookup proof")
	errVaultCounterConflict    = errors.New("mcp: passkey counter conflict")
	errVaultCounterRegression  = errors.New("mcp: passkey counter regression")
	errVaultAssertionInvalid   = errors.New("mcp: invalid webauthn assertion")
	errVaultCOSEInvalid        = errors.New("mcp: invalid cose public key")
	errVaultCBORInvalid        = errors.New("mcp: invalid cbor encoding")
	errVaultClientAuthMissing  = errors.New("mcp: browser vault requires upstream confidential client credentials")
	errVaultRPIDInvalid        = errors.New("mcp: invalid browser vault rp_id")
	errVaultPasskeyURLInvalid  = errors.New("mcp: invalid browser vault passkey endpoint URL")
)

var vaultAllowedActions = map[string]bool{
	// true => state-changing action requiring workit:write.
	"vault_create":      true,
	"vault_add_slot":    true,
	"vault_remove_slot": true,
	"vault_recover":     true,
	"vault_reset":       true,
	"vault_connect":     true,
	"lease_approve":     true,
	// false => read-capable action permitting workit:read or workit:write.
	"vault_unlock":  false,
	"vault_execute": false,
}

type vaultLoginState struct {
	State        string
	Nonce        string
	PKCEVerifier string
	BindHash     string
	ReturnTo     string
	ExpiresAt    time.Time
}

type vaultSession struct {
	SessionID   string
	CSRFToken   string
	Tenant      TenantKey
	Subject     string
	Scopes      []string
	AccessToken string
	IsBroker    bool
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

func (s *vaultSession) wipe() {
	if s == nil {
		return
	}

	s.CSRFToken = ""
	s.AccessToken = ""
	s.Scopes = nil
}

func (s vaultSession) hasScope(scope string) bool {
	return slices.Contains(s.Scopes, scope)
}

type vaultChallenge struct {
	ChallengeID    string
	Challenge      []byte
	Tenant         TenantKey
	SessionID      string
	Origin         string
	RPID           string
	Action         string
	Epoch          int64
	Revision       int64
	ProposalDigest []byte
	CredentialID   []byte
	ExpiresAt      time.Time
}

func (c *vaultChallenge) wipe() {
	if c == nil {
		return
	}

	clear(c.Challenge)
	clear(c.ProposalDigest)
	clear(c.CredentialID)
}

type vaultPermit struct {
	PermitID       string
	Tenant         TenantKey
	SessionID      string
	CredentialID   []byte
	Action         string
	Epoch          int64
	Revision       int64
	ProposalDigest []byte
	ExpiresAt      time.Time
}

func (p *vaultPermit) wipe() {
	if p == nil {
		return
	}

	clear(p.CredentialID)
	clear(p.ProposalDigest)
}

type vaultAuthConfig struct {
	ResourceURL       string
	UpstreamIssuer    string
	UpstreamAuthURL   string
	UpstreamTokenURL  string
	UpstreamClientID  string
	UpstreamClientKey string
	PasskeyLookupURL  string
	PasskeyCounterURL string
	RPID              string
	UpstreamJWKS      *EdDSAJWKSValidator
	VaultStore        VaultStore
	HTTPClient        *http.Client
	Now               func() time.Time
}

type vaultAuthManager struct {
	resourceURL       string
	resourceOrigin    string
	isHTTPS           bool
	sessionCookieName string
	loginCookieName   string
	upstreamIssuer    string
	upstreamAuthURL   string
	upstreamTokenURL  string
	upstreamClientID  string
	upstreamClientKey string
	passkeyLookupURL  string
	passkeyCounterURL string
	rpID              string
	upstreamJWKS      *EdDSAJWKSValidator
	vaultStore        VaultStore
	httpClient        *http.Client
	nowFn             func() time.Time

	mu          sync.Mutex
	closed      bool
	sweepTimer  *time.Timer
	loginStates map[string]*vaultLoginState
	sessions    map[string]*vaultSession
	challenges  map[string]*vaultChallenge
	permits     map[string]*vaultPermit
}

func newVaultAuthManager(cfg vaultAuthConfig) (*vaultAuthManager, error) {
	resourceURL := strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/")

	isHTTPS, isLoopbackHTTP, origin, urlErr := classifyVaultResourceURL(resourceURL)
	if urlErr != nil {
		return nil, urlErr
	}

	if !isHTTPS && !isLoopbackHTTP {
		return nil, errVaultHTTPSRequired
	}

	if cfg.VaultStore == nil {
		return nil, errMissingVaultStore
	}

	rpID := cfg.RPID
	if rpID == "" {
		rpID = defaultVaultRPID
	}

	if rpErr := ValidateVaultRPID(rpID); rpErr != nil {
		return nil, rpErr
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultJWKSHTTPTime}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	sessionCookieName := vaultSessionCookieHTTPS
	loginCookieName := vaultLoginCookieHTTPS

	if !isHTTPS {
		sessionCookieName = vaultSessionCookieLoopback
		loginCookieName = vaultLoginCookieLoopback
	}

	upstreamIssuer := strings.TrimRight(strings.TrimSpace(cfg.UpstreamIssuer), "/")

	lookupURL, counterURL, passkeyURLErr := ResolveAndValidateVaultPasskeyURLs(
		upstreamIssuer,
		cfg.PasskeyLookupURL,
		cfg.PasskeyCounterURL,
	)
	if passkeyURLErr != nil {
		return nil, passkeyURLErr
	}

	return &vaultAuthManager{
		resourceURL:       resourceURL,
		resourceOrigin:    origin,
		isHTTPS:           isHTTPS,
		sessionCookieName: sessionCookieName,
		loginCookieName:   loginCookieName,
		upstreamIssuer:    upstreamIssuer,
		upstreamAuthURL:   strings.TrimSpace(cfg.UpstreamAuthURL),
		upstreamTokenURL:  strings.TrimSpace(cfg.UpstreamTokenURL),
		upstreamClientID:  strings.TrimSpace(cfg.UpstreamClientID),
		upstreamClientKey: strings.TrimSpace(cfg.UpstreamClientKey),
		passkeyLookupURL:  lookupURL,
		passkeyCounterURL: counterURL,
		rpID:              rpID,
		upstreamJWKS:      cfg.UpstreamJWKS,
		vaultStore:        cfg.VaultStore,
		httpClient:        httpClient,
		nowFn:             nowFn,
		loginStates:       make(map[string]*vaultLoginState),
		sessions:          make(map[string]*vaultSession),
		challenges:        make(map[string]*vaultChallenge),
		permits:           make(map[string]*vaultPermit),
	}, nil
}

func vaultRandom32() ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}

	return buf, nil
}

func classifyVaultResourceURL(raw string) (bool, bool, string, error) {
	if raw == "" {
		return false, false, "", errVaultHTTPSRequired
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false, false, "", errVaultHTTPSRequired
	}

	scheme := strings.ToLower(u.Scheme)
	origin := scheme + "://" + strings.ToLower(u.Host)

	switch scheme {
	case httpsScheme:
		return true, false, origin, nil
	case vaultHTTPScheme:
		if isLoopbackVaultHost(u.Hostname()) {
			return false, true, origin, nil
		}

		return false, false, "", errVaultHTTPSRequired
	default:
		return false, false, "", errVaultHTTPSRequired
	}
}

// ValidateVaultRPID validates a WebAuthn Relying Party ID domain identifier.
// An empty string is allowed to indicate the default RP ID (automagik.si).
func ValidateVaultRPID(rpID string) error {
	if rpID == "" {
		return nil
	}

	if len(rpID) > vaultRPIDMaxLen {
		return fmt.Errorf("%w: exceeds %d bytes", errVaultRPIDInvalid, vaultRPIDMaxLen)
	}

	if rpID[0] == '.' || rpID[len(rpID)-1] == '.' {
		return fmt.Errorf("%w: must not start or end with a dot", errVaultRPIDInvalid)
	}

	if net.ParseIP(rpID) != nil {
		return fmt.Errorf("%w: IP addresses are not valid RP IDs", errVaultRPIDInvalid)
	}

	labels := strings.Split(rpID, ".")
	if len(labels) == 1 && rpID != vaultLocalhostHost {
		return fmt.Errorf("%w: must be a multi-label domain or localhost", errVaultRPIDInvalid)
	}

	for _, label := range labels {
		if !isValidVaultRPIDLabel(label) {
			return fmt.Errorf("%w: invalid DNS label", errVaultRPIDInvalid)
		}
	}

	if len(labels) > 1 && isAllASCIIDigits(labels[len(labels)-1]) {
		return fmt.Errorf("%w: top-level label must not be all numeric", errVaultRPIDInvalid)
	}

	return nil
}

func isValidVaultRPIDLabel(label string) bool {
	if len(label) == 0 || len(label) > vaultRPIDMaxLabelLen {
		return false
	}

	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}

	for i := range len(label) {
		b := label[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' {
			return false
		}
	}

	return true
}

func isLoopbackVaultHost(host string) bool {
	lower := strings.ToLower(host)
	return lower == "127.0.0.1" || lower == vaultLocalhostHost || lower == "::1"
}

func parseStrictVaultHTTPURL(label, raw string) (*url.URL, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", fmt.Errorf("%w: %s is required", errVaultPasskeyURLInvalid, label)
	}

	if strings.Contains(trimmed, "?") {
		return nil, "", fmt.Errorf("%w: %s must not contain a query string", errVaultPasskeyURLInvalid, label)
	}

	if strings.Contains(trimmed, "#") {
		return nil, "", fmt.Errorf("%w: %s must not contain a fragment", errVaultPasskeyURLInvalid, label)
	}

	for i := range len(trimmed) {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f {
			return nil, "", fmt.Errorf("%w: %s must not contain whitespace or control characters", errVaultPasskeyURLInvalid, label)
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
		return nil, "", fmt.Errorf("%w: %s must be an https URL (or loopback http URL) with a non-empty host and no userinfo, query, or fragment", errVaultPasskeyURLInvalid, label)
	}

	if strings.HasSuffix(u.Host, ":") {
		return nil, "", fmt.Errorf("%w: %s must not have an empty port", errVaultPasskeyURLInvalid, label)
	}

	switch strings.ToLower(u.Scheme) {
	case httpsScheme:
		return u, trimmed, nil
	case vaultHTTPScheme:
		if isLoopbackVaultHost(u.Hostname()) {
			return u, trimmed, nil
		}

		return nil, "", fmt.Errorf("%w: %s http scheme is only allowed for loopback hosts (127.0.0.1, ::1, localhost)", errVaultPasskeyURLInvalid, label)
	default:
		return nil, "", fmt.Errorf("%w: %s scheme must be https (or loopback http)", errVaultPasskeyURLInvalid, label)
	}
}

// ValidateVaultPasskeyURL validates an explicit upstream passkey endpoint URL.
// An empty string is allowed to indicate issuer-derived defaults.
func ValidateVaultPasskeyURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	_, _, err := parseStrictVaultHTTPURL("passkey endpoint URL", raw)

	return err
}

// ResolveAndValidateVaultPasskeyURLs validates the normalized upstream issuer
// unconditionally, derives any empty passkey override from the issuer origin,
// and strictly validates both effective upstream passkey endpoints.
func ResolveAndValidateVaultPasskeyURLs(issuer, lookupOverride, counterOverride string) (string, string, error) {
	issuerRaw := strings.TrimRight(strings.TrimSpace(issuer), "/")

	u, _, err := parseStrictVaultHTTPURL("upstream issuer URL", issuerRaw)
	if err != nil {
		return "", "", err
	}

	lookupURL := strings.TrimSpace(lookupOverride)
	counterURL := strings.TrimSpace(counterOverride)

	if lookupURL == "" || counterURL == "" {
		origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		if lookupURL == "" {
			lookupURL = origin + vaultLookupPath
		}

		if counterURL == "" {
			counterURL = origin + vaultCounterPath
		}
	}

	_, validLookup, err := parseStrictVaultHTTPURL("passkey lookup URL", lookupURL)
	if err != nil {
		return "", "", err
	}

	_, validCounter, err := parseStrictVaultHTTPURL("passkey counter URL", counterURL)
	if err != nil {
		return "", "", err
	}

	return validLookup, validCounter, nil
}

func (m *vaultAuthManager) now() time.Time {
	return m.nowFn().UTC()
}

// Sweep removes and zeroizes expired browser vault login states, sessions, challenges, and permits.
func (m *vaultAuthManager) Sweep(now time.Time) {
	if m == nil {
		return
	}

	nowUTC := now.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	m.sweepLocked(nowUTC)
	m.rescheduleSweepLocked(nowUTC)
}

func (m *vaultAuthManager) sweepLocked(now time.Time) {
	for id, st := range m.loginStates {
		if !now.Before(st.ExpiresAt) {
			st.PKCEVerifier = ""
			st.BindHash = ""

			delete(m.loginStates, id)
		}
	}

	for id, sess := range m.sessions {
		if !now.Before(sess.ExpiresAt) {
			sess.wipe()
			delete(m.sessions, id)
		}
	}

	for id, ch := range m.challenges {
		if !now.Before(ch.ExpiresAt) {
			ch.wipe()
			delete(m.challenges, id)
		}
	}

	for id, p := range m.permits {
		if !now.Before(p.ExpiresAt) {
			p.wipe()
			delete(m.permits, id)
		}
	}
}

func (m *vaultAuthManager) rescheduleSweepLocked(now time.Time) {
	if m.sweepTimer != nil {
		m.sweepTimer.Stop()
		m.sweepTimer = nil
	}

	if m.closed {
		return
	}

	var earliest time.Time

	consider := func(exp time.Time) {
		if exp.IsZero() {
			return
		}

		if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
		}
	}

	for _, st := range m.loginStates {
		consider(st.ExpiresAt)
	}

	for _, sess := range m.sessions {
		consider(sess.ExpiresAt)
	}

	for _, ch := range m.challenges {
		consider(ch.ExpiresAt)
	}

	for _, p := range m.permits {
		consider(p.ExpiresAt)
	}

	if earliest.IsZero() {
		return
	}

	delay := earliest.Sub(now)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}

	m.sweepTimer = time.AfterFunc(delay, func() {
		m.Sweep(m.now())
	})
}

// Close marks the vault auth manager closed, stops idle sweep timers, and wipes all RAM state.
func (m *vaultAuthManager) Close() {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.closed = true

	if m.sweepTimer != nil {
		m.sweepTimer.Stop()
		m.sweepTimer = nil
	}

	for id, st := range m.loginStates {
		st.PKCEVerifier = ""
		st.BindHash = ""

		delete(m.loginStates, id)
	}

	for id, sess := range m.sessions {
		sess.wipe()
		delete(m.sessions, id)
	}

	for id, ch := range m.challenges {
		ch.wipe()
		delete(m.challenges, id)
	}

	for id, p := range m.permits {
		p.wipe()
		delete(m.permits, id)
	}
}

func setVaultSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "publickey-credentials-get=(self)")
}

func vaultSecureHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setVaultSecurityHeaders(w)
		next(w, r)
	}
}

func (s *Server) registerVaultRoutes() {
	if !s.cfg.EnableBrowserVault || s.vaultAuth == nil {
		return
	}

	s.mux.HandleFunc("/vault", s.handleVaultPage)
	s.mux.HandleFunc("/unlock", s.handleUnlockPage)
	s.mux.HandleFunc("/vault/auth/start", vaultSecureHeaders(s.vaultAuth.handleAuthStart))
	s.mux.HandleFunc("/vault/auth/callback", vaultSecureHeaders(s.vaultAuth.handleAuthCallback))
	s.mux.HandleFunc("/vault/auth/logout", vaultSecureHeaders(s.vaultAuth.handleAuthLogout))
	s.mux.HandleFunc("/vault/v1/session", vaultSecureHeaders(s.vaultAuth.handleSession))
	s.mux.HandleFunc("/vault/v1/challenge", vaultSecureHeaders(s.vaultAuth.handleChallenge))
	s.mux.HandleFunc("/vault/v1/verify", vaultSecureHeaders(s.vaultAuth.handleVerify))
	s.mux.HandleFunc("/vault/v1/manifest", vaultSecureHeaders(s.handleVaultManifest))
	s.mux.HandleFunc("/vault/v1/unlock", vaultSecureHeaders(s.handleVaultUnlock))
	s.mux.HandleFunc("/vault/v1/create", vaultSecureHeaders(s.handleVaultCreate))
	s.mux.HandleFunc("/vault/v1/slots/add", vaultSecureHeaders(s.handleVaultSlotAdd))
	s.mux.HandleFunc("/vault/v1/slots/", vaultSecureHeaders(s.handleVaultSlotDelete))
	s.mux.HandleFunc("/vault/v1/reset", vaultSecureHeaders(s.handleVaultReset))
	s.mux.HandleFunc("/vault/v1/grants/start", vaultSecureHeaders(s.handleVaultGrantStart))
	s.mux.HandleFunc("/vault/v1/grants/ack", vaultSecureHeaders(s.handleVaultGrantAck))
	s.mux.HandleFunc("/vault/v1/grants/", vaultSecureHeaders(s.handleVaultGrantSubpath))
	s.mux.HandleFunc("/vault/v1/execute", vaultSecureHeaders(s.handleVaultExecute))
}

func (m *vaultAuthManager) setLoginCookie(w http.ResponseWriter, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is true on HTTPS; loopback HTTP allowed for local tests only.
		Name:     m.loginCookieName,
		Value:    val,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   m.isHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

func (m *vaultAuthManager) setSessionCookie(w http.ResponseWriter, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is true on HTTPS; loopback HTTP allowed for local tests only.
		Name:     m.sessionCookieName,
		Value:    val,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   m.isHTTPS,
		SameSite: http.SameSiteStrictMode,
	})
}

func (m *vaultAuthManager) handleAuthStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "GET required")

		return
	}

	if m.upstreamClientID == "" || m.upstreamClientKey == "" {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeServerError, errVaultClientAuthMissing.Error())
		return
	}

	q := r.URL.Query()
	for key := range q {
		if key != "return_to" {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameter")
			return
		}
	}

	returnTo := vaultDefaultReturnPath
	if rawReturn := strings.TrimSpace(q.Get("return_to")); rawReturn != "" {
		if rawReturn != vaultDefaultReturnPath && rawReturn != vaultUnlockReturnPath {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid return_to path")
			return
		}

		returnTo = rawReturn
	}

	state, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate state")
		return
	}

	nonce, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate nonce")
		return
	}

	verifier, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate pkce verifier")
		return
	}

	bindToken, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate login binding")
		return
	}

	now := m.now()
	entry := &vaultLoginState{
		State:        state,
		Nonce:        nonce,
		PKCEVerifier: verifier,
		BindHash:     sha256Base64URL(bindToken),
		ReturnTo:     returnTo,
		ExpiresAt:    now.Add(vaultLoginStateTTL),
	}

	if insErr := m.insertLoginState(entry, now); insErr != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", insErr.Error())
		return
	}

	m.setLoginCookie(w, bindToken, int(vaultLoginStateTTL.Seconds()))

	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", m.upstreamClientID)
	params.Set("redirect_uri", m.resourceURL+vaultAuthRedirectPath)
	params.Set("scope", "openid profile "+scopeRead+" "+scopeWrite)
	params.Set("state", state)
	params.Set("nonce", nonce)
	params.Set("code_challenge", sha256Base64URL(verifier))
	params.Set("code_challenge_method", "S256")
	params.Set("resource", m.resourceURL)

	http.Redirect(w, r, m.upstreamAuthURL+"?"+params.Encode(), http.StatusFound)
}

func (m *vaultAuthManager) insertLoginState(entry *vaultLoginState, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return errVaultAuthClosed
	}

	m.sweepLocked(now)

	if len(m.loginStates) >= vaultMaxRAMEntries {
		return errVaultRAMCapacity
	}

	m.loginStates[entry.State] = entry
	m.rescheduleSweepLocked(now)

	return nil
}

func (m *vaultAuthManager) consumeLoginState(state string, now time.Time) (*vaultLoginState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.loginStates[state]
	if !ok {
		return nil, false
	}

	delete(m.loginStates, state)
	m.rescheduleSweepLocked(now)

	if !now.Before(st.ExpiresAt) {
		st.PKCEVerifier = ""
		st.BindHash = ""

		return nil, false
	}

	return st, true
}

func (m *vaultAuthManager) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "GET required")

		return
	}

	// Always clear the transient login-binding cookie on callback completion or error.
	m.setLoginCookie(w, "", -1)

	q := r.URL.Query()
	state := strings.TrimSpace(q.Get("state"))

	if state == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "missing state")
		return
	}

	now := m.now()

	st, ok := m.consumeLoginState(state, now)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid or expired login state")
		return
	}

	defer func() {
		st.PKCEVerifier = ""
		st.BindHash = ""
	}()

	bindCookie, cookieErr := r.Cookie(m.loginCookieName)
	if cookieErr != nil || strings.TrimSpace(bindCookie.Value) == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "missing login binding cookie")
		return
	}

	gotBindHash := sha256Base64URL(strings.TrimSpace(bindCookie.Value))
	if subtle.ConstantTimeCompare([]byte(gotBindHash), []byte(st.BindHash)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "login binding cookie mismatch")
		return
	}

	if errParam := strings.TrimSpace(q.Get("error")); errParam != "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "upstream authorization failed")
		return
	}

	issParam := q.Get("iss")
	if issParam == "" || issParam != m.upstreamIssuer {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid or missing RFC 9207 iss parameter")
		return
	}

	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "missing authorization code")
		return
	}

	claims, accessToken, exchErr := m.exchangeVaultAuthCode(r.Context(), code, st.PKCEVerifier, st.Nonce)
	if exchErr != nil {
		writeOAuthError(w, http.StatusBadGateway, errCodeServerError, exchErr.Error())
		return
	}

	now = m.now()

	maxExp := now.Add(vaultMaxSessionTTL)
	sessionExp := claims.ExpiresAt.UTC()

	if sessionExp.After(maxExp) {
		sessionExp = maxExp
	}

	if !now.Before(sessionExp) {
		writeOAuthError(w, http.StatusUnauthorized, errCodeVaultUnauthorized, "upstream access token expired")
		return
	}

	sessionID, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate session")
		return
	}

	csrfToken, err := randomURLToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate csrf token")
		return
	}

	sess := &vaultSession{
		SessionID:   sessionID,
		CSRFToken:   csrfToken,
		Tenant:      claims.TenantKey().normalized(),
		Subject:     strings.TrimSpace(claims.Subject),
		Scopes:      cloneStringSlice(claims.Scopes),
		AccessToken: accessToken,
		IsBroker:    false,
		CreatedAt:   now,
		ExpiresAt:   sessionExp,
	}

	if insErr := m.insertSession(sess, now); insErr != nil {
		sess.wipe()
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", insErr.Error())

		return
	}

	maxAge := max(1, int(sessionExp.Sub(now).Seconds()))
	m.setSessionCookie(w, sessionID, maxAge)
	http.Redirect(w, r, st.ReturnTo, http.StatusFound)
}

func (m *vaultAuthManager) insertSession(sess *vaultSession, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return errVaultAuthClosed
	}

	m.sweepLocked(now)

	if len(m.sessions) >= vaultMaxRAMEntries {
		return errVaultRAMCapacity
	}

	m.sessions[sess.SessionID] = sess
	m.rescheduleSweepLocked(now)

	return nil
}

func (m *vaultAuthManager) exchangeVaultAuthCode(
	ctx context.Context,
	code string,
	verifier string,
	expectedNonce string,
) (TokenClaims, string, error) {
	if m.upstreamClientID == "" || m.upstreamClientKey == "" {
		return TokenClaims{}, "", errVaultClientAuthMissing
	}

	if m.upstreamJWKS == nil {
		return TokenClaims{}, "", fmt.Errorf("%w: upstream jwks validator unavailable", errUpstreamExchange)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", m.resourceURL+vaultAuthRedirectPath)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.upstreamTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: %w", errUpstreamExchange, err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(m.upstreamClientID, m.upstreamClientKey)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: %w", errUpstreamExchange, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: %w", errUpstreamExchange, err)
	}

	if resp.StatusCode != http.StatusOK {
		return TokenClaims{}, "", fmt.Errorf("%w: status %d", errUpstreamExchange, resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}

	if unmarshalErr := json.Unmarshal(body, &tokenResp); unmarshalErr != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: decode token response: %w", errUpstreamExchange, unmarshalErr)
	}

	// Immediately discard any upstream refresh token; browser vault sessions never persist or renew tokens.
	tokenResp.RefreshToken = ""

	accessToken := strings.TrimSpace(tokenResp.AccessToken)
	if accessToken == "" {
		return TokenClaims{}, "", fmt.Errorf("%w: missing upstream access_token", errUpstreamExchange)
	}

	accessClaims, err := m.upstreamJWKS.Verify(ctx, accessToken, VerifyOptions{
		ExpectedIssuer:   m.upstreamIssuer,
		ExpectedAudience: m.resourceURL,
		AllowedTypes:     []string{jwtTypeAccessToken, jwtTypeAppAccessToken},
		Now:              m.now,
	})
	if err != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: verify direct access_token: %w", errUpstreamExchange, err)
	}

	rawAccessIss, okAccessIss := rawStringClaim(accessClaims.RawClaims, "iss")
	rawAccessSub, okAccessSub := rawStringClaim(accessClaims.RawClaims, "sub")

	if accessClaims.IsBrokerIssued() ||
		!okAccessIss || rawAccessIss != m.upstreamIssuer ||
		!okAccessSub || rawAccessSub == "" || rawAccessSub != strings.TrimSpace(rawAccessSub) ||
		!rawAudienceMatchesExact(accessClaims.RawClaims["aud"], m.resourceURL) ||
		accessClaims.TenantKey().Validate() != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: direct human identity required", errUpstreamExchange)
	}

	if !m.now().Before(accessClaims.ExpiresAt.UTC()) {
		return TokenClaims{}, "", fmt.Errorf("%w: upstream access_token expired", errUpstreamExchange)
	}

	idTok := strings.TrimSpace(tokenResp.IDToken)
	if idTok == "" {
		return TokenClaims{}, "", fmt.Errorf("%w: missing upstream id_token", errUpstreamExchange)
	}

	idClaims, idErr := m.upstreamJWKS.Verify(ctx, idTok, VerifyOptions{
		ExpectedIssuer:   m.upstreamIssuer,
		ExpectedAudience: m.upstreamClientID,
		AllowedTypes:     []string{"JWT", ""},
		Now:              m.now,
	})
	if idErr != nil {
		return TokenClaims{}, "", fmt.Errorf("%w: verify id_token: %w", errUpstreamExchange, idErr)
	}

	rawIDIss, okIDIss := rawStringClaim(idClaims.RawClaims, "iss")
	if !okIDIss || rawIDIss != m.upstreamIssuer {
		return TokenClaims{}, "", fmt.Errorf("%w: id_token issuer mismatch", errUpstreamExchange)
	}

	if !rawAudienceMatchesExact(idClaims.RawClaims["aud"], m.upstreamClientID) {
		return TokenClaims{}, "", fmt.Errorf("%w: id_token audience mismatch", errUpstreamExchange)
	}

	rawIDSub, okIDSub := rawStringClaim(idClaims.RawClaims, "sub")
	if !okIDSub || rawIDSub == "" || rawIDSub != strings.TrimSpace(rawIDSub) || rawIDSub != rawAccessSub {
		return TokenClaims{}, "", fmt.Errorf("%w: id_token subject mismatch", errUpstreamExchange)
	}

	gotNonce, okNonce := rawStringClaim(idClaims.RawClaims, "nonce")
	if expectedNonce == "" || !okNonce || subtle.ConstantTimeCompare([]byte(gotNonce), []byte(expectedNonce)) != 1 {
		return TokenClaims{}, "", fmt.Errorf("%w: id_token nonce mismatch", errUpstreamExchange)
	}

	// Refresh clock AFTER signature/JWKS verification before enforcing strict exclusive exp checks on both tokens.
	now := m.now()
	if !now.Before(accessClaims.ExpiresAt.UTC()) {
		return TokenClaims{}, "", fmt.Errorf("%w: upstream access_token expired", errUpstreamExchange)
	}

	if !now.Before(idClaims.ExpiresAt.UTC()) {
		return TokenClaims{}, "", fmt.Errorf("%w: id_token expired", errUpstreamExchange)
	}

	return accessClaims, accessToken, nil
}

func rawAudienceMatchesExact(rawAud any, expected string) bool {
	if expected == "" {
		return false
	}

	switch v := rawAud.(type) {
	case string:
		return v == expected
	case []any:
		if len(v) == 0 {
			return false
		}

		matched := false

		for _, item := range v {
			s, ok := item.(string)
			if !ok || s == "" {
				return false
			}

			if s == expected {
				matched = true
			}
		}

		return matched
	default:
		return false
	}
}

func (m *vaultAuthManager) loadActiveSession(r *http.Request) (vaultSession, bool) {
	cookie, err := r.Cookie(m.sessionCookieName)
	if err != nil {
		return vaultSession{}, false
	}

	sessionID := strings.TrimSpace(cookie.Value)
	if sessionID == "" {
		return vaultSession{}, false
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()

	if m.closed {
		return vaultSession{}, false
	}

	sess, ok := m.sessions[sessionID]
	if !ok {
		return vaultSession{}, false
	}

	if !now.Before(sess.ExpiresAt) {
		sess.wipe()
		delete(m.sessions, sessionID)
		m.rescheduleSweepLocked(now)

		return vaultSession{}, false
	}

	cp := *sess
	cp.Scopes = cloneStringSlice(sess.Scopes)

	return cp, true
}

func (m *vaultAuthManager) deleteSessionByID(sessionID string) {
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()

	if sess, ok := m.sessions[sessionID]; ok {
		sess.wipe()
		delete(m.sessions, sessionID)
	}

	for id, ch := range m.challenges {
		if ch.SessionID == sessionID {
			ch.wipe()
			delete(m.challenges, id)
		}
	}

	for id, p := range m.permits {
		if p.SessionID == sessionID {
			p.wipe()
			delete(m.permits, id)
		}
	}

	m.rescheduleSweepLocked(now)
}

func (m *vaultAuthManager) validateExactMutationOrigin(w http.ResponseWriter, r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultForbiddenOrig, "exact same-origin Origin header required")
		return false
	}

	norm := normalizeOrigin(origins[0])
	if norm == "" || norm != m.resourceOrigin {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultForbiddenOrig, "forbidden origin")
		return false
	}

	return true
}

func (m *vaultAuthManager) authenticateVaultMutation(w http.ResponseWriter, r *http.Request) (vaultSession, bool) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return vaultSession{}, false
	}

	if !m.validateExactMutationOrigin(w, r) {
		return vaultSession{}, false
	}

	// Reject any Authorization bearer/broker header on browser vault routes.
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeOAuthError(w, http.StatusForbidden, errCodeDirectTokenRequired, "browser vault requires direct browser session cookie, not bearer/broker token")
		return vaultSession{}, false
	}

	sess, ok := m.loadActiveSession(r)
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, errCodeVaultUnauthorized, "active browser vault session required")
		return vaultSession{}, false
	}

	if sess.IsBroker || sess.Tenant.Issuer != m.upstreamIssuer || sess.Subject == "" {
		writeOAuthError(w, http.StatusForbidden, errCodeDirectTokenRequired, "direct human identity required")
		return vaultSession{}, false
	}

	csrf := strings.TrimSpace(r.Header.Get(vaultCSRFHeader))
	if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(sess.CSRFToken)) != 1 {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultInvalidCSRF, "valid X-Workit-Vault-CSRF header required")
		return vaultSession{}, false
	}

	return sess, true
}

func (m *vaultAuthManager) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	sess, ok := m.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	m.deleteSessionByID(sess.SessionID)
	m.setSessionCookie(w, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

type vaultSessionHTTPResponse struct {
	Authenticated bool      `json:"authenticated"`
	Subject       string    `json:"subject"`
	Scopes        []string  `json:"scopes"`
	CSRFToken     string    `json:"csrf_token"`
	RPID          string    `json:"rp_id"`
	ExpiresAt     time.Time `json:"expires_at"`
	HasVault      bool      `json:"has_vault"`
	VaultID       string    `json:"vault_id,omitempty"`
	VaultEpoch    int64     `json:"vault_epoch,omitempty"`
	VaultRevision int64     `json:"vault_revision,omitempty"`
}

func (m *vaultAuthManager) authenticateVaultRead(w http.ResponseWriter, r *http.Request) (vaultSession, bool) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return vaultSession{}, false
	}

	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeOAuthError(w, http.StatusForbidden, errCodeDirectTokenRequired, "browser vault requires direct browser session cookie")
		return vaultSession{}, false
	}

	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) != 1 || normalizeOrigin(origins[0]) != m.resourceOrigin {
			writeOAuthError(w, http.StatusForbidden, errCodeVaultForbiddenOrig, "forbidden origin")
			return vaultSession{}, false
		}
	}

	if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite != "" {
		if fetchSite != "same-origin" && fetchSite != "none" {
			writeOAuthError(w, http.StatusForbidden, errCodeVaultForbiddenOrig, "cross-origin session fetch forbidden")
			return vaultSession{}, false
		}
	}

	sess, ok := m.loadActiveSession(r)
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, errCodeVaultUnauthorized, "unauthenticated")
		return vaultSession{}, false
	}

	if sess.IsBroker || sess.Tenant.Issuer != m.upstreamIssuer || sess.Subject == "" {
		writeOAuthError(w, http.StatusForbidden, errCodeDirectTokenRequired, "direct human identity required")
		return vaultSession{}, false
	}

	return sess, true
}

func (m *vaultAuthManager) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "GET required")

		return
	}

	sess, ok := m.authenticateVaultRead(w, r)
	if !ok {
		return
	}

	resp := vaultSessionHTTPResponse{
		Authenticated: true,
		Subject:       sess.Subject,
		Scopes:        sess.Scopes,
		CSRFToken:     sess.CSRFToken,
		RPID:          m.rpID,
		ExpiresAt:     sess.ExpiresAt,
	}

	vaultRec, err := m.vaultStore.GetVaultByOwner(r.Context(), sess.Tenant)
	if err == nil {
		resp.HasVault = true
		resp.VaultID = encodeCanonicalBase64URL(vaultRec.VaultID)
		resp.VaultEpoch = vaultRec.Epoch
		resp.VaultRevision = vaultRec.Revision
	} else if !errors.Is(err, errVaultNotFound) {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to inspect vault metadata")
		return
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

type vaultChallengeHTTPRequest struct {
	Action         string `json:"action"`
	Epoch          int64  `json:"epoch,omitempty"`
	Revision       int64  `json:"revision,omitempty"`
	ProposalDigest string `json:"proposal_digest,omitempty"`
	CredentialID   string `json:"credential_id,omitempty"`
}

type vaultChallengeHTTPResponse struct {
	ChallengeID      string    `json:"challenge_id"`
	Challenge        string    `json:"challenge"`
	RPID             string    `json:"rp_id"`
	Action           string    `json:"action"`
	UserVerification string    `json:"user_verification"`
	ExpiresAt        time.Time `json:"expires_at"`
}

func vaultActionAuthorized(sess vaultSession, action string) (bool, bool) {
	requiresWrite, known := vaultAllowedActions[action]
	if !known {
		return false, false
	}

	if requiresWrite {
		return true, sess.hasScope(scopeWrite)
	}

	return true, sess.hasScope(scopeRead) || sess.hasScope(scopeWrite)
}

func (m *vaultAuthManager) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	sess, ok := m.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	var req vaultChallengeHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	action := strings.TrimSpace(req.Action)

	known, allowed := vaultActionAuthorized(sess, action)
	if !known {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unsupported vault action")
		return
	}

	if !allowed {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required for state-changing vault action")
		return
	}

	if req.Epoch < 0 || req.Revision < 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "epoch and revision must be non-negative")
		return
	}

	var proposalDigest []byte

	if req.ProposalDigest != "" {
		var err error

		proposalDigest, err = decodeCanonicalBase64URL(req.ProposalDigest, grantHashLen)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "proposal_digest must be canonical 32-byte base64url")
			return
		}
	}

	var credentialID []byte

	if req.CredentialID != "" {
		var err error

		credentialID, err = decodeCanonicalBase64URLRange(req.CredentialID, 1, vaultMaxSlotIDLen)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "credential_id must be canonical base64url")
			return
		}
	}

	challengeIDBytes, err := vaultRandom32()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate challenge id")
		return
	}

	challengeBytes, err := vaultRandom32()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate challenge")
		return
	}

	challengeID := encodeCanonicalBase64URL(challengeIDBytes)
	// Base64url-encode the challenge BEFORE publishing ch under m.mu so concurrent
	// logout/expiry/Close zeroization never races with response encoding.
	challengeB64 := encodeCanonicalBase64URL(challengeBytes)
	ch := &vaultChallenge{
		ChallengeID:    challengeID,
		Challenge:      challengeBytes,
		Tenant:         sess.Tenant,
		SessionID:      sess.SessionID,
		Origin:         m.resourceOrigin,
		RPID:           m.rpID,
		Action:         action,
		Epoch:          req.Epoch,
		Revision:       req.Revision,
		ProposalDigest: proposalDigest,
		CredentialID:   credentialID,
	}

	expiresAt, insErr := m.insertChallenge(ch, sess)
	if insErr != nil {
		ch.wipe()

		if errors.Is(insErr, errVaultSessionInactive) || errors.Is(insErr, errVaultAuthClosed) {
			writeOAuthError(w, http.StatusUnauthorized, errCodeVaultUnauthorized, "active browser vault session required")
			return
		}

		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", insErr.Error())

		return
	}

	writeJSONResponse(w, http.StatusOK, vaultChallengeHTTPResponse{
		ChallengeID:      challengeID,
		Challenge:        challengeB64,
		RPID:             m.rpID,
		Action:           action,
		UserVerification: "required",
		ExpiresAt:        expiresAt,
	})
}

func (m *vaultAuthManager) boundedLiveSessionDeadlineLocked(
	sess vaultSession,
	now time.Time,
	ttl time.Duration,
) (time.Time, error) {
	if m.closed {
		return time.Time{}, errVaultAuthClosed
	}

	m.sweepLocked(now)

	liveSess, ok := m.sessions[sess.SessionID]
	if !ok || liveSess.Tenant != sess.Tenant || liveSess.Subject != sess.Subject || !now.Before(liveSess.ExpiresAt) {
		return time.Time{}, errVaultSessionInactive
	}

	expiresAt := now.Add(ttl)
	if expiresAt.After(liveSess.ExpiresAt) {
		expiresAt = liveSess.ExpiresAt
	}

	if !now.Before(expiresAt) {
		return time.Time{}, errVaultSessionInactive
	}

	return expiresAt, nil
}

func (m *vaultAuthManager) insertChallenge(ch *vaultChallenge, sess vaultSession) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()

	expiresAt, err := m.boundedLiveSessionDeadlineLocked(sess, now, vaultChallengeTTL)
	if err != nil {
		return time.Time{}, err
	}

	if len(m.challenges) >= vaultMaxRAMEntries {
		return time.Time{}, errVaultRAMCapacity
	}

	ch.ExpiresAt = expiresAt
	m.challenges[ch.ChallengeID] = ch
	m.rescheduleSweepLocked(now)

	return expiresAt, nil
}

func (m *vaultAuthManager) consumeChallenge(challengeID string, sess vaultSession) (*vaultChallenge, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()

	if m.closed {
		return nil, false
	}

	ch, ok := m.challenges[challengeID]
	if !ok {
		return nil, false
	}

	if ch.Tenant != sess.Tenant || ch.SessionID != sess.SessionID {
		return nil, false
	}

	// Atomically remove the challenge before any external I/O so it can NEVER be reused.
	delete(m.challenges, challengeID)
	m.rescheduleSweepLocked(now)

	if !now.Before(ch.ExpiresAt) {
		ch.wipe()
		return nil, false
	}

	return ch, true
}

type vaultVerifyHTTPRequest struct {
	ChallengeID       string  `json:"challenge_id"`
	RawID             string  `json:"raw_id"`
	ClientDataJSON    string  `json:"client_data_json"`
	AuthenticatorData string  `json:"authenticator_data"`
	Signature         string  `json:"signature"`
	UserHandle        *string `json:"user_handle,omitempty"`
}

type vaultVerifyHTTPResponse struct {
	PermitID  string    `json:"permit_id"`
	Action    string    `json:"action"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (m *vaultAuthManager) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	sess, ok := m.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	// Strictly rejects any unknown fields including prf, extensions, clientExtensionResults, or toJSON.
	var req vaultVerifyHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.ChallengeID, vaultChallengeIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "challenge_id must be canonical 32-byte base64url")
		return
	}

	rawIDBytes, err := decodeCanonicalBase64URLRange(req.RawID, 1, vaultMaxSlotIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "raw_id must be canonical base64url")
		return
	}

	clientDataBytes, err := decodeCanonicalBase64URLRange(req.ClientDataJSON, 1, vaultMaxClientDataBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "client_data_json must be canonical base64url")
		return
	}

	authDataBytes, err := decodeCanonicalBase64URLRange(req.AuthenticatorData, vaultMinAuthDataBytes, vaultMaxAuthDataBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "authenticator_data must be canonical base64url")
		return
	}

	sigBytes, err := decodeCanonicalBase64URLRange(req.Signature, 1, vaultMaxSignatureBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "signature must be canonical base64url")
		return
	}

	var userHandleBytes []byte

	if req.UserHandle != nil && *req.UserHandle != "" {
		userHandleBytes, err = decodeCanonicalBase64URLRange(*req.UserHandle, 1, vaultMaxUserHandleBytes)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "user_handle must be canonical base64url")
			return
		}
	}

	// Consume the challenge atomically BEFORE any external Plane A I/O.
	ch, found := m.consumeChallenge(req.ChallengeID, sess)
	if !found {
		writeOAuthError(w, http.StatusGone, errCodeVaultChallengeGone, "challenge missing, already used, or expired")
		return
	}
	defer ch.wipe()

	if _, allowed := vaultActionAuthorized(sess, ch.Action); !allowed {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "insufficient scope for vault action")
		return
	}

	if len(ch.CredentialID) > 0 && !bytes.Equal(ch.CredentialID, rawIDBytes) {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultAssertionBad, "credential does not match challenge binding")
		return
	}

	lookupCred, expectedUserHandle, lookupErr := m.lookupVerifiedPasskey(r.Context(), sess.Subject, req.RawID, ch.RPID)
	if lookupErr != nil {
		writeVaultVerifyError(w, lookupErr)
		return
	}

	// Per locked Plane A/B contract: enforce exact userHandle byte equality ONLY when Plane A provides a non-null handle.
	if expectedUserHandle != nil {
		if len(userHandleBytes) == 0 || subtle.ConstantTimeCompare(expectedUserHandle, userHandleBytes) != 1 {
			writeOAuthError(w, http.StatusForbidden, errCodeVaultAssertionBad, "user_handle mismatch")
			return
		}
	}

	coseKeyBytes, err := base64.StdEncoding.Strict().DecodeString(lookupCred.PublicKeyCoseB64)
	if err != nil || len(coseKeyBytes) == 0 || len(coseKeyBytes) > vaultMaxCOSEKeyBytes {
		writeOAuthError(w, http.StatusBadGateway, errCodeVaultUnavailable, "invalid passkey COSE encoding")
		return
	}

	signCount, err := verifyWebAuthnAssertion(
		coseKeyBytes,
		ch.Challenge,
		ch.Origin,
		ch.RPID,
		lookupCred.DeviceType,
		lookupCred.BackedUp,
		clientDataBytes,
		authDataBytes,
		sigBytes,
	)
	if err != nil {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultAssertionBad, "webauthn assertion verification failed")
		return
	}

	if lookupCred.Counter < 0 || lookupCred.Counter > math.MaxUint32 {
		writeOAuthError(w, http.StatusBadGateway, errCodeVaultUnavailable, "invalid stored passkey counter")
		return
	}

	storedCounter := uint32(lookupCred.Counter)
	if signCount > 0 || storedCounter > 0 {
		if signCount <= storedCounter {
			writeVaultVerifyError(w, errVaultCounterRegression)
			return
		}

		if counterErr := m.updatePasskeyCounter(r.Context(), sess.Subject, req.RawID, storedCounter, signCount); counterErr != nil {
			writeVaultVerifyError(w, counterErr)
			return
		}
	}

	permitIDBytes, err := vaultRandom32()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "failed to allocate permit")
		return
	}

	permitID := encodeCanonicalBase64URL(permitIDBytes)
	actionName := ch.Action
	permit := &vaultPermit{
		PermitID:       permitID,
		Tenant:         ch.Tenant,
		SessionID:      ch.SessionID,
		CredentialID:   cloneBytes(rawIDBytes),
		Action:         actionName,
		Epoch:          ch.Epoch,
		Revision:       ch.Revision,
		ProposalDigest: cloneBytes(ch.ProposalDigest),
	}

	permitExp, insErr := m.insertPermit(permit, sess)
	if insErr != nil {
		permit.wipe()

		if errors.Is(insErr, errVaultSessionInactive) || errors.Is(insErr, errVaultAuthClosed) {
			writeOAuthError(w, http.StatusUnauthorized, errCodeVaultUnauthorized, "session inactive or expired during verification")
			return
		}

		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", insErr.Error())

		return
	}

	writeJSONResponse(w, http.StatusOK, vaultVerifyHTTPResponse{
		PermitID:  permitID,
		Action:    actionName,
		ExpiresAt: permitExp,
	})
}

func (m *vaultAuthManager) insertPermit(p *vaultPermit, sess vaultSession) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()

	permitExp, err := m.boundedLiveSessionDeadlineLocked(sess, now, vaultPermitTTL)
	if err != nil {
		return time.Time{}, err
	}

	if len(m.permits) >= vaultMaxRAMEntries {
		return time.Time{}, errVaultRAMCapacity
	}

	p.ExpiresAt = permitExp
	m.permits[p.PermitID] = p
	m.rescheduleSweepLocked(now)

	return permitExp, nil
}

// consumePermit atomically consumes a single-use action-bound verification permit for Phase 2B-6 handlers.
func (m *vaultAuthManager) consumePermit(
	tenant TenantKey,
	sessionID string,
	permitID string,
	action string,
	epoch int64,
	revision int64,
	proposalDigest []byte,
) ([]byte, error) {
	normTenant := tenant.normalized()

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()

	if m.closed {
		return nil, errVaultAuthClosed
	}

	p, ok := m.permits[permitID]
	if !ok {
		return nil, errVaultPermitNotFound
	}

	if p.Tenant != normTenant || p.SessionID != sessionID {
		return nil, errVaultPermitNotFound
	}

	delete(m.permits, permitID)
	m.rescheduleSweepLocked(now)

	defer p.wipe()

	if !now.Before(p.ExpiresAt) {
		return nil, errVaultPermitNotFound
	}

	if p.Action != action || p.Epoch != epoch || p.Revision != revision || !bytes.Equal(p.ProposalDigest, proposalDigest) {
		return nil, errVaultPermitMismatch
	}

	return cloneBytes(p.CredentialID), nil
}

func writeVaultVerifyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errVaultPasskeyNotFound):
		writeOAuthError(w, http.StatusForbidden, errCodeVaultPasskeyMiss, "passkey not found or inactive")
	case errors.Is(err, errVaultCounterConflict):
		writeOAuthError(w, http.StatusConflict, errCodeVaultCounterConf, "passkey counter conflict")
	case errors.Is(err, errVaultCounterRegression):
		writeOAuthError(w, http.StatusForbidden, errCodeVaultCounterConf, "passkey counter regression detected")
	case errors.Is(err, errVaultProofInvalid), errors.Is(err, errVaultAssertionInvalid), errors.Is(err, errVaultCOSEInvalid):
		writeOAuthError(w, http.StatusForbidden, errCodeVaultAssertionBad, "passkey verification failed")
	default:
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultUnavailable, "passkey verification temporarily unavailable")
	}
}

// Plane A ID-2(b) wire contract types (camelCase per locked cross-repo contract).
type idPasskeyLookupRequest struct {
	Sub          string `json:"sub"`
	CredentialID string `json:"credentialId,omitempty"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Audience     string `json:"audience"`
	Nonce        string `json:"nonce"`
}

type idPasskeyCredential struct {
	CredentialID     string   `json:"credentialId"`         //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Active           bool     `json:"active"`               //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	PublicKeyCoseB64 string   `json:"publicKeyCoseB64"`     //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Counter          int64    `json:"counter"`              //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	DeviceType       string   `json:"deviceType,omitempty"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	BackedUp         bool     `json:"backedUp"`             //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Transports       []string `json:"transports,omitempty"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	PRFEnabled       *bool    `json:"prfEnabled"`           //nolint:tagliatelle // Plane A ID-2(b) wire contract.
}

type idPasskeyLookupResponse struct {
	Iss              string                `json:"iss"`
	Aud              string                `json:"aud"`
	Sub              string                `json:"sub"`
	RPID             string                `json:"rpId"`             //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	UserHandleB64URL *string               `json:"userHandleB64Url"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Nonce            string                `json:"nonce"`
	IssuedAt         int64                 `json:"issuedAt"`    //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	ExpiresAt        int64                 `json:"expiresAt"`   //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Credentials      []idPasskeyCredential `json:"credentials"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	ProofJWS         string                `json:"proofJws"`    //nolint:tagliatelle // Plane A ID-2(b) wire contract.
}

type idPasskeyProofPayload struct {
	Iss              string                `json:"iss"`
	Aud              string                `json:"aud"`
	Sub              string                `json:"sub"`
	RPID             string                `json:"rpId"`             //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	UserHandleB64URL *string               `json:"userHandleB64Url"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	Nonce            string                `json:"nonce"`
	IAT              int64                 `json:"iat"`
	EXP              int64                 `json:"exp"`
	Credentials      []idPasskeyCredential `json:"credentials"`
}

type idPasskeyCounterRequest struct {
	Sub             string `json:"sub"`
	CredentialID    string `json:"credentialId"`    //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	ExpectedCounter uint32 `json:"expectedCounter"` //nolint:tagliatelle // Plane A ID-2(b) wire contract.
	NewCounter      uint32 `json:"newCounter"`      //nolint:tagliatelle // Plane A ID-2(b) wire contract.
}

type idPasskeyCounterResponse struct {
	Counter uint32 `json:"counter"`
}

func (m *vaultAuthManager) lookupVerifiedPasskey(
	ctx context.Context,
	subject string,
	credentialID string,
	expectedRPID string,
) (idPasskeyCredential, []byte, error) {
	proof, err := m.fetchVerifiedPasskeyLookup(ctx, subject, credentialID, expectedRPID)
	if err != nil {
		return idPasskeyCredential{}, nil, err
	}

	var (
		matched      idPasskeyCredential
		matchedCount int
	)

	for _, cred := range proof.Credentials {
		if cred.CredentialID == credentialID {
			matched = cred
			matchedCount++
		}
	}

	if matchedCount != 1 || !matched.Active {
		return idPasskeyCredential{}, nil, errVaultPasskeyNotFound
	}

	var expectedUserHandle []byte

	if proof.UserHandleB64URL != nil {
		decodedHandle, handleErr := decodeCanonicalBase64URLRange(*proof.UserHandleB64URL, 1, vaultMaxUserHandleBytes)
		if handleErr != nil {
			return idPasskeyCredential{}, nil, fmt.Errorf("%w: invalid userHandleB64Url: %w", errVaultProofInvalid, handleErr)
		}

		expectedUserHandle = decodedHandle
	}

	return matched, expectedUserHandle, nil
}

func (m *vaultAuthManager) lookupActivePasskeys(
	ctx context.Context,
	subject string,
	expectedRPID string,
) ([]idPasskeyCredential, error) {
	proof, err := m.fetchVerifiedPasskeyLookup(ctx, subject, "", expectedRPID)
	if err != nil {
		return nil, err
	}

	active := make([]idPasskeyCredential, 0, len(proof.Credentials))
	for _, cred := range proof.Credentials {
		if cred.Active && strings.TrimSpace(cred.CredentialID) != "" {
			active = append(active, cred)
		}
	}

	return active, nil
}

func (m *vaultAuthManager) fetchVerifiedPasskeyLookup(
	ctx context.Context,
	subject string,
	credentialID string,
	expectedRPID string,
) (idPasskeyProofPayload, error) {
	if m.upstreamClientID == "" || m.upstreamClientKey == "" || m.passkeyLookupURL == "" || m.upstreamJWKS == nil {
		return idPasskeyProofPayload{}, errVaultPasskeyUnavailable
	}

	nonceBytes, err := vaultRandom32()
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: allocate lookup nonce: %w", errVaultPasskeyUnavailable, err)
	}

	sentNonce := encodeCanonicalBase64URL(nonceBytes)

	payloadBytes, err := json.Marshal(idPasskeyLookupRequest{
		Sub:          subject,
		CredentialID: credentialID,
		Audience:     m.resourceURL,
		Nonce:        sentNonce,
	})
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: marshal lookup request: %w", errVaultPasskeyUnavailable, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.passkeyLookupURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: build lookup request: %w", errVaultPasskeyUnavailable, err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.SetBasicAuth(m.upstreamClientID, m.upstreamClientKey)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: lookup transport error: %w", errVaultPasskeyUnavailable, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxPasskeyRespSize+1))
	if err != nil || len(body) > vaultMaxPasskeyRespSize {
		return idPasskeyProofPayload{}, errVaultPasskeyUnavailable
	}

	if resp.StatusCode == http.StatusNotFound {
		return idPasskeyProofPayload{}, errVaultPasskeyNotFound
	}

	if resp.StatusCode != http.StatusOK {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: lookup status %d", errVaultPasskeyUnavailable, resp.StatusCode)
	}

	var outer idPasskeyLookupResponse
	if decErr := decodeStrictJSONBytes(body, &outer); decErr != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: decode lookup envelope: %w", errVaultProofInvalid, decErr)
	}

	proof, err := m.verifyPasskeyLookupProofJWS(ctx, outer.ProofJWS, subject, expectedRPID, sentNonce)
	if err != nil {
		return idPasskeyProofPayload{}, err
	}

	if !equalPasskeyEnvelopeAndProof(outer, proof) {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: outer envelope disagrees with verified proofJws", errVaultProofInvalid)
	}

	return proof, nil
}

func (m *vaultAuthManager) verifyPasskeyLookupProofJWS(
	ctx context.Context,
	compact string,
	expectedSub string,
	expectedRPID string,
	expectedNonce string,
) (idPasskeyProofPayload, error) {
	trimmed := strings.TrimSpace(compact)
	if trimmed == "" || len(trimmed) > vaultMaxPasskeyRespSize {
		return idPasskeyProofPayload{}, errVaultProofInvalid
	}

	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 {
		return idPasskeyProofPayload{}, errVaultProofInvalid
	}

	headerBytes, err := decodeCanonicalBase64URLRange(parts[0], 2, 4096)
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid jws header encoding: %w", errVaultProofInvalid, err)
	}

	var hdr jwtHeader
	if decErr := decodeStrictJSONBytes(headerBytes, &hdr); decErr != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid jws header json: %w", errVaultProofInvalid, decErr)
	}

	if hdr.Typ != vaultProofJWSJWTTyp || hdr.Alg != jwtAlgEdDSA || strings.TrimSpace(hdr.Kid) == "" {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid proofJws typ/alg/kid", errVaultProofInvalid)
	}

	sigBytes, err := decodeCanonicalBase64URL(parts[2], ed25519.SignatureSize)
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid jws signature encoding: %w", errVaultProofInvalid, err)
	}

	pubKey, err := m.upstreamJWKS.resolveKey(ctx, hdr.Kid)
	if err != nil {
		if errors.Is(err, errJWKSFetchFailed) {
			return idPasskeyProofPayload{}, fmt.Errorf("%w: %w", errVaultPasskeyUnavailable, err)
		}

		return idPasskeyProofPayload{}, fmt.Errorf("%w: %w", errVaultProofInvalid, err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pubKey, signingInput, sigBytes) {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid proofJws signature", errVaultProofInvalid)
	}

	payloadBytes, err := decodeCanonicalBase64URLRange(parts[1], 2, vaultMaxPasskeyRespSize)
	if err != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid proofJws payload encoding: %w", errVaultProofInvalid, err)
	}

	var proof idPasskeyProofPayload
	if decErr := decodeStrictJSONBytes(payloadBytes, &proof); decErr != nil {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: invalid proofJws payload json: %w", errVaultProofInvalid, decErr)
	}

	now := m.now()
	iatTime := time.Unix(proof.IAT, 0).UTC()
	expTime := time.Unix(proof.EXP, 0).UTC()

	if proof.Iss != m.upstreamIssuer ||
		proof.Aud != m.resourceURL ||
		proof.Sub != expectedSub ||
		proof.RPID != expectedRPID ||
		subtle.ConstantTimeCompare([]byte(proof.Nonce), []byte(expectedNonce)) != 1 ||
		proof.IAT <= 0 ||
		proof.EXP <= 0 ||
		proof.EXP <= proof.IAT ||
		iatTime.After(now.Add(vaultProofClockSkewSec*time.Second)) ||
		!now.Before(expTime) {
		return idPasskeyProofPayload{}, fmt.Errorf("%w: proofJws claims verification failed", errVaultProofInvalid)
	}

	return proof, nil
}

func equalPasskeyEnvelopeAndProof(outer idPasskeyLookupResponse, proof idPasskeyProofPayload) bool {
	if outer.Iss != proof.Iss ||
		outer.Aud != proof.Aud ||
		outer.Sub != proof.Sub ||
		outer.RPID != proof.RPID ||
		outer.Nonce != proof.Nonce ||
		outer.IssuedAt != proof.IAT ||
		outer.ExpiresAt != proof.EXP {
		return false
	}

	if (outer.UserHandleB64URL == nil) != (proof.UserHandleB64URL == nil) {
		return false
	}

	if outer.UserHandleB64URL != nil && *outer.UserHandleB64URL != *proof.UserHandleB64URL {
		return false
	}

	if len(outer.Credentials) != len(proof.Credentials) {
		return false
	}

	for i := range outer.Credentials {
		a := outer.Credentials[i]
		b := proof.Credentials[i]

		if a.CredentialID != b.CredentialID ||
			a.Active != b.Active ||
			a.PublicKeyCoseB64 != b.PublicKeyCoseB64 ||
			a.Counter != b.Counter ||
			a.DeviceType != b.DeviceType ||
			a.BackedUp != b.BackedUp ||
			!slices.Equal(a.Transports, b.Transports) {
			return false
		}

		if (a.PRFEnabled == nil) != (b.PRFEnabled == nil) {
			return false
		}

		if a.PRFEnabled != nil && *a.PRFEnabled != *b.PRFEnabled {
			return false
		}
	}

	return true
}

func (m *vaultAuthManager) updatePasskeyCounter(
	ctx context.Context,
	subject string,
	credentialID string,
	expectedCounter uint32,
	newCounter uint32,
) error {
	if m.upstreamClientID == "" || m.upstreamClientKey == "" || m.passkeyCounterURL == "" {
		return errVaultPasskeyUnavailable
	}

	payloadBytes, err := json.Marshal(idPasskeyCounterRequest{
		Sub:             subject,
		CredentialID:    credentialID,
		ExpectedCounter: expectedCounter,
		NewCounter:      newCounter,
	})
	if err != nil {
		return fmt.Errorf("%w: marshal counter request: %w", errVaultPasskeyUnavailable, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.passkeyCounterURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("%w: build counter request: %w", errVaultPasskeyUnavailable, err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.SetBasicAuth(m.upstreamClientID, m.upstreamClientKey)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: counter transport error: %w", errVaultPasskeyUnavailable, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxPasskeyRespSize+1))
	if err != nil || len(body) > vaultMaxPasskeyRespSize {
		return errVaultPasskeyUnavailable
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var out idPasskeyCounterResponse
		if decErr := decodeStrictJSONBytes(body, &out); decErr != nil {
			return fmt.Errorf("%w: decode counter response: %w", errVaultPasskeyUnavailable, decErr)
		}

		if out.Counter != newCounter {
			return errVaultCounterConflict
		}

		return nil
	case http.StatusConflict:
		return errVaultCounterConflict
	case http.StatusNotFound:
		return errVaultPasskeyNotFound
	default:
		return fmt.Errorf("%w: counter status %d", errVaultPasskeyUnavailable, resp.StatusCode)
	}
}

func decodeStrictJSONBytes(body []byte, dst any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return fmt.Errorf("%w: empty json body", errCustodyJSONInvalid)
	}

	if err := validateNoDuplicateJSONKeys(body); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", errCustodyJSONInvalid, err)
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing json data", errCustodyJSONInvalid)
	}

	return nil
}

type webAuthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin *bool  `json:"crossOrigin,omitempty"` //nolint:tagliatelle // WebAuthn L3 clientDataJSON uses camelCase.
}

func verifyWebAuthnAssertion(
	coseKeyBytes []byte,
	expectedChallenge []byte,
	expectedOrigin string,
	expectedRPID string,
	deviceType string,
	backedUp bool,
	clientDataJSON []byte,
	authData []byte,
	signature []byte,
) (uint32, error) {
	pubKey, alg, err := parseStrictCOSEPublicKey(coseKeyBytes)
	if err != nil {
		return 0, err
	}

	if cdErr := validateWebAuthnClientData(clientDataJSON, expectedChallenge, expectedOrigin); cdErr != nil {
		return 0, cdErr
	}

	signCount, err := validateWebAuthnAuthData(authData, expectedRPID, deviceType, backedUp)
	if err != nil {
		return 0, err
	}

	clientDataHash := sha256.Sum256(clientDataJSON)
	signedData := make([]byte, len(authData)+len(clientDataHash))
	copy(signedData, authData)
	copy(signedData[len(authData):], clientDataHash[:])

	if err := verifyCOSESignature(pubKey, alg, signedData, signature); err != nil {
		return 0, err
	}

	return signCount, nil
}

func validateWebAuthnClientData(clientDataJSON []byte, expectedChallenge []byte, expectedOrigin string) error {
	if err := validateNoDuplicateJSONKeys(clientDataJSON); err != nil {
		return fmt.Errorf("%w: duplicate clientDataJSON keys: %w", errVaultAssertionInvalid, err)
	}

	var cd webAuthnClientData
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return fmt.Errorf("%w: parse clientDataJSON: %w", errVaultAssertionInvalid, err)
	}

	if cd.Type != "webauthn.get" {
		return fmt.Errorf("%w: unexpected clientData type %q", errVaultAssertionInvalid, cd.Type)
	}

	gotChallenge, err := decodeCanonicalBase64URL(cd.Challenge, len(expectedChallenge))
	if err != nil || subtle.ConstantTimeCompare(gotChallenge, expectedChallenge) != 1 {
		return fmt.Errorf("%w: clientData challenge mismatch", errVaultAssertionInvalid)
	}

	if cd.Origin != expectedOrigin {
		return fmt.Errorf("%w: clientData origin mismatch", errVaultAssertionInvalid)
	}

	if cd.CrossOrigin != nil && *cd.CrossOrigin {
		return fmt.Errorf("%w: crossOrigin assertion forbidden", errVaultAssertionInvalid)
	}

	return nil
}

func validateWebAuthnAuthData(authData []byte, expectedRPID string, deviceType string, backedUp bool) (uint32, error) {
	if len(authData) < vaultMinAuthDataBytes {
		return 0, fmt.Errorf("%w: authenticatorData too short", errVaultAssertionInvalid)
	}

	expectedRPHash := sha256.Sum256(bytes.Clone([]byte(expectedRPID)))
	if subtle.ConstantTimeCompare(authData[:32], expectedRPHash[:]) != 1 {
		return 0, fmt.Errorf("%w: rpIdHash mismatch", errVaultAssertionInvalid)
	}

	flags := authData[32]
	if flags&vaultWebAuthnFlagUP == 0 {
		return 0, fmt.Errorf("%w: UP flag not set", errVaultAssertionInvalid)
	}

	if flags&vaultWebAuthnFlagUV == 0 {
		return 0, fmt.Errorf("%w: UV flag not set", errVaultAssertionInvalid)
	}

	if flags&vaultWebAuthnFlagAT != 0 {
		return 0, fmt.Errorf("%w: unexpected AT flag on assertion", errVaultAssertionInvalid)
	}

	be := flags&vaultWebAuthnFlagBE != 0
	bs := flags&vaultWebAuthnFlagBS != 0

	// WebAuthn L3 §7.2: BS=1 with BE=0 is always invalid.
	if bs && !be {
		return 0, fmt.Errorf("%w: invalid BS=1 with BE=0", errVaultAssertionInvalid)
	}

	switch deviceType {
	case "":
		if backedUp && !be {
			return 0, fmt.Errorf("%w: backed-up credential requires BE=1", errVaultAssertionInvalid)
		}
	case "singleDevice":
		if backedUp || be || bs {
			return 0, fmt.Errorf("%w: singleDevice credential requires BE=0 and BS=0", errVaultAssertionInvalid)
		}
	case "multiDevice":
		if !be {
			return 0, fmt.Errorf("%w: multiDevice credential requires BE=1", errVaultAssertionInvalid)
		}
	default:
		return 0, fmt.Errorf("%w: unsupported credential deviceType %q", errVaultAssertionInvalid, deviceType)
	}

	if flags&vaultWebAuthnFlagED == 0 {
		if len(authData) != vaultMinAuthDataBytes {
			return 0, fmt.Errorf("%w: unexpected trailing authenticatorData bytes", errVaultAssertionInvalid)
		}
	} else {
		if len(authData) == vaultMinAuthDataBytes {
			return 0, fmt.Errorf("%w: ED flag set without extension data", errVaultAssertionInvalid)
		}

		if err := validateWebAuthnExtensionMap(authData[vaultMinAuthDataBytes:]); err != nil {
			return 0, fmt.Errorf("%w: malformed authenticatorData extension CBOR: %w", errVaultAssertionInvalid, err)
		}
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])

	return signCount, nil
}

func verifyCOSESignature(pubKey any, alg int64, signedData, signature []byte) error {
	switch alg {
	case vaultCOSEAlgEdDSA:
		edPub, ok := pubKey.(ed25519.PublicKey)
		if !ok || len(signature) != ed25519.SignatureSize || !ed25519.Verify(edPub, signedData, signature) {
			return errVaultAssertionInvalid
		}

		return nil

	case vaultCOSEAlgES256:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return errVaultAssertionInvalid
		}

		digest := sha256.Sum256(signedData)
		if !ecdsa.VerifyASN1(ecPub, digest[:], signature) {
			return errVaultAssertionInvalid
		}

		return nil

	case vaultCOSEAlgES384:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return errVaultAssertionInvalid
		}

		digest := sha512.Sum384(signedData)
		if !ecdsa.VerifyASN1(ecPub, digest[:], signature) {
			return errVaultAssertionInvalid
		}

		return nil

	case vaultCOSEAlgES512:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return errVaultAssertionInvalid
		}

		digest := sha512.Sum512(signedData)
		if !ecdsa.VerifyASN1(ecPub, digest[:], signature) {
			return errVaultAssertionInvalid
		}

		return nil

	case vaultCOSEAlgRS256:
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return errVaultAssertionInvalid
		}

		digest := sha256.Sum256(signedData)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], signature); err != nil {
			return errVaultAssertionInvalid
		}

		return nil

	case vaultCOSEAlgPS256:
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return errVaultAssertionInvalid
		}

		digest := sha256.Sum256(signedData)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}

		if err := rsa.VerifyPSS(rsaPub, crypto.SHA256, digest[:], signature, opts); err != nil {
			return errVaultAssertionInvalid
		}

		return nil

	default:
		return errVaultCOSEInvalid
	}
}

type strictCBORDecoder struct {
	data       []byte
	pos        int
	totalItems int
}

func (d *strictCBORDecoder) readHead() (byte, uint64, error) {
	if d.pos >= len(d.data) {
		return 0, 0, errVaultCBORInvalid
	}

	b := d.data[d.pos]
	d.pos++

	major := b >> 5
	ai := b & 0x1f

	switch {
	case ai < 24:
		return major, uint64(ai), nil
	case ai == 24:
		if d.pos+1 > len(d.data) {
			return 0, 0, errVaultCBORInvalid
		}

		val := uint64(d.data[d.pos])
		d.pos++

		if val < 24 {
			return 0, 0, errVaultCBORInvalid
		}

		return major, val, nil
	case ai == 25:
		if d.pos+2 > len(d.data) {
			return 0, 0, errVaultCBORInvalid
		}

		val := uint64(binary.BigEndian.Uint16(d.data[d.pos : d.pos+2]))
		d.pos += 2

		if val <= math.MaxUint8 {
			return 0, 0, errVaultCBORInvalid
		}

		return major, val, nil
	case ai == 26:
		if d.pos+4 > len(d.data) {
			return 0, 0, errVaultCBORInvalid
		}

		val := uint64(binary.BigEndian.Uint32(d.data[d.pos : d.pos+4]))
		d.pos += 4

		if val <= math.MaxUint16 {
			return 0, 0, errVaultCBORInvalid
		}

		return major, val, nil
	case ai == 27:
		if d.pos+8 > len(d.data) {
			return 0, 0, errVaultCBORInvalid
		}

		val := binary.BigEndian.Uint64(d.data[d.pos : d.pos+8])
		d.pos += 8

		if val <= math.MaxUint32 {
			return 0, 0, errVaultCBORInvalid
		}

		return major, val, nil
	default:
		// Reject indefinite lengths (31) and reserved additional info (28..30).
		return 0, 0, errVaultCBORInvalid
	}
}

func (d *strictCBORDecoder) readInt64() (int64, error) {
	major, val, err := d.readHead()
	if err != nil {
		return 0, err
	}

	switch major {
	case vaultCBORMajorUint:
		if val > math.MaxInt64 {
			return 0, errVaultCBORInvalid
		}

		return int64(val), nil
	case vaultCBORMajorNegInt:
		if val > math.MaxInt64 {
			return 0, errVaultCBORInvalid
		}

		return -1 - int64(val), nil
	default:
		return 0, errVaultCBORInvalid
	}
}

func (d *strictCBORDecoder) readBytes(maxLen int) ([]byte, error) {
	major, length, err := d.readHead()
	if err != nil || major != vaultCBORMajorBytes {
		return nil, errVaultCBORInvalid
	}

	if length > uint64(maxLen) || int(length) > len(d.data)-d.pos { //nolint:gosec // Bounded by maxLen.
		return nil, errVaultCBORInvalid
	}

	out := cloneBytes(d.data[d.pos : d.pos+int(length)]) //nolint:gosec // Bounded by maxLen.
	d.pos += int(length)                                 //nolint:gosec // Bounded by maxLen.

	return out, nil
}

func (d *strictCBORDecoder) readTextString(maxLen int) (string, error) {
	major, length, err := d.readHead()
	if err != nil || major != vaultCBORMajorText {
		return "", errVaultCBORInvalid
	}

	if length > uint64(maxLen) || int(length) > len(d.data)-d.pos { //nolint:gosec // Bounded by maxLen.
		return "", errVaultCBORInvalid
	}

	raw := d.data[d.pos : d.pos+int(length)] //nolint:gosec // Bounded by maxLen.
	if !utf8.Valid(raw) {
		return "", errVaultCBORInvalid
	}

	d.pos += int(length) //nolint:gosec // Bounded by maxLen.

	return string(raw), nil
}

func validateWebAuthnExtensionMap(extBytes []byte) error {
	if len(extBytes) == 0 || len(extBytes) > vaultMaxAuthDataBytes {
		return errVaultCBORInvalid
	}

	dec := &strictCBORDecoder{data: extBytes}

	major, count, err := dec.readHead()
	if err != nil || major != vaultCBORMajorMap || count > vaultMaxCBORItems {
		return errVaultCBORInvalid
	}

	dec.totalItems++

	seen := make(map[string]struct{}, count)

	for range int(count) {
		key, keyErr := dec.readTextString(vaultMaxCBORExtKeyBytes)
		if keyErr != nil || key == "" {
			return errVaultCBORInvalid
		}

		dec.totalItems++
		if dec.totalItems > vaultMaxCBORTotalItems {
			return errVaultCBORInvalid
		}

		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate extension identifier key", errVaultCBORInvalid)
		}

		seen[key] = struct{}{}

		if valErr := dec.skipItem(1); valErr != nil {
			return valErr
		}
	}

	if dec.pos != len(dec.data) {
		return errVaultCBORInvalid
	}

	return nil
}

func (d *strictCBORDecoder) skipItem(depth int) error {
	if depth > vaultMaxCBORDepth {
		return errVaultCBORInvalid
	}

	d.totalItems++
	if d.totalItems > vaultMaxCBORTotalItems {
		return errVaultCBORInvalid
	}

	major, val, err := d.readHead()
	if err != nil {
		return err
	}

	switch major {
	case vaultCBORMajorUint, vaultCBORMajorNegInt, vaultCBORMajorSimple:
		return nil
	case vaultCBORMajorBytes:
		remaining := len(d.data) - d.pos
		if remaining < 0 || val > uint64(remaining) {
			return errVaultCBORInvalid
		}

		d.pos += int(val) //nolint:gosec // Bounded by remaining slice length.

		return nil
	case vaultCBORMajorText:
		remaining := len(d.data) - d.pos
		if remaining < 0 || val > uint64(remaining) {
			return errVaultCBORInvalid
		}

		if !utf8.Valid(d.data[d.pos : d.pos+int(val)]) { //nolint:gosec // Bounded by remaining slice length.
			return errVaultCBORInvalid
		}

		d.pos += int(val) //nolint:gosec // Bounded by remaining slice length.

		return nil
	case vaultCBORMajorArray:
		if val > vaultMaxCBORItems {
			return errVaultCBORInvalid
		}

		for range int(val) {
			if err := d.skipItem(depth + 1); err != nil {
				return err
			}
		}

		return nil
	case vaultCBORMajorMap:
		if val > vaultMaxCBORItems {
			return errVaultCBORInvalid
		}

		seenKeys := make(map[string]struct{}, val)

		for range int(val) {
			keyStart := d.pos
			if err := d.skipItem(depth + 1); err != nil {
				return err
			}

			rawKey := string(d.data[keyStart:d.pos])
			if _, dup := seenKeys[rawKey]; dup {
				return errVaultCBORInvalid
			}

			seenKeys[rawKey] = struct{}{}

			if err := d.skipItem(depth + 1); err != nil {
				return err
			}
		}

		return nil
	default:
		return errVaultCBORInvalid
	}
}

type coseKeyValue struct {
	isInt   bool
	intVal  int64
	isBytes bool
	raw     []byte
}

func parseStrictCOSEPublicKey(cborBytes []byte) (any, int64, error) {
	if len(cborBytes) == 0 || len(cborBytes) > vaultMaxCOSEKeyBytes {
		return nil, 0, errVaultCOSEInvalid
	}

	dec := &strictCBORDecoder{data: cborBytes}

	major, count, err := dec.readHead()
	if err != nil || major != vaultCBORMajorMap || count == 0 || count > vaultMaxCBORItems {
		return nil, 0, errVaultCOSEInvalid
	}

	fields := make(map[int64]coseKeyValue, count)

	for range int(count) {
		key, keyErr := dec.readInt64()
		if keyErr != nil {
			return nil, 0, errVaultCOSEInvalid
		}

		if _, dup := fields[key]; dup {
			return nil, 0, fmt.Errorf("%w: duplicate COSE map key %d", errVaultCOSEInvalid, key)
		}

		if dec.pos >= len(dec.data) {
			return nil, 0, errVaultCOSEInvalid
		}

		valMajor := dec.data[dec.pos] >> 5
		switch valMajor {
		case vaultCBORMajorUint, vaultCBORMajorNegInt:
			v, vErr := dec.readInt64()
			if vErr != nil {
				return nil, 0, errVaultCOSEInvalid
			}

			fields[key] = coseKeyValue{isInt: true, intVal: v}
		case vaultCBORMajorBytes:
			b, bErr := dec.readBytes(vaultMaxCOSEKeyBytes)
			if bErr != nil {
				return nil, 0, errVaultCOSEInvalid
			}

			fields[key] = coseKeyValue{isBytes: true, raw: b}
		default:
			if skipErr := dec.skipItem(1); skipErr != nil {
				return nil, 0, errVaultCOSEInvalid
			}

			fields[key] = coseKeyValue{}
		}
	}

	if dec.pos != len(dec.data) {
		return nil, 0, fmt.Errorf("%w: trailing bytes after COSE_Key", errVaultCOSEInvalid)
	}

	ktyField, hasKty := fields[1]
	algField, hasAlg := fields[3]

	if !hasKty || !ktyField.isInt || !hasAlg || !algField.isInt {
		return nil, 0, errVaultCOSEInvalid
	}

	switch ktyField.intVal {
	case vaultCOSEKtyOKP:
		return buildCOSEOKPKey(algField.intVal, fields)
	case vaultCOSEKtyEC2:
		return buildCOSEEC2Key(algField.intVal, fields)
	case vaultCOSEKtyRSA:
		return buildCOSERSAKey(algField.intVal, fields)
	default:
		return nil, 0, errVaultCOSEInvalid
	}
}

func buildCOSEOKPKey(alg int64, fields map[int64]coseKeyValue) (any, int64, error) {
	if alg != vaultCOSEAlgEdDSA {
		return nil, 0, errVaultCOSEInvalid
	}

	crv, okCrv := fields[-1]
	xField, okX := fields[-2]

	if !okCrv || !crv.isInt || crv.intVal != vaultCOSECrvEd25519 || !okX || !xField.isBytes || len(xField.raw) != ed25519.PublicKeySize {
		return nil, 0, errVaultCOSEInvalid
	}

	return ed25519.PublicKey(cloneBytes(xField.raw)), alg, nil
}

func buildCOSEEC2Key(alg int64, fields map[int64]coseKeyValue) (any, int64, error) {
	crvField, okCrv := fields[-1]
	xField, okX := fields[-2]
	yField, okY := fields[-3]

	if !okCrv || !crvField.isInt || !okX || !xField.isBytes || !okY || !yField.isBytes {
		return nil, 0, errVaultCOSEInvalid
	}

	var (
		curve      elliptic.Curve
		coordBytes int
	)

	switch {
	case alg == vaultCOSEAlgES256 && crvField.intVal == vaultCOSECrvP256:
		curve = elliptic.P256()
		coordBytes = 32
	case alg == vaultCOSEAlgES384 && crvField.intVal == vaultCOSECrvP384:
		curve = elliptic.P384()
		coordBytes = 48
	case alg == vaultCOSEAlgES512 && crvField.intVal == vaultCOSECrvP521:
		curve = elliptic.P521()
		coordBytes = 66
	default:
		return nil, 0, errVaultCOSEInvalid
	}

	if len(xField.raw) != coordBytes || len(yField.raw) != coordBytes {
		return nil, 0, errVaultCOSEInvalid
	}

	uncompressed := make([]byte, 1+2*coordBytes)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+coordBytes], xField.raw)
	copy(uncompressed[1+coordBytes:], yField.raw)

	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, 0, errVaultCOSEInvalid
	}

	return pub, alg, nil
}

func buildCOSERSAKey(alg int64, fields map[int64]coseKeyValue) (any, int64, error) {
	if alg != vaultCOSEAlgRS256 && alg != vaultCOSEAlgPS256 {
		return nil, 0, errVaultCOSEInvalid
	}

	nField, okN := fields[-1]
	eField, okE := fields[-2]

	if !okN || !nField.isBytes || len(nField.raw) == 0 || nField.raw[0] == 0 {
		return nil, 0, errVaultCOSEInvalid
	}

	if !okE || !eField.isBytes || len(eField.raw) == 0 || len(eField.raw) > 4 || eField.raw[0] == 0 {
		return nil, 0, errVaultCOSEInvalid
	}

	n := new(big.Int).SetBytes(nField.raw)
	if n.BitLen() < vaultMinRSAModulusBits || n.BitLen() > vaultMaxRSAModulusBits {
		return nil, 0, errVaultCOSEInvalid
	}

	eBig := new(big.Int).SetBytes(eField.raw)
	if !eBig.IsInt64() {
		return nil, 0, errVaultCOSEInvalid
	}

	eVal := eBig.Int64()
	if eVal < 3 || eVal%2 == 0 || eVal > math.MaxInt32 {
		return nil, 0, errVaultCOSEInvalid
	}

	return &rsa.PublicKey{
		N: n,
		E: int(eVal),
	}, alg, nil
}
