package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultJWKSCacheTTL       = 5 * time.Minute
	defaultJWKSHTTPTime       = 10 * time.Second
	defaultClockSkew          = 30 * time.Second
	maxJWKSResponseBytes      = 1 << 20
	maxBearerTokenBytes       = 16 << 10
	brokerSessionIDBytes      = 16
	brokerSessionIDEncodedLen = 22
	scopeRead                 = "workit:read"
	scopeWrite                = "workit:write"
	jwtTypeAccessToken        = "at+jwt"
	defaultUpstreamIssuer     = "https://id.automagik.si/api/auth"
)

var (
	// ErrInvalidToken indicates a malformed, untrusted, or expired bearer token.
	ErrInvalidToken = errors.New("mcp: invalid bearer token")
	// ErrInvalidAudience indicates the token aud claim does not include the MCP resource URL.
	ErrInvalidAudience = errors.New("mcp: invalid token audience")
	// ErrInvalidIssuer indicates the token iss claim does not match any trusted issuer.
	ErrInvalidIssuer = errors.New("mcp: invalid token issuer")
	// ErrTokenExpired indicates the token is expired or missing a positive exp claim.
	ErrTokenExpired = errors.New("mcp: token expired or missing exp")
	// ErrUnknownKeyID indicates no matching Ed25519 JWK was found for the token kid.
	ErrUnknownKeyID             = errors.New("mcp: unknown signing key id")
	errJWKSFetchFailed          = errors.New("mcp: failed to fetch jwks")
	errBrokerSessionUnavailable = errors.New("mcp: broker session validation unavailable")
	errEqualTokenIssuers        = errors.New("mcp: broker and upstream issuers must differ")
	errInvalidBrokerSessionID   = errors.New("mcp: broker session id must be canonical 16-byte base64url")
	errMissingBrokerClientID    = errors.New("mcp: broker client_id is required")
)

// TokenClaims holds verified identity and authorization attributes from a bearer token.
type TokenClaims struct {
	Issuer         string         `json:"iss"`
	UpstreamIssuer string         `json:"upstream_iss,omitempty"`
	Subject        string         `json:"sub"`
	Audience       []string       `json:"aud"`
	Scopes         []string       `json:"scopes"`
	ClientID       string         `json:"client_id,omitempty"`
	SessionID      string         `json:"sid,omitempty"`
	JTI            string         `json:"jti,omitempty"`
	ExpiresAt      time.Time      `json:"exp"`
	RawClaims      map[string]any `json:"-"`
}

// TenantKey returns the canonical (issuer, subject) isolation key.
// Broker-issued tokens carry upstream_iss so broker and direct id.automagik.si tokens
// resolve to the exact same tenant key.
func (c TokenClaims) TenantKey() TenantKey {
	iss := strings.TrimSpace(c.UpstreamIssuer)
	if iss == "" {
		iss = strings.TrimSpace(c.Issuer)
	}

	return TenantKey{
		Issuer:  iss,
		Subject: strings.TrimSpace(c.Subject),
	}
}

// IsBrokerIssued reports whether the bearer token was minted by the Workit OAuth
// broker for an MCP client rather than directly by the upstream identity provider.
// Broker-issued tokens are execution-only and cannot export raw provider tokens.
func (c TokenClaims) IsBrokerIssued() bool {
	return strings.TrimSpace(c.UpstreamIssuer) != ""
}

// HasScope reports whether the token includes the requested scope.
func (c TokenClaims) HasScope(scope string) bool {
	target := strings.TrimSpace(scope)
	if target == "" {
		return false
	}

	for _, s := range c.Scopes {
		if s == target {
			return true
		}
	}

	return false
}

// BearerValidator validates incoming Authorization Bearer tokens for /mcp and /connections.
type BearerValidator interface {
	ValidateBearer(ctx context.Context, token string) (TokenClaims, error)
}

// VerifyOptions configures JWT claim verification.
type VerifyOptions struct {
	ExpectedIssuer         string
	ExpectedAudience       string
	ExpectedUpstreamIssuer string
	RequireUpstreamIssuer  bool
	RequireBrokerClaims    bool
	AllowedTypes           []string
	Now                    func() time.Time
}

// isCanonicalBrokerSessionID reports whether sid is exactly 22 unpadded
// base64url characters decoding strictly to 16 bytes and re-encoding identically.
func isCanonicalBrokerSessionID(sid string) bool {
	if len(sid) != brokerSessionIDEncodedLen {
		return false
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(sid)
	if err != nil || len(decoded) != brokerSessionIDBytes {
		return false
	}

	return base64.RawURLEncoding.EncodeToString(decoded) == sid
}

// EdDSAJWKSValidator verifies EdDSA (Ed25519) JWTs against a remote JWKS URL and/or static keys.
type EdDSAJWKSValidator struct {
	jwksURL    string
	httpClient *http.Client
	cacheTTL   time.Duration
	nowFn      func() time.Time

	mu          sync.RWMutex
	staticKeys  map[string]ed25519.PublicKey
	cachedKeys  map[string]ed25519.PublicKey
	cachedUntil time.Time
	refreshMu   sync.Mutex
}

// EdDSAJWKSConfig configures an EdDSAJWKSValidator.
type EdDSAJWKSConfig struct {
	JWKSURL    string
	HTTPClient *http.Client
	CacheTTL   time.Duration
	StaticKeys map[string]ed25519.PublicKey
	Now        func() time.Time
}

// NewEdDSAJWKSValidator constructs an EdDSA JWT verifier.
func NewEdDSAJWKSValidator(cfg EdDSAJWKSConfig) *EdDSAJWKSValidator {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultJWKSHTTPTime}
	}

	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultJWKSCacheTTL
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	staticCopy := make(map[string]ed25519.PublicKey, len(cfg.StaticKeys))
	for kid, pub := range cfg.StaticKeys {
		if len(pub) == ed25519.PublicKeySize && strings.TrimSpace(kid) != "" {
			cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(cp, pub)
			staticCopy[kid] = cp
		}
	}

	return &EdDSAJWKSValidator{
		jwksURL:    strings.TrimSpace(cfg.JWKSURL),
		httpClient: httpClient,
		cacheTTL:   cacheTTL,
		nowFn:      nowFn,
		staticKeys: staticCopy,
		cachedKeys: make(map[string]ed25519.PublicKey),
	}
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Verify parses, verifies signature, and validates claims on a compact EdDSA JWT.
func (v *EdDSAJWKSValidator) Verify(ctx context.Context, token string, opts VerifyOptions) (TokenClaims, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" || len(trimmed) > maxBearerTokenBytes {
		return TokenClaims{}, ErrInvalidToken
	}

	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 {
		return TokenClaims{}, ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return TokenClaims{}, fmt.Errorf("%w: decode header: %w", ErrInvalidToken, err)
	}

	if _, hdrObjErr := decodeJWTJSONObjectStrict(headerBytes); hdrObjErr != nil {
		return TokenClaims{}, fmt.Errorf("%w: parse header: %w", ErrInvalidToken, hdrObjErr)
	}

	var hdr jwtHeader
	if unmarshalErr := json.Unmarshal(headerBytes, &hdr); unmarshalErr != nil {
		return TokenClaims{}, fmt.Errorf("%w: parse header: %w", ErrInvalidToken, unmarshalErr)
	}

	if hdr.Alg != "EdDSA" || strings.TrimSpace(hdr.Kid) == "" {
		return TokenClaims{}, ErrInvalidToken
	}

	if !isAllowedJWTType(hdr.Typ, opts.AllowedTypes) {
		return TokenClaims{}, ErrInvalidToken
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return TokenClaims{}, ErrInvalidToken
	}

	pubKey, err := v.resolveKey(ctx, hdr.Kid)
	if err != nil {
		return TokenClaims{}, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pubKey, signingInput, sig) {
		return TokenClaims{}, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return TokenClaims{}, fmt.Errorf("%w: decode payload: %w", ErrInvalidToken, err)
	}

	rawClaims, err := decodeJWTJSONObjectStrict(payloadBytes)
	if err != nil {
		return TokenClaims{}, fmt.Errorf("%w: parse payload: %w", ErrInvalidToken, err)
	}

	return validateClaims(rawClaims, opts, v.nowFn)
}

func decodeJWTJSONObjectStrict(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrInvalidToken
	}

	out := make(map[string]any)

	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidToken, keyErr)
		}

		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrInvalidToken
		}

		if _, exists := out[key]; exists {
			return nil, fmt.Errorf("%w: duplicate jwt claim %q", ErrInvalidToken, key)
		}

		var val any
		if valErr := dec.Decode(&val); valErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidToken, valErr)
		}

		out[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, ErrInvalidToken
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidToken
	}

	return out, nil
}

func isAllowedJWTType(typ string, allowed []string) bool {
	trimmed := strings.TrimSpace(typ)
	if len(allowed) == 0 {
		return strings.EqualFold(trimmed, jwtTypeAccessToken) ||
			strings.EqualFold(trimmed, "application/at+jwt")
	}

	for _, a := range allowed {
		if strings.EqualFold(trimmed, a) {
			return true
		}
	}

	return false
}

func validateClaims(raw map[string]any, opts VerifyOptions, defaultNow func() time.Time) (TokenClaims, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = defaultNow
	}

	if nowFn == nil {
		nowFn = time.Now
	}

	now := nowFn()

	iss := stringClaim(raw, "iss")
	if iss == "" {
		return TokenClaims{}, ErrInvalidIssuer
	}

	if opts.ExpectedIssuer != "" && iss != opts.ExpectedIssuer {
		return TokenClaims{}, ErrInvalidIssuer
	}

	sub := stringClaim(raw, "sub")
	if sub == "" {
		return TokenClaims{}, ErrInvalidToken
	}

	expUnix, ok := numericClaim(raw, "exp")
	if !ok || expUnix <= 0 {
		return TokenClaims{}, ErrTokenExpired
	}

	expTime := time.Unix(expUnix, 0).UTC()
	if now.After(expTime.Add(defaultClockSkew)) {
		return TokenClaims{}, ErrTokenExpired
	}

	if rawNBF, exists := raw["nbf"]; exists && rawNBF != nil {
		nbfUnix, hasNBF := numericClaim(raw, "nbf")
		if !hasNBF {
			return TokenClaims{}, ErrInvalidToken
		}

		nbfTime := time.Unix(nbfUnix, 0).UTC()
		if now.Add(defaultClockSkew).Before(nbfTime) {
			return TokenClaims{}, ErrInvalidToken
		}
	}

	if rawIAT, exists := raw["iat"]; exists && rawIAT != nil {
		iatUnix, hasIAT := numericClaim(raw, "iat")
		if !hasIAT || iatUnix <= 0 {
			return TokenClaims{}, ErrInvalidToken
		}
	}

	aud := parseAudienceClaim(raw["aud"])
	if opts.ExpectedAudience != "" && !containsString(aud, opts.ExpectedAudience) {
		return TokenClaims{}, ErrInvalidAudience
	}

	upstreamIss := stringClaim(raw, "upstream_iss")
	if opts.RequireUpstreamIssuer {
		if upstreamIss == "" {
			return TokenClaims{}, ErrInvalidIssuer
		}

		if opts.ExpectedUpstreamIssuer != "" && upstreamIss != opts.ExpectedUpstreamIssuer {
			return TokenClaims{}, ErrInvalidIssuer
		}
	}

	clientID := stringClaim(raw, "client_id")
	sessionID := stringClaim(raw, "sid")

	if opts.RequireBrokerClaims {
		rawIss, okIss := rawStringClaim(raw, "iss")
		if !okIss || rawIss != iss {
			return TokenClaims{}, ErrInvalidIssuer
		}

		rawUpIss, okUpIss := rawStringClaim(raw, "upstream_iss")
		if !okUpIss || rawUpIss != upstreamIss {
			return TokenClaims{}, ErrInvalidIssuer
		}

		rawSub, okSub := rawStringClaim(raw, "sub")
		if !okSub || rawSub != sub {
			return TokenClaims{}, ErrInvalidToken
		}

		// Verify raw sid BEFORE trimming so padded or non-canonical values are rejected.
		rawSID, okSID := rawStringClaim(raw, "sid")
		if !okSID || !isCanonicalBrokerSessionID(rawSID) {
			return TokenClaims{}, ErrInvalidToken
		}

		rawClientID, okClient := rawStringClaim(raw, "client_id")
		if !okClient || rawClientID == "" || rawClientID != strings.TrimSpace(rawClientID) {
			return TokenClaims{}, ErrInvalidToken
		}

		// Broker tokens use only the RFC 8693/9068 "scope" string claim; reject ambiguous "scp".
		if _, hasSCP := raw["scp"]; hasSCP {
			return TokenClaims{}, ErrInvalidToken
		}

		if rawScope, hasScope := raw["scope"]; hasScope && rawScope != nil {
			if _, okScope := rawScope.(string); !okScope {
				return TokenClaims{}, ErrInvalidToken
			}
		}

		sessionID = rawSID
		clientID = rawClientID
	}

	scopes := parseScopeClaim(raw)

	return TokenClaims{
		Issuer:         iss,
		UpstreamIssuer: upstreamIss,
		Subject:        sub,
		Audience:       aud,
		Scopes:         scopes,
		ClientID:       clientID,
		SessionID:      sessionID,
		JTI:            stringClaim(raw, "jti"),
		ExpiresAt:      expTime,
		RawClaims:      raw,
	}, nil
}

func rawStringClaim(raw map[string]any, key string) (string, bool) {
	val, ok := raw[key]
	if !ok || val == nil {
		return "", false
	}

	str, ok := val.(string)
	if !ok {
		return "", false
	}

	return str, true
}

func stringClaim(raw map[string]any, key string) string {
	val, ok := raw[key]
	if !ok || val == nil {
		return ""
	}

	str, ok := val.(string)
	if !ok {
		return ""
	}

	return strings.TrimSpace(str)
}

func numericClaim(raw map[string]any, key string) (int64, bool) {
	val, ok := raw[key]
	if !ok || val == nil {
		return 0, false
	}

	num, ok := val.(float64)
	if !ok || math.IsNaN(num) || math.IsInf(num, 0) {
		return 0, false
	}

	return int64(num), true
}

func parseAudienceClaim(rawAud any) []string {
	switch v := rawAud.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil
		}

		return []string{trimmed}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}

		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				out = append(out, trimmed)
			}
		}

		return out
	default:
		return nil
	}
}

func parseScopeClaim(raw map[string]any) []string {
	seen := make(map[string]struct{})
	var out []string

	add := func(s string) {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return
		}

		if _, exists := seen[trimmed]; !exists {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}

	if scopeStr, ok := raw["scope"].(string); ok {
		for _, part := range strings.Fields(scopeStr) {
			add(part)
		}
	}

	if scpList, ok := raw["scp"].([]any); ok {
		for _, item := range scpList {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}

	return out
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}

	return false
}

func (v *EdDSAJWKSValidator) resolveKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := v.nowFn()

	v.mu.RLock()

	if pub, ok := v.staticKeys[kid]; ok {
		v.mu.RUnlock()

		return pub, nil
	}

	if now.Before(v.cachedUntil) {
		if pub, ok := v.cachedKeys[kid]; ok {
			v.mu.RUnlock()

			return pub, nil
		}
	}

	v.mu.RUnlock()

	if v.jwksURL == "" {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, kid)
	}

	if err := v.refreshJWKS(ctx, kid); err != nil {
		return nil, err
	}

	v.mu.RLock()
	pub, ok := v.cachedKeys[kid]
	v.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, kid)
	}

	return pub, nil
}

func (v *EdDSAJWKSValidator) refreshJWKS(ctx context.Context, targetKid string) error {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now := v.nowFn()

	v.mu.RLock()

	if now.Before(v.cachedUntil) {
		if _, ok := v.cachedKeys[targetKid]; ok {
			v.mu.RUnlock()

			return nil
		}
	}

	v.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return fmt.Errorf("%w: build request: %w", errJWKSFetchFailed, err)
	}

	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", errJWKSFetchFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", errJWKSFetchFailed, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseBytes+1))
	if err != nil {
		return fmt.Errorf("%w: read body: %w", errJWKSFetchFailed, err)
	}

	if len(body) > maxJWKSResponseBytes {
		return fmt.Errorf("%w: response too large", errJWKSFetchFailed)
	}

	keys, err := parseEdDSAJWKS(body)
	if err != nil {
		return err
	}

	v.mu.Lock()
	v.cachedKeys = keys
	v.cachedUntil = v.nowFn().Add(v.cacheTTL)
	v.mu.Unlock()

	return nil
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	X   string `json:"x"`
}

func parseEdDSAJWKS(data []byte) (map[string]ed25519.PublicKey, error) {
	var doc jwksDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: decode jwks: %w", errJWKSFetchFailed, err)
	}

	keys := make(map[string]ed25519.PublicKey, len(doc.Keys))

	for _, entry := range doc.Keys {
		if entry.Kty != "OKP" || entry.Crv != "Ed25519" {
			continue
		}

		if strings.TrimSpace(entry.Kid) == "" || strings.TrimSpace(entry.X) == "" {
			continue
		}

		if entry.Use != "" && entry.Use != "sig" {
			continue
		}

		rawPub, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil || len(rawPub) != ed25519.PublicKeySize {
			continue
		}

		keys[entry.Kid] = ed25519.PublicKey(rawPub)
	}

	return keys, nil
}

// DualBearerValidator accepts both Workit broker-issued EdDSA at+jwt tokens
// and direct upstream id.automagik.si EdDSA at+jwt tokens, producing identical
// TenantKey{Issuer: upstreamIssuer, Subject: sub} isolation keys.
type DualBearerValidator struct {
	BrokerIssuer        string
	UpstreamIssuer      string
	ResourceURL         string
	BrokerValidator     *EdDSAJWKSValidator
	DirectValidator     BearerValidator
	UpstreamJWKS        *EdDSAJWKSValidator
	brokerFamilyChecker func(ctx context.Context, claims TokenClaims) (bool, error)
}

// NewDualBearerValidator validates configuration and constructs a DualBearerValidator.
// It rejects equal broker and upstream issuers at construction time.
func NewDualBearerValidator(cfg DualBearerValidator) (*DualBearerValidator, error) {
	cfg.BrokerIssuer = strings.TrimRight(strings.TrimSpace(cfg.BrokerIssuer), "/")
	cfg.UpstreamIssuer = strings.TrimRight(strings.TrimSpace(cfg.UpstreamIssuer), "/")
	cfg.ResourceURL = strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/")

	if cfg.BrokerIssuer != "" && cfg.UpstreamIssuer != "" && cfg.BrokerIssuer == cfg.UpstreamIssuer {
		return nil, errEqualTokenIssuers
	}

	out := cfg

	return &out, nil
}

// ValidateBearer validates a bearer token against either the Workit broker or the upstream IdP.
func (d *DualBearerValidator) ValidateBearer(ctx context.Context, token string) (TokenClaims, error) {
	brokerIssuer := strings.TrimRight(strings.TrimSpace(d.BrokerIssuer), "/")
	upstreamIssuer := strings.TrimRight(strings.TrimSpace(d.UpstreamIssuer), "/")
	resourceURL := strings.TrimRight(strings.TrimSpace(d.ResourceURL), "/")

	if brokerIssuer != "" && upstreamIssuer != "" && brokerIssuer == upstreamIssuer {
		return TokenClaims{}, errEqualTokenIssuers
	}

	iss, err := unverifiedIssuer(token)
	if err != nil {
		return TokenClaims{}, err
	}

	if brokerIssuer != "" && iss == brokerIssuer {
		return d.validateBroker(ctx, token, brokerIssuer, upstreamIssuer, resourceURL)
	}

	if upstreamIssuer != "" && iss == upstreamIssuer {
		return d.validateDirect(ctx, token, upstreamIssuer, resourceURL)
	}

	return TokenClaims{}, ErrInvalidIssuer
}

func (d *DualBearerValidator) validateBroker(
	ctx context.Context,
	token string,
	brokerIssuer string,
	upstreamIssuer string,
	resourceURL string,
) (TokenClaims, error) {
	if d.BrokerValidator == nil {
		return TokenClaims{}, fmt.Errorf("%w: broker signature validator not configured", errBrokerSessionUnavailable)
	}

	// Run all cryptographic and claim checks before touching the authoritative session store.
	claims, err := d.BrokerValidator.Verify(ctx, token, VerifyOptions{
		ExpectedIssuer:         brokerIssuer,
		ExpectedAudience:       resourceURL,
		ExpectedUpstreamIssuer: upstreamIssuer,
		RequireUpstreamIssuer:  true,
		RequireBrokerClaims:    true,
		AllowedTypes:           []string{jwtTypeAccessToken, "application/at+jwt"},
	})
	if err != nil {
		return TokenClaims{}, err
	}

	if d.brokerFamilyChecker == nil {
		return TokenClaims{}, fmt.Errorf("%w: broker family checker not configured", errBrokerSessionUnavailable)
	}

	live, checkErr := d.brokerFamilyChecker(ctx, claims)
	if checkErr != nil {
		if errors.Is(checkErr, errBrokerSessionUnavailable) {
			return TokenClaims{}, checkErr
		}

		return TokenClaims{}, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, checkErr)
	}

	if !live {
		return TokenClaims{}, ErrInvalidToken
	}

	return claims, nil
}

func (d *DualBearerValidator) validateDirect(
	ctx context.Context,
	token string,
	upstreamIssuer string,
	resourceURL string,
) (TokenClaims, error) {
	var claims TokenClaims
	var err error

	switch {
	case d.DirectValidator != nil:
		claims, err = d.DirectValidator.ValidateBearer(ctx, token)
	case d.UpstreamJWKS != nil:
		claims, err = d.UpstreamJWKS.Verify(ctx, token, VerifyOptions{
			ExpectedIssuer:   upstreamIssuer,
			ExpectedAudience: resourceURL,
			AllowedTypes:     []string{jwtTypeAccessToken, "application/at+jwt"},
		})
	default:
		return TokenClaims{}, ErrInvalidIssuer
	}

	if err != nil {
		return TokenClaims{}, fmt.Errorf("validate direct bearer: %w", err)
	}

	if strings.TrimRight(strings.TrimSpace(claims.Issuer), "/") != upstreamIssuer {
		return TokenClaims{}, ErrInvalidIssuer
	}

	// Only Workit broker tokens can assert an upstream issuer. Direct tokens
	// select a tenant using their own verified issuer and subject.
	claims.UpstreamIssuer = ""

	return claims, nil
}

func unverifiedIssuer(token string) (string, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" || len(trimmed) > maxBearerTokenBytes {
		return "", ErrInvalidToken
	}

	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 {
		return "", ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrInvalidToken
	}

	raw, err := decodeJWTJSONObjectStrict(payloadBytes)
	if err != nil {
		return "", ErrInvalidToken
	}

	iss := stringClaim(raw, "iss")
	if iss == "" {
		return "", ErrInvalidIssuer
	}

	return iss, nil
}
