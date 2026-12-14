package automagikid

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// SignInMethodClaim is the Better Auth passkey/sign-in method claim URI.
	SignInMethodClaim = "https://id.automagik.si/sign_in_method"

	maxJWKSResponseBytes = 1 << 20
	jwtAlgEdDSA          = "EdDSA"
	jwkKtyOKP            = "OKP"
	jwkCrvEd25519        = "Ed25519"
)

var (
	// ErrMissingJWKSURI indicates a JWKSValidator was created without jwks_uri or static keys.
	ErrMissingJWKSURI = errors.New("missing jwks_uri")
	// ErrJWKSFetchFailed indicates a failure fetching or parsing the remote JWKS document.
	ErrJWKSFetchFailed = errors.New("jwks fetch failed")
	// ErrInvalidToken indicates a malformed JWT structure or invalid claims encoding.
	ErrInvalidToken = errors.New("invalid jwt token")
	// ErrUnsupportedAlg indicates a JWT signed with an algorithm other than EdDSA.
	ErrUnsupportedAlg = errors.New("unsupported jwt signing algorithm")
	// ErrMissingKeyID indicates a JWT header missing the kid field.
	ErrMissingKeyID = errors.New("missing jwt key id (kid)")
	// ErrUnknownKeyID indicates the JWT kid was not found in the JWKS even after refresh.
	ErrUnknownKeyID = errors.New("unknown jwt key id (kid)")
	// ErrInvalidTokenType indicates an unsupported JWT typ header.
	ErrInvalidTokenType = errors.New("invalid jwt token type (typ)")
	// ErrInvalidSignature indicates the EdDSA signature verification failed.
	ErrInvalidSignature = errors.New("invalid jwt signature")
	// ErrInvalidIssuer indicates the JWT iss claim did not match the expected issuer.
	ErrInvalidIssuer = errors.New("invalid jwt issuer (iss)")
	// ErrInvalidAudience indicates the JWT aud claim did not contain the expected resource/audience.
	ErrInvalidAudience = errors.New("invalid jwt audience (aud)")
	// ErrMissingSubject indicates the JWT sub claim was missing or empty.
	ErrMissingSubject = errors.New("missing jwt subject (sub)")
	// ErrMissingExpiration indicates the JWT exp claim was missing or not strictly positive.
	ErrMissingExpiration = errors.New("missing or non-positive jwt expiration (exp)")
	// ErrTokenExpired indicates the JWT has expired beyond allowed clock skew.
	ErrTokenExpired = errors.New("jwt token expired")
	// ErrTokenNotYetValid indicates the JWT nbf claim is in the future beyond allowed clock skew.
	ErrTokenNotYetValid = errors.New("jwt token not yet valid (nbf)")
)

type transientJWKSFetchError struct {
	err error
}

func (e transientJWKSFetchError) Error() string {
	return e.err.Error()
}

func (e transientJWKSFetchError) Unwrap() error {
	return e.err
}

func isTransientJWKSFetchError(err error) bool {
	var transientErr transientJWKSFetchError
	return errors.As(err, &transientErr)
}

func isTransientJWKSStatus(statusCode int) bool {
	return statusCode == http.StatusRequestTimeout ||
		statusCode == http.StatusTooManyRequests ||
		(statusCode >= http.StatusInternalServerError && statusCode <= 599)
}

// VerifiedClaims holds the validated claims extracted from an EdDSA JWT.
type VerifiedClaims struct {
	Issuer          string         `json:"iss"`
	UpstreamIssuer  string         `json:"upstream_iss,omitempty"`
	Subject         string         `json:"sub"`
	Audience        []string       `json:"aud"`
	Scopes          []string       `json:"scopes,omitempty"`
	ClientID        string         `json:"client_id,omitempty"`
	SessionID       string         `json:"sid,omitempty"`
	JTI             string         `json:"jti,omitempty"`
	ExpiresAt       time.Time      `json:"exp"`
	IssuedAt        time.Time      `json:"iat,omitempty"`
	NotBefore       time.Time      `json:"nbf,omitempty"`
	AMR             []string       `json:"amr,omitempty"`
	SignInMethod    string         `json:"sign_in_method,omitempty"`
	AuthorizedParty string         `json:"azp,omitempty"`
	RawClaims       map[string]any `json:"raw_claims,omitempty"`
}

// JWKSValidatorConfig configures an EdDSA JWKS JWT validator.
type JWKSValidatorConfig struct {
	JWKSURI          string
	ExpectedIssuer   string
	ExpectedResource string
	StaticKeys       map[string]ed25519.PublicKey
	HTTPClient       *http.Client
	CacheTTL         time.Duration
	ClockSkew        time.Duration
	Now              func() time.Time
}

// ValidateOptions allows per-call validation overrides (for example checking id_token aud == client_id).
type ValidateOptions struct {
	ExpectedIssuer     string
	ExpectedAudience   string
	SkipAudienceCheck  bool
	RequireAccessToken bool
}

type jwksRefresh struct {
	done chan struct{}
	keys map[string]ed25519.PublicKey
	err  error
}

// JWKSValidator verifies EdDSA compact JWTs against cached JWKS Ed25519 public keys.
type JWKSValidator struct {
	jwksURI          string
	expectedIssuer   string
	expectedResource string
	staticKeys       map[string]ed25519.PublicKey
	httpClient       *http.Client
	cacheTTL         time.Duration
	clockSkew        time.Duration
	now              func() time.Time

	mu        sync.Mutex
	keys      map[string]ed25519.PublicKey
	fetchedAt time.Time
	inflight  *jwksRefresh
}

// NewJWKSValidator constructs a JWKSValidator with safe defaults.
func NewJWKSValidator(cfg JWKSValidatorConfig) (*JWKSValidator, error) {
	jwksURI := strings.TrimSpace(cfg.JWKSURI)
	if jwksURI == "" && len(cfg.StaticKeys) == 0 {
		return nil, ErrMissingJWKSURI
	}

	if jwksURI != "" {
		parsed, err := url.Parse(jwksURI)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, fmt.Errorf("%w: invalid jwks_uri %q", ErrJWKSFetchFailed, jwksURI)
		}
	}

	expectedIssuer := strings.TrimRight(strings.TrimSpace(cfg.ExpectedIssuer), "/")
	if expectedIssuer == "" {
		expectedIssuer = DefaultIssuer
	}

	expectedResource := strings.TrimSpace(cfg.ExpectedResource)
	if expectedResource == "" {
		expectedResource = DefaultResourceURL
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultHTTPTimeout}
	}

	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultJWKSTTL
	}

	clockSkew := cfg.ClockSkew
	if clockSkew <= 0 {
		clockSkew = DefaultClockSkew
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var staticCopy map[string]ed25519.PublicKey
	if len(cfg.StaticKeys) > 0 {
		staticCopy = make(map[string]ed25519.PublicKey, len(cfg.StaticKeys))
		for k, pub := range cfg.StaticKeys {
			staticCopy[k] = slices.Clone(pub)
		}
	}

	return &JWKSValidator{
		jwksURI:          jwksURI,
		expectedIssuer:   expectedIssuer,
		expectedResource: expectedResource,
		staticKeys:       staticCopy,
		httpClient:       httpClient,
		cacheTTL:         cacheTTL,
		clockSkew:        clockSkew,
		now:              nowFn,
	}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// ValidateToken verifies a compact JWT against the validator's default expected issuer and resource.
func (v *JWKSValidator) ValidateToken(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	return v.ValidateTokenWithOptions(ctx, rawToken, ValidateOptions{})
}

// ValidateTokenWithOptions verifies a compact JWT with optional per-call issuer/audience overrides.
func (v *JWKSValidator) ValidateTokenWithOptions(ctx context.Context, rawToken string, opts ValidateOptions) (VerifiedClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return VerifiedClaims{}, fmt.Errorf("%w: expected 3 compact JWS segments", ErrInvalidToken)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: decode header: %w", ErrInvalidToken, err)
	}

	var header jwtHeader
	if err = json.Unmarshal(headerBytes, &header); err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: parse header JSON: %w", ErrInvalidToken, err)
	}

	if header.Alg != jwtAlgEdDSA {
		return VerifiedClaims{}, fmt.Errorf("%w: %q", ErrUnsupportedAlg, header.Alg)
	}

	if opts.RequireAccessToken && !strings.EqualFold(header.Typ, "at+jwt") &&
		!strings.EqualFold(header.Typ, "application/at+jwt") {
		return VerifiedClaims{}, ErrInvalidTokenType
	}

	if err = validateTokenTyp(header.Typ); err != nil {
		return VerifiedClaims{}, err
	}

	kid := strings.TrimSpace(header.Kid)
	if kid == "" {
		return VerifiedClaims{}, ErrMissingKeyID
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: decode signature: %w", ErrInvalidToken, err)
	}

	if len(sigBytes) != ed25519.SignatureSize {
		return VerifiedClaims{}, ErrInvalidSignature
	}

	pubKey, err := v.lookupKey(ctx, kid)
	if err != nil {
		return VerifiedClaims{}, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pubKey, signingInput, sigBytes) {
		return VerifiedClaims{}, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: decode payload: %w", ErrInvalidToken, err)
	}

	var rawClaims map[string]any
	if err = json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: parse payload JSON: %w", ErrInvalidToken, err)
	}

	return v.validateClaims(rawClaims, opts)
}

func validateTokenTyp(typ string) error {
	trimmed := strings.TrimSpace(typ)
	if trimmed == "" {
		return nil
	}

	if strings.EqualFold(trimmed, "at+jwt") ||
		strings.EqualFold(trimmed, "application/at+jwt") ||
		strings.EqualFold(trimmed, "jwt") {
		return nil
	}

	return fmt.Errorf("%w: %q", ErrInvalidTokenType, typ)
}

func (v *JWKSValidator) validateClaims(rawClaims map[string]any, opts ValidateOptions) (VerifiedClaims, error) {
	expectedIss := strings.TrimRight(strings.TrimSpace(opts.ExpectedIssuer), "/")
	if expectedIss == "" {
		expectedIss = v.expectedIssuer
	}

	iss, _ := rawClaims["iss"].(string)
	if strings.TrimRight(strings.TrimSpace(iss), "/") != expectedIss {
		return VerifiedClaims{}, fmt.Errorf("%w: got %q, want %q", ErrInvalidIssuer, iss, expectedIss)
	}

	sub, _ := rawClaims["sub"].(string)
	sub = strings.TrimSpace(sub)

	if sub == "" {
		return VerifiedClaims{}, ErrMissingSubject
	}

	now := v.now()

	expVal, expPresent, expOK := parseNumericClaim(rawClaims, "exp")
	if !expPresent || !expOK || expVal <= 0 {
		return VerifiedClaims{}, ErrMissingExpiration
	}

	expTime := unixSecondsToTime(expVal)
	if now.After(expTime.Add(v.clockSkew)) {
		return VerifiedClaims{}, fmt.Errorf("%w: expired at %s", ErrTokenExpired, expTime.UTC().Format(time.RFC3339))
	}

	var nbfTime time.Time

	nbfVal, nbfPresent, nbfOK := parseNumericClaim(rawClaims, "nbf")
	if nbfPresent {
		if !nbfOK {
			return VerifiedClaims{}, fmt.Errorf("%w: invalid nbf claim", ErrInvalidToken)
		}

		nbfTime = unixSecondsToTime(nbfVal)
		if now.Add(v.clockSkew).Before(nbfTime) {
			return VerifiedClaims{}, fmt.Errorf("%w: valid from %s", ErrTokenNotYetValid, nbfTime.UTC().Format(time.RFC3339))
		}
	}

	var iatTime time.Time

	if iatVal, iatPresent, iatOK := parseNumericClaim(rawClaims, "iat"); iatPresent && iatOK && iatVal > 0 {
		iatTime = unixSecondsToTime(iatVal)
	}

	expectedAud := strings.TrimSpace(opts.ExpectedAudience)
	if expectedAud == "" {
		expectedAud = v.expectedResource
	}

	audiences, audErr := parseAudienceClaim(rawClaims)
	if !opts.SkipAudienceCheck {
		if audErr != nil {
			return VerifiedClaims{}, audErr
		}

		if !slices.Contains(audiences, expectedAud) {
			return VerifiedClaims{}, fmt.Errorf("%w: expected %q in %v", ErrInvalidAudience, expectedAud, audiences)
		}
	}

	return VerifiedClaims{
		Issuer:          iss,
		UpstreamIssuer:  stringClaim(rawClaims, "upstream_iss"),
		Subject:         sub,
		Audience:        audiences,
		Scopes:          parseScopesClaim(rawClaims),
		ClientID:        stringClaim(rawClaims, "client_id"),
		SessionID:       stringClaim(rawClaims, "sid"),
		JTI:             stringClaim(rawClaims, "jti"),
		ExpiresAt:       expTime,
		IssuedAt:        iatTime,
		NotBefore:       nbfTime,
		AMR:             parseStringSliceClaim(rawClaims, "amr"),
		SignInMethod:    stringClaim(rawClaims, SignInMethodClaim),
		AuthorizedParty: stringClaim(rawClaims, "azp"),
		RawClaims:       rawClaims,
	}, nil
}

// Warm pre-fetches and caches JWKS keys when no fresh key set is cached.
func (v *JWKSValidator) Warm(ctx context.Context) error {
	if v.jwksURI == "" {
		return nil
	}

	v.mu.Lock()

	if len(v.keys) > 0 && v.now().Sub(v.fetchedAt) < v.cacheTTL {
		v.mu.Unlock()
		return nil
	}

	keys, err := v.refreshKeysLocked(ctx)
	if err != nil {
		return err
	}

	if len(keys) == 0 {
		return fmt.Errorf("%w: jwks contains no usable Ed25519 signing keys", ErrJWKSFetchFailed)
	}

	return nil
}

func (v *JWKSValidator) lookupKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	if v.staticKeys != nil {
		if pub, ok := v.staticKeys[kid]; ok {
			return pub, nil
		}

		if v.jwksURI == "" {
			return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, kid)
		}
	}

	v.mu.Lock()

	if v.keys != nil && v.now().Sub(v.fetchedAt) < v.cacheTTL {
		if pub, ok := v.keys[kid]; ok {
			v.mu.Unlock()
			return pub, nil
		}
	}

	keys, err := v.refreshKeysLocked(ctx)
	if err != nil {
		return nil, err
	}

	if pub, ok := keys[kid]; ok {
		return pub, nil
	}

	return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, kid)
}

// refreshKeysLocked coalesces concurrent JWKS fetches. Callers must hold v.mu;
// refreshKeysLocked always releases v.mu before returning.
func (v *JWKSValidator) refreshKeysLocked(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	if v.inflight != nil {
		refresh := v.inflight
		v.mu.Unlock()

		select {
		case <-refresh.done:
		case <-ctx.Done():
			return nil, transientJWKSFetchError{err: fmt.Errorf("%w: %w", ErrJWKSFetchFailed, ctx.Err())}
		}

		if refresh.err != nil {
			return nil, refresh.err
		}

		return refresh.keys, nil
	}

	refresh := &jwksRefresh{done: make(chan struct{})}
	v.inflight = refresh
	v.mu.Unlock()

	keys, fetchErr := v.fetchJWKS(ctx)

	v.mu.Lock()
	refresh.keys = keys
	refresh.err = fetchErr

	if fetchErr == nil {
		v.keys = keys
		v.fetchedAt = v.now()
	}

	v.inflight = nil

	close(refresh.done)
	v.mu.Unlock()

	if fetchErr != nil {
		return nil, fetchErr
	}

	return keys, nil
}

type jwkSet struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	X   string `json:"x"`
}

func (v *JWKSValidator) fetchJWKS(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %w", ErrJWKSFetchFailed, err)
	}

	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, transientJWKSFetchError{err: fmt.Errorf("%w: %w", ErrJWKSFetchFailed, err)}
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		if resp.StatusCode != http.StatusOK && !isTransientJWKSStatus(resp.StatusCode) {
			return nil, fmt.Errorf("%w: HTTP %d: read response: %w", ErrJWKSFetchFailed, resp.StatusCode, err)
		}

		readErr := fmt.Errorf("%w: read response: %w", ErrJWKSFetchFailed, err)
		if errors.Is(err, errResponseTooLarge) {
			return nil, readErr
		}

		return nil, transientJWKSFetchError{err: readErr}
	}

	if resp.StatusCode != http.StatusOK {
		statusErr := fmt.Errorf("%w: HTTP %d: %s", ErrJWKSFetchFailed, resp.StatusCode, sanitizeBodySnippet(body))
		if isTransientJWKSStatus(resp.StatusCode) {
			return nil, transientJWKSFetchError{err: statusErr}
		}

		return nil, statusErr
	}

	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("%w: decode JSON: %w", ErrJWKSFetchFailed, err)
	}

	keys := make(map[string]ed25519.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != jwkKtyOKP || k.Crv != jwkCrvEd25519 || k.Kid == "" || k.Kid != strings.TrimSpace(k.Kid) {
			continue
		}

		if k.Alg != "" && k.Alg != jwtAlgEdDSA {
			continue
		}

		if k.Use != "" && k.Use != "sig" {
			continue
		}

		pubBytes, err := decodeBase64URL(k.X)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			continue
		}

		keys[k.Kid] = ed25519.PublicKey(pubBytes)
	}

	return keys, nil
}

func decodeBase64URL(s string) ([]byte, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(s), "=")

	b, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode base64url: %w", err)
	}

	return b, nil
}

func parseAudienceClaim(claims map[string]any) ([]string, error) {
	raw, ok := claims["aud"]
	if !ok || raw == nil {
		return nil, ErrInvalidAudience
	}

	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil, ErrInvalidAudience
		}

		return []string{s}, nil
	case []any:
		if len(v) == 0 {
			return nil, ErrInvalidAudience
		}

		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, isStr := elem.(string)
			if !isStr || strings.TrimSpace(s) == "" {
				return nil, ErrInvalidAudience
			}

			out = append(out, s)
		}

		return out, nil
	default:
		return nil, ErrInvalidAudience
	}
}

func parseNumericClaim(claims map[string]any, key string) (val float64, present bool, ok bool) {
	raw, present := claims[key]
	if !present || raw == nil {
		return 0, false, true
	}

	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, true, false
		}

		return v, true, true
	case int64:
		return float64(v), true, true
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, true, false
		}

		return f, true, true
	default:
		return 0, true, false
	}
}

func unixSecondsToTime(sec float64) time.Time {
	whole, frac := math.Modf(sec)
	return time.Unix(int64(whole), int64(frac*float64(time.Second))).UTC()
}

func stringClaim(claims map[string]any, key string) string {
	v, _ := claims[key].(string)
	return strings.TrimSpace(v)
}

func parseScopesClaim(claims map[string]any) []string {
	if scopes := parseScopeValue(claims["scope"]); len(scopes) > 0 {
		return scopes
	}

	return parseScopeValue(claims["scp"])
}

func parseScopeValue(raw any) []string {
	switch v := raw.(type) {
	case string:
		return strings.Fields(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, ok := elem.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}

		return out
	default:
		return nil
	}
}

func parseStringSliceClaim(claims map[string]any, key string) []string {
	raw, ok := claims[key]
	if !ok || raw == nil {
		return nil
	}

	switch v := raw.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}

		return nil
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, isStr := elem.(string); isStr && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}

		return out
	default:
		return nil
	}
}
