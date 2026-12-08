package automagikid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultIssuer is the canonical id.automagik.si OIDC issuer URL.
	DefaultIssuer = "https://id.automagik.si/api/auth"
	// DefaultDeviceAuthEndpoint is the fallback RFC 8628 device authorization endpoint for id.automagik.si.
	DefaultDeviceAuthEndpoint = "https://id.automagik.si/api/auth/device/code"
	// DefaultResourceURL is the canonical Workit MCP RFC 8707 resource identifier.
	DefaultResourceURL = "https://workit.automagik.si"
	// DefaultCLIClientID is the pre-registered public OAuth client ID for the Workit CLI.
	DefaultCLIClientID = "workit-cli"
	// ClientName is the secrets.Store client namespace for id.automagik.si sessions.
	ClientName = "automagik-id"

	// DefaultScopeRead is the read-only Workit MCP scope.
	DefaultScopeRead = "workit:read"
	// DefaultScopeWrite is the read-write Workit MCP scope.
	DefaultScopeWrite = "workit:write"

	// DefaultHTTPTimeout is the default timeout for OIDC discovery and JWKS HTTP requests.
	DefaultHTTPTimeout = 10 * time.Second
	// DefaultClockSkew is the allowed clock skew when validating JWT exp and nbf claims.
	DefaultClockSkew = 30 * time.Second
	// DefaultJWKSTTL is the in-memory JWKS cache TTL.
	DefaultJWKSTTL = 5 * time.Minute

	maxDiscoveryResponseBytes = 1 << 20
	maxErrorSnippetBytes      = 512
)

var (
	// ErrDiscoveryFailed indicates an OIDC discovery request or document validation failure.
	ErrDiscoveryFailed = errors.New("oidc discovery failed")
	// ErrIssuerMismatch indicates the discovered issuer does not match the configured issuer.
	ErrIssuerMismatch = errors.New("oidc discovery issuer mismatch")
)

// DiscoveryDocument represents an OIDC Provider Configuration document.
type DiscoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	DeviceAuthorizationEndpoint       string   `json:"device_authorization_endpoint,omitempty"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI                           string   `json:"jwks_uri"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	AuthResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ClaimsSupported                   []string `json:"claims_supported,omitempty"`
}

// DiscoveryOption configures OIDC discovery behavior.
type DiscoveryOption func(*discoveryOptions)

type discoveryOptions struct {
	httpClient                 *http.Client
	deviceAuthEndpointOverride string
}

// WithDiscoveryHTTPClient sets a custom HTTP client for OIDC discovery.
func WithDiscoveryHTTPClient(client *http.Client) DiscoveryOption {
	return func(o *discoveryOptions) {
		o.httpClient = client
	}
}

// WithDeviceAuthEndpointOverride overrides the discovered device_authorization_endpoint.
func WithDeviceAuthEndpointOverride(endpoint string) DiscoveryOption {
	return func(o *discoveryOptions) {
		o.deviceAuthEndpointOverride = strings.TrimSpace(endpoint)
	}
}

// Discover fetches and validates the OIDC discovery document for issuer.
func Discover(ctx context.Context, issuer string, opts ...DiscoveryOption) (DiscoveryDocument, error) {
	options := discoveryOptions{}

	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	targetIssuer := strings.TrimRight(strings.TrimSpace(issuer), "/")
	if targetIssuer == "" {
		targetIssuer = DefaultIssuer
	}

	parsedIssuer, err := url.Parse(targetIssuer)
	if err != nil || (parsedIssuer.Scheme != "http" && parsedIssuer.Scheme != "https") || parsedIssuer.Host == "" {
		return DiscoveryDocument{}, fmt.Errorf("%w: invalid issuer URL %q", ErrDiscoveryFailed, targetIssuer)
	}

	httpClient := options.httpClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultHTTPTimeout}
	}

	discoveryURL := targetIssuer + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return DiscoveryDocument{}, fmt.Errorf("%w: build request: %w", ErrDiscoveryFailed, err)
	}

	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return DiscoveryDocument{}, fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return DiscoveryDocument{}, fmt.Errorf("%w: read response: %w", ErrDiscoveryFailed, err)
	}

	if resp.StatusCode != http.StatusOK {
		return DiscoveryDocument{}, fmt.Errorf("%w: HTTP %d: %s", ErrDiscoveryFailed, resp.StatusCode, sanitizeBodySnippet(body))
	}

	var doc DiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return DiscoveryDocument{}, fmt.Errorf("%w: decode JSON: %w", ErrDiscoveryFailed, err)
	}

	docIssuer := strings.TrimRight(strings.TrimSpace(doc.Issuer), "/")
	if docIssuer == "" {
		return DiscoveryDocument{}, fmt.Errorf("%w: missing issuer in discovery document", ErrDiscoveryFailed)
	}

	if docIssuer != targetIssuer {
		return DiscoveryDocument{}, fmt.Errorf("%w: got %q, want %q", ErrIssuerMismatch, doc.Issuer, targetIssuer)
	}

	if strings.TrimSpace(doc.AuthorizationEndpoint) == "" {
		return DiscoveryDocument{}, fmt.Errorf("%w: missing authorization_endpoint", ErrDiscoveryFailed)
	}

	if strings.TrimSpace(doc.TokenEndpoint) == "" {
		return DiscoveryDocument{}, fmt.Errorf("%w: missing token_endpoint", ErrDiscoveryFailed)
	}

	if strings.TrimSpace(doc.JWKSURI) == "" {
		return DiscoveryDocument{}, fmt.Errorf("%w: missing jwks_uri", ErrDiscoveryFailed)
	}

	if options.deviceAuthEndpointOverride != "" {
		doc.DeviceAuthorizationEndpoint = options.deviceAuthEndpointOverride
	} else if strings.TrimSpace(doc.DeviceAuthorizationEndpoint) == "" && doc.Issuer == DefaultIssuer {
		doc.DeviceAuthorizationEndpoint = DefaultDeviceAuthEndpoint
	}

	return doc, nil
}

var errResponseTooLarge = errors.New("response body exceeds maximum allowed size")

func readBoundedBody(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDiscoveryResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	if int64(len(data)) > maxDiscoveryResponseBytes {
		return nil, fmt.Errorf("%w (%d bytes)", errResponseTooLarge, maxDiscoveryResponseBytes)
	}

	return data, nil
}

func sanitizeBodySnippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if s == "" {
		return "(empty response)"
	}

	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxErrorSnippetBytes {
		return s[:maxErrorSnippetBytes] + "..."
	}

	return s
}
