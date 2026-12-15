package googleapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

var (
	errMissingMCPClientID     = errors.New("googleapi: client id is required")
	errMissingMCPClientSecret = errors.New("googleapi: client secret is required")
	errMissingMCPRefreshToken = errors.New("googleapi: refresh token is required")
)

type mcpClientConfig struct {
	tokenURL      string
	baseTransport http.RoundTripper
	noRedirects   bool
}

// MCPClientOption configures NewHTTPClientFromRefreshTokenWithOptions.
type MCPClientOption func(*mcpClientConfig)

// WithMCPTokenURL overrides the OAuth2 token endpoint URL (primarily for tests).
func WithMCPTokenURL(tokenURL string) MCPClientOption {
	return func(cfg *mcpClientConfig) {
		if trimmed := strings.TrimSpace(tokenURL); trimmed != "" {
			cfg.tokenURL = trimmed
		}
	}
}

// NewHTTPClientFromRefreshToken builds an authenticated *http.Client from an
// explicit OAuth client and refresh token without reading local config or keyring.
func NewHTTPClientFromRefreshToken(
	ctx context.Context,
	clientID string,
	clientSecret string,
	refreshToken string,
	scopes []string,
) (*http.Client, error) {
	return NewHTTPClientFromRefreshTokenWithOptions(ctx, clientID, clientSecret, refreshToken, scopes)
}

// NewHTTPClientFromRefreshTokenWithOptions builds an authenticated *http.Client
// from an explicit OAuth client and refresh token with optional overrides.
func NewHTTPClientFromRefreshTokenWithOptions(
	ctx context.Context,
	clientID string,
	clientSecret string,
	refreshToken string,
	scopes []string,
	opts ...MCPClientOption,
) (*http.Client, error) {
	ts, err := NewRefreshTokenSource(ctx, clientID, clientSecret, refreshToken, scopes, opts...)
	if err != nil {
		return nil, err
	}

	cfg := resolveMCPClientConfig(opts)

	baseTransport := cfg.baseTransport
	if baseTransport == nil {
		baseTransport = newBaseTransport()
	}

	retryTransport := NewRetryTransport(&oauth2.Transport{
		Source: ts,
		Base:   baseTransport,
	})

	return &http.Client{Transport: retryTransport}, nil
}

// NewRefreshTokenSource uses explicit OAuth credentials without consulting the local keyring.
func NewRefreshTokenSource(
	ctx context.Context, clientID, clientSecret, refreshToken string, scopes []string, opts ...MCPClientOption,
) (oauth2.TokenSource, error) {
	if strings.TrimSpace(clientID) == "" {
		return nil, errMissingMCPClientID
	}

	if strings.TrimSpace(clientSecret) == "" {
		return nil, errMissingMCPClientSecret
	}

	if strings.TrimSpace(refreshToken) == "" {
		return nil, errMissingMCPRefreshToken
	}

	cfg := resolveMCPClientConfig(opts)

	endpoint := google.Endpoint
	if cfg.tokenURL != "" {
		endpoint.TokenURL = cfg.tokenURL
	}

	oauthCfg := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     endpoint,
		Scopes:       append([]string(nil), scopes...),
	}

	// Ensure refresh-token exchanges don't hang forever while reusing any
	// shared credential-free base transport pool.
	tokenClient := &http.Client{Timeout: defaultHTTPTimeout}
	if cfg.baseTransport != nil {
		tokenClient.Transport = cfg.baseTransport
	}

	if cfg.noRedirects {
		tokenClient.CheckRedirect = func(*http.Request, []*http.Request) error {
			return ErrRedirectNotAllowed
		}
	}

	tokenCtx := context.WithValue(ctx, oauth2.HTTPClient, tokenClient)

	return oauthCfg.TokenSource(tokenCtx, &oauth2.Token{RefreshToken: refreshToken}), nil
}

// NewBaseTransport returns a cloned credential-free *http.Transport suitable
// for reuse across request-scoped OAuth clients.
func NewBaseTransport() *http.Transport {
	return newBaseTransport()
}

// WithMCPBaseTransport reuses a shared credential-free base transport for both
// OAuth token refreshes and upstream Google API requests.
func WithMCPBaseTransport(rt http.RoundTripper) MCPClientOption {
	return func(cfg *mcpClientConfig) {
		if rt != nil {
			cfg.baseTransport = rt
		}
	}
}

// ErrRedirectNotAllowed indicates an HTTP redirect was blocked by policy.
var ErrRedirectNotAllowed = errors.New("googleapi: redirects are not allowed")

// WithMCPNoRedirects configures the refresh-token HTTP client to reject all
// 3xx redirects (including same-host redirects). Intended for write dispatch.
func WithMCPNoRedirects() MCPClientOption {
	return func(cfg *mcpClientConfig) {
		cfg.noRedirects = true
	}
}

func resolveMCPClientConfig(opts []MCPClientOption) mcpClientConfig {
	var cfg mcpClientConfig

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return cfg
}
