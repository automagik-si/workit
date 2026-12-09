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
	tokenURL string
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

	baseTransport := newBaseTransport()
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

	cfg := mcpClientConfig{}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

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

	// Ensure refresh-token exchanges don't hang forever.
	tokenCtx := context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: defaultHTTPTimeout})

	return oauthCfg.TokenSource(tokenCtx, &oauth2.Token{RefreshToken: refreshToken}), nil
}
