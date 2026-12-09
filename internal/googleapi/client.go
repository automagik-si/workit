package googleapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/99designs/keyring"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/option"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/secrets"
)

const defaultHTTPTimeout = 30 * time.Second

// httpTimeoutEnv overrides the time to wait for response headers on API calls.
const httpTimeoutEnv = "WK_HTTP_TIMEOUT"

var (
	readClientCredentials = config.ReadClientCredentialsFor
	openSecretsStore      = secrets.OpenDefault
)

func tokenSourceForAccountScopes(ctx context.Context, serviceLabel string, email string, client string, clientID string, clientSecret string, requiredScopes []string) (oauth2.TokenSource, error) {
	var store secrets.Store

	if s, err := openSecretsStore(); err != nil {
		return nil, fmt.Errorf("open secrets store: %w", err)
	} else {
		store = s
	}

	if email == "" {
		return cloudGoogleTokenSource(ctx, store, email, &AuthRequiredError{Service: serviceLabel, Client: client})
	}

	tok, err := store.GetToken(client, email)
	switch {
	case errors.Is(err, keyring.ErrKeyNotFound), err == nil && strings.TrimSpace(tok.RefreshToken) == "":
		return cloudGoogleTokenSource(ctx, store, email, &AuthRequiredError{Service: serviceLabel, Email: email, Client: client, Cause: err})
	case err != nil:
		return nil, fmt.Errorf("get token for %s: %w", email, err)
	}

	cfg := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     google.Endpoint,
		Scopes:       requiredScopes,
	}

	// Ensure refresh-token exchanges don't hang forever.
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: defaultHTTPTimeout})

	return cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}), nil
}

func cloudGoogleTokenSource(ctx context.Context, store secrets.Store, email string, localErr error) (oauth2.TokenSource, error) {
	cloud, err := cloudconn.New(ctx, store, "", nil)
	if errors.Is(err, automagikid.ErrNoSession) {
		return nil, localErr
	}

	if err != nil {
		return nil, fmt.Errorf("initialize cloud connection: %w", err)
	}

	return cloud.TokenSource(ctx, cloudconn.Google, email), nil
}

func googleOAuthTokenSource(ctx context.Context, serviceLabel, email string, scopes []string) (oauth2.TokenSource, error) {
	client, err := config.ResolveClient(ctx, email)
	if err != nil {
		return nil, fmt.Errorf("resolve client: %w", err)
	}

	creds, err := readClientCredentials(client)
	if err == nil {
		return tokenSourceForAccountScopes(ctx, serviceLabel, email, client, creds.ClientID, creds.ClientSecret, scopes)
	}
	localErr := fmt.Errorf("read credentials: %w", err)

	var missing *config.CredentialsMissingError
	if !errors.As(err, &missing) {
		return nil, localErr
	}

	store, err := openSecretsStore()
	if err != nil {
		return nil, fmt.Errorf("open secrets store: %w", err)
	}

	return cloudGoogleTokenSource(ctx, store, email, localErr)
}

func optionsForAccount(ctx context.Context, service googleauth.Service, email string) ([]option.ClientOption, error) {
	scopes, err := googleauth.Scopes(service)
	if err != nil {
		return nil, fmt.Errorf("resolve scopes: %w", err)
	}

	return optionsForAccountScopes(ctx, string(service), email, scopes)
}

func optionsForAccountScopes(ctx context.Context, serviceLabel string, email string, scopes []string) ([]option.ClientOption, error) {
	c, err := httpClientForScopes(ctx, serviceLabel, email, scopes)
	if err != nil {
		return nil, err
	}

	return []option.ClientOption{option.WithHTTPClient(c)}, nil
}

// httpClientForScopes builds an authenticated *http.Client with OAuth retry
// transport for the given service label and scopes.
func httpClientForScopes(ctx context.Context, serviceLabel string, email string, scopes []string) (*http.Client, error) {
	slog.Debug("creating HTTP client with custom scopes", "serviceLabel", serviceLabel, "email", email)

	ts, saPath, ok, err := tokenSourceForServiceAccountScopes(ctx, email, scopes)
	if err != nil {
		return nil, fmt.Errorf("service account token source: %w", err)
	}

	if ok {
		slog.Debug("using service account credentials", "email", email, "path", saPath)
	} else {
		ts, err = googleOAuthTokenSource(ctx, serviceLabel, email, scopes)
		if err != nil {
			return nil, fmt.Errorf("token source: %w", err)
		}
	}

	baseTransport := newBaseTransport()
	// Wrap with retry logic for 429 and 5xx errors
	retryTransport := NewRetryTransport(&oauth2.Transport{
		Source: ts,
		Base:   baseTransport,
	})
	// No http.Client.Timeout: it also bounds reading the response body, which
	// kills long streaming downloads (drive download/cat, gmail attachments).
	// The base transport bounds connect/TLS/header phases instead.
	c := &http.Client{Transport: retryTransport}

	slog.Debug("HTTP client with custom scopes created successfully", "serviceLabel", serviceLabel, "email", email)

	return c, nil
}

func newBaseTransport() *http.Transport {
	transport := cloneDefaultTransport()
	transport.ResponseHeaderTimeout = responseHeaderTimeout()
	// Detect dead HTTP/2 connections mid-body without capping total transfer time.
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: defaultHTTPTimeout}

	return transport
}

func responseHeaderTimeout() time.Duration {
	if v := os.Getenv(httpTimeoutEnv); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}

		slog.Warn("ignoring invalid "+httpTimeoutEnv, "value", v)
	}

	return defaultHTTPTimeout
}

func cloneDefaultTransport() *http.Transport {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok || defaultTransport == nil {
		return &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
	}

	// Clone() deep-copies TLSClientConfig, so no additional clone needed.
	transport := defaultTransport.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		return transport
	}

	if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	}

	return transport
}
