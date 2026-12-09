package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/api/calendar/v3"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/gmail/v1"
	"google.golang.org/api/option"

	"github.com/automagik-si/workit/internal/googleapi"
	"github.com/automagik-si/workit/internal/msgraph"
)

var (
	errNoConnectedAccount        = errors.New("mcp: no connected account for provider")
	errMultipleConnectedAccounts = errors.New("mcp: multiple connected accounts for provider; specify account")
)

type providerFactoryConfig struct {
	TokenStore         ProviderTokenStore
	GoogleClientID     string
	GoogleClientSecret string
	GoogleTokenURL     string
	GoogleAPIEndpoint  string
	M365ClientID       string
	M365TenantID       string
	M365AuthBaseURL    string
	M365GraphBaseURL   string
}

type providerFactory struct {
	store              ProviderTokenStore
	googleClientID     string
	googleClientSecret string
	googleTokenURL     string
	googleAPIEndpoint  string
	m365ClientID       string
	m365TenantID       string
	m365AuthBaseURL    string
	m365GraphBaseURL   string
}

func newProviderFactory(cfg providerFactoryConfig) *providerFactory {
	m365Tenant := strings.TrimSpace(cfg.M365TenantID)
	if m365Tenant == "" {
		m365Tenant = defaultM365TenantID
	}

	m365AuthBase := strings.TrimRight(strings.TrimSpace(cfg.M365AuthBaseURL), "/")
	if m365AuthBase == "" {
		m365AuthBase = defaultM365AuthBaseURL
	}

	return &providerFactory{
		store:              cfg.TokenStore,
		googleClientID:     strings.TrimSpace(cfg.GoogleClientID),
		googleClientSecret: strings.TrimSpace(cfg.GoogleClientSecret),
		googleTokenURL:     strings.TrimSpace(cfg.GoogleTokenURL),
		googleAPIEndpoint:  strings.TrimSpace(cfg.GoogleAPIEndpoint),
		m365ClientID:       strings.TrimSpace(cfg.M365ClientID),
		m365TenantID:       m365Tenant,
		m365AuthBaseURL:    m365AuthBase,
		m365GraphBaseURL:   strings.TrimRight(strings.TrimSpace(cfg.M365GraphBaseURL), "/"),
	}
}

func (f *providerFactory) resolveCredential(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (StoredCredential, error) {
	trimmed := strings.TrimSpace(account)
	if trimmed != "" {
		cred, err := f.store.Get(ctx, tenant, provider, trimmed)
		if err != nil {
			return StoredCredential{}, fmt.Errorf("load %s credential for %s: %w", provider, trimmed, err)
		}

		return cred, nil
	}

	all, err := f.store.List(ctx, tenant)
	if err != nil {
		return StoredCredential{}, fmt.Errorf("list tenant credentials: %w", err)
	}

	var matched []StoredCredential

	for _, c := range all {
		if c.Provider == provider {
			matched = append(matched, c)
		}
	}

	switch len(matched) {
	case 0:
		return StoredCredential{}, fmt.Errorf("%w (%s): connect via /connections/%s/start or workit_connect_provider", errNoConnectedAccount, provider, provider)
	case 1:
		return matched[0], nil
	default:
		return StoredCredential{}, fmt.Errorf("%w (%s)", errMultipleConnectedAccounts, provider)
	}
}

func (f *providerFactory) googleHTTPClient(
	ctx context.Context,
	tenant TenantKey,
	account string,
) (*http.Client, StoredCredential, error) {
	if f.googleClientID == "" || f.googleClientSecret == "" {
		return nil, StoredCredential{}, errProviderNotConfigured
	}

	cred, err := f.resolveCredential(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	var opts []googleapi.MCPClientOption
	if f.googleTokenURL != "" {
		opts = append(opts, googleapi.WithMCPTokenURL(f.googleTokenURL))
	}

	httpClient, err := googleapi.NewHTTPClientFromRefreshTokenWithOptions(
		ctx,
		f.googleClientID,
		f.googleClientSecret,
		cred.RefreshToken,
		cred.Scopes,
		opts...,
	)
	if err != nil {
		return nil, StoredCredential{}, fmt.Errorf("create google http client: %w", err)
	}

	return httpClient, cred, nil
}

func (f *providerFactory) driveService(ctx context.Context, tenant TenantKey, account string) (*drive.Service, StoredCredential, error) {
	hc, cred, err := f.googleHTTPClient(ctx, tenant, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if f.googleAPIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
	}

	svc, err := drive.NewService(ctx, opts...)
	if err != nil {
		return nil, StoredCredential{}, fmt.Errorf("create drive service: %w", err)
	}

	return svc, cred, nil
}

func (f *providerFactory) gmailService(ctx context.Context, tenant TenantKey, account string) (*gmail.Service, StoredCredential, error) {
	hc, cred, err := f.googleHTTPClient(ctx, tenant, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if f.googleAPIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
	}

	svc, err := gmail.NewService(ctx, opts...)
	if err != nil {
		return nil, StoredCredential{}, fmt.Errorf("create gmail service: %w", err)
	}

	return svc, cred, nil
}

func (f *providerFactory) calendarService(ctx context.Context, tenant TenantKey, account string) (*calendar.Service, StoredCredential, error) {
	hc, cred, err := f.googleHTTPClient(ctx, tenant, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if f.googleAPIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
	}

	svc, err := calendar.NewService(ctx, opts...)
	if err != nil {
		return nil, StoredCredential{}, fmt.Errorf("create calendar service: %w", err)
	}

	return svc, cred, nil
}

func (f *providerFactory) m365Client(ctx context.Context, tenant TenantKey, account string) (*msgraph.Client, StoredCredential, error) {
	if f.m365ClientID == "" {
		return nil, StoredCredential{}, errProviderNotConfigured
	}

	cred, err := f.resolveCredential(ctx, tenant, ProviderM365, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	base := f.m365AuthBaseURL + "/" + url.PathEscape(f.m365TenantID) + "/oauth2/v2.0"
	oauthCfg := oauth2.Config{
		ClientID: f.m365ClientID,
		Endpoint: oauth2.Endpoint{
			AuthURL:  base + "/authorize",
			TokenURL: base + "/token",
		},
		Scopes: append([]string(nil), cred.Scopes...),
	}

	tokenCtx := context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: defaultJWKSHTTPTime})
	baseTS := oauthCfg.TokenSource(tokenCtx, &oauth2.Token{RefreshToken: cred.RefreshToken})
	ts := &persistingM365TokenSource{
		base:  baseTS,
		store: f.store,
		cred:  cred,
	}

	var opts []msgraph.Option
	if f.m365GraphBaseURL != "" {
		opts = append(opts, msgraph.WithBaseURL(f.m365GraphBaseURL))
	}

	return msgraph.NewClientWithTokenSource(ts, opts...), cred, nil
}

type persistingM365TokenSource struct {
	base  oauth2.TokenSource
	store ProviderTokenStore
	mu    sync.Mutex
	cred  StoredCredential
}

func (p *persistingM365TokenSource) Token() (*oauth2.Token, error) {
	tok, err := p.base.Token()
	if err != nil {
		return nil, fmt.Errorf("refresh m365 token: %w", err)
	}

	if trimmed := strings.TrimSpace(tok.RefreshToken); trimmed != "" {
		p.mu.Lock()

		changed := trimmed != p.cred.RefreshToken
		if changed {
			updated := p.cred
			updated.RefreshToken = trimmed
			updated.UpdatedAt = time.Now().UTC()

			if putErr := p.store.Put(context.Background(), updated); putErr == nil {
				p.cred = updated
			}
		}

		p.mu.Unlock()
	}

	return tok, nil
}
