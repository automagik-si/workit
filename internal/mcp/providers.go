package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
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
	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/msgraph"
)

var (
	errNoConnectedAccount        = errors.New("mcp: no connected account for provider")
	errMultipleConnectedAccounts = errors.New("mcp: multiple connected accounts for provider; specify account")
)

type providerFactoryConfig struct {
	TokenStore         ProviderTokenStore
	GrantStore         GrantStore
	GrantUseResolver   GrantUseResolver
	CustodyPolicy      CustodyPolicy
	GoogleClientID     string
	GoogleClientSecret string
	GoogleTokenURL     string
	GoogleAPIEndpoint  string
	M365ClientID       string
	M365TenantID       string
	M365AuthBaseURL    string
	M365GraphBaseURL   string
	Now                func() time.Time
}

type providerFactory struct {
	store                    ProviderTokenStore
	grants                   GrantStore
	grantUse                 GrantUseResolver
	policy                   CustodyPolicy
	nowFn                    func() time.Time
	googleClientID           string
	googleClientSecret       string
	googleTokenURL           string
	googleAPIEndpoint        string
	googleBaseTransport      *http.Transport
	googleWriteBaseTransport http.RoundTripper
	m365ClientID             string
	m365TenantID             string
	m365AuthBaseURL          string
	m365GraphBaseURL         string
	lockSeed                 maphash.Seed
	credentialLocks          [64]sync.Mutex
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

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &providerFactory{
		store:               cfg.TokenStore,
		grants:              cfg.GrantStore,
		grantUse:            cfg.GrantUseResolver,
		policy:              cfg.CustodyPolicy,
		nowFn:               nowFn,
		lockSeed:            maphash.MakeSeed(),
		googleClientID:      strings.TrimSpace(cfg.GoogleClientID),
		googleClientSecret:  strings.TrimSpace(cfg.GoogleClientSecret),
		googleTokenURL:      strings.TrimSpace(cfg.GoogleTokenURL),
		googleAPIEndpoint:   strings.TrimSpace(cfg.GoogleAPIEndpoint),
		googleBaseTransport: googleapi.NewBaseTransport(),
		m365ClientID:        strings.TrimSpace(cfg.M365ClientID),
		m365TenantID:        m365Tenant,
		m365AuthBaseURL:     m365AuthBase,
		m365GraphBaseURL:    strings.TrimRight(strings.TrimSpace(cfg.M365GraphBaseURL), "/"),
	}
}

func (f *providerFactory) providerConfigured(provider Provider) bool {
	switch provider {
	case ProviderGoogle:
		return f.googleClientID != "" && f.googleClientSecret != ""
	case ProviderM365:
		return f.m365ClientID != ""
	default:
		return false
	}
}

func (f *providerFactory) checkAccountNotSealed(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) error {
	if f.grants == nil {
		return nil
	}

	_, err := f.grants.GetGrantByAccount(ctx, tenant, provider, account)
	if err == nil {
		return errSealedGrantUnlockRequired
	}

	if errors.Is(err, errGrantNotFound) {
		return nil
	}

	return fmt.Errorf("check sealed grant for %s %s: %w", provider, account, err)
}

func (f *providerFactory) hasProviderSealedGrant(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
) (bool, error) {
	if f.grants == nil {
		return false, nil
	}

	heads, err := f.grants.ListGrantsByOwner(ctx, tenant)
	if err != nil {
		return false, fmt.Errorf("list sealed grants for %s: %w", provider, err)
	}

	for _, head := range heads {
		if head.Provider == provider {
			return true, nil
		}
	}

	return false, nil
}

func (f *providerFactory) resolveCredential(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (StoredCredential, error) {
	trimmed := strings.TrimSpace(account)
	if trimmed != "" {
		if err := f.checkAccountNotSealed(ctx, tenant, provider, trimmed); err != nil {
			return StoredCredential{}, err
		}

		if f.policy.SealedOnly {
			return StoredCredential{}, errSharedCustodyDisabled
		}

		cred, err := f.store.Get(ctx, tenant, provider, trimmed)
		if err != nil {
			return StoredCredential{}, fmt.Errorf("load %s credential for %s: %w", provider, trimmed, err)
		}

		return cred, nil
	}

	hasSealed, sealedErr := f.hasProviderSealedGrant(ctx, tenant, provider)
	if sealedErr != nil {
		return StoredCredential{}, sealedErr
	}

	if hasSealed {
		return StoredCredential{}, errSealedGrantUnlockRequired
	}

	if f.policy.SealedOnly {
		return StoredCredential{}, errSharedCustodyDisabled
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
		accounts := make([]string, 0, len(matched))
		for _, cred := range matched {
			accounts = append(accounts, cred.Account)
		}

		return StoredCredential{}, &ambiguousConnectionError{accounts: accounts}
	}
}

type ambiguousConnectionError struct {
	accounts []string
}

func (e *ambiguousConnectionError) Error() string { return errMultipleConnectedAccounts.Error() }

func (e *ambiguousConnectionError) Unwrap() error { return errMultipleConnectedAccounts }

func (f *providerFactory) credentialLock(tenant TenantKey, provider Provider, account string) *sync.Mutex {
	key := credentialAAD(tenant.normalized(), provider, strings.ToLower(strings.TrimSpace(account)))
	return &f.credentialLocks[maphash.Bytes(f.lockSeed, key)%uint64(len(f.credentialLocks))]
}

func (f *providerFactory) snapshotGoogleCredential(
	ctx context.Context,
	tenant TenantKey,
	account string,
	captureGen func(account string) uint64,
) (StoredCredential, uint64, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return StoredCredential{}, 0, providerNotConfiguredErr(ProviderGoogle)
	}

	targetAccount := strings.TrimSpace(account)
	if targetAccount == "" {
		resolved, err := f.resolveCredential(ctx, tenant, ProviderGoogle, "")
		if err != nil {
			return StoredCredential{}, 0, err
		}

		targetAccount = resolved.Account
	}

	lock := f.credentialLock(tenant, ProviderGoogle, targetAccount)

	lock.Lock()
	defer lock.Unlock()

	if err := f.checkAccountNotSealed(ctx, tenant, ProviderGoogle, targetAccount); err != nil {
		return StoredCredential{}, 0, err
	}

	if f.policy.SealedOnly {
		return StoredCredential{}, 0, errSharedCustodyDisabled
	}

	cred, err := f.store.Get(ctx, tenant, ProviderGoogle, targetAccount)
	if err != nil {
		if errors.Is(err, ErrCredentialNotFound) && strings.TrimSpace(account) == "" {
			return StoredCredential{}, 0, fmt.Errorf(
				"%w (%s): connect via /connections/%s/start or workit_connect_provider",
				errNoConnectedAccount,
				ProviderGoogle,
				ProviderGoogle,
			)
		}

		return StoredCredential{}, 0, fmt.Errorf("load %s credential for %s: %w", ProviderGoogle, targetAccount, err)
	}

	var expectedGen uint64
	if captureGen != nil {
		expectedGen = captureGen(cred.Account)
	}

	return cred, expectedGen, nil
}

func (f *providerFactory) snapshotGoogleDoctorCredential(
	ctx context.Context,
	tenant TenantKey,
	account string,
) (StoredCredential, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return StoredCredential{}, providerNotConfiguredErr(ProviderGoogle)
	}

	targetAccount := strings.TrimSpace(account)
	if targetAccount == "" {
		resolved, err := f.resolveCredential(ctx, tenant, ProviderGoogle, "")
		if err != nil {
			return StoredCredential{}, err
		}

		targetAccount = resolved.Account
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return StoredCredential{}, fmt.Errorf("load %s credential for %s: %w", ProviderGoogle, targetAccount, ctxErr)
	}

	type snapshotResult struct {
		cred StoredCredential
		err  error
	}

	resCh := make(chan snapshotResult, 1)

	go func() {
		lock := f.credentialLock(tenant, ProviderGoogle, targetAccount)

		lock.Lock()
		defer lock.Unlock()

		if ctxErr := ctx.Err(); ctxErr != nil {
			resCh <- snapshotResult{err: fmt.Errorf("load %s credential for %s: %w", ProviderGoogle, targetAccount, ctxErr)}
			return
		}

		if sealedErr := f.checkAccountNotSealed(ctx, tenant, ProviderGoogle, targetAccount); sealedErr != nil {
			resCh <- snapshotResult{err: sealedErr}
			return
		}

		if f.policy.SealedOnly {
			resCh <- snapshotResult{err: errSharedCustodyDisabled}
			return
		}

		cred, err := f.store.Get(ctx, tenant, ProviderGoogle, targetAccount)
		if err != nil {
			if errors.Is(err, ErrCredentialNotFound) && strings.TrimSpace(account) == "" {
				resCh <- snapshotResult{err: fmt.Errorf(
					"%w (%s): connect via /connections/%s/start or workit_connect_provider",
					errNoConnectedAccount,
					ProviderGoogle,
					ProviderGoogle,
				)}

				return
			}

			resCh <- snapshotResult{err: fmt.Errorf("load %s credential for %s: %w", ProviderGoogle, targetAccount, err)}

			return
		}

		resCh <- snapshotResult{cred: cred}
	}()

	select {
	case res := <-resCh:
		return res.cred, res.err
	case <-ctx.Done():
		return StoredCredential{}, fmt.Errorf("load %s credential for %s: %w", ProviderGoogle, targetAccount, ctx.Err())
	}
}

func (f *providerFactory) googleDoctorHTTPClient(
	ctx context.Context,
	cred StoredCredential,
) (*http.Client, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, providerNotConfiguredErr(ProviderGoogle)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("acquire google doctor access token: %w", ctxErr)
	}

	opts := []googleapi.MCPClientOption{
		googleapi.WithMCPBaseTransport(f.googleBaseTransport),
	}
	if f.googleTokenURL != "" {
		opts = append(opts, googleapi.WithMCPTokenURL(f.googleTokenURL))
	}

	ts, err := googleapi.NewRefreshTokenSource(
		ctx,
		f.googleClientID,
		f.googleClientSecret,
		cred.RefreshToken,
		cred.Scopes,
		opts...,
	)
	if err != nil {
		return nil, fmt.Errorf("create google doctor token source: %w", err)
	}

	tok, err := ts.Token()
	if err != nil {
		return nil, fmt.Errorf("acquire google doctor access token: %w", err)
	}

	baseTransport := f.googleBaseTransport
	if baseTransport == nil {
		baseTransport = googleapi.NewBaseTransport()
	}

	return &http.Client{
		Transport: &oauth2.Transport{
			Source: oauth2.StaticTokenSource(tok),
			Base:   baseTransport,
		},
	}, nil
}

func (f *providerFactory) googleHTTPClientFromCredential(
	ctx context.Context,
	cred StoredCredential,
) (*http.Client, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, providerNotConfiguredErr(ProviderGoogle)
	}

	opts := []googleapi.MCPClientOption{
		googleapi.WithMCPBaseTransport(f.googleBaseTransport),
	}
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
		return nil, fmt.Errorf("create google http client: %w", err)
	}

	return httpClient, nil
}

func (f *providerFactory) googleHTTPClient(
	ctx context.Context,
	tenant TenantKey,
	account string,
) (*http.Client, StoredCredential, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, StoredCredential{}, providerNotConfiguredErr(ProviderGoogle)
	}

	cred, err := f.resolveCredential(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	httpClient, err := f.googleHTTPClientFromCredential(ctx, cred)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	return httpClient, cred, nil
}

// googleReadHTTPClient builds one request-scoped *http.Client backed by the
// factory's shared credential-free base transport pool and a single reusable
// TokenSource for concurrent reads within one workit_read batch.
func (f *providerFactory) googleReadHTTPClient(
	ctx context.Context,
	cred StoredCredential,
	checkRedirect func(*http.Request, []*http.Request) error,
) (*http.Client, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, providerNotConfiguredErr(ProviderGoogle)
	}

	opts := []googleapi.MCPClientOption{
		googleapi.WithMCPBaseTransport(f.googleBaseTransport),
	}
	if f.googleTokenURL != "" {
		opts = append(opts, googleapi.WithMCPTokenURL(f.googleTokenURL))
	}

	ts, err := googleapi.NewRefreshTokenSource(
		ctx,
		f.googleClientID,
		f.googleClientSecret,
		cred.RefreshToken,
		cred.Scopes,
		opts...,
	)
	if err != nil {
		return nil, fmt.Errorf("create google read token source: %w", err)
	}

	return &http.Client{
		Transport: &oauth2.Transport{
			Source: oauth2.ReuseTokenSource(nil, ts),
			Base:   f.googleBaseTransport,
		},
		CheckRedirect: checkRedirect,
	}, nil
}

func (f *providerFactory) writeBaseTransport() http.RoundTripper {
	if f.googleWriteBaseTransport != nil {
		return f.googleWriteBaseTransport
	}

	if f.googleBaseTransport != nil {
		return f.googleBaseTransport
	}

	return googleapi.NewBaseTransport()
}

// googleWriteRefreshToken exchanges a stored Google refresh token against the
// pinned Google token endpoint with redirects disabled and no RetryTransport.
func (f *providerFactory) googleWriteRefreshToken(
	ctx context.Context,
	cred StoredCredential,
) (*oauth2.Token, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, providerNotConfiguredErr(ProviderGoogle)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("refresh google write token: %w", ctxErr)
	}

	// Pin refresh to google.Endpoint.TokenURL (never honor googleTokenURL overrides).
	ts, err := googleapi.NewRefreshTokenSource(
		ctx,
		f.googleClientID,
		f.googleClientSecret,
		cred.RefreshToken,
		cred.Scopes,
		googleapi.WithMCPBaseTransport(f.writeBaseTransport()),
		googleapi.WithMCPNoRedirects(),
	)
	if err != nil {
		return nil, fmt.Errorf("create google write token source: %w", err)
	}

	tok, err := ts.Token()
	if err != nil {
		return nil, fmt.Errorf("refresh google write token: %w", err)
	}

	return tok, nil
}

// googleAccessTokenHTTPClient builds an operation-local, access-token-only
// *http.Client with no refreshing oauth2.TokenSource and no global token cache.
func (f *providerFactory) googleAccessTokenHTTPClient(
	ctx context.Context,
	accessToken string,
	checkRedirect func(*http.Request, []*http.Request) error,
) (*http.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("create google access token client: %w", err)
	}

	trimmed := strings.TrimSpace(accessToken)
	if trimmed == "" {
		return nil, errInvalidAccessToken
	}

	baseTransport := f.googleBaseTransport
	if baseTransport == nil {
		baseTransport = googleapi.NewBaseTransport()
	}

	return &http.Client{
		Transport: &staticBearerTransport{
			accessToken: trimmed,
			base:        baseTransport,
		},
		CheckRedirect: checkRedirect,
	}, nil
}

// m365AccessTokenClient builds an operation-local, access-token-only Microsoft
// Graph client with no refreshing oauth2.TokenSource and no global token cache.
func (f *providerFactory) m365AccessTokenClient(
	ctx context.Context,
	accessToken string,
) (*msgraph.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("create m365 access token client: %w", err)
	}

	trimmed := strings.TrimSpace(accessToken)
	if trimmed == "" {
		return nil, errInvalidAccessToken
	}

	hc := &http.Client{
		Transport: &staticBearerTransport{
			accessToken: trimmed,
			base: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				ResponseHeaderTimeout: defaultJWKSHTTPTime,
			},
		},
	}

	opts := []msgraph.Option{msgraph.WithHTTPClient(hc)}
	if f.m365GraphBaseURL != "" {
		opts = append(opts, msgraph.WithBaseURL(f.m365GraphBaseURL))
	}

	return msgraph.NewClientWithTokenSource(nil, opts...), nil
}

// useGrant invokes the configured constrained GrantUseResolver for a sealed grant.
func (f *providerFactory) useGrant(ctx context.Context, req GrantUseRequest) (GrantUseResult, error) {
	if f.grantUse == nil {
		return GrantUseResult{}, errSealedGrantUnlockRequired
	}

	res, err := f.grantUse.UseGrant(ctx, req)
	if err != nil {
		return GrantUseResult{}, fmt.Errorf("resolve sealed grant use: %w", err)
	}

	if res.HTTPClient == nil {
		return GrantUseResult{}, errInvalidAccessToken
	}

	return res, nil
}

// googleWriteHTTPClient builds a single-attempt, no-redirect *http.Client for
// workit_apply, bypassing RetryTransport completely.
func (f *providerFactory) googleWriteHTTPClient(tok *oauth2.Token) *http.Client {
	return &http.Client{
		Transport: &oauth2.Transport{
			Source: oauth2.StaticTokenSource(tok),
			Base:   f.writeBaseTransport(),
		},
		CheckRedirect: rejectWriteRedirect,
	}
}

func rejectWriteRedirect(*http.Request, []*http.Request) error {
	return googleapi.ErrRedirectNotAllowed
}

// googleWriteAccessTokenHTTPClient builds a single-attempt, no-redirect,
// access-token-only *http.Client for delegated lease writes, bypassing
// RetryTransport and oauth2.TokenSource completely while atomically capping
// upstream HTTP requests at maxRequests.
func (f *providerFactory) googleWriteAccessTokenHTTPClient(
	accessToken string,
	maxRequests int,
	onUnauthorized func(),
) (*http.Client, error) {
	trimmed := strings.TrimSpace(accessToken)
	if trimmed == "" || containsDisallowedConstraintChars(trimmed) {
		return nil, errInvalidAccessToken
	}

	if maxRequests <= 0 {
		return nil, errLeaseHTTPBudgetExceeded
	}

	return &http.Client{
		Transport: &leaseUnauthorizedTransport{
			base: &staticBearerTransport{
				accessToken: trimmed,
				base:        f.writeBaseTransport(),
			},
			onUnauthorized: onUnauthorized,
			maxRequests:    int64(maxRequests),
		},
		CheckRedirect: rejectWriteRedirect,
	}, nil
}

func (f *providerFactory) driveServiceFromCredential(ctx context.Context, cred StoredCredential) (*drive.Service, error) {
	hc, err := f.googleHTTPClientFromCredential(ctx, cred)
	if err != nil {
		return nil, err
	}

	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if f.googleAPIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
	}

	svc, err := drive.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create drive service: %w", err)
	}

	return svc, nil
}

func (f *providerFactory) resolveSealedGoogleClient(
	ctx context.Context,
	tenant TenantKey,
	account string,
) (*http.Client, StoredCredential, bool, error) {
	exec, ok := resolvedGrantFromContext(ctx)
	if !ok {
		return nil, StoredCredential{}, false, nil
	}

	opID := ""
	if len(exec.allowedOps) > 0 {
		opID = exec.allowedOps[0]
	}

	useRes, err := f.useGrant(ctx, GrantUseRequest{
		Tenant:      tenant,
		Provider:    ProviderGoogle,
		Account:     account,
		OperationID: opID,
		ReadOnly:    true,
	})
	if err != nil {
		return nil, StoredCredential{}, true, err
	}

	return useRes.HTTPClient, StoredCredential{
		Tenant:          tenant.normalized(),
		Provider:        ProviderGoogle,
		Account:         useRes.Account,
		Scopes:          cloneStringSlice(useRes.Scopes),
		ConfirmedScopes: cloneStringSlice(exec.confirmedScopes),
	}, true, nil
}

func (f *providerFactory) driveService(ctx context.Context, tenant TenantKey, account string) (*drive.Service, StoredCredential, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, StoredCredential{}, providerNotConfiguredErr(ProviderGoogle)
	}

	if hc, cred, isSealed, err := f.resolveSealedGoogleClient(ctx, tenant, account); isSealed {
		if err != nil {
			return nil, StoredCredential{}, err
		}

		opts := []option.ClientOption{option.WithHTTPClient(hc)}
		if f.googleAPIEndpoint != "" {
			opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
		}

		svc, svcErr := drive.NewService(ctx, opts...)
		if svcErr != nil {
			return nil, StoredCredential{}, fmt.Errorf("create drive service: %w", svcErr)
		}

		return svc, cred, nil
	}

	cred, err := f.resolveCredential(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	svc, err := f.driveServiceFromCredential(ctx, cred)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	return svc, cred, nil
}

func (f *providerFactory) gmailService(ctx context.Context, tenant TenantKey, account string) (*gmail.Service, StoredCredential, error) {
	return f.gmailServiceWithLimit(ctx, tenant, account, 0)
}

func (f *providerFactory) gmailServiceFromCredentialWithLimit(
	ctx context.Context,
	cred StoredCredential,
	maxResponseBytes int,
) (*gmail.Service, error) {
	hc, err := f.googleHTTPClientFromCredential(ctx, cred)
	if err != nil {
		return nil, err
	}

	if maxResponseBytes > 0 {
		base := hc.Transport
		if base == nil {
			base = http.DefaultTransport
		}

		hc.Transport = &boundedResponseTransport{
			base:     base,
			maxBytes: maxResponseBytes,
		}
	}

	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if f.googleAPIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
	}

	svc, err := gmail.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create gmail service: %w", err)
	}

	return svc, nil
}

func (f *providerFactory) gmailServiceWithLimit(
	ctx context.Context,
	tenant TenantKey,
	account string,
	maxResponseBytes int,
) (*gmail.Service, StoredCredential, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, StoredCredential{}, providerNotConfiguredErr(ProviderGoogle)
	}

	if hc, cred, isSealed, err := f.resolveSealedGoogleClient(ctx, tenant, account); isSealed {
		if err != nil {
			return nil, StoredCredential{}, err
		}

		if maxResponseBytes > 0 {
			base := hc.Transport
			if base == nil {
				base = http.DefaultTransport
			}

			hc.Transport = &boundedResponseTransport{
				base:     base,
				maxBytes: maxResponseBytes,
			}
		}

		opts := []option.ClientOption{option.WithHTTPClient(hc)}
		if f.googleAPIEndpoint != "" {
			opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
		}

		svc, svcErr := gmail.NewService(ctx, opts...)
		if svcErr != nil {
			return nil, StoredCredential{}, fmt.Errorf("create gmail service: %w", svcErr)
		}

		return svc, cred, nil
	}

	cred, err := f.resolveCredential(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	svc, err := f.gmailServiceFromCredentialWithLimit(ctx, cred, maxResponseBytes)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	return svc, cred, nil
}

type responseCapExceededError struct {
	sha256Hex        string
	sizeBytesRead    int
	exceededCapBytes int
	mimeType         string
}

func (e *responseCapExceededError) Error() string {
	return fmt.Sprintf("upstream response exceeded %d byte cap", e.exceededCapBytes)
}

type boundedResponseTransport struct {
	base     http.RoundTripper
	maxBytes int
}

func (t *boundedResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("bounded round trip: %w", err)
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(t.maxBytes)+1))
	_ = resp.Body.Close()

	if readErr != nil {
		return nil, fmt.Errorf("read bounded response body: %w", readErr)
	}

	if len(body) > t.maxBytes {
		sum := sha256.Sum256(body)

		mimeType := normalizeMediaType(resp.Header.Get("Content-Type"))
		if mimeType == "" {
			mimeType = "application/json"
		}

		return nil, &responseCapExceededError{
			sha256Hex:        hex.EncodeToString(sum[:]),
			sizeBytesRead:    len(body),
			exceededCapBytes: t.maxBytes,
			mimeType:         mimeType,
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))

	return resp, nil
}

func (f *providerFactory) calendarService(ctx context.Context, tenant TenantKey, account string) (*calendar.Service, StoredCredential, error) {
	if !f.providerConfigured(ProviderGoogle) {
		return nil, StoredCredential{}, providerNotConfiguredErr(ProviderGoogle)
	}

	if hc, cred, isSealed, err := f.resolveSealedGoogleClient(ctx, tenant, account); isSealed {
		if err != nil {
			return nil, StoredCredential{}, err
		}

		opts := []option.ClientOption{option.WithHTTPClient(hc)}
		if f.googleAPIEndpoint != "" {
			opts = append(opts, option.WithEndpoint(f.googleAPIEndpoint))
		}

		svc, svcErr := calendar.NewService(ctx, opts...)
		if svcErr != nil {
			return nil, StoredCredential{}, fmt.Errorf("create calendar service: %w", svcErr)
		}

		return svc, cred, nil
	}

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

type m365DoctorSession struct {
	client      *msgraph.Client
	canOutlook  bool
	canCalendar bool
	hasScopes   bool
}

func (f *providerFactory) m365DoctorClient(
	ctx context.Context,
	tenant TenantKey,
	account string,
) (m365DoctorSession, error) {
	if !f.providerConfigured(ProviderM365) {
		return m365DoctorSession{}, providerNotConfiguredErr(ProviderM365)
	}

	targetAccount := strings.TrimSpace(account)
	if targetAccount == "" {
		resolved, err := f.resolveCredential(ctx, tenant, ProviderM365, "")
		if err != nil {
			return m365DoctorSession{}, err
		}

		targetAccount = resolved.Account
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return m365DoctorSession{}, fmt.Errorf("refresh cancelled: %w", ctxErr)
	}

	type doctorScopes struct {
		canOutlook  bool
		canCalendar bool
	}

	type acquireResult struct {
		session m365DoctorSession
		err     error
	}

	scopesCh := make(chan doctorScopes, 1)
	resCh := make(chan acquireResult, 1)

	go func() {
		lock := f.credentialLock(tenant, ProviderM365, targetAccount)

		lock.Lock()
		defer lock.Unlock()

		if ctxErr := ctx.Err(); ctxErr != nil {
			resCh <- acquireResult{err: fmt.Errorf("refresh cancelled: %w", ctxErr)}
			return
		}

		if sealedErr := f.checkAccountNotSealed(ctx, tenant, ProviderM365, targetAccount); sealedErr != nil {
			resCh <- acquireResult{err: sealedErr}
			return
		}

		if f.policy.SealedOnly {
			resCh <- acquireResult{err: errSharedCustodyDisabled}
			return
		}

		cred, err := f.store.Get(ctx, tenant, ProviderM365, targetAccount)
		if err != nil {
			if errors.Is(err, ErrCredentialNotFound) && strings.TrimSpace(account) == "" {
				resCh <- acquireResult{err: fmt.Errorf(
					"%w (%s): connect via /connections/%s/start or workit_connect_provider",
					errNoConnectedAccount,
					ProviderM365,
					ProviderM365,
				)}

				return
			}

			resCh <- acquireResult{err: fmt.Errorf("load m365 connection for doctor: %w", err)}

			return
		}

		canOutlook := hasAnyM365Scope(cred.Scopes, "Mail.Read", "Mail.ReadBasic", "Mail.ReadWrite")
		canCalendar := hasAnyM365Scope(cred.Scopes, "Calendars.Read", "Calendars.ReadWrite")

		session := m365DoctorSession{
			canOutlook:  canOutlook,
			canCalendar: canCalendar,
			hasScopes:   true,
		}
		scopesCh <- doctorScopes{canOutlook: canOutlook, canCalendar: canCalendar}

		if !canOutlook && !canCalendar {
			resCh <- acquireResult{session: session}
			return
		}

		scopes, err := m365GrantScopes(cred.Scopes)
		if err != nil {
			resCh <- acquireResult{session: session, err: err}
			return
		}

		// Persist refresh-token rotation under the credential lock even if the
		// caller cancels or the probe deadline expires while Entra is responding.
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultJWKSHTTPTime)
		defer cancel()

		refreshed, err := f.requestM365Refresh(refreshCtx, cred.RefreshToken, scopes)
		if err != nil {
			resCh <- acquireResult{session: session, err: err}
			return
		}

		tok := refreshed.Token

		if rotated := strings.TrimSpace(tok.RefreshToken); rotated != "" && rotated != cred.RefreshToken {
			cred.RefreshToken = rotated
			if putErr := f.persistRotatedM365Credential(refreshCtx, cred); putErr != nil {
				resCh <- acquireResult{session: session, err: fmt.Errorf("persist rotated m365 refresh token: %w", putErr)}
				return
			}
		}

		var opts []msgraph.Option
		if f.m365GraphBaseURL != "" {
			opts = append(opts, msgraph.WithBaseURL(f.m365GraphBaseURL))
		}

		session.client = msgraph.NewClientWithTokenSource(oauth2.StaticTokenSource(tok), opts...)
		resCh <- acquireResult{session: session}
	}()

	select {
	case res := <-resCh:
		return res.session, res.err
	case <-ctx.Done():
		var session m365DoctorSession

		select {
		case sc := <-scopesCh:
			session.canOutlook = sc.canOutlook
			session.canCalendar = sc.canCalendar
			session.hasScopes = true
		default:
		}

		return session, fmt.Errorf("refresh cancelled: %w", ctx.Err())
	}
}

func (f *providerFactory) m365Client(ctx context.Context, tenant TenantKey, account string) (*msgraph.Client, StoredCredential, error) {
	if !f.providerConfigured(ProviderM365) {
		return nil, StoredCredential{}, providerNotConfiguredErr(ProviderM365)
	}

	if exec, ok := resolvedGrantFromContext(ctx); ok {
		opID := ""
		if len(exec.allowedOps) > 0 {
			opID = exec.allowedOps[0]
		}

		useRes, err := f.useGrant(ctx, GrantUseRequest{
			Tenant:      tenant,
			Provider:    ProviderM365,
			Account:     account,
			OperationID: opID,
			ReadOnly:    true,
		})
		if err != nil {
			return nil, StoredCredential{}, err
		}

		var client *msgraph.Client

		if exec.onUnauthorized != nil && useRes.HTTPClient != nil {
			opts := []msgraph.Option{msgraph.WithHTTPClient(useRes.HTTPClient)}
			if f.m365GraphBaseURL != "" {
				opts = append(opts, msgraph.WithBaseURL(f.m365GraphBaseURL))
			}

			client = msgraph.NewClientWithTokenSource(nil, opts...)
		} else {
			client, err = f.m365AccessTokenClient(ctx, exec.accessToken)
			if err != nil {
				return nil, StoredCredential{}, err
			}
		}

		return client, StoredCredential{
			Tenant:          tenant.normalized(),
			Provider:        ProviderM365,
			Account:         useRes.Account,
			Scopes:          cloneStringSlice(useRes.Scopes),
			ConfirmedScopes: cloneStringSlice(exec.confirmedScopes),
		}, nil
	}

	cred, err := f.resolveCredential(ctx, tenant, ProviderM365, account)
	if err != nil {
		return nil, StoredCredential{}, err
	}

	ts := oauth2.ReuseTokenSource(nil, m365ConnectionSource(func() (*oauth2.Token, error) {
		_, token, err := f.refreshM365(ctx, cred.Tenant, cred.Account)
		return token, err
	}))
	var opts []msgraph.Option
	if f.m365GraphBaseURL != "" {
		opts = append(opts, msgraph.WithBaseURL(f.m365GraphBaseURL))
	}
	return msgraph.NewClientWithTokenSource(ts, opts...), cred, nil
}

type m365ConnectionSource func() (*oauth2.Token, error)

func (s m365ConnectionSource) Token() (*oauth2.Token, error) { return s() }

func (f *providerFactory) refreshM365(ctx context.Context, tenant TenantKey, account string) (StoredCredential, *oauth2.Token, error) {
	if !f.providerConfigured(ProviderM365) {
		return StoredCredential{}, nil, providerNotConfiguredErr(ProviderM365)
	}

	lock := f.credentialLock(tenant, ProviderM365, account)

	lock.Lock()
	defer lock.Unlock()

	if sealedErr := f.checkAccountNotSealed(ctx, tenant, ProviderM365, account); sealedErr != nil {
		return StoredCredential{}, nil, sealedErr
	}

	if f.policy.SealedOnly {
		return StoredCredential{}, nil, errSharedCustodyDisabled
	}

	cred, err := f.store.Get(ctx, tenant, ProviderM365, account)
	if err != nil {
		return StoredCredential{}, nil, fmt.Errorf("load m365 connection for refresh: %w", err)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return StoredCredential{}, nil, fmt.Errorf("refresh cancelled: %w", ctxErr)
	}

	scopes, err := m365GrantScopes(cred.Scopes)
	if err != nil {
		return StoredCredential{}, nil, err
	}
	// Persist rotation even if the caller disconnects while Entra is responding.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultJWKSHTTPTime)
	defer cancel()

	refreshed, err := f.requestM365Refresh(refreshCtx, cred.RefreshToken, scopes)
	if err != nil {
		return StoredCredential{}, nil, err
	}

	tok := refreshed.Token

	if rotated := strings.TrimSpace(tok.RefreshToken); rotated != "" && rotated != cred.RefreshToken {
		cred.RefreshToken = rotated
		if err := f.persistRotatedM365Credential(refreshCtx, cred); err != nil {
			return StoredCredential{}, nil, fmt.Errorf("persist rotated m365 refresh token: %w", err)
		}
	}

	return cred, tok, nil
}

func (f *providerFactory) persistRotatedM365Credential(ctx context.Context, cred StoredCredential) error {
	if f.policy.SealedOnly {
		return errSharedCustodyDisabled
	}

	if f.grants != nil {
		_, err := f.grants.GetGrantByAccount(ctx, cred.Tenant, ProviderM365, cred.Account)
		if err == nil {
			return errCustodyModeConflict
		}

		if !errors.Is(err, errGrantNotFound) {
			return fmt.Errorf("check sealed grant conflict before m365 refresh write: %w", err)
		}
	}

	if updater, ok := f.store.(conditionalSharedUpdater); ok {
		return updater.updateSharedIfExists(ctx, cred)
	}

	if _, err := f.store.Get(ctx, cred.Tenant, ProviderM365, cred.Account); err != nil {
		return fmt.Errorf("verify m365 credential before refresh write: %w", err)
	}

	if err := f.store.Put(ctx, cred); err != nil {
		return fmt.Errorf("write rotated m365 credential: %w", err)
	}

	return nil
}

type m365RefreshResult struct {
	Token                 *oauth2.Token
	Scope                 string
	RefreshTokenExpiresIn *int64
}

func (f *providerFactory) requestM365Refresh(ctx context.Context, refreshToken string, scopes []string) (m365RefreshResult, error) {
	tokenURL := f.m365AuthBaseURL + "/" + url.PathEscape(f.m365TenantID) + "/oauth2/v2.0/token"
	form := url.Values{
		"client_id":     {f.m365ClientID},
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"scope":         {strings.Join(append([]string{"offline_access"}, scopes...), " ")},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return m365RefreshResult{}, fmt.Errorf("build m365 refresh request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	resp, err := client.Do(req)
	if err != nil {
		return m365RefreshResult{}, fmt.Errorf("refresh m365 token: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return m365RefreshResult{}, fmt.Errorf("%w: m365 refresh returned HTTP %d", errConnExchangeFailed, resp.StatusCode)
	}

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return m365RefreshResult{}, fmt.Errorf("read m365 refresh response: %w", err)
	}

	var raw struct {
		AccessToken           string `json:"access_token"`
		RefreshToken          string `json:"refresh_token"`
		TokenType             string `json:"token_type"`
		ExpiresIn             int    `json:"expires_in"`
		RefreshTokenExpiresIn *int64 `json:"refresh_token_expires_in"`
		Scope                 string `json:"scope"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return m365RefreshResult{}, fmt.Errorf("decode m365 refresh response: %w", err)
	}

	tok := &oauth2.Token{AccessToken: raw.AccessToken, RefreshToken: raw.RefreshToken, TokenType: raw.TokenType}
	if raw.ExpiresIn > 0 {
		nowFn := f.nowFn
		if nowFn == nil {
			nowFn = time.Now
		}

		tok.Expiry = nowFn().UTC().Add(time.Duration(raw.ExpiresIn) * time.Second)
	}

	return m365RefreshResult{
		Token:                 tok.WithExtra(map[string]any{"scope": raw.Scope}),
		Scope:                 raw.Scope,
		RefreshTokenExpiresIn: raw.RefreshTokenExpiresIn,
	}, nil
}

func m365GrantScopes(scopes []string) ([]string, error) {
	var requested []string

	for _, scope := range scopes {
		if !strings.EqualFold(scope, "offline_access") {
			requested = append(requested, strings.TrimPrefix(scope, "https://graph.microsoft.com/"))
		}
	}

	granted, err := msauth.GuardPilotScopes(requested)
	if err != nil {
		return nil, fmt.Errorf("invalid m365 grant: %w", err)
	}

	return granted, nil
}
