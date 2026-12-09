package msauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/config"
)

const (
	manualStateSubdir = "m365_manual_state"
	manualStateTTL    = 10 * time.Minute
)

var (
	ErrMissingState       = errors.New("m365 oauth missing state")
	ErrManualStateMissing = errors.New("m365 manual oauth state not found; run step 1 first")
	ErrManualStateExpired = errors.New("m365 manual oauth state expired; run step 1 again")
	ErrMissingRedirectURL = errors.New("m365 redirect URL missing")
)

var manualStateNowFn = time.Now

// ExchangeManualRedirectOptions configures step 2 of the remote/manual M365 PKCE flow.
type ExchangeManualRedirectOptions struct {
	AuthURL       string
	ExpectedEmail string
	Readonly      bool
}

type manualPKCEState struct {
	State        string    `json:"state"`
	CodeVerifier string    `json:"code_verifier"`
	RedirectURI  string    `json:"redirect_uri"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ManualAuthURLWithState generates a PKCE authorization URL and persists the state,
// code_verifier, redirect_uri, and expiry in m365_manual_state/<state>.json (mode 0600).
func ManualAuthURLWithState(_ context.Context, opts ManualAuthURLOptions) (ManualAuthURLResult, error) {
	scopes, err := OAuthScopes(opts.Readonly)
	if err != nil {
		return ManualAuthURLResult{}, err
	}

	settings, err := resolveOAuthSettings()
	if err != nil {
		return ManualAuthURLResult{}, err
	}

	state, verifier, challenge, err := newOAuthStateAndPKCE()
	if err != nil {
		return ManualAuthURLResult{}, err
	}

	if !isSafeStateToken(state) {
		return ManualAuthURLResult{}, ErrStateMismatch
	}

	redirectURI := fmt.Sprintf("http://localhost:%d/oauth2/callback", localAuthPort)
	expiresAt := manualStateNowFn().UTC().Add(manualStateTTL)

	if err := saveManualPKCEState(manualPKCEState{
		State:        state,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		ExpiresAt:    expiresAt,
	}); err != nil {
		return ManualAuthURLResult{}, err
	}

	cfg := oauthConfigFn(settings, redirectURI, scopes)
	authURL := cfg.AuthCodeURL(state, authParams(opts.ForceConsent, challenge)...)

	return ManualAuthURLResult{
		URL:       authURL,
		State:     state,
		ExpiresIn: int(manualStateTTL.Seconds()),
	}, nil
}

// ExchangeManualRedirect validates the pasted redirect URL against the stored PKCE
// state, exchanges the authorization code with code_verifier, and fetches the user email.
func ExchangeManualRedirect(ctx context.Context, opts ExchangeManualRedirectOptions) (AuthorizeResult, error) {
	scopes, err := OAuthScopes(opts.Readonly)
	if err != nil {
		return AuthorizeResult{}, err
	}

	rawURL := strings.TrimSpace(opts.AuthURL)
	if rawURL == "" {
		return AuthorizeResult{}, ErrMissingRedirectURL
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return AuthorizeResult{}, fmt.Errorf("parse m365 redirect url: %w", err)
	}

	q := parsed.Query()
	if oauthErr := strings.TrimSpace(q.Get("error")); oauthErr != "" {
		return AuthorizeResult{}, fmt.Errorf("%w: %s", ErrAuthorization, oauthErr)
	}

	state := strings.TrimSpace(q.Get("state"))
	if state == "" {
		return AuthorizeResult{}, ErrMissingState
	}

	if !isSafeStateToken(state) {
		return AuthorizeResult{}, ErrStateMismatch
	}

	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		return AuthorizeResult{}, ErrMissingCode
	}

	st, statePath, err := loadManualPKCEState(state)
	if err != nil {
		return AuthorizeResult{}, err
	}

	if parsed.Scheme != "" && parsed.Host != "" {
		expectedRedirect, parseErr := url.Parse(st.RedirectURI)
		if parseErr != nil {
			return AuthorizeResult{}, fmt.Errorf("parse stored redirect uri: %w", parseErr)
		}

		if !strings.EqualFold(parsed.Scheme, expectedRedirect.Scheme) ||
			!strings.EqualFold(parsed.Host, expectedRedirect.Host) ||
			parsed.Path != expectedRedirect.Path {
			return AuthorizeResult{}, ErrStateMismatch
		}
	}

	// Consume the single-use PKCE state before attempting exchange so failed
	// or partial attempts cannot replay the same state/verifier indefinitely.
	_ = os.Remove(statePath)

	settings, err := resolveOAuthSettings()
	if err != nil {
		return AuthorizeResult{}, err
	}

	cfg := oauthConfigFn(settings, st.RedirectURI, scopes)
	exchangeCtx := context.WithValue(ctx, oauth2.HTTPClient, m365HTTPClient)

	tok, err := cfg.Exchange(exchangeCtx, code, oauth2.SetAuthURLParam("code_verifier", st.CodeVerifier))
	if err != nil {
		return AuthorizeResult{}, fmt.Errorf("exchange m365 code: %w", err)
	}

	if strings.TrimSpace(tok.RefreshToken) == "" {
		return AuthorizeResult{}, ErrNoRefreshToken
	}

	emailCtx, emailCancel := context.WithTimeout(ctx, defaultHTTPTimeout)
	defer emailCancel()

	email, err := FetchEmail(emailCtx, tok.AccessToken)
	if err != nil {
		return AuthorizeResult{}, err
	}

	if expected := strings.TrimSpace(opts.ExpectedEmail); expected != "" && !strings.EqualFold(strings.TrimSpace(email), expected) {
		return AuthorizeResult{}, fmt.Errorf("%w: authorized as %s, expected %s", ErrEmailMismatch, email, expected)
	}

	return AuthorizeResult{
		Email:        email,
		RefreshToken: tok.RefreshToken,
	}, nil
}

func m365ManualStateDir() (string, error) {
	base, err := config.EnsureDir()
	if err != nil {
		return "", fmt.Errorf("ensure config dir: %w", err)
	}

	dir := filepath.Join(base, manualStateSubdir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("ensure m365 manual state dir: %w", err)
	}

	return dir, nil
}

func saveManualPKCEState(st manualPKCEState) error {
	dir, err := m365ManualStateDir()
	if err != nil {
		return err
	}

	path := filepath.Join(dir, st.State+".json")

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode m365 manual state: %w", err)
	}

	data = append(data, '\n')
	tmp := path + ".tmp"

	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write m365 manual state: %w", err)
	}

	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("commit m365 manual state: %w", err)
	}

	return nil
}

func loadManualPKCEState(state string) (manualPKCEState, string, error) {
	dir, err := m365ManualStateDir()
	if err != nil {
		return manualPKCEState{}, "", err
	}

	path := filepath.Join(dir, state+".json")

	data, err := os.ReadFile(path) //nolint:gosec // validated state filename in config dir
	if err != nil {
		if os.IsNotExist(err) {
			return manualPKCEState{}, "", ErrManualStateMissing
		}

		return manualPKCEState{}, "", fmt.Errorf("read m365 manual state: %w", err)
	}

	var st manualPKCEState
	if err := json.Unmarshal(data, &st); err != nil {
		return manualPKCEState{}, "", fmt.Errorf("decode m365 manual state: %w", err)
	}

	if st.State != state || strings.TrimSpace(st.CodeVerifier) == "" || strings.TrimSpace(st.RedirectURI) == "" {
		return manualPKCEState{}, "", ErrStateMismatch
	}

	if manualStateNowFn().UTC().After(st.ExpiresAt) {
		_ = os.Remove(path)
		return manualPKCEState{}, "", ErrManualStateExpired
	}

	return st, path, nil
}

func isSafeStateToken(state string) bool {
	if state == "" {
		return false
	}

	for _, r := range state {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}

	return true
}
