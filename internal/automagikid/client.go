package automagikid

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	deviceCodeGrantType        = "urn:ietf:params:oauth:grant-type:device_code"
	defaultLoginTimeout        = 5 * time.Minute
	defaultDeviceIntervalSec   = 5
	deviceSlowDownIncrementSec = 5
	maxDeviceRetryAfter        = 120 * time.Second
	maxAuthResponseBytes       = 1 << 20
	contentTypeForm            = "application/x-www-form-urlencoded"
)

var (
	// ErrNonLoopbackAddress indicates a loopback redirect address used a DNS name or non-loopback IP.
	ErrNonLoopbackAddress = errors.New("loopback redirect must use 127.0.0.1 or [::1], never localhost")
	// ErrStateMismatch indicates the OAuth callback state did not match the initiated request.
	ErrStateMismatch = errors.New("oauth state mismatch")
	// ErrCallbackIssuerMismatch indicates RFC 9207 iss verification failed on callback.
	ErrCallbackIssuerMismatch = errors.New("oauth callback issuer (iss) mismatch")
	// ErrMissingCode indicates the OAuth callback omitted the authorization code.
	ErrMissingCode = errors.New("missing authorization code in callback")
	// ErrAuthorizationFailed indicates the authorization server returned an OAuth error.
	ErrAuthorizationFailed = errors.New("oauth authorization failed")
	// ErrTokenRequestFailed indicates the token endpoint returned an error or invalid response.
	ErrTokenRequestFailed = errors.New("oauth token request failed")
	// ErrDeviceCodeRequestFailed indicates the device authorization endpoint returned an error.
	ErrDeviceCodeRequestFailed = errors.New("device authorization request failed")
	// ErrDeviceCodeExpired indicates the device authorization code expired before user approval.
	ErrDeviceCodeExpired = errors.New("device code expired")
	// ErrAccessDenied indicates the user denied the authorization request.
	ErrAccessDenied = errors.New("authorization denied by user")
	// ErrIdentityMissing indicates neither verified tokens nor userinfo yielded a subject.
	ErrIdentityMissing = errors.New("unable to determine subject (sub) from token or userinfo")
)

// LoopbackConfig configures an OAuth 2.1 PKCE loopback login flow against id.automagik.si.
type LoopbackConfig struct {
	Issuer                     string
	ClientID                   string
	Resource                   string
	Scopes                     []string
	ListenAddr                 string
	Timeout                    time.Duration
	HTTPClient                 *http.Client
	OpenBrowser                func(context.Context, string) error
	PromptWriter               io.Writer
	DeviceAuthEndpointOverride string
}

// DeviceLoginConfig configures an RFC 8628 device authorization login flow against id.automagik.si.
type DeviceLoginConfig struct {
	Issuer                     string
	ClientID                   string
	Resource                   string
	Scopes                     []string
	Timeout                    time.Duration
	PollUnit                   time.Duration
	HTTPClient                 *http.Client
	PromptWriter               io.Writer
	DeviceAuthEndpointOverride string
}

// LoginResult holds the authenticated identity, tokens, and verified JWT claims.
type LoginResult struct {
	Issuer       string         `json:"issuer"`
	ClientID     string         `json:"client_id"`
	Resource     string         `json:"resource"`
	Subject      string         `json:"subject"`
	Email        string         `json:"email,omitempty"`
	Name         string         `json:"name,omitempty"`
	Scopes       []string       `json:"scopes,omitempty"`
	AccessToken  string         `json:"access_token,omitempty"`
	RefreshToken string         `json:"refresh_token,omitempty"`
	IDToken      string         `json:"id_token,omitempty"`
	TokenType    string         `json:"token_type,omitempty"`
	ExpiresAt    time.Time      `json:"expires_at,omitempty"`
	Claims       VerifiedClaims `json:"claims,omitempty"`
}

// CLIAuthClient performs interactive loopback and headless device-code OIDC logins.
type CLIAuthClient struct{}

// NewCLIAuthClient creates a new CLIAuthClient.
func NewCLIAuthClient() *CLIAuthClient {
	return &CLIAuthClient{}
}

// LoginLoopback performs an OAuth 2.1 authorization code + S256 PKCE flow bound strictly to a loopback IP literal.
func (c *CLIAuthClient) LoginLoopback(ctx context.Context, cfg LoopbackConfig) (LoginResult, error) {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultHTTPTimeout}
	}

	issuer := resolveIssuer(cfg.Issuer)
	clientID := resolveClientID(cfg.ClientID)
	resource := resolveResource(cfg.Resource)
	scopes := resolveScopes(cfg.Scopes)

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultLoginTimeout
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	listenAddr, err := validateLoopbackListenAddr(cfg.ListenAddr)
	if err != nil {
		return LoginResult{}, err
	}

	doc, err := Discover(ctx, issuer,
		WithDiscoveryHTTPClient(httpClient),
		WithDeviceAuthEndpointOverride(cfg.DeviceAuthEndpointOverride),
	)
	if err != nil {
		return LoginResult{}, err
	}

	state, err := randomURLToken()
	if err != nil {
		return LoginResult{}, err
	}

	verifier, challenge, err := pkcePair()
	if err != nil {
		return LoginResult{}, err
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return LoginResult{}, fmt.Errorf("listen on loopback %q: %w", listenAddr, err)
	}

	defer func() { _ = ln.Close() }()

	redirectURI, err := loopbackRedirectURI(ln.Addr())
	if err != nil {
		return LoginResult{}, err
	}

	authURL, err := buildAuthorizationURL(doc.AuthorizationEndpoint, clientID, redirectURI, resource, scopes, state, challenge)
	if err != nil {
		return LoginResult{}, err
	}

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	srv := newLoopbackServer(ctx, doc.Issuer, doc.AuthResponseIssParameterSupported, state, codeCh, errCh)

	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			select {
			case errCh <- serveErr:
			default:
			}
		}
	}()

	promptWriter := cfg.PromptWriter
	if promptWriter == nil {
		promptWriter = os.Stderr
	}

	_, _ = fmt.Fprintln(promptWriter, "Opening browser for Automagik ID authorization...")
	_, _ = fmt.Fprintln(promptWriter, "If the browser does not open, visit this URL:")
	_, _ = fmt.Fprintln(promptWriter, authURL)

	openFn := cfg.OpenBrowser
	if openFn == nil {
		openFn = OpenBrowser
	}

	_ = openFn(ctx, authURL)

	var code string
	select {
	case code = <-codeCh:
		_ = srv.Shutdown(ctx)
	case authErr := <-errCh:
		_ = srv.Close()
		return LoginResult{}, authErr
	case <-ctx.Done():
		_ = srv.Close()
		return LoginResult{}, fmt.Errorf("%w: %w", ErrAuthorizationFailed, ctx.Err())
	}

	tokResp, err := exchangeAuthorizationCode(ctx, httpClient, doc.TokenEndpoint, clientID, code, redirectURI, verifier, resource)
	if err != nil {
		return LoginResult{}, err
	}

	return finalizeLogin(ctx, httpClient, doc, clientID, resource, scopes, tokResp)
}

// LoginDeviceCode performs an RFC 8628 device authorization grant flow without sending user_id.
func (c *CLIAuthClient) LoginDeviceCode(ctx context.Context, cfg DeviceLoginConfig) (LoginResult, error) {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultHTTPTimeout}
	}

	issuer := resolveIssuer(cfg.Issuer)
	clientID := resolveClientID(cfg.ClientID)
	resource := resolveResource(cfg.Resource)
	scopes := resolveScopes(cfg.Scopes)

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultLoginTimeout
	}

	pollUnit := cfg.PollUnit
	if pollUnit <= 0 {
		pollUnit = time.Second
	}

	doc, err := Discover(ctx, issuer,
		WithDiscoveryHTTPClient(httpClient),
		WithDeviceAuthEndpointOverride(cfg.DeviceAuthEndpointOverride),
	)
	if err != nil {
		return LoginResult{}, err
	}

	if strings.TrimSpace(doc.DeviceAuthorizationEndpoint) == "" {
		return LoginResult{}, fmt.Errorf("%w: discovery document omitted device_authorization_endpoint", ErrDeviceCodeRequestFailed)
	}

	dcResp, err := requestDeviceCode(ctx, httpClient, doc.DeviceAuthorizationEndpoint, clientID, resource, scopes)
	if err != nil {
		return LoginResult{}, err
	}

	promptWriter := cfg.PromptWriter
	if promptWriter == nil {
		promptWriter = os.Stderr
	}

	printDeviceInstructions(promptWriter, dcResp)

	pollTimeout := timeout

	if dcResp.ExpiresIn > 0 {
		expiresDur := time.Duration(dcResp.ExpiresIn) * pollUnit
		if expiresDur < pollTimeout {
			pollTimeout = expiresDur
		}
	}

	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()

	intervalSec := dcResp.Interval
	if intervalSec <= 0 {
		intervalSec = defaultDeviceIntervalSec
	}

	interval := time.Duration(intervalSec) * pollUnit
	wait := interval

	for {
		if sleepErr := sleepWithContext(pollCtx, wait); sleepErr != nil {
			if errors.Is(sleepErr, context.DeadlineExceeded) {
				return LoginResult{}, ErrDeviceCodeExpired
			}

			return LoginResult{}, fmt.Errorf("%w: %w", ErrAuthorizationFailed, sleepErr)
		}

		tokResp, action, retryAfter, pollErr := pollDeviceTokenOnce(pollCtx, httpClient, doc.TokenEndpoint, clientID, dcResp.DeviceCode, resource)
		if pollErr != nil {
			return LoginResult{}, pollErr
		}

		switch action {
		case devicePollSuccess:
			return finalizeLogin(ctx, httpClient, doc, clientID, resource, scopes, tokResp)
		case devicePollSlowDown:
			increased := interval + time.Duration(deviceSlowDownIncrementSec)*pollUnit
			if retryAfter < increased {
				interval = increased
			}
		case devicePollPending:
			// Continue polling at current interval.
		}

		// The server's Retry-After applies to the next poll only.
		wait = max(interval, retryAfter)
	}
}

func resolveIssuer(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return DefaultIssuer
	}

	return trimmed
}

func resolveClientID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultCLIClientID
	}

	return trimmed
}

func resolveResource(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultResourceURL
	}

	return trimmed
}

func resolveScopes(raw []string) []string {
	if len(raw) == 0 {
		return []string{"openid", "profile", "offline_access", DefaultScopeRead, DefaultScopeWrite}
	}

	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}

	if len(out) == 0 {
		return []string{"openid", "profile", "offline_access", DefaultScopeRead, DefaultScopeWrite}
	}

	return out
}

func validateLoopbackListenAddr(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "127.0.0.1:0", nil
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrNonLoopbackAddress, raw)
	}

	ip, parseErr := netip.ParseAddr(host)
	if parseErr != nil || !ip.IsLoopback() {
		return "", fmt.Errorf("%w: %q", ErrNonLoopbackAddress, raw)
	}

	return net.JoinHostPort(ip.String(), port), nil
}

func loopbackRedirectURI(addr net.Addr) (string, error) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return "", fmt.Errorf("%w: unexpected listener address type %T", ErrNonLoopbackAddress, addr)
	}

	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok || !ip.IsLoopback() {
		return "", fmt.Errorf("%w: non-loopback address %v", ErrNonLoopbackAddress, tcpAddr.IP)
	}

	hostPort := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", tcpAddr.Port))

	return "http://" + hostPort + "/callback", nil
}

func buildAuthorizationURL(endpoint, clientID, redirectURI, resource string, scopes []string, state, challenge string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("%w: parse authorization_endpoint: %w", ErrDiscoveryFailed, err)
	}

	q := parsed.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")

	if resource != "" {
		q.Set("resource", resource)
	}

	parsed.RawQuery = q.Encode()

	return parsed.String(), nil
}

func newLoopbackServer(
	ctx context.Context,
	expectedIssuer string,
	requireIss bool,
	expectedState string,
	codeCh chan<- string,
	errCh chan<- error,
) *http.Server {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleLoopbackCallback(w, r, expectedIssuer, requireIss, expectedState, codeCh, errCh)
	})

	return &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
}

func handleLoopbackCallback(
	w http.ResponseWriter,
	r *http.Request,
	expectedIssuer string,
	requireIss bool,
	expectedState string,
	codeCh chan<- string,
	errCh chan<- error,
) {
	if r.URL.Path != "/callback" {
		http.NotFound(w, r)
		return
	}

	q := r.URL.Query()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	if errCode := strings.TrimSpace(q.Get("error")); errCode != "" {
		detail := errCode
		if desc := strings.TrimSpace(q.Get("error_description")); desc != "" {
			detail += ": " + desc
		}

		sendErr(errCh, fmt.Errorf("%w: %s", ErrAuthorizationFailed, detail))
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("<html><body><h1>Authorization failed</h1><p>You may close this tab.</p></body></html>"))

		return
	}

	if q.Get("state") != expectedState {
		sendErr(errCh, ErrStateMismatch)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("<html><body><h1>State mismatch</h1><p>Please try again.</p></body></html>"))

		return
	}

	if requireIss || q.Has("iss") {
		gotIss := strings.TrimRight(strings.TrimSpace(q.Get("iss")), "/")
		wantIss := strings.TrimRight(strings.TrimSpace(expectedIssuer), "/")

		if gotIss != wantIss {
			sendErr(errCh, fmt.Errorf("%w: got %q, want %q", ErrCallbackIssuerMismatch, gotIss, wantIss))
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("<html><body><h1>Issuer mismatch</h1><p>Please try again.</p></body></html>"))

			return
		}
	}

	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		sendErr(errCh, ErrMissingCode)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("<html><body><h1>Missing code</h1><p>Please try again.</p></body></html>"))

		return
	}

	select {
	case codeCh <- code:
	default:
	}

	_, _ = w.Write([]byte("<html><body><h1>Authorization complete</h1><p>You may close this tab.</p></body></html>"))
}

func sendErr(errCh chan<- error, err error) {
	select {
	case errCh <- err:
	default:
	}
}

type oauthTokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	IDToken          string `json:"id_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func exchangeAuthorizationCode(
	ctx context.Context,
	httpClient *http.Client,
	tokenEndpoint string,
	clientID string,
	code string,
	redirectURI string,
	codeVerifier string,
	resource string,
) (oauthTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", codeVerifier)

	if resource != "" {
		form.Set("resource", resource)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("%w: build request: %w", ErrTokenRequestFailed, err)
	}

	req.Header.Set("Content-Type", contentTypeForm)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("%w: %w", ErrTokenRequestFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("%w: read response: %w", ErrTokenRequestFailed, err)
	}

	var tok oauthTokenResponse
	if len(body) > 0 {
		if unmarshalErr := json.Unmarshal(body, &tok); unmarshalErr != nil {
			return oauthTokenResponse{}, fmt.Errorf("%w: HTTP %d invalid JSON: %w", ErrTokenRequestFailed, resp.StatusCode, unmarshalErr)
		}
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices || tok.Error != "" {
		return oauthTokenResponse{}, formatOAuthHTTPError(ErrTokenRequestFailed, resp.StatusCode, tok.Error, tok.ErrorDescription, body)
	}

	if strings.TrimSpace(tok.AccessToken) == "" && strings.TrimSpace(tok.IDToken) == "" {
		return oauthTokenResponse{}, fmt.Errorf("%w: response missing access_token and id_token", ErrTokenRequestFailed)
	}

	return tok, nil
}

type deviceCodeWireResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURL         string `json:"verification_url"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	VerificationURLComplete string `json:"verification_url_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	Message                 string `json:"message"`
	Error                   string `json:"error"`
	ErrorDescription        string `json:"error_description"`
}

func requestDeviceCode(
	ctx context.Context,
	httpClient *http.Client,
	endpoint string,
	clientID string,
	resource string,
	scopes []string,
) (deviceCodeWireResponse, error) {
	// RFC 8628 device authorization request: MUST NOT include user_id.
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", strings.Join(scopes, " "))

	if resource != "" {
		form.Set("resource", resource)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return deviceCodeWireResponse{}, fmt.Errorf("%w: build request: %w", ErrDeviceCodeRequestFailed, err)
	}

	req.Header.Set("Content-Type", contentTypeForm)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return deviceCodeWireResponse{}, fmt.Errorf("%w: %w", ErrDeviceCodeRequestFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return deviceCodeWireResponse{}, fmt.Errorf("%w: read response: %w", ErrDeviceCodeRequestFailed, err)
	}

	var dcResp deviceCodeWireResponse
	if len(body) > 0 {
		if unmarshalErr := json.Unmarshal(body, &dcResp); unmarshalErr != nil {
			if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
				return deviceCodeWireResponse{}, formatOAuthHTTPError(ErrDeviceCodeRequestFailed, resp.StatusCode, "", "", body)
			}

			return deviceCodeWireResponse{}, fmt.Errorf("%w: HTTP %d invalid JSON: %w", ErrDeviceCodeRequestFailed, resp.StatusCode, unmarshalErr)
		}
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices || dcResp.Error != "" {
		return deviceCodeWireResponse{}, formatOAuthHTTPError(ErrDeviceCodeRequestFailed, resp.StatusCode, dcResp.Error, dcResp.ErrorDescription, body)
	}

	if strings.TrimSpace(dcResp.VerificationURI) == "" {
		dcResp.VerificationURI = strings.TrimSpace(dcResp.VerificationURL)
	}

	if strings.TrimSpace(dcResp.VerificationURIComplete) == "" {
		dcResp.VerificationURIComplete = strings.TrimSpace(dcResp.VerificationURLComplete)
	}

	if strings.TrimSpace(dcResp.DeviceCode) == "" || strings.TrimSpace(dcResp.UserCode) == "" || strings.TrimSpace(dcResp.VerificationURI) == "" {
		return deviceCodeWireResponse{}, fmt.Errorf("%w: incomplete device authorization response", ErrDeviceCodeRequestFailed)
	}

	return dcResp, nil
}

type devicePollAction int

const (
	devicePollPending devicePollAction = iota
	devicePollSlowDown
	devicePollSuccess
)

func pollDeviceTokenOnce(
	ctx context.Context,
	httpClient *http.Client,
	tokenEndpoint string,
	clientID string,
	deviceCode string,
	resource string,
) (oauthTokenResponse, devicePollAction, time.Duration, error) {
	form := url.Values{}
	form.Set("grant_type", deviceCodeGrantType)
	form.Set("client_id", clientID)
	form.Set("device_code", deviceCode)

	if resource != "" {
		form.Set("resource", resource)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResponse{}, devicePollPending, 0, fmt.Errorf("%w: build request: %w", ErrTokenRequestFailed, err)
	}

	req.Header.Set("Content-Type", contentTypeForm)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return oauthTokenResponse{}, devicePollPending, 0, fmt.Errorf("%w: %w", ErrTokenRequestFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return oauthTokenResponse{}, devicePollSlowDown, deviceRetryAfter(resp.Header), nil
	}

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return oauthTokenResponse{}, devicePollPending, 0, fmt.Errorf("%w: read response: %w", ErrTokenRequestFailed, err)
	}

	var tok oauthTokenResponse
	if len(body) > 0 {
		if unmarshalErr := json.Unmarshal(body, &tok); unmarshalErr != nil {
			if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
				return oauthTokenResponse{}, devicePollPending, 0, formatOAuthHTTPError(ErrTokenRequestFailed, resp.StatusCode, "", "", body)
			}

			return oauthTokenResponse{}, devicePollPending, 0, fmt.Errorf("%w: HTTP %d invalid JSON: %w", ErrTokenRequestFailed, resp.StatusCode, unmarshalErr)
		}
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices && tok.Error == "" {
		if strings.TrimSpace(tok.AccessToken) == "" && strings.TrimSpace(tok.IDToken) == "" {
			return oauthTokenResponse{}, devicePollPending, 0, fmt.Errorf("%w: response missing access_token and id_token", ErrTokenRequestFailed)
		}

		return tok, devicePollSuccess, 0, nil
	}

	switch tok.Error {
	case "authorization_pending":
		return oauthTokenResponse{}, devicePollPending, 0, nil
	case "slow_down":
		return oauthTokenResponse{}, devicePollSlowDown, 0, nil
	case "expired_token":
		return oauthTokenResponse{}, devicePollPending, 0, ErrDeviceCodeExpired
	case "access_denied", "authorization_declined":
		return oauthTokenResponse{}, devicePollPending, 0, ErrAccessDenied
	default:
		return oauthTokenResponse{}, devicePollPending, 0, formatOAuthHTTPError(ErrTokenRequestFailed, resp.StatusCode, tok.Error, tok.ErrorDescription, body)
	}
}

func deviceRetryAfter(headers http.Header) time.Duration {
	for _, name := range []string{"Retry-After", "X-Retry-After"} {
		value := strings.TrimSpace(headers.Get(name))
		if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds > 0 {
			return time.Duration(min(seconds, int64(maxDeviceRetryAfter/time.Second))) * time.Second
		}

		if until, err := http.ParseTime(value); err == nil {
			if delay := time.Until(until); delay > 0 {
				return min(delay, maxDeviceRetryAfter)
			}
		}
	}

	return 0
}

func formatOAuthHTTPError(baseErr error, statusCode int, errCode, errDesc string, body []byte) error {
	code := strings.TrimSpace(errCode)
	desc := strings.TrimSpace(errDesc)

	var detail string

	switch {
	case code != "" && desc != "":
		detail = fmt.Sprintf("HTTP %d (%s): %s", statusCode, code, desc)
	case code != "":
		detail = fmt.Sprintf("HTTP %d (%s)", statusCode, code)
	default:
		detail = fmt.Sprintf("HTTP %d: %s", statusCode, sanitizeBodySnippet(body))
	}

	if statusCode == http.StatusForbidden || code == "unauthorized_client" || code == "unsupported_grant_type" {
		detail += " — ensure client is enabled and device flow endpoint is deployed"
	}

	return fmt.Errorf("%w: %s", baseErr, detail)
}

func printDeviceInstructions(w io.Writer, dc deviceCodeWireResponse) {
	if w == nil {
		return
	}

	_, _ = fmt.Fprintf(w, "To authorize, visit: %s\n", dc.VerificationURI)
	_, _ = fmt.Fprintf(w, "And enter code: %s\n", dc.UserCode)

	if dc.VerificationURIComplete != "" {
		_, _ = fmt.Fprintf(w, "Direct link: %s\n", dc.VerificationURIComplete)
	}
}

func finalizeLogin(
	ctx context.Context,
	httpClient *http.Client,
	doc DiscoveryDocument,
	clientID string,
	resource string,
	requestedScopes []string,
	tok oauthTokenResponse,
) (LoginResult, error) {
	validator, err := NewJWKSValidator(JWKSValidatorConfig{
		JWKSURI:          doc.JWKSURI,
		ExpectedIssuer:   doc.Issuer,
		ExpectedResource: resource,
		HTTPClient:       httpClient,
	})
	if err != nil {
		return LoginResult{}, err
	}

	res := LoginResult{
		Issuer:       doc.Issuer,
		ClientID:     clientID,
		Resource:     resource,
		AccessToken:  strings.TrimSpace(tok.AccessToken),
		RefreshToken: strings.TrimSpace(tok.RefreshToken),
		IDToken:      strings.TrimSpace(tok.IDToken),
		TokenType:    strings.TrimSpace(tok.TokenType),
	}

	if res.TokenType == "" {
		res.TokenType = "Bearer"
	}

	if res.AccessToken != "" && strings.Count(res.AccessToken, ".") == 2 {
		claims, valErr := validator.ValidateToken(ctx, res.AccessToken)
		if valErr != nil {
			return LoginResult{}, valErr
		}

		res.Claims = claims
		res.Subject = claims.Subject
		res.ExpiresAt = claims.ExpiresAt
		res.Scopes = claims.Scopes
		res.Email = stringClaim(claims.RawClaims, "email")
		res.Name = stringClaim(claims.RawClaims, "name")
	}

	if res.IDToken != "" {
		idClaims, idErr := validator.ValidateTokenWithOptions(ctx, res.IDToken, ValidateOptions{
			ExpectedIssuer:   doc.Issuer,
			ExpectedAudience: clientID,
		})
		if idErr != nil {
			return LoginResult{}, idErr
		}

		if res.Subject == "" {
			res.Subject = idClaims.Subject
			res.Claims = idClaims
		} else if idClaims.Subject != res.Subject {
			return LoginResult{}, fmt.Errorf("%w: id_token sub %q != access_token sub %q", ErrInvalidToken, idClaims.Subject, res.Subject)
		}

		if res.Email == "" {
			res.Email = stringClaim(idClaims.RawClaims, "email")
		}

		if res.Name == "" {
			res.Name = stringClaim(idClaims.RawClaims, "name")
		}
	}

	if (res.Email == "" || res.Subject == "") && strings.TrimSpace(doc.UserinfoEndpoint) != "" && res.AccessToken != "" {
		info, uiErr := fetchUserinfo(ctx, httpClient, doc.UserinfoEndpoint, res.AccessToken)
		if uiErr == nil {
			if res.Subject == "" {
				res.Subject = info.Sub
			}

			if res.Email == "" {
				res.Email = info.Email
			}

			if res.Name == "" {
				res.Name = info.Name
			}
		} else if res.Subject == "" {
			return LoginResult{}, uiErr
		}
	}

	if res.Subject == "" {
		return LoginResult{}, ErrIdentityMissing
	}

	if len(res.Scopes) == 0 {
		if fields := strings.Fields(tok.Scope); len(fields) > 0 {
			res.Scopes = fields
		} else {
			res.Scopes = requestedScopes
		}
	}

	if res.ExpiresAt.IsZero() && tok.ExpiresIn > 0 {
		res.ExpiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}

	return res, nil
}

type userinfoResponse struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

func fetchUserinfo(ctx context.Context, httpClient *http.Client, endpoint, accessToken string) (userinfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return userinfoResponse{}, fmt.Errorf("build userinfo request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return userinfoResponse{}, fmt.Errorf("fetch userinfo: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return userinfoResponse{}, fmt.Errorf("read userinfo response: %w", err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return userinfoResponse{}, fmt.Errorf("%w: userinfo HTTP %d: %s", ErrTokenRequestFailed, resp.StatusCode, sanitizeBodySnippet(body))
	}

	var info userinfoResponse
	if err := json.Unmarshal(body, &info); err != nil {
		return userinfoResponse{}, fmt.Errorf("decode userinfo response: %w", err)
	}

	return info, nil
}

func pkcePair() (verifier string, challenge string, err error) {
	verifier, err = randomURLToken()
	if err != nil {
		return "", "", err
	}

	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])

	return verifier, challenge, nil
}

func randomURLToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}

	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("sleep interrupted: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

func quoteWindowsStartURL(rawURL string) string {
	return `"` + strings.ReplaceAll(rawURL, `"`, `%22`) + `"`
}

// OpenBrowser launches an OAuth URL in the system browser.
func OpenBrowser(ctx context.Context, rawURL string) error {
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", rawURL)
	case "windows":
		cmd = exec.CommandContext(ctx, "cmd", "/c", "start", "", quoteWindowsStartURL(rawURL)) //nolint:gosec // URL is quoted for cmd/start; browser launch intentionally uses the OAuth URL.
	default:
		cmd = exec.CommandContext(ctx, "xdg-open", rawURL)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open browser: %w", err)
	}

	return nil
}
