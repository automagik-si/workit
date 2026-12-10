package googleauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"

	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/config"
)

const (
	maxConsecutivePollErrors = 3
	maxPollBodyBytes         = 64 * 1024
	maxPollSnippetBytes      = 512
	defaultPollInterval      = 2 * time.Second
	relayFallbackHint        = "For cloud auth, run 'wk auth id-login && wk auth connect google'. " +
		"For local loopback with your own OAuth credentials, run 'wk auth add <email> --no-relay'"
)

// Exported sentinel errors for headless relay polling.
var (
	ErrRelayUnavailable     = errors.New("relay unavailable")
	ErrRelayInvalidResponse = errors.New("unexpected non-JSON relay response")
	ErrTokenConsumed        = errors.New("token has already been retrieved")
	ErrTokenNotFound        = errors.New("token not found or expired")
)

var (
	errMissingCallbackServer = errors.New("callback server URL required for headless auth. " +
		"Set --callback-server for a self-hosted relay. " +
		"On a headless machine, run 'wk auth id-login --device-code && wk auth connect google'. " +
		relayFallbackHint)
	errPollTimeout = errors.New("timeout waiting for token")
	pollInterval   = defaultPollInterval
)

type retryablePollError struct {
	err error
}

func (e *retryablePollError) Error() string {
	return e.err.Error()
}

func (e *retryablePollError) Unwrap() error {
	return e.err
}

// IsPollTimeout reports whether err is a poll timeout error.
// This is needed because errPollTimeout is unexported.
func IsPollTimeout(err error) bool {
	return errors.Is(err, errPollTimeout)
}

// NewPollTimeoutError returns a poll timeout error for testing.
func NewPollTimeoutError() error {
	return errPollTimeout
}

// HeadlessAuthInfo contains the information needed for headless OAuth flow.
type HeadlessAuthInfo struct {
	AuthURL   string `json:"auth_url"`
	State     string `json:"state"`
	PollURL   string `json:"poll_url"`
	ExpiresIn int    `json:"expires_in"`
}

// HeadlessOptions configures the headless OAuth flow.
type HeadlessOptions struct {
	Services       []Service
	Scopes         []string
	ForceConsent   bool
	Readonly       bool
	Client         string
	CallbackServer string
}

// CallbackServerURL returns the callback server URL from the provided sources,
// in order of precedence: override > env var > config file > build-time default.
func CallbackServerURL(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override), nil
	}

	if envURL := os.Getenv("WK_CALLBACK_SERVER"); strings.TrimSpace(envURL) != "" {
		return strings.TrimSpace(envURL), nil
	}

	// Check config file
	if cfg, cfgErr := config.ReadConfig(); cfgErr == nil && strings.TrimSpace(cfg.CallbackServer) != "" {
		return strings.TrimSpace(cfg.CallbackServer), nil
	}

	if strings.TrimSpace(config.DefaultCallbackServer) != "" {
		return strings.TrimSpace(config.DefaultCallbackServer), nil
	}

	return "", errMissingCallbackServer
}

// HeadlessAuthorize generates an OAuth URL for headless authentication.
// The user must visit the URL and complete authentication in a browser.
// The callback server will receive the token which can be polled for.
func HeadlessAuthorize(ctx context.Context, opts HeadlessOptions) (HeadlessAuthInfo, error) {
	callbackServer, err := CallbackServerURL(opts.CallbackServer)
	if err != nil {
		return HeadlessAuthInfo{}, err
	}

	if len(opts.Scopes) == 0 {
		return HeadlessAuthInfo{}, errMissingScopes
	}

	creds, err := readClientCredentials(opts.Client)
	if err != nil {
		return HeadlessAuthInfo{}, err
	}

	state, err := randomStateFn()
	if err != nil {
		return HeadlessAuthInfo{}, err
	}

	// Build redirect URL pointing to the callback server
	redirectURL := strings.TrimSuffix(callbackServer, "/") + "/callback"

	cfg := oauth2.Config{
		ClientID:     creds.ClientID,
		ClientSecret: creds.ClientSecret,
		Endpoint:     oauthEndpoint,
		RedirectURL:  redirectURL,
		Scopes:       opts.Scopes,
	}

	authURL := cfg.AuthCodeURL(state, authURLParams(opts.ForceConsent, opts.Readonly)...)

	pollURL := strings.TrimSuffix(callbackServer, "/") + "/token/" + state

	return HeadlessAuthInfo{
		AuthURL:   authURL,
		State:     state,
		PollURL:   pollURL,
		ExpiresIn: 300, // 5 minutes default TTL on callback server
	}, nil
}

// PollResponse represents the response from polling the callback server.
type PollResponse struct {
	// Token fields (when ready)
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	Expiry       string `json:"expiry,omitempty"`

	// Status fields (when pending or error)
	Status  string `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// PollForToken polls the callback server until a token is ready or timeout.
func PollForToken(ctx context.Context, callbackServer, state string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}

	pollURL := strings.TrimSuffix(callbackServer, "/") + "/token/" + state

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	interval := pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	consecutiveErrors := 0

	for {
		select {
		case <-ctx.Done():
			return "", errPollTimeout
		case <-ticker.C:
			refreshToken, done, err := pollOnce(ctx, client, pollURL)
			if err == nil {
				consecutiveErrors = 0

				if done {
					return refreshToken, nil
				}

				continue
			}

			var retryErr *retryablePollError
			if errors.As(err, &retryErr) {
				consecutiveErrors++
				if consecutiveErrors >= maxConsecutivePollErrors {
					return "", retryErr.err
				}

				continue
			}

			return "", err
		}
	}
}

func pollOnce(ctx context.Context, client *http.Client, pollURL string) (refreshToken string, done bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return "", false, fmt.Errorf("create poll request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", false, &retryablePollError{
			err: fmt.Errorf("%w (request failed: %w). %s", ErrRelayUnavailable, err, relayFallbackHint),
		}
	}

	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPollBodyBytes))
	if readErr != nil {
		return "", false, &retryablePollError{
			err: fmt.Errorf("%w (read response failed: %w). %s", ErrRelayUnavailable, readErr, relayFallbackHint),
		}
	}

	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusNotFound:
		// Token pending or not yet staged, continue polling.
		return "", false, nil

	case http.StatusGone:
		// Token already consumed.
		return "", false, ErrTokenConsumed

	case http.StatusOK:
		var pollResp PollResponse
		if err := json.Unmarshal(body, &pollResp); err != nil {
			snippet := sanitizeBodySnippet(body)

			return "", false, &retryablePollError{
				err: fmt.Errorf("%w: %w (HTTP %d: %s). %s", ErrRelayUnavailable, ErrRelayInvalidResponse, resp.StatusCode, snippet, relayFallbackHint),
			}
		}

		if pollResp.RefreshToken == "" {
			return "", false, errNoRefreshToken
		}

		return pollResp.RefreshToken, true, nil

	case http.StatusTooManyRequests:
		detail, isJSON := extractRelayErrorDetail(body)
		if !isJSON {
			return "", false, &retryablePollError{
				err: fmt.Errorf("%w: %w (HTTP %d: %s). %s", ErrRelayUnavailable, ErrRelayInvalidResponse, resp.StatusCode, detail, relayFallbackHint),
			}
		}

		return "", false, &retryablePollError{
			err: fmt.Errorf("%w (HTTP %d: %s). %s", ErrRelayUnavailable, resp.StatusCode, detail, relayFallbackHint),
		}

	default:
		detail, isJSON := extractRelayErrorDetail(body)

		// Other 4xx client errors (400, 401, 403, etc.) fail fast immediately.
		if resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError {
			if !isJSON {
				return "", false, fmt.Errorf("%w: %w (HTTP %d: %s). %s", ErrRelayUnavailable, ErrRelayInvalidResponse, resp.StatusCode, detail, relayFallbackHint)
			}

			return "", false, fmt.Errorf("%w (HTTP %d: %s). %s", ErrRelayUnavailable, resp.StatusCode, detail, relayFallbackHint)
		}

		// 5xx or unexpected non-JSON status codes retry up to maxConsecutivePollErrors.
		if !isJSON {
			return "", false, &retryablePollError{
				err: fmt.Errorf("%w: %w (HTTP %d: %s). %s", ErrRelayUnavailable, ErrRelayInvalidResponse, resp.StatusCode, detail, relayFallbackHint),
			}
		}

		return "", false, &retryablePollError{
			err: fmt.Errorf("%w (HTTP %d: %s). %s", ErrRelayUnavailable, resp.StatusCode, detail, relayFallbackHint),
		}
	}
}

func extractRelayErrorDetail(body []byte) (string, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return "empty response body", false
	}

	var pollResp PollResponse
	if err := json.Unmarshal(trimmed, &pollResp); err != nil {
		return sanitizeBodySnippet(trimmed), false
	}

	switch {
	case pollResp.Error != "" && pollResp.Message != "" && pollResp.Error != pollResp.Message:
		return sanitizeText(pollResp.Error + ": " + pollResp.Message), true
	case pollResp.Message != "":
		return sanitizeText(pollResp.Message), true
	case pollResp.Error != "":
		return sanitizeText(pollResp.Error), true
	case pollResp.Status != "":
		return sanitizeText(pollResp.Status), true
	default:
		return sanitizeBodySnippet(trimmed), true
	}
}

func sanitizeBodySnippet(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return "empty response body"
	}

	if len(trimmed) > maxPollSnippetBytes {
		trimmed = trimmed[:maxPollSnippetBytes]
	}

	return sanitizeText(string(trimmed))
}

func sanitizeText(s string) string {
	var b strings.Builder

	lastSpace := false

	for _, r := range s {
		if b.Len() >= maxPollSnippetBytes {
			break
		}

		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')

				lastSpace = true
			}

			continue
		}

		b.WriteRune(r)

		lastSpace = false
	}

	out := strings.TrimSpace(b.String())
	if out == "" {
		return "empty response body"
	}

	return out
}
