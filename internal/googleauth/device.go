package googleauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	defaultGoogleDeviceCodeURL = "https://oauth2.googleapis.com/device/code"
	deviceCodeGrantType        = "urn:ietf:params:oauth:grant-type:device_code"
	defaultDeviceIntervalSec   = 5
	deviceSlowDownIncrementSec = 5
	maxDeviceResponseBytes     = 64 * 1024
)

// Exported sentinel errors for RFC 8628 device authorization flow.
var (
	ErrDeviceCodeExpired       = errors.New("device code expired; please try again")
	ErrDeviceCodeDenied        = errors.New("authorization denied by user")
	ErrDeviceClientUnsupported = errors.New("oauth client does not support device code flow")
)

var (
	errMissingClientID   = errors.New("missing client_id for device authorization")
	errMissingDeviceCode = errors.New("missing device_code")
	errDeviceAuthFailed  = errors.New("device authorization request failed")
	errDevicePollFailed  = errors.New("device token polling failed")

	deviceCodeEndpoint           = defaultGoogleDeviceCodeURL
	devicePollUnit               = time.Second
	deviceOutputWriter io.Writer = os.Stderr
)

// DeviceAuthConfig configures RFC 8628 Google Device Authorization Flow.
type DeviceAuthConfig struct {
	ClientID      string
	ClientSecret  string
	DeviceCodeURL string
	TokenURL      string
	Scopes        []string
	HTTPClient    *http.Client
}

// DeviceAuthStart holds the initial response from Google's device code endpoint.
type DeviceAuthStart struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURL         string `json:"verification_url"`
	VerificationURLComplete string `json:"verification_url_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type deviceAuthStartWire struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURL         string `json:"verification_url"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURLComplete string `json:"verification_url_complete"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type deviceOAuthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type deviceTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
}

// StartDeviceAuthorization initiates RFC 8628 device authorization against Google's device code endpoint.
func StartDeviceAuthorization(ctx context.Context, cfg DeviceAuthConfig) (DeviceAuthStart, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return DeviceAuthStart{}, errMissingClientID
	}

	if len(cfg.Scopes) == 0 {
		return DeviceAuthStart{}, errMissingScopes
	}

	endpoint := strings.TrimSpace(cfg.DeviceCodeURL)
	if endpoint == "" {
		endpoint = deviceCodeEndpoint
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	form := url.Values{
		"client_id": {cfg.ClientID},
		"scope":     {strings.Join(cfg.Scopes, " ")},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceAuthStart{}, fmt.Errorf("create device code request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return DeviceAuthStart{}, fmt.Errorf("%w: %w", errDeviceAuthFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDeviceResponseBytes))
	if err != nil {
		return DeviceAuthStart{}, fmt.Errorf("read device code response: %w", err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return DeviceAuthStart{}, classifyDeviceOAuthError(errDeviceAuthFailed, resp.StatusCode, body)
	}

	var wire deviceAuthStartWire
	if err := json.Unmarshal(body, &wire); err != nil {
		return DeviceAuthStart{}, fmt.Errorf("decode device code response: %w", err)
	}

	verificationURL := strings.TrimSpace(wire.VerificationURL)
	if verificationURL == "" {
		verificationURL = strings.TrimSpace(wire.VerificationURI)
	}

	verificationComplete := strings.TrimSpace(wire.VerificationURLComplete)
	if verificationComplete == "" {
		verificationComplete = strings.TrimSpace(wire.VerificationURIComplete)
	}

	if strings.TrimSpace(wire.DeviceCode) == "" || strings.TrimSpace(wire.UserCode) == "" || verificationURL == "" {
		return DeviceAuthStart{}, fmt.Errorf("%w: incomplete device authorization response", errDeviceAuthFailed)
	}

	interval := wire.Interval
	if interval <= 0 {
		interval = defaultDeviceIntervalSec
	}

	return DeviceAuthStart{
		DeviceCode:              wire.DeviceCode,
		UserCode:                wire.UserCode,
		VerificationURL:         verificationURL,
		VerificationURLComplete: verificationComplete,
		ExpiresIn:               wire.ExpiresIn,
		Interval:                interval,
	}, nil
}

// PollDeviceToken polls Google's token endpoint until the user completes device authorization.
func PollDeviceToken(ctx context.Context, cfg DeviceAuthConfig, start DeviceAuthStart) (*oauth2.Token, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errMissingClientID
	}

	if strings.TrimSpace(start.DeviceCode) == "" {
		return nil, errMissingDeviceCode
	}

	tokenURL := strings.TrimSpace(cfg.TokenURL)
	if tokenURL == "" {
		tokenURL = oauthEndpoint.TokenURL
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	if start.ExpiresIn > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, time.Duration(start.ExpiresIn)*devicePollUnit)
		defer cancel()
	}

	intervalSec := start.Interval
	if intervalSec <= 0 {
		intervalSec = defaultDeviceIntervalSec
	}

	interval := time.Duration(intervalSec) * devicePollUnit

	for {
		timer := time.NewTimer(interval)

		select {
		case <-ctx.Done():
			timer.Stop()

			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, ErrDeviceCodeExpired
			}

			return nil, fmt.Errorf("device authorization canceled: %w", ctx.Err())
		case <-timer.C:
		}

		tok, pollAction, err := pollDeviceTokenOnce(ctx, client, tokenURL, cfg, start.DeviceCode)
		if err != nil {
			return nil, err
		}

		switch pollAction {
		case devicePollSuccess:
			return tok, nil
		case devicePollSlowDown:
			interval += time.Duration(deviceSlowDownIncrementSec) * devicePollUnit
		case devicePollPending:
			// Continue polling at the current interval.
		}
	}
}

// AuthorizeDeviceCode runs the full RFC 8628 device code flow and returns a refresh token.
func AuthorizeDeviceCode(ctx context.Context, opts AuthorizeOptions) (string, error) {
	if len(opts.Scopes) == 0 {
		return "", errMissingScopes
	}

	creds, err := readClientCredentials(opts.Client)
	if err != nil {
		return "", err
	}

	if opts.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	cfg := DeviceAuthConfig{
		ClientID:     creds.ClientID,
		ClientSecret: creds.ClientSecret,
		Scopes:       opts.Scopes,
	}

	start, err := StartDeviceAuthorization(ctx, cfg)
	if err != nil {
		return "", err
	}

	printDeviceInstructions(deviceOutputWriter, start)

	tok, err := PollDeviceToken(ctx, cfg, start)
	if err != nil {
		return "", err
	}

	return tok.RefreshToken, nil
}

type devicePollResult int

const (
	devicePollPending devicePollResult = iota
	devicePollSlowDown
	devicePollSuccess
)

func pollDeviceTokenOnce(
	ctx context.Context,
	client *http.Client,
	tokenURL string,
	cfg DeviceAuthConfig,
	deviceCode string,
) (*oauth2.Token, devicePollResult, error) {
	form := url.Values{
		"client_id":   {cfg.ClientID},
		"device_code": {deviceCode},
		"grant_type":  {deviceCodeGrantType},
	}

	if strings.TrimSpace(cfg.ClientSecret) != "" {
		form.Set("client_secret", cfg.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, devicePollPending, fmt.Errorf("create device token request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return nil, devicePollPending, fmt.Errorf("%w: %w", errDevicePollFailed, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDeviceResponseBytes))
	if err != nil {
		return nil, devicePollPending, fmt.Errorf("read device token response: %w", err)
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		var tokResp deviceTokenResponse
		if err := json.Unmarshal(body, &tokResp); err != nil {
			return nil, devicePollPending, fmt.Errorf("decode device token response: %w", err)
		}

		if strings.TrimSpace(tokResp.RefreshToken) == "" {
			return nil, devicePollPending, errNoRefreshToken
		}

		tok := &oauth2.Token{
			AccessToken:  tokResp.AccessToken,
			RefreshToken: tokResp.RefreshToken,
			TokenType:    tokResp.TokenType,
		}
		if tok.TokenType == "" {
			tok.TokenType = "Bearer"
		}

		if tokResp.ExpiresIn > 0 {
			tok.Expiry = time.Now().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
		}

		if tokResp.IDToken != "" {
			tok = tok.WithExtra(map[string]any{"id_token": tokResp.IDToken})
		}

		return tok, devicePollSuccess, nil
	}

	var errResp deviceOAuthErrorResponse
	if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
		switch errResp.Error {
		case "authorization_pending":
			return nil, devicePollPending, nil
		case "slow_down":
			return nil, devicePollSlowDown, nil
		case "expired_token":
			return nil, devicePollPending, ErrDeviceCodeExpired
		case "access_denied":
			return nil, devicePollPending, ErrDeviceCodeDenied
		}
	}

	return nil, devicePollPending, classifyDeviceOAuthError(errDevicePollFailed, resp.StatusCode, body)
}

func classifyDeviceOAuthError(baseErr error, statusCode int, body []byte) error {
	var errResp deviceOAuthErrorResponse
	if json.Unmarshal(body, &errResp) == nil && errResp.Error != "" {
		detail := errResp.Error
		if errResp.ErrorDescription != "" {
			detail += ": " + errResp.ErrorDescription
		}

		if errResp.Error == "unsupported_grant_type" || errResp.Error == "unauthorized_client" {
			return fmt.Errorf(
				"%w (%s) — Google device code flow requires a TV/Limited-Input OAuth client; for Web/Desktop clients use '--no-relay' or '--manual'",
				ErrDeviceClientUnsupported,
				detail,
			)
		}

		return fmt.Errorf("%w (HTTP %d: %s)", baseErr, statusCode, detail)
	}

	return fmt.Errorf("%w (HTTP %d: %s)", baseErr, statusCode, sanitizeBodySnippet(body))
}

func printDeviceInstructions(w io.Writer, start DeviceAuthStart) {
	if w == nil {
		return
	}

	_, _ = fmt.Fprintf(w, "To authorize, visit: %s\n", start.VerificationURL)
	_, _ = fmt.Fprintf(w, "And enter code: %s\n", start.UserCode)

	if start.VerificationURLComplete != "" {
		_, _ = fmt.Fprintf(w, "Direct link: %s\n", start.VerificationURLComplete)
	}
}
