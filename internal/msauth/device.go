package msauth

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
)

const (
	deviceCodeGrantType       = "urn:ietf:params:oauth:grant-type:device_code"
	defaultDevicePollInterval = 5 * time.Second
	defaultDeviceAuthTimeout  = 5 * time.Minute
	maxDeviceResponseBytes    = 1 << 20
)

var (
	ErrDeviceCodeExpired     = errors.New("m365 device code expired")
	ErrAuthorizationDeclined = errors.New("m365 authorization declined")
	ErrDeviceCodeRequest     = errors.New("m365 device code request failed")
	ErrEmailMismatch         = errors.New("m365 authorized email mismatch")
)

var (
	deviceHTTPClient = &http.Client{Timeout: 30 * time.Second}
	deviceSleepFn    = sleepWithContext
)

// DeviceAuthorizeOptions configures the Microsoft 365 OAuth 2.0 device-code flow.
type DeviceAuthorizeOptions struct {
	ExpectedEmail string
	Readonly      bool
	ForceConsent  bool
	Timeout       time.Duration
	PromptWriter  io.Writer
}

type deviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURL         string `json:"verification_url"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	Message                 string `json:"message"`
	Error                   string `json:"error"`
	ErrorDescription        string `json:"error_description"`
}

type deviceTokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// AuthorizeDeviceCode runs the Microsoft Entra ID RFC 8628 device authorization flow
// restricted strictly to read-only pilot scopes.
func AuthorizeDeviceCode(ctx context.Context, opts DeviceAuthorizeOptions) (AuthorizeResult, error) {
	scopes, err := OAuthScopes(opts.Readonly)
	if err != nil {
		return AuthorizeResult{}, err
	}

	settings, err := resolveOAuthSettings()
	if err != nil {
		return AuthorizeResult{}, err
	}

	base := strings.TrimRight(entraBaseURL, "/") + "/" + settings.TenantID + "/oauth2/v2.0"
	deviceCodeURL := base + "/devicecode"
	tokenURL := base + "/token"

	dcResp, err := requestDeviceCode(ctx, deviceCodeURL, settings.ClientID, scopes)
	if err != nil {
		return AuthorizeResult{}, err
	}

	verificationURI := strings.TrimSpace(dcResp.VerificationURI)
	if verificationURI == "" {
		verificationURI = strings.TrimSpace(dcResp.VerificationURL)
	}

	promptWriter := opts.PromptWriter
	if promptWriter == nil {
		promptWriter = os.Stderr
	}

	if msg := strings.TrimSpace(dcResp.Message); msg != "" {
		_, _ = fmt.Fprintln(promptWriter, msg)
	} else {
		_, _ = fmt.Fprintf(promptWriter, "To sign in, use a web browser to open %s and enter the code %s to authenticate.\n", verificationURI, dcResp.UserCode)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultDeviceAuthTimeout
	}

	if dcResp.ExpiresIn > 0 {
		expiresDur := time.Duration(dcResp.ExpiresIn) * time.Second
		if expiresDur < timeout {
			timeout = expiresDur
		}
	}

	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	interval := defaultDevicePollInterval
	if dcResp.Interval > 0 {
		interval = time.Duration(dcResp.Interval) * time.Second
	}

	for {
		if sleepErr := deviceSleepFn(pollCtx, interval); sleepErr != nil {
			if errors.Is(sleepErr, context.DeadlineExceeded) {
				return AuthorizeResult{}, fmt.Errorf("%w: %w", ErrDeviceCodeExpired, sleepErr)
			}

			return AuthorizeResult{}, fmt.Errorf("%w: %w", ErrContextDone, sleepErr)
		}

		tok, pollErr := pollDeviceTokenOnce(pollCtx, tokenURL, settings.ClientID, dcResp.DeviceCode)
		if pollErr != nil {
			var pending *devicePendingError
			if errors.As(pollErr, &pending) {
				if pending.slowDown {
					interval += 5 * time.Second
				}

				continue
			}

			return AuthorizeResult{}, pollErr
		}

		if strings.TrimSpace(tok.RefreshToken) == "" {
			return AuthorizeResult{}, ErrNoRefreshToken
		}

		emailCtx, emailCancel := context.WithTimeout(ctx, defaultHTTPTimeout)
		email, emailErr := FetchEmail(emailCtx, tok.AccessToken)

		emailCancel()

		if emailErr != nil {
			return AuthorizeResult{}, emailErr
		}

		if expected := strings.TrimSpace(opts.ExpectedEmail); expected != "" && !strings.EqualFold(strings.TrimSpace(email), expected) {
			return AuthorizeResult{}, fmt.Errorf("%w: authorized as %s, expected %s", ErrEmailMismatch, email, expected)
		}

		return AuthorizeResult{
			Email:        email,
			RefreshToken: tok.RefreshToken,
		}, nil
	}
}

type devicePendingError struct {
	slowDown bool
}

func (e *devicePendingError) Error() string {
	if e.slowDown {
		return "slow_down"
	}

	return "authorization_pending"
}

func requestDeviceCode(ctx context.Context, deviceCodeURL string, clientID string, scopes []string) (deviceCodeResponse, error) {
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", strings.Join(scopes, " "))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, deviceCodeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return deviceCodeResponse{}, fmt.Errorf("%w: build request: %w", ErrDeviceCodeRequest, err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := deviceHTTPClient.Do(req)
	if err != nil {
		return deviceCodeResponse{}, fmt.Errorf("%w: %w", ErrDeviceCodeRequest, err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDeviceResponseBytes))
	if err != nil {
		return deviceCodeResponse{}, fmt.Errorf("%w: read response: %w", ErrDeviceCodeRequest, err)
	}

	var dcResp deviceCodeResponse
	if len(body) > 0 {
		if unmarshalErr := json.Unmarshal(body, &dcResp); unmarshalErr != nil {
			return deviceCodeResponse{}, fmt.Errorf("%w: HTTP %d invalid JSON: %w", ErrDeviceCodeRequest, resp.StatusCode, unmarshalErr)
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 || dcResp.Error != "" {
		detail := strings.TrimSpace(dcResp.Error)
		if desc := strings.TrimSpace(dcResp.ErrorDescription); desc != "" {
			detail += ": " + desc
		}

		if detail == "" {
			detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}

		return deviceCodeResponse{}, fmt.Errorf("%w: %s", ErrDeviceCodeRequest, detail)
	}

	verificationURI := strings.TrimSpace(dcResp.VerificationURI)
	if verificationURI == "" {
		verificationURI = strings.TrimSpace(dcResp.VerificationURL)
	}

	if strings.TrimSpace(dcResp.DeviceCode) == "" || strings.TrimSpace(dcResp.UserCode) == "" || verificationURI == "" {
		return deviceCodeResponse{}, fmt.Errorf("%w: incomplete device code response", ErrDeviceCodeRequest)
	}

	return dcResp, nil
}

func pollDeviceTokenOnce(ctx context.Context, tokenURL string, clientID string, deviceCode string) (deviceTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", deviceCodeGrantType)
	form.Set("client_id", clientID)
	form.Set("device_code", deviceCode)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return deviceTokenResponse{}, fmt.Errorf("build m365 device token request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := deviceHTTPClient.Do(req)
	if err != nil {
		return deviceTokenResponse{}, fmt.Errorf("poll m365 device token: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDeviceResponseBytes))
	if err != nil {
		return deviceTokenResponse{}, fmt.Errorf("read m365 device token response: %w", err)
	}

	var tok deviceTokenResponse
	if len(body) > 0 {
		if unmarshalErr := json.Unmarshal(body, &tok); unmarshalErr != nil {
			return deviceTokenResponse{}, fmt.Errorf("%w: HTTP %d invalid JSON: %w", ErrAuthorization, resp.StatusCode, unmarshalErr)
		}
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 && tok.Error == "" {
		return tok, nil
	}

	switch tok.Error {
	case "authorization_pending":
		return deviceTokenResponse{}, &devicePendingError{}
	case "slow_down":
		return deviceTokenResponse{}, &devicePendingError{slowDown: true}
	case "expired_token":
		return deviceTokenResponse{}, ErrDeviceCodeExpired
	case "authorization_declined", "access_denied":
		return deviceTokenResponse{}, ErrAuthorizationDeclined
	default:
		detail := strings.TrimSpace(tok.Error)
		if desc := strings.TrimSpace(tok.ErrorDescription); desc != "" {
			detail += ": " + desc
		}

		if detail == "" {
			detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}

		return deviceTokenResponse{}, fmt.Errorf("%w: %s", ErrAuthorization, detail)
	}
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
