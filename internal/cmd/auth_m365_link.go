package cmd

import (
	"bytes"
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

	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/ui"
)

var createM365BrokerSessionOnServer = createRemoteM365BrokerSession

var (
	errM365NoPollKey         = errors.New("m365 broker returned no poll_key; upgrade the auth server or use --no-poll")
	errM365LinkEmailMismatch = errors.New("m365 broker bound the link to a different email")
	errM365LinkExpired       = errors.New("m365 login link expired before the login completed; a failed login is recorded in the broker audit log")
)

type AuthM365Cmd struct {
	LoginLink AuthM365LoginLinkCmd `cmd:"" name:"login-link" help:"Create a one-click Microsoft 365 read-only login link"`
}

type AuthM365LoginLinkCmd struct {
	Email        string `arg:"" name:"email" help:"Expected Microsoft 365 account email"`
	BaseURL      string `name:"base-url" help:"Public HTTPS broker base URL, e.g. https://login.workit.ai"`
	BrokerToken  string `name:"broker-token" help:"Bearer token allowed to create sessions on the M365 broker"`
	ForceConsent bool   `name:"force-consent" help:"Force Microsoft consent screen"`
	NoPoll       bool   `name:"no-poll" help:"Print the link and exit without waiting; the token is then never collected"`
}

type remoteM365BrokerSessionRequest struct {
	ExpectedEmail string `json:"expected_email"`
	ForceConsent  bool   `json:"force_consent"`
}

func createRemoteM365BrokerSession(ctx context.Context, baseURL string, brokerToken string, payload remoteM365BrokerSessionRequest) (msauth.BrokerSession, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return msauth.BrokerSession{}, fmt.Errorf("encode m365 broker session request: %w", err)
	}

	sessionURL := strings.TrimRight(baseURL, "/") + "/m365/sessions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sessionURL, bytes.NewReader(body))
	if err != nil {
		return msauth.BrokerSession{}, fmt.Errorf("create m365 broker session request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+brokerToken)

	client := &http.Client{Timeout: 30 * time.Second}

	resp, err := client.Do(req)
	if err != nil {
		return msauth.BrokerSession{}, fmt.Errorf("create m365 broker session: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return msauth.BrokerSession{}, fmt.Errorf("create m365 broker session: status %d", resp.StatusCode)
	}

	var session msauth.BrokerSession
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&session); err != nil {
		return msauth.BrokerSession{}, fmt.Errorf("decode m365 broker session: %w", err)
	}
	if strings.TrimSpace(session.LoginURL) == "" {
		return msauth.BrokerSession{}, fmt.Errorf("decode m365 broker session: missing login_url")
	}

	return session, nil
}

func (c *AuthM365LoginLinkCmd) resolveBrokerBaseURL() (string, error) {
	baseURL := strings.TrimSpace(c.BaseURL)
	if baseURL == "" {
		callbackServer, err := googleauth.CallbackServerURL("")
		if err != nil {
			return "", usage("m365 login-link requires --base-url (or use 'wk auth connect m365')")
		}
		baseURL = strings.TrimRight(callbackServer, "/")
	}

	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", usage("invalid m365 broker --base-url")
	}

	return baseURL, nil
}

func (c *AuthM365LoginLinkCmd) resolveBrokerToken() (string, error) {
	token := strings.TrimSpace(c.BrokerToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("WK_M365_BROKER_TOKEN"))
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("WK_BROKER_ADMIN_TOKEN"))
	}
	if token == "" {
		return "", usage("m365 login-link requires --broker-token or WK_M365_BROKER_TOKEN")
	}

	return token, nil
}

func (c *AuthM365LoginLinkCmd) Run(ctx context.Context, _ *RootFlags) error {
	email := strings.TrimSpace(c.Email)
	if email == "" {
		return usage("empty email")
	}
	baseURL, err := c.resolveBrokerBaseURL()
	if err != nil {
		return err
	}
	brokerToken, err := c.resolveBrokerToken()
	if err != nil {
		return err
	}
	if !c.NoPoll {
		// Fail before a link is handed out, not after the user has logged in.
		if keychainErr := ensureKeychainAccessIfNeeded(); keychainErr != nil {
			return fmt.Errorf("keychain access: %w", keychainErr)
		}
	}

	session, err := createM365BrokerSessionOnServer(ctx, baseURL, brokerToken, remoteM365BrokerSessionRequest{
		ExpectedEmail: email,
		ForceConsent:  c.ForceConsent,
	})
	if err != nil {
		return err
	}

	pollKey := session.PollKey
	session.PollKey = ""
	if !c.NoPoll {
		// Checked before printing, so a link whose token cannot be collected is never handed out.
		if pollKey == "" {
			return errM365NoPollKey
		}
		if normalizeEmail(session.ExpectedEmail) != normalizeEmail(email) {
			return fmt.Errorf("%w: got %s, expected %s", errM365LinkEmailMismatch, session.ExpectedEmail, email)
		}
	}

	u := ui.FromContext(ctx)
	if outfmt.IsJSON(ctx) {
		if err := outfmt.WriteJSON(ctx, os.Stdout, session); err != nil {
			return err
		}
	} else {
		u.Out().Printf("login_url\t%s", session.LoginURL)
		u.Out().Printf("expected_email\t%s", session.ExpectedEmail)
		u.Out().Printf("expires_at\t%s", session.ExpiresAt.Format(time.RFC3339))
	}
	if c.NoPoll {
		return nil
	}

	return collectM365Token(ctx, u, baseURL, pollKey, session)
}

// collectM365Token waits for the user to finish the Microsoft login, then stores the
// refresh token under the m365 client, like `wk auth add --services m365 --readonly`.
func collectM365Token(ctx context.Context, u *ui.UI, baseURL string, pollKey string, session msauth.BrokerSession) error {
	if !outfmt.IsJSON(ctx) {
		u.Err().Println("Waiting for the Microsoft 365 login to complete...")
	}

	// The broker consumes the state at the callback, which must happen before expires_at.
	refreshToken, err := pollForToken(ctx, baseURL, pollKey, time.Until(session.ExpiresAt)+time.Minute)
	if googleauth.IsPollTimeout(err) {
		return errM365LinkExpired
	}
	if err != nil {
		return fmt.Errorf("poll m365 broker: %w", err)
	}

	return storeM365Token(ctx, u, normalizeEmail(session.ExpectedEmail), refreshToken)
}
