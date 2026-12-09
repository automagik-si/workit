package automagikid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/secrets"
)

var (
	ErrNoSession          = errors.New("no Automagik ID session. Run 'wk auth id-login'")
	errMultipleSessions   = errors.New("multiple Automagik ID sessions. Set WK_ID_SUBJECT to the session subject or email")
	errRefreshUnavailable = errors.New("cannot refresh the Automagik ID session. Run 'wk auth id-login' again")
)

type SessionOptions struct {
	Subject    string
	HTTPClient *http.Client
}

// SelectSession selects the only stored identity or an explicit subject or email.
func SelectSession(ctx context.Context, store secrets.Store, subject string) (StoredSession, error) {
	unlock, err := lockSessions(ctx, store)
	if err != nil {
		return StoredSession{}, err
	}
	defer unlock()

	return selectSession(store, subject)
}

func selectSession(store secrets.Store, subject string) (StoredSession, error) {
	sessions, err := listSessions(store)
	if err != nil {
		return StoredSession{}, err
	}

	if subject = strings.TrimSpace(subject); subject != "" {
		for _, session := range sessions {
			if session.Subject == subject || strings.EqualFold(session.Email, subject) {
				return session, nil
			}
		}

		return StoredSession{}, fmt.Errorf("no Automagik ID session matches the requested identity: %w", ErrNoSession)
	}

	switch len(sessions) {
	case 0:
		return StoredSession{}, ErrNoSession
	case 1:
		return sessions[0], nil
	default:
		return StoredSession{}, errMultipleSessions
	}
}

// ValidAccessToken returns a session with a current access token, refreshing it when needed.
func ValidAccessToken(ctx context.Context, store secrets.Store, opts SessionOptions) (StoredSession, error) {
	return RefreshSession(ctx, store, opts)
}

func sessionUsable(session StoredSession) bool {
	return session.AccessToken != "" && time.Until(session.ExpiresAt) > 10*time.Second
}

// RefreshSession reloads the selected session inside the refresh lock so concurrent
// callers use the rotated token written by the first successful exchange.
func RefreshSession(ctx context.Context, store secrets.Store, opts SessionOptions) (StoredSession, error) {
	unlock, err := lockSessions(ctx, store)
	if err != nil {
		return StoredSession{}, err
	}
	defer unlock()

	session, err := selectSession(store, opts.Subject)
	if err != nil {
		return StoredSession{}, err
	}

	if sessionUsable(session) {
		return session, nil
	}

	if session.RefreshToken == "" || session.Subject == "" || session.Issuer == "" {
		return StoredSession{}, errRefreshUnavailable
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultHTTPTimeout}
	}
	noRedirects := *client
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client = &noRedirects

	session.Resource = resolveResource(session.Resource)
	session.ClientID = resolveClientID(session.ClientID)

	doc, err := Discover(ctx, session.Issuer, WithDiscoveryHTTPClient(client))
	if err != nil {
		return StoredSession{}, err
	}

	validator, err := NewJWKSValidator(JWKSValidatorConfig{
		JWKSURI: doc.JWKSURI, ExpectedIssuer: doc.Issuer, ExpectedResource: session.Resource, HTTPClient: client,
	})
	if err != nil {
		return StoredSession{}, err
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return StoredSession{}, fmt.Errorf("refresh cancelled: %w", ctxErr)
	}
	// Finish validation and persistence even if the caller cancels after the
	// issuer has consumed the old refresh token.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultHTTPTimeout)
	defer cancel()

	tok, err := requestSessionRefresh(refreshCtx, client, doc.TokenEndpoint, session)
	if err != nil {
		return StoredSession{}, err
	}

	claims, err := validator.ValidateTokenWithOptions(refreshCtx, tok.AccessToken, ValidateOptions{RequireAccessToken: true})
	if err != nil {
		return StoredSession{}, err
	}

	if claims.Subject != session.Subject || !claims.ExpiresAt.After(time.Now()) {
		return StoredSession{}, ErrInvalidToken
	}

	session.AccessToken = strings.TrimSpace(tok.AccessToken)
	session.TokenType = "Bearer"
	session.ExpiresAt = claims.ExpiresAt
	session.Scopes = claims.Scopes

	session.UpdatedAt = time.Now().UTC()
	if rotated := strings.TrimSpace(tok.RefreshToken); rotated != "" {
		session.RefreshToken = rotated
	}

	if tok.IDToken != "" {
		session.IDToken = tok.IDToken
	}

	accountKey := SessionAccountKey(LoginResult{Email: session.Email, Subject: session.Subject})
	if err := writeSession(store, accountKey, session); err != nil {
		return StoredSession{}, err
	}

	return session, nil
}

func requestSessionRefresh(ctx context.Context, client *http.Client, endpoint string, session StoredSession) (oauthTokenResponse, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {session.RefreshToken},
		"client_id":     {session.ClientID},
		"resource":      {session.Resource},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("%w: build refresh request", ErrTokenRequestFailed)
	}

	req.Header.Set("Content-Type", contentTypeForm)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("%w: reach Automagik ID", ErrTokenRequestFailed)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("%w: read refresh response", ErrTokenRequestFailed)
	}

	var tok oauthTokenResponse
	if resp.StatusCode == http.StatusBadRequest && json.Unmarshal(body, &tok) == nil && tok.Error == "invalid_grant" {
		return oauthTokenResponse{}, errRefreshUnavailable
	}

	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &tok) != nil ||
		tok.Error != "" || strings.TrimSpace(tok.AccessToken) == "" ||
		(tok.TokenType != "" && !strings.EqualFold(tok.TokenType, "Bearer")) {
		return oauthTokenResponse{}, fmt.Errorf("%w: invalid refresh response (HTTP %d)", ErrTokenRequestFailed, resp.StatusCode)
	}

	return tok, nil
}
