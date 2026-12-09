package msauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/99designs/keyring"
	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/secrets"
)

var (
	ErrNilSecretsStore = errors.New("m365 secrets store is nil")
	ErrMissingEmail    = errors.New("m365 account email is required")
)

type persistingTokenSource struct {
	mu           sync.Mutex
	base         oauth2.TokenSource
	store        secrets.Store
	email        string
	services     []string
	scopes       []string
	refreshToken string
}

// TokenSource prefers local M365 credentials and persists their refresh token
// rotation. With no local grant it uses the connected Workit account.
func TokenSource(ctx context.Context, store secrets.Store, email string) (oauth2.TokenSource, error) {
	if store == nil {
		return nil, ErrNilSecretsStore
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	if normalizedEmail == "" {
		return cloudM365TokenSource(ctx, store, "", ErrMissingEmail)
	}

	stored, err := store.GetToken(ClientName, normalizedEmail)
	if err != nil {
		localErr := fmt.Errorf("load m365 token for %s: %w", normalizedEmail, err)
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return cloudM365TokenSource(ctx, store, normalizedEmail, localErr)
		}

		return nil, localErr
	}

	refreshToken := strings.TrimSpace(stored.RefreshToken)
	if refreshToken == "" {
		return cloudM365TokenSource(ctx, store, normalizedEmail, ErrNoRefreshToken)
	}

	requested := make([]string, 0, len(stored.Scopes))
	for _, s := range stored.Scopes {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || strings.EqualFold(trimmed, "offline_access") {
			continue
		}

		requested = append(requested, trimmed)
	}

	pilotScopes, err := GuardPilotScopes(requested)
	if err != nil {
		return nil, err
	}

	scopes := append([]string{"offline_access"}, pilotScopes...)

	settings, err := resolveOAuthSettings()
	if errors.Is(err, ErrMissingClientID) {
		return cloudM365TokenSource(ctx, store, normalizedEmail, err)
	}
	if err != nil {
		return nil, err
	}

	cfg := oauthConfigFn(settings, "", scopes)
	refreshCtx := context.WithValue(ctx, oauth2.HTTPClient, m365HTTPClient)
	base := cfg.TokenSource(refreshCtx, &oauth2.Token{RefreshToken: refreshToken})

	services := append([]string(nil), stored.Services...)
	if len(services) == 0 {
		services = []string{ClientName}
	}

	storedScopes := append([]string(nil), stored.Scopes...)
	if len(storedScopes) == 0 {
		storedScopes = pilotScopes
	}

	return &persistingTokenSource{
		base:         base,
		store:        store,
		email:        normalizedEmail,
		services:     services,
		scopes:       storedScopes,
		refreshToken: refreshToken,
	}, nil
}

func cloudM365TokenSource(ctx context.Context, store secrets.Store, email string, localErr error) (oauth2.TokenSource, error) {
	cloud, err := cloudconn.New(ctx, store, "", nil)
	if errors.Is(err, automagikid.ErrNoSession) {
		return nil, localErr
	}

	if err != nil {
		return nil, fmt.Errorf("initialize cloud connection: %w", err)
	}

	return cloud.TokenSource(ctx, cloudconn.M365, email), nil
}

func (p *persistingTokenSource) Token() (*oauth2.Token, error) {
	tok, err := p.base.Token()
	if err != nil {
		return nil, fmt.Errorf("refresh m365 token: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	rotated := strings.TrimSpace(tok.RefreshToken)
	if rotated != "" && rotated != p.refreshToken {
		if err := p.store.MergeToken(ClientName, p.email, secrets.Token{
			Client:       ClientName,
			Email:        p.email,
			Services:     p.services,
			Scopes:       p.scopes,
			RefreshToken: rotated,
		}); err != nil {
			return nil, fmt.Errorf("persist rotated m365 refresh token: %w", err)
		}

		p.refreshToken = rotated
	}

	return tok, nil
}
