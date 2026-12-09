package msauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/oauth2"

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

// TokenSource loads the stored M365 refresh token for email, configures an OAuth 2.0
// refreshing TokenSource against the configured Entra tenant, and persists rotated
// refresh tokens back into store whenever Entra issues a replacement.
func TokenSource(ctx context.Context, store secrets.Store, email string) (oauth2.TokenSource, error) {
	if store == nil {
		return nil, ErrNilSecretsStore
	}

	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	if normalizedEmail == "" {
		return nil, ErrMissingEmail
	}

	stored, err := store.GetToken(ClientName, normalizedEmail)
	if err != nil {
		return nil, fmt.Errorf("load m365 token for %s: %w", normalizedEmail, err)
	}

	refreshToken := strings.TrimSpace(stored.RefreshToken)
	if refreshToken == "" {
		return nil, ErrNoRefreshToken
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
