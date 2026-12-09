package automagikid

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/secrets"
)

var (
	// ErrNilStore indicates a nil secrets.Store was passed to a session helper.
	ErrNilStore = errors.New("secrets store is nil")
	// ErrSessionMissingSubject indicates a login result cannot be persisted without a subject.
	ErrSessionMissingSubject = errors.New("session missing subject")
	// ErrEmptyAccountKey indicates an empty account/subject identifier was supplied.
	ErrEmptyAccountKey = errors.New("empty account identifier")
)

// StoredSession represents the JSON session record persisted in secrets.Store under ClientName.
type StoredSession struct {
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	Resource     string    `json:"resource,omitempty"`
	Subject      string    `json:"subject"`
	Email        string    `json:"email,omitempty"`
	Name         string    `json:"name,omitempty"`
	Scopes       []string  `json:"scopes,omitempty"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

// SessionAccountKey returns the canonical keyring account identifier for a LoginResult (email, or subject if email is absent).
func SessionAccountKey(res LoginResult) string {
	if email := strings.ToLower(strings.TrimSpace(res.Email)); email != "" {
		return email
	}

	return strings.TrimSpace(res.Subject)
}

// SaveSession persists a LoginResult as a JSON record under secrets.Store client ClientName.
func SaveSession(store secrets.Store, res LoginResult) (string, error) {
	if store == nil {
		return "", ErrNilStore
	}

	sub := strings.TrimSpace(res.Subject)
	if sub == "" {
		return "", ErrSessionMissingSubject
	}

	accountKey := SessionAccountKey(res)
	now := time.Now().UTC()

	session := StoredSession{
		Issuer:       res.Issuer,
		ClientID:     res.ClientID,
		Resource:     res.Resource,
		Subject:      sub,
		Email:        strings.ToLower(strings.TrimSpace(res.Email)),
		Name:         strings.TrimSpace(res.Name),
		Scopes:       res.Scopes,
		AccessToken:  res.AccessToken,
		RefreshToken: res.RefreshToken,
		IDToken:      res.IDToken,
		TokenType:    res.TokenType,
		ExpiresAt:    res.ExpiresAt,
		UpdatedAt:    now,
	}

	payload, err := json.Marshal(session)
	if err != nil {
		return "", fmt.Errorf("encode session: %w", err)
	}

	tok := secrets.Token{
		Client:       ClientName,
		Email:        accountKey,
		Scopes:       res.Scopes,
		CreatedAt:    now,
		RefreshToken: string(payload),
	}

	if err := store.SetToken(ClientName, accountKey, tok); err != nil {
		return "", fmt.Errorf("store automagik-id session: %w", err)
	}

	return accountKey, nil
}

// GetSession retrieves a StoredSession by email or subject from secrets.Store.
func GetSession(store secrets.Store, account string) (StoredSession, error) {
	if store == nil {
		return StoredSession{}, ErrNilStore
	}

	key := strings.TrimSpace(account)
	if key == "" {
		return StoredSession{}, ErrEmptyAccountKey
	}

	tok, err := store.GetToken(ClientName, key)
	if err == nil {
		return decodeStoredSession(tok)
	}

	sessions, listErr := ListSessions(store)
	if listErr == nil {
		for _, s := range sessions {
			if strings.EqualFold(s.Subject, key) || strings.EqualFold(s.Email, key) {
				return s, nil
			}
		}
	}

	return StoredSession{}, fmt.Errorf("get automagik-id session %q: %w", key, err)
}

// ListSessions returns all persisted Automagik ID sessions from secrets.Store.
func ListSessions(store secrets.Store) ([]StoredSession, error) {
	if store == nil {
		return nil, ErrNilStore
	}

	tokens, err := store.ListTokens()
	if err != nil {
		return nil, fmt.Errorf("list automagik-id tokens: %w", err)
	}

	sessions := make([]StoredSession, 0)

	for _, tok := range tokens {
		if tok.Client != ClientName {
			continue
		}

		session, decErr := decodeStoredSession(tok)
		if decErr != nil {
			return nil, decErr
		}

		sessions = append(sessions, session)
	}

	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Email != sessions[j].Email {
			return sessions[i].Email < sessions[j].Email
		}

		return sessions[i].Subject < sessions[j].Subject
	})

	return sessions, nil
}

// DeleteSession removes a persisted Automagik ID session matched by email or subject.
func DeleteSession(store secrets.Store, account string) error {
	if store == nil {
		return ErrNilStore
	}

	key := strings.TrimSpace(account)
	if key == "" {
		return ErrEmptyAccountKey
	}

	deleted := false

	tokens, listErr := store.ListTokens()
	if listErr == nil {
		for _, tok := range tokens {
			if tok.Client != ClientName {
				continue
			}

			session, decErr := decodeStoredSession(tok)
			if decErr != nil {
				continue
			}

			if strings.EqualFold(tok.Email, key) || strings.EqualFold(session.Subject, key) || strings.EqualFold(session.Email, key) {
				if err := store.DeleteToken(ClientName, tok.Email); err != nil {
					return fmt.Errorf("delete automagik-id session %q: %w", tok.Email, err)
				}

				deleted = true
			}
		}
	}

	if deleted {
		return nil
	}

	if err := store.DeleteToken(ClientName, key); err != nil {
		return fmt.Errorf("delete automagik-id session %q: %w", key, err)
	}

	return nil
}

// DeleteAllSessions removes all persisted Automagik ID sessions and returns how many were removed.
func DeleteAllSessions(store secrets.Store) (int, error) {
	if store == nil {
		return 0, ErrNilStore
	}

	tokens, err := store.ListTokens()
	if err != nil {
		return 0, fmt.Errorf("list automagik-id tokens: %w", err)
	}

	deleted := 0

	for _, tok := range tokens {
		if tok.Client != ClientName {
			continue
		}

		if delErr := store.DeleteToken(ClientName, tok.Email); delErr != nil {
			return deleted, fmt.Errorf("delete automagik-id session %q: %w", tok.Email, delErr)
		}

		deleted++
	}

	return deleted, nil
}

func decodeStoredSession(tok secrets.Token) (StoredSession, error) {
	var session StoredSession
	if strings.HasPrefix(strings.TrimSpace(tok.RefreshToken), "{") {
		if err := json.Unmarshal([]byte(tok.RefreshToken), &session); err != nil {
			return StoredSession{}, fmt.Errorf("decode automagik-id session for %q: %w", tok.Email, err)
		}
	} else {
		session = StoredSession{
			Email:        tok.Email,
			Scopes:       tok.Scopes,
			RefreshToken: tok.RefreshToken,
			UpdatedAt:    tok.CreatedAt,
		}
	}

	if session.Subject == "" && session.Email == "" {
		session.Email = tok.Email
	}

	if len(session.Scopes) == 0 && len(tok.Scopes) > 0 {
		session.Scopes = tok.Scopes
	}

	return session, nil
}
