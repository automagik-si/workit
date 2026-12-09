package automagikid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"

	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/secrets"
)

var (
	// ErrNilStore indicates a nil secrets.Store was passed to a session helper.
	ErrNilStore = errors.New("secrets store is nil")
	// ErrSessionMissingSubject indicates a login result cannot be persisted without a subject.
	ErrSessionMissingSubject = errors.New("session missing subject")
	// ErrEmptyAccountKey indicates an empty account/subject identifier was supplied.
	ErrEmptyAccountKey = errors.New("empty account identifier")
	errSessionLock     = errors.New("could not lock Automagik ID sessions")
)

var sessionMemoryLock sync.Mutex

// The file keyring writes in place and RFC 0032 invalidates a token family on
// reuse. Lock session reads and mutations across CLI processes.
func lockSessions(ctx context.Context, store secrets.Store) (func(), error) {
	if _, ok := store.(*secrets.KeyringStore); !ok {
		sessionMemoryLock.Lock()
		return sessionMemoryLock.Unlock, nil
	}

	dir, err := config.EnsureDir()
	if err != nil {
		return nil, fmt.Errorf("prepare Automagik ID session lock: %w", err)
	}
	lock := flock.New(filepath.Join(dir, "automagik-id.lock"), flock.SetPermissions(0o600))

	ctx, cancel := context.WithTimeout(ctx, 2*DefaultHTTPTimeout)
	defer cancel()

	ok, err := lock.TryLockContext(ctx, 25*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("lock Automagik ID sessions: %w", err)
	}

	if !ok {
		return nil, errSessionLock
	}

	return func() { _ = lock.Close() }, nil
}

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

	unlock, err := lockSessions(context.Background(), store)
	if err != nil {
		return "", err
	}
	defer unlock()

	if err := writeSession(store, accountKey, session); err != nil {
		return "", err
	}

	return accountKey, nil
}

func writeSession(store secrets.Store, accountKey string, session StoredSession) error {
	payload, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}

	tok := secrets.Token{
		Client:       ClientName,
		Email:        accountKey,
		Scopes:       session.Scopes,
		CreatedAt:    session.UpdatedAt,
		RefreshToken: string(payload),
	}

	if err := store.SetToken(ClientName, accountKey, tok); err != nil {
		return fmt.Errorf("store automagik-id session: %w", err)
	}

	return nil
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

	unlock, err := lockSessions(context.Background(), store)
	if err != nil {
		return StoredSession{}, err
	}
	defer unlock()

	tok, err := store.GetToken(ClientName, key)
	if err == nil {
		return decodeStoredSession(tok)
	}

	sessions, listErr := listSessions(store)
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
	unlock, err := lockSessions(context.Background(), store)
	if err != nil {
		return nil, err
	}
	defer unlock()

	return listSessions(store)
}

func listSessions(store secrets.Store) ([]StoredSession, error) {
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

	unlock, err := lockSessions(context.Background(), store)
	if err != nil {
		return err
	}
	defer unlock()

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

	unlock, err := lockSessions(context.Background(), store)
	if err != nil {
		return 0, err
	}
	defer unlock()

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
