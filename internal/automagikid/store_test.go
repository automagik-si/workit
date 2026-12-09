package automagikid

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/secrets"
)

func TestSessionStore_RoundTripWithKeyringStore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "test-keyring-password")

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatalf("secrets.OpenDefault: %v", err)
	}

	res1 := LoginResult{
		Issuer:       DefaultIssuer,
		ClientID:     DefaultCLIClientID,
		Resource:     DefaultResourceURL,
		Subject:      "sub_Alice_01",
		Email:        "Alice@Example.com",
		Name:         "Alice",
		Scopes:       []string{DefaultScopeRead, DefaultScopeWrite},
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
		ExpiresAt:    time.Now().UTC().Add(5 * time.Minute),
	}

	key1, err := SaveSession(store, res1)
	if err != nil {
		t.Fatalf("SaveSession 1: %v", err)
	}

	if key1 != "alice@example.com" {
		t.Fatalf("expected normalized email key, got %q", key1)
	}

	res2 := LoginResult{
		Issuer:       DefaultIssuer,
		ClientID:     DefaultCLIClientID,
		Resource:     DefaultResourceURL,
		Subject:      "sub_bob_02",
		Scopes:       []string{DefaultScopeRead},
		AccessToken:  "at-2",
		RefreshToken: "rt-2",
	}

	key2, err := SaveSession(store, res2)
	if err != nil {
		t.Fatalf("SaveSession 2: %v", err)
	}

	if key2 != "sub_bob_02" {
		t.Fatalf("expected subject key fallback, got %q", key2)
	}

	// Lookup by email or by original subject should both work.
	gotByEmail, err := GetSession(store, "alice@example.com")
	if err != nil {
		t.Fatalf("GetSession by email: %v", err)
	}

	if gotByEmail.Subject != "sub_Alice_01" || gotByEmail.RefreshToken != "rt-1" {
		t.Fatalf("unexpected session by email: %+v", gotByEmail)
	}

	gotBySub, err := GetSession(store, "sub_Alice_01")
	if err != nil {
		t.Fatalf("GetSession by sub: %v", err)
	}

	if gotBySub.Email != "alice@example.com" {
		t.Fatalf("unexpected session by sub: %+v", gotBySub)
	}

	// Unrelated client tokens must be ignored by ListSessions.
	if setErr := store.SetToken("default", "other@example.com", secrets.Token{
		Email:        "other@example.com",
		RefreshToken: "google-rt",
	}); setErr != nil {
		t.Fatalf("SetToken other client: %v", setErr)
	}

	sessions, err := ListSessions(store)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}

	if len(sessions) != 2 {
		t.Fatalf("expected 2 automagik-id sessions, got %d", len(sessions))
	}

	if delErr := DeleteSession(store, "sub_Alice_01"); delErr != nil {
		t.Fatalf("DeleteSession by sub: %v", delErr)
	}

	sessions, err = ListSessions(store)
	if err != nil {
		t.Fatalf("ListSessions after delete: %v", err)
	}

	if len(sessions) != 1 || sessions[0].Subject != "sub_bob_02" {
		t.Fatalf("unexpected remaining sessions: %+v", sessions)
	}

	n, err := DeleteAllSessions(store)
	if err != nil {
		t.Fatalf("DeleteAllSessions: %v", err)
	}

	if n != 1 {
		t.Fatalf("expected 1 deleted session, got %d", n)
	}

	// Unrelated client token must remain untouched.
	if _, otherErr := store.GetToken("default", "other@example.com"); otherErr != nil {
		t.Fatalf("expected unrelated client token to remain intact: %v", otherErr)
	}
}

func TestSessionStore_Errors(t *testing.T) {
	t.Parallel()

	if _, err := SaveSession(nil, LoginResult{Subject: "s"}); !errors.Is(err, ErrNilStore) {
		t.Fatalf("expected ErrNilStore, got %v", err)
	}

	if _, err := GetSession(nil, "s"); !errors.Is(err, ErrNilStore) {
		t.Fatalf("expected ErrNilStore, got %v", err)
	}

	if _, err := ListSessions(nil); !errors.Is(err, ErrNilStore) {
		t.Fatalf("expected ErrNilStore, got %v", err)
	}

	if err := DeleteSession(nil, "s"); !errors.Is(err, ErrNilStore) {
		t.Fatalf("expected ErrNilStore, got %v", err)
	}

	if _, err := DeleteAllSessions(nil); !errors.Is(err, ErrNilStore) {
		t.Fatalf("expected ErrNilStore, got %v", err)
	}
}
