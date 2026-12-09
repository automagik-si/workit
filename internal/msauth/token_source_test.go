package msauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/99designs/keyring"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/secrets"
)

var errUnexpectedAccessToken = errors.New("unexpected access token")

type memSecretsStore struct {
	tokens   map[string]secrets.Token
	defaults map[string]string
}

func newMemSecretsStore() *memSecretsStore {
	return &memSecretsStore{
		tokens:   make(map[string]secrets.Token),
		defaults: make(map[string]string),
	}
}

func (m *memSecretsStore) Keys() ([]string, error) {
	keys := make([]string, 0, len(m.tokens))
	for k := range m.tokens {
		keys = append(keys, k)
	}

	return keys, nil
}

func (m *memSecretsStore) SetToken(client string, email string, tok secrets.Token) error {
	m.tokens[secrets.TokenKey(client, email)] = tok
	return nil
}

func (m *memSecretsStore) MergeToken(client string, email string, tok secrets.Token) error {
	existing, err := m.GetToken(client, email)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return m.SetToken(client, email, tok)
		}

		return err
	}

	return m.SetToken(client, email, secrets.MergeTokenFields(existing, tok))
}

func (m *memSecretsStore) GetToken(client string, email string) (secrets.Token, error) {
	tok, ok := m.tokens[secrets.TokenKey(client, email)]
	if !ok {
		return secrets.Token{}, keyring.ErrKeyNotFound
	}

	return tok, nil
}

func (m *memSecretsStore) DeleteToken(client string, email string) error {
	delete(m.tokens, secrets.TokenKey(client, email))
	return nil
}

func (m *memSecretsStore) ListTokens() ([]secrets.Token, error) {
	out := make([]secrets.Token, 0, len(m.tokens))
	for _, tok := range m.tokens {
		out = append(out, tok)
	}

	return out, nil
}

func (m *memSecretsStore) GetDefaultAccount(client string) (string, error) {
	return m.defaults[client], nil
}

func (m *memSecretsStore) SetDefaultAccount(client string, email string) error {
	m.defaults[client] = email
	return nil
}

func TestTokenSourceRefreshesAndPersistsRotatedRefreshToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("WK_M365_CLIENT_ID", "test-client-id")
	t.Setenv("WK_M365_TENANT_ID", "contoso")

	origEntra := entraBaseURL

	t.Cleanup(func() { entraBaseURL = origEntra })

	var gotGrantType string
	var gotRefreshToken string

	entraServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/contoso/oauth2/v2.0/token" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}

		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}

		gotGrantType = r.Form.Get("grant_type")
		gotRefreshToken = r.Form.Get("refresh_token")

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "fresh-access-token",
			"refresh_token": "rotated-refresh-token",
			"token_type": "Bearer",
			"expires_in": 3600
		}`))
	}))
	defer entraServer.Close()

	entraBaseURL = entraServer.URL

	store := newMemSecretsStore()
	if err := store.SetToken(ClientName, "pilot@example.com", secrets.Token{
		Client:       ClientName,
		Email:        "pilot@example.com",
		Services:     []string{"m365"},
		Scopes:       PilotAllowedScopes(),
		RefreshToken: "initial-refresh-token",
	}); err != nil {
		t.Fatalf("SetToken: %v", err)
	}

	ts, err := TokenSource(context.Background(), store, "Pilot@Example.com")
	if err != nil {
		t.Fatalf("TokenSource: %v", err)
	}

	tok, err := ts.Token()
	if err != nil {
		t.Fatalf("ts.Token(): %v", err)
	}

	if tok.AccessToken != "fresh-access-token" {
		t.Fatalf("access token = %q", tok.AccessToken)
	}

	if gotGrantType != "refresh_token" || gotRefreshToken != "initial-refresh-token" {
		t.Fatalf("grant=%q refresh=%q", gotGrantType, gotRefreshToken)
	}

	updated, err := store.GetToken(ClientName, "pilot@example.com")
	if err != nil {
		t.Fatalf("GetToken after rotation: %v", err)
	}

	if updated.RefreshToken != "rotated-refresh-token" {
		t.Fatalf("persisted refresh_token = %q, want rotated-refresh-token", updated.RefreshToken)
	}

	if strings.Join(updated.Services, ",") != "m365" {
		t.Fatalf("services = %#v", updated.Services)
	}
}

func TestTokenSourceRejectsWriteScopesAndMissingInputs(t *testing.T) {
	if _, err := TokenSource(context.Background(), nil, "pilot@example.com"); !errors.Is(err, ErrNilSecretsStore) {
		t.Fatalf("expected ErrNilSecretsStore, got %v", err)
	}

	store := newMemSecretsStore()
	if _, err := TokenSource(context.Background(), store, "  "); !errors.Is(err, ErrMissingEmail) {
		t.Fatalf("expected ErrMissingEmail, got %v", err)
	}

	if err := store.SetToken(ClientName, "pilot@example.com", secrets.Token{
		Client:       ClientName,
		Email:        "pilot@example.com",
		Services:     []string{"m365"},
		Scopes:       []string{"Mail.Send"},
		RefreshToken: "rt",
	}); err != nil {
		t.Fatalf("SetToken: %v", err)
	}

	if _, err := TokenSource(context.Background(), store, "pilot@example.com"); !errors.Is(err, ErrPilotScopeNotAllowed) {
		t.Fatalf("expected ErrPilotScopeNotAllowed for Mail.Send, got %v", err)
	}
}

func TestTokenSourceConcurrentTokenCallsAreRaceFree(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("WK_M365_CLIENT_ID", "test-client-id")
	t.Setenv("WK_M365_TENANT_ID", "contoso")

	origEntra := entraBaseURL

	t.Cleanup(func() { entraBaseURL = origEntra })

	var refreshCalls atomic.Int32

	entraServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		refreshCalls.Add(1)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "concurrent-access-token",
			"refresh_token": "concurrent-rotated-rt",
			"token_type": "Bearer",
			"expires_in": 3600
		}`))
	}))
	defer entraServer.Close()

	entraBaseURL = entraServer.URL

	store := newMemSecretsStore()
	if err := store.SetToken(ClientName, "pilot@example.com", secrets.Token{
		Client:       ClientName,
		Email:        "pilot@example.com",
		Services:     []string{"m365"},
		Scopes:       PilotAllowedScopes(),
		RefreshToken: "initial-rt",
	}); err != nil {
		t.Fatalf("SetToken: %v", err)
	}

	ts, err := TokenSource(context.Background(), store, "pilot@example.com")
	if err != nil {
		t.Fatalf("TokenSource: %v", err)
	}

	const workers = 8

	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			tok, tokErr := ts.Token()
			if tokErr != nil {
				errs <- tokErr
				return
			}

			if tok.AccessToken != "concurrent-access-token" {
				errs <- fmt.Errorf("%w: %q", errUnexpectedAccessToken, tok.AccessToken)
			}
		}()
	}

	wg.Wait()
	close(errs)

	for tokErr := range errs {
		t.Fatalf("concurrent ts.Token() error: %v", tokErr)
	}

	if refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d, want 1", refreshCalls.Load())
	}

	updated, err := store.GetToken(ClientName, "pilot@example.com")
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}

	if updated.RefreshToken != "concurrent-rotated-rt" {
		t.Fatalf("RefreshToken = %q, want concurrent-rotated-rt", updated.RefreshToken)
	}
}

func TestM365CloudTokenSourceAndLocalPrecedence(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_ID_SUBJECT", "")
	t.Setenv("WK_M365_CLIENT_ID", "")
	t.Setenv("WK_M365_TENANT_ID", "")
	const account = "WorkSpace@example.test"
	var cloudCalls atomic.Int32

	workit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudCalls.Add(1)

		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-id-access" ||
			(r.URL.Path != "/connections/m365/"+account+"/token" && r.URL.Path != "/connections/m365/token") {
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "wrong request", http.StatusBadRequest)

			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token":"fixture-cloud-m365","token_type":"Bearer","expires_at":%q}`, time.Now().Add(time.Minute).Format(time.RFC3339Nano))
	}))
	defer workit.Close()

	store := newMemSecretsStore()
	if _, err := automagikid.SaveSession(store, automagikid.LoginResult{
		Subject: "subject-1", Resource: workit.URL, AccessToken: "fixture-id-access", ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, email := range []string{"  " + account + "  ", ""} {
		source, err := TokenSource(ctx, store, email)
		if err != nil {
			t.Fatal(err)
		}

		for range 2 {
			tok, err := source.Token()
			if err != nil || tok.AccessToken != "fixture-cloud-m365" || tok.RefreshToken != "" {
				t.Fatalf("unexpected cloud token or error: %v", err)
			}
		}
	}

	if cloudCalls.Load() != 2 {
		t.Fatalf("expected one call per source, got %d", cloudCalls.Load())
	}

	t.Setenv("WK_M365_CLIENT_ID", "fixture-entra-client")
	t.Setenv("WK_M365_TENANT_ID", "organizations")
	original := entraBaseURL

	t.Cleanup(func() { entraBaseURL = original })

	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "fixture-local-m365-refresh" {
			t.Errorf("unexpected local refresh request: %v (%v)", r.Form, err)
			http.Error(w, "wrong request", http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"fixture-local-m365","token_type":"Bearer","expires_in":120}`)
	}))
	defer local.Close()
	entraBaseURL = local.URL

	if err := store.SetToken(ClientName, strings.ToLower(account), secrets.Token{RefreshToken: "fixture-local-m365-refresh"}); err != nil {
		t.Fatal(err)
	}

	source, err := TokenSource(ctx, store, account)
	if err != nil {
		t.Fatal(err)
	}

	tok, err := source.Token()
	if err != nil || tok.AccessToken != "fixture-local-m365" || cloudCalls.Load() != 2 {
		t.Fatalf("local grant did not take precedence, calls=%d, err=%v", cloudCalls.Load(), err)
	}
}
