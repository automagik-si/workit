package msauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManualAuthURLWithStateAndExchangeRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("WK_M365_CLIENT_ID", "test-client-id")
	t.Setenv("WK_M365_TENANT_ID", "organizations")

	origEntra := entraBaseURL
	origGraph := graphMeURL
	origRandom := randomStateFn

	t.Cleanup(func() {
		entraBaseURL = origEntra
		graphMeURL = origGraph
		randomStateFn = origRandom
	})

	randomStateFn = func() (string, error) {
		return "manual-state-123", nil
	}

	var gotVerifier string
	var gotCode string
	var gotRedirectURI string

	entraServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}

		gotVerifier = r.Form.Get("code_verifier")
		gotCode = r.Form.Get("code")
		gotRedirectURI = r.Form.Get("redirect_uri")

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at-manual","refresh_token":"rt-manual","token_type":"Bearer","expires_in":3600}`))
	}))
	defer entraServer.Close()

	graphServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer at-manual" {
			t.Fatalf("Authorization = %q", got)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mail":"pilot@example.com"}`))
	}))
	defer graphServer.Close()

	entraBaseURL = entraServer.URL
	graphMeURL = graphServer.URL

	step1, err := ManualAuthURLWithState(context.Background(), ManualAuthURLOptions{
		Readonly:     true,
		ForceConsent: true,
	})
	if err != nil {
		t.Fatalf("ManualAuthURLWithState: %v", err)
	}

	if step1.State != "manual-state-123" || !strings.Contains(step1.URL, "manual-state-123") {
		t.Fatalf("unexpected step1 result: %#v", step1)
	}

	statePath := filepath.Join(home, "workit", manualStateSubdir, "manual-state-123.json")

	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file perm = %o, want 0600", info.Mode().Perm())
	}

	redirectURL := "http://localhost:8085/oauth2/callback?code=auth-code-999&state=manual-state-123"

	res, err := ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:       redirectURL,
		ExpectedEmail: "pilot@example.com",
		Readonly:      true,
	})
	if err != nil {
		t.Fatalf("ExchangeManualRedirect: %v", err)
	}

	if res.Email != "pilot@example.com" || res.RefreshToken != "rt-manual" {
		t.Fatalf("unexpected result: %#v", res)
	}

	if gotVerifier == "" {
		t.Fatal("expected non-empty code_verifier")
	}

	parsedStep1URL, err := url.Parse(step1.URL)
	if err != nil {
		t.Fatalf("parse step1 url: %v", err)
	}
	wantSum := sha256.Sum256([]byte(gotVerifier))

	wantChallenge := base64.RawURLEncoding.EncodeToString(wantSum[:])
	if gotChallenge := parsedStep1URL.Query().Get("code_challenge"); gotChallenge != wantChallenge {
		t.Fatalf("code_challenge = %q, want %q for verifier", gotChallenge, wantChallenge)
	}

	if gotCode != "auth-code-999" || gotRedirectURI != "http://localhost:8085/oauth2/callback" {
		t.Fatalf("code=%q redirect_uri=%q", gotCode, gotRedirectURI)
	}

	if _, statErr := os.Stat(statePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected single-use state file to be removed, statErr=%v", statErr)
	}

	// Replay should fail closed.
	_, err = ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:       redirectURL,
		ExpectedEmail: "pilot@example.com",
		Readonly:      true,
	})
	if !errors.Is(err, ErrManualStateMissing) {
		t.Fatalf("expected ErrManualStateMissing on replay, got %v", err)
	}
}

func TestExchangeManualRedirectRejectsInvalidAndExpiredStates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("WK_M365_CLIENT_ID", "test-client-id")

	// Reject non-readonly.
	_, err := ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:  "http://localhost:8085/oauth2/callback?code=c&state=s",
		Readonly: false,
	})
	if !errors.Is(err, ErrPilotScopeNotAllowed) {
		t.Fatalf("expected ErrPilotScopeNotAllowed, got %v", err)
	}

	// Reject unsafe state (path traversal attempt).
	_, err = ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:  "http://localhost:8085/oauth2/callback?code=c&state=../../etc/passwd",
		Readonly: true,
	})
	if !errors.Is(err, ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch for traversal state, got %v", err)
	}

	// Reject missing state parameter.
	_, err = ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:  "http://localhost:8085/oauth2/callback?code=c",
		Readonly: true,
	})
	if !errors.Is(err, ErrMissingState) {
		t.Fatalf("expected ErrMissingState, got %v", err)
	}

	// Reject expired state.
	origNow := manualStateNowFn

	t.Cleanup(func() { manualStateNowFn = origNow })

	baseTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	manualStateNowFn = func() time.Time { return baseTime }

	step1, err := ManualAuthURLWithState(context.Background(), ManualAuthURLOptions{Readonly: true})
	if err != nil {
		t.Fatalf("ManualAuthURLWithState: %v", err)
	}

	manualStateNowFn = func() time.Time { return baseTime.Add(manualStateTTL + time.Second) }

	_, err = ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:  "http://localhost:8085/oauth2/callback?code=c&state=" + step1.State,
		Readonly: true,
	})
	if !errors.Is(err, ErrManualStateExpired) {
		t.Fatalf("expected ErrManualStateExpired, got %v", err)
	}
}

func TestExchangeManualRedirectConsumesStateOnFailedExchange(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("WK_M365_CLIENT_ID", "test-client-id")
	t.Setenv("WK_M365_TENANT_ID", "organizations")

	origEntra := entraBaseURL

	t.Cleanup(func() { entraBaseURL = origEntra })

	entraServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad code"}`))
	}))
	defer entraServer.Close()

	entraBaseURL = entraServer.URL

	step1, err := ManualAuthURLWithState(context.Background(), ManualAuthURLOptions{Readonly: true})
	if err != nil {
		t.Fatalf("ManualAuthURLWithState: %v", err)
	}

	redirectURL := "http://localhost:8085/oauth2/callback?code=bad-code&state=" + step1.State

	if _, exchangeErr := ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:  redirectURL,
		Readonly: true,
	}); exchangeErr == nil {
		t.Fatal("expected exchange error")
	}

	// Second attempt must fail with ErrManualStateMissing because state was consumed on first attempt.
	_, replayErr := ExchangeManualRedirect(context.Background(), ExchangeManualRedirectOptions{
		AuthURL:  redirectURL,
		Readonly: true,
	})
	if !errors.Is(replayErr, ErrManualStateMissing) {
		t.Fatalf("expected ErrManualStateMissing after failed exchange, got %v", replayErr)
	}
}
