package cmd

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/secrets"
	"github.com/automagik-si/workit/internal/ui"
)

func TestAuthManageCmd_ServicesAndOptions(t *testing.T) {
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "testpass")

	origAuth := authorizeGoogle
	origFetch := fetchAuthorizedEmail
	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	t.Cleanup(func() {
		authorizeGoogle = origAuth
		fetchAuthorizedEmail = origFetch
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
	})

	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	ensureKeychainAccess = func() error { return nil }

	var got googleauth.AuthorizeOptions
	authorizeGoogle = func(_ context.Context, opts googleauth.AuthorizeOptions) (string, error) {
		got = opts
		return "rt-manage", nil
	}
	fetchAuthorizedEmail = func(context.Context, string, string, []string, time.Duration) (string, error) {
		return "user@example.com", nil
	}

	if err := runKong(t, &AuthManageCmd{}, []string{"--services", "gmail,drive,gmail", "--force-consent", "--timeout", "2m"}, context.Background(), nil); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if !got.ForceConsent {
		t.Fatalf("expected force-consent")
	}
	if got.Timeout != 2*time.Minute {
		t.Fatalf("unexpected timeout: %v", got.Timeout)
	}
	if len(got.Services) != 2 {
		t.Fatalf("expected de-duped services, got %#v", got.Services)
	}

	tok, err := store.GetToken(config.DefaultClientName, "user@example.com")
	if err != nil {
		t.Fatalf("stored token: %v", err)
	}
	if tok.RefreshToken != "rt-manage" {
		t.Fatalf("refresh token = %q, want rt-manage", tok.RefreshToken)
	}
}

func TestAuthManageCmd_PrintURL_HeadlessAndHint(t *testing.T) {
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "testpass")

	origCB := callbackServerURLFn
	origHeadless := headlessAuthorize
	t.Cleanup(func() {
		callbackServerURLFn = origCB
		headlessAuthorize = origHeadless
	})

	callbackServerURLFn = func(string) (string, error) { return "https://auth.example.com", nil }

	var gotOpts googleauth.HeadlessOptions
	headlessAuthorize = func(_ context.Context, opts googleauth.HeadlessOptions) (googleauth.HeadlessAuthInfo, error) {
		gotOpts = opts
		return googleauth.HeadlessAuthInfo{
			AuthURL:   "https://accounts.google.com/o/oauth2/auth?state=st-manage",
			State:     "st-manage",
			PollURL:   "https://auth.example.com/token/st-manage",
			ExpiresIn: 300,
		}, nil
	}

	var stderr string
	stdout := captureStdout(t, func() {
		stderr = captureStderr(t, func() {
			u, uErr := ui.New(ui.Options{Stdout: os.Stdout, Stderr: os.Stderr, Color: "never"})
			if uErr != nil {
				t.Fatalf("ui.New: %v", uErr)
			}
			ctx := outfmt.WithMode(ui.WithUI(context.Background(), u), outfmt.Mode{JSON: true})

			if runErr := runKong(t, &AuthManageCmd{}, []string{"--services", "gmail,drive", "--print-url"}, ctx, nil); runErr != nil {
				t.Fatalf("execute: %v", runErr)
			}
		})
	})

	if len(gotOpts.Services) != 2 || gotOpts.CallbackServer != "https://auth.example.com" {
		t.Fatalf("unexpected headless opts: %#v", gotOpts)
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("json parse: %v\nout=%q", err, stdout)
	}
	if payload["state"] != "st-manage" || payload["poll_url"] != "https://auth.example.com/token/st-manage" {
		t.Fatalf("unexpected payload: %#v", payload)
	}
	if !strings.Contains(stderr, "Run: wk auth poll st-manage --services gmail,drive") {
		t.Fatalf("expected actionable poll hint in stderr, got: %q", stderr)
	}
}

func TestAuthManageCmd_InvalidService(t *testing.T) {
	if err := runKong(t, &AuthManageCmd{}, []string{"--services", "nope"}, context.Background(), nil); err == nil {
		t.Fatalf("expected error")
	}
}

func TestAuthManageCmd_DefaultServices_UserPreset(t *testing.T) {
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "testpass")

	origAuth := authorizeGoogle
	origFetch := fetchAuthorizedEmail
	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	t.Cleanup(func() {
		authorizeGoogle = origAuth
		fetchAuthorizedEmail = origFetch
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
	})

	openSecretsStore = func() (secrets.Store, error) { return newMemSecretsStore(), nil }
	ensureKeychainAccess = func() error { return nil }

	var got googleauth.AuthorizeOptions
	authorizeGoogle = func(_ context.Context, opts googleauth.AuthorizeOptions) (string, error) {
		got = opts
		return "rt", nil
	}
	fetchAuthorizedEmail = func(context.Context, string, string, []string, time.Duration) (string, error) {
		return "user@example.com", nil
	}

	if err := runKong(t, &AuthManageCmd{}, nil, context.Background(), nil); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if len(got.Services) != len(googleauth.UserServices()) {
		t.Fatalf("unexpected services: %v", got.Services)
	}
	for _, s := range got.Services {
		if s == googleauth.ServiceKeep {
			t.Fatalf("unexpected keep in services: %v", got.Services)
		}
	}
}

func TestAuthManageCmd_KeepRejected(t *testing.T) {
	if err := runKong(t, &AuthManageCmd{}, []string{"--services", "keep"}, context.Background(), nil); err == nil {
		t.Fatalf("expected error")
	}
}

func TestAuthManageCmd_RefusesReadOnlyMergeOverWriteToken(t *testing.T) {
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "testpass")

	origAuth := authorizeGoogle
	origFetch := fetchAuthorizedEmail
	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	t.Cleanup(func() {
		authorizeGoogle = origAuth
		fetchAuthorizedEmail = origFetch
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
	})

	store := newMemSecretsStore()
	if err := store.SetToken(config.DefaultClientName, "user@example.com", secrets.Token{
		Email:        "user@example.com",
		Services:     []string{"gmail"},
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.modify"},
		RefreshToken: "existing-write-rt",
	}); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	ensureKeychainAccess = func() error { return nil }
	authorizeGoogle = func(context.Context, googleauth.AuthorizeOptions) (string, error) {
		return "new-ro-rt", nil
	}
	fetchAuthorizedEmail = func(context.Context, string, string, []string, time.Duration) (string, error) {
		return "user@example.com", nil
	}

	err := runKong(t, &AuthManageCmd{}, []string{"--services", "gmail"}, context.Background(), &RootFlags{ReadOnly: true})
	if err == nil {
		t.Fatal("expected read-only merge refusal")
	}

	tok, getErr := store.GetToken(config.DefaultClientName, "user@example.com")
	if getErr != nil || tok.RefreshToken != "existing-write-rt" {
		t.Fatalf("expected existing write token preserved, got %#v err=%v", tok, getErr)
	}
}
