package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/secrets"
)

func TestAuthAddM365UsesOAuthAndStoresToken(t *testing.T) {
	origOpen := openSecretsStore
	origAuth := authorizeM365
	origKeychain := ensureKeychainAccess
	t.Cleanup(func() {
		openSecretsStore = origOpen
		authorizeM365 = origAuth
		ensureKeychainAccess = origKeychain
	})

	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	ensureKeychainAccess = func() error { return nil }
	authorizeM365 = func(context.Context, msauth.AuthorizeOptions) (msauth.AuthorizeResult, error) {
		return msauth.AuthorizeResult{Email: "pilot@example.com", RefreshToken: "m365-refresh-token"}, nil
	}

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly"}); err != nil {
				t.Fatalf("auth add m365: %v", err)
			}
		})
	})

	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("json output: %v\n%s", err, out)
	}
	if payload["provider"] != "microsoft_graph" || payload["stored"] != true {
		t.Fatalf("unexpected output: %#v", payload)
	}
	tok, err := store.GetToken(msauth.ClientName, "pilot@example.com")
	if err != nil {
		t.Fatalf("stored m365 token: %v", err)
	}
	if tok.RefreshToken != "m365-refresh-token" {
		t.Fatalf("refresh token = %q", tok.RefreshToken)
	}
	if !stringSliceContainsForM365AuthTest(tok.Services, "m365") {
		t.Fatalf("services = %#v", tok.Services)
	}
}

func TestAuthAddM365RequiresReadonly(t *testing.T) {
	_ = captureStderr(t, func() {
		err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365"})
		if err == nil {
			t.Fatal("expected missing --readonly to fail closed")
		}
		if !strings.Contains(err.Error(), "--readonly") {
			t.Fatalf("expected --readonly error, got: %v", err)
		}
	})
}

func TestAuthAddM365RemoteStep1AndStep2(t *testing.T) {
	origStep1 := m365ManualAuthURLWithState
	origStep2 := m365ExchangeManualRedirect
	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	t.Cleanup(func() {
		m365ManualAuthURLWithState = origStep1
		m365ExchangeManualRedirect = origStep2
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
	})

	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	ensureKeychainAccess = func() error { return nil }

	var step1Opts msauth.ManualAuthURLOptions
	m365ManualAuthURLWithState = func(_ context.Context, opts msauth.ManualAuthURLOptions) (msauth.ManualAuthURLResult, error) {
		step1Opts = opts
		return msauth.ManualAuthURLResult{
			URL:       "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?state=st-1",
			State:     "st-1",
			ExpiresIn: 600,
		}, nil
	}

	var step2Opts msauth.ExchangeManualRedirectOptions
	m365ExchangeManualRedirect = func(_ context.Context, opts msauth.ExchangeManualRedirectOptions) (msauth.AuthorizeResult, error) {
		step2Opts = opts
		return msauth.AuthorizeResult{
			Email:        "pilot@example.com",
			RefreshToken: "remote-refresh-token",
		}, nil
	}

	step1Out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--remote", "--step", "1"}); err != nil {
				t.Fatalf("remote step 1: %v", err)
			}
		})
	})

	var step1Payload map[string]any
	if err := json.Unmarshal([]byte(step1Out), &step1Payload); err != nil {
		t.Fatalf("step 1 json: %v\n%s", err, step1Out)
	}
	if !step1Opts.Readonly || step1Payload["state"] != "st-1" || step1Payload["provider"] != "microsoft_graph" {
		t.Fatalf("unexpected step 1 payload=%#v opts=%#v", step1Payload, step1Opts)
	}

	redirectURL := "http://localhost:8085/oauth2/callback?code=code-1&state=st-1"
	step2Out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--remote", "--step", "2", "--auth-url", redirectURL}); err != nil {
				t.Fatalf("remote step 2: %v", err)
			}
		})
	})

	var step2Payload map[string]any
	if err := json.Unmarshal([]byte(step2Out), &step2Payload); err != nil {
		t.Fatalf("step 2 json: %v\n%s", err, step2Out)
	}
	if step2Payload["stored"] != true || step2Opts.AuthURL != redirectURL || step2Opts.ExpectedEmail != "pilot@example.com" || !step2Opts.Readonly {
		t.Fatalf("unexpected step 2 payload=%#v opts=%#v", step2Payload, step2Opts)
	}

	tok, err := store.GetToken(msauth.ClientName, "pilot@example.com")
	if err != nil {
		t.Fatalf("stored m365 token: %v", err)
	}
	if tok.RefreshToken != "remote-refresh-token" {
		t.Fatalf("refresh token = %q", tok.RefreshToken)
	}
}

func TestAuthAddM365DeviceCodeFlag(t *testing.T) {
	origDevice := authorizeM365DeviceCode
	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	t.Cleanup(func() {
		authorizeM365DeviceCode = origDevice
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
	})

	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	ensureKeychainAccess = func() error { return nil }

	var gotOpts msauth.DeviceAuthorizeOptions
	authorizeM365DeviceCode = func(_ context.Context, opts msauth.DeviceAuthorizeOptions) (msauth.AuthorizeResult, error) {
		gotOpts = opts
		return msauth.AuthorizeResult{
			Email:        "pilot@example.com",
			RefreshToken: "m365-device-flag-rt",
		}, nil
	}

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--device-code"}); err != nil {
				t.Fatalf("device-code m365 auth: %v", err)
			}
		})
	})

	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("json output: %v\n%s", err, out)
	}
	if payload["stored"] != true || payload["provider"] != "microsoft_graph" {
		t.Fatalf("unexpected output: %#v", payload)
	}
	if !gotOpts.Readonly || gotOpts.ExpectedEmail != "pilot@example.com" {
		t.Fatalf("unexpected device opts: %#v", gotOpts)
	}

	tok, err := store.GetToken(msauth.ClientName, "pilot@example.com")
	if err != nil {
		t.Fatalf("stored m365 token: %v", err)
	}
	if tok.RefreshToken != "m365-device-flag-rt" {
		t.Fatalf("refresh token = %q", tok.RefreshToken)
	}
}

func TestAuthManageM365PrintURLIsNonTechnicalOAuthHandoff(t *testing.T) {
	origURL := m365ManualAuthURL
	t.Cleanup(func() { m365ManualAuthURL = origURL })
	m365ManualAuthURL = func(context.Context, msauth.ManualAuthURLOptions) (msauth.ManualAuthURLResult, error) {
		return msauth.ManualAuthURLResult{URL: "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?client_id=test", State: "state", ExpiresIn: int((5 * time.Minute).Seconds())}, nil
	}

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "manage", "--services", "m365", "--print-url"}); err != nil {
				t.Fatalf("auth manage m365 print-url: %v", err)
			}
		})
	})
	if !strings.Contains(out, "login.microsoftonline.com") || !strings.Contains(out, "microsoft_graph") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func stringSliceContainsForM365AuthTest(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
