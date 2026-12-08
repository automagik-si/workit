package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/automagik-dev/workit/internal/msauth"
	"github.com/automagik-dev/workit/internal/secrets"
)

func TestAuthAddM365HeadlessDeviceCodeFlow(t *testing.T) {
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
			RefreshToken: "m365-device-refresh-token",
		}, nil
	}

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--headless"}); err != nil {
				t.Fatalf("headless m365 auth: %v", err)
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
	if tok.RefreshToken != "m365-device-refresh-token" {
		t.Fatalf("refresh token = %q", tok.RefreshToken)
	}
}

func TestAuthAddM365RejectsUnsupportedModes(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--headless", "--no-poll"}, "--no-poll and --callback-server are not supported"},
		{[]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--headless", "--callback-server", "https://auth.example.com"}, "--no-poll and --callback-server are not supported"},
		{[]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--auth-code", "raw"}, "does not accept raw --auth-code"},
		{[]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365", "--readonly", "--remote", "--step", "2"}, "remote step 2 requires --auth-url"},
	}

	for _, tc := range tests {
		_ = captureStderr(t, func() {
			err := Execute(tc.args)
			if err == nil {
				t.Fatalf("expected error for %#v", tc.args)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q for %#v, got %v", tc.want, tc.args, err)
			}
		})
	}
}

func TestAuthAddMixedM365AndGoogleFailsClosed(t *testing.T) {
	_ = captureStderr(t, func() {
		err := Execute([]string{"--json", "auth", "add", "pilot@example.com", "--services", "m365,gmail", "--readonly"})
		if err == nil {
			t.Fatal("expected mixed m365/google services to fail closed")
		}
		if !strings.Contains(err.Error(), "unknown service") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
