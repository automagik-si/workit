package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/secrets"
)

func TestAuthM365LoginLinkPrintsServerCreatedOneClickURL(t *testing.T) {
	const (
		email     = "user@example.com"
		brokerURL = "https://login.example.com"
		loginURL  = brokerURL + "/m365/start/state"
		token     = "test-token"
	)

	origCreate := createM365BrokerSessionOnServer
	t.Cleanup(func() { createM365BrokerSessionOnServer = origCreate })

	var gotBaseURL string
	var gotToken string
	var gotPayload remoteM365BrokerSessionRequest
	createM365BrokerSessionOnServer = func(_ context.Context, baseURL string, brokerToken string, payload remoteM365BrokerSessionRequest) (msauth.BrokerSession, error) {
		gotBaseURL = baseURL
		gotToken = brokerToken
		gotPayload = payload
		return msauth.BrokerSession{
			State:         "state",
			ExpectedEmail: email,
			LoginURL:      loginURL,
			ExpiresAt:     time.Unix(1893456000, 0).UTC(),
		}, nil
	}

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{
				"--json", "auth", "m365", "login-link", email,
				"--base-url", brokerURL, "--broker-token", token, "--no-poll",
			}); err != nil {
				t.Fatalf("login-link: %v", err)
			}
		})
	})

	if gotPayload.ExpectedEmail != email || gotPayload.ForceConsent {
		t.Fatalf("payload = %#v", gotPayload)
	}
	if gotBaseURL != brokerURL || gotToken != token {
		t.Fatalf("remote args = base %q token %q", gotBaseURL, gotToken)
	}
	if !strings.Contains(out, loginURL) {
		t.Fatalf("missing login link: %s", out)
	}
}

func TestAuthM365LoginLinkUsesCallbackServerDefaultWhenBaseURLOmitted(t *testing.T) {
	origCreate := createM365BrokerSessionOnServer
	t.Cleanup(func() { createM365BrokerSessionOnServer = origCreate })
	t.Setenv("WK_CALLBACK_SERVER", "https://auth.hv.example")
	t.Setenv("WK_M365_BROKER_TOKEN", "env-token")

	var gotBaseURL string
	createM365BrokerSessionOnServer = func(_ context.Context, baseURL string, brokerToken string, payload remoteM365BrokerSessionRequest) (msauth.BrokerSession, error) {
		gotBaseURL = baseURL
		if brokerToken != "env-token" {
			t.Fatalf("broker token = %q", brokerToken)
		}
		return msauth.BrokerSession{
			State:         "state",
			ExpectedEmail: "alex@example.com",
			LoginURL:      "https://auth.hv.example/m365/start/state",
			ExpiresAt:     time.Unix(1893456000, 0).UTC(),
		}, nil
	}

	_ = captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "m365", "login-link", "alex@example.com", "--no-poll"}); err != nil {
				t.Fatalf("login-link: %v", err)
			}
		})
	})

	if gotBaseURL != "https://auth.hv.example" {
		t.Fatalf("base url = %q", gotBaseURL)
	}
}

func TestAuthM365LoginLinkRejectsRemovedFlags(t *testing.T) {
	t.Setenv("WK_M365_BROKER_TOKEN", "")
	t.Setenv("WK_BROKER_ADMIN_TOKEN", "")

	for _, flag := range []struct {
		name  string
		value string
	}{
		{name: "--callback-url", value: "https://login.example.com/m365/callback"},
		{name: "--ttl", value: "10m"},
	} {
		t.Run(flag.name, func(t *testing.T) {
			_ = captureStderr(t, func() {
				err := Execute([]string{
					"auth", "m365", "login-link", "user@example.com", "--no-poll", flag.name, flag.value,
				})
				if err == nil || !strings.Contains(err.Error(), "unknown flag "+flag.name) {
					t.Fatalf("expected unknown flag error for %s, got %v", flag.name, err)
				}
			})
		})
	}
}

func TestAuthM365LoginLinkMissingBaseURLShowsM365Guidance(t *testing.T) {
	origDefault := config.DefaultCallbackServer
	config.DefaultCallbackServer = ""
	t.Cleanup(func() { config.DefaultCallbackServer = origDefault })

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_CALLBACK_SERVER", "")
	t.Setenv("GOG_CALLBACK_SERVER", "")

	var err error
	_ = captureStderr(t, func() {
		err = Execute([]string{"auth", "m365", "login-link", "user@example.com", "--no-poll"})
	})
	if err == nil {
		t.Fatal("expected error when neither --base-url nor relay URL is configured")
	}
	const want = "m365 login-link requires --base-url (or use 'wk auth connect m365')"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("expected M365 guidance %q, got %q", want, err.Error())
	}
	if strings.Contains(err.Error(), "wk auth connect google") || strings.Contains(err.Error(), "--callback-server") {
		t.Fatalf("expected M365-specific guidance without Google relay text, got %q", err.Error())
	}
}

func TestAuthM365LoginLinkRequiresBrokerToken(t *testing.T) {
	_ = captureStderr(t, func() {
		err := Execute([]string{"auth", "m365", "login-link", "alex@example.com", "--base-url", "https://auth.hv.example"})
		if err == nil {
			t.Fatal("expected missing broker token failure")
		}
		if !strings.Contains(err.Error(), "broker-token") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestCreateRemoteM365BrokerSessionPostsToBrokerWithBearerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/m365/sessions" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Fatalf("authorization = %q", r.Header.Get("Authorization"))
		}
		var req remoteM365BrokerSessionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.ExpectedEmail != "alex@example.com" {
			t.Fatalf("payload = %#v", req)
		}
		_ = json.NewEncoder(w).Encode(msauth.BrokerSession{
			State:         "state",
			ExpectedEmail: "alex@example.com",
			LoginURL:      "https://auth.hv.example/m365/start/state",
			ExpiresAt:     time.Unix(1893456000, 0).UTC(),
		})
	}))
	defer server.Close()

	session, err := createRemoteM365BrokerSession(context.Background(), server.URL, "secret-token", remoteM365BrokerSessionRequest{ExpectedEmail: "alex@example.com"})
	if err != nil {
		t.Fatalf("create remote session: %v", err)
	}
	if session.LoginURL != "https://auth.hv.example/m365/start/state" {
		t.Fatalf("login url = %q", session.LoginURL)
	}
}

func TestAuthM365LoginLinkWaitsAndStoresTokenUnderM365Client(t *testing.T) {
	origCreate, origPoll, origOpen, origKeychain := createM365BrokerSessionOnServer, pollForToken, openSecretsStore, ensureKeychainAccess
	t.Cleanup(func() {
		createM365BrokerSessionOnServer, pollForToken, openSecretsStore, ensureKeychainAccess = origCreate, origPoll, origOpen, origKeychain
	})

	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	ensureKeychainAccess = func() error { return nil }
	createM365BrokerSessionOnServer = func(context.Context, string, string, remoteM365BrokerSessionRequest) (msauth.BrokerSession, error) {
		return msauth.BrokerSession{
			State:         "state",
			PollKey:       "poll-secret",
			ExpectedEmail: "alex@example.com",
			LoginURL:      "https://auth.hv.example/m365/start/state",
			ExpiresAt:     time.Now().Add(10 * time.Minute),
		}, nil
	}
	var gotServer, gotKey string
	var gotTimeout time.Duration
	pollForToken = func(_ context.Context, server, key string, timeout time.Duration) (string, error) {
		gotServer, gotKey, gotTimeout = server, key, timeout
		return "m365-refresh-token", nil
	}

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "m365", "login-link", "Alex@Example.com", "--base-url", "https://auth.hv.example", "--broker-token", "admin"}); err != nil {
				t.Fatalf("login-link: %v", err)
			}
		})
	})

	if !strings.Contains(out, "https://auth.hv.example/m365/start/state") || !strings.Contains(out, `"stored": true`) {
		t.Fatalf("output = %s", out)
	}
	if strings.Contains(out, "poll-secret") {
		t.Fatalf("poll key leaked to output: %s", out)
	}
	if gotServer != "https://auth.hv.example" || gotKey != "poll-secret" || gotTimeout < 10*time.Minute {
		t.Fatalf("poll args = %q %q %s", gotServer, gotKey, gotTimeout)
	}
	tok, err := store.GetToken(msauth.ClientName, "alex@example.com")
	if err != nil {
		t.Fatalf("stored m365 token: %v", err)
	}
	if tok.RefreshToken != "m365-refresh-token" || tok.Client != msauth.ClientName || strings.Join(tok.Services, ",") != "m365" {
		t.Fatalf("token = %#v", tok)
	}
}

func TestAuthM365LoginLinkWithoutPollKeyPrintsNoLink(t *testing.T) {
	origCreate, origKeychain := createM365BrokerSessionOnServer, ensureKeychainAccess
	t.Cleanup(func() { createM365BrokerSessionOnServer, ensureKeychainAccess = origCreate, origKeychain })

	ensureKeychainAccess = func() error { return nil }
	createM365BrokerSessionOnServer = func(context.Context, string, string, remoteM365BrokerSessionRequest) (msauth.BrokerSession, error) {
		return msauth.BrokerSession{ExpectedEmail: "alex@example.com", LoginURL: "https://auth.hv.example/m365/start/state"}, nil
	}

	var err error
	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			err = Execute([]string{"auth", "m365", "login-link", "alex@example.com", "--base-url", "https://auth.hv.example", "--broker-token", "admin"})
		})
	})
	if err == nil || !strings.Contains(err.Error(), "poll_key") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(out, "m365/start") {
		t.Fatalf("uncollectable link was printed: %s", out)
	}
}
