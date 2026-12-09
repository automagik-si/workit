package googleapi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/secrets"
)

func TestGoogleCloudTokenSourceAndLocalPrecedence(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "fixture-keyring-password")
	t.Setenv("WK_ID_SUBJECT", "")
	origRead, origTransport := readClientCredentials, http.DefaultTransport

	t.Cleanup(func() {
		readClientCredentials, http.DefaultTransport = origRead, origTransport
	})
	// Avoid initializing net/http's process-wide proxy environment cache.
	transport := cloneDefaultTransport()
	transport.Proxy = nil
	http.DefaultTransport = transport

	readClientCredentials = func(string) (config.ClientCredentials, error) {
		return config.ClientCredentials{}, &config.CredentialsMissingError{}
	}

	const account = "workspace+alias@example.test"
	var cloudCalls atomic.Int32

	workit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudCalls.Add(1)

		if r.Method != http.MethodPost || r.URL.Path != "/connections/google/"+account+"/token" ||
			r.Header.Get("Authorization") != "Bearer fixture-id-access" {
			t.Errorf("unexpected cloud token request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "wrong request", http.StatusBadRequest)

			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token":"fixture-cloud-google","token_type":"Bearer","expires_at":%q}`, time.Now().Add(time.Minute).Format(time.RFC3339Nano))
	}))
	defer workit.Close()

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.Header.Get("Authorization"))
	}))
	defer api.Close()

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	if _, saveErr := automagikid.SaveSession(store, automagikid.LoginResult{
		Subject: "subject-1", Resource: workit.URL, AccessToken: "fixture-id-access", ExpiresAt: time.Now().Add(time.Minute),
	}); saveErr != nil {
		t.Fatal(saveErr)
	}

	ctx := context.Background()

	client, err := httpClientForScopes(ctx, "gmail", account, []string{"fixture-scope"})
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		checkGoogleAPIAuth(t, client, api.URL, "Bearer fixture-cloud-google")
	}

	if cloudCalls.Load() != 1 {
		t.Fatalf("expected one broker call, got %d", cloudCalls.Load())
	}

	readClientCredentials = func(string) (config.ClientCredentials, error) {
		return config.ClientCredentials{ClientID: "fixture-google-client", ClientSecret: "fixture-google-client-secret"}, nil
	}

	client, err = httpClientForScopes(ctx, "gmail", account, nil)
	if err != nil {
		t.Fatal(err)
	}

	checkGoogleAPIAuth(t, client, api.URL, "Bearer fixture-cloud-google")

	if cloudCalls.Load() != 2 {
		t.Fatalf("credentials alone must still use the broker, got %d calls", cloudCalls.Load())
	}

	if setErr := store.SetToken(config.DefaultClientName, account, secrets.Token{RefreshToken: "fixture-google-local-refresh"}); setErr != nil {
		t.Fatal(setErr)
	}

	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if parseErr := r.ParseForm(); parseErr != nil || r.Form.Get("refresh_token") != "fixture-google-local-refresh" {
			t.Errorf("expected local refresh token: %v (%v)", r.Form, parseErr)
			http.Error(w, "wrong form", http.StatusBadRequest)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"fixture-local-google","token_type":"Bearer","expires_in":120}`)
	}))
	defer local.Close()

	localURL, err := url.Parse(local.URL)
	if err != nil {
		t.Fatal(err)
	}

	client, err = httpClientForScopes(ctx, "gmail", account, nil)
	if err != nil {
		t.Fatal(err)
	}

	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "oauth2.googleapis.com" {
			req := r.Clone(r.Context())
			req.URL.Scheme, req.URL.Host = localURL.Scheme, localURL.Host
			req.Host = localURL.Host

			return transport.RoundTrip(req)
		}

		return transport.RoundTrip(r)
	})

	checkGoogleAPIAuth(t, client, api.URL, "Bearer fixture-local-google")

	if cloudCalls.Load() != 2 {
		t.Fatalf("local grant contacted cloud broker, got %d calls", cloudCalls.Load())
	}
}

func checkGoogleAPIAuth(t *testing.T, client *http.Client, endpoint, want string) {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("API auth = %q (status %d, %v), want %q", body, resp.StatusCode, err, want)
	}
}
