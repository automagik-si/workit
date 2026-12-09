package automagikid

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/secrets"
)

func TestValidAccessTokenRefreshesAndPersistsRotation(t *testing.T) {
	setupRefreshKeyring(t)

	for _, tc := range []struct {
		name     string
		typ      string
		audience any
		subject  string
		wantErr  error
	}{
		{name: "scalar audience", typ: "at+jwt", audience: DefaultResourceURL, subject: "subject-1"},
		{name: "array audience", typ: "application/at+jwt", audience: []string{"https://other.example.test", DefaultResourceURL}, subject: "subject-1"},
		{name: "id token type rejected", typ: "JWT", audience: DefaultResourceURL, subject: "subject-1", wantErr: ErrInvalidTokenType},
		{name: "missing type rejected", audience: DefaultResourceURL, subject: "subject-1", wantErr: ErrInvalidTokenType},
		{name: "wrong audience rejected", typ: "at+jwt", audience: "https://other.example.test", subject: "subject-1", wantErr: ErrInvalidAudience},
		{name: "changed subject rejected", typ: "at+jwt", audience: DefaultResourceURL, subject: "other-subject", wantErr: ErrInvalidToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32

			server := refreshTestIssuer(t, tc.typ, tc.audience, tc.subject, &calls)
			defer server.Close()

			store, err := secrets.OpenDefault()
			if err != nil {
				t.Fatal(err)
			}
			const subject = "subject-1"
			saveExpiredSession(t, store, server.URL, subject)
			ctx := context.Background()
			opts := SessionOptions{Subject: subject, HTTPClient: server.Client()}

			got, err := ValidAccessToken(ctx, store, opts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("refresh error %v, want %v", err, tc.wantErr)
			}

			persisted, err := GetSession(store, subject)
			if err != nil {
				t.Fatal(err)
			}

			if tc.wantErr != nil {
				if persisted.RefreshToken != "fixture-id-refresh-1" || persisted.AccessToken != "fixture-expired" {
					t.Fatal("rejected refresh response was saved")
				}

				return
			}

			if got.AccessToken == "fixture-expired" || got.Scopes[0] != "workit:read" ||
				got.RefreshToken != "fixture-id-refresh-2" || persisted.RefreshToken != got.RefreshToken ||
				persisted.AccessToken != got.AccessToken || !got.ExpiresAt.After(time.Now()) {
				t.Fatal("refreshed session and rotation were not saved")
			}

			again, err := ValidAccessToken(ctx, store, opts)
			if err != nil || again.AccessToken != got.AccessToken || calls.Load() != 1 {
				t.Fatalf("a valid stored session made another refresh request (%v, calls=%d)", err, calls.Load())
			}
		})
	}
}

func TestValidAccessTokenSerializesSeparateKeyringHandles(t *testing.T) {
	setupRefreshKeyring(t)
	var calls atomic.Int32
	const subject = "subject-1"

	server := refreshTestIssuer(t, "at+jwt", DefaultResourceURL, subject, &calls)
	defer server.Close()

	first, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	second, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	saveExpiredSession(t, first, server.URL, subject)

	var wg sync.WaitGroup
	for _, store := range []secrets.Store{first, second} {
		wg.Go(func() {
			session, err := ValidAccessToken(context.Background(), store, SessionOptions{HTTPClient: server.Client()})
			if err != nil || session.RefreshToken != "fixture-id-refresh-2" {
				t.Errorf("refresh did not use the rotated token: %v", err)
			}
		})
	}

	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected one issuer refresh, got %d", got)
	}
}

func setupRefreshKeyring(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "fixture-keyring-password")
}

func saveExpiredSession(t *testing.T, store secrets.Store, issuer, subject string) {
	t.Helper()

	if _, err := SaveSession(store, LoginResult{
		Issuer: issuer, ClientID: "fixture-public-client", Resource: DefaultResourceURL, Subject: subject,
		AccessToken: "fixture-expired", RefreshToken: "fixture-id-refresh-1", ExpiresAt: time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func refreshTestIssuer(t *testing.T, typ string, audience any, subject string, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	keys := newTestKeyPair(t, "refresh-fixture")
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer: server.URL, AuthorizationEndpoint: server.URL + "/authorize",
				TokenEndpoint: server.URL + "/token", JWKSURI: server.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{keys.jwk()}})
		case "/token":
			calls.Add(1)

			if err := r.ParseForm(); err != nil || r.Method != http.MethodPost ||
				r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "fixture-id-refresh-1" ||
				r.Form.Get("client_id") != "fixture-public-client" || r.Form.Get("resource") != DefaultResourceURL ||
				r.Form.Has("client_secret") {
				t.Errorf("unexpected refresh form: %v (%v)", r.Form, err)
				http.Error(w, "bad form", http.StatusBadRequest)

				return
			}
			jwt := signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": typ, "kid": keys.kid}, map[string]any{
				"iss": server.URL, "aud": audience, "sub": subject, "scope": "workit:read", "exp": time.Now().Add(time.Minute).Unix(),
			}, keys.priv)
			_ = json.NewEncoder(w).Encode(oauthTokenResponse{
				AccessToken: jwt, RefreshToken: "fixture-id-refresh-2", TokenType: "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))

	return server
}
