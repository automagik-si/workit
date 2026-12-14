package automagikid

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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

func TestRefreshSessionJWKSPrewarmFailureNeverCallsToken(t *testing.T) {
	setupRefreshKeyring(t)

	var tokenCalls atomic.Int32
	var jwksCalls atomic.Int32

	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer:                server.URL,
				AuthorizationEndpoint: server.URL + "/authorize",
				TokenEndpoint:         server.URL + "/oauth2/token",
				JWKSURI:               server.URL + "/api/auth/jwks",
			})
		case "/api/auth/jwks":
			jwksCalls.Add(1)
			http.Error(w, "jwks unavailable", http.StatusServiceUnavailable)
		case "/oauth2/token":
			tokenCalls.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	const subject = "subject-1"
	saveExpiredSession(t, store, server.URL, subject)

	_, err = RefreshSession(context.Background(), store, SessionOptions{
		Subject:    subject,
		HTTPClient: server.Client(),
	})
	if !errors.Is(err, ErrJWKSFetchFailed) {
		t.Fatalf("expected ErrJWKSFetchFailed, got %v", err)
	}

	if got := jwksCalls.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS pre-warm attempt, got %d", got)
	}

	if got := tokenCalls.Load(); got != 0 {
		t.Fatalf("expected /oauth2/token never to be called on JWKS pre-warm failure, got %d", got)
	}

	persisted, err := GetSession(store, subject)
	if err != nil {
		t.Fatal(err)
	}

	if persisted.RefreshToken != "fixture-id-refresh-1" {
		t.Fatalf("expected original refresh token to remain untouched, got %q", persisted.RefreshToken)
	}
}

func TestRefreshSessionJWKSPrewarmZeroUsableKeysNeverCallsToken(t *testing.T) {
	setupRefreshKeyring(t)

	for _, tc := range []struct {
		name     string
		jwksBody string
	}{
		{
			name:     "empty key set",
			jwksBody: `{"keys":[]}`,
		},
		{
			name:     "unsupported RSA-only key set",
			jwksBody: `{"keys":[{"kty":"RSA","kid":"rsa-1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tokenCalls atomic.Int32
			var jwksCalls atomic.Int32

			var server *httptest.Server

			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(DiscoveryDocument{
						Issuer:                server.URL,
						AuthorizationEndpoint: server.URL + "/authorize",
						TokenEndpoint:         server.URL + "/oauth2/token",
						JWKSURI:               server.URL + "/api/auth/jwks",
					})
				case "/api/auth/jwks":
					jwksCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, tc.jwksBody)
				case "/oauth2/token":
					tokenCalls.Add(1)
					http.Error(w, "should not be called", http.StatusInternalServerError)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			store, err := secrets.OpenDefault()
			if err != nil {
				t.Fatal(err)
			}

			const subject = "subject-1"
			saveExpiredSession(t, store, server.URL, subject)

			_, err = RefreshSession(context.Background(), store, SessionOptions{
				Subject:    subject,
				HTTPClient: server.Client(),
			})
			if !errors.Is(err, ErrJWKSFetchFailed) {
				t.Fatalf("expected ErrJWKSFetchFailed, got %v", err)
			}

			if isTransientJWKSFetchError(err) {
				t.Fatalf("expected non-transient JWKS fetch error for zero usable keys, got %v", err)
			}

			if got := jwksCalls.Load(); got != 1 {
				t.Fatalf("expected 1 JWKS pre-warm attempt, got %d", got)
			}

			if got := tokenCalls.Load(); got != 0 {
				t.Fatalf("expected /oauth2/token never to be called, got %d", got)
			}

			persisted, err := GetSession(store, subject)
			if err != nil {
				t.Fatal(err)
			}

			if persisted.RefreshToken != "fixture-id-refresh-1" || persisted.AccessToken != "fixture-expired" {
				t.Fatalf("expected original session untouched, got rt=%q at=%q", persisted.RefreshToken, persisted.AccessToken)
			}
		})
	}
}

func TestRefreshSessionJWKSPrewarmPaddedKidFreshAndCachedNeverCallsToken(t *testing.T) {
	setupRefreshKeyring(t)

	paddedKey := newTestKeyPair(t, " kid-1 ")

	jwksPayload, err := json.Marshal(jwkSet{Keys: []jwkKey{paddedKey.jwk()}})
	if err != nil {
		t.Fatalf("marshal padded jwks: %v", err)
	}

	var tokenCalls atomic.Int32
	var jwksCalls atomic.Int32

	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer:                server.URL,
				AuthorizationEndpoint: server.URL + "/authorize",
				TokenEndpoint:         server.URL + "/oauth2/token",
				JWKSURI:               server.URL + "/api/auth/jwks",
			})
		case "/api/auth/jwks":
			jwksCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksPayload)
		case "/oauth2/token":
			tokenCalls.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	fixedNow := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	validator, err := NewJWKSValidator(JWKSValidatorConfig{
		JWKSURI:          server.URL + "/api/auth/jwks",
		ExpectedIssuer:   server.URL,
		ExpectedResource: DefaultResourceURL,
		HTTPClient:       server.Client(),
		CacheTTL:         5 * time.Minute,
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewJWKSValidator: %v", err)
	}

	t.Run("fresh warm rejects padded kid", func(t *testing.T) {
		warmErr := validator.Warm(context.Background())
		if !errors.Is(warmErr, ErrJWKSFetchFailed) {
			t.Fatalf("expected ErrJWKSFetchFailed on fresh warm, got %v", warmErr)
		}

		if isTransientJWKSFetchError(warmErr) {
			t.Fatalf("expected non-transient error on fresh warm, got %v", warmErr)
		}
	})

	t.Run("cached warm within TTL still rejects padded kid", func(t *testing.T) {
		warmErr := validator.Warm(context.Background())
		if !errors.Is(warmErr, ErrJWKSFetchFailed) {
			t.Fatalf("expected ErrJWKSFetchFailed on cached warm, got %v", warmErr)
		}

		if isTransientJWKSFetchError(warmErr) {
			t.Fatalf("expected non-transient error on cached warm, got %v", warmErr)
		}
	})

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	const subject = "subject-1"
	saveExpiredSession(t, store, server.URL, subject)

	for _, phase := range []string{"fresh refresh", "repeat refresh"} {
		t.Run(phase, func(t *testing.T) {
			_, refreshErr := RefreshSession(context.Background(), store, SessionOptions{
				Subject:    subject,
				HTTPClient: server.Client(),
			})
			if !errors.Is(refreshErr, ErrJWKSFetchFailed) {
				t.Fatalf("expected ErrJWKSFetchFailed, got %v", refreshErr)
			}

			if isTransientJWKSFetchError(refreshErr) {
				t.Fatalf("expected non-transient JWKS fetch error, got %v", refreshErr)
			}

			persisted, getErr := GetSession(store, subject)
			if getErr != nil {
				t.Fatal(getErr)
			}

			if persisted.RefreshToken != "fixture-id-refresh-1" || persisted.AccessToken != "fixture-expired" {
				t.Fatalf("expected original session untouched, got rt=%q at=%q", persisted.RefreshToken, persisted.AccessToken)
			}
		})
	}

	if got := jwksCalls.Load(); got != 4 {
		t.Fatalf("expected 4 JWKS fetches across fresh/cached warms and refreshes, got %d", got)
	}

	if got := tokenCalls.Load(); got != 0 {
		t.Fatalf("expected /oauth2/token never to be called, got %d", got)
	}
}

func TestRefreshSessionDedicatedValidationTimeoutAfterSlowToken(t *testing.T) {
	setupRefreshKeyring(t)

	origTimeout := refreshPhaseTimeout
	refreshPhaseTimeout = 150 * time.Millisecond

	t.Cleanup(func() { refreshPhaseTimeout = origTimeout })

	oldKeys := newTestKeyPair(t, "kid-old")
	newKeys := newTestKeyPair(t, "kid-new")

	var jwksCalls atomic.Int32
	var tokenCalls atomic.Int32

	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer:                server.URL,
				AuthorizationEndpoint: server.URL + "/authorize",
				TokenEndpoint:         server.URL + "/oauth2/token",
				JWKSURI:               server.URL + "/api/auth/jwks",
			})
		case "/api/auth/jwks":
			call := jwksCalls.Add(1)
			if call == 1 {
				// Pre-warm returns only the old key quickly.
				_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk()}})
				return
			}

			// Second fetch (for newly rotated signing key) takes 100ms.
			// Combined with the 100ms token call (200ms > 150ms), a shared timeout would fail.
			select {
			case <-time.After(100 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk(), newKeys.jwk()}})
		case "/oauth2/token":
			tokenCalls.Add(1)

			select {
			case <-time.After(100 * time.Millisecond):
			case <-r.Context().Done():
				return
			}

			jwt := signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": newKeys.kid}, map[string]any{
				"iss":   server.URL,
				"aud":   DefaultResourceURL,
				"sub":   "subject-1",
				"scope": "workit:read",
				"exp":   time.Now().Add(time.Minute).Unix(),
			}, newKeys.priv)
			_ = json.NewEncoder(w).Encode(oauthTokenResponse{
				AccessToken:  jwt,
				RefreshToken: "fixture-id-refresh-2",
				TokenType:    "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	const subject = "subject-1"
	saveExpiredSession(t, store, server.URL, subject)

	got, err := RefreshSession(context.Background(), store, SessionOptions{
		Subject:    subject,
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("expected dedicated validation timeout to succeed after slow token response, got %v", err)
	}

	if got.RefreshToken != "fixture-id-refresh-2" || got.AccessToken == "" {
		t.Fatalf("unexpected refreshed session: %+v", got)
	}

	if jwksCalls.Load() != 2 || tokenCalls.Load() != 1 {
		t.Fatalf("expected 2 jwks calls and 1 token call, got jwks=%d token=%d", jwksCalls.Load(), tokenCalls.Load())
	}
}

func TestRefreshSessionTransientJWKSFailureAfterRotationPersistsRotatedToken(t *testing.T) {
	setupRefreshKeyring(t)

	oldKeys := newTestKeyPair(t, "kid-1")
	newKeys := newTestKeyPair(t, "kid-2")

	var mu sync.Mutex
	activeRefreshToken := "fixture-id-refresh-1"
	jwksAttempt := 0
	tokenAttempt := 0

	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer:                server.URL,
				AuthorizationEndpoint: server.URL + "/authorize",
				TokenEndpoint:         server.URL + "/oauth2/token",
				JWKSURI:               server.URL + "/api/auth/jwks",
			})
		case "/api/auth/jwks":
			mu.Lock()

			jwksAttempt++
			attempt := jwksAttempt

			mu.Unlock()

			switch attempt {
			case 1:
				// Pre-warm succeeds with old key.
				_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk()}})
			case 2:
				// Post-exchange fetch for rotated kid-2 fails transiently.
				http.Error(w, "upstream timeout", http.StatusGatewayTimeout)
			default:
				// Next refresh recovers and serves both keys.
				_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk(), newKeys.jwk()}})
			}
		case "/oauth2/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}

			mu.Lock()

			if r.Form.Get("refresh_token") != activeRefreshToken {
				mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(oauthTokenResponse{Error: "invalid_grant"})

				return
			}

			tokenAttempt++

			nextRT := "fixture-id-refresh-2"
			if tokenAttempt > 1 {
				nextRT = "fixture-id-refresh-3"
			}

			activeRefreshToken = nextRT

			mu.Unlock()

			jwt := signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": newKeys.kid}, map[string]any{
				"iss":   server.URL,
				"aud":   DefaultResourceURL,
				"sub":   "subject-1",
				"scope": "workit:read",
				"exp":   time.Now().Add(time.Minute).Unix(),
			}, newKeys.priv)
			_ = json.NewEncoder(w).Encode(oauthTokenResponse{
				AccessToken:  jwt,
				RefreshToken: nextRT,
				TokenType:    "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	const subject = "subject-1"
	saveExpiredSession(t, store, server.URL, subject)

	before, err := GetSession(store, subject)
	if err != nil {
		t.Fatal(err)
	}

	// First call: token exchange rotates rt-1 -> rt-2, then post-exchange JWKS fails transiently.
	_, err = RefreshSession(context.Background(), store, SessionOptions{
		Subject:    subject,
		HTTPClient: server.Client(),
	})
	if !errors.Is(err, ErrJWKSFetchFailed) {
		t.Fatalf("expected ErrJWKSFetchFailed on transient post-exchange JWKS failure, got %v", err)
	}

	persisted, err := GetSession(store, subject)
	if err != nil {
		t.Fatal(err)
	}

	if persisted.RefreshToken != "fixture-id-refresh-2" {
		t.Fatalf("expected rotated refresh token to be persisted, got %q", persisted.RefreshToken)
	}

	if persisted.AccessToken != "" {
		t.Fatalf("expected expired access token to be cleared, got %q", persisted.AccessToken)
	}

	if !persisted.ExpiresAt.IsZero() {
		t.Fatalf("expected expires_at to be cleared, got %v", persisted.ExpiresAt)
	}

	if persisted.UpdatedAt.Before(before.UpdatedAt) {
		t.Fatalf("expected updated_at to advance: before=%v after=%v", before.UpdatedAt, persisted.UpdatedAt)
	}

	// Second call: JWKS recovers; refresh uses persisted rt-2 and succeeds cleanly.
	recovered, err := RefreshSession(context.Background(), store, SessionOptions{
		Subject:    subject,
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatalf("expected subsequent refresh with persisted rotated RT to succeed, got %v", err)
	}

	if recovered.RefreshToken != "fixture-id-refresh-3" || recovered.AccessToken == "" {
		t.Fatalf("unexpected recovered session: %+v", recovered)
	}
}

func TestRefreshSessionTransientJWKSFailuresPreserveRotatedTokenForRecovery(t *testing.T) {
	setupRefreshKeyring(t)

	for _, tc := range []struct {
		name string
		mode string
	}{
		{name: "http 503", mode: "503"},
		{name: "timeout", mode: "timeout"},
		{name: "network failure", mode: "network"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode == "timeout" {
				origTimeout := refreshPhaseTimeout
				refreshPhaseTimeout = 80 * time.Millisecond

				t.Cleanup(func() { refreshPhaseTimeout = origTimeout })
			}

			oldKeys := newTestKeyPair(t, "kid-1")
			newKeys := newTestKeyPair(t, "kid-2")

			var mu sync.Mutex
			activeRefreshToken := "fixture-id-refresh-1"
			jwksAttempt := 0
			tokenAttempt := 0

			var server *httptest.Server

			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(DiscoveryDocument{
						Issuer:                server.URL,
						AuthorizationEndpoint: server.URL + "/authorize",
						TokenEndpoint:         server.URL + "/oauth2/token",
						JWKSURI:               server.URL + "/api/auth/jwks",
					})
				case "/api/auth/jwks":
					mu.Lock()

					jwksAttempt++
					attempt := jwksAttempt

					mu.Unlock()

					switch {
					case attempt == 1:
						_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk()}})
					case attempt == 2 && tc.mode == "503":
						http.Error(w, "service unavailable", http.StatusServiceUnavailable)
					case attempt == 2 && tc.mode == "timeout":
						<-r.Context().Done()
					default:
						_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk(), newKeys.jwk()}})
					}
				case "/oauth2/token":
					if err := r.ParseForm(); err != nil {
						http.Error(w, "bad form", http.StatusBadRequest)
						return
					}

					mu.Lock()

					if r.Form.Get("refresh_token") != activeRefreshToken {
						mu.Unlock()
						w.WriteHeader(http.StatusBadRequest)
						_ = json.NewEncoder(w).Encode(oauthTokenResponse{Error: "invalid_grant"})

						return
					}

					tokenAttempt++

					nextRT := "fixture-id-refresh-2"
					if tokenAttempt > 1 {
						nextRT = "fixture-id-refresh-3"
					}

					activeRefreshToken = nextRT

					mu.Unlock()

					jwt := signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": newKeys.kid}, map[string]any{
						"iss":   server.URL,
						"aud":   DefaultResourceURL,
						"sub":   "subject-1",
						"scope": "workit:read",
						"exp":   time.Now().Add(time.Minute).Unix(),
					}, newKeys.priv)
					_ = json.NewEncoder(w).Encode(oauthTokenResponse{
						AccessToken:  jwt,
						RefreshToken: nextRT,
						TokenType:    "Bearer",
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			httpClient := server.Client()
			if tc.mode == "network" {
				baseTransport := httpClient.Transport
				var netJWKSCalls atomic.Int32

				httpClient = &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if r.URL.Path == "/api/auth/jwks" && netJWKSCalls.Add(1) == 2 {
							return nil, io.ErrUnexpectedEOF
						}

						return baseTransport.RoundTrip(r)
					}),
				}
			}

			store, err := secrets.OpenDefault()
			if err != nil {
				t.Fatal(err)
			}

			const subject = "subject-1"
			saveExpiredSession(t, store, server.URL, subject)

			_, err = RefreshSession(context.Background(), store, SessionOptions{
				Subject:    subject,
				HTTPClient: httpClient,
			})
			if !errors.Is(err, ErrJWKSFetchFailed) {
				t.Fatalf("expected ErrJWKSFetchFailed, got %v", err)
			}

			if !isTransientJWKSFetchError(err) {
				t.Fatalf("expected transient JWKS fetch error, got %v", err)
			}

			persisted, err := GetSession(store, subject)
			if err != nil {
				t.Fatal(err)
			}

			if persisted.RefreshToken != "fixture-id-refresh-2" {
				t.Fatalf("expected rotated refresh token to be persisted, got %q", persisted.RefreshToken)
			}

			if persisted.AccessToken != "" || !persisted.ExpiresAt.IsZero() {
				t.Fatalf("expected access token and expiry to be cleared, got at=%q exp=%v", persisted.AccessToken, persisted.ExpiresAt)
			}

			recovered, err := RefreshSession(context.Background(), store, SessionOptions{
				Subject:    subject,
				HTTPClient: httpClient,
			})
			if err != nil {
				t.Fatalf("expected subsequent refresh recovery to succeed, got %v", err)
			}

			if recovered.RefreshToken != "fixture-id-refresh-3" || recovered.AccessToken == "" {
				t.Fatalf("unexpected recovered session: %+v", recovered)
			}
		})
	}
}

func TestRefreshSessionPermanentJWKSFailureAfterRotationNeverPersistsRotatedToken(t *testing.T) {
	setupRefreshKeyring(t)

	for _, tc := range []struct {
		name          string
		writeResponse func(w http.ResponseWriter)
		wantErr       error
	}{
		{
			name: "permanent HTTP 404",
			writeResponse: func(w http.ResponseWriter) {
				http.Error(w, "jwks not found", http.StatusNotFound)
			},
		},
		{
			name: "truncated HTTP 404",
			writeResponse: func(w http.ResponseWriter) {
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Error("response writer does not support hijacking")
					return
				}

				conn, buf, err := hj.Hijack()
				if err != nil {
					t.Errorf("hijack connection: %v", err)
					return
				}

				_, _ = buf.WriteString("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 64\r\nConnection: close\r\n\r\nshort")
				_ = buf.Flush()
				_ = conn.Close()
			},
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name: "malformed JSON",
			writeResponse: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, "{not valid json")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldKeys := newTestKeyPair(t, "kid-1")
			newKeys := newTestKeyPair(t, "kid-2")

			var jwksCalls atomic.Int32
			var server *httptest.Server

			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(DiscoveryDocument{
						Issuer:                server.URL,
						AuthorizationEndpoint: server.URL + "/authorize",
						TokenEndpoint:         server.URL + "/oauth2/token",
						JWKSURI:               server.URL + "/api/auth/jwks",
					})
				case "/api/auth/jwks":
					if jwksCalls.Add(1) == 1 {
						_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{oldKeys.jwk()}})
						return
					}

					tc.writeResponse(w)
				case "/oauth2/token":
					jwt := signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": newKeys.kid}, map[string]any{
						"iss":   server.URL,
						"aud":   DefaultResourceURL,
						"sub":   "subject-1",
						"scope": "workit:read",
						"exp":   time.Now().Add(time.Minute).Unix(),
					}, newKeys.priv)
					_ = json.NewEncoder(w).Encode(oauthTokenResponse{
						AccessToken:  jwt,
						RefreshToken: "untrusted-rotated-refresh-token",
						TokenType:    "Bearer",
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			store, err := secrets.OpenDefault()
			if err != nil {
				t.Fatal(err)
			}

			const subject = "subject-1"
			saveExpiredSession(t, store, server.URL, subject)

			_, err = RefreshSession(context.Background(), store, SessionOptions{
				Subject:    subject,
				HTTPClient: server.Client(),
			})
			if !errors.Is(err, ErrJWKSFetchFailed) {
				t.Fatalf("expected ErrJWKSFetchFailed, got %v", err)
			}

			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error wrapping %v, got %v", tc.wantErr, err)
			}

			if isTransientJWKSFetchError(err) {
				t.Fatalf("expected non-transient JWKS fetch error, got %v", err)
			}

			persisted, err := GetSession(store, subject)
			if err != nil {
				t.Fatal(err)
			}

			if persisted.RefreshToken != "fixture-id-refresh-1" || persisted.AccessToken != "fixture-expired" {
				t.Fatalf("permanent JWKS failure must NOT persist rotated token, got rt=%q at=%q", persisted.RefreshToken, persisted.AccessToken)
			}
		})
	}
}

func TestRefreshSessionUntrustedTokenFailureNeverPersistsRotatedToken(t *testing.T) {
	setupRefreshKeyring(t)

	for _, tc := range []struct {
		name    string
		makeJWT func(t *testing.T, serverURL string, published, wrong testKeyPair) string
		wantErr error
	}{
		{
			name: "invalid cryptographic signature",
			makeJWT: func(t *testing.T, serverURL string, published, wrong testKeyPair) string {
				t.Helper()
				return signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": published.kid}, map[string]any{
					"iss": serverURL, "aud": DefaultResourceURL, "sub": "subject-1", "exp": time.Now().Add(time.Minute).Unix(),
				}, wrong.priv)
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "subject mismatch",
			makeJWT: func(t *testing.T, serverURL string, published, _ testKeyPair) string {
				t.Helper()
				return signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": published.kid}, map[string]any{
					"iss": serverURL, "aud": DefaultResourceURL, "sub": "attacker-subject", "exp": time.Now().Add(time.Minute).Unix(),
				}, published.priv)
			},
			wantErr: ErrInvalidToken,
		},
		{
			name: "wrong issuer",
			makeJWT: func(t *testing.T, _ string, published, _ testKeyPair) string {
				t.Helper()
				return signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": published.kid}, map[string]any{
					"iss": "https://other-issuer.example.test", "aud": DefaultResourceURL, "sub": "subject-1", "exp": time.Now().Add(time.Minute).Unix(),
				}, published.priv)
			},
			wantErr: ErrInvalidIssuer,
		},
		{
			name: "expired token",
			makeJWT: func(t *testing.T, serverURL string, published, _ testKeyPair) string {
				t.Helper()
				return signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": published.kid}, map[string]any{
					"iss": serverURL, "aud": DefaultResourceURL, "sub": "subject-1", "exp": time.Now().Add(-5 * time.Minute).Unix(),
				}, published.priv)
			},
			wantErr: ErrTokenExpired,
		},
		{
			name: "unknown key id",
			makeJWT: func(t *testing.T, serverURL string, _, wrong testKeyPair) string {
				t.Helper()
				return signTestJWT(t, map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": wrong.kid}, map[string]any{
					"iss": serverURL, "aud": DefaultResourceURL, "sub": "subject-1", "exp": time.Now().Add(time.Minute).Unix(),
				}, wrong.priv)
			},
			wantErr: ErrUnknownKeyID,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			published := newTestKeyPair(t, "published-kid")
			wrong := newTestKeyPair(t, "wrong-kid")

			var server *httptest.Server

			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(DiscoveryDocument{
						Issuer:                server.URL,
						AuthorizationEndpoint: server.URL + "/authorize",
						TokenEndpoint:         server.URL + "/oauth2/token",
						JWKSURI:               server.URL + "/api/auth/jwks",
					})
				case "/api/auth/jwks":
					_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{published.jwk()}})
				case "/oauth2/token":
					_ = json.NewEncoder(w).Encode(oauthTokenResponse{
						AccessToken:  tc.makeJWT(t, server.URL, published, wrong),
						RefreshToken: "untrusted-rotated-refresh-token",
						TokenType:    "Bearer",
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			store, err := secrets.OpenDefault()
			if err != nil {
				t.Fatal(err)
			}

			const subject = "subject-1"
			saveExpiredSession(t, store, server.URL, subject)

			_, err = RefreshSession(context.Background(), store, SessionOptions{
				Subject:    subject,
				HTTPClient: server.Client(),
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("refresh error = %v, want %v", err, tc.wantErr)
			}

			persisted, err := GetSession(store, subject)
			if err != nil {
				t.Fatal(err)
			}

			if persisted.RefreshToken != "fixture-id-refresh-1" || persisted.AccessToken != "fixture-expired" {
				t.Fatalf("untrusted token response must NOT be persisted, got rt=%q at=%q", persisted.RefreshToken, persisted.AccessToken)
			}
		})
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
