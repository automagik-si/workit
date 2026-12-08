package automagikid

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testKeyPair struct {
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestKeyPair(t *testing.T, kid string) testKeyPair {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	return testKeyPair{kid: kid, pub: pub, priv: priv}
}

func (kp testKeyPair) jwk() jwkKey {
	return jwkKey{
		Kty: jwkKtyOKP,
		Crv: jwkCrvEd25519,
		Kid: kp.kid,
		Use: "sig",
		Alg: jwtAlgEdDSA,
		X:   base64.RawURLEncoding.EncodeToString(kp.pub),
	}
}

func signTestJWT(t *testing.T, header map[string]any, claims map[string]any, priv ed25519.PrivateKey) string {
	t.Helper()

	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(priv, []byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func serveTestJWKS(t *testing.T, initial ...testKeyPair) (*httptest.Server, *atomic.Int32, func(...testKeyPair)) {
	t.Helper()

	var mu sync.RWMutex
	keys := slices.Clone(initial)
	var fetches atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/jwks" {
			http.NotFound(w, r)
			return
		}

		fetches.Add(1)

		mu.RLock()

		set := jwkSet{Keys: make([]jwkKey, 0, len(keys))}
		for _, kp := range keys {
			set.Keys = append(set.Keys, kp.jwk())
		}

		mu.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(srv.Close)

	setKeys := func(next ...testKeyPair) {
		mu.Lock()

		keys = slices.Clone(next)

		mu.Unlock()
	}

	return srv, &fetches, setKeys
}

func TestJWKSValidator_ValidScalarAndArrayAudience(t *testing.T) {
	t.Parallel()

	kp := newTestKeyPair(t, "kid-1")
	srv, fetches, _ := serveTestJWKS(t, kp)

	fixedNow := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)

	validator, err := NewJWKSValidator(JWKSValidatorConfig{
		JWKSURI:          srv.URL + "/api/auth/jwks",
		ExpectedIssuer:   DefaultIssuer,
		ExpectedResource: DefaultResourceURL,
		HTTPClient:       srv.Client(),
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewJWKSValidator: %v", err)
	}

	t.Run("scalar aud with at+jwt", func(t *testing.T) {
		t.Parallel()

		tok := signTestJWT(t,
			map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
			map[string]any{
				"iss":             DefaultIssuer,
				"sub":             "user-123",
				"aud":             DefaultResourceURL,
				"exp":             fixedNow.Add(5 * time.Minute).Unix(),
				"iat":             fixedNow.Unix(),
				"scope":           "workit:read workit:write",
				"client_id":       DefaultCLIClientID,
				"sid":             "sess-1",
				"jti":             "jti-1",
				"amr":             []string{"webauthn"},
				SignInMethodClaim: "passkey",
			},
			kp.priv,
		)

		claims, valErr := validator.ValidateToken(context.Background(), tok)
		if valErr != nil {
			t.Fatalf("ValidateToken scalar aud: %v", valErr)
		}

		if claims.Issuer != DefaultIssuer || claims.Subject != "user-123" {
			t.Fatalf("unexpected issuer/subject: %+v", claims)
		}

		if !slices.Equal(claims.Audience, []string{DefaultResourceURL}) {
			t.Fatalf("unexpected audience: %v", claims.Audience)
		}

		if !slices.Equal(claims.Scopes, []string{"workit:read", "workit:write"}) {
			t.Fatalf("unexpected scopes: %v", claims.Scopes)
		}

		if claims.ClientID != DefaultCLIClientID || claims.SessionID != "sess-1" || claims.JTI != "jti-1" {
			t.Fatalf("unexpected client/session/jti: %+v", claims)
		}

		if !slices.Equal(claims.AMR, []string{"webauthn"}) || claims.SignInMethod != "passkey" {
			t.Fatalf("unexpected amr/sign_in_method: %+v", claims)
		}
	})

	t.Run("better auth array aud with application/at+jwt", func(t *testing.T) {
		t.Parallel()

		tok := signTestJWT(t,
			map[string]any{"alg": "EdDSA", "typ": "Application/AT+JWT", "kid": kp.kid},
			map[string]any{
				"iss":          DefaultIssuer,
				"upstream_iss": DefaultIssuer,
				"sub":          "user-456",
				"aud":          []string{DefaultResourceURL, DefaultIssuer + "/oauth2/userinfo"},
				"exp":          fixedNow.Add(5 * time.Minute).Unix(),
				"scope":        "openid workit:read",
			},
			kp.priv,
		)

		claims, valErr := validator.ValidateToken(context.Background(), tok)
		if valErr != nil {
			t.Fatalf("ValidateToken array aud: %v", valErr)
		}

		if len(claims.Audience) != 2 || claims.Audience[0] != DefaultResourceURL {
			t.Fatalf("unexpected array audience: %v", claims.Audience)
		}

		if claims.UpstreamIssuer != DefaultIssuer {
			t.Fatalf("unexpected upstream_iss: %q", claims.UpstreamIssuer)
		}
	})

	t.Run("within 30s clock skew", func(t *testing.T) {
		t.Parallel()

		tok := signTestJWT(t,
			map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": kp.kid},
			map[string]any{
				"iss": DefaultIssuer,
				"sub": "user-skew",
				"aud": DefaultResourceURL,
				"exp": fixedNow.Add(-15 * time.Second).Unix(),
				"nbf": fixedNow.Add(15 * time.Second).Unix(),
			},
			kp.priv,
		)

		if _, valErr := validator.ValidateToken(context.Background(), tok); valErr != nil {
			t.Fatalf("expected token within 30s skew to validate: %v", valErr)
		}
	})

	t.Cleanup(func() {
		if fetches.Load() == 0 {
			t.Errorf("expected at least 1 JWKS fetch")
		}
	})
}

func TestJWKSValidator_Rejections(t *testing.T) {
	t.Parallel()

	kp := newTestKeyPair(t, "kid-1")
	otherKP := newTestKeyPair(t, "kid-1")
	srv, _, _ := serveTestJWKS(t, kp)

	fixedNow := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)

	validator, err := NewJWKSValidator(JWKSValidatorConfig{
		JWKSURI:          srv.URL + "/api/auth/jwks",
		ExpectedIssuer:   DefaultIssuer,
		ExpectedResource: DefaultResourceURL,
		HTTPClient:       srv.Client(),
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewJWKSValidator: %v", err)
	}

	cases := []struct {
		name    string
		token   func() string
		wantErr error
	}{
		{
			name: "wrong scalar aud",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": "https://other.automagik.si",
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrInvalidAudience,
		},
		{
			name: "wrong array aud",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": []string{"https://other.automagik.si", DefaultIssuer + "/oauth2/userinfo"},
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrInvalidAudience,
		},
		{
			name: "missing exp",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
					},
					kp.priv,
				)
			},
			wantErr: ErrMissingExpiration,
		},
		{
			name: "zero exp",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": 0,
					},
					kp.priv,
				)
			},
			wantErr: ErrMissingExpiration,
		},
		{
			name: "expired token",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(-31 * time.Second).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrTokenExpired,
		},
		{
			name: "future nbf beyond skew",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(5 * time.Minute).Unix(),
						"nbf": fixedNow.Add(31 * time.Second).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrTokenNotYetValid,
		},
		{
			name: "wrong alg RS256",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrUnsupportedAlg,
		},
		{
			name: "wrong alg none",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "none", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrUnsupportedAlg,
		},
		{
			name: "invalid typ",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "secevent+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrInvalidTokenType,
		},
		{
			name: "missing kid",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt"},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrMissingKeyID,
		},
		{
			name: "unknown kid",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": "kid-does-not-exist"},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrUnknownKeyID,
		},
		{
			name: "wrong signature key",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					otherKP.priv,
				)
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "tampered payload",
			token: func() string {
				tok := signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
				parts := strings.Split(tok, ".")
				tamperedClaims, _ := json.Marshal(map[string]any{
					"iss": DefaultIssuer,
					"sub": "admin",
					"aud": DefaultResourceURL,
					"exp": fixedNow.Add(time.Minute).Unix(),
				})

				return parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedClaims) + "." + parts[2]
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "wrong iss bare origin",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": "https://id.automagik.si",
						"sub": "user-1",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrInvalidIssuer,
		},
		{
			name: "empty sub",
			token: func() string {
				return signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss": DefaultIssuer,
						"sub": "",
						"aud": DefaultResourceURL,
						"exp": fixedNow.Add(time.Minute).Unix(),
					},
					kp.priv,
				)
			},
			wantErr: ErrMissingSubject,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, gotErr := validator.ValidateToken(context.Background(), tc.token())
			if !errors.Is(gotErr, tc.wantErr) {
				t.Fatalf("%s: expected %v, got %v", tc.name, tc.wantErr, gotErr)
			}
		})
	}
}

func TestJWKSValidator_KeyRotationSingleFlightRefresh(t *testing.T) {
	t.Parallel()

	kp1 := newTestKeyPair(t, "kid-1")
	kp2 := newTestKeyPair(t, "kid-2")
	srv, fetches, setKeys := serveTestJWKS(t, kp1)

	fixedNow := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)

	validator, err := NewJWKSValidator(JWKSValidatorConfig{
		JWKSURI:          srv.URL + "/api/auth/jwks",
		ExpectedIssuer:   DefaultIssuer,
		ExpectedResource: DefaultResourceURL,
		HTTPClient:       srv.Client(),
		CacheTTL:         5 * time.Minute,
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewJWKSValidator: %v", err)
	}

	tok1 := signTestJWT(t,
		map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp1.kid},
		map[string]any{
			"iss": DefaultIssuer,
			"sub": "user-1",
			"aud": DefaultResourceURL,
			"exp": fixedNow.Add(5 * time.Minute).Unix(),
		},
		kp1.priv,
	)

	if _, err := validator.ValidateToken(context.Background(), tok1); err != nil {
		t.Fatalf("ValidateToken kp1 initial: %v", err)
	}

	if _, err := validator.ValidateToken(context.Background(), tok1); err != nil {
		t.Fatalf("ValidateToken kp1 cached: %v", err)
	}

	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS fetch while cached, got %d", got)
	}

	// Rotate server keys to kid-2 within TTL and validate concurrently.
	setKeys(kp2)

	tok2 := signTestJWT(t,
		map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp2.kid},
		map[string]any{
			"iss": DefaultIssuer,
			"sub": "user-2",
			"aud": DefaultResourceURL,
			"exp": fixedNow.Add(5 * time.Minute).Unix(),
		},
		kp2.priv,
	)

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, valErr := validator.ValidateToken(context.Background(), tok2); valErr != nil {
				errs <- valErr
			}
		}()
	}

	wg.Wait()
	close(errs)

	for valErr := range errs {
		t.Fatalf("concurrent rotated key validation failed: %v", valErr)
	}

	if got := fetches.Load(); got != 2 {
		t.Fatalf("expected single-flight refresh to perform exactly 1 additional JWKS fetch (total 2), got %d", got)
	}
}
