package mcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestEdDSAKey(t *testing.T, kid string) (ed25519.PublicKey, ed25519.PrivateKey, jwkEntry) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	return pub, priv, jwkEntry{
		Kty: "OKP",
		Crv: "Ed25519",
		Kid: kid,
		Use: "sig",
		Alg: "EdDSA",
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
}

func TestEdDSAJWKSValidator_ScalarAndArrayAudienceAndValidation(t *testing.T) {
	t.Parallel()

	_, priv1, jwk1 := generateTestEdDSAKey(t, "k1")
	_, priv2, jwk2 := generateTestEdDSAKey(t, "k2")

	var activeKeys atomic.Pointer[[]jwkEntry]
	initial := []jwkEntry{jwk1}
	activeKeys.Store(&initial)

	var jwksFetches atomic.Int32

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwksFetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwksDocument{Keys: *activeKeys.Load()})
	}))
	defer jwksSrv.Close()

	validator := NewEdDSAJWKSValidator(EdDSAJWKSConfig{
		JWKSURL: jwksSrv.URL,
	})

	now := time.Now().UTC()
	opts := VerifyOptions{
		ExpectedIssuer:   DefaultUpstreamIssuer,
		ExpectedAudience: DefaultResourceURL,
		AllowedTypes:     []string{"at+jwt", "application/at+jwt"},
	}

	// 1. Scalar aud + typ "at+jwt"
	scalarTok, err := signEdDSAJWT(priv1, map[string]string{
		"alg": "EdDSA",
		"typ": "at+jwt",
		"kid": "k1",
	}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "user-scalar",
		"aud":   DefaultResourceURL,
		"scope": "workit:read workit:write",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("sign scalar jwt: %v", err)
	}

	claims, err := validator.Verify(context.Background(), scalarTok, opts)
	if err != nil {
		t.Fatalf("verify scalar aud: %v", err)
	}

	if claims.Subject != "user-scalar" || !claims.HasScope("workit:write") {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// 2. Array aud (Better Auth openid + resource quirk) + typ "application/at+jwt" (cached key, no new fetch)
	arrayTok, err := signEdDSAJWT(priv1, map[string]string{
		"alg": "EdDSA",
		"typ": "application/at+jwt",
		"kid": "k1",
	}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "user-array",
		"aud":   []string{DefaultResourceURL, "https://id.automagik.si/api/auth/oauth2/userinfo"},
		"scope": "workit:read",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("sign array jwt: %v", err)
	}

	claimsArr, err := validator.Verify(context.Background(), arrayTok, opts)
	if err != nil {
		t.Fatalf("verify array aud: %v", err)
	}

	if claimsArr.Subject != "user-array" || len(claimsArr.Audience) != 2 {
		t.Fatalf("unexpected array claims: %+v", claimsArr)
	}

	if jwksFetches.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch (cached), got %d", jwksFetches.Load())
	}

	// 3. Unknown kid triggers single-flight JWKS refresh.
	rotated := []jwkEntry{jwk1, jwk2}
	activeKeys.Store(&rotated)

	rotTok, err := signEdDSAJWT(priv2, map[string]string{
		"alg": "EdDSA",
		"typ": "at+jwt",
		"kid": "k2",
	}, map[string]any{
		"iss": DefaultUpstreamIssuer,
		"sub": "user-rot",
		"aud": DefaultResourceURL,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("sign rotated jwt: %v", err)
	}

	if _, rotErr := validator.Verify(context.Background(), rotTok, opts); rotErr != nil {
		t.Fatalf("expected rotated kid verification to succeed: %v", rotErr)
	}

	if jwksFetches.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches after key rotation, got %d", jwksFetches.Load())
	}

	// 4. Reject wrong audience (scalar and array).
	wrongAudTok, _ := signEdDSAJWT(priv1, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"}, map[string]any{
		"iss": DefaultUpstreamIssuer,
		"sub": "u1",
		"aud": []string{"https://other.automagik.si"},
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, err := validator.Verify(context.Background(), wrongAudTok, opts); !errors.Is(err, ErrInvalidAudience) {
		t.Fatalf("expected ErrInvalidAudience, got %v", err)
	}

	// 5. Reject exp == 0 or expired.
	zeroExpTok, _ := signEdDSAJWT(priv1, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"}, map[string]any{
		"iss": DefaultUpstreamIssuer,
		"sub": "u1",
		"aud": DefaultResourceURL,
		"exp": 0,
	})
	if _, err := validator.Verify(context.Background(), zeroExpTok, opts); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired for exp=0, got %v", err)
	}

	// 6. Reject wrong typ ("id+jwt" and plain OIDC "JWT").
	for _, badTyp := range []string{"id+jwt", "JWT", ""} {
		badTypTok, _ := signEdDSAJWT(priv1, map[string]string{"alg": "EdDSA", "typ": badTyp, "kid": "k1"}, map[string]any{
			"iss": DefaultUpstreamIssuer,
			"sub": "u1",
			"aud": DefaultResourceURL,
			"exp": now.Add(5 * time.Minute).Unix(),
		})
		if _, err := validator.Verify(context.Background(), badTypTok, opts); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for typ=%q, got %v", badTyp, err)
		}
	}

	// 7. Reject wrong alg ("HS256").
	hsTok, _ := signEdDSAJWT(priv1, map[string]string{"alg": "HS256", "typ": "at+jwt", "kid": "k1"}, map[string]any{
		"iss": DefaultUpstreamIssuer,
		"sub": "u1",
		"aud": DefaultResourceURL,
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, err := validator.Verify(context.Background(), hsTok, opts); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for HS256, got %v", err)
	}

	// 8. Reject non-numeric or future nbf claim.
	for _, badNBF := range []any{"not-a-number", true, now.Add(5 * time.Minute).Unix()} {
		badNBFTok, _ := signEdDSAJWT(priv1, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"}, map[string]any{
			"iss": DefaultUpstreamIssuer,
			"sub": "u1",
			"aud": DefaultResourceURL,
			"nbf": badNBF,
			"exp": now.Add(10 * time.Minute).Unix(),
		})
		if _, err := validator.Verify(context.Background(), badNBFTok, opts); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for nbf=%v, got %v", badNBF, err)
		}
	}
}

func TestDualBearerValidator_BrokerAndDirectShareTenantKey(t *testing.T) {
	t.Parallel()

	brokerPub, brokerPriv, _ := generateTestEdDSAKey(t, "broker-k1")
	upstreamPub, upstreamPriv, _ := generateTestEdDSAKey(t, "upstream-k1")

	dual := &DualBearerValidator{
		BrokerIssuer:   DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		ResourceURL:    DefaultResourceURL,
		BrokerValidator: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"broker-k1": brokerPub},
		}),
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"upstream-k1": upstreamPub},
		}),
	}

	now := time.Now().UTC()

	brokerTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss":          DefaultResourceURL,
		"upstream_iss": DefaultUpstreamIssuer,
		"sub":          "user-42",
		"aud":          DefaultResourceURL,
		"scope":        "workit:read",
		"exp":          now.Add(5 * time.Minute).Unix(),
	})

	directTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "upstream-k1"}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "user-42",
		"aud":   []string{DefaultResourceURL, DefaultUpstreamIssuer + "/oauth2/userinfo"},
		"scope": "workit:read",
		"exp":   now.Add(5 * time.Minute).Unix(),
	})

	brokerClaims, err := dual.ValidateBearer(context.Background(), brokerTok)
	if err != nil {
		t.Fatalf("validate broker token: %v", err)
	}

	directClaims, err := dual.ValidateBearer(context.Background(), directTok)
	if err != nil {
		t.Fatalf("validate direct token: %v", err)
	}

	if brokerClaims.TenantKey() != directClaims.TenantKey() {
		t.Fatalf("tenant mismatch: broker=%+v direct=%+v", brokerClaims.TenantKey(), directClaims.TenantKey())
	}

	if brokerClaims.TenantKey() != (TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "user-42"}) {
		t.Fatalf("unexpected canonical tenant key: %+v", brokerClaims.TenantKey())
	}

	if !brokerClaims.IsBrokerIssued() {
		t.Fatalf("expected broker token to report IsBrokerIssued=true")
	}

	if directClaims.IsBrokerIssued() {
		t.Fatalf("expected direct token to report IsBrokerIssued=false")
	}

	// Broker token without upstream_iss must be rejected.
	forgedBrokerTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss": DefaultResourceURL,
		"sub": "user-42",
		"aud": DefaultResourceURL,
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, err := dual.ValidateBearer(context.Background(), forgedBrokerTok); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("expected ErrInvalidIssuer for broker token missing upstream_iss, got %v", err)
	}

	// Reject plain OIDC JWT, opaque token, and scoped token without matching aud.
	idJWTTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": "upstream-k1"}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "user-42",
		"aud":   DefaultResourceURL,
		"scope": "workit:read workit:write",
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	if _, err := dual.ValidateBearer(context.Background(), idJWTTok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for typ=JWT bearer, got %v", err)
	}

	if _, err := dual.ValidateBearer(context.Background(), "opaque-token-value"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for opaque bearer, got %v", err)
	}

	missingAudTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "upstream-k1"}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "user-42",
		"scope": "workit:read workit:write",
		"exp":   now.Add(5 * time.Minute).Unix(),
	})
	if _, err := dual.ValidateBearer(context.Background(), missingAudTok); !errors.Is(err, ErrInvalidAudience) {
		t.Fatalf("expected ErrInvalidAudience for scoped token missing aud, got %v", err)
	}
}
