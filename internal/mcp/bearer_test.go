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

func mustCanonicalTestFamilyID(t *testing.T, id int) string {
	t.Helper()

	var raw [brokerSessionIDBytes]byte
	raw[0] = 'f'
	raw[1] = 'a'
	raw[2] = 'm'
	raw[14] = byte(id >> 8)
	raw[15] = byte(id)

	sid := base64.RawURLEncoding.EncodeToString(raw[:])
	if !isCanonicalBrokerSessionID(sid) {
		t.Fatalf("generated test sid %q is not canonical", sid)
	}

	return sid
}

func issueTestLiveBrokerToken(
	t *testing.T,
	srv *Server,
	clientID string,
	tenant TenantKey,
	scopes []string,
) string {
	t.Helper()

	famID, err := randomURLToken(brokerSessionIDBytes)
	if err != nil {
		t.Fatalf("randomURLToken family: %v", err)
	}

	rawRT, err := randomURLToken(24)
	if err != nil {
		t.Fatalf("randomURLToken refresh: %v", err)
	}

	now := srv.nowFn().UTC()
	if createErr := srv.oauthAS.stateStore.createOAuthRefreshToken(context.Background(), famID, rawRT, refreshTokenRecord{
		ClientID:       clientID,
		Subject:        tenant.Subject,
		UpstreamIssuer: tenant.Issuer,
		Scopes:         append([]string(nil), scopes...),
		ExpiresAt:      now.Add(time.Hour),
	}, now); createErr != nil {
		t.Fatalf("createOAuthRefreshToken: %v", createErr)
	}

	tok, err := srv.oauthAS.signAccessToken(clientID, tenant.Subject, tenant.Issuer, famID, scopes)
	if err != nil {
		t.Fatalf("signAccessToken: %v", err)
	}

	return tok
}

func TestDualBearerValidator_BrokerAndDirectShareTenantKey(t *testing.T) {
	t.Parallel()

	brokerPub, brokerPriv, _ := generateTestEdDSAKey(t, "broker-k1")
	upstreamPub, upstreamPriv, _ := generateTestEdDSAKey(t, "upstream-k1")
	validSID := mustCanonicalTestFamilyID(t, 42)

	var checkerCalls atomic.Int32

	dual, err := NewDualBearerValidator(DualBearerValidator{
		BrokerIssuer:   DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		ResourceURL:    DefaultResourceURL,
		BrokerValidator: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"broker-k1": brokerPub},
		}),
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"upstream-k1": upstreamPub},
		}),
		brokerFamilyChecker: func(_ context.Context, claims TokenClaims) (bool, error) {
			checkerCalls.Add(1)
			return claims.SessionID == validSID && claims.ClientID == "mcp-client-1", nil
		},
	})
	if err != nil {
		t.Fatalf("NewDualBearerValidator: %v", err)
	}

	now := time.Now().UTC()

	brokerTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss":          DefaultResourceURL,
		"upstream_iss": DefaultUpstreamIssuer,
		"sub":          "user-42",
		"aud":          DefaultResourceURL,
		"scope":        "workit:read",
		"client_id":    "mcp-client-1",
		"sid":          validSID,
		"iat":          now.Unix(),
		"exp":          now.Add(5 * time.Minute).Unix(),
	})

	directTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "upstream-k1"}, map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "user-42",
		"aud":   []string{DefaultResourceURL, DefaultUpstreamIssuer + "/oauth2/userinfo"},
		"scope": "workit:read",
		"sid":   "direct-idp-opaque-sid",
		"iat":   now.Unix(),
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

	if checkerCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 brokerFamilyChecker call (for the 1 valid broker token), got %d", checkerCalls.Load())
	}
}

func signRawJWT(t *testing.T, priv ed25519.PrivateKey, rawHeader, rawPayload string) string {
	t.Helper()

	signingInput := base64.RawURLEncoding.EncodeToString([]byte(rawHeader)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(rawPayload))
	sig := ed25519.Sign(priv, []byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestIsCanonicalBrokerSessionID(t *testing.T) {
	t.Parallel()

	valid := mustCanonicalTestFamilyID(t, 7)
	if !isCanonicalBrokerSessionID(valid) {
		t.Fatalf("expected %q to be canonical", valid)
	}

	// Mutate the last character to set non-zero unused trailing bits while preserving length=22.
	nonCanonicalBits := valid[:21] + "B"
	if nonCanonicalBits == valid {
		nonCanonicalBits = valid[:21] + "C"
	}

	for _, tc := range []struct {
		name string
		sid  string
	}{
		{name: "empty", sid: ""},
		{name: "too_short", sid: valid[:21]},
		{name: "too_long", sid: valid + "A"},
		{name: "leading_space", sid: " " + valid},
		{name: "trailing_space", sid: valid + " "},
		{name: "padded_base64", sid: valid + "=="},
		{name: "non_canonical_trailing_bits", sid: nonCanonicalBits},
		{name: "std_base64_plus", sid: "++++++++++++++++++++++"},
		{name: "std_base64_slash", sid: "//////////////////////"},
		{name: "human_slug", sid: "fam-legacy-session-001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if isCanonicalBrokerSessionID(tc.sid) {
				t.Fatalf("expected sid %q to be rejected as non-canonical", tc.sid)
			}
		})
	}
}

func TestDualBearerValidator_StrictBrokerClaimsIssuersAndFailClosed(t *testing.T) {
	t.Parallel()

	brokerPub, brokerPriv, _ := generateTestEdDSAKey(t, "broker-k1")
	upstreamPub, upstreamPriv, _ := generateTestEdDSAKey(t, "upstream-k1")
	validSID := mustCanonicalTestFamilyID(t, 99)

	// 1. Equal configured issuers rejected at construction AND runtime.
	if _, err := NewDualBearerValidator(DualBearerValidator{
		BrokerIssuer:   DefaultResourceURL,
		UpstreamIssuer: DefaultResourceURL + "/",
		ResourceURL:    DefaultResourceURL,
	}); !errors.Is(err, errEqualTokenIssuers) {
		t.Fatalf("NewDualBearerValidator equal issuers = %v, want errEqualTokenIssuers", err)
	}

	equalDual := &DualBearerValidator{
		BrokerIssuer:   DefaultResourceURL,
		UpstreamIssuer: DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
	}
	if _, err := equalDual.ValidateBearer(context.Background(), "a.b.c"); !errors.Is(err, errEqualTokenIssuers) {
		t.Fatalf("ValidateBearer equal issuers = %v, want errEqualTokenIssuers", err)
	}

	// 2. Nil checker fails closed with errBrokerSessionUnavailable.
	nilCheckerDual, err := NewDualBearerValidator(DualBearerValidator{
		BrokerIssuer:   DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		ResourceURL:    DefaultResourceURL,
		BrokerValidator: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"broker-k1": brokerPub},
		}),
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"upstream-k1": upstreamPub},
		}),
	})
	if err != nil {
		t.Fatalf("NewDualBearerValidator: %v", err)
	}

	now := time.Now().UTC()
	validBrokerTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss":          DefaultResourceURL,
		"upstream_iss": DefaultUpstreamIssuer,
		"sub":          "user-1",
		"aud":          DefaultResourceURL,
		"scope":        scopeRead,
		"client_id":    "mcp-c1",
		"sid":          validSID,
		"iat":          now.Unix(),
		"exp":          now.Add(5 * time.Minute).Unix(),
	})

	if _, nilErr := nilCheckerDual.ValidateBearer(context.Background(), validBrokerTok); !errors.Is(nilErr, errBrokerSessionUnavailable) {
		t.Fatalf("nil checker error = %v, want errBrokerSessionUnavailable", nilErr)
	}

	// 3. Invalid broker claims, duplicate JSON keys, ambiguous scp, or invalid signature
	// MUST be rejected BEFORE calling brokerFamilyChecker and NEVER retry direct.
	var checkerCalls, directCalls atomic.Int32
	var denyBroker atomic.Bool

	dual, err := NewDualBearerValidator(DualBearerValidator{
		BrokerIssuer:   DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		ResourceURL:    DefaultResourceURL,
		BrokerValidator: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"broker-k1": brokerPub},
		}),
		DirectValidator: bearerValidatorFunc(func(ctx context.Context, tok string) (TokenClaims, error) {
			directCalls.Add(1)

			return NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"upstream-k1": upstreamPub},
			}).Verify(ctx, tok, VerifyOptions{
				ExpectedIssuer:   DefaultUpstreamIssuer,
				ExpectedAudience: DefaultResourceURL,
				AllowedTypes:     []string{"at+jwt", "application/at+jwt"},
			})
		}),
		brokerFamilyChecker: func(_ context.Context, _ TokenClaims) (bool, error) {
			checkerCalls.Add(1)
			return !denyBroker.Load(), nil
		},
	})
	if err != nil {
		t.Fatalf("NewDualBearerValidator: %v", err)
	}

	// Duplicate JSON key in payload ("sid" repeated)
	dupSIDPayload := `{"iss":"` + DefaultResourceURL + `","upstream_iss":"` + DefaultUpstreamIssuer +
		`","sub":"user-1","aud":"` + DefaultResourceURL + `","scope":"workit:read","client_id":"mcp-c1",` +
		`"sid":"` + validSID + `","sid":"` + mustCanonicalTestFamilyID(t, 100) + `","exp":` +
		jsonNumber(now.Add(5*time.Minute).Unix()) + `}`
	dupSIDTok := signRawJWT(t, brokerPriv, `{"alg":"EdDSA","typ":"at+jwt","kid":"broker-k1"}`, dupSIDPayload)

	// Duplicate JSON key in header ("kid" repeated)
	dupHdrPayload := `{"iss":"` + DefaultResourceURL + `","upstream_iss":"` + DefaultUpstreamIssuer +
		`","sub":"user-1","aud":"` + DefaultResourceURL + `","scope":"workit:read","client_id":"mcp-c1",` +
		`"sid":"` + validSID + `","exp":` + jsonNumber(now.Add(5*time.Minute).Unix()) + `}`
	dupHdrTok := signRawJWT(t, brokerPriv, `{"alg":"EdDSA","typ":"at+jwt","kid":"broker-k1","kid":"broker-k1"}`, dupHdrPayload)

	// Whitespace-padded sid (stringClaim would have trimmed!)
	paddedSIDTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "user-1",
		"aud": DefaultResourceURL, "scope": scopeRead, "client_id": "mcp-c1",
		"sid": " " + validSID + " ", "exp": now.Add(5 * time.Minute).Unix(),
	})

	// Missing client_id
	missingClientTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "user-1",
		"aud": DefaultResourceURL, "scope": scopeRead, "sid": validSID, "exp": now.Add(5 * time.Minute).Unix(),
	})

	// Ambiguous scp claim alongside scope
	ambiguousSCPTok, _ := signEdDSAJWT(brokerPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "user-1",
		"aud": DefaultResourceURL, "scope": scopeRead, "scp": []string{scopeWrite},
		"client_id": "mcp-c1", "sid": validSID, "exp": now.Add(5 * time.Minute).Unix(),
	})

	// Bad signature (signed by upstream key with broker issuer)
	badSigTok, _ := signEdDSAJWT(upstreamPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "broker-k1"}, map[string]any{
		"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "user-1",
		"aud": DefaultResourceURL, "scope": scopeRead, "client_id": "mcp-c1",
		"sid": validSID, "exp": now.Add(5 * time.Minute).Unix(),
	})

	for name, badTok := range map[string]string{
		"dup_sid":        dupSIDTok,
		"dup_hdr":        dupHdrTok,
		"padded_sid":     paddedSIDTok,
		"missing_client": missingClientTok,
		"ambiguous_scp":  ambiguousSCPTok,
		"bad_sig":        badSigTok,
	} {
		if _, valErr := dual.ValidateBearer(context.Background(), badTok); valErr == nil {
			t.Fatalf("%s: expected rejection, got nil", name)
		}
	}

	if checkerCalls.Load() != 0 || directCalls.Load() != 0 {
		t.Fatalf("invalid broker tokens triggered checker=%d direct=%d, want 0/0", checkerCalls.Load(), directCalls.Load())
	}

	// 4. Broker denial returns ErrInvalidToken and NEVER retries direct.
	denyBroker.Store(true)

	if _, denyErr := dual.ValidateBearer(context.Background(), validBrokerTok); !errors.Is(denyErr, ErrInvalidToken) {
		t.Fatalf("denied broker token = %v, want ErrInvalidToken", denyErr)
	}

	if checkerCalls.Load() != 1 || directCalls.Load() != 0 {
		t.Fatalf("denied broker token calls checker=%d direct=%d, want 1/0", checkerCalls.Load(), directCalls.Load())
	}

	// 5. Direct token carrying its own non-canonical sid succeeds with ZERO broker checker calls.
	directWithSID, _ := signEdDSAJWT(upstreamPriv, map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "upstream-k1"}, map[string]any{
		"iss": DefaultUpstreamIssuer, "sub": "user-1", "aud": DefaultResourceURL,
		"scope": scopeRead, "sid": "direct-session-id-arbitrary", "exp": now.Add(5 * time.Minute).Unix(),
	})

	claims, err := dual.ValidateBearer(context.Background(), directWithSID)
	if err != nil {
		t.Fatalf("direct token with own sid failed: %v", err)
	}

	if claims.SessionID != "direct-session-id-arbitrary" || claims.IsBrokerIssued() {
		t.Fatalf("unexpected direct claims: %+v", claims)
	}

	if checkerCalls.Load() != 1 || directCalls.Load() != 1 {
		t.Fatalf("after direct token: checker=%d direct=%d, want 1/1", checkerCalls.Load(), directCalls.Load())
	}
}

type bearerValidatorFunc func(ctx context.Context, token string) (TokenClaims, error)

func (f bearerValidatorFunc) ValidateBearer(ctx context.Context, token string) (TokenClaims, error) {
	return f(ctx, token)
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
