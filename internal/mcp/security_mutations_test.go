package mcp

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errSimulatedSQLiteIO = errors.New("simulated sqlite disk I/O error")

type failingRevokeOAuthStateStore struct {
	oauthStateStore
	revokeErr error
}

func (f *failingRevokeOAuthStateStore) RevokeTenantSessions(context.Context, TenantKey) error {
	return f.revokeErr
}

type multiIssuerDirectValidator struct {
	keys        map[string]*EdDSAJWKSValidator
	resourceURL string
}

func (m *multiIssuerDirectValidator) ValidateBearer(ctx context.Context, token string) (TokenClaims, error) {
	iss, err := unverifiedIssuer(token)
	if err != nil {
		return TokenClaims{}, err
	}

	v, ok := m.keys[iss]
	if !ok {
		return TokenClaims{}, ErrInvalidIssuer
	}

	return v.Verify(ctx, token, VerifyOptions{
		ExpectedIssuer:   iss,
		ExpectedAudience: m.resourceURL,
		AllowedTypes:     []string{"at+jwt", "application/at+jwt"},
	})
}

func signCustomEdDSAToken(
	t *testing.T,
	priv ed25519.PrivateKey,
	kid string,
	typ string,
	claims map[string]any,
) string {
	t.Helper()

	hdr := map[string]string{
		"alg": "EdDSA",
		"kid": kid,
	}
	if typ != "" {
		hdr["typ"] = typ
	}

	tok, err := signEdDSAJWT(priv, hdr, claims)
	if err != nil {
		t.Fatalf("signEdDSAJWT: %v", err)
	}

	return tok
}

func signRS256Token(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	hdrBytes, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": typ,
		"kid": "rs256-workload-k1",
	})
	if err != nil {
		t.Fatalf("marshal rs256 header: %v", err)
	}

	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal rs256 claims: %v", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)

	digest := sha256.Sum256([]byte(signingInput))

	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func issueBrokerTokensViaCodeFlow(
	t *testing.T,
	srv *Server,
	setAuthQuery func(url.Values),
	clientID string,
	clientSecret string,
	redirectURI string,
	scopes string,
) (accessToken, refreshToken string) {
	t.Helper()

	verifier, challenge, err := newPKCEPair()
	if err != nil {
		t.Fatalf("newPKCEPair: %v", err)
	}

	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"state-" + clientID},
		"scope":                 {scopes},
	}

	upQuery := approveTestConsent(t, srv, authQuery)
	setAuthQuery(upQuery)

	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-code-"+clientID+
			"&state="+url.QueryEscape(upQuery.Get("state"))+
			"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback status = %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	loc, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse callback Location: %v", err)
	}

	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing downstream code in %q", cbRec.Header().Get("Location"))
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tokRec, tokReq)

	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange status = %d (%s)", tokRec.Code, tokRec.Body.String())
	}

	var resp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	return resp.AccessToken, resp.RefreshToken
}

func postRefreshGrant(
	srv *Server,
	clientID string,
	clientSecret string,
	refreshToken string,
) *httptest.ResponseRecorder {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	return rec
}

func deleteOAuthSessionsReq(srv *Server, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodDelete, "/oauth/sessions", nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	return rec
}

// Invariant 1: Cross-tenant provider credential AAD substitution fails (ErrDecryptFailed).
func TestSecurityMutation01_CrossTenantProviderCredentialAADSubstitutionFails(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv01.db"), testMasterKey(t))
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "victim-sub"}
	tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "attacker-sub"}

	if putErr := store.Put(ctx, StoredCredential{
		Tenant:       tenantA,
		Provider:     ProviderGoogle,
		Account:      "victim@example.test",
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: "provider-refresh-secret-victim",
	}); putErr != nil {
		t.Fatalf("Put: %v", putErr)
	}

	var ct []byte
	if scanErr := store.DB().QueryRowContext(
		ctx,
		`SELECT refresh_token_ct FROM mcp_provider_tokens WHERE issuer = ? AND subject = ?`,
		tenantA.Issuer,
		tenantA.Subject,
	).Scan(&ct); scanErr != nil {
		t.Fatalf("scan ciphertext: %v", scanErr)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	// (a) Cross-tenant substitution
	if _, execErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_provider_tokens (issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tenantB.Issuer, tenantB.Subject, string(ProviderGoogle), "victim@example.test", `[]`, ct, nowStr,
	); execErr != nil {
		t.Fatalf("insert cross-tenant row: %v", execErr)
	}

	if _, getErr := store.Get(ctx, tenantB, ProviderGoogle, "victim@example.test"); !errors.Is(getErr, ErrDecryptFailed) {
		t.Fatalf("cross-tenant AAD substitution: got err=%v, want ErrDecryptFailed", getErr)
	}

	// (b) Cross-provider substitution within same tenant
	if _, execErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_provider_tokens (issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tenantA.Issuer, tenantA.Subject, string(ProviderM365), "victim@example.test", `[]`, ct, nowStr,
	); execErr != nil {
		t.Fatalf("insert cross-provider row: %v", execErr)
	}

	if _, getErr := store.Get(ctx, tenantA, ProviderM365, "victim@example.test"); !errors.Is(getErr, ErrDecryptFailed) {
		t.Fatalf("cross-provider AAD substitution: got err=%v, want ErrDecryptFailed", getErr)
	}

	// (c) Cross-account substitution within same tenant & provider
	if _, execErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_provider_tokens (issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tenantA.Issuer, tenantA.Subject, string(ProviderGoogle), "other@example.test", `[]`, ct, nowStr,
	); execErr != nil {
		t.Fatalf("insert cross-account row: %v", execErr)
	}

	if _, getErr := store.Get(ctx, tenantA, ProviderGoogle, "other@example.test"); !errors.Is(getErr, ErrDecryptFailed) {
		t.Fatalf("cross-account AAD substitution: got err=%v, want ErrDecryptFailed", getErr)
	}
}

// Invariant 2: Cross-row and cross-family OAuth refresh token AAD transplantation fails.
func TestSecurityMutation02_CrossRowAndCrossFamilyRefreshTokenAADTransplantationFails(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv02.db"), testMasterKey(t))
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	t0 := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)

	if err := store.createOAuthRefreshToken(ctx, "fam-alpha", "rt-alpha", refreshTokenRecord{
		ClientID:       "client-1",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      t0.Add(time.Hour),
	}, t0); err != nil {
		t.Fatalf("create fam-alpha: %v", err)
	}

	if err := store.createOAuthRefreshToken(ctx, "fam-beta", "rt-beta", refreshTokenRecord{
		ClientID:       "client-1",
		Subject:        "bob",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      t0.Add(time.Hour),
	}, t0); err != nil {
		t.Fatalf("create fam-beta: %v", err)
	}

	var alphaCT []byte
	if scanErr := store.DB().QueryRowContext(
		ctx,
		`SELECT ciphertext FROM mcp_oauth_refresh_tokens WHERE token_hash = ?`,
		sha256Hex("rt-alpha"),
	).Scan(&alphaCT); scanErr != nil {
		t.Fatalf("scan alpha ciphertext: %v", scanErr)
	}

	// (a) Cross-row transplant within the SAME family (different token_hash).
	if _, execErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_refresh_tokens (token_hash, family_id, ciphertext, expires_at, used) VALUES (?, ?, ?, ?, 0)`,
		sha256Hex("rt-same-family-graft"),
		"fam-alpha",
		alphaCT,
		t0.Add(time.Hour).UnixNano(),
	); execErr != nil {
		t.Fatalf("insert cross-row graft: %v", execErr)
	}

	if _, _, rotErr := store.rotateOAuthRefreshToken(
		ctx, "rt-same-family-graft", "client-1", "rt-next-1", t0.Add(2*time.Hour), t0.Add(time.Minute),
	); !errors.Is(rotErr, ErrDecryptFailed) {
		t.Fatalf("cross-row refresh token transplant: got err=%v, want ErrDecryptFailed", rotErr)
	}

	// (b) Cross-family transplant (replace fam-beta row's ciphertext with fam-alpha's ciphertext).
	if _, execErr := store.DB().ExecContext(
		ctx,
		`UPDATE mcp_oauth_refresh_tokens SET ciphertext = ? WHERE token_hash = ?`,
		alphaCT,
		sha256Hex("rt-beta"),
	); execErr != nil {
		t.Fatalf("overwrite fam-beta ciphertext: %v", execErr)
	}

	if _, _, rotErr := store.rotateOAuthRefreshToken(
		ctx, "rt-beta", "client-1", "rt-next-2", t0.Add(2*time.Hour), t0.Add(time.Minute),
	); !errors.Is(rotErr, ErrDecryptFailed) {
		t.Fatalf("cross-family refresh token transplant: got err=%v, want ErrDecryptFailed", rotErr)
	}
}

// Invariant 3: Cross-tenant DELETE /oauth/sessions isolation (same sub under different iss
// MUST NOT collide or revoke each other, and length-delimited owner_digest prevents prefix ambiguity).
func TestSecurityMutation03_CrossTenantDeleteOAuthSessionsIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv03.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	// Verify length-delimited owner_digest prevents concatenation ambiguity:
	// ("https://id.a/x", "y") vs ("https://id.a/", "xy") MUST yield distinct digests.
	d1, err := oauthOwnerDigest(store.oauthOwnerIndexKey, TenantKey{Issuer: "https://id.a/x", Subject: "y"})
	if err != nil {
		t.Fatalf("oauthOwnerDigest d1: %v", err)
	}

	d2, err := oauthOwnerDigest(store.oauthOwnerIndexKey, TenantKey{Issuer: "https://id.a/", Subject: "xy"})
	if err != nil {
		t.Fatalf("oauthOwnerDigest d2: %v", err)
	}

	if d1 == d2 {
		t.Fatalf("owner_digest collision across length boundary: %s == %s", d1, d2)
	}

	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey A: %v", err)
	}

	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey B: %v", err)
	}

	const (
		issuerA = "https://id-a.example.test/api/auth"
		issuerB = "https://id-b.example.test/api/auth"
		sameSub = "shared-subject-42"
	)

	val := &multiIssuerDirectValidator{
		resourceURL: DefaultResourceURL,
		keys: map[string]*EdDSAJWKSValidator{
			issuerA: NewEdDSAJWKSValidator(EdDSAJWKSConfig{StaticKeys: map[string]ed25519.PublicKey{"k-a": pubA}}),
			issuerB: NewEdDSAJWKSValidator(EdDSAJWKSConfig{StaticKeys: map[string]ed25519.PublicKey{"k-b": pubB}}),
		},
	}

	srv, err := NewServer(Config{
		BaseURL:         DefaultResourceURL,
		ResourceURL:     DefaultResourceURL,
		UpstreamIssuer:  issuerA,
		MasterKey:       masterKey,
		TokenStore:      store,
		BearerValidator: val,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	clientID, _ := registerTestDCRClient(t, srv, []string{"https://client.example/cb"}, authMethodNone)
	now := time.Now().UTC()

	// Seed provider credential for (issuerA, sameSub) — MUST survive DELETE /oauth/sessions!
	if putErr := store.Put(ctx, StoredCredential{
		Tenant:       TenantKey{Issuer: issuerA, Subject: sameSub},
		Provider:     ProviderGoogle,
		Account:      "alice@example.test",
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: "google-rt-must-survive",
	}); putErr != nil {
		t.Fatalf("Put provider cred: %v", putErr)
	}

	// Create 3 refresh families:
	// 1. (issuerA, sameSub) -> MUST be revoked (including a spent token + active rotated token)
	// 2. (issuerB, sameSub) -> SAME sub under DIFFERENT issuer -> MUST survive!
	// 3. (issuerA, otherSub) -> DIFFERENT sub under SAME issuer -> MUST survive!
	for _, seed := range []struct {
		fam, tok, iss, sub string
	}{
		{"fam-a-same", "rt-a-same-1", issuerA, sameSub},
		{"fam-b-same", "rt-b-same-1", issuerB, sameSub},
		{"fam-a-other", "rt-a-other-1", issuerA, "other-subject-99"},
	} {
		if cErr := store.createOAuthRefreshToken(ctx, seed.fam, seed.tok, refreshTokenRecord{
			ClientID:       clientID,
			Subject:        seed.sub,
			UpstreamIssuer: seed.iss,
			Scopes:         []string{scopeRead, scopeWrite},
			ExpiresAt:      now.Add(24 * time.Hour),
		}, now); cErr != nil {
			t.Fatalf("create %s: %v", seed.fam, cErr)
		}
	}

	// Rotate (issuerA, sameSub) once so its family has BOTH a spent row AND an active row.
	rotRec := postRefreshGrant(srv, clientID, "", "rt-a-same-1")
	if rotRec.Code != http.StatusOK {
		t.Fatalf("pre-revoke rotate status = %d (%s)", rotRec.Code, rotRec.Body.String())
	}

	var rotBody struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotBody); err != nil {
		t.Fatalf("decode pre-revoke rotate: %v", err)
	}

	// Revoke ONLY (issuerA, sameSub).
	directTokenA := signCustomEdDSAToken(t, privA, "k-a", "at+jwt", map[string]any{
		"iss":   issuerA,
		"sub":   sameSub,
		"aud":   DefaultResourceURL,
		"scope": "workit:read workit:write",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	})

	delRec := deleteOAuthSessionsReq(srv, directTokenA)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oauth/sessions status = %d (%s), want 204", delRec.Code, delRec.Body.String())
	}

	// Verify BOTH spent rt-a-same-1 and active rotated token were wiped from SQLite.
	var remainingForFamA int
	if scanErr := store.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE family_id = ?`,
		"fam-a-same",
	).Scan(&remainingForFamA); scanErr != nil {
		t.Fatalf("count fam-a-same tokens: %v", scanErr)
	}

	if remainingForFamA != 0 {
		t.Fatalf("expected 0 remaining refresh token rows (including spent) for fam-a-same, got %d", remainingForFamA)
	}

	if rec := postRefreshGrant(srv, clientID, "", rotBody.RefreshToken); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("revoked tenant rotated refresh token = %d (%s), want 400 invalid_grant", rec.Code, rec.Body.String())
	}

	// (issuerB, sameSub) MUST still rotate cleanly!
	if rec := postRefreshGrant(srv, clientID, "", "rt-b-same-1"); rec.Code != http.StatusOK {
		t.Fatalf("same sub under different issuer MUST survive: got %d (%s)", rec.Code, rec.Body.String())
	}

	// (issuerA, otherSub) MUST still rotate cleanly!
	if rec := postRefreshGrant(srv, clientID, "", "rt-a-other-1"); rec.Code != http.StatusOK {
		t.Fatalf("other sub under same issuer MUST survive: got %d (%s)", rec.Code, rec.Body.String())
	}

	// Provider connection for (issuerA, sameSub) MUST remain untouched!
	cred, credErr := store.Get(ctx, TenantKey{Issuer: issuerA, Subject: sameSub}, ProviderGoogle, "alice@example.test")
	if credErr != nil || cred.RefreshToken != "google-rt-must-survive" {
		t.Fatalf("provider credential affected by session revoke: cred=%+v err=%v", cred, credErr)
	}
}

// Invariant 4: Broker-issued MCP token rejected with 403 on BOTH POST /connections/google/token
// AND DELETE /oauth/sessions (with error="direct_token_required"), and emits sid=familyID on
// both initial and rotated broker access JWTs.
func TestSecurityMutation04_BrokerTokenRejectedOnConnectionsTokenAndDeleteSessions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv04.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	upstreamSrv, setAuthQuery := newTestUpstreamIDP(t, "broker-target-user")

	var googleTokenCalls atomic.Int32

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		googleTokenCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer googleSrv.Close()

	srv, err := NewServer(Config{
		BaseURL:              DefaultResourceURL,
		ResourceURL:          DefaultResourceURL,
		UpstreamIssuer:       DefaultUpstreamIssuer,
		UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
		UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
		UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
		UpstreamClientID:     "workit-mcp",
		UpstreamClientSecret: "workit-mcp-secret",
		GoogleClientID:       "g-cid",
		GoogleClientSecret:   "g-csec",
		GoogleTokenURL:       googleSrv.URL + "/token",
		MasterKey:            masterKey,
		TokenStore:           store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	if putErr := store.Put(ctx, StoredCredential{
		Tenant:       TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "broker-target-user"},
		Provider:     ProviderGoogle,
		Account:      "user@example.test",
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: "google-rt-fixture",
	}); putErr != nil {
		t.Fatalf("Put: %v", putErr)
	}

	clientID, clientSecret := registerTestDCRClient(t, srv, []string{"https://client.example/cb"}, "client_secret_post")
	initialAccess, rt1 := issueBrokerTokensViaCodeFlow(
		t, srv, setAuthQuery, clientID, clientSecret, "https://client.example/cb", "workit:read workit:write",
	)

	// Verify initial broker access JWT carries sid == persisted family_id.
	initialClaims, err := srv.validator.ValidateBearer(ctx, initialAccess)
	if err != nil {
		t.Fatalf("ValidateBearer initial broker token: %v", err)
	}

	var storedFamilyID string
	if scanErr := store.DB().QueryRowContext(
		ctx,
		`SELECT family_id FROM mcp_oauth_refresh_tokens WHERE token_hash = ?`,
		sha256Hex(rt1),
	).Scan(&storedFamilyID); scanErr != nil {
		t.Fatalf("scan family_id: %v", scanErr)
	}

	if initialClaims.SessionID == "" || initialClaims.SessionID != storedFamilyID {
		t.Fatalf("initial broker JWT sid = %q, want family_id %q", initialClaims.SessionID, storedFamilyID)
	}

	// Verify rotated broker access JWT also carries the exact same sid == family_id.
	rotRec := postRefreshGrant(srv, clientID, clientSecret, rt1)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate status = %d (%s)", rotRec.Code, rotRec.Body.String())
	}

	var rotResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if unmarshalErr := json.Unmarshal(rotRec.Body.Bytes(), &rotResp); unmarshalErr != nil {
		t.Fatalf("decode rotate: %v", unmarshalErr)
	}

	rotatedClaims, err := srv.validator.ValidateBearer(ctx, rotResp.AccessToken)
	if err != nil {
		t.Fatalf("ValidateBearer rotated broker token: %v", err)
	}

	if rotatedClaims.SessionID != storedFamilyID {
		t.Fatalf("rotated broker JWT sid = %q, want family_id %q", rotatedClaims.SessionID, storedFamilyID)
	}

	// (a) Broker token MUST be rejected with 403 on POST /connections/google/token.
	connReq := httptest.NewRequest(http.MethodPost, "/connections/google/token", nil)
	connReq.Header.Set("Authorization", "Bearer "+rotResp.AccessToken)
	connRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(connRec, connReq)

	if connRec.Code != http.StatusForbidden {
		t.Fatalf("POST /connections/google/token with broker token = %d (%s), want 403", connRec.Code, connRec.Body.String())
	}

	if googleTokenCalls.Load() != 0 {
		t.Fatalf("broker token triggered %d upstream Google token calls, want 0", googleTokenCalls.Load())
	}

	// (b) Broker token MUST be rejected with 403 direct_token_required on DELETE /oauth/sessions.
	delRec := deleteOAuthSessionsReq(srv, rotResp.AccessToken)
	if delRec.Code != http.StatusForbidden {
		t.Fatalf("DELETE /oauth/sessions with broker token = %d (%s), want 403", delRec.Code, delRec.Body.String())
	}

	var errBody struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("decode DELETE error: %v", err)
	}

	if errBody.Error != "direct_token_required" {
		t.Fatalf("DELETE /oauth/sessions broker error = %q, want direct_token_required", errBody.Error)
	}

	// Rejected revoke MUST NOT have deleted the tenant's refresh session.
	if verifyRec := postRefreshGrant(srv, clientID, clientSecret, rotResp.RefreshToken); verifyRec.Code != http.StatusOK {
		t.Fatalf("refresh token should still be active after rejected broker revoke: %d (%s)", verifyRec.Code, verifyRec.Body.String())
	}
}

// Invariant 5: Direct read-only token (workit:read without workit:write) rejected with
// 403 insufficient_scope on DELETE /oauth/sessions; direct write token works even in ReadOnly mode.
func TestSecurityMutation05_ReadOnlyDirectTokenRejectedOnDeleteSessions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv05.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Note ReadOnly: true — DELETE /oauth/sessions MUST still succeed for direct workit:write tokens!
	srv, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      masterKey,
		TokenStore:     store,
		ReadOnly:       true,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	clientID, _ := registerTestDCRClient(t, srv, []string{"https://client.example/cb"}, authMethodNone)
	now := time.Now().UTC()

	if err := store.createOAuthRefreshToken(ctx, "fam-ro", "rt-ro-1", refreshTokenRecord{
		ClientID:       clientID,
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(time.Hour),
	}, now); err != nil {
		t.Fatalf("createOAuthRefreshToken: %v", err)
	}

	readOnlyToken := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, scopeRead)
	rec := deleteOAuthSessionsReq(srv, readOnlyToken)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE /oauth/sessions with workit:read = %d (%s), want 403", rec.Code, rec.Body.String())
	}

	wwwAuth := rec.Header().Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, `error="insufficient_scope"`) || !strings.Contains(wwwAuth, `scope="workit:write"`) {
		t.Fatalf("unexpected WWW-Authenticate header: %q", wwwAuth)
	}

	var errBody struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}

	if errBody.Error != "insufficient_scope" {
		t.Fatalf("error = %q, want insufficient_scope", errBody.Error)
	}

	// Direct workit:write token succeeds even with Server.ReadOnly == true.
	writeToken := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	okRec := deleteOAuthSessionsReq(srv, writeToken)

	if okRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oauth/sessions in ReadOnly server mode with workit:write = %d (%s), want 204", okRec.Code, okRec.Body.String())
	}

	if postRec := postRefreshGrant(srv, clientID, "", "rt-ro-1"); postRec.Code != http.StatusBadRequest {
		t.Fatalf("revoked refresh token still accepted: %d (%s)", postRec.Code, postRec.Body.String())
	}
}

// Invariant 6: Non-at+jwt (id_token / typ: JWT / RS256 workload wif-* token) rejected with 401
// on /mcp, /connections, and /oauth/sessions.
func TestSecurityMutation06_NonAtJWTAndRS256WorkloadTokensRejectedAcrossEndpoints(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	memStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      testMasterKey(t),
		TokenStore:     memStore,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	now := time.Now().UTC()
	baseClaims := map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "alice",
		"aud":   DefaultResourceURL,
		"scope": "workit:read workit:write",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	}

	rs256WorkloadClaims := map[string]any{
		"iss":   DefaultUpstreamIssuer,
		"sub":   "wif-workload-ci-runner",
		"aud":   DefaultResourceURL,
		"scope": "workit:read workit:write",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	}

	badTokens := []struct {
		name  string
		token string
	}{
		{name: "id_token_typ_JWT", token: signCustomEdDSAToken(t, priv, "k1", "JWT", baseClaims)},
		{name: "missing_typ", token: signCustomEdDSAToken(t, priv, "k1", "", baseClaims)},
		{name: "rs256_wif_workload", token: signRS256Token(t, "at+jwt", rs256WorkloadClaims)},
	}

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{method: http.MethodPost, path: "/mcp", body: `{"jsonrpc":"2.0","id":1,"method":"initialize"}`},
		{method: http.MethodGet, path: "/connections"},
		{method: http.MethodDelete, path: "/oauth/sessions"},
	}

	for _, tok := range badTokens {
		for _, ep := range endpoints {
			req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
			req.Header.Set("Authorization", "Bearer "+tok.token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s on %s %s: status = %d (%s), want 401", tok.name, ep.method, ep.path, rec.Code, rec.Body.String())
			}

			if ep.path == "/oauth/sessions" && !strings.Contains(rec.Header().Get("WWW-Authenticate"), `scope="workit:write"`) {
				t.Fatalf("%s on DELETE /oauth/sessions: missing workit:write in WWW-Authenticate: %q", tok.name, rec.Header().Get("WWW-Authenticate"))
			}
		}
	}
}

// Invariant 7: Loopback cross-host (localhost vs 127.0.0.1 vs [::1]), path-prefix (/callback/evil),
// and HTTPS dynamic-port bypass attempts rejected with 400 invalid_redirect_uri.
func TestSecurityMutation07_LoopbackCrossHostPathPrefixAndHTTPSPortBypassRejected(t *testing.T) {
	t.Parallel()

	memStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:     DefaultResourceURL,
		ResourceURL: DefaultResourceURL,
		MasterKey:   testMasterKey(t),
		TokenStore:  memStore,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	clientID, _ := registerTestDCRClient(t, srv, []string{
		"http://127.0.0.1:8080/callback",
		"https://client.example/callback",
	}, authMethodNone)

	_, challenge, err := newPKCEPair()
	if err != nil {
		t.Fatalf("newPKCEPair: %v", err)
	}

	attacks := []struct {
		name string
		uri  string
	}{
		{name: "loopback_cross_host_localhost", uri: "http://localhost:8080/callback"},
		{name: "loopback_cross_host_ipv6", uri: "http://[::1]:8080/callback"},
		{name: "loopback_path_prefix_bypass", uri: "http://127.0.0.1:8080/callback/evil"},
		{name: "https_dynamic_port_bypass", uri: "https://client.example:9443/callback"},
	}

	for _, tc := range attacks {
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {tc.uri},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"state":                 {"s1"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_redirect_uri") {
			t.Fatalf("%s (%s): status = %d (%s), want 400 invalid_redirect_uri", tc.name, tc.uri, rec.Code, rec.Body.String())
		}
	}
}

// Invariant 8: Token-endpoint RFC 6749 §4.1.3 redirect port mismatch rejected with invalid_grant.
func TestSecurityMutation08_TokenEndpointRFC6749RedirectPortMismatchRejected(t *testing.T) {
	t.Parallel()

	memStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	upstreamSrv, setAuthQuery := newTestUpstreamIDP(t, "port-mismatch-user")

	srv, err := NewServer(Config{
		BaseURL:              DefaultResourceURL,
		ResourceURL:          DefaultResourceURL,
		UpstreamIssuer:       DefaultUpstreamIssuer,
		UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
		UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
		UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
		UpstreamClientID:     "workit-mcp",
		UpstreamClientSecret: "workit-mcp-secret",
		MasterKey:            testMasterKey(t),
		TokenStore:           memStore,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	clientID, _ := registerTestDCRClient(t, srv, []string{"http://127.0.0.1/callback"}, authMethodNone)

	verifier, challenge, err := newPKCEPair()
	if err != nil {
		t.Fatalf("newPKCEPair: %v", err)
	}

	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:41234/callback"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s-port"},
		"scope":                 {scopeRead},
	}
	upQuery := approveTestConsent(t, srv, authQuery)
	setAuthQuery(upQuery)

	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-port&state="+url.QueryEscape(upQuery.Get("state"))+
			"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback status = %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	loc, _ := url.Parse(cbRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:49999/callback"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tokRec, tokReq)

	if tokRec.Code != http.StatusBadRequest || !strings.Contains(tokRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("redirect port mismatch: status = %d (%s), want 400 invalid_grant", tokRec.Code, tokRec.Body.String())
	}
}

// Invariant 9: Auth code replay across restart rejected with invalid_grant (one-attempt consumption).
func TestSecurityMutation09_AuthCodeReplayAcrossRestartRejected(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "inv09.db")
	masterKey := testMasterKey(t)
	upstreamSrv, setAuthQuery := newTestUpstreamIDP(t, "code-replay-user")

	boot := func() (*Server, *SQLiteTokenStore) {
		st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		s, err := NewServer(Config{
			BaseURL:              DefaultResourceURL,
			ResourceURL:          DefaultResourceURL,
			UpstreamIssuer:       DefaultUpstreamIssuer,
			UpstreamAuthURL:      upstreamSrv.URL + "/oauth2/authorize",
			UpstreamTokenURL:     upstreamSrv.URL + "/oauth2/token",
			UpstreamJWKSURL:      upstreamSrv.URL + "/jwks",
			UpstreamClientID:     "workit-mcp",
			UpstreamClientSecret: "workit-mcp-secret",
			MasterKey:            masterKey,
			TokenStore:           st,
		})
		if err != nil {
			_ = st.Close()

			t.Fatalf("NewServer: %v", err)
		}

		return s, st
	}

	srv1, store1 := boot()
	clientID, _ := registerTestDCRClient(t, srv1, []string{"http://127.0.0.1/callback"}, authMethodNone)
	verifier, challenge, _ := newPKCEPair()

	upQuery := approveTestConsent(t, srv1, url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:41001/callback"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"replay-s"},
		"scope":                 {scopeRead},
	})
	setAuthQuery(upQuery)

	cbRec := httptest.NewRecorder()
	srv1.Handler().ServeHTTP(cbRec, httptest.NewRequest(
		http.MethodGet,
		"/oauth/callback?code=up-replay&state="+url.QueryEscape(upQuery.Get("state"))+
			"&iss="+url.QueryEscape(DefaultUpstreamIssuer),
		nil,
	))

	loc, _ := url.Parse(cbRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41001/callback"},
		"code_verifier": {verifier},
	}
	req1 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec1 := httptest.NewRecorder()
	srv1.Handler().ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusOK {
		t.Fatalf("first exchange = %d (%s), want 200", rec1.Code, rec1.Body.String())
	}

	_ = store1.Close()

	// Restart server on same SQLite file and attempt replay.
	srv2, store2 := boot()

	defer func() { _ = store2.Close() }()

	req2 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec2 := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusBadRequest || !strings.Contains(rec2.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("code replay across restart = %d (%s), want 400 invalid_grant", rec2.Code, rec2.Body.String())
	}
}

// Invariant 10: Rotated refresh token reuse across restart revokes entire family cleanly.
func TestSecurityMutation10_RotatedRefreshTokenReuseAcrossRestartRevokesFamily(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "inv10.db")
	masterKey := testMasterKey(t)

	boot := func() (*Server, *SQLiteTokenStore) {
		st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		s, err := NewServer(Config{
			BaseURL:        DefaultResourceURL,
			ResourceURL:    DefaultResourceURL,
			UpstreamIssuer: DefaultUpstreamIssuer,
			MasterKey:      masterKey,
			TokenStore:     st,
		})
		if err != nil {
			_ = st.Close()

			t.Fatalf("NewServer: %v", err)
		}

		return s, st
	}

	srv1, store1 := boot()
	clientID, _ := registerTestDCRClient(t, srv1, []string{"https://client.example/cb"}, authMethodNone)
	now := time.Now().UTC()

	if err := store1.createOAuthRefreshToken(ctx, "fam-target", "rt-1", refreshTokenRecord{
		ClientID:       clientID,
		Subject:        "victim",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("create fam-target: %v", err)
	}

	if err := store1.createOAuthRefreshToken(ctx, "fam-bystander", "rt-bystander", refreshTokenRecord{
		ClientID:       clientID,
		Subject:        "bystander",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("create fam-bystander: %v", err)
	}

	// Rotate rt-1 -> rt-2 before restart.
	rotRec := postRefreshGrant(srv1, clientID, "", "rt-1")
	if rotRec.Code != http.StatusOK {
		t.Fatalf("initial rotate = %d (%s)", rotRec.Code, rotRec.Body.String())
	}

	var rotBody struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotBody); err != nil {
		t.Fatalf("decode rotate: %v", err)
	}

	_ = store1.Close()

	// Restart onto Server 2 and replay spent rt-1 -> MUST revoke entire family!
	srv2, store2 := boot()

	defer func() { _ = store2.Close() }()

	if reuseRec := postRefreshGrant(srv2, clientID, "", "rt-1"); reuseRec.Code != http.StatusBadRequest ||
		!strings.Contains(reuseRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("spent rt-1 replay = %d (%s), want 400 invalid_grant", reuseRec.Code, reuseRec.Body.String())
	}

	// Successor rt-2 MUST also be rejected now that family is revoked.
	if succRec := postRefreshGrant(srv2, clientID, "", rotBody.RefreshToken); succRec.Code != http.StatusBadRequest ||
		!strings.Contains(succRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("successor rt-2 after family revocation = %d (%s), want 400 invalid_grant", succRec.Code, succRec.Body.String())
	}

	// Unrelated bystander family MUST remain unaffected.
	if okRec := postRefreshGrant(srv2, clientID, "", "rt-bystander"); okRec.Code != http.StatusOK {
		t.Fatalf("bystander family affected by victim reuse: %d (%s)", okRec.Code, okRec.Body.String())
	}
}

// Invariant 11: DELETE /oauth/sessions concurrency against RotateRefreshToken under -race:
// either rotation commits before delete and is wiped, or rotation runs after delete and fails
// invalid_grant — NO surviving successor token ever escapes!
func TestSecurityMutation11_DeleteOAuthSessionsConcurrencyAgainstRotateRefreshToken(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"sqlite", "memory"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			masterKey := testMasterKey(t)

			var store ProviderTokenStore

			if backend == "sqlite" {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv11.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}

				defer func() { _ = st.Close() }()

				store = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				store = st
			}

			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			srv, err := NewServer(Config{
				BaseURL:        DefaultResourceURL,
				ResourceURL:    DefaultResourceURL,
				UpstreamIssuer: DefaultUpstreamIssuer,
				MasterKey:      masterKey,
				TokenStore:     store,
				UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
					StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
				}),
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			clientID, _ := registerTestDCRClient(t, srv, []string{"https://client.example/cb"}, authMethodNone)
			directWriteToken := mintTestDirectToken(t, priv, "race-user", DefaultResourceURL, "workit:read workit:write")

			const iterations = 25

			for i := range iterations {
				now := time.Now().UTC()
				famID, _ := randomURLToken(12)
				rt1, _ := randomURLToken(24)

				if cErr := srv.oauthAS.stateStore.createOAuthRefreshToken(ctx, famID, rt1, refreshTokenRecord{
					ClientID:       clientID,
					Subject:        "race-user",
					UpstreamIssuer: DefaultUpstreamIssuer,
					Scopes:         []string{scopeRead, scopeWrite},
					ExpiresAt:      now.Add(time.Hour),
				}, now); cErr != nil {
					t.Fatalf("iter %d createOAuthRefreshToken: %v", i, cErr)
				}

				start := make(chan struct{})

				var (
					wg        sync.WaitGroup
					delRec    *httptest.ResponseRecorder
					rotateRec *httptest.ResponseRecorder
				)

				wg.Add(2)

				go func() {
					defer wg.Done()

					<-start
					delRec = deleteOAuthSessionsReq(srv, directWriteToken)
				}()

				go func() {
					defer wg.Done()

					<-start
					rotateRec = postRefreshGrant(srv, clientID, "", rt1)
				}()

				close(start)
				wg.Wait()

				if delRec.Code != http.StatusNoContent {
					t.Fatalf("iter %d DELETE /oauth/sessions = %d (%s), want 204", i, delRec.Code, delRec.Body.String())
				}

				switch rotateRec.Code {
				case http.StatusOK:
					// Rotation committed BEFORE delete: successor rt2 MUST already be wiped!
					var rotBody struct {
						RefreshToken string `json:"refresh_token"`
					}
					if err := json.Unmarshal(rotateRec.Body.Bytes(), &rotBody); err != nil {
						t.Fatalf("iter %d decode rotate: %v", i, err)
					}

					afterRec := postRefreshGrant(srv, clientID, "", rotBody.RefreshToken)
					if afterRec.Code != http.StatusBadRequest || !strings.Contains(afterRec.Body.String(), errCodeInvalidGrant) {
						t.Fatalf("iter %d escaped successor token! status = %d (%s)", i, afterRec.Code, afterRec.Body.String())
					}
				case http.StatusBadRequest:
					// Delete committed BEFORE rotation: rotation MUST fail invalid_grant, and rt1 stays dead.
					if !strings.Contains(rotateRec.Body.String(), errCodeInvalidGrant) {
						t.Fatalf("iter %d expected invalid_grant on post-delete rotation, got %s", i, rotateRec.Body.String())
					}
				default:
					t.Fatalf("iter %d unexpected rotate status = %d (%s)", i, rotateRec.Code, rotateRec.Body.String())
				}

				// Original rt1 MUST also be dead in all outcomes.
				if replayRec := postRefreshGrant(srv, clientID, "", rt1); replayRec.Code != http.StatusBadRequest {
					t.Fatalf("iter %d original rt1 survived: %d (%s)", i, replayRec.Code, replayRec.Body.String())
				}
			}
		})
	}
}

// Invariant 12: DELETE /oauth/sessions fails closed (503) on storage error (never returns 204).
func TestSecurityMutation12_DeleteOAuthSessionsFailsClosed503OnStorageError(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	memStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      testMasterKey(t),
		TokenStore:     memStore,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	srv.oauthAS.stateStore = &failingRevokeOAuthStateStore{
		oauthStateStore: srv.oauthAS.stateStore,
		revokeErr:       errSimulatedSQLiteIO,
	}

	writeToken := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	rec := deleteOAuthSessionsReq(srv, writeToken)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("DELETE /oauth/sessions on store failure = %d (%s), want 503", rec.Code, rec.Body.String())
	}

	var errBody struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("decode 503 error: %v", err)
	}

	if errBody.Error != "temporarily_unavailable" {
		t.Fatalf("error = %q, want temporarily_unavailable", errBody.Error)
	}
}

func seedLegacySQLiteDBWithoutOwnerDigest(t *testing.T, dbPath string) *sql.DB {
	t.Helper()

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite db: %v", err)
	}

	const legacySchema = `
	CREATE TABLE mcp_provider_tokens (
		issuer TEXT NOT NULL,
		subject TEXT NOT NULL,
		provider TEXT NOT NULL,
		account TEXT NOT NULL,
		scopes_json TEXT NOT NULL,
		refresh_token_ct BLOB NOT NULL,
		updated_at TEXT NOT NULL,
		PRIMARY KEY (issuer, subject, provider, account)
	);
	CREATE TABLE mcp_oauth_clients (
		client_id TEXT PRIMARY KEY,
		ciphertext BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL
	);
	CREATE TABLE mcp_oauth_auth_codes (
		code_hash TEXT PRIMARY KEY,
		ciphertext BLOB NOT NULL,
		expires_at INTEGER NOT NULL,
		used INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE mcp_oauth_refresh_families (
		family_id TEXT PRIMARY KEY,
		revoked INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE mcp_oauth_refresh_tokens (
		token_hash TEXT PRIMARY KEY,
		family_id TEXT NOT NULL,
		ciphertext BLOB NOT NULL,
		expires_at INTEGER NOT NULL,
		used INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE mcp_oauth_used_nonces (
		nonce_hash TEXT PRIMARY KEY,
		expires_at INTEGER NOT NULL
	);`

	if _, err := db.ExecContext(context.Background(), legacySchema); err != nil {
		_ = db.Close()

		t.Fatalf("create legacy schema: %v", err)
	}

	return db
}

func insertLegacyRefreshRow(
	t *testing.T,
	db *sql.DB,
	refreshKey []byte,
	familyID string,
	rawToken string,
	rec refreshTokenRecord,
	used int,
) {
	t.Helper()

	rec.FamilyID = familyID
	rec.Token = ""

	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal legacy refresh record: %v", err)
	}

	tokenHash := sha256Hex(rawToken)

	ct, err := encryptWithAAD(refreshKey, oauthRefreshTokenAAD(tokenHash, familyID), raw)
	if err != nil {
		t.Fatalf("encrypt legacy refresh record: %v", err)
	}

	if _, err := db.ExecContext(
		context.Background(),
		`INSERT INTO mcp_oauth_refresh_tokens (token_hash, family_id, ciphertext, expires_at, used) VALUES (?, ?, ?, ?, ?)`,
		tokenHash,
		familyID,
		ct,
		rec.ExpiresAt.UTC().UnixNano(),
		used,
	); err != nil {
		t.Fatalf("insert legacy refresh token: %v", err)
	}
}

// Invariant 13: Pre-existing SQLite DB without owner_digest column migrates cleanly,
// backfills legacy families, handles orphaned empty families, and revokes legacy families
// on DELETE /oauth/sessions (never skips legacy families!).
func TestSecurityMutation13_LegacySQLiteSchemaMigratesBackfillsAndRevokesFamilies(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy_v11.db")
	masterKey := testMasterKey(t)

	refreshKey, err := deriveSubkey(masterKey, "workit-mcp:oauth-refresh-tokens")
	if err != nil {
		t.Fatalf("deriveSubkey refresh: %v", err)
	}

	clientsKey, err := deriveSubkey(masterKey, "workit-mcp:oauth-clients")
	if err != nil {
		t.Fatalf("deriveSubkey clients: %v", err)
	}

	now := time.Now().UTC()
	legacyDB := seedLegacySQLiteDBWithoutOwnerDigest(t, dbPath)

	// Seed a registered client in the legacy DB.
	legacyClient := registeredClient{
		ClientID:                "mcp_legacy_client",
		RedirectURIs:            []string{"https://client.example/cb"},
		TokenEndpointAuthMethod: authMethodNone,
		Scopes:                  []string{scopeRead, scopeWrite},
		IssuedAt:                now.Unix(),
	}
	clientRaw, _ := json.Marshal(legacyClient)
	clientCT, _ := encryptWithAAD(clientsKey, oauthClientAAD(legacyClient.ClientID), clientRaw)

	if _, execErr := legacyDB.ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_clients (client_id, ciphertext, created_at, last_used_at) VALUES (?, ?, ?, ?)`,
		legacyClient.ClientID, clientCT, now.UnixNano(), now.UnixNano(),
	); execErr != nil {
		t.Fatalf("insert legacy client: %v", execErr)
	}

	// Seed 3 legacy families:
	// 1. fam-legacy-alice (1 spent token + 1 active token)
	// 2. fam-legacy-bob (1 active token)
	// 3. fam-legacy-orphan (0 token rows — MUST NOT crash startup)
	for _, famID := range []string{"fam-legacy-alice", "fam-legacy-bob", "fam-legacy-orphan"} {
		if _, execErr := legacyDB.ExecContext(
			ctx,
			`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at) VALUES (?, 0, ?)`,
			famID, now.UnixNano(),
		); execErr != nil {
			t.Fatalf("insert legacy family %s: %v", famID, execErr)
		}
	}

	insertLegacyRefreshRow(t, legacyDB, refreshKey, "fam-legacy-alice", "rt-legacy-alice-spent", refreshTokenRecord{
		ClientID:       legacyClient.ClientID,
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
		Used:           true,
	}, 1)
	insertLegacyRefreshRow(t, legacyDB, refreshKey, "fam-legacy-alice", "rt-legacy-alice-active", refreshTokenRecord{
		ClientID:       legacyClient.ClientID,
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, 0)
	insertLegacyRefreshRow(t, legacyDB, refreshKey, "fam-legacy-bob", "rt-legacy-bob-active", refreshTokenRecord{
		ClientID:       legacyClient.ClientID,
		Subject:        "bob",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, 0)

	if closeErr := legacyDB.Close(); closeErr != nil {
		t.Fatalf("close legacyDB: %v", closeErr)
	}

	// Open with NewSQLiteTokenStore -> MUST migrate schema and backfill owner_digest atomically.
	migratedStore, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore migration failed: %v", err)
	}

	// Verify idempotency: close and re-open cleanly.
	if closeErr := migratedStore.Close(); closeErr != nil {
		t.Fatalf("close migratedStore: %v", closeErr)
	}

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("re-open migratedStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	var aliceDigest, bobDigest, orphanDigest string
	if scanErr := store.DB().QueryRowContext(
		ctx, `SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`, "fam-legacy-alice",
	).Scan(&aliceDigest); scanErr != nil {
		t.Fatalf("scan alice owner_digest: %v", scanErr)
	}

	if scanErr := store.DB().QueryRowContext(
		ctx, `SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`, "fam-legacy-bob",
	).Scan(&bobDigest); scanErr != nil {
		t.Fatalf("scan bob owner_digest: %v", scanErr)
	}

	if scanErr := store.DB().QueryRowContext(
		ctx, `SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`, "fam-legacy-orphan",
	).Scan(&orphanDigest); scanErr != nil {
		t.Fatalf("scan orphan owner_digest: %v", scanErr)
	}

	if aliceDigest == "" || bobDigest == "" || aliceDigest == bobDigest {
		t.Fatalf("unexpected backfilled owner_digests: alice=%q bob=%q", aliceDigest, bobDigest)
	}

	if orphanDigest != "" {
		t.Fatalf("expected orphaned empty family owner_digest to remain empty, got %q", orphanDigest)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      masterKey,
		TokenStore:     store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Revoke Alice's sessions via DELETE /oauth/sessions -> legacy family MUST be deleted!
	aliceWriteToken := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	if delRec := deleteOAuthSessionsReq(srv, aliceWriteToken); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oauth/sessions for migrated alice = %d (%s), want 204", delRec.Code, delRec.Body.String())
	}

	if aliceRot := postRefreshGrant(srv, legacyClient.ClientID, "", "rt-legacy-alice-active"); aliceRot.Code != http.StatusBadRequest ||
		!strings.Contains(aliceRot.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("migrated legacy alice token still active: %d (%s)", aliceRot.Code, aliceRot.Body.String())
	}

	var remainingAliceRows int
	if err := store.DB().QueryRowContext(
		ctx, `SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE family_id = ?`, "fam-legacy-alice",
	).Scan(&remainingAliceRows); err != nil {
		t.Fatalf("count alice legacy rows: %v", err)
	}

	if remainingAliceRows != 0 {
		t.Fatalf("expected 0 remaining rows for fam-legacy-alice (including spent), got %d", remainingAliceRows)
	}

	// Bob's legacy family MUST still rotate cleanly!
	if bobRot := postRefreshGrant(srv, legacyClient.ClientID, "", "rt-legacy-bob-active"); bobRot.Code != http.StatusOK {
		t.Fatalf("migrated legacy bob token broken: %d (%s)", bobRot.Code, bobRot.Body.String())
	}
}

// Invariant 14: Raw refresh token plaintext never appears in ciphertext or decrypted payload
// of mcp_oauth_refresh_tokens.
func TestSecurityMutation14_RawRefreshTokenPlaintextNeverAppearsInCiphertextOrDecryptedPayload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv14.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	now := time.Now().UTC()

	const (
		rawRT1 = "raw-secret-refresh-token-initial-999"
		rawRT2 = "raw-secret-refresh-token-rotated-888"
	)

	if createErr := store.createOAuthRefreshToken(ctx, "fam-plaintext-check", rawRT1, refreshTokenRecord{
		Token:          rawRT1, // Even if caller populated Token, store MUST strip it before encrypting!
		ClientID:       "client-1",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(time.Hour),
	}, now); createErr != nil {
		t.Fatalf("createOAuthRefreshToken: %v", createErr)
	}

	if _, status, rotErr := store.rotateOAuthRefreshToken(
		ctx, rawRT1, "client-1", rawRT2, now.Add(2*time.Hour), now.Add(time.Minute),
	); rotErr != nil || status != refreshRotateOK {
		t.Fatalf("rotateOAuthRefreshToken: status=%v err=%v", status, rotErr)
	}

	rows, err := store.DB().QueryContext(
		ctx,
		`SELECT token_hash, family_id, ciphertext FROM mcp_oauth_refresh_tokens`,
	)
	if err != nil {
		t.Fatalf("query refresh rows: %v", err)
	}

	defer func() { _ = rows.Close() }()

	rowCount := 0

	for rows.Next() {
		var (
			tokenHash string
			familyID  string
			ct        []byte
		)
		if scanErr := rows.Scan(&tokenHash, &familyID, &ct); scanErr != nil {
			t.Fatalf("scan row: %v", scanErr)
		}

		rowCount++

		if strings.Contains(string(ct), rawRT1) || strings.Contains(string(ct), rawRT2) {
			t.Fatalf("raw refresh token leaked into ciphertext for hash %s", tokenHash)
		}

		plain, decErr := decryptWithAAD(store.oauthRefreshKey, oauthRefreshTokenAAD(tokenHash, familyID), ct)
		if decErr != nil {
			t.Fatalf("decryptWithAAD: %v", decErr)
		}

		if strings.Contains(string(plain), rawRT1) || strings.Contains(string(plain), rawRT2) {
			t.Fatalf("raw refresh token leaked into decrypted JSON payload: %s", string(plain))
		}

		var decoded map[string]any
		if unmarshalErr := json.Unmarshal(plain, &decoded); unmarshalErr != nil {
			t.Fatalf("unmarshal decrypted payload: %v", unmarshalErr)
		}

		if _, hasTokenField := decoded["token"]; hasTokenField {
			t.Fatalf("decrypted refresh payload unexpectedly contains 'token' field: %s", string(plain))
		}
	}

	if err := rows.Err(); err != nil {
		t.Fatalf("iterate rows: %v", err)
	}

	if rowCount != 2 {
		t.Fatalf("expected 2 refresh token rows, got %d", rowCount)
	}
}

// Invariant 15: Inconsistent-owner family rows fail closed during backfill migration
// (never silently mis-attributes ownership or commits partial backfill).
func TestSecurityMutation15_InconsistentOwnerFamilyFailsClosedDuringBackfillMigration(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "inv15_corrupt.db")
	masterKey := testMasterKey(t)

	refreshKey, err := deriveSubkey(masterKey, "workit-mcp:oauth-refresh-tokens")
	if err != nil {
		t.Fatalf("deriveSubkey: %v", err)
	}

	now := time.Now().UTC()
	legacyDB := seedLegacySQLiteDBWithoutOwnerDigest(t, dbPath)

	for _, famID := range []string{"fam-good", "fam-split-owner"} {
		if _, execErr := legacyDB.ExecContext(
			ctx,
			`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at) VALUES (?, 0, ?)`,
			famID, now.UnixNano(),
		); execErr != nil {
			t.Fatalf("insert family %s: %v", famID, execErr)
		}
	}

	// Valid single-owner family that would be backfilled if transaction did not roll back atomically.
	insertLegacyRefreshRow(t, legacyDB, refreshKey, "fam-good", "rt-good", refreshTokenRecord{
		ClientID:       "c1",
		Subject:        "carol",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, 0)

	// Corrupted family containing tokens from TWO different tenants (alice & bob).
	insertLegacyRefreshRow(t, legacyDB, refreshKey, "fam-split-owner", "rt-split-1", refreshTokenRecord{
		ClientID:       "c1",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, 1)
	insertLegacyRefreshRow(t, legacyDB, refreshKey, "fam-split-owner", "rt-split-2", refreshTokenRecord{
		ClientID:       "c1",
		Subject:        "bob",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, 0)

	if closeErr := legacyDB.Close(); closeErr != nil {
		t.Fatalf("close legacyDB: %v", closeErr)
	}

	store, openErr := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if openErr == nil {
		_ = store.Close()

		t.Fatal("expected NewSQLiteTokenStore to fail closed on inconsistent-owner family, got nil error")
	}

	if !errors.Is(openErr, errInconsistentFamilyOwner) {
		t.Fatalf("expected errInconsistentFamilyOwner, got %v", openErr)
	}

	// Verify atomic rollback: fam-good must NOT have a partially committed owner_digest!
	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen checkDB: %v", err)
	}

	defer func() { _ = checkDB.Close() }()

	var goodDigest string
	if err := checkDB.QueryRowContext(
		ctx,
		`SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`,
		"fam-good",
	).Scan(&goodDigest); err != nil {
		t.Fatalf("scan fam-good owner_digest: %v", err)
	}

	if goodDigest != "" {
		t.Fatalf("expected atomic rollback leaving fam-good owner_digest empty, got %q", goodDigest)
	}
}

// Invariant 16: DELETE /oauth/sessions HTTP method, query-param, origin, no-store, and idempotency contract.
func TestSecurityMutation16_DeleteOAuthSessionsHTTPContract(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	memStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      testMasterKey(t),
		TokenStore:     memStore,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	writeToken := mintTestDirectToken(t, priv, "contract-user", DefaultResourceURL, "workit:read workit:write")

	// (a) Non-DELETE methods -> 405 with Allow: DELETE
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch} {
		req := httptest.NewRequest(method, "/oauth/sessions", nil)
		req.Header.Set("Authorization", "Bearer "+writeToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodDelete {
			t.Fatalf("%s /oauth/sessions: status=%d Allow=%q, want 405 Allow=DELETE", method, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// (b) Unexpected query parameters -> 400 invalid_request
	for _, target := range []string{"/oauth/sessions?subject=other", "/oauth/sessions?all=true", "/oauth/sessions?"} {
		req := httptest.NewRequest(http.MethodDelete, target, nil)
		req.Header.Set("Authorization", "Bearer "+writeToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), errCodeInvalidRequest) {
			t.Fatalf("DELETE %s: status=%d (%s), want 400 invalid_request", target, rec.Code, rec.Body.String())
		}
	}

	// (c) Disallowed browser Origin -> 403 Forbidden
	evilOriginReq := httptest.NewRequest(http.MethodDelete, "/oauth/sessions", nil)
	evilOriginReq.Header.Set("Origin", "https://evil.example")
	evilOriginReq.Header.Set("Authorization", "Bearer "+writeToken)
	evilOriginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(evilOriginRec, evilOriginReq)

	if evilOriginRec.Code != http.StatusForbidden {
		t.Fatalf("DELETE /oauth/sessions with evil Origin = %d, want 403", evilOriginRec.Code)
	}

	// (d) Missing bearer token -> 401 with WWW-Authenticate requiring workit:write
	unauthRec := deleteOAuthSessionsReq(srv, "")
	if unauthRec.Code != http.StatusUnauthorized ||
		!strings.Contains(unauthRec.Header().Get("WWW-Authenticate"), `scope="workit:write"`) {
		t.Fatalf("unauthenticated DELETE = %d WWW-Authenticate=%q, want 401 scope=workit:write",
			unauthRec.Code, unauthRec.Header().Get("WWW-Authenticate"))
	}

	// (e) Idempotent 204 No Content with empty body & no-store headers even with 0 active sessions and on repeat calls
	for i := range 2 {
		rec := deleteOAuthSessionsReq(srv, writeToken)
		if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Fatalf("call %d: status=%d body=%q, want 204 empty body", i+1, rec.Code, rec.Body.String())
		}

		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("call %d: missing no-store headers: %v", i+1, rec.Header())
		}
	}
}
