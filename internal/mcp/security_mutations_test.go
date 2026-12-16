package mcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantclient"
	"github.com/automagik-si/workit/internal/grantseal"
	"github.com/automagik-si/workit/internal/mcp/writepolicy"
)

var errSimulatedSQLiteIO = errors.New("simulated sqlite disk I/O error")

type failingRevokeOAuthStateStore struct {
	oauthStateStore
	revokeErr error
	liveErr   error
}

func (f *failingRevokeOAuthStateStore) RevokeTenantSessions(context.Context, TenantKey) error {
	return f.revokeErr
}

func (f *failingRevokeOAuthStateStore) liveOAuthFamily(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	now time.Time,
) (bool, error) {
	if f.liveErr != nil {
		return false, f.liveErr
	}

	return f.oauthStateStore.liveOAuthFamily(ctx, tenant, familyID, clientID, scopes, now)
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
	// First verify idx_mcp_oauth_one_current blocks inserting a second active (used=0) row for the same family.
	if _, dupErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_refresh_tokens (token_hash, family_id, ciphertext, expires_at, used) VALUES (?, ?, ?, ?, 0)`,
		sha256Hex("rt-same-family-graft"),
		"fam-alpha",
		alphaCT,
		t0.Add(time.Hour).UnixNano(),
	); dupErr == nil {
		t.Fatalf("expected idx_mcp_oauth_one_current to reject second used=0 row in fam-alpha")
	}

	// Mark original row spent, then graft alphaCT onto a different token_hash within the same family.
	if _, execErr := store.DB().ExecContext(
		ctx,
		`UPDATE mcp_oauth_refresh_tokens SET used = 1 WHERE token_hash = ?`,
		sha256Hex("rt-alpha"),
	); execErr != nil {
		t.Fatalf("mark original alpha row spent: %v", execErr)
	}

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

	famASame := mustCanonicalTestFamilyID(t, 301)
	famBSame := mustCanonicalTestFamilyID(t, 302)
	famAOther := mustCanonicalTestFamilyID(t, 303)

	// Create 3 refresh families:
	// 1. (issuerA, sameSub) -> MUST be revoked (including a spent token + active rotated token)
	// 2. (issuerB, sameSub) -> SAME sub under DIFFERENT issuer -> MUST survive!
	// 3. (issuerA, otherSub) -> DIFFERENT sub under SAME issuer -> MUST survive!
	for _, seed := range []struct {
		fam, tok, iss, sub string
	}{
		{famASame, "rt-a-same-1", issuerA, sameSub},
		{famBSame, "rt-b-same-1", issuerB, sameSub},
		{famAOther, "rt-a-other-1", issuerA, "other-subject-99"},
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
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotBody); err != nil {
		t.Fatalf("decode pre-revoke rotate: %v", err)
	}

	otherBrokerTok, err := srv.oauthAS.signAccessToken(clientID, "other-subject-99", issuerA, famAOther, []string{scopeRead, scopeWrite})
	if err != nil {
		t.Fatalf("sign other broker token: %v", err)
	}

	// Before revocation, rotated broker access JWT for (issuerA, sameSub) is accepted.
	if preRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", rotBody.AccessToken); preRec.Code != http.StatusOK {
		t.Fatalf("pre-revoke GET /connections with broker token = %d (%s), want 200", preRec.Code, preRec.Body.String())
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

	// Immediately after revoke, rotated broker access JWT for (issuerA, sameSub) MUST be 401.
	if postRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", rotBody.AccessToken); postRec.Code != http.StatusUnauthorized {
		t.Fatalf("post-revoke GET /connections with broker token = %d (%s), want 401", postRec.Code, postRec.Body.String())
	}

	// Unrelated tenant (issuerA, otherSub) broker access JWT MUST still succeed!
	if otherRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", otherBrokerTok); otherRec.Code != http.StatusOK {
		t.Fatalf("unrelated tenant broker token affected by revoke: %d (%s)", otherRec.Code, otherRec.Body.String())
	}

	// Verify BOTH spent rt-a-same-1 and active rotated token were wiped from SQLite.
	var remainingForFamA int
	if scanErr := store.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE family_id = ?`,
		famASame,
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

	if !isCanonicalBrokerSessionID(initialClaims.SessionID) || initialClaims.SessionID != storedFamilyID {
		t.Fatalf("initial broker JWT sid = %q, want canonical family_id %q", initialClaims.SessionID, storedFamilyID)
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

	famRO := mustCanonicalTestFamilyID(t, 501)
	if err := store.createOAuthRefreshToken(ctx, famRO, "rt-ro-1", refreshTokenRecord{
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

	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(context.Background(), filepath.Join(t.TempDir(), "inv08.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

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
		MasterKey:            masterKey,
		TokenStore:           store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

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

	famTarget := mustCanonicalTestFamilyID(t, 1001)
	famBystander := mustCanonicalTestFamilyID(t, 1002)

	if err := store1.createOAuthRefreshToken(ctx, famTarget, "rt-1", refreshTokenRecord{
		ClientID:       clientID,
		Subject:        "victim",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("create fam-target: %v", err)
	}

	if err := store1.createOAuthRefreshToken(ctx, famBystander, "rt-bystander", refreshTokenRecord{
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
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotBody); err != nil {
		t.Fatalf("decode rotate: %v", err)
	}

	bystanderAccess, err := srv1.oauthAS.signAccessToken(clientID, "bystander", DefaultUpstreamIssuer, famBystander, []string{scopeRead})
	if err != nil {
		t.Fatalf("sign bystander access: %v", err)
	}

	_ = store1.Close()

	// Restart onto Server 2. Before reuse, rotated access token is valid across restart.
	srv2, store2 := boot()

	defer func() { _ = store2.Close() }()

	if preRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", rotBody.AccessToken); preRec.Code != http.StatusOK {
		t.Fatalf("pre-reuse rotated access token across restart = %d (%s), want 200", preRec.Code, preRec.Body.String())
	}

	// Replay spent rt-1 -> MUST revoke entire family!
	if reuseRec := postRefreshGrant(srv2, clientID, "", "rt-1"); reuseRec.Code != http.StatusBadRequest ||
		!strings.Contains(reuseRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("spent rt-1 replay = %d (%s), want 400 invalid_grant", reuseRec.Code, reuseRec.Body.String())
	}

	// Rotated broker access JWT MUST be rejected immediately with 401 after reuse revocation.
	if postRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", rotBody.AccessToken); postRec.Code != http.StatusUnauthorized {
		t.Fatalf("post-reuse rotated access token = %d (%s), want 401", postRec.Code, postRec.Body.String())
	}

	// Successor rt-2 MUST also be rejected now that family is revoked.
	if succRec := postRefreshGrant(srv2, clientID, "", rotBody.RefreshToken); succRec.Code != http.StatusBadRequest ||
		!strings.Contains(succRec.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("successor rt-2 after family revocation = %d (%s), want 400 invalid_grant", succRec.Code, succRec.Body.String())
	}

	// Unrelated bystander access JWT & family MUST remain unaffected.
	if bystanderRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", bystanderAccess); bystanderRec.Code != http.StatusOK {
		t.Fatalf("bystander access JWT affected by victim reuse: %d (%s)", bystanderRec.Code, bystanderRec.Body.String())
	}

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
				famID, _ := randomURLToken(brokerSessionIDBytes)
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
					// Rotation committed BEFORE delete: successor rt2 and its broker access JWT MUST already be wiped!
					var rotBody struct {
						AccessToken  string `json:"access_token"`
						RefreshToken string `json:"refresh_token"`
					}
					if err := json.Unmarshal(rotateRec.Body.Bytes(), &rotBody); err != nil {
						t.Fatalf("iter %d decode rotate: %v", i, err)
					}

					afterRec := postRefreshGrant(srv, clientID, "", rotBody.RefreshToken)
					if afterRec.Code != http.StatusBadRequest || !strings.Contains(afterRec.Body.String(), errCodeInvalidGrant) {
						t.Fatalf("iter %d escaped successor token! status = %d (%s)", i, afterRec.Code, afterRec.Body.String())
					}

					if accRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", rotBody.AccessToken); accRec.Code != http.StatusUnauthorized {
						t.Fatalf("iter %d escaped rotated broker access JWT! status = %d (%s)", i, accRec.Code, accRec.Body.String())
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

	brokerTok := issueTestLiveBrokerToken(
		t,
		srv,
		"mcp-fail-client",
		TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"},
		[]string{scopeRead, scopeWrite},
	)

	srv.oauthAS.stateStore = &failingRevokeOAuthStateStore{
		oauthStateStore: srv.oauthAS.stateStore,
		revokeErr:       errSimulatedSQLiteIO,
		liveErr:         errSimulatedSQLiteIO,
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

	// Broker bearer admission MUST also fail closed with 503 temporarily_unavailable on storage error.
	connRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", brokerTok)
	if connRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /connections with broker token on store failure = %d (%s), want 503", connRec.Code, connRec.Body.String())
	}

	var connErrBody struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(connRec.Body.Bytes(), &connErrBody); err != nil {
		t.Fatalf("decode broker 503 error: %v", err)
	}

	if connErrBody.Error != "temporarily_unavailable" {
		t.Fatalf("broker store error = %q, want temporarily_unavailable", connErrBody.Error)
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

	famLegacyAlice := mustCanonicalTestFamilyID(t, 1301)
	famLegacyBob := mustCanonicalTestFamilyID(t, 1302)
	famLegacyOrphan := mustCanonicalTestFamilyID(t, 1303)

	// Seed 3 legacy families:
	// 1. famLegacyAlice (1 spent token + 1 active token)
	// 2. famLegacyBob (1 active token)
	// 3. famLegacyOrphan (0 token rows — MUST NOT crash startup)
	for _, famID := range []string{famLegacyAlice, famLegacyBob, famLegacyOrphan} {
		if _, execErr := legacyDB.ExecContext(
			ctx,
			`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at) VALUES (?, 0, ?)`,
			famID, now.UnixNano(),
		); execErr != nil {
			t.Fatalf("insert legacy family %s: %v", famID, execErr)
		}
	}

	insertLegacyRefreshRow(t, legacyDB, refreshKey, famLegacyAlice, "rt-legacy-alice-spent", refreshTokenRecord{
		ClientID:       legacyClient.ClientID,
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
		Used:           true,
	}, 1)
	insertLegacyRefreshRow(t, legacyDB, refreshKey, famLegacyAlice, "rt-legacy-alice-active", refreshTokenRecord{
		ClientID:       legacyClient.ClientID,
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, 0)
	insertLegacyRefreshRow(t, legacyDB, refreshKey, famLegacyBob, "rt-legacy-bob-active", refreshTokenRecord{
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
		ctx, `SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`, famLegacyAlice,
	).Scan(&aliceDigest); scanErr != nil {
		t.Fatalf("scan alice owner_digest: %v", scanErr)
	}

	if scanErr := store.DB().QueryRowContext(
		ctx, `SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`, famLegacyBob,
	).Scan(&bobDigest); scanErr != nil {
		t.Fatalf("scan bob owner_digest: %v", scanErr)
	}

	if scanErr := store.DB().QueryRowContext(
		ctx, `SELECT owner_digest FROM mcp_oauth_refresh_families WHERE family_id = ?`, famLegacyOrphan,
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

	// Migrated legacy Alice broker JWT works before revocation and fails immediately after.
	aliceBrokerTok, err := srv.oauthAS.signAccessToken(legacyClient.ClientID, "alice", DefaultUpstreamIssuer, famLegacyAlice, []string{scopeRead})
	if err != nil {
		t.Fatalf("sign legacy alice broker token: %v", err)
	}

	bobBrokerTok, err := srv.oauthAS.signAccessToken(legacyClient.ClientID, "bob", DefaultUpstreamIssuer, famLegacyBob, []string{scopeRead})
	if err != nil {
		t.Fatalf("sign legacy bob broker token: %v", err)
	}

	if preRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", aliceBrokerTok); preRec.Code != http.StatusOK {
		t.Fatalf("pre-revoke migrated alice broker token = %d (%s), want 200", preRec.Code, preRec.Body.String())
	}

	// Revoke Alice's sessions via DELETE /oauth/sessions -> legacy family MUST be deleted!
	aliceWriteToken := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	if delRec := deleteOAuthSessionsReq(srv, aliceWriteToken); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oauth/sessions for migrated alice = %d (%s), want 204", delRec.Code, delRec.Body.String())
	}

	if postRec := tokenBrokerRequest(srv, http.MethodGet, "/connections", aliceBrokerTok); postRec.Code != http.StatusUnauthorized {
		t.Fatalf("post-revoke migrated alice broker token = %d (%s), want 401", postRec.Code, postRec.Body.String())
	}

	if aliceRot := postRefreshGrant(srv, legacyClient.ClientID, "", "rt-legacy-alice-active"); aliceRot.Code != http.StatusBadRequest ||
		!strings.Contains(aliceRot.Body.String(), errCodeInvalidGrant) {
		t.Fatalf("migrated legacy alice token still active: %d (%s)", aliceRot.Code, aliceRot.Body.String())
	}

	var remainingAliceRows int
	if err := store.DB().QueryRowContext(
		ctx, `SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE family_id = ?`, famLegacyAlice,
	).Scan(&remainingAliceRows); err != nil {
		t.Fatalf("count alice legacy rows: %v", err)
	}

	if remainingAliceRows != 0 {
		t.Fatalf("expected 0 remaining rows for famLegacyAlice (including spent), got %d", remainingAliceRows)
	}

	// Bob's legacy broker JWT and family MUST still work cleanly!
	if bobAcc := tokenBrokerRequest(srv, http.MethodGet, "/connections", bobBrokerTok); bobAcc.Code != http.StatusOK {
		t.Fatalf("migrated legacy bob broker token broken: %d (%s)", bobAcc.Code, bobAcc.Body.String())
	}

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

	// (e) Valid broker token gets 403 direct_token_required on DELETE /oauth/sessions,
	// and once direct DELETE commits, the revoked broker token gets 401.
	brokerTok := issueTestLiveBrokerToken(
		t,
		srv,
		"contract-client",
		TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "contract-user"},
		[]string{scopeRead, scopeWrite},
	)
	if brokerDelRec := deleteOAuthSessionsReq(srv, brokerTok); brokerDelRec.Code != http.StatusForbidden ||
		!strings.Contains(brokerDelRec.Body.String(), "direct_token_required") {
		t.Fatalf("live broker DELETE /oauth/sessions = %d (%s), want 403 direct_token_required",
			brokerDelRec.Code, brokerDelRec.Body.String())
	}

	// (f) Idempotent 204 No Content with empty body & no-store headers even with 0 active sessions and on repeat calls
	for i := range 2 {
		rec := deleteOAuthSessionsReq(srv, writeToken)
		if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Fatalf("call %d: status=%d body=%q, want 204 empty body", i+1, rec.Code, rec.Body.String())
		}

		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("call %d: missing no-store headers: %v", i+1, rec.Header())
		}
	}

	if revokedBrokerRec := deleteOAuthSessionsReq(srv, brokerTok); revokedBrokerRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked broker DELETE /oauth/sessions = %d (%s), want 401",
			revokedBrokerRec.Code, revokedBrokerRec.Body.String())
	}
}

type countingOAuthStateStore struct {
	oauthStateStore
	liveCalls atomic.Int32
}

func (c *countingOAuthStateStore) liveOAuthFamily(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	now time.Time,
) (bool, error) {
	c.liveCalls.Add(1)
	return c.oauthStateStore.liveOAuthFamily(ctx, tenant, familyID, clientID, scopes, now)
}

func assertNoSIDLeak(t *testing.T, rec *httptest.ResponseRecorder, sid string) {
	t.Helper()

	if sid == "" {
		return
	}

	if strings.Contains(rec.Body.String(), sid) {
		t.Fatalf("response body leaked raw sid %q: %s", sid, rec.Body.String())
	}

	for hdrName, vals := range rec.Header() {
		for _, v := range vals {
			if strings.Contains(v, sid) {
				t.Fatalf("response header %s leaked raw sid %q: %q", hdrName, sid, v)
			}
		}
	}
}

// Invariant 17: Canonical sid shape (22-char strict raw base64url, no whitespace/padding/non-canonical bits,
// no duplicate keys), owner/client_id/scope-set binding, and direct JWT carrying its own sid remains independent.
func TestSecurityMutation17_CanonicalSIDShapeBindingAndDirectIndependence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv17.db"), masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	upPub, upPriv, err := ed25519.GenerateKey(rand.Reader)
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
			StaticKeys: map[string]ed25519.PublicKey{"up-k1": upPub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	now := time.Now().UTC()
	validSID := mustCanonicalTestFamilyID(t, 1701)

	if cErr := store.createOAuthRefreshToken(ctx, validSID, "rt-inv17-1", refreshTokenRecord{
		ClientID:       "mcp-client-17",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead, scopeWrite},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); cErr != nil {
		t.Fatalf("createOAuthRefreshToken: %v", cErr)
	}

	signBrokerRaw := func(claims map[string]any) string {
		return signCustomEdDSAToken(t, srv.oauthAS.signingKey, srv.oauthAS.keyID, "at+jwt", claims)
	}

	// Valid canonical sid with identical scope set in reversed order MUST succeed.
	reorderedScopeTok := signBrokerRaw(map[string]any{
		"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
		"aud": DefaultResourceURL, "scope": scopeWrite + " " + scopeRead,
		"client_id": "mcp-client-17", "sid": validSID,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	if rec := tokenBrokerRequest(srv, http.MethodGet, "/connections", reorderedScopeTok); rec.Code != http.StatusOK {
		t.Fatalf("valid canonical broker token (reordered scopes) = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	nonCanonicalBits := validSID[:21] + "B"
	if nonCanonicalBits == validSID {
		nonCanonicalBits = validSID[:21] + "C"
	}

	// Malformed sid / missing client_id / ambiguous scp / owner, client, scope mismatches MUST ALL be 401.
	badTokens := map[string]string{
		"missing_sid": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "mcp-client-17",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"leading_space_sid": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "mcp-client-17",
			"sid": " " + validSID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"trailing_space_sid": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "mcp-client-17",
			"sid": validSID + " ", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"wrong_len_sid": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "mcp-client-17",
			"sid": validSID[:21], "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"non_canonical_bits_sid": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "mcp-client-17",
			"sid": nonCanonicalBits, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"missing_client_id": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "sid": validSID,
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"ambiguous_scp": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "scp": []string{scopeRead},
			"client_id": "mcp-client-17", "sid": validSID,
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"owner_mismatch": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "mallory",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "mcp-client-17",
			"sid": validSID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"client_id_mismatch": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite, "client_id": "other-client",
			"sid": validSID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"scope_subset_mismatch": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead, "client_id": "mcp-client-17",
			"sid": validSID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"scope_superset_mismatch": signBrokerRaw(map[string]any{
			"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
			"aud": DefaultResourceURL, "scope": scopeRead + " " + scopeWrite + " workit:extra",
			"client_id": "mcp-client-17", "sid": validSID,
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}),
		"duplicate_sid_json": signRawJWT(
			t,
			srv.oauthAS.signingKey,
			`{"alg":"EdDSA","typ":"at+jwt","kid":"`+srv.oauthAS.keyID+`"}`,
			`{"iss":"`+DefaultResourceURL+`","upstream_iss":"`+DefaultUpstreamIssuer+`","sub":"alice",`+
				`"aud":"`+DefaultResourceURL+`","scope":"workit:read workit:write","client_id":"mcp-client-17",`+
				`"sid":"`+validSID+`","sid":"`+validSID+`","exp":`+jsonNumber(now.Add(5*time.Minute).Unix())+`}`,
		),
	}

	for name, tok := range badTokens {
		rec := tokenBrokerRequest(srv, http.MethodGet, "/connections", tok)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: GET /connections = %d (%s), want 401", name, rec.Code, rec.Body.String())
		}

		assertNoSIDLeak(t, rec, validSID)
	}

	// Direct JWT carrying its own non-canonical sid MUST remain independent before & after DELETE /oauth/sessions.
	directWithSID := signCustomEdDSAToken(t, upPriv, "up-k1", "at+jwt", map[string]any{
		"iss": DefaultUpstreamIssuer, "sub": "alice", "aud": DefaultResourceURL,
		"scope": scopeRead + " " + scopeWrite, "sid": "direct-idp-session-not-canonical",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})

	if rec := tokenBrokerRequest(srv, http.MethodGet, "/connections", directWithSID); rec.Code != http.StatusOK {
		t.Fatalf("direct token with own sid before revoke = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	if delRec := deleteOAuthSessionsReq(srv, directWithSID); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oauth/sessions with direct token carrying own sid = %d (%s), want 204", delRec.Code, delRec.Body.String())
	}

	if rec := tokenBrokerRequest(srv, http.MethodGet, "/connections", directWithSID); rec.Code != http.StatusOK {
		t.Fatalf("direct token with own sid after revoke = %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

// Invariant 18: Initial and rotated broker access JWTs work before DELETE /oauth/sessions and before
// refresh-token reuse, and are IMMEDIATELY rejected (401) across ALL MCP GET/POST/DELETE and
// authenticated connection routes after revocation, with ZERO provider API calls and unrelated
// tenants unaffected, on BOTH Memory and SQLite stores.
func TestSecurityMutation18_ImmediateBrokerRevocationAcrossRoutesAndBackends(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"sqlite", "memory"} {
		for _, mode := range []string{"delete_sessions", "refresh_reuse"} {
			t.Run(backend+"/"+mode, func(t *testing.T) {
				t.Parallel()

				ctx := context.Background()
				masterKey := testMasterKey(t)

				var store ProviderTokenStore

				if backend == "sqlite" {
					st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv18.db"), masterKey)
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

				upPub, upPriv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("GenerateKey: %v", err)
				}

				var providerCalls atomic.Int32

				googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					providerCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")

					if strings.HasSuffix(r.URL.Path, "/token") {
						_, _ = w.Write([]byte(`{"access_token":"fixture-goog-at","token_type":"Bearer","expires_in":3600}`))
						return
					}

					_, _ = w.Write([]byte(`{"messages":[]}`))
				}))
				defer googleSrv.Close()

				srv, err := NewServer(Config{
					BaseURL:            DefaultResourceURL,
					ResourceURL:        DefaultResourceURL,
					UpstreamIssuer:     DefaultUpstreamIssuer,
					GoogleClientID:     "g-cid",
					GoogleClientSecret: "g-csec",
					GoogleTokenURL:     googleSrv.URL + "/token",
					GoogleAPIEndpoint:  googleSrv.URL,
					MasterKey:          masterKey,
					TokenStore:         store,
					UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
						StaticKeys: map[string]ed25519.PublicKey{"test-k1": upPub},
					}),
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				defer func() { _ = srv.Close() }()

				aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
				bobTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "bob"}

				for _, cred := range []struct {
					tenant  TenantKey
					account string
				}{
					{aliceTenant, "alice@example.test"},
					{bobTenant, "bob@example.test"},
				} {
					if putErr := store.Put(ctx, StoredCredential{
						Tenant:       cred.tenant,
						Provider:     ProviderGoogle,
						Account:      cred.account,
						Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
						RefreshToken: "goog-rt-fixture",
					}); putErr != nil {
						t.Fatalf("Put %s: %v", cred.account, putErr)
					}
				}

				clientID, _ := registerTestDCRClient(t, srv, []string{"https://client.example/cb"}, authMethodNone)
				now := time.Now().UTC()

				aliceFam := mustCanonicalTestFamilyID(t, 1801)
				bobFam := mustCanonicalTestFamilyID(t, 1802)

				if cErr := srv.oauthAS.stateStore.createOAuthRefreshToken(ctx, aliceFam, "rt-alice-1", refreshTokenRecord{
					ClientID:       clientID,
					Subject:        aliceTenant.Subject,
					UpstreamIssuer: aliceTenant.Issuer,
					Scopes:         []string{scopeRead, scopeWrite},
					ExpiresAt:      now.Add(24 * time.Hour),
				}, now); cErr != nil {
					t.Fatalf("create alice family: %v", cErr)
				}

				if cErr := srv.oauthAS.stateStore.createOAuthRefreshToken(ctx, bobFam, "rt-bob-1", refreshTokenRecord{
					ClientID:       clientID,
					Subject:        bobTenant.Subject,
					UpstreamIssuer: bobTenant.Issuer,
					Scopes:         []string{scopeRead, scopeWrite},
					ExpiresAt:      now.Add(24 * time.Hour),
				}, now); cErr != nil {
					t.Fatalf("create bob family: %v", cErr)
				}

				access1, err := srv.oauthAS.signAccessToken(clientID, aliceTenant.Subject, aliceTenant.Issuer, aliceFam, []string{scopeRead, scopeWrite})
				if err != nil {
					t.Fatalf("sign access1: %v", err)
				}

				bobAccess, err := srv.oauthAS.signAccessToken(clientID, bobTenant.Subject, bobTenant.Issuer, bobFam, []string{scopeRead, scopeWrite})
				if err != nil {
					t.Fatalf("sign bobAccess: %v", err)
				}

				// Rotate rt-alice-1 -> rt-alice-2 to obtain rotated broker access JWT access2.
				rotRec := postRefreshGrant(srv, clientID, "", "rt-alice-1")
				if rotRec.Code != http.StatusOK {
					t.Fatalf("rotate alice = %d (%s)", rotRec.Code, rotRec.Body.String())
				}

				var rotResp struct {
					AccessToken  string `json:"access_token"`
					RefreshToken string `json:"refresh_token"`
				}
				if err := json.Unmarshal(rotRec.Body.Bytes(), &rotResp); err != nil {
					t.Fatalf("decode rotate: %v", err)
				}

				access2 := rotResp.AccessToken

				// Before revocation: BOTH initial access1 and rotated access2 MUST work!
				mcpSessionID := initializeTestSession(t, srv, access1)
				if rec := tokenBrokerRequest(srv, http.MethodGet, "/connections", access2); rec.Code != http.StatusOK {
					t.Fatalf("pre-revoke GET /connections with access2 = %d (%s), want 200", rec.Code, rec.Body.String())
				}

				// Trigger revocation via DELETE /oauth/sessions or refresh-token reuse.
				if mode == "delete_sessions" {
					directWrite := mintTestDirectToken(t, upPriv, aliceTenant.Subject, DefaultResourceURL, "workit:read workit:write")
					if delRec := deleteOAuthSessionsReq(srv, directWrite); delRec.Code != http.StatusNoContent {
						t.Fatalf("DELETE /oauth/sessions = %d (%s), want 204", delRec.Code, delRec.Body.String())
					}
				} else {
					if reuseRec := postRefreshGrant(srv, clientID, "", "rt-alice-1"); reuseRec.Code != http.StatusBadRequest ||
						!strings.Contains(reuseRec.Body.String(), errCodeInvalidGrant) {
						t.Fatalf("refresh reuse = %d (%s), want 400 invalid_grant", reuseRec.Code, reuseRec.Body.String())
					}
				}

				callsBefore := providerCalls.Load()

				// Immediately after revocation: BOTH access1 and access2 MUST be rejected (401) across ALL routes!
				for tokName, tok := range map[string]string{"initial": access1, "rotated": access2} {
					// 1. POST /mcp (tools/call invoking Google provider)
					postReq := httptest.NewRequestWithContext(
						t.Context(),
						http.MethodPost,
						"/mcp",
						strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workit_gmail_search","arguments":{"query":"in:inbox"}}}`),
					)
					postReq.Header.Set("Authorization", "Bearer "+tok)
					postReq.Header.Set("Content-Type", "application/json")
					postReq.Header.Set(headerMCPSessionID, mcpSessionID)
					postRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(postRec, postReq)

					if postRec.Code != http.StatusUnauthorized {
						t.Fatalf("%s POST /mcp after revoke = %d (%s), want 401", tokName, postRec.Code, postRec.Body.String())
					}

					assertNoSIDLeak(t, postRec, aliceFam)

					// 2. GET /mcp (SSE admission)
					getReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/mcp", nil)
					getReq.Header.Set("Authorization", "Bearer "+tok)
					getReq.Header.Set(headerMCPSessionID, mcpSessionID)
					getRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(getRec, getReq)

					if getRec.Code != http.StatusUnauthorized {
						t.Fatalf("%s GET /mcp after revoke = %d (%s), want 401", tokName, getRec.Code, getRec.Body.String())
					}

					// 3. DELETE /mcp
					delMCPReq := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/mcp", nil)
					delMCPReq.Header.Set("Authorization", "Bearer "+tok)
					delMCPReq.Header.Set(headerMCPSessionID, mcpSessionID)
					delMCPRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(delMCPRec, delMCPReq)

					if delMCPRec.Code != http.StatusUnauthorized {
						t.Fatalf("%s DELETE /mcp after revoke = %d (%s), want 401", tokName, delMCPRec.Code, delMCPRec.Body.String())
					}

					// 4. GET /connections
					if rec := tokenBrokerRequest(srv, http.MethodGet, "/connections", tok); rec.Code != http.StatusUnauthorized {
						t.Fatalf("%s GET /connections after revoke = %d (%s), want 401", tokName, rec.Code, rec.Body.String())
					}

					// 5. POST /connections/google/start
					if rec := tokenBrokerRequest(srv, http.MethodPost, "/connections/google/start", tok); rec.Code != http.StatusUnauthorized {
						t.Fatalf("%s POST /connections/google/start after revoke = %d (%s), want 401", tokName, rec.Code, rec.Body.String())
					}

					// 6. DELETE /connections/google/alice@example.test
					if rec := tokenBrokerRequest(srv, http.MethodDelete, "/connections/google/alice@example.test", tok); rec.Code != http.StatusUnauthorized {
						t.Fatalf("%s DELETE /connections/google/alice after revoke = %d (%s), want 401", tokName, rec.Code, rec.Body.String())
					}

					// 7. Provider token export routes (Google & M365, default & account-specific).
					for _, exportPath := range []string{
						"/connections/google/token",
						"/connections/google/alice@example.test/token",
						"/connections/m365/token",
						"/connections/m365/alice@example.test/token",
					} {
						rec := tokenBrokerRequest(srv, http.MethodPost, exportPath, tok)
						if rec.Code != http.StatusUnauthorized {
							t.Fatalf("%s POST %s after revoke = %d (%s), want 401", tokName, exportPath, rec.Code, rec.Body.String())
						}

						assertNoSIDLeak(t, rec, aliceFam)
					}
				}

				if delta := providerCalls.Load() - callsBefore; delta != 0 {
					t.Fatalf("revoked broker tokens triggered %d provider API calls, want 0", delta)
				}

				// Alice's stored Google connection MUST remain intact (revoked token could not delete it).
				if _, getErr := store.Get(ctx, aliceTenant, ProviderGoogle, "alice@example.test"); getErr != nil {
					t.Fatalf("alice Google credential unexpectedly missing: %v", getErr)
				}

				// Unrelated tenant Bob MUST remain unaffected!
				if bobConn := tokenBrokerRequest(srv, http.MethodGet, "/connections", bobAccess); bobConn.Code != http.StatusOK {
					t.Fatalf("unrelated tenant bob GET /connections = %d (%s), want 200", bobConn.Code, bobConn.Body.String())
				}

				_ = initializeTestSession(t, srv, bobAccess)
			})
		}
	}
}

// Invariant 19: Restart persistence (SQLite close/reopen), absent current member (spent/pruned),
// exact expiry boundary (expires_at == now allowed, expires_at < now denied), queued read clock
// recheck, corrupt ciphertext / inconsistent fields / closed DB / canceled ctx / nil checker -> 503.
func TestSecurityMutation19_BrokerLiveFamilyRestartExpiryBoundariesAndFailClosed503(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	// 1. Restart persistence, absent current member, exact expiry boundary, and queued read on SQLite.
	dbPath := filepath.Join(t.TempDir(), "inv19_restart.db")
	var clockMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return curNow
	}
	setNow := func(next time.Time) {
		clockMu.Lock()
		defer clockMu.Unlock()

		curNow = next
	}

	openSrv := func() (*Server, *SQLiteTokenStore) {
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
			Now:            nowFn,
		})
		if err != nil {
			_ = st.Close()

			t.Fatalf("NewServer: %v", err)
		}

		return s, st
	}

	srv1, store1 := openSrv()
	famLive := mustCanonicalTestFamilyID(t, 1901)
	famSpent := mustCanonicalTestFamilyID(t, 1902)
	famBoundary := mustCanonicalTestFamilyID(t, 1903)
	famQueued := mustCanonicalTestFamilyID(t, 1904)
	expBoundary := curNow.Add(2 * time.Minute)

	for _, seed := range []struct {
		fam, rt string
		exp     time.Time
	}{
		{famLive, "rt-19-live", curNow.Add(time.Hour)},
		{famSpent, "rt-19-spent", curNow.Add(time.Hour)},
		{famBoundary, "rt-19-boundary", expBoundary},
		{famQueued, "rt-19-queued", expBoundary},
	} {
		if err := store1.createOAuthRefreshToken(ctx, seed.fam, seed.rt, refreshTokenRecord{
			ClientID:       "c-19",
			Subject:        "alice",
			UpstreamIssuer: DefaultUpstreamIssuer,
			Scopes:         []string{scopeRead},
			ExpiresAt:      seed.exp,
		}, curNow); err != nil {
			t.Fatalf("create %s: %v", seed.fam, err)
		}
	}

	// Mark famSpent's only row used=1 (absent current member while family row still exists).
	if _, err := store1.DB().ExecContext(
		ctx, `UPDATE mcp_oauth_refresh_tokens SET used = 1 WHERE family_id = ?`, famSpent,
	); err != nil {
		t.Fatalf("mark famSpent used=1: %v", err)
	}

	tokLive, _ := srv1.oauthAS.signAccessToken("c-19", "alice", DefaultUpstreamIssuer, famLive, []string{scopeRead})
	tokSpent, _ := srv1.oauthAS.signAccessToken("c-19", "alice", DefaultUpstreamIssuer, famSpent, []string{scopeRead})
	tokBoundary, _ := srv1.oauthAS.signAccessToken("c-19", "alice", DefaultUpstreamIssuer, famBoundary, []string{scopeRead})
	tokQueued, _ := srv1.oauthAS.signAccessToken("c-19", "alice", DefaultUpstreamIssuer, famQueued, []string{scopeRead})

	// Close & reopen SQLite -> restart persistence!
	_ = srv1.Close()
	_ = store1.Close()

	srv2, store2 := openSrv()

	if rec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokLive); rec.Code != http.StatusOK {
		t.Fatalf("live family after SQLite reopen = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	if rec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokSpent); rec.Code != http.StatusUnauthorized {
		t.Fatalf("absent current member (spent) = %d (%s), want 401", rec.Code, rec.Body.String())
	}

	// Exact expiry boundary: expires_at == now MUST be allowed, expires_at < now MUST be denied.
	setNow(expBoundary)

	if rec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokBoundary); rec.Code != http.StatusOK {
		t.Fatalf("exact expiry equality (expires_at == now) = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	setNow(expBoundary.Add(time.Nanosecond))

	if rec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokBoundary); rec.Code != http.StatusUnauthorized {
		t.Fatalf("1ns past expiry (expires_at < now) = %d (%s), want 401", rec.Code, rec.Body.String())
	}

	// Queued read test: hold SQLite single connection via BEGIN IMMEDIATE while reader queues,
	// advance clock past expiry while queued, release writer -> reader rechecks time and denies 401!
	setNow(expBoundary.Add(-time.Second))

	conn, err := store2.DB().Conn(ctx)
	if err != nil {
		t.Fatalf("acquire writer conn: %v", err)
	}

	if _, beginErr := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); beginErr != nil {
		_ = conn.Close()

		t.Fatalf("BEGIN IMMEDIATE: %v", beginErr)
	}

	waitBefore := store2.DB().Stats().WaitCount
	queuedDone := make(chan *httptest.ResponseRecorder, 1)

	go func() {
		queuedDone <- tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokQueued)
	}()

	waitDeadline := time.Now().Add(2 * time.Second)
	for store2.DB().Stats().WaitCount == waitBefore {
		if time.Now().After(waitDeadline) {
			_ = conn.Close()

			t.Fatal("timed out waiting for queued reader to enter sqlite pool wait queue")
		}

		time.Sleep(2 * time.Millisecond)
	}

	setNow(expBoundary.Add(time.Second))

	if _, commitErr := conn.ExecContext(ctx, `COMMIT`); commitErr != nil {
		_ = conn.Close()

		t.Fatalf("COMMIT: %v", commitErr)
	}

	_ = conn.Close()

	if qRec := <-queuedDone; qRec.Code != http.StatusUnauthorized {
		t.Fatalf("queued read after clock crossed expiry = %d (%s), want 401", qRec.Code, qRec.Body.String())
	}

	setNow(curNow.Add(-2 * time.Minute)) // Reset clock back to valid window for remaining checks.
	setNow(expBoundary.Add(-time.Minute))

	// 2. Corrupt ciphertext -> HTTP 503 temporarily_unavailable (NOT 401!) and no sid leak.
	if _, corruptErr := store2.DB().ExecContext(
		ctx, `UPDATE mcp_oauth_refresh_tokens SET ciphertext = ? WHERE family_id = ?`, []byte("corrupt-aead-bytes"), famLive,
	); corruptErr != nil {
		t.Fatalf("corrupt ciphertext: %v", corruptErr)
	}

	corruptRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokLive)
	if corruptRec.Code != http.StatusServiceUnavailable || !strings.Contains(corruptRec.Body.String(), "temporarily_unavailable") {
		t.Fatalf("corrupt ciphertext = %d (%s), want 503 temporarily_unavailable", corruptRec.Code, corruptRec.Body.String())
	}

	assertNoSIDLeak(t, corruptRec, famLive)

	// 3. Inconsistent stored fields (outer expires_at != inner expires_at) -> HTTP 503 temporarily_unavailable!
	famInconsistent := mustCanonicalTestFamilyID(t, 1905)
	if createErr := store2.createOAuthRefreshToken(ctx, famInconsistent, "rt-19-inconsistent", refreshTokenRecord{
		ClientID:       "c-19",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      expBoundary.Add(time.Hour),
	}, expBoundary.Add(-time.Minute)); createErr != nil {
		t.Fatalf("create famInconsistent: %v", createErr)
	}

	tokInconsistent, _ := srv2.oauthAS.signAccessToken("c-19", "alice", DefaultUpstreamIssuer, famInconsistent, []string{scopeRead})

	if _, skewErr := store2.DB().ExecContext(
		ctx,
		`UPDATE mcp_oauth_refresh_tokens SET expires_at = ? WHERE family_id = ?`,
		expBoundary.Add(2*time.Hour).UnixNano(),
		famInconsistent,
	); skewErr != nil {
		t.Fatalf("skew outer expires_at: %v", skewErr)
	}

	inconsistentRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokInconsistent)
	if inconsistentRec.Code != http.StatusServiceUnavailable || !strings.Contains(inconsistentRec.Body.String(), "temporarily_unavailable") {
		t.Fatalf("inconsistent outer/inner expires_at = %d (%s), want 503 temporarily_unavailable", inconsistentRec.Code, inconsistentRec.Body.String())
	}

	assertNoSIDLeak(t, inconsistentRec, famInconsistent)

	// 4. Canceled caller context & closed SQLite DB MUST fail closed with 503 on a known-good live record.
	famHealthy := mustCanonicalTestFamilyID(t, 1906)
	if createErr := store2.createOAuthRefreshToken(ctx, famHealthy, "rt-19-healthy", refreshTokenRecord{
		ClientID:       "c-19",
		Subject:        "alice",
		UpstreamIssuer: DefaultUpstreamIssuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      expBoundary.Add(time.Hour),
	}, expBoundary.Add(-time.Minute)); createErr != nil {
		t.Fatalf("create famHealthy: %v", createErr)
	}

	tokHealthy, _ := srv2.oauthAS.signAccessToken("c-19", "alice", DefaultUpstreamIssuer, famHealthy, []string{scopeRead})
	if okRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokHealthy); okRec.Code != http.StatusOK {
		t.Fatalf("known-good live record baseline = %d (%s), want 200", okRec.Code, okRec.Body.String())
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	cancelReq := httptest.NewRequestWithContext(cancelCtx, http.MethodGet, "/connections", nil)
	cancelReq.Header.Set("Authorization", "Bearer "+tokHealthy)
	cancelRec := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(cancelRec, cancelReq)

	if cancelRec.Code != http.StatusServiceUnavailable || !strings.Contains(cancelRec.Body.String(), "temporarily_unavailable") {
		t.Fatalf("canceled caller context = %d (%s), want 503 temporarily_unavailable", cancelRec.Code, cancelRec.Body.String())
	}

	assertNoSIDLeak(t, cancelRec, famHealthy)

	// Confirm the healthy record still succeeds before closing the DB.
	if okRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokHealthy); okRec.Code != http.StatusOK {
		t.Fatalf("known-good live record before DB close = %d (%s), want 200", okRec.Code, okRec.Body.String())
	}

	// 5. Closed SQLite DB -> HTTP 503 temporarily_unavailable!
	_ = store2.Close()

	closedRec := tokenBrokerRequest(srv2, http.MethodGet, "/connections", tokHealthy)
	if closedRec.Code != http.StatusServiceUnavailable || !strings.Contains(closedRec.Body.String(), "temporarily_unavailable") {
		t.Fatalf("closed DB = %d (%s), want 503 temporarily_unavailable", closedRec.Code, closedRec.Body.String())
	}

	assertNoSIDLeak(t, closedRec, famHealthy)

	_ = srv2.Close()

	// 6. Nil checker on DualBearerValidator wired into server -> fail-closed 503!
	memStore, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srvNilChecker, err := NewServer(Config{
		BaseURL:        DefaultResourceURL,
		ResourceURL:    DefaultResourceURL,
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      masterKey,
		TokenStore:     memStore,
	})
	if err != nil {
		t.Fatalf("NewServer nil checker test: %v", err)
	}

	defer func() { _ = srvNilChecker.Close() }()

	tokNil := issueTestLiveBrokerToken(t, srvNilChecker, "c-nil", TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}, []string{scopeRead})
	srvNilChecker.validator = &DualBearerValidator{
		BrokerIssuer:    DefaultResourceURL,
		UpstreamIssuer:  DefaultUpstreamIssuer,
		ResourceURL:     DefaultResourceURL,
		BrokerValidator: srvNilChecker.oauthAS.brokerValidator(),
	}

	nilRec := tokenBrokerRequest(srvNilChecker, http.MethodGet, "/connections", tokNil)
	if nilRec.Code != http.StatusServiceUnavailable || !strings.Contains(nilRec.Body.String(), "temporarily_unavailable") {
		t.Fatalf("nil checker = %d (%s), want 503 temporarily_unavailable", nilRec.Code, nilRec.Body.String())
	}
}

// Invariant 20: Validator wiring (equal issuers rejected, custom embedder validator cannot bypass
// broker live-family checks, zero state reads for invalid signatures/direct tokens, broker denial
// never retries direct), SSE GET admission denied after revoke, and concurrent rotation + DELETE
// with synchronization barriers under -race.
func TestSecurityMutation20_ValidatorWiringSSEAndConcurrentRotateDeleteBarriers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testMasterKey(t)

	// (a) Custom embedder validator cannot spoof broker/delegated tokens without a live signed family.
	upPub, upPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	memStore, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	spoofingCustomValidator := bearerValidatorFunc(func(_ context.Context, tok string) (TokenClaims, error) {
		if tok == "spoof-delegated" {
			return TokenClaims{
				Issuer:         "https://custom-idp.example",
				UpstreamIssuer: DefaultUpstreamIssuer,
				Subject:        "victim",
				Scopes:         []string{scopeRead, scopeWrite},
			}, nil
		}

		return NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": upPub},
		}).Verify(ctx, tok, VerifyOptions{
			ExpectedIssuer:   DefaultUpstreamIssuer,
			ExpectedAudience: DefaultResourceURL,
			AllowedTypes:     []string{"at+jwt", "application/at+jwt"},
		})
	})

	wrappedSrv, err := NewServer(Config{
		BaseURL:         DefaultResourceURL,
		ResourceURL:     DefaultResourceURL,
		UpstreamIssuer:  DefaultUpstreamIssuer,
		MasterKey:       masterKey,
		TokenStore:      memStore,
		BearerValidator: spoofingCustomValidator,
	})
	if err != nil {
		t.Fatalf("NewServer wrapped custom validator: %v", err)
	}

	t.Cleanup(func() { _ = wrappedSrv.Close() })

	if rec := tokenBrokerRequest(wrappedSrv, http.MethodGet, "/connections", "spoof-delegated"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("custom validator asserting delegation without broker token = %d (%s), want 401", rec.Code, rec.Body.String())
	}

	// (b) Zero state-store reads for invalid signatures and direct tokens; SSE admission denied after revoke.
	countingStore := &countingOAuthStateStore{oauthStateStore: memStore}
	wrappedSrv.oauthAS.stateStore = countingStore

	directTok := mintTestDirectToken(t, upPriv, "alice", DefaultResourceURL, "workit:read workit:write")
	if rec := tokenBrokerRequest(wrappedSrv, http.MethodGet, "/connections", directTok); rec.Code != http.StatusOK {
		t.Fatalf("direct token on wrapped server = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	badSigBrokerTok := signCustomEdDSAToken(t, upPriv, wrappedSrv.oauthAS.keyID, "at+jwt", map[string]any{
		"iss": DefaultResourceURL, "upstream_iss": DefaultUpstreamIssuer, "sub": "alice",
		"aud": DefaultResourceURL, "scope": scopeRead, "client_id": "c-20",
		"sid": mustCanonicalTestFamilyID(t, 2001), "exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	if rec := tokenBrokerRequest(wrappedSrv, http.MethodGet, "/connections", badSigBrokerTok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature broker token = %d, want 401", rec.Code)
	}

	if gotReads := countingStore.liveCalls.Load(); gotReads != 0 {
		t.Fatalf("expected 0 liveOAuthFamily reads for direct token and invalid signature, got %d", gotReads)
	}

	// Live broker token -> SSE GET admission succeeds, then DELETE /oauth/sessions immediately blocks new SSE GET.
	sseBrokerTok := issueTestLiveBrokerToken(t, wrappedSrv, "c-sse", TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}, []string{scopeRead, scopeWrite})
	sseSessionID := initializeTestSession(t, wrappedSrv, sseBrokerTok)

	sseCtx, sseCancel := context.WithCancel(ctx)
	sseReq := httptest.NewRequestWithContext(sseCtx, http.MethodGet, "/mcp", nil)
	sseReq.Header.Set("Authorization", "Bearer "+sseBrokerTok)
	sseReq.Header.Set(headerMCPSessionID, sseSessionID)
	sseRec := &flushingSignalRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		flushed:          make(chan struct{}),
	}
	sseDone := make(chan struct{})

	go func() {
		wrappedSrv.Handler().ServeHTTP(sseRec, sseReq)
		close(sseDone)
	}()

	select {
	case <-sseRec.flushed:
	case <-time.After(2 * time.Second):
		sseCancel()
		<-sseDone
		t.Fatal("timed out waiting for SSE : connected flush")
	}

	sseCancel()
	<-sseDone

	if sseRec.Code != http.StatusOK || !strings.Contains(sseRec.Body.String(), ": connected") {
		t.Fatalf("live SSE GET admission = %d (%q), want 200 : connected", sseRec.Code, sseRec.Body.String())
	}

	if delRec := deleteOAuthSessionsReq(wrappedSrv, directTok); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /oauth/sessions before SSE check = %d (%s), want 204", delRec.Code, delRec.Body.String())
	}

	deniedSSEReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/mcp", nil)
	deniedSSEReq.Header.Set("Authorization", "Bearer "+sseBrokerTok)
	deniedSSEReq.Header.Set(headerMCPSessionID, sseSessionID)
	deniedSSERec := httptest.NewRecorder()
	wrappedSrv.Handler().ServeHTTP(deniedSSERec, deniedSSEReq)

	if deniedSSERec.Code != http.StatusUnauthorized {
		t.Fatalf("SSE GET admission after revoke = %d (%s), want 401", deniedSSERec.Code, deniedSSERec.Body.String())
	}

	// (c) Concurrent rotation + DELETE /oauth/sessions + broker bearer checks with barriers under -race.
	for _, backend := range []string{"sqlite", "memory"} {
		t.Run("concurrent_barriers/"+backend, func(t *testing.T) {
			t.Parallel()

			var st ProviderTokenStore

			if backend == "sqlite" {
				sqlSt, sErr := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "inv20_race.db"), masterKey)
				if sErr != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", sErr)
				}

				defer func() { _ = sqlSt.Close() }()

				st = sqlSt
			} else {
				mSt, mErr := NewMemoryTokenStore(masterKey)
				if mErr != nil {
					t.Fatalf("NewMemoryTokenStore: %v", mErr)
				}

				st = mSt
			}

			rPub, rPriv, kErr := ed25519.GenerateKey(rand.Reader)
			if kErr != nil {
				t.Fatalf("GenerateKey: %v", kErr)
			}

			srv, sErr := NewServer(Config{
				BaseURL:        DefaultResourceURL,
				ResourceURL:    DefaultResourceURL,
				UpstreamIssuer: DefaultUpstreamIssuer,
				MasterKey:      masterKey,
				TokenStore:     st,
				UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
					StaticKeys: map[string]ed25519.PublicKey{"test-k1": rPub},
				}),
			})
			if sErr != nil {
				t.Fatalf("NewServer: %v", sErr)
			}

			defer func() { _ = srv.Close() }()

			clientID, _ := registerTestDCRClient(t, srv, []string{"https://client.example/cb"}, authMethodNone)
			directWrite := mintTestDirectToken(t, rPriv, "barrier-user", DefaultResourceURL, "workit:read workit:write")

			for i := range 15 {
				now := time.Now().UTC()
				famID, _ := randomURLToken(brokerSessionIDBytes)
				rt1, _ := randomURLToken(24)

				if cErr := srv.oauthAS.stateStore.createOAuthRefreshToken(ctx, famID, rt1, refreshTokenRecord{
					ClientID:       clientID,
					Subject:        "barrier-user",
					UpstreamIssuer: DefaultUpstreamIssuer,
					Scopes:         []string{scopeRead, scopeWrite},
					ExpiresAt:      now.Add(time.Hour),
				}, now); cErr != nil {
					t.Fatalf("iter %d create: %v", i, cErr)
				}

				initAccess, signErr := srv.oauthAS.signAccessToken(clientID, "barrier-user", DefaultUpstreamIssuer, famID, []string{scopeRead, scopeWrite})
				if signErr != nil {
					t.Fatalf("iter %d sign: %v", i, signErr)
				}

				start := make(chan struct{})

				var (
					wg      sync.WaitGroup
					delRec  *httptest.ResponseRecorder
					rotRec  *httptest.ResponseRecorder
					readRec *httptest.ResponseRecorder
				)

				wg.Add(3)

				go func() {
					defer wg.Done()

					<-start
					delRec = deleteOAuthSessionsReq(srv, directWrite)
				}()

				go func() {
					defer wg.Done()

					<-start
					rotRec = postRefreshGrant(srv, clientID, "", rt1)
				}()

				go func() {
					defer wg.Done()

					<-start
					readRec = tokenBrokerRequest(srv, http.MethodGet, "/connections", initAccess)
				}()

				close(start)
				wg.Wait()

				if delRec.Code != http.StatusNoContent {
					t.Fatalf("iter %d DELETE /oauth/sessions = %d, want 204", i, delRec.Code)
				}

				if readRec.Code != http.StatusOK && readRec.Code != http.StatusUnauthorized {
					t.Fatalf("iter %d concurrent broker read = %d (%s), want 200 or 401", i, readRec.Code, readRec.Body.String())
				}

				// Post-DELETE barrier: BOTH initial access JWT and any rotated access JWT MUST be rejected 401!
				if postInit := tokenBrokerRequest(srv, http.MethodGet, "/connections", initAccess); postInit.Code != http.StatusUnauthorized {
					t.Fatalf("iter %d initial access survived DELETE: %d (%s)", i, postInit.Code, postInit.Body.String())
				}

				if rotRec.Code == http.StatusOK {
					var rotBody struct {
						AccessToken string `json:"access_token"`
					}
					if decErr := json.Unmarshal(rotRec.Body.Bytes(), &rotBody); decErr != nil {
						t.Fatalf("iter %d decode rotate: %v", i, decErr)
					}

					if postRot := tokenBrokerRequest(srv, http.MethodGet, "/connections", rotBody.AccessToken); postRot.Code != http.StatusUnauthorized {
						t.Fatalf("iter %d rotated access survived DELETE: %d (%s)", i, postRot.Code, postRot.Body.String())
					}
				} else if rotRec.Code != http.StatusBadRequest || !strings.Contains(rotRec.Body.String(), errCodeInvalidGrant) {
					t.Fatalf("iter %d non-200 concurrent rotate = %d (%s), want 400 invalid_grant", i, rotRec.Code, rotRec.Body.String())
				}
			}
		})
	}
}

type flushingSignalRecorder struct {
	*httptest.ResponseRecorder

	flushOnce sync.Once
	flushed   chan struct{}
}

func (r *flushingSignalRecorder) Flush() {
	r.ResponseRecorder.Flush()
	r.flushOnce.Do(func() {
		close(r.flushed)
	})
}

type staticDirectValidator struct {
	tokens map[string]TokenClaims
}

func (v *staticDirectValidator) ValidateBearer(_ context.Context, token string) (TokenClaims, error) {
	claims, ok := v.tokens[token]
	if !ok {
		return TokenClaims{}, ErrInvalidToken
	}

	return claims, nil
}

type recordingGrantSink struct {
	mu      sync.Mutex
	results []SealedCallbackResult
	onCall  func(ctx context.Context, res SealedCallbackResult) error
}

func (s *recordingGrantSink) HandleSealedCallback(ctx context.Context, res SealedCallbackResult) error {
	s.mu.Lock()
	s.results = append(s.results, res)
	cb := s.onCall
	s.mu.Unlock()

	if cb != nil {
		return cb(ctx, res)
	}

	return nil
}

func (s *recordingGrantSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.results)
}

func runConnectionConsentFlow(
	ctx context.Context,
	t *testing.T,
	srv *Server,
	provider Provider,
	authURL string,
	code string,
) (*httptest.ResponseRecorder, string) {
	t.Helper()

	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse auth url: %v", err)
	}

	// Step 1: GET /connections/{provider}/begin?ticket=...
	getReq := httptest.NewRequestWithContext(ctx, http.MethodGet, u.RequestURI(), nil)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusOK {
		return getRec, ""
	}

	var bindCookie, csrfCookie *http.Cookie

	for _, c := range getRec.Result().Cookies() {
		switch c.Name {
		case connBindCookieName:
			bindCookie = c
		case connCSRFCookieName:
			csrfCookie = c
		}
	}

	if bindCookie == nil || csrfCookie == nil {
		t.Fatalf("missing bind/csrf cookies from begin GET")
	}

	// Step 2: POST /connections/{provider}/begin with CSRF + bind cookies.
	form := url.Values{
		"ticket":     {u.Query().Get("ticket")},
		"csrf_token": {csrfCookie.Value},
		"decision":   {"approve"},
	}
	postReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/"+string(provider)+"/begin", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(bindCookie)
	postReq.AddCookie(csrfCookie)

	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)

	if postRec.Code != http.StatusSeeOther && postRec.Code != http.StatusFound {
		return postRec, ""
	}

	loc, err := url.Parse(postRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}

	state := loc.Query().Get("state")

	// Step 3: GET /connections/{provider}/callback?state=...&code=...
	cbPath := fmt.Sprintf("/connections/%s/callback?state=%s&code=%s", provider, url.QueryEscape(state), url.QueryEscape(code))
	cbReq := httptest.NewRequestWithContext(ctx, http.MethodGet, cbPath, nil)
	cbReq.AddCookie(bindCookie)

	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	return cbRec, state
}

func prepareConnectionBeginPost(
	ctx context.Context,
	t *testing.T,
	srv *Server,
	provider Provider,
	authURL string,
) *http.Request {
	t.Helper()

	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse auth url: %v", err)
	}

	getReq := httptest.NewRequestWithContext(ctx, http.MethodGet, u.RequestURI(), nil)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusOK {
		t.Fatalf("begin GET HTTP %d, want 200", getRec.Code)
	}

	resp := getRec.Result()
	defer func() { _ = resp.Body.Close() }()

	var bindCookie, csrfCookie *http.Cookie

	for _, c := range resp.Cookies() {
		switch c.Name {
		case connBindCookieName:
			bindCookie = c
		case connCSRFCookieName:
			csrfCookie = c
		}
	}

	if bindCookie == nil || csrfCookie == nil {
		t.Fatalf("missing bind/csrf cookies from begin GET")
	}

	form := url.Values{
		"ticket":     {u.Query().Get("ticket")},
		"csrf_token": {csrfCookie.Value},
		"decision":   {"approve"},
	}
	postReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/"+string(provider)+"/begin", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(bindCookie)
	postReq.AddCookie(csrfCookie)

	return postReq
}

type countingTokenStore struct {
	ProviderTokenStore
	GrantStore
	oauthStateStore
	clockedOAuthStateStore
	sharedCredentialExistenceChecker
	conditionalSharedUpdater

	putCalls    atomic.Int64
	getCalls    atomic.Int64
	listCalls   atomic.Int64
	deleteCalls atomic.Int64
	existsCalls atomic.Int64

	errMu     sync.Mutex
	existsErr error
}

func wrapCountingTokenStore(st any) *countingTokenStore {
	return &countingTokenStore{
		ProviderTokenStore:               st.(ProviderTokenStore),
		GrantStore:                       st.(GrantStore),
		oauthStateStore:                  st.(oauthStateStore),
		clockedOAuthStateStore:           st.(clockedOAuthStateStore),
		sharedCredentialExistenceChecker: st.(sharedCredentialExistenceChecker),
		conditionalSharedUpdater:         st.(conditionalSharedUpdater),
	}
}

func (c *countingTokenStore) setExistsErr(err error) {
	c.errMu.Lock()
	c.existsErr = err
	c.errMu.Unlock()
}

var errSimulatedExistsFailure = errors.New("simulated sqlite io error")

func (c *countingTokenStore) Put(ctx context.Context, cred StoredCredential) error {
	c.putCalls.Add(1)

	if err := c.ProviderTokenStore.Put(ctx, cred); err != nil {
		return fmt.Errorf("counting put: %w", err)
	}

	return nil
}

func (c *countingTokenStore) Get(ctx context.Context, tenant TenantKey, provider Provider, account string) (StoredCredential, error) {
	c.getCalls.Add(1)

	cred, err := c.ProviderTokenStore.Get(ctx, tenant, provider, account)
	if err != nil {
		return StoredCredential{}, fmt.Errorf("counting get: %w", err)
	}

	return cred, nil
}

func (c *countingTokenStore) List(ctx context.Context, tenant TenantKey) ([]StoredCredential, error) {
	c.listCalls.Add(1)

	list, err := c.ProviderTokenStore.List(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("counting list: %w", err)
	}

	return list, nil
}

func (c *countingTokenStore) Delete(ctx context.Context, tenant TenantKey, provider Provider, account string) error {
	c.deleteCalls.Add(1)

	if err := c.ProviderTokenStore.Delete(ctx, tenant, provider, account); err != nil {
		return fmt.Errorf("counting delete: %w", err)
	}

	return nil
}

func (c *countingTokenStore) hasSharedCredential(ctx context.Context, tenant TenantKey, provider Provider, account string) (bool, error) {
	c.existsCalls.Add(1)

	c.errMu.Lock()
	injected := c.existsErr
	c.errMu.Unlock()

	if injected != nil {
		return false, injected
	}

	return c.sharedCredentialExistenceChecker.hasSharedCredential(ctx, tenant, provider, account)
}

// Invariant 22: Explicit custody boundary, mcp_grant_heads store, single active mode
// per (tenant, provider, account), SealedOnly isolation, late callback & disconnect race,
// cross-ticket separation, zero export / zero sibling fallback, boot crash recovery,
// FK enforcement, and Memory vs SQLite parity.
func TestSecurityMutation_22_CustodyModeIsolationAndGrantHeads(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x6c, masterKeyLen)
	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-custody"}
	bobTenant := TenantKey{Issuer: "https://id.example.test", Subject: "bob-custody"}
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

	var providerAPICalls atomic.Int64

	mockOAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/google/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") == "refresh_token" {
				providerAPICalls.Add(1)
			}

			accTok := "acc-1"
			if code := r.Form.Get("code"); code == "code-preexisting-shared" {
				accTok = "acc-shared-sibling"
			} else if code == "code-shared-watermark" {
				accTok = "acc-shared-wm"
			} else if code == "code-race-same" {
				accTok = "acc-race-same"
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  accTok,
				"refresh_token": "tok-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
			})
		case r.URL.Path == "/google/userinfo":
			email := "sealed-alice@example.test"

			switch r.Header.Get("Authorization") {
			case "Bearer acc-shared-sibling":
				email = "shared-sibling@example.test"
			case "Bearer acc-shared-wm":
				email = "shared-wm@example.test"
			case "Bearer acc-race-same":
				email = "race-same@example.test"
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"email": email,
			})
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			if r.Form.Get("grant_type") == "refresh_token" {
				providerAPICalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "acc-2",
					"refresh_token": "m365-2",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "offline_access Mail.Read Calendars.Read",
				})

				return
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "acc-3",
				"refresh_token": "m365-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "offline_access Mail.Read Calendars.Read",
			})
		case r.URL.Path == "/m365/me":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mail": "sealed-m365@example.test",
			})
		default:
			providerAPICalls.Add(1)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mockOAuth.Close)

	backends := []struct {
		name      string
		isSQLite  bool
		makeStore func(t *testing.T) (*countingTokenStore, GrantStore, *SQLiteTokenStore, func())
	}{
		{
			name: "memory",
			makeStore: func(t *testing.T) (*countingTokenStore, GrantStore, *SQLiteTokenStore, func()) {
				t.Helper()

				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				st.nowFn = func() time.Time { return now }
				wrapped := wrapCountingTokenStore(st)

				return wrapped, wrapped, nil, func() {}
			},
		},
		{
			name:     "sqlite",
			isSQLite: true,
			makeStore: func(t *testing.T) (*countingTokenStore, GrantStore, *SQLiteTokenStore, func()) {
				t.Helper()

				dbPath := filepath.Join(t.TempDir(), "mutation22.db")

				st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}

				st.nowFn = func() time.Time { return now }
				wrapped := wrapCountingTokenStore(st)

				return wrapped, wrapped, st, func() { _ = st.Close() }
			},
		},
	}

	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			store, grantStore, sqliteStore, cleanup := backend.makeStore(t)
			defer cleanup()

			directValidator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-direct": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-direct",
					},
					"tok-bob-direct": {
						Issuer:   bobTenant.Issuer,
						Subject:  bobTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-direct",
					},
				},
			}

			srv, err := NewServer(Config{
				BaseURL:            "https://workit.example.test",
				ResourceURL:        "https://workit.example.test",
				UpstreamIssuer:     aliceTenant.Issuer,
				MasterKey:          masterKey,
				TokenStore:         store,
				BearerValidator:    directValidator,
				GoogleClientID:     "gid-aaa",
				GoogleClientSecret: "gcred-aaa",
				GoogleAuthURL:      mockOAuth.URL + "/google/auth",
				GoogleTokenURL:     mockOAuth.URL + "/google/token",
				GoogleUserinfoURL:  mockOAuth.URL + "/google/userinfo",
				GoogleAPIEndpoint:  mockOAuth.URL + "/google/api",
				M365ClientID:       "mid-aaa",
				M365TenantID:       "organizations",
				M365AuthBaseURL:    mockOAuth.URL,
				M365GraphMeURL:     mockOAuth.URL + "/m365/me",
				M365GraphBaseURL:   mockOAuth.URL + "/m365/graph",
				HTTPClient:         mockOAuth.Client(),
				Now:                func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			defer func() { _ = srv.Close() }()

			// 1. Mode isolation: sealed client callback routes ONLY to GrantSink with 0 rows in mcp_provider_tokens!
			roTrue := true
			clientSink := &recordingGrantSink{
				onCall: func(cbCtx context.Context, res SealedCallbackResult) error {
					pu := now.Add(5 * time.Minute).Unix()

					_, createErr := grantStore.CreatePendingGrant(cbCtx, res.Transaction.Tenant, res.Account, GrantHead{
						GrantID:       res.Transaction.GrantID,
						Provider:      res.Provider,
						Mode:          res.Transaction.Mode,
						VaultID:       res.Transaction.VaultID,
						Epoch:         res.Transaction.Epoch,
						RecipientHash: res.Transaction.RecipientHash,
						Generation:    1,
						BlobHash:      testFixedBytes(0x91, grantHashLen),
						BindingHash:   testFixedBytes(0x92, grantHashLen),
						ExpiresAt:     now.Add(24 * time.Hour).Unix(),
						State:         GrantStatePending,
						PendingUntil:  &pu,
						Revision:      1,
					})
					if createErr != nil {
						return fmt.Errorf("create pending client grant: %w", createErr)
					}

					return nil
				},
			}

			sealedStart, err := srv.connections.startSealedConnection(SealedStartRequest{
				GrantID:       testFixedBytes(0x11, grantIDLen),
				Mode:          CustodyClient,
				Tenant:        aliceTenant,
				Provider:      ProviderGoogle,
				RecipientHash: testFixedBytes(0x21, grantHashLen),
				Services:      []string{"gmail"},
				Readonly:      &roTrue,
				Sink:          clientSink,
			})
			if err != nil {
				t.Fatalf("startSealedConnection client: %v", err)
			}

			googlePutsBefore := store.putCalls.Load()
			googleGetsBefore := store.getCalls.Load()

			cbRec, sealedState := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, sealedStart.AuthURL, "code-sealed-1")
			if cbRec.Code != http.StatusOK {
				t.Fatalf("sealed client callback = %d (%s), want 200", cbRec.Code, cbRec.Body.String())
			}

			if clientSink.count() != 1 {
				t.Fatalf("sealed client sink calls = %d, want 1", clientSink.count())
			}

			if store.putCalls.Load() != googlePutsBefore || store.getCalls.Load() != googleGetsBefore {
				t.Fatalf(
					"Google sealed callback invoked shared store Put=%d Get=%d, want 0 and 0",
					store.putCalls.Load()-googlePutsBefore,
					store.getCalls.Load()-googleGetsBefore,
				)
			}

			// Verify 0 rows in ProviderTokenStore AND 0 rows in SQLite mcp_provider_tokens!
			sharedList, err := store.List(ctx, aliceTenant)
			if err != nil || len(sharedList) != 0 {
				t.Fatalf("shared ProviderTokenStore after sealed callback = (%d rows, %v), want 0 rows", len(sharedList), err)
			}

			if sqliteStore != nil {
				var rowCount int
				if cntErr := sqliteStore.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_provider_tokens`).Scan(&rowCount); cntErr != nil {
					t.Fatalf("count mcp_provider_tokens: %v", cntErr)
				}

				if rowCount != 0 {
					t.Fatalf("mcp_provider_tokens row count = %d after sealed callback, want 0", rowCount)
				}
			}

			// Commit the pending client grant head -> current.
			pendingHead, err := grantStore.GetGrant(ctx, aliceTenant, sealedStart.GrantID)
			if err != nil {
				t.Fatalf("GetGrant sealed client: %v", err)
			}

			committedHead, err := grantStore.CommitGrant(ctx, expectedFromHead(aliceTenant, pendingHead), pendingHead.BlobHash, pendingHead.BindingHash)
			if err != nil || committedHead.State != GrantStateCurrent {
				t.Fatalf("CommitGrant sealed client = (%+v, %v), want current", committedHead, err)
			}

			// Also verify vault mode callback isolation for M365.
			vaultSink := &recordingGrantSink{
				onCall: func(cbCtx context.Context, res SealedCallbackResult) error {
					pu := now.Add(5 * time.Minute).Unix()

					_, createErr := grantStore.CreatePendingGrant(cbCtx, res.Transaction.Tenant, res.Account, GrantHead{
						GrantID:       res.Transaction.GrantID,
						Provider:      res.Provider,
						Mode:          res.Transaction.Mode,
						VaultID:       res.Transaction.VaultID,
						Epoch:         res.Transaction.Epoch,
						RecipientHash: res.Transaction.RecipientHash,
						Generation:    1,
						BlobHash:      testFixedBytes(0x93, grantHashLen),
						BindingHash:   testFixedBytes(0x94, grantHashLen),
						ExpiresAt:     now.Add(24 * time.Hour).Unix(),
						State:         GrantStatePending,
						PendingUntil:  &pu,
						Revision:      1,
					})
					if createErr != nil {
						return fmt.Errorf("create pending vault grant: %w", createErr)
					}

					return nil
				},
			}

			vaultStart, err := srv.connections.startSealedConnection(SealedStartRequest{
				GrantID:       testFixedBytes(0x12, grantIDLen),
				Mode:          CustodyVault,
				VaultID:       testFixedBytes(0x72, grantVaultIDLen),
				Epoch:         1,
				Tenant:        aliceTenant,
				Provider:      ProviderM365,
				RecipientHash: testFixedBytes(0x22, grantHashLen),
				Readonly:      &roTrue,
				Sink:          vaultSink,
			})
			if err != nil {
				t.Fatalf("startSealedConnection vault m365: %v", err)
			}

			m365PutsBefore := store.putCalls.Load()
			m365GetsBefore := store.getCalls.Load()

			vaultRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, vaultStart.AuthURL, "code-vault-1")
			if vaultRec.Code != http.StatusOK || vaultSink.count() != 1 {
				t.Fatalf("vault m365 callback = %d sink=%d, want 200 and 1", vaultRec.Code, vaultSink.count())
			}

			if store.putCalls.Load() != m365PutsBefore || store.getCalls.Load() != m365GetsBefore {
				t.Fatalf(
					"M365 sealed callback invoked shared store Put=%d Get=%d, want 0 and 0",
					store.putCalls.Load()-m365PutsBefore,
					store.getCalls.Load()-m365GetsBefore,
				)
			}

			// 2. Single-mode exclusivity: legacy shared callback for sealed-alice@example.test MUST fail closed 409!
			sharedStart, err := srv.connections.startConnection(aliceTenant, ProviderGoogle, startConnectionRequest{
				Services: []string{"gmail"},
				Readonly: &roTrue,
			})
			if err != nil {
				t.Fatalf("startConnection shared: %v", err)
			}

			conflictRec, sharedState := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, sharedStart.AuthURL, "code-shared-conflict")
			if conflictRec.Code != http.StatusConflict {
				t.Fatalf("legacy shared callback against sealed account = %d (%s), want 409", conflictRec.Code, conflictRec.Body.String())
			}

			if _, getErr := store.Get(ctx, aliceTenant, ProviderGoogle, "sealed-alice@example.test"); !errors.Is(getErr, ErrCredentialNotFound) {
				t.Fatalf("shared credential unexpectedly written for sealed account: %v", getErr)
			}

			// 3. No cross-ticket confusion:
			//    - Legacy openTicket/openAndConsumeState MUST reject sealed handles.
			//    - Sealed handlers MUST reject shared tickets/states and cross-prefix handles.
			if _, openErr := srv.connections.openTicket(ProviderGoogle, sealedStart.BeginHandle, false); openErr == nil {
				t.Fatal("legacy openTicket unexpectedly accepted sealed begin handle")
			}

			if _, stateErr := srv.connections.openAndConsumeState(ProviderGoogle, sealedState, "bind-aaa"); stateErr == nil {
				t.Fatal("legacy openAndConsumeState unexpectedly accepted sealed callback handle")
			}

			sharedURL, _ := url.Parse(sharedStart.AuthURL)
			rawSharedTicket := sharedURL.Query().Get("ticket")

			if _, peekErr := srv.connections.peekSealedBeginTx(ProviderGoogle, rawSharedTicket); !errors.Is(peekErr, errSealedTxNotFound) {
				t.Fatalf("peekSealedBeginTx on shared ticket = %v, want errSealedTxNotFound", peekErr)
			}

			if _, cbErr := srv.connections.consumeSealedCallbackTx(ProviderGoogle, sharedState, "bind-aaa"); !errors.Is(cbErr, errSealedTxNotFound) {
				t.Fatalf("consumeSealedCallbackTx on shared state = %v, want errSealedTxNotFound", cbErr)
			}

			if _, crossErr := srv.connections.consumeSealedCallbackTx(ProviderGoogle, sealedStart.BeginHandle, "bind-aaa"); !errors.Is(crossErr, errSealedTxNotFound) {
				t.Fatalf("consumeSealedCallbackTx on sealed begin handle = %v, want errSealedTxNotFound", crossErr)
			}

			// 4. Unsupported paths & ZERO fallback to sibling shared account!
			// Seed a sibling shared Google account for Alice.
			if putErr := store.Put(ctx, StoredCredential{
				Tenant:          aliceTenant,
				Provider:        ProviderGoogle,
				Account:         "shared-sibling@example.test",
				Scopes:          []string{"openid", "email", "https://www.googleapis.com/auth/gmail.readonly"},
				ConfirmedScopes: []string{"https://www.googleapis.com/auth/gmail.readonly"},
				RefreshToken:    "tok-2",
				UpdatedAt:       now,
			}); putErr != nil {
				t.Fatalf("seed sibling shared account: %v", putErr)
			}

			// Creating a sealed grant head for an account that ALREADY has a shared credential MUST fail closed!
			pu := now.Add(5 * time.Minute).Unix()
			if _, conflictErr := grantStore.CreatePendingGrant(ctx, aliceTenant, "shared-sibling@example.test", makeTestGrantHead(
				CustodyClient, 0x19, 0x29, 0x39, 0x49, now.Add(time.Hour).Unix(), pu,
			)); !errors.Is(conflictErr, errCustodyModeConflict) {
				t.Fatalf("CreatePendingGrant against existing shared account = %v, want errCustodyModeConflict", conflictErr)
			}

			callsBefore := providerAPICalls.Load()

			// Direct Automagik ID caller MUST be denied 403 on ALL 4 /connections/.../token paths for sealed accounts!
			for _, exportPath := range []string{
				"/connections/google/sealed-alice@example.test/token",
				"/connections/google/token",
				"/connections/m365/sealed-m365@example.test/token",
				"/connections/m365/token",
			} {
				rec := tokenBrokerRequest(srv, http.MethodPost, exportPath, "tok-alice-direct")
				if rec.Code != http.StatusForbidden {
					t.Fatalf("direct POST %s for sealed account = %d (%s), want 403", exportPath, rec.Code, rec.Body.String())
				}
			}

			// Provider resolution for explicit sealed account AND blank account MUST return errSealedGrantUnlockRequired
			// and MUST NEVER fall back to shared-sibling@example.test!
			if _, resErr := srv.tools.providers.resolveCredential(ctx, aliceTenant, ProviderGoogle, "sealed-alice@example.test"); !errors.Is(resErr, errSealedGrantUnlockRequired) {
				t.Fatalf("resolveCredential explicit sealed = %v, want errSealedGrantUnlockRequired", resErr)
			}

			if _, resErr := srv.tools.providers.resolveCredential(ctx, aliceTenant, ProviderGoogle, ""); !errors.Is(resErr, errSealedGrantUnlockRequired) {
				t.Fatalf("resolveCredential blank with sealed+sibling = %v, want errSealedGrantUnlockRequired", resErr)
			}

			if _, _, snapErr := srv.tools.providers.snapshotGoogleCredential(ctx, aliceTenant, "sealed-alice@example.test", nil); !errors.Is(snapErr, errSealedGrantUnlockRequired) {
				t.Fatalf("snapshotGoogleCredential explicit sealed = %v, want errSealedGrantUnlockRequired", snapErr)
			}

			// Explicit shared sibling still resolves when explicitly named (non-SealedOnly server).
			sibCred, err := srv.tools.providers.resolveCredential(ctx, aliceTenant, ProviderGoogle, "shared-sibling@example.test")
			if err != nil || sibCred.Account != "shared-sibling@example.test" {
				t.Fatalf("explicit sibling shared resolve = (%+v, %v), want shared-sibling@example.test", sibCred, err)
			}

			// workit_connection_status check=true returns explicit "locked" for sealed account (zero sibling fallback).
			sessID := initializeTestSession(t, srv, "tok-alice-direct")

			statusResp := callMCPTool(t, srv, "tok-alice-direct", sessID, "workit_connection_status", map[string]any{
				"check":   true,
				"account": "sealed-alice@example.test",
			})
			if statusResp.Error != nil {
				t.Fatalf("workit_connection_status error: %+v", statusResp.Error)
			}

			rawResult, err := json.Marshal(statusResp.Result)
			if err != nil {
				t.Fatalf("marshal status result: %v", err)
			}

			var toolRes mcpToolResult
			if unmErr := json.Unmarshal(rawResult, &toolRes); unmErr != nil {
				t.Fatalf("decode tool result: %v", unmErr)
			}

			var statusPayload map[string]any
			if unmErr := json.Unmarshal([]byte(toolRes.Content[0].Text), &statusPayload); unmErr != nil {
				t.Fatalf("decode status payload: %v", unmErr)
			}

			if statusPayload["google"] != doctorStatusLocked {
				t.Fatalf("doctor google status for sealed account = %v, want %q", statusPayload["google"], doctorStatusLocked)
			}

			if providerAPICalls.Load() != callsBefore {
				t.Fatalf("sealed denial/locked paths triggered %d upstream calls, want 0", providerAPICalls.Load()-callsBefore)
			}

			// 5. Delayed M365 refresh rotation guard: cannot resurrect deleted account or conflict with sealed mode!
			if putErr := store.Put(ctx, StoredCredential{
				Tenant:       bobTenant,
				Provider:     ProviderM365,
				Account:      "bob-m365@example.test",
				Scopes:       []string{"offline_access", "Mail.Read", "Calendars.Read"},
				RefreshToken: "m365-1",
				UpdatedAt:    now,
			}); putErr != nil {
				t.Fatalf("seed bob m365 shared: %v", putErr)
			}

			// Delete bob-m365@example.test, then simulate delayed rotation write-back -> MUST fail ErrCredentialNotFound (no resurrection!).
			if delErr := store.Delete(ctx, bobTenant, ProviderM365, "bob-m365@example.test"); delErr != nil {
				t.Fatalf("delete bob m365: %v", delErr)
			}

			delayedErr := srv.tools.providers.persistRotatedM365Credential(ctx, StoredCredential{
				Tenant:       bobTenant,
				Provider:     ProviderM365,
				Account:      "bob-m365@example.test",
				Scopes:       []string{"offline_access", "Mail.Read", "Calendars.Read"},
				RefreshToken: "m365-3",
				UpdatedAt:    now,
			})
			if !errors.Is(delayedErr, ErrCredentialNotFound) {
				t.Fatalf("delayed m365 rotation after delete = %v, want ErrCredentialNotFound", delayedErr)
			}

			if _, getErr := store.Get(ctx, bobTenant, ProviderM365, "bob-m365@example.test"); !errors.Is(getErr, ErrCredentialNotFound) {
				t.Fatalf("delayed m365 rotation resurrected deleted credential: %v", getErr)
			}

			// Now create a sealed M365 head for bob-m365@example.test and verify delayed rotation fails errCustodyModeConflict!
			bobSealedM365 := makeTestGrantHead(CustodyClient, 0x1a, 0x2a, 0x3a, 0x4a, now.Add(time.Hour).Unix(), pu)
			bobSealedM365.Provider = ProviderM365

			if _, createErr := grantStore.CreatePendingGrant(ctx, bobTenant, "bob-m365@example.test", bobSealedM365); createErr != nil {
				t.Fatalf("CreatePendingGrant bob m365: %v", createErr)
			}

			delayedConflict := srv.tools.providers.persistRotatedM365Credential(ctx, StoredCredential{
				Tenant:       bobTenant,
				Provider:     ProviderM365,
				Account:      "bob-m365@example.test",
				Scopes:       []string{"offline_access", "Mail.Read", "Calendars.Read"},
				RefreshToken: "m365-4",
				UpdatedAt:    now,
			})
			if !errors.Is(delayedConflict, errCustodyModeConflict) {
				t.Fatalf("delayed m365 rotation against sealed head = %v, want errCustodyModeConflict", delayedConflict)
			}

			// 6. Late callback & disconnect race:
			//    a) Start a sealed flow, complete begin -> get callback handle, then cancel before callback arrives -> callback blocked, sink NOT called!
			lateSink := &recordingGrantSink{}

			lateStart, err := srv.connections.startSealedConnection(SealedStartRequest{
				GrantID:       testFixedBytes(0x1b, grantIDLen),
				Mode:          CustodyClient,
				Tenant:        bobTenant,
				Provider:      ProviderGoogle,
				RecipientHash: testFixedBytes(0x2b, grantHashLen),
				Services:      []string{"gmail"},
				Readonly:      &roTrue,
				Sink:          lateSink,
			})
			if err != nil {
				t.Fatalf("startSealedConnection late: %v", err)
			}

			// Advance to callback handle without running callback yet.
			lateBeginURL, _ := url.Parse(lateStart.AuthURL)
			getRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(getRec, httptest.NewRequestWithContext(ctx, http.MethodGet, lateBeginURL.RequestURI(), nil))

			var lateBind, lateCSRF *http.Cookie

			for _, c := range getRec.Result().Cookies() {
				if c.Name == connBindCookieName {
					lateBind = c
				}

				if c.Name == connCSRFCookieName {
					lateCSRF = c
				}
			}

			lateForm := url.Values{
				"ticket":     {lateBeginURL.Query().Get("ticket")},
				"csrf_token": {lateCSRF.Value},
				"decision":   {"approve"},
			}
			postReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/google/begin", strings.NewReader(lateForm.Encode()))
			postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			postReq.AddCookie(lateBind)
			postReq.AddCookie(lateCSRF)

			postRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(postRec, postReq)

			lateLoc, _ := url.Parse(postRec.Header().Get("Location"))
			lateState := lateLoc.Query().Get("state")

			// Cancel the pending sealed grant BEFORE callback arrives.
			srv.connections.cancelSealedGrant(bobTenant, lateStart.GrantID)

			lateCBReq := httptest.NewRequestWithContext(
				ctx,
				http.MethodGet,
				"/connections/google/callback?state="+url.QueryEscape(lateState)+"&code=late-code-1",
				nil,
			)
			lateCBReq.AddCookie(lateBind)

			lateCBRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(lateCBRec, lateCBReq)

			if lateCBRec.Code == http.StatusOK || lateSink.count() != 0 {
				t.Fatalf("canceled late callback = %d sink=%d, want non-200 and 0 sink calls", lateCBRec.Code, lateSink.count())
			}

			//    b) Disconnect active sealed grant via DELETE /connections/google/sealed-alice@example.test -> 204,
			//       and late CAS ACK / LockGrant MUST fail errGrantNotFound (never resurrect!).
			delRec := tokenBrokerRequest(srv, http.MethodDelete, "/connections/google/sealed-alice@example.test", "tok-alice-direct")
			if delRec.Code != http.StatusNoContent {
				t.Fatalf("DELETE sealed connection = %d (%s), want 204", delRec.Code, delRec.Body.String())
			}

			if _, lateAckErr := grantStore.CommitGrant(ctx, expectedFromHead(aliceTenant, pendingHead), pendingHead.BlobHash, pendingHead.BindingHash); !errors.Is(lateAckErr, errGrantNotFound) {
				t.Fatalf("late CommitGrant after DELETE = %v, want errGrantNotFound", lateAckErr)
			}

			if _, getDeleted := grantStore.GetGrant(ctx, aliceTenant, sealedStart.GrantID); !errors.Is(getDeleted, errGrantNotFound) {
				t.Fatalf("deleted grant head resurrected: %v", getDeleted)
			}

			//    c) Shared callback disconnect watermark: older pre-DELETE shared consent completing AFTER DELETE
			//       MUST fail 409 Conflict and NOT recreate the shared account, while fresh reconnect after DELETE succeeds!
			if putErr := store.Put(ctx, StoredCredential{
				Tenant:       bobTenant,
				Provider:     ProviderGoogle,
				Account:      "shared-wm@example.test",
				Scopes:       []string{"openid", "email", "https://www.googleapis.com/auth/gmail.readonly"},
				RefreshToken: "tok-3",
				UpdatedAt:    now,
			}); putErr != nil {
				t.Fatalf("seed bob shared-wm: %v", putErr)
			}

			oldSharedStart, err := srv.connections.startConnection(bobTenant, ProviderGoogle, startConnectionRequest{
				Services: []string{"gmail"},
				Readonly: &roTrue,
			})
			if err != nil {
				t.Fatalf("startConnection pre-DELETE shared: %v", err)
			}

			oldBeginURL, _ := url.Parse(oldSharedStart.AuthURL)
			oldGetRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(oldGetRec, httptest.NewRequestWithContext(ctx, http.MethodGet, oldBeginURL.RequestURI(), nil))

			var oldBind, oldCSRF *http.Cookie

			for _, c := range oldGetRec.Result().Cookies() {
				if c.Name == connBindCookieName {
					oldBind = c
				}

				if c.Name == connCSRFCookieName {
					oldCSRF = c
				}
			}

			oldForm := url.Values{
				"ticket":     {oldBeginURL.Query().Get("ticket")},
				"csrf_token": {oldCSRF.Value},
				"decision":   {"approve"},
			}
			oldPostReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/google/begin", strings.NewReader(oldForm.Encode()))
			oldPostReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			oldPostReq.AddCookie(oldBind)
			oldPostReq.AddCookie(oldCSRF)

			oldPostRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(oldPostRec, oldPostReq)

			oldLoc, _ := url.Parse(oldPostRec.Header().Get("Location"))
			oldSharedState := oldLoc.Query().Get("state")

			// DELETE /connections/google/shared-wm@example.test BEFORE older callback completes.
			delWM := tokenBrokerRequest(srv, http.MethodDelete, "/connections/google/shared-wm@example.test", "tok-bob-direct")
			if delWM.Code != http.StatusNoContent {
				t.Fatalf("DELETE shared-wm = %d (%s), want 204", delWM.Code, delWM.Body.String())
			}

			oldCBReq := httptest.NewRequestWithContext(
				ctx,
				http.MethodGet,
				"/connections/google/callback?state="+url.QueryEscape(oldSharedState)+"&code=code-shared-watermark",
				nil,
			)
			oldCBReq.AddCookie(oldBind)

			oldCBRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(oldCBRec, oldCBReq)

			if oldCBRec.Code != http.StatusConflict {
				t.Fatalf("stale pre-DELETE shared callback = %d (%s), want 409", oldCBRec.Code, oldCBRec.Body.String())
			}

			if _, getWM := store.Get(ctx, bobTenant, ProviderGoogle, "shared-wm@example.test"); !errors.Is(getWM, ErrCredentialNotFound) {
				t.Fatalf("stale pre-DELETE shared callback recreated deleted account: %v", getWM)
			}

			// Fresh shared reconnect started AFTER DELETE MUST succeed!
			freshSharedStart, err := srv.connections.startConnection(bobTenant, ProviderGoogle, startConnectionRequest{
				Services: []string{"gmail"},
				Readonly: &roTrue,
			})
			if err != nil {
				t.Fatalf("startConnection fresh shared reconnect: %v", err)
			}

			freshRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, freshSharedStart.AuthURL, "code-shared-watermark")
			if freshRec.Code != http.StatusOK {
				t.Fatalf("fresh post-DELETE shared reconnect = %d (%s), want 200", freshRec.Code, freshRec.Body.String())
			}

			if _, getFresh := store.Get(ctx, bobTenant, ProviderGoogle, "shared-wm@example.test"); getFresh != nil {
				t.Fatalf("fresh post-DELETE shared reconnect did not persist credential: %v", getFresh)
			}

			//    d) Barrier-synchronized concurrent disconnect + callback race for the SAME account!
			for round := range 4 {
				raceAccount := "race-same@example.test"

				// Seed an existing sealed head and a staged artifact for raceAccount so DELETE always has
				// live state + artifacts to tear down while an overlapping callback races for the same account.
				preRaceHead := makeTestGrantHead(CustodyClient, byte(0x50+round), 0x2c, 0x3c, 0x4c, now.Add(time.Hour).Unix(), pu)

				preCreated, preErr := grantStore.CreatePendingGrant(ctx, bobTenant, raceAccount, preRaceHead)
				if preErr != nil {
					t.Fatalf("round %d CreatePendingGrant pre-race: %v", round, preErr)
				}

				if _, cErr := grantStore.CommitGrant(ctx, expectedFromHead(bobTenant, preCreated), preCreated.BlobHash, preCreated.BindingHash); cErr != nil {
					t.Fatalf("round %d CommitGrant pre-race: %v", round, cErr)
				}

				artGen := srv.artifacts.CaptureGeneration(bobTenant, ProviderGoogle, raceAccount)

				stagedArt, artErr := srv.artifacts.Put(bobTenant, artifactPutParams{
					Provider: ProviderGoogle,
					Account:  raceAccount,
					SourceOp: "drive.files.export",
					SourceID: "file-1",
					Filename: "race.txt",
					MimeType: "text/plain",
				}, artGen, strings.NewReader("staged-artifact-body"))
				if artErr != nil {
					t.Fatalf("round %d stage artifact: %v", round, artErr)
				}

				raceGrantID := testFixedBytes(byte(0x60+round), grantIDLen)

				raceSink := &recordingGrantSink{
					onCall: func(cbCtx context.Context, res SealedCallbackResult) error {
						_, createErr := grantStore.CreatePendingGrant(cbCtx, res.Transaction.Tenant, res.Account, GrantHead{
							GrantID:       res.Transaction.GrantID,
							Provider:      res.Provider,
							Mode:          res.Transaction.Mode,
							VaultID:       res.Transaction.VaultID,
							Epoch:         res.Transaction.Epoch,
							RecipientHash: res.Transaction.RecipientHash,
							Generation:    1,
							BlobHash:      testFixedBytes(0x95, grantHashLen),
							BindingHash:   testFixedBytes(0x96, grantHashLen),
							ExpiresAt:     now.Add(time.Hour).Unix(),
							State:         GrantStatePending,
							PendingUntil:  &pu,
							Revision:      1,
						})
						// Duplicate account is expected when preRaceHead is still present before DELETE.
						if errors.Is(createErr, errGrantAlreadyExists) {
							return nil
						}

						if createErr != nil {
							return fmt.Errorf("race sink create pending grant: %w", createErr)
						}

						return nil
					},
				}

				raceStart, raceStartErr := srv.connections.startSealedConnection(SealedStartRequest{
					GrantID:       raceGrantID,
					Mode:          CustodyClient,
					Tenant:        bobTenant,
					Provider:      ProviderGoogle,
					RecipientHash: testFixedBytes(0x2d, grantHashLen),
					Services:      []string{"gmail"},
					Readonly:      &roTrue,
					Sink:          raceSink,
				})
				if raceStartErr != nil {
					t.Fatalf("round %d startSealedConnection race: %v", round, raceStartErr)
				}

				// Advance to callback state before releasing the race barrier.
				raceBeginURL, _ := url.Parse(raceStart.AuthURL)
				rGetRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rGetRec, httptest.NewRequestWithContext(ctx, http.MethodGet, raceBeginURL.RequestURI(), nil))

				var rBind, rCSRF *http.Cookie

				for _, c := range rGetRec.Result().Cookies() {
					if c.Name == connBindCookieName {
						rBind = c
					}

					if c.Name == connCSRFCookieName {
						rCSRF = c
					}
				}

				rForm := url.Values{
					"ticket":     {raceBeginURL.Query().Get("ticket")},
					"csrf_token": {rCSRF.Value},
					"decision":   {"approve"},
				}
				rPostReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/google/begin", strings.NewReader(rForm.Encode()))
				rPostReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rPostReq.AddCookie(rBind)
				rPostReq.AddCookie(rCSRF)

				rPostRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rPostRec, rPostReq)

				rLoc, _ := url.Parse(rPostRec.Header().Get("Location"))
				rState := rLoc.Query().Get("state")

				var (
					readyWG   sync.WaitGroup
					doneWG    sync.WaitGroup
					releaseCh = make(chan struct{})
					cbCode    int
					delCode   int
				)

				readyWG.Add(2)
				doneWG.Add(2)

				go func() {
					defer doneWG.Done()

					readyWG.Done()
					<-releaseCh

					cbReq := httptest.NewRequestWithContext(
						ctx,
						http.MethodGet,
						"/connections/google/callback?state="+url.QueryEscape(rState)+"&code=code-race-same",
						nil,
					)
					cbReq.AddCookie(rBind)

					cbRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(cbRec, cbReq)
					cbCode = cbRec.Code
				}()

				go func() {
					defer doneWG.Done()

					readyWG.Done()
					<-releaseCh

					dRec := tokenBrokerRequest(srv, http.MethodDelete, "/connections/google/"+raceAccount, "tok-bob-direct")
					delCode = dRec.Code
				}()

				readyWG.Wait()
				close(releaseCh)
				doneWG.Wait()

				if delCode != http.StatusNoContent {
					t.Fatalf("round %d concurrent DELETE = %d, want 204", round, delCode)
				}

				if cbCode != http.StatusOK && cbCode != http.StatusConflict {
					t.Fatalf("round %d concurrent callback = %d, want 200 or 409", round, cbCode)
				}

				// Final invariant across BOTH scheduling orders:
				// 0 grant heads, 0 shared tokens, 0 remaining artifacts, zero resurrection!
				if _, gErr := grantStore.GetGrantByAccount(ctx, bobTenant, ProviderGoogle, raceAccount); !errors.Is(gErr, errGrantNotFound) {
					t.Fatalf("round %d grant head remained after concurrent disconnect+callback: %v", round, gErr)
				}

				if _, sErr := store.Get(ctx, bobTenant, ProviderGoogle, raceAccount); !errors.Is(sErr, ErrCredentialNotFound) {
					t.Fatalf("round %d shared credential appeared after concurrent disconnect+callback: %v", round, sErr)
				}

				if _, f, rel, openArtErr := srv.artifacts.OpenVerified(bobTenant, stagedArt.ID); openArtErr == nil {
					if rel != nil {
						rel()
					}

					if f != nil {
						_ = f.Close()
					}

					t.Fatalf("round %d staged artifact survived concurrent disconnect+callback", round)
				}

				if _, lateAckErr := grantStore.CommitGrant(ctx, expectedFromHead(bobTenant, preCreated), preCreated.BlobHash, preCreated.BindingHash); !errors.Is(lateAckErr, errGrantNotFound) {
					t.Fatalf("round %d late CommitGrant resurrected grant: %v", round, lateAckErr)
				}
			}

			//    e) Barrier-synchronized concurrent initial sealed callback + DELETE (no pre-existing head)
			//       and concurrent cancelSealedGrant + callback delivery overlap!
			{
				initRaceAcc := "race-same@example.test"
				initGrantID := testFixedBytes(0x6f, grantIDLen)

				var createdPendingHead atomic.Pointer[GrantHead]

				initSink := &recordingGrantSink{
					onCall: func(cbCtx context.Context, res SealedCallbackResult) error {
						head, createErr := grantStore.CreatePendingGrant(cbCtx, res.Transaction.Tenant, res.Account, GrantHead{
							GrantID:       res.Transaction.GrantID,
							Provider:      res.Provider,
							Mode:          res.Transaction.Mode,
							VaultID:       res.Transaction.VaultID,
							Epoch:         res.Transaction.Epoch,
							RecipientHash: res.Transaction.RecipientHash,
							Generation:    1,
							BlobHash:      testFixedBytes(0x97, grantHashLen),
							BindingHash:   testFixedBytes(0x98, grantHashLen),
							ExpiresAt:     now.Add(time.Hour).Unix(),
							State:         GrantStatePending,
							PendingUntil:  &pu,
							Revision:      1,
						})
						if createErr != nil {
							return fmt.Errorf("init race sink create pending grant: %w", createErr)
						}

						createdPendingHead.Store(&head)

						return nil
					},
				}

				initStart, initErr := srv.connections.startSealedConnection(SealedStartRequest{
					GrantID:       initGrantID,
					Mode:          CustodyClient,
					Tenant:        bobTenant,
					Provider:      ProviderGoogle,
					RecipientHash: testFixedBytes(0x2e, grantHashLen),
					Services:      []string{"gmail"},
					Readonly:      &roTrue,
					Sink:          initSink,
				})
				if initErr != nil {
					t.Fatalf("startSealedConnection init race: %v", initErr)
				}

				initBeginURL, _ := url.Parse(initStart.AuthURL)
				iGetRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(iGetRec, httptest.NewRequestWithContext(ctx, http.MethodGet, initBeginURL.RequestURI(), nil))

				var iBind, iCSRF *http.Cookie

				for _, c := range iGetRec.Result().Cookies() {
					if c.Name == connBindCookieName {
						iBind = c
					}

					if c.Name == connCSRFCookieName {
						iCSRF = c
					}
				}

				iForm := url.Values{
					"ticket":     {initBeginURL.Query().Get("ticket")},
					"csrf_token": {iCSRF.Value},
					"decision":   {"approve"},
				}
				iPostReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/connections/google/begin", strings.NewReader(iForm.Encode()))
				iPostReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				iPostReq.AddCookie(iBind)
				iPostReq.AddCookie(iCSRF)

				iPostRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(iPostRec, iPostReq)

				iLoc, _ := url.Parse(iPostRec.Header().Get("Location"))
				iState := iLoc.Query().Get("state")

				var (
					iReady   sync.WaitGroup
					iDone    sync.WaitGroup
					iRelease = make(chan struct{})
					iCBCode  int
					iDelCode int
				)

				iReady.Add(2)
				iDone.Add(2)

				go func() {
					defer iDone.Done()

					iReady.Done()
					<-iRelease

					cbReq := httptest.NewRequestWithContext(
						ctx,
						http.MethodGet,
						"/connections/google/callback?state="+url.QueryEscape(iState)+"&code=code-race-same",
						nil,
					)
					cbReq.AddCookie(iBind)

					cbRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(cbRec, cbReq)
					iCBCode = cbRec.Code
				}()

				go func() {
					defer iDone.Done()

					iReady.Done()
					<-iRelease

					dRec := tokenBrokerRequest(srv, http.MethodDelete, "/connections/google/"+initRaceAcc, "tok-bob-direct")
					iDelCode = dRec.Code
				}()

				iReady.Wait()
				close(iRelease)
				iDone.Wait()

				if (iCBCode != http.StatusOK && iCBCode != http.StatusConflict) ||
					(iDelCode != http.StatusNoContent && iDelCode != http.StatusNotFound) {
					t.Fatalf("init race codes: cb=%d del=%d", iCBCode, iDelCode)
				}

				if _, gErr := grantStore.GetGrantByAccount(ctx, bobTenant, ProviderGoogle, initRaceAcc); !errors.Is(gErr, errGrantNotFound) {
					t.Fatalf("init race left grant head behind: %v", gErr)
				}

				if headPtr := createdPendingHead.Load(); headPtr != nil {
					if _, lateErr := grantStore.CommitGrant(ctx, expectedFromHead(bobTenant, *headPtr), headPtr.BlobHash, headPtr.BindingHash); !errors.Is(lateErr, errGrantNotFound) {
						t.Fatalf("init race late CommitGrant resurrected grant: %v", lateErr)
					}
				}

				// Concurrent cancelSealedGrant + handleSealedCallback overlap: cancellation and sink delivery
				// MUST serialize cleanly under sealedGrantLock without racing or overlapping!
				cancelGrantID := testFixedBytes(0x6e, grantIDLen)

				var (
					sinkEntered    = make(chan struct{})
					sinkRelease    = make(chan struct{})
					sinkInProgress atomic.Bool
					cancelDone     = make(chan struct{})
				)

				cancelRaceSink := &recordingGrantSink{
					onCall: func(context.Context, SealedCallbackResult) error {
						sinkInProgress.Store(true)
						close(sinkEntered)
						<-sinkRelease
						sinkInProgress.Store(false)

						return nil
					},
				}

				cStart, cStartErr := srv.connections.startSealedConnection(SealedStartRequest{
					GrantID:       cancelGrantID,
					Mode:          CustodyClient,
					Tenant:        bobTenant,
					Provider:      ProviderGoogle,
					RecipientHash: testFixedBytes(0x2f, grantHashLen),
					Services:      []string{"gmail"},
					Readonly:      &roTrue,
					Sink:          cancelRaceSink,
				})
				if cStartErr != nil {
					t.Fatalf("startSealedConnection cancel overlap: %v", cStartErr)
				}

				var cCBWG sync.WaitGroup

				cCBWG.Add(1)

				go func() {
					defer cCBWG.Done()

					_, _ = runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, cStart.AuthURL, "code-race-same")
				}()

				<-sinkEntered

				go func() {
					srv.connections.cancelSealedGrant(bobTenant, cancelGrantID)
					close(cancelDone)
				}()

				// While sink holds sealedGrantLock, cancelSealedGrant MUST wait until sink finishes.
				select {
				case <-cancelDone:
					t.Fatal("cancelSealedGrant returned while sealed sink delivery was still in progress")
				case <-time.After(25 * time.Millisecond):
				}

				close(sinkRelease)
				<-cancelDone

				if sinkInProgress.Load() {
					t.Fatal("sink still marked in progress after cancelSealedGrant returned")
				}

				cCBWG.Wait()
			}

			// 7. SealedOnly server mode: rejects ALL shared writes and ALL shared reads even with pre-existing shared rows!
			sealedSrv, err := NewServer(Config{
				BaseURL:            "https://workit.example.test",
				ResourceURL:        "https://workit.example.test",
				UpstreamIssuer:     aliceTenant.Issuer,
				MasterKey:          masterKey,
				TokenStore:         store, // already contains shared-sibling@example.test!
				BearerValidator:    directValidator,
				CustodyPolicy:      CustodyPolicy{SealedOnly: true},
				GoogleClientID:     "gid-aaa",
				GoogleClientSecret: "gcred-aaa",
				GoogleAuthURL:      mockOAuth.URL + "/google/auth",
				GoogleTokenURL:     mockOAuth.URL + "/google/token",
				GoogleUserinfoURL:  mockOAuth.URL + "/google/userinfo",
				M365ClientID:       "mid-aaa",
				HTTPClient:         mockOAuth.Client(),
				Now:                func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer SealedOnly: %v", err)
			}

			defer func() { _ = sealedSrv.Close() }()

			// SealedOnly callback against pre-existing shared-sibling@example.test MUST detect conflict via
			// metadata-only hasSharedCredential with ZERO shared Get (decrypt) calls and ZERO shared Put calls!
			sealedConflictSink := &recordingGrantSink{}

			sealedConflictStart, err := sealedSrv.connections.startSealedConnection(SealedStartRequest{
				GrantID:       testFixedBytes(0x7a, grantIDLen),
				Mode:          CustodyClient,
				Tenant:        aliceTenant,
				Provider:      ProviderGoogle,
				RecipientHash: testFixedBytes(0x7b, grantHashLen),
				Services:      []string{"gmail"},
				Readonly:      &roTrue,
				Sink:          sealedConflictSink,
			})
			if err != nil {
				t.Fatalf("startSealedConnection SealedOnly conflict: %v", err)
			}

			soGetsBefore := store.getCalls.Load()
			soPutsBefore := store.putCalls.Load()
			soExistsBefore := store.existsCalls.Load()

			soConflictRec, _ := runConnectionConsentFlow(ctx, t, sealedSrv, ProviderGoogle, sealedConflictStart.AuthURL, "code-preexisting-shared")
			if soConflictRec.Code != http.StatusConflict || sealedConflictSink.count() != 0 {
				t.Fatalf("SealedOnly callback against pre-existing shared = %d sink=%d, want 409 and 0", soConflictRec.Code, sealedConflictSink.count())
			}

			if store.getCalls.Load() != soGetsBefore {
				t.Fatalf("SealedOnly callback called shared Get %d times, want 0 (zero decrypts!)", store.getCalls.Load()-soGetsBefore)
			}

			if store.putCalls.Load() != soPutsBefore {
				t.Fatalf("SealedOnly callback called shared Put %d times, want 0", store.putCalls.Load()-soPutsBefore)
			}

			if store.existsCalls.Load() <= soExistsBefore {
				t.Fatalf("SealedOnly callback did not use metadata-only hasSharedCredential (delta=%d)", store.existsCalls.Load()-soExistsBefore)
			}

			// Unexpected DB/store error in hasSharedCredential MUST fail closed (500), NEVER treated as absence!
			store.setExistsErr(errSimulatedExistsFailure)

			sealedErrSink := &recordingGrantSink{}

			sealedErrStart, err := sealedSrv.connections.startSealedConnection(SealedStartRequest{
				GrantID:       testFixedBytes(0x7c, grantIDLen),
				Mode:          CustodyClient,
				Tenant:        aliceTenant,
				Provider:      ProviderGoogle,
				RecipientHash: testFixedBytes(0x7d, grantHashLen),
				Services:      []string{"gmail"},
				Readonly:      &roTrue,
				Sink:          sealedErrSink,
			})
			if err != nil {
				t.Fatalf("startSealedConnection SealedOnly error propagation: %v", err)
			}

			soErrRec, _ := runConnectionConsentFlow(ctx, t, sealedSrv, ProviderGoogle, sealedErrStart.AuthURL, "code-sealed-err")

			store.setExistsErr(nil)

			if soErrRec.Code != http.StatusInternalServerError || sealedErrSink.count() != 0 {
				t.Fatalf("SealedOnly callback on metadata check error = %d sink=%d, want 500 and 0", soErrRec.Code, sealedErrSink.count())
			}

			// Reject shared write via POST /connections/google/start.
			startDenied := tokenBrokerRequest(sealedSrv, http.MethodPost, "/connections/google/start", "tok-alice-direct")
			if startDenied.Code != http.StatusForbidden {
				t.Fatalf("SealedOnly POST /connections/google/start = %d (%s), want 403", startDenied.Code, startDenied.Body.String())
			}

			// Reject direct shared Put on server's wrapped store.
			if putErr := sealedSrv.connections.store.Put(ctx, StoredCredential{
				Tenant:       aliceTenant,
				Provider:     ProviderGoogle,
				Account:      "new-shared@example.test",
				Scopes:       []string{"openid"},
				RefreshToken: "tok-4",
				UpdatedAt:    now,
			}); !errors.Is(putErr, errSharedCustodyDisabled) {
				t.Fatalf("SealedOnly store.Put = %v, want errSharedCustodyDisabled", putErr)
			}

			// Reject shared reads of pre-existing shared-sibling@example.test via resolveCredential, snapshot, and /token!
			if _, readErr := sealedSrv.tools.providers.resolveCredential(ctx, aliceTenant, ProviderGoogle, "shared-sibling@example.test"); !errors.Is(readErr, errSharedCustodyDisabled) {
				t.Fatalf("SealedOnly resolveCredential on pre-existing shared = %v, want errSharedCustodyDisabled", readErr)
			}

			if _, _, snapErr := sealedSrv.tools.providers.snapshotGoogleCredential(ctx, aliceTenant, "shared-sibling@example.test", nil); !errors.Is(snapErr, errSharedCustodyDisabled) {
				t.Fatalf("SealedOnly snapshotGoogleCredential on pre-existing shared = %v, want errSharedCustodyDisabled", snapErr)
			}

			tokDenied := tokenBrokerRequest(sealedSrv, http.MethodPost, "/connections/google/shared-sibling@example.test/token", "tok-alice-direct")
			if tokDenied.Code != http.StatusForbidden {
				t.Fatalf("SealedOnly POST /connections/google/shared-sibling/token = %d (%s), want 403", tokDenied.Code, tokDenied.Body.String())
			}

			// GET /connections in SealedOnly omits legacy shared rows cleanly.
			listRec := tokenBrokerRequest(sealedSrv, http.MethodGet, "/connections", "tok-alice-direct")
			if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), "shared-sibling@example.test") {
				t.Fatalf("SealedOnly GET /connections = %d (%s), want 200 without shared rows", listRec.Code, listRec.Body.String())
			}

			// Legacy shared row remains deletable even in SealedOnly mode.
			delLegacy := tokenBrokerRequest(sealedSrv, http.MethodDelete, "/connections/google/shared-sibling@example.test", "tok-alice-direct")
			if delLegacy.Code != http.StatusNoContent {
				t.Fatalf("SealedOnly DELETE legacy shared row = %d (%s), want 204", delLegacy.Code, delLegacy.Body.String())
			}
		})
	}
}

type testClientSeedStore struct {
	mu       sync.Mutex
	osBacked bool
	items    map[string][]byte
}

func newTestOSClientSeedStore() *testClientSeedStore {
	return &testClientSeedStore{osBacked: true, items: make(map[string][]byte)}
}

func (s *testClientSeedStore) IsOSBacked() bool    { return s.osBacked }
func (s *testClientSeedStore) BackendName() string { return "test-os-keyring" }

func (s *testClientSeedStore) PutSeed(key string, seed32 []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.osBacked {
		return grantclient.ErrUnsupportedSecretStore
	}

	s.items[key] = bytes.Clone(seed32)

	return nil
}

func (s *testClientSeedStore) GetSeed(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.osBacked {
		return nil, grantclient.ErrUnsupportedSecretStore
	}

	v, ok := s.items[key]
	if !ok {
		return nil, grantclient.ErrRecordNotFound
	}

	return bytes.Clone(v), nil
}

func (s *testClientSeedStore) DeleteSeed(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.items, key)

	return nil
}

var (
	errTestCustodyHTTP        = errors.New("test custody http failure")
	errTestAckDropped         = errors.New("simulated dropped HTTP 200 after server ACK commit")
	errTestPreDispatchAckLoss = errors.New("simulated HTTP loss before server receives ACK")
	errTestStoreFault         = errors.New("simulated grant store fault")
)

type inProcessCustodyAPI struct {
	mu             sync.RWMutex
	srv            *Server
	bearer         string
	onBeforeAck    func(req grantclient.AckRequest)
	onBeforeAckErr func(req grantclient.AckRequest) error
	onAfterAck     func(req grantclient.AckRequest) error
	corruptUseSig  bool
}

func (a *inProcessCustodyAPI) setServer(srv *Server) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.srv = srv
}

func (a *inProcessCustodyAPI) server() *Server {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.srv
}

func (a *inProcessCustodyAPI) doJSON(ctx context.Context, method, path string, in any) *httptest.ResponseRecorder {
	var bodyReader *bytes.Reader

	if in != nil {
		raw, _ := json.Marshal(in)
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}

	req := httptest.NewRequestWithContext(ctx, method, path, bodyReader)
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	req.Header.Set("Accept", "application/json")

	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	rec := httptest.NewRecorder()
	a.server().Handler().ServeHTTP(rec, req)

	return rec
}

func (a *inProcessCustodyAPI) StartClientCustody(ctx context.Context, req grantclient.StartRequest) (grantclient.StartResponse, error) {
	rec := a.doJSON(ctx, http.MethodPost, "/custody/v1/start", custodyStartHTTPRequest{
		Mode:           req.Mode,
		Provider:       req.Provider,
		Services:       req.Services,
		Readonly:       req.Readonly,
		OwnerPublicKey: encodeCanonicalBase64URL(req.OwnerPublicKey),
	})
	if rec.Code != http.StatusOK {
		return grantclient.StartResponse{}, fmt.Errorf("%w: start HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
	}

	var wire custodyStartHTTPResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		return grantclient.StartResponse{}, fmt.Errorf("decode start response: %w", err)
	}

	grantID, _ := decodeCanonicalBase64URL(wire.GrantID, grantIDLen)
	claimTok, _ := decodeCanonicalBase64URL(wire.ClaimSecret, claimSecretBytes)

	return grantclient.StartResponse{
		GrantID:      grantID,
		AuthorizeURL: wire.AuthorizeURL,
		ExpiresAt:    wire.ExpiresAt,
		ClaimSecret:  claimTok,
		Scopes:       wire.Scopes,
	}, nil
}

func (a *inProcessCustodyAPI) ClaimClientCustody(ctx context.Context, req grantclient.ClaimRequest) (grantclient.ClaimResponse, bool, error) {
	rec := a.doJSON(ctx, http.MethodPost, "/custody/v1/claim", custodyClaimHTTPRequest{
		GrantID:     encodeCanonicalBase64URL(req.GrantID),
		ClaimSecret: encodeCanonicalBase64URL(req.ClaimSecret),
	})

	switch rec.Code {
	case http.StatusAccepted:
		return grantclient.ClaimResponse{GrantID: bytes.Clone(req.GrantID)}, true, nil
	case http.StatusGone:
		return grantclient.ClaimResponse{}, false, grantclient.ErrClaimGone
	case http.StatusOK:
		var wire custodyClaimReadyHTTPResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
			return grantclient.ClaimResponse{}, false, fmt.Errorf("decode claim response: %w", err)
		}

		gid, _ := decodeCanonicalBase64URL(wire.GrantID, grantIDLen)
		blob, _ := decodeCanonicalBase64URLRange(wire.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
		sid, _ := decodeCanonicalBase64URLRange(wire.SignerID, 1, grantseal.MaxSignerIDBytes)
		sig, _ := decodeCanonicalBase64URL(wire.Receipt, grantseal.SignatureSize)

		return grantclient.ClaimResponse{
			GrantID:    gid,
			Generation: uint64(wire.Generation),
			Blob:       blob,
			SignerID:   sid,
			Receipt:    sig,
			ExpiresAt:  wire.ExpiresAt,
		}, false, nil
	default:
		return grantclient.ClaimResponse{}, false, fmt.Errorf("%w: claim HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
	}
}

func (a *inProcessCustodyAPI) AckClientCustody(ctx context.Context, req grantclient.AckRequest) (grantclient.AckResponse, error) {
	if a.onBeforeAck != nil {
		a.onBeforeAck(req)
	}

	if a.onBeforeAckErr != nil {
		if preErr := a.onBeforeAckErr(req); preErr != nil {
			return grantclient.AckResponse{}, preErr
		}
	}

	wireReq := custodyAckHTTPRequest{
		GrantID:     encodeCanonicalBase64URL(req.GrantID),
		Generation:  int64(req.Generation),
		BlobHash:    encodeCanonicalBase64URL(req.BlobHash),
		BindingHash: encodeCanonicalBase64URL(req.BindingHash),
		OfferID:     req.OfferID,
	}
	if len(req.ClaimSecret) > 0 {
		wireReq.ClaimSecret = encodeCanonicalBase64URL(req.ClaimSecret)
	}

	if len(req.GuestFrame) > 0 {
		wireReq.GuestFrame = encodeCanonicalBase64URL(req.GuestFrame)
	}

	rec := a.doJSON(ctx, http.MethodPost, "/custody/v1/ack", wireReq)
	if rec.Code == http.StatusConflict && strings.Contains(rec.Body.String(), errCodeRecoveryOfferRequired) {
		return grantclient.AckResponse{}, grantclient.ErrRecoveryOfferRequired
	}

	if rec.Code != http.StatusOK {
		return grantclient.AckResponse{}, fmt.Errorf("%w: ack HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
	}

	if a.onAfterAck != nil {
		if dropErr := a.onAfterAck(req); dropErr != nil {
			return grantclient.AckResponse{}, dropErr
		}
	}

	var wire custodyAckHTTPResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		return grantclient.AckResponse{}, fmt.Errorf("decode ack response: %w", err)
	}

	gid, _ := decodeCanonicalBase64URL(wire.GrantID, grantIDLen)

	resp := grantclient.AckResponse{
		GrantID:     gid,
		Generation:  uint64(wire.Generation),
		State:       string(wire.State),
		Revision:    wire.Revision,
		ExpiresAt:   wire.ExpiresAt,
		WorkitGrant: wire.WorkitGrant,
	}
	if wire.WorkitGrantExpiresAt != nil {
		resp.WorkitGrantExpiresAt = *wire.WorkitGrantExpiresAt
	}

	return resp, nil
}

func (a *inProcessCustodyAPI) OfferClientCustody(ctx context.Context, req grantclient.OfferRequest) (grantclient.OfferResponse, error) {
	rec := a.doJSON(ctx, http.MethodPost, "/custody/v1/offer", custodyOfferHTTPRequest{
		Blob:           encodeCanonicalBase64URL(req.Blob),
		SignerID:       encodeCanonicalBase64URL(req.SignerID),
		Receipt:        encodeCanonicalBase64URL(req.Receipt),
		OwnerPublicKey: encodeCanonicalBase64URL(req.OwnerPublicKey),
		Proposal: custodyProposalHTTP{
			Action:              req.Proposal.Action,
			ClientID:            req.Proposal.ClientID,
			SID:                 req.Proposal.SID,
			AllowedOps:          req.Proposal.AllowedOps,
			ResourceConstraints: req.Proposal.ResourceConstraints,
			MaxCalls:            req.Proposal.MaxCalls,
			Deadline:            req.Proposal.Deadline,
			RequestHash:         encodeCanonicalBase64URL(req.Proposal.RequestHash[:]),
		},
	})
	if rec.Code != http.StatusOK {
		return grantclient.OfferResponse{}, fmt.Errorf("%w: offer HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
	}

	var wire custodyOfferHTTPResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		return grantclient.OfferResponse{}, fmt.Errorf("decode offer response: %w", err)
	}

	bootID, _ := decodeCanonicalBase64URL(wire.BootID, grantseal.IDSize)
	challenge, _ := decodeCanonicalBase64URL(wire.Challenge, grantseal.ChallengeSize)
	guestPub, _ := decodeCanonicalBase64URL(wire.GuestPublicKey, grantseal.PublicKeySize)
	sid, _ := decodeCanonicalBase64URLRange(wire.SignerID, 1, grantseal.MaxSignerIDBytes)
	sig, _ := decodeCanonicalBase64URL(wire.OfferSignature, grantseal.SignatureSize)

	if a.corruptUseSig {
		sig[0] ^= 0xff
	}

	var replTok []byte
	if wire.ReplacementClaimSecret != "" {
		replTok, _ = decodeCanonicalBase64URL(wire.ReplacementClaimSecret, claimSecretBytes)
	}

	return grantclient.OfferResponse{
		OfferID:                wire.OfferID,
		BootID:                 bootID,
		Challenge:              challenge,
		GuestPublicKey:         guestPub,
		OfferExpiry:            wire.OfferExpiry,
		SignerID:               sid,
		OfferSignature:         sig,
		ReplacementClaimSecret: replTok,
	}, nil
}

func (a *inProcessCustodyAPI) UseClientCustody(ctx context.Context, req grantclient.UseRequest) (grantclient.UseResponse, error) {
	rec := a.doJSON(ctx, http.MethodPost, "/custody/v1/use", custodyUseHTTPRequest{
		OfferID:    req.OfferID,
		GuestFrame: encodeCanonicalBase64URL(req.GuestFrame),
	})
	if rec.Code != http.StatusOK {
		return grantclient.UseResponse{}, fmt.Errorf("%w: use HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
	}

	var wire custodyUseHTTPResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		return grantclient.UseResponse{}, fmt.Errorf("decode use response: %w", err)
	}

	if !wire.ReplacementRequired {
		return grantclient.UseResponse{
			ReplacementRequired: false,
			WorkitGrant:         wire.WorkitGrant,
			ExpiresAt:           wire.ExpiresAt,
		}, nil
	}

	gid, _ := decodeCanonicalBase64URL(wire.GrantID, grantIDLen)
	blob, _ := decodeCanonicalBase64URLRange(wire.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
	sid, _ := decodeCanonicalBase64URLRange(wire.SignerID, 1, grantseal.MaxSignerIDBytes)
	sig, _ := decodeCanonicalBase64URL(wire.Receipt, grantseal.SignatureSize)

	return grantclient.UseResponse{
		ReplacementRequired: true,
		ExpiresAt:           wire.ExpiresAt,
		GrantID:             gid,
		Generation:          uint64(wire.Generation),
		Blob:                blob,
		SignerID:            sid,
		Receipt:             sig,
	}, nil
}

func (a *inProcessCustodyAPI) DeleteClientCustodyGrant(ctx context.Context, grantID []byte) error {
	rec := a.doJSON(ctx, http.MethodDelete, "/custody/v1/grants/"+encodeCanonicalBase64URL(grantID), nil)
	if rec.Code == http.StatusNoContent {
		return nil
	}

	if rec.Code == http.StatusNotFound {
		var errPayload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &errPayload) == nil && errPayload.Error == errCodeGrantNotFound {
			return grantclient.ErrGrantNotFound
		}
	}

	return fmt.Errorf("%w: delete HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
}

func (a *inProcessCustodyAPI) ExecuteMCPWithGrant(ctx context.Context, sessionID string, mcpBody []byte, workitGrant string) (grantclient.MCPExecutionResponse, error) {
	sid := sessionID
	if sid == "" {
		initReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`))
		initReq.Header.Set("Authorization", "Bearer "+a.bearer)
		initReq.Header.Set("Content-Type", "application/json")
		initReq.Header.Set("Accept", "application/json")
		initRec := httptest.NewRecorder()
		a.server().Handler().ServeHTTP(initRec, initReq)

		if initRec.Code != http.StatusOK {
			return grantclient.MCPExecutionResponse{}, fmt.Errorf("%w: mcp init HTTP %d", errTestCustodyHTTP, initRec.Code)
		}

		sid = initRec.Header().Get(headerMCPSessionID)
	}

	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", bytes.NewReader(mcpBody))
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(headerMCPSessionID, sid)
	req.Header.Set(headerWorkitGrant, workitGrant)

	rec := httptest.NewRecorder()
	a.server().Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		return grantclient.MCPExecutionResponse{}, fmt.Errorf("%w: mcp post HTTP %d: %s", errTestCustodyHTTP, rec.Code, rec.Body.String())
	}

	return grantclient.MCPExecutionResponse{SessionID: sid, Body: bytes.Clone(rec.Body.Bytes())}, nil
}

// TestSecurityMutation_23_ClientCustodyEndToEndAndCrashSafety implements
// Blue-Team Case 23: full Tier 1A client-custody lifecycle, trust-set & receipt/offer
// verification, exact POST body hash binding on Workit-Grant, single-use handle replay
// rejection, wrong tenant/session rejection, lost/idempotent ACK, crash at every
// transition (pending, exchanging -> boot -> locked, replacement staged -> restart recovery ACK),
// concurrent client serialization, Google read via POST /mcp, and offline SQLite + KEK capture audit.
func TestSecurityMutation_23_ClientCustodyEndToEndAndCrashSafety(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x61, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x62, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x63)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-t1a"}
	bobTenant := TenantKey{Issuer: "https://id.example.test", Subject: "bob-t1a"}
	now := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)

	const (
		sealedGoogleRefresh1 = "rt-aaaa-1111"
		sealedGoogleRefresh2 = "rt-aaaa-2222"
		sharedControlRefresh = "rt-bbbb-1111"
	)

	backends := []struct {
		name     string
		isSQLite bool
	}{
		{name: "memory", isSQLite: false},
		{name: "sqlite", isSQLite: true},
	}

	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			var (
				googleAPICalls  atomic.Int64
				rotateNext      atomic.Bool
				failRefreshNext atomic.Bool
			)

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/google/token":
					_ = r.ParseForm()
					if r.Form.Get("grant_type") == "refresh_token" {
						if failRefreshNext.Swap(false) {
							w.WriteHeader(http.StatusBadRequest)
							_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))

							return
						}

						resp := map[string]any{
							"access_token": "at-aaaa-1",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
						}
						if rotateNext.Swap(false) {
							resp["refresh_token"] = sealedGoogleRefresh2
						}

						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(resp)

						return
					}

					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "at-aaaa-0",
						"refresh_token": sealedGoogleRefresh1,
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
					})

				case r.URL.Path == "/google/userinfo":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"email": "alice-sealed@example.test"})

				case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
					googleAPICalls.Add(1)

					if r.Header.Get(headerWorkitGrant) != "" {
						t.Error("Workit-Grant header leaked to outgoing Google API request")
					}

					if r.Header.Get("Authorization") != "Bearer at-aaaa-1" {
						t.Errorf("unexpected outgoing Google auth header: %q", r.Header.Get("Authorization"))
						w.WriteHeader(http.StatusUnauthorized)

						return
					}

					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"messages": []map[string]string{{"id": "msg-aaa-1", "threadId": "thr-aaa-1"}},
					})

				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockGoogle.Close)

			var (
				store       ProviderTokenStore
				grantStore  GrantStore
				dbPath      string
				sqliteStore *SQLiteTokenStore
			)

			if backend.isSQLite {
				dbPath = filepath.Join(t.TempDir(), "case23.db")

				st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }

				t.Cleanup(func() { _ = st.Close() })
				store = st
				grantStore = st
				sqliteStore = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }
				store = st
				grantStore = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-direct": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-direct",
						JTI:      "jti-alice-1",
					},
					"tok-alice-other-jti": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-direct",
						JTI:      "jti-alice-2",
					},
					"tok-bob-direct": {
						Issuer:   bobTenant.Issuer,
						Subject:  bobTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-direct",
						JTI:      "jti-bob-1",
					},
				},
			}

			newSrv := func(st ProviderTokenStore) *Server {
				s, err := NewServer(Config{
					BaseURL:             "https://workit.example.test",
					ResourceURL:         "https://workit.example.test",
					UpstreamIssuer:      aliceTenant.Issuer,
					MasterKey:           masterKey,
					TokenStore:          st,
					BearerValidator:     validator,
					BrokerSigningKey:    brokerKey,
					EnableClientCustody: true,
					Environment:         "staging",
					GuestSignerKey:      guestPriv,
					GuestSignerID:       guestID,
					GoogleClientID:      "gid-aaa",
					GoogleClientSecret:  "gcred-aaa",
					GoogleAuthURL:       mockGoogle.URL + "/google/auth",
					GoogleTokenURL:      mockGoogle.URL + "/google/token",
					GoogleUserinfoURL:   mockGoogle.URL + "/google/userinfo",
					GoogleAPIEndpoint:   mockGoogle.URL,
					Now:                 func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				t.Cleanup(func() { _ = s.Close() })

				return s
			}

			srv := newSrv(store)

			// 1. Refuse plaintext/non-OS keyring BEFORE consent.
			if _, err := grantclient.NewStore(t.TempDir(), &testClientSeedStore{osBacked: false}); !errors.Is(err, grantclient.ErrUnsupportedSecretStore) {
				t.Fatalf("plaintext SeedStore = %v, want ErrUnsupportedSecretStore", err)
			}

			// 2. Full enrollment via real grantclient.Store + grantclient.Adapter + real Server.
			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("grantclient.NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-direct"}
			trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        trustSet,
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             func() time.Time { return now },
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("grantclient.NewAdapter: %v", err)
			}

			roTrue := true
			var capturedAuthURL string

			enrolled, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-alice-1")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					capturedAuthURL = authURL

					return nil
				},
			})
			if err != nil {
				t.Fatalf("adapter.Enroll: %v", err)
			}

			if !enrolled.Connected || enrolled.Generation != 1 || enrolled.Account != "alice-sealed@example.test" || capturedAuthURL == "" {
				t.Fatalf("unexpected Enroll result: %+v", enrolled)
			}

			grantID, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

			// 3. Idempotent repeated ACK for committed generation 1 returns 200.
			recLocal, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadRecord: %v", err)
			}

			// Verify access-token expires_in (3600s) is NOT mistaken for refresh-token lifetime when
			// refresh_token_expires_in is absent (defaults to 90d ceiling).
			wantDefaultExp := uint64(now.Add(defaultGrantMaxLifetime).Unix())
			if recLocal.ExpiresAt != wantDefaultExp {
				t.Fatalf("default enrollment expires_at = %d, want %d (90d)", recLocal.ExpiresAt, wantDefaultExp)
			}

			if _, ackErr := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID:     grantID,
				Generation:  1,
				BlobHash:    recLocal.BlobHash,
				BindingHash: recLocal.BindingHash,
				ClaimSecret: testFixedBytes(0x99, claimSecretBytes),
			}); ackErr != nil {
				t.Fatalf("idempotent re-ACK failed: %v", ackErr)
			}

			// 4. Claim after ACK MUST return 410 Gone (RAM copy dropped immediately on ACK!).
			if _, _, claimErr := api.ClaimClientCustody(ctx, grantclient.ClaimRequest{
				GrantID:     grantID,
				ClaimSecret: testFixedBytes(0x99, claimSecretBytes),
			}); !errors.Is(claimErr, grantclient.ErrClaimGone) {
				t.Fatalf("claim after ACK = %v, want ErrClaimGone", claimErr)
			}

			// 5. End-to-end Google read via POST /mcp (workit_read) with Workit-Grant!
			readRes, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-direct",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"account": "alice-sealed@example.test",
					"calls": []map[string]any{
						{"id": "m1", "op": "gmail.users.messages.list", "args": map[string]any{}},
					},
				},
			})
			if err != nil {
				t.Fatalf("ExecuteRead Google workit_read: %v", err)
			}

			if !strings.Contains(string(readRes.Body), "msg-aaa-1") {
				t.Fatalf("expected Gmail message in MCP read response, got: %s", string(readRes.Body))
			}

			// 5b. Offline SQLite + KEK capture check WHILE gen 1 is ACTIVE (current),
			//     with Bob's synthetic shared positive control verified through the exact same scanner!
			if backend.isSQLite {
				if putErr := sqliteStore.Put(ctx, StoredCredential{
					Tenant:       bobTenant,
					Provider:     ProviderGoogle,
					Account:      "bob-shared@example.test",
					Scopes:       []string{"openid"},
					RefreshToken: sharedControlRefresh,
					UpdatedAt:    now,
				}); putErr != nil {
					t.Fatalf("Put positive control: %v", putErr)
				}

				assertOfflineSQLiteCustodyClean(
					ctx,
					t,
					dbPath,
					masterKey,
					"case23_active_gen1",
					sharedControlRefresh,
					1,
					&offlineExpectedGrantHead{
						GrantID:      grantID,
						Generation:   1,
						State:        GrantStateCurrent,
						ExpiresAt:    int64(wantDefaultExp),
						PendingUntil: nil,
					},
					[]string{sealedGoogleRefresh1, sealedGoogleRefresh2},
					[][]byte{recLocal.Blob},
				)
			}

			// 6. Exact POST body SHA-256 binding, single-use handle replay rejection, wrong tenant/JTI rejection!
			exactBody := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"workit_read","arguments":{"account":"alice-sealed@example.test","calls":[{"id":"m1","op":"gmail.users.messages.list"}]}}}`)
			exactHash := sha256.Sum256(exactBody)

			ownerPriv, err := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadPrivateKey: %v", err)
			}

			mintHandleFor := func(bodyBytes []byte, reqHash [32]byte) string {
				offerResp, offerErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
					Blob:           recLocal.Blob,
					SignerID:       recLocal.SignerID,
					Receipt:        recLocal.Receipt,
					OwnerPublicKey: ownerPriv.PublicKeyBytes(),
					Proposal: grantseal.OperationProposal{
						Action:              custodyActionMCPRead,
						ClientID:            "cli-direct",
						AllowedOps:          []string{"gmail.users.messages.list"},
						ResourceConstraints: map[string]string{"provider": "google", "account": "alice-sealed@example.test", "tool": "workit_read"},
						MaxCalls:            1,
						Deadline:            uint64(now.Add(30 * time.Second).Unix()),
						RequestHash:         reqHash,
					},
				})
				if offerErr != nil {
					t.Fatalf("OfferClientCustody: %v", offerErr)
				}

				guestPubKey, _ := grantseal.ParsePublicKey(offerResp.GuestPublicKey)
				binding, blobDigest, _ := grantseal.InspectGrant(recLocal.Blob)
				tr := grantseal.GuestOfferTranscript{
					Binding:    binding,
					BlobDigest: blobDigest,
					Proposal: grantseal.OperationProposal{
						Action:              custodyActionMCPRead,
						ClientID:            "cli-direct",
						AllowedOps:          []string{"gmail.users.messages.list"},
						ResourceConstraints: map[string]string{"provider": "google", "account": "alice-sealed@example.test", "tool": "workit_read"},
						MaxCalls:            1,
						Deadline:            uint64(now.Add(30 * time.Second).Unix()),
						RequestHash:         reqHash,
					},
					BootID:         offerResp.BootID,
					Challenge:      offerResp.Challenge,
					GuestPublicKey: guestPubKey,
					OfferExpiry:    offerResp.OfferExpiry,
				}
				tBytes, _ := tr.MarshalBinary()
				dek, _, _ := grantseal.OpenGrantDEK(ownerPriv, recLocal.Blob)
				frame, _ := grantseal.SealGuestUse(guestPubKey, dek, tBytes)
				clear(dek)

				useResp, useErr := api.UseClientCustody(ctx, grantclient.UseRequest{OfferID: offerResp.OfferID, GuestFrame: frame})
				if useErr != nil {
					t.Fatalf("UseClientCustody: %v", useErr)
				}
				_ = bodyBytes

				return useResp.WorkitGrant
			}

			// 6a. Mutating 1 byte of POST body MUST reject handle with 403 and make ZERO provider calls!
			mutatedHandle := mintHandleFor(exactBody, exactHash)
			callsBefore := googleAPICalls.Load()

			mutatedBody := bytes.Replace(exactBody, []byte(`"id":7`), []byte(`"id":8`), 1)
			if _, mutErr := api.ExecuteMCPWithGrant(ctx, readRes.SessionID, mutatedBody, mutatedHandle); mutErr == nil {
				t.Fatal("expected 1-byte mutated POST body to reject Workit-Grant handle")
			}

			if googleAPICalls.Load() != callsBefore {
				t.Fatal("provider API was called despite mutated POST body")
			}

			// 6b. Replaying the exact same handle on exactBody MUST ALSO fail (consumed atomically on first attempt)!
			if _, repErr := api.ExecuteMCPWithGrant(ctx, readRes.SessionID, exactBody, mutatedHandle); repErr == nil {
				t.Fatal("expected consumed Workit-Grant handle replay to fail")
			}

			// 6c. Wrong JTI / wrong tenant MUST reject handle!
			jtiHandle := mintHandleFor(exactBody, exactHash)
			wrongJTIReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", bytes.NewReader(exactBody))
			wrongJTIReq.Header.Set("Authorization", "Bearer tok-alice-other-jti")
			wrongJTIReq.Header.Set("Content-Type", "application/json")
			wrongJTIReq.Header.Set(headerMCPSessionID, readRes.SessionID)
			wrongJTIReq.Header.Set(headerWorkitGrant, jtiHandle)
			wrongJTIRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(wrongJTIRec, wrongJTIReq)

			if wrongJTIRec.Code != http.StatusForbidden {
				t.Fatalf("wrong JTI with Workit-Grant = %d, want 403", wrongJTIRec.Code)
			}

			wrongTenantReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", bytes.NewReader(exactBody))
			wrongTenantReq.Header.Set("Authorization", "Bearer tok-bob-direct")
			wrongTenantReq.Header.Set("Content-Type", "application/json")
			wrongTenantReq.Header.Set(headerMCPSessionID, readRes.SessionID)
			wrongTenantReq.Header.Set(headerWorkitGrant, mintHandleFor(exactBody, exactHash))
			wrongTenantRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(wrongTenantRec, wrongTenantReq)

			if wrongTenantRec.Code != http.StatusNotFound {
				t.Fatalf("wrong tenant probing Alice's MCP session = %d, want 404", wrongTenantRec.Code)
			}

			// 7. Crash transition: replacement staged -> local fsync -> SERVER RESTART drops RAM outbox -> recovery offer ACK!
			rotateNext.Store(true)
			var restartedSrv *Server
			var stagedGen2Blob []byte
			api.onBeforeAck = func(ackReq grantclient.AckRequest) {
				if ackReq.Generation == 2 && len(ackReq.ClaimSecret) > 0 {
					rec2, loadErr := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
					if loadErr != nil {
						t.Fatalf("LoadRecord staged gen 2 before ACK: %v", loadErr)
					}

					if rec2.Generation != 2 || !rec2.PendingAck || len(rec2.Blob) == 0 {
						t.Fatalf("unexpected staged gen 2 local record: gen=%d pending=%v blob_len=%d", rec2.Generation, rec2.PendingAck, len(rec2.Blob))
					}

					stagedGen2Blob = bytes.Clone(rec2.Blob)

					// Offline SQLite + KEK capture check WHILE gen 2 replacement is STAGED (pending)!
					if backend.isSQLite {
						wantPendingSec := now.Add(defaultSealedPendingTTL).Unix()
						assertOfflineSQLiteCustodyClean(
							ctx,
							t,
							dbPath,
							masterKey,
							"case23_staged_gen2",
							sharedControlRefresh,
							1,
							&offlineExpectedGrantHead{
								GrantID:      grantID,
								Generation:   2,
								State:        GrantStatePending,
								ExpiresAt:    int64(wantDefaultExp),
								PendingUntil: &wantPendingSec,
							},
							[]string{sealedGoogleRefresh1, sealedGoogleRefresh2},
							[][]byte{recLocal.Blob, stagedGen2Blob},
						)
					}

					// Simulate server crash & restart AFTER client persisted gen 2 locally!
					_ = srv.Close()
					restartedSrv = newSrv(store)
					api.setServer(restartedSrv)
				}
			}

			rotReadRes, rotErr := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-direct",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"account": "alice-sealed@example.test",
					"calls": []map[string]any{
						{"id": "m2", "op": "gmail.users.messages.list", "args": map[string]any{}},
					},
				},
			})
			api.onBeforeAck = nil

			if rotErr != nil {
				t.Fatalf("ExecuteRead with rotation + server restart recovery ACK: %v", rotErr)
			}

			if !rotReadRes.Rotated || rotReadRes.Generation != 2 || !strings.Contains(string(rotReadRes.Body), "msg-aaa-1") {
				t.Fatalf("unexpected rotation+recovery result: %+v", rotReadRes)
			}

			srv = restartedSrv

			// 8. Concurrent client reads serialized safely under credentialLock + local exclusive flock.
			var wg sync.WaitGroup
			errCh := make(chan error, 4)

			for i := range 4 {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()

					_, runErr := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
						GrantID:    grantID,
						ClientID:   "cli-direct",
						ToolName:   "workit_read",
						AllowedOps: []string{"gmail.users.messages.list"},
						ToolArguments: map[string]any{
							"account": "alice-sealed@example.test",
							"calls": []map[string]any{
								{"id": fmt.Sprintf("c-%d", idx), "op": "gmail.users.messages.list", "args": map[string]any{}},
							},
						},
					})
					if runErr != nil {
						errCh <- runErr
					}
				}(i)
			}

			wg.Wait()
			close(errCh)

			for runErr := range errCh {
				t.Fatalf("concurrent ExecuteRead failed: %v", runErr)
			}

			// 9. Crash transition: exchanging -> server reboot -> LockUnresolvedExchangingGrants -> locked!
			curHead, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
			if err != nil {
				t.Fatalf("GetGrant before exchanging crash: %v", err)
			}

			if _, exErr := grantStore.BeginGrantExchange(ctx, grantExpectedFromHead(aliceTenant, curHead)); exErr != nil {
				t.Fatalf("BeginGrantExchange: %v", exErr)
			}

			// Reboot server: NewServer locks unresolved exchanging rows!
			_ = srv.Close()
			srv = newSrv(store)
			api.setServer(srv)

			lockedHead, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
			if err != nil || lockedHead.State != GrantStateLocked {
				t.Fatalf("head after mid-exchange crash reboot = (%+v, %v), want state=locked", lockedHead, err)
			}

			if _, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-direct",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"calls": []map[string]any{{"id": "m-locked", "op": "gmail.users.messages.list"}},
				},
			}); err == nil {
				t.Fatal("expected ExecuteRead on locked grant head to fail")
			}

			// 10. Offline SQLite + KEK capture check after gen 2 active + locked!
			if len(stagedGen2Blob) == 0 {
				t.Fatal("expected stagedGen2Blob to be captured before recovery ACK")
			}

			if backend.isSQLite {
				assertOfflineSQLiteCustodyClean(
					ctx,
					t,
					dbPath,
					masterKey,
					"case23_locked_gen2",
					sharedControlRefresh,
					1,
					&offlineExpectedGrantHead{
						GrantID:      grantID,
						Generation:   2,
						State:        GrantStateLocked,
						ExpiresAt:    int64(wantDefaultExp),
						PendingUntil: nil,
					},
					[]string{sealedGoogleRefresh1, sealedGoogleRefresh2},
					[][]byte{recLocal.Blob, stagedGen2Blob},
				)
			}

			// 11. Finding 4: Shorter Google refresh_token_expires_in (3600s, 120s, non-positive) and rotation preservation!
			t.Run("provider_refresh_lifetime", func(t *testing.T) {
				var (
					clockMu          sync.Mutex
					curTime          = now
					enrollRefreshTTL atomic.Int64
					rotRefreshTTL    atomic.Int64
					rotNext          atomic.Bool
					emailMode        atomic.Int64
				)

				nowFn := func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()

					return curTime
				}
				setTime := func(ts time.Time) {
					clockMu.Lock()
					curTime = ts
					clockMu.Unlock()
				}

				enrollRefreshTTL.Store(3600)

				mockTTLGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.URL.Path == "/google/token":
						_ = r.ParseForm()

						w.Header().Set("Content-Type", "application/json")

						if r.Form.Get("grant_type") == "refresh_token" {
							resp := map[string]any{
								"access_token": "at-ttl-1",
								"token_type":   "Bearer",
								"expires_in":   1800,
								"scope":        "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
							}
							if rotNext.Swap(false) {
								resp["refresh_token"] = fmt.Sprintf("rt-ttl-rot-%d", emailMode.Add(1))
							}

							if v := rotRefreshTTL.Load(); v != 0 {
								resp["refresh_token_expires_in"] = v
							}

							_ = json.NewEncoder(w).Encode(resp)

							return
						}

						resp := map[string]any{
							"access_token":             "at-ttl-0",
							"refresh_token":            "rt-ttl-init-1111",
							"token_type":               "Bearer",
							"expires_in":               1800,
							"refresh_token_expires_in": enrollRefreshTTL.Load(),
							"scope":                    "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
						}
						_ = json.NewEncoder(w).Encode(resp)

					case r.URL.Path == "/google/userinfo":
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{"email": fmt.Sprintf("alice-ttl-%d@example.test", emailMode.Load())})

					case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{
							"messages": []map[string]string{{"id": "msg-ttl-1", "threadId": "thr-ttl-1"}},
						})

					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(mockTTLGoogle.Close)

				var (
					ttlStore      ProviderTokenStore
					ttlGrantStore GrantStore
				)

				if backend.isSQLite {
					st, stErr := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "ttl.db"), masterKey)
					if stErr != nil {
						t.Fatalf("NewSQLiteTokenStore: %v", stErr)
					}
					st.nowFn = nowFn

					t.Cleanup(func() { _ = st.Close() })
					ttlStore = st
					ttlGrantStore = st
				} else {
					st, stErr := NewMemoryTokenStore(masterKey)
					if stErr != nil {
						t.Fatalf("NewMemoryTokenStore: %v", stErr)
					}
					st.nowFn = nowFn
					ttlStore = st
					ttlGrantStore = st
				}

				ttlSrv, srvErr := NewServer(Config{
					BaseURL:             "https://workit.example.test",
					ResourceURL:         "https://workit.example.test",
					UpstreamIssuer:      aliceTenant.Issuer,
					MasterKey:           masterKey,
					TokenStore:          ttlStore,
					BearerValidator:     validator,
					BrokerSigningKey:    brokerKey,
					EnableClientCustody: true,
					Environment:         "staging",
					GuestSignerKey:      guestPriv,
					GuestSignerID:       guestID,
					GoogleClientID:      "gid-ttl",
					GoogleClientSecret:  "gcred-ttl",
					GoogleAuthURL:       mockTTLGoogle.URL + "/google/auth",
					GoogleTokenURL:      mockTTLGoogle.URL + "/google/token",
					GoogleUserinfoURL:   mockTTLGoogle.URL + "/google/userinfo",
					GoogleAPIEndpoint:   mockTTLGoogle.URL,
					Now:                 nowFn,
				})
				if srvErr != nil {
					t.Fatalf("NewServer(ttl): %v", srvErr)
				}

				t.Cleanup(func() { _ = ttlSrv.Close() })

				ttlLocalStore, lsErr := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
				if lsErr != nil {
					t.Fatalf("NewStore(ttl): %v", lsErr)
				}

				ttlAPI := &inProcessCustodyAPI{srv: ttlSrv, bearer: "tok-alice-direct"}

				ttlAdapter, adErr := grantclient.NewAdapter(grantclient.AdapterConfig{
					Store:           ttlLocalStore,
					API:             ttlAPI,
					TrustSet:        trustSet,
					Environment:     "staging",
					ResourceURL:     "https://workit.example.test",
					ExpectedIssuer:  aliceTenant.Issuer,
					ExpectedSubject: aliceTenant.Subject,
					PollInterval:    time.Millisecond,
					Now:             nowFn,
					ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
				})
				if adErr != nil {
					t.Fatalf("NewAdapter(ttl): %v", adErr)
				}

				// 11a. Synthetic Google refresh_token_expires_in = 3600 -> 1h lifetime (NOT 90d), pending_until = min(5m, 1h) = 5m.
				want1hExpiry := now.Add(3600 * time.Second).Unix()
				want5mPending := now.Add(defaultSealedPendingTTL).Unix()

				var observedPendingUntil *int64
				ttlAPI.onBeforeAck = func(ackReq grantclient.AckRequest) {
					if ackReq.Generation == 1 {
						h, hErr := ttlGrantStore.GetGrant(ctx, aliceTenant, ackReq.GrantID)
						if hErr != nil {
							t.Fatalf("GetGrant pending gen 1: %v", hErr)
						}

						preRec, rErr := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, ackReq.GrantID)
						if rErr != nil {
							t.Fatalf("LoadRecord staged gen 1 before ACK: %v", rErr)
						}

						if preRec.Generation != 1 || !preRec.PendingAck {
							t.Fatalf("pre-ACK gen 1 local record = (gen=%d pending_ack=%v), want gen=1 pending_ack=true", preRec.Generation, preRec.PendingAck)
						}

						preBinding, _, iErr := grantseal.InspectGrant(preRec.Blob)
						if iErr != nil || int64(preBinding.ExpiresAt) != want1hExpiry || int64(preBinding.ExpiresAt) != h.ExpiresAt {
							t.Fatalf("pre-ACK gen 1 GrantBinding.ExpiresAt = %d (err=%v), want %d and head.ExpiresAt=%d", preBinding.ExpiresAt, iErr, want1hExpiry, h.ExpiresAt)
						}

						if h.PendingUntil != nil {
							v := *h.PendingUntil
							observedPendingUntil = &v
						}
					}
				}

				enrolled1h, err := ttlAdapter.Enroll(ctx, grantclient.EnrollRequest{
					Provider: "google",
					Services: []string{"gmail"},
					Readonly: &roTrue,
					OnAuthorizeURL: func(authURL string) error {
						cbRec, _ := runConnectionConsentFlow(ctx, t, ttlSrv, ProviderGoogle, authURL, "code-ttl-1h")
						if cbRec.Code != http.StatusOK {
							return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
						}

						return nil
					},
				})
				ttlAPI.onBeforeAck = nil

				if err != nil {
					t.Fatalf("Enroll with refresh_token_expires_in=3600: %v", err)
				}

				if observedPendingUntil == nil || *observedPendingUntil != want5mPending {
					t.Fatalf("pending_until for 1h grant = %v, want %d", observedPendingUntil, want5mPending)
				}

				gid1h, _ := decodeCanonicalBase64URL(enrolled1h.GrantID, grantIDLen)

				head1h, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gid1h)
				if err != nil {
					t.Fatalf("GetGrant 1h: %v", err)
				}

				if head1h.ExpiresAt != want1hExpiry {
					t.Fatalf("mcp_grant_heads.expires_at = %d, want %d (1h, not 90d)", head1h.ExpiresAt, want1hExpiry)
				}

				rec1h, err := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gid1h)
				if err != nil {
					t.Fatalf("LoadRecord 1h: %v", err)
				}

				b1h, _, err := grantseal.InspectGrant(rec1h.Blob)
				if err != nil || int64(b1h.ExpiresAt) != want1hExpiry {
					t.Fatalf("GrantBinding.ExpiresAt = %d (err=%v), want %d", b1h.ExpiresAt, err, want1hExpiry)
				}

				// 11b. Advance clock by 10m and rotate (provider tries to send longer refresh_token_expires_in = 7200):
				//      rotation MUST preserve the exact original absolute 1h deadline!
				setTime(now.Add(10 * time.Minute))
				rotNext.Store(true)
				rotRefreshTTL.Store(7200)

				rot1h, err := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gid1h,
					ClientID:   "cli-direct",
					ToolName:   "workit_read",
					AllowedOps: []string{"gmail.users.messages.list"},
					ToolArguments: map[string]any{
						"account": "alice-ttl-0@example.test",
						"calls":   []map[string]any{{"id": "ttl-r1", "op": "gmail.users.messages.list"}},
					},
				})
				if err != nil || !rot1h.Rotated || rot1h.Generation != 2 {
					t.Fatalf("rotation with 1h grant = (%+v, %v)", rot1h, err)
				}

				head1hGen2, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gid1h)
				if err != nil || head1hGen2.ExpiresAt != want1hExpiry {
					t.Fatalf("gen 2 mcp_grant_heads.expires_at = %d (err=%v), want preserved %d", head1hGen2.ExpiresAt, err, want1hExpiry)
				}

				rec1hGen2, err := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gid1h)
				if err != nil {
					t.Fatalf("LoadRecord 1h gen 2: %v", err)
				}

				b1hGen2, _, err := grantseal.InspectGrant(rec1hGen2.Blob)
				if err != nil || int64(b1hGen2.ExpiresAt) != want1hExpiry {
					t.Fatalf("gen 2 GrantBinding.ExpiresAt = %d (err=%v), want preserved %d", b1hGen2.ExpiresAt, err, want1hExpiry)
				}

				// 11c. Rotation where provider returns an EVEN SHORTER refresh_token_expires_in = 300s (< remaining 50m):
				//      BOTH nextBinding.ExpiresAt AND mcp_grant_heads.expires_at MUST clamp earlier to now+300s
				//      BEFORE and AFTER replacement ACK!
				rotNext.Store(true)
				rotRefreshTTL.Store(300)

				wantClampedExp := nowFn().Add(300 * time.Second).Unix()
				observedPreAckHead := GrantHead{}
				sawPreAckGen3 := false

				ttlAPI.onBeforeAck = func(ackReq grantclient.AckRequest) {
					if ackReq.Generation == 3 {
						h, hErr := ttlGrantStore.GetGrant(ctx, aliceTenant, ackReq.GrantID)
						if hErr != nil {
							t.Fatalf("GetGrant staged gen 3 before ACK: %v", hErr)
						}

						preRec, rErr := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, ackReq.GrantID)
						if rErr != nil {
							t.Fatalf("LoadRecord staged gen 3 before ACK: %v", rErr)
						}

						if preRec.Generation != 3 || !preRec.PendingAck {
							t.Fatalf("pre-ACK gen 3 local record = (gen=%d pending_ack=%v), want gen=3 pending_ack=true", preRec.Generation, preRec.PendingAck)
						}

						preBinding, _, iErr := grantseal.InspectGrant(preRec.Blob)
						if iErr != nil || int64(preBinding.ExpiresAt) != wantClampedExp || int64(preBinding.ExpiresAt) != h.ExpiresAt {
							t.Fatalf("pre-ACK gen 3 GrantBinding.ExpiresAt = %d (err=%v), want %d and head.ExpiresAt=%d", preBinding.ExpiresAt, iErr, wantClampedExp, h.ExpiresAt)
						}

						observedPreAckHead = h
						sawPreAckGen3 = true
					}
				}

				rotClamped, err := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gid1h,
					ClientID:   "cli-direct",
					ToolName:   "workit_read",
					AllowedOps: []string{"gmail.users.messages.list"},
					ToolArguments: map[string]any{
						"account": "alice-ttl-0@example.test",
						"calls":   []map[string]any{{"id": "ttl-r2", "op": "gmail.users.messages.list"}},
					},
				})
				ttlAPI.onBeforeAck = nil

				if err != nil || !rotClamped.Rotated || rotClamped.Generation != 3 {
					t.Fatalf("rotation clamping earlier = (%+v, %v)", rotClamped, err)
				}

				if !sawPreAckGen3 ||
					observedPreAckHead.Generation != 3 ||
					observedPreAckHead.State != GrantStatePending ||
					observedPreAckHead.ExpiresAt != wantClampedExp ||
					observedPreAckHead.PendingUntil == nil ||
					*observedPreAckHead.PendingUntil != wantClampedExp {
					t.Fatalf(
						"pre-ACK gen 3 mcp_grant_heads = (saw=%v head=%+v), want gen=3 state=pending expires_at=%d pending_until=%d",
						sawPreAckGen3,
						observedPreAckHead,
						wantClampedExp,
						wantClampedExp,
					)
				}

				head1hGen3, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gid1h)
				if err != nil || head1hGen3.Generation != 3 || head1hGen3.State != GrantStateCurrent || head1hGen3.ExpiresAt != wantClampedExp || head1hGen3.PendingUntil != nil {
					t.Fatalf("post-ACK gen 3 mcp_grant_heads = (%+v, %v), want current gen=3 expires_at=%d nil pending_until", head1hGen3, err, wantClampedExp)
				}

				rec1hGen3, err := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gid1h)
				if err != nil {
					t.Fatalf("LoadRecord 1h gen 3: %v", err)
				}

				b1hGen3, _, err := grantseal.InspectGrant(rec1hGen3.Blob)
				if err != nil || int64(b1hGen3.ExpiresAt) != wantClampedExp {
					t.Fatalf("gen 3 GrantBinding.ExpiresAt = %d (err=%v), want clamped %d", b1hGen3.ExpiresAt, err, wantClampedExp)
				}

				// 11c2. Strictly shorter refresh_token_expires_in = 180s with UNCHANGED refresh token and UNCHANGED scopes:
				//       MUST still stage and ACK replacement gen 4 with shortened deadline on BOTH binding and server head!
				rotNext.Store(false)
				rotRefreshTTL.Store(180)

				wantShortOnlyExp := nowFn().Add(180 * time.Second).Unix()
				observedPreAckGen4 := GrantHead{}
				sawPreAckGen4 := false

				ttlAPI.onBeforeAck = func(ackReq grantclient.AckRequest) {
					if ackReq.Generation == 4 {
						h, hErr := ttlGrantStore.GetGrant(ctx, aliceTenant, ackReq.GrantID)
						if hErr != nil {
							t.Fatalf("GetGrant staged gen 4 before ACK: %v", hErr)
						}

						preRec, rErr := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, ackReq.GrantID)
						if rErr != nil {
							t.Fatalf("LoadRecord staged gen 4 before ACK: %v", rErr)
						}

						if preRec.Generation != 4 || !preRec.PendingAck {
							t.Fatalf("pre-ACK gen 4 local record = (gen=%d pending_ack=%v), want gen=4 pending_ack=true", preRec.Generation, preRec.PendingAck)
						}

						preBinding, _, iErr := grantseal.InspectGrant(preRec.Blob)
						if iErr != nil || int64(preBinding.ExpiresAt) != wantShortOnlyExp || int64(preBinding.ExpiresAt) != h.ExpiresAt {
							t.Fatalf("pre-ACK gen 4 GrantBinding.ExpiresAt = %d (err=%v), want %d and head.ExpiresAt=%d", preBinding.ExpiresAt, iErr, wantShortOnlyExp, h.ExpiresAt)
						}

						observedPreAckGen4 = h
						sawPreAckGen4 = true
					}
				}

				rotShortOnly, err := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gid1h,
					ClientID:   "cli-direct",
					ToolName:   "workit_read",
					AllowedOps: []string{"gmail.users.messages.list"},
					ToolArguments: map[string]any{
						"account": "alice-ttl-0@example.test",
						"calls":   []map[string]any{{"id": "ttl-r3", "op": "gmail.users.messages.list"}},
					},
				})
				ttlAPI.onBeforeAck = nil

				if err != nil || !rotShortOnly.Rotated || rotShortOnly.Generation != 4 {
					t.Fatalf("shorter-lifetime-only read = (%+v, %v), want rotated gen=4", rotShortOnly, err)
				}

				if !sawPreAckGen4 ||
					observedPreAckGen4.Generation != 4 ||
					observedPreAckGen4.State != GrantStatePending ||
					observedPreAckGen4.ExpiresAt != wantShortOnlyExp ||
					observedPreAckGen4.PendingUntil == nil ||
					*observedPreAckGen4.PendingUntil != wantShortOnlyExp {
					t.Fatalf(
						"pre-ACK gen 4 mcp_grant_heads = (saw=%v head=%+v), want gen=4 state=pending expires_at=%d pending_until=%d",
						sawPreAckGen4,
						observedPreAckGen4,
						wantShortOnlyExp,
						wantShortOnlyExp,
					)
				}

				head1hGen4, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gid1h)
				if err != nil || head1hGen4.Generation != 4 || head1hGen4.State != GrantStateCurrent || head1hGen4.ExpiresAt != wantShortOnlyExp || head1hGen4.PendingUntil != nil {
					t.Fatalf("post-ACK gen 4 mcp_grant_heads = (%+v, %v), want current gen=4 expires_at=%d", head1hGen4, err, wantShortOnlyExp)
				}

				rec1hGen4, err := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gid1h)
				if err != nil {
					t.Fatalf("LoadRecord 1h gen 4: %v", err)
				}

				b1hGen4, _, err := grantseal.InspectGrant(rec1hGen4.Blob)
				if err != nil || int64(b1hGen4.ExpiresAt) != wantShortOnlyExp {
					t.Fatalf("gen 4 GrantBinding.ExpiresAt = %d (err=%v), want shortened %d", b1hGen4.ExpiresAt, err, wantShortOnlyExp)
				}

				// Equal (180s), longer (7200s), and omitted (0 -> omitted in mock) refresh_token_expires_in with
				// unchanged token and scopes MUST stay on the non-rotating FinishGrantExchange path (gen remains 4).
				for _, keepCase := range []struct {
					label string
					ttl   int64
				}{
					{label: "equal", ttl: 180},
					{label: "longer", ttl: 7200},
					{label: "omitted", ttl: 0},
				} {
					rotNext.Store(false)
					rotRefreshTTL.Store(keepCase.ttl)

					nonRotRes, nonRotErr := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
						GrantID:    gid1h,
						ClientID:   "cli-direct",
						ToolName:   "workit_read",
						AllowedOps: []string{"gmail.users.messages.list"},
						ToolArguments: map[string]any{
							"account": "alice-ttl-0@example.test",
							"calls":   []map[string]any{{"id": "ttl-keep-" + keepCase.label, "op": "gmail.users.messages.list"}},
						},
					})
					if nonRotErr != nil || nonRotRes.Rotated || nonRotRes.Generation != 4 {
						t.Fatalf("non-rotating %s refresh = (%+v, %v), want rotated=false gen=4", keepCase.label, nonRotRes, nonRotErr)
					}

					keepHead, keepErr := ttlGrantStore.GetGrant(ctx, aliceTenant, gid1h)
					if keepErr != nil || keepHead.Generation != 4 || keepHead.State != GrantStateCurrent || keepHead.ExpiresAt != wantShortOnlyExp {
						t.Fatalf("head after %s non-rotating refresh = (%+v, %v), want gen=4 current expires_at=%d", keepCase.label, keepHead, keepErr, wantShortOnlyExp)
					}
				}

				// 11d. Short refresh_token_expires_in = 120s (< 5m pending window): pending_until MUST be capped to grantExpiresAt!
				emailMode.Store(2)
				enrollRefreshTTL.Store(120)
				wantShortExp := nowFn().Add(120 * time.Second).Unix()
				observedPendingUntil = nil

				ttlAPI.onBeforeAck = func(ackReq grantclient.AckRequest) {
					h, hErr := ttlGrantStore.GetGrant(ctx, aliceTenant, ackReq.GrantID)
					if hErr != nil {
						t.Fatalf("GetGrant pending short grant: %v", hErr)
					}

					preRec, rErr := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, ackReq.GrantID)
					if rErr != nil {
						t.Fatalf("LoadRecord pending short grant before ACK: %v", rErr)
					}

					if preRec.Generation != 1 || !preRec.PendingAck {
						t.Fatalf("pre-ACK short grant local record = (gen=%d pending_ack=%v), want gen=1 pending_ack=true", preRec.Generation, preRec.PendingAck)
					}

					preBinding, _, iErr := grantseal.InspectGrant(preRec.Blob)
					if iErr != nil || int64(preBinding.ExpiresAt) != wantShortExp || int64(preBinding.ExpiresAt) != h.ExpiresAt {
						t.Fatalf("pre-ACK short grant GrantBinding.ExpiresAt = %d (err=%v), want %d and head.ExpiresAt=%d", preBinding.ExpiresAt, iErr, wantShortExp, h.ExpiresAt)
					}

					if h.PendingUntil != nil {
						v := *h.PendingUntil
						observedPendingUntil = &v
					}
				}

				enrolledShort, err := ttlAdapter.Enroll(ctx, grantclient.EnrollRequest{
					Provider: "google",
					Services: []string{"gmail"},
					Readonly: &roTrue,
					OnAuthorizeURL: func(authURL string) error {
						cbRec, _ := runConnectionConsentFlow(ctx, t, ttlSrv, ProviderGoogle, authURL, "code-ttl-120s")
						if cbRec.Code != http.StatusOK {
							return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
						}

						return nil
					},
				})
				ttlAPI.onBeforeAck = nil

				if err != nil {
					t.Fatalf("Enroll with refresh_token_expires_in=120: %v", err)
				}

				if observedPendingUntil == nil || *observedPendingUntil != wantShortExp {
					t.Fatalf("pending_until for 120s grant = %v, want capped %d", observedPendingUntil, wantShortExp)
				}

				gidShort, _ := decodeCanonicalBase64URL(enrolledShort.GrantID, grantIDLen)

				headShort, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gidShort)
				if err != nil || headShort.ExpiresAt != wantShortExp {
					t.Fatalf("short grant head expires_at = %d (err=%v), want %d", headShort.ExpiresAt, err, wantShortExp)
				}

				// 11e. Non-positive refresh_token_expires_in = 0 MUST be rejected at enrollment!
				emailMode.Store(3)
				enrollRefreshTTL.Store(0)

				if _, badTTLErr := ttlAdapter.Enroll(ctx, grantclient.EnrollRequest{
					Provider: "google",
					Services: []string{"gmail"},
					Readonly: &roTrue,
					OnAuthorizeURL: func(authURL string) error {
						cbRec, _ := runConnectionConsentFlow(ctx, t, ttlSrv, ProviderGoogle, authURL, "code-ttl-0")
						if cbRec.Code == http.StatusOK {
							return fmt.Errorf("%w: expected non-200 callback for refresh_token_expires_in=0", errTestCustodyHTTP)
						}

						return errTestCustodyHTTP
					},
				}); badTTLErr == nil {
					t.Fatal("expected enrollment with refresh_token_expires_in=0 to fail")
				}
			})
		})
	}
}

// TestSecurityMutation_24_M365ClientCustodyRotationAndReplacementAck implements
// Blue-Team Case 24: exercises BOTH M365 refresh rotation paths (rotated refresh token
// AND confirmed scope change) in Tier 1A client mode, verifying RAM outbox staging,
// withholding Workit-Grant until local durable replacement + ACK, stale generation
// rejection, late ACK rejection after DELETE /custody/v1/grants/{id}, and zero
// M365 refresh token persistence in SQLite.
func TestSecurityMutation_24_M365ClientCustodyRotationAndReplacementAck(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x71, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x72, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x73)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-m365-t1a"}
	bobTenant := TenantKey{Issuer: "https://id.example.test", Subject: "bob-m365-shared"}
	now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)

	const (
		m365Tok1            = "rt-cccc-1111"
		m365Tok2            = "rt-cccc-2222"
		m365SharedControlRT = "rt-dddd-1111"
	)

	for _, isSQLite := range []bool{false, true} {
		name := "memory"
		if isSQLite {
			name = "sqlite"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				refreshStage atomic.Int32
				graphCalls   atomic.Int64
			)

			mockM365 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
					_ = r.ParseForm()
					if r.Form.Get("grant_type") == "authorization_code" {
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token":  "at-cccc-0",
							"refresh_token": m365Tok1,
							"token_type":    "Bearer",
							"expires_in":    3600,
							"scope":         "offline_access Mail.Read Calendars.Read",
						})

						return
					}

					stage := refreshStage.Add(1)
					gotRT := r.Form.Get("refresh_token")

					w.Header().Set("Content-Type", "application/json")

					switch stage {
					case 1:
						if gotRT != m365Tok1 {
							t.Errorf("stage 1 refresh_token = %q, want %q", gotRT, m365Tok1)
						}

						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token":  "at-cccc-1",
							"refresh_token": m365Tok2,
							"token_type":    "Bearer",
							"expires_in":    3600,
							"scope":         "offline_access Mail.Read Calendars.Read",
						})
					case 2:
						if gotRT != m365Tok2 {
							t.Errorf("stage 2 refresh_token = %q, want %q", gotRT, m365Tok2)
						}

						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token": "at-cccc-2",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "offline_access Mail.Read Calendars.Read",
						})
					case 3:
						if gotRT != m365Tok2 {
							t.Errorf("stage 3 refresh_token = %q, want %q", gotRT, m365Tok2)
						}

						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token": "at-cccc-3",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "offline_access Mail.Read",
						})
					default:
						if gotRT != m365Tok2 {
							t.Errorf("stage %d refresh_token = %q, want %q", stage, gotRT, m365Tok2)
						}

						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token": "at-cccc-4",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "offline_access Mail.Read",
						})
					}

				case r.URL.Path == "/m365/me":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"mail": "alice-m365@example.test"})

				case strings.HasPrefix(r.URL.Path, "/graph/me/messages"):
					graphCalls.Add(1)

					if r.Header.Get(headerWorkitGrant) != "" {
						t.Error("Workit-Grant header leaked to outgoing Microsoft Graph request")
					}

					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"value": []map[string]any{
							{"id": "m365-msg-1", "subject": "Quarterly Review"},
						},
					})

				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockM365.Close)

			var (
				store       ProviderTokenStore
				grantStore  GrantStore
				sqliteStore *SQLiteTokenStore
				dbPath      string
			)

			if isSQLite {
				dbPath = filepath.Join(t.TempDir(), "case24.db")

				st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }

				t.Cleanup(func() { _ = st.Close() })
				store = st
				grantStore = st
				sqliteStore = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }
				store = st
				grantStore = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-aaa-1": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-m365",
						JTI:      "jti-m365-1",
					},
				},
			}

			srv, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: true,
				Environment:         "staging",
				GuestSignerKey:      guestPriv,
				GuestSignerID:       guestID,
				M365ClientID:        "mid-aaa",
				M365TenantID:        "organizations",
				M365AuthBaseURL:     mockM365.URL,
				M365GraphMeURL:      mockM365.URL + "/m365/me",
				M365GraphBaseURL:    mockM365.URL + "/graph",
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-aaa-1"}
			trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        trustSet,
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             func() time.Time { return now },
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			// 1. Enroll M365 client-custody grant (gen 1).
			roTrue := true

			enrolled, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "m365",
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, authURL, "code-m365-1")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: m365 callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			})
			if err != nil {
				t.Fatalf("M365 Enroll: %v", err)
			}

			grantID, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

			// 2. Rotation Path 1 (rotated refresh token): manually drive offer + use to verify
			//    Workit-Grant is WITHHELD while gen 2 is staged in RAM outbox, claim redelivers
			//    gen 2, and gen 1 offer is blocked until gen 2 ACK!
			rec1, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadRecord gen 1: %v", err)
			}

			// Offline SQLite + KEK capture check WHILE M365 gen 1 is ACTIVE (current),
			// with synthetic shared positive control verified through the exact same scanner!
			wantM365DefaultExp := now.Add(defaultGrantMaxLifetime).Unix()
			if isSQLite {
				if putErr := sqliteStore.Put(ctx, StoredCredential{
					Tenant:       bobTenant,
					Provider:     ProviderM365,
					Account:      "bob-m365-shared@example.test",
					Scopes:       []string{"Mail.Read"},
					RefreshToken: m365SharedControlRT,
					UpdatedAt:    now,
				}); putErr != nil {
					t.Fatalf("Put M365 positive control: %v", putErr)
				}

				assertOfflineSQLiteCustodyClean(
					ctx,
					t,
					dbPath,
					masterKey,
					"case24_active_gen1",
					m365SharedControlRT,
					1,
					&offlineExpectedGrantHead{
						GrantID:      grantID,
						Generation:   1,
						State:        GrantStateCurrent,
						ExpiresAt:    wantM365DefaultExp,
						PendingUntil: nil,
					},
					[]string{m365Tok1, m365Tok2},
					[][]byte{rec1.Blob},
				)
			}

			ownerPriv, err := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadPrivateKey: %v", err)
			}

			mcpBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"m365_outlook_search","arguments":{"account":"alice-m365@example.test","query":"Review","top":5}}}`)
			mcpHash := sha256.Sum256(mcpBody)
			prop := grantseal.OperationProposal{
				Action:              custodyActionMCPRead,
				ClientID:            "cli-m365",
				AllowedOps:          []string{"m365_outlook_search"},
				ResourceConstraints: map[string]string{"provider": "m365", "account": "alice-m365@example.test", "tool": "m365_outlook_search"},
				MaxCalls:            1,
				Deadline:            uint64(now.Add(30 * time.Second).Unix()),
				RequestHash:         mcpHash,
			}

			offer1, err := api.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           rec1.Blob,
				SignerID:       rec1.SignerID,
				Receipt:        rec1.Receipt,
				OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				Proposal:       prop,
			})
			if err != nil {
				t.Fatalf("Offer gen 1: %v", err)
			}

			gPub1, _ := grantseal.ParsePublicKey(offer1.GuestPublicKey)
			b1, bd1, _ := grantseal.InspectGrant(rec1.Blob)
			t1Bytes, _ := (grantseal.GuestOfferTranscript{
				Binding: b1, BlobDigest: bd1, Proposal: prop,
				BootID: offer1.BootID, Challenge: offer1.Challenge, GuestPublicKey: gPub1, OfferExpiry: offer1.OfferExpiry,
			}).MarshalBinary()
			dek1, _, _ := grantseal.OpenGrantDEK(ownerPriv, rec1.Blob)
			frame1, _ := grantseal.SealGuestUse(gPub1, dek1, t1Bytes)
			clear(dek1)

			use1, err := api.UseClientCustody(ctx, grantclient.UseRequest{OfferID: offer1.OfferID, GuestFrame: frame1})
			if err != nil {
				t.Fatalf("Use gen 1 (rotation path 1): %v", err)
			}

			if !use1.ReplacementRequired || use1.WorkitGrant != "" || use1.Generation != 2 {
				t.Fatalf("expected replacement_required=true gen=2 and withheld workit_grant, got %+v", use1)
			}

			// Offline SQLite + KEK capture check WHILE M365 gen 2 replacement is STAGED (pending)!
			if isSQLite {
				wantM365PendingUntil := now.Add(defaultSealedPendingTTL).Unix()
				assertOfflineSQLiteCustodyClean(
					ctx,
					t,
					dbPath,
					masterKey,
					"case24_staged_gen2",
					m365SharedControlRT,
					1,
					&offlineExpectedGrantHead{
						GrantID:      grantID,
						Generation:   2,
						State:        GrantStatePending,
						ExpiresAt:    wantM365DefaultExp,
						PendingUntil: &wantM365PendingUntil,
					},
					[]string{m365Tok1, m365Tok2},
					[][]byte{rec1.Blob, use1.Blob},
				)
			}

			// Verify RAM outbox redelivers identical gen 2 blob via POST /custody/v1/claim with replacement_claim_secret.
			reclaimed, pending, err := api.ClaimClientCustody(ctx, grantclient.ClaimRequest{
				GrantID:     grantID,
				ClaimSecret: offer1.ReplacementClaimSecret,
			})
			if err != nil || pending || !bytes.Equal(reclaimed.Blob, use1.Blob) {
				t.Fatalf("claim replacement outbox = (pending=%v, match=%v, err=%v)", pending, bytes.Equal(reclaimed.Blob, use1.Blob), err)
			}

			// Stale gen 1 offer MUST be rejected while gen 2 is pending!
			if _, staleOfferErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           rec1.Blob,
				SignerID:       rec1.SignerID,
				Receipt:        rec1.Receipt,
				OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				Proposal:       prop,
			}); staleOfferErr == nil {
				t.Fatal("expected stale gen 1 offer to be rejected while gen 2 is pending")
			}

			// Verify receipt + open W + fsync gen 2 locally + ACK gen 2.
			if verifyErr := grantseal.VerifyReceipt(trustSet, grantseal.Receipt{SignerID: use1.SignerID, Signature: use1.Receipt}, use1.Blob); verifyErr != nil {
				t.Fatalf("verify gen 2 receipt: %v", verifyErr)
			}

			b2, bd2, err := grantseal.InspectGrant(use1.Blob)
			if err != nil || b2.Generation != 2 {
				t.Fatalf("inspect gen 2: (%+v, %v)", b2, err)
			}

			bindHash2, _ := b2.BindingDigest()

			lock, err := localStore.LockGrant(ctx, "https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LockGrant: %v", err)
			}

			if saveErr := localStore.SaveRecordLocked(lock, grantclient.GrantRecord{
				Version: 1, Environment: b2.Environment, ResourceURL: b2.ResourceURL,
				Issuer: b2.Issuer, Subject: b2.Subject, GrantID: grantID, Generation: 2,
				Provider: b2.Provider, Account: b2.Account, Blob: use1.Blob,
				SignerID: use1.SignerID, Receipt: use1.Receipt,
				BlobHash: bd2[:], BindingHash: bindHash2[:], ExpiresAt: b2.ExpiresAt, PendingAck: false,
			}); saveErr != nil {
				t.Fatalf("SaveRecordLocked gen 2: %v", saveErr)
			}
			_ = lock.Unlock()

			// Stale generation 1 ACK MUST be rejected!
			if _, staleAckErr := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID: grantID, Generation: 1, BlobHash: rec1.BlobHash, BindingHash: rec1.BindingHash, ClaimSecret: offer1.ReplacementClaimSecret,
			}); staleAckErr == nil {
				t.Fatal("expected stale generation 1 ACK to be rejected")
			}

			if _, gen2AckErr := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID: grantID, Generation: 2, BlobHash: bd2[:], BindingHash: bindHash2[:], ClaimSecret: offer1.ReplacementClaimSecret,
			}); gen2AckErr != nil {
				t.Fatalf("ACK gen 2: %v", gen2AckErr)
			}

			// Stage 2: Execute M365 read on gen 2 through POST /mcp with Workit-Grant!
			readGen2, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-m365",
				ToolName:   "m365_outlook_search",
				AllowedOps: []string{"m365_outlook_search"},
				ToolArguments: map[string]any{
					"account": "alice-m365@example.test",
					"query":   "Review",
					"top":     5,
				},
			})
			if err != nil {
				t.Fatalf("M365 ExecuteRead gen 2: %v", err)
			}

			if readGen2.Generation != 2 || !strings.Contains(string(readGen2.Body), "Quarterly Review") {
				t.Fatalf("unexpected M365 gen 2 read result: %+v", readGen2)
			}

			// 3. Rotation Path 2 (confirmed scope change without refresh token change):
			//    adapter transparently handles replacement_required (gen 2 -> gen 3), verifies
			//    receipt & opens W, fsyncs gen 3, ACKs gen 3 (receiving withheld Workit-Grant),
			//    and executes gen 3 read with EXACTLY 1 refresh and 1 Graph call!
			refreshesBeforeGen3 := refreshStage.Load()
			graphBeforeGen3 := graphCalls.Load()

			readGen3, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-m365",
				ToolName:   "m365_outlook_search",
				AllowedOps: []string{"m365_outlook_search"},
				ToolArguments: map[string]any{
					"account": "alice-m365@example.test",
					"query":   "Review",
					"top":     5,
				},
			})
			if err != nil {
				t.Fatalf("M365 ExecuteRead gen 3 (scope change rotation): %v", err)
			}

			if !readGen3.Rotated || readGen3.Generation != 3 || !strings.Contains(string(readGen3.Body), "Quarterly Review") {
				t.Fatalf("unexpected M365 scope-change rotation result: %+v", readGen3)
			}

			if gotRefreshes := refreshStage.Load() - refreshesBeforeGen3; gotRefreshes != 1 {
				t.Fatalf("scope-change rotation refreshes = %d, want 1", gotRefreshes)
			}

			if gotGraph := graphCalls.Load() - graphBeforeGen3; gotGraph != 1 {
				t.Fatalf("scope-change rotation Graph calls = %d, want 1", gotGraph)
			}

			// Verify confirmed scopes in gen 3 blob reflect narrowed Mail.Read only.
			rec3, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadRecord gen 3: %v", err)
			}

			b3, _, err := grantseal.InspectGrant(rec3.Blob)
			if err != nil || len(b3.ConfirmedScopes) != 1 || b3.ConfirmedScopes[0] != "Mail.Read" {
				t.Fatalf("gen 3 ConfirmedScopes = %v (err=%v), want [Mail.Read]", b3.ConfirmedScopes, err)
			}

			// Offline SQLite + KEK capture check WHILE gen 3 is ACTIVE (current)!
			if isSQLite {
				assertOfflineSQLiteCustodyClean(
					ctx,
					t,
					dbPath,
					masterKey,
					"case24_active_gen3",
					m365SharedControlRT,
					1,
					&offlineExpectedGrantHead{
						GrantID:      grantID,
						Generation:   3,
						State:        GrantStateCurrent,
						ExpiresAt:    wantM365DefaultExp,
						PendingUntil: nil,
					},
					[]string{m365Tok1, m365Tok2},
					[][]byte{rec1.Blob, use1.Blob, rec3.Blob},
				)
			}

			// 4. DELETE /custody/v1/grants/{id} removes authoritative head and rejects late ACK & offer!
			if err := adapter.DeleteGrant(ctx, grantID); err != nil {
				t.Fatalf("DeleteGrant: %v", err)
			}

			if _, err := grantStore.GetGrant(ctx, aliceTenant, grantID); !errors.Is(err, errGrantNotFound) {
				t.Fatalf("GetGrant after DELETE = %v, want errGrantNotFound", err)
			}

			// Late ACK after deletion MUST be rejected (410 Gone)!
			if _, err := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID: grantID, Generation: 3, BlobHash: rec3.BlobHash, BindingHash: rec3.BindingHash, ClaimSecret: testFixedBytes(0x88, claimSecretBytes),
			}); err == nil {
				t.Fatal("expected late ACK after DELETE to be rejected")
			}

			// Offline SQLite + KEK capture check AFTER deletion as well.
			if isSQLite {
				assertOfflineSQLiteCustodyClean(
					ctx,
					t,
					dbPath,
					masterKey,
					"case24_after_delete",
					m365SharedControlRT,
					0,
					nil,
					[]string{m365Tok1, m365Tok2},
					[][]byte{rec1.Blob, use1.Blob, rec3.Blob},
				)
			}

			// 5. M365 refresh_token_expires_in propagation & validation across M365 refresh paths:
			//    omitted, shorter positive (both rotating and scope/non-token-change), zero, and negative!
			t.Run("m365_refresh_lifetime", func(t *testing.T) {
				var (
					ttlModeMu   sync.Mutex
					includeTTL  bool
					nextTTL     int64
					nextRT      string
					nextScope   = "offline_access Mail.Read Calendars.Read"
					profileMail = "alice-m365-ttl-a@example.test"
				)

				setRefreshBehavior := func(withTTL bool, ttlSec int64, rt string, scope string) {
					ttlModeMu.Lock()
					includeTTL = withTTL
					nextTTL = ttlSec
					nextRT = rt
					nextScope = scope
					ttlModeMu.Unlock()
				}

				setProfileMail := func(mail string) {
					ttlModeMu.Lock()
					profileMail = mail
					ttlModeMu.Unlock()
				}

				mockM365TTL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ttlModeMu.Lock()
					withTTL := includeTTL
					ttlVal := nextTTL
					rtVal := nextRT
					scVal := nextScope
					mailVal := profileMail
					ttlModeMu.Unlock()

					switch {
					case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
						_ = r.ParseForm()

						w.Header().Set("Content-Type", "application/json")

						if r.Form.Get("grant_type") == "authorization_code" {
							_ = json.NewEncoder(w).Encode(map[string]any{
								"access_token":  "at-m365-ttl-0",
								"refresh_token": "rt-m365-ttl-1111",
								"token_type":    "Bearer",
								"expires_in":    3600,
								"scope":         "offline_access Mail.Read Calendars.Read",
							})

							return
						}

						resp := map[string]any{
							"access_token": "at-m365-ttl-1",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        scVal,
						}
						if rtVal != "" {
							resp["refresh_token"] = rtVal
						}

						if withTTL {
							resp["refresh_token_expires_in"] = ttlVal
						}

						_ = json.NewEncoder(w).Encode(resp)

					case r.URL.Path == "/m365/me":
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{"mail": mailVal})

					case strings.HasPrefix(r.URL.Path, "/graph/me/messages"):
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{
							"value": []map[string]any{{"id": "m365-ttl-msg-1", "subject": "TTL Check"}},
						})

					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(mockM365TTL.Close)

				var (
					ttlStore      ProviderTokenStore
					ttlGrantStore GrantStore
				)

				if isSQLite {
					st, stErr := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "case24-ttl.db"), masterKey)
					if stErr != nil {
						t.Fatalf("NewSQLiteTokenStore(m365-ttl): %v", stErr)
					}
					st.nowFn = func() time.Time { return now }

					t.Cleanup(func() { _ = st.Close() })
					ttlStore = st
					ttlGrantStore = st
				} else {
					st, stErr := NewMemoryTokenStore(masterKey)
					if stErr != nil {
						t.Fatalf("NewMemoryTokenStore(m365-ttl): %v", stErr)
					}
					st.nowFn = func() time.Time { return now }
					ttlStore = st
					ttlGrantStore = st
				}

				ttlSrv, srvErr := NewServer(Config{
					BaseURL:             "https://workit.example.test",
					ResourceURL:         "https://workit.example.test",
					UpstreamIssuer:      aliceTenant.Issuer,
					MasterKey:           masterKey,
					TokenStore:          ttlStore,
					BearerValidator:     validator,
					BrokerSigningKey:    brokerKey,
					EnableClientCustody: true,
					Environment:         "staging",
					GuestSignerKey:      guestPriv,
					GuestSignerID:       guestID,
					M365ClientID:        "m365-ttl-cid",
					M365TenantID:        "common",
					M365AuthBaseURL:     mockM365TTL.URL,
					M365GraphBaseURL:    mockM365TTL.URL + "/graph",
					M365GraphMeURL:      mockM365TTL.URL + "/m365/me",
					Now:                 func() time.Time { return now },
				})
				if srvErr != nil {
					t.Fatalf("NewServer(m365-ttl): %v", srvErr)
				}

				t.Cleanup(func() { _ = ttlSrv.Close() })

				ttlLocalStore, lsErr := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
				if lsErr != nil {
					t.Fatalf("NewStore(m365-ttl): %v", lsErr)
				}

				ttlAPI := &inProcessCustodyAPI{srv: ttlSrv, bearer: "tok-aaa-1"}

				ttlAdapter, adErr := grantclient.NewAdapter(grantclient.AdapterConfig{
					Store:           ttlLocalStore,
					API:             ttlAPI,
					TrustSet:        trustSet,
					Environment:     "staging",
					ResourceURL:     "https://workit.example.test",
					ExpectedIssuer:  aliceTenant.Issuer,
					ExpectedSubject: aliceTenant.Subject,
					PollInterval:    time.Millisecond,
					Now:             func() time.Time { return now },
					ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
				})
				if adErr != nil {
					t.Fatalf("NewAdapter(m365-ttl): %v", adErr)
				}

				enrollM365 := func(code string) []byte {
					enr, enrErr := ttlAdapter.Enroll(ctx, grantclient.EnrollRequest{
						Provider: "m365",
						Services: []string{"outlook", "calendar"},
						Readonly: &roTrue,
						OnAuthorizeURL: func(authURL string) error {
							cbRec, _ := runConnectionConsentFlow(ctx, t, ttlSrv, ProviderM365, authURL, code)
							if cbRec.Code != http.StatusOK {
								return fmt.Errorf("%w: m365 ttl callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
							}

							return nil
						},
					})
					if enrErr != nil {
						t.Fatalf("Enroll M365 (%s): %v", code, enrErr)
					}

					gid, decErr := decodeCanonicalBase64URL(enr.GrantID, grantIDLen)
					if decErr != nil {
						t.Fatalf("decode grant id: %v", decErr)
					}

					return gid
				}

				gidA := enrollM365("code-m365-ttl-a")

				// 5a. Omitted refresh_token_expires_in with unchanged token & scopes:
				//     preserves 90d default deadline (does NOT mistake access expires_in=3600) and stays non-rotating.
				setRefreshBehavior(false, 0, "", "offline_access Mail.Read Calendars.Read")

				resOmitted, err := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gidA,
					ClientID:   "cli-m365",
					ToolName:   "m365_outlook_search",
					AllowedOps: []string{"m365_outlook_search"},
					ToolArguments: map[string]any{
						"account": "alice-m365-ttl-a@example.test",
						"query":   "TTL",
						"top":     5,
					},
				})
				if err != nil || resOmitted.Rotated || resOmitted.Generation != 1 {
					t.Fatalf("m365 omitted refresh_token_expires_in = (%+v, %v), want non-rotating gen=1", resOmitted, err)
				}

				headOmitted, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gidA)
				if err != nil || headOmitted.ExpiresAt != wantM365DefaultExp {
					t.Fatalf("m365 omitted head expires_at = %d (err=%v), want %d", headOmitted.ExpiresAt, err, wantM365DefaultExp)
				}

				// 5b. Shorter positive M365 refresh_token_expires_in = 240s on rotating refresh (new RT, expires_in=3600):
				//     BOTH GrantBinding.ExpiresAt AND mcp_grant_heads.expires_at clamp to now+240s before and after ACK!
				setRefreshBehavior(true, 240, "rt-m365-ttl-2222", "offline_access Mail.Read Calendars.Read")

				want240Exp := now.Add(240 * time.Second).Unix()
				var preAckGen2 GrantHead
				sawPreAckGen2 := false

				ttlAPI.onBeforeAck = func(ackReq grantclient.AckRequest) {
					if ackReq.Generation == 2 {
						h, hErr := ttlGrantStore.GetGrant(ctx, aliceTenant, ackReq.GrantID)
						if hErr != nil {
							t.Fatalf("GetGrant m365 staged gen 2: %v", hErr)
						}

						preRec, rErr := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, ackReq.GrantID)
						if rErr != nil {
							t.Fatalf("LoadRecord m365 staged gen 2 before ACK: %v", rErr)
						}

						if preRec.Generation != 2 || !preRec.PendingAck {
							t.Fatalf("m365 pre-ACK gen 2 local record = (gen=%d pending_ack=%v), want gen=2 pending_ack=true", preRec.Generation, preRec.PendingAck)
						}

						preBinding, _, iErr := grantseal.InspectGrant(preRec.Blob)
						if iErr != nil || int64(preBinding.ExpiresAt) != want240Exp || int64(preBinding.ExpiresAt) != h.ExpiresAt {
							t.Fatalf("m365 pre-ACK gen 2 GrantBinding.ExpiresAt = %d (err=%v), want %d and head.ExpiresAt=%d", preBinding.ExpiresAt, iErr, want240Exp, h.ExpiresAt)
						}

						preAckGen2 = h
						sawPreAckGen2 = true
					}
				}

				resShortRot, err := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gidA,
					ClientID:   "cli-m365",
					ToolName:   "m365_outlook_search",
					AllowedOps: []string{"m365_outlook_search"},
					ToolArguments: map[string]any{
						"account": "alice-m365-ttl-a@example.test",
						"query":   "TTL",
						"top":     5,
					},
				})
				ttlAPI.onBeforeAck = nil

				if err != nil || !resShortRot.Rotated || resShortRot.Generation != 2 {
					t.Fatalf("m365 shorter rotating refresh = (%+v, %v), want rotated gen=2", resShortRot, err)
				}

				if !sawPreAckGen2 || preAckGen2.State != GrantStatePending || preAckGen2.ExpiresAt != want240Exp || preAckGen2.PendingUntil == nil || *preAckGen2.PendingUntil != want240Exp {
					t.Fatalf("m365 pre-ACK gen 2 head = (saw=%v %+v), want pending expires_at=%d pending_until=%d", sawPreAckGen2, preAckGen2, want240Exp, want240Exp)
				}

				head240, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gidA)
				if err != nil || head240.State != GrantStateCurrent || head240.Generation != 2 || head240.ExpiresAt != want240Exp {
					t.Fatalf("m365 post-ACK gen 2 head = (%+v, %v), want current gen=2 expires_at=%d", head240, err, want240Exp)
				}

				rec240, err := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gidA)
				if err != nil {
					t.Fatalf("LoadRecord m365 gen 2: %v", err)
				}

				b240, _, err := grantseal.InspectGrant(rec240.Blob)
				if err != nil || int64(b240.ExpiresAt) != want240Exp {
					t.Fatalf("m365 gen 2 binding expires_at = %d (err=%v), want %d", b240.ExpiresAt, err, want240Exp)
				}

				// 5c. Shorter positive M365 refresh_token_expires_in = 120s WITHOUT refresh token rotation
				//     (same RT omitted, scopes narrowed): clamps BOTH binding and server head to now+120s!
				setRefreshBehavior(true, 120, "", "offline_access Mail.Read")

				want120Exp := now.Add(120 * time.Second).Unix()
				var preAckGen3 GrantHead
				sawPreAckGen3 := false

				ttlAPI.onBeforeAck = func(ackReq grantclient.AckRequest) {
					if ackReq.Generation == 3 {
						h, hErr := ttlGrantStore.GetGrant(ctx, aliceTenant, ackReq.GrantID)
						if hErr != nil {
							t.Fatalf("GetGrant m365 staged gen 3: %v", hErr)
						}

						preRec, rErr := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, ackReq.GrantID)
						if rErr != nil {
							t.Fatalf("LoadRecord m365 staged gen 3 before ACK: %v", rErr)
						}

						if preRec.Generation != 3 || !preRec.PendingAck {
							t.Fatalf("m365 pre-ACK gen 3 local record = (gen=%d pending_ack=%v), want gen=3 pending_ack=true", preRec.Generation, preRec.PendingAck)
						}

						preBinding, _, iErr := grantseal.InspectGrant(preRec.Blob)
						if iErr != nil || int64(preBinding.ExpiresAt) != want120Exp || int64(preBinding.ExpiresAt) != h.ExpiresAt {
							t.Fatalf("m365 pre-ACK gen 3 GrantBinding.ExpiresAt = %d (err=%v), want %d and head.ExpiresAt=%d", preBinding.ExpiresAt, iErr, want120Exp, h.ExpiresAt)
						}

						preAckGen3 = h
						sawPreAckGen3 = true
					}
				}

				resShortScope, err := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gidA,
					ClientID:   "cli-m365",
					ToolName:   "m365_outlook_search",
					AllowedOps: []string{"m365_outlook_search"},
					ToolArguments: map[string]any{
						"account": "alice-m365-ttl-a@example.test",
						"query":   "TTL",
						"top":     5,
					},
				})
				ttlAPI.onBeforeAck = nil

				if err != nil || !resShortScope.Rotated || resShortScope.Generation != 3 {
					t.Fatalf("m365 shorter scope-change refresh = (%+v, %v), want rotated gen=3", resShortScope, err)
				}

				if !sawPreAckGen3 || preAckGen3.State != GrantStatePending || preAckGen3.ExpiresAt != want120Exp || preAckGen3.PendingUntil == nil || *preAckGen3.PendingUntil != want120Exp {
					t.Fatalf("m365 pre-ACK gen 3 head = (saw=%v %+v), want pending expires_at=%d pending_until=%d", sawPreAckGen3, preAckGen3, want120Exp, want120Exp)
				}

				head120, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gidA)
				if err != nil || head120.State != GrantStateCurrent || head120.Generation != 3 || head120.ExpiresAt != want120Exp {
					t.Fatalf("m365 gen 3 head = (%+v, %v), want current gen=3 expires_at=%d", head120, err, want120Exp)
				}

				rec120, err := ttlLocalStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gidA)
				if err != nil {
					t.Fatalf("LoadRecord m365 gen 3: %v", err)
				}

				b120, _, err := grantseal.InspectGrant(rec120.Blob)
				if err != nil || int64(b120.ExpiresAt) != want120Exp {
					t.Fatalf("m365 gen 3 binding expires_at = %d (err=%v), want %d", b120.ExpiresAt, err, want120Exp)
				}

				// 5d. M365 refresh_token_expires_in = 0 (with access expires_in = 3600) MUST fail exchange & lock grant!
				setRefreshBehavior(true, 0, "rt-m365-ttl-3333", "offline_access Mail.Read")

				if _, zeroErr := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gidA,
					ClientID:   "cli-m365",
					ToolName:   "m365_outlook_search",
					AllowedOps: []string{"m365_outlook_search"},
					ToolArguments: map[string]any{
						"account": "alice-m365-ttl-a@example.test",
						"query":   "TTL",
						"top":     5,
					},
				}); zeroErr == nil {
					t.Fatal("expected M365 refresh with refresh_token_expires_in=0 to fail")
				}

				headAfterZero, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gidA)
				if err != nil || headAfterZero.State != GrantStateLocked || headAfterZero.PendingUntil != nil {
					t.Fatalf("m365 head after refresh_token_expires_in=0 = (%+v, %v), want state=locked", headAfterZero, err)
				}

				// 5e. Fresh M365 grant with negative refresh_token_expires_in = -60 (access expires_in = 3600)
				//     MUST fail exchange & lock grant cleanly!
				setProfileMail("alice-m365-ttl-b@example.test")
				gidB := enrollM365("code-m365-ttl-b")

				setRefreshBehavior(true, -60, "", "offline_access Mail.Read Calendars.Read")

				if _, negErr := ttlAdapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gidB,
					ClientID:   "cli-m365",
					ToolName:   "m365_outlook_search",
					AllowedOps: []string{"m365_outlook_search"},
					ToolArguments: map[string]any{
						"account": "alice-m365-ttl-b@example.test",
						"query":   "TTL",
						"top":     5,
					},
				}); negErr == nil {
					t.Fatal("expected M365 refresh with negative refresh_token_expires_in=-60 to fail")
				}

				headAfterNeg, err := ttlGrantStore.GetGrant(ctx, aliceTenant, gidB)
				if err != nil || headAfterNeg.State != GrantStateLocked || headAfterNeg.PendingUntil != nil {
					t.Fatalf("m365 head after refresh_token_expires_in=-60 = (%+v, %v), want state=locked", headAfterNeg, err)
				}
			})
		})
	}
}

type offlineCaptureNeedle struct {
	label string
	raw   []byte
}

type offlineGrantHeadSnapshot struct {
	GrantID      []byte
	Generation   int64
	State        GrantState
	ExpiresAt    int64
	PendingUntil *int64
}

type offlineExpectedGrantHead struct {
	GrantID      []byte
	Generation   int64
	State        GrantState
	ExpiresAt    int64
	PendingUntil *int64
}

type offlineCaptureReport struct {
	matchedRaw       map[string]bool
	matchedDecrypted map[string]bool
	grantHeadCount   int
	grantHeads       []offlineGrantHeadSnapshot
	walPresent       bool
}

func matchNeedleInBytes(haystack, needle []byte) bool {
	if len(needle) == 0 || len(haystack) == 0 {
		return false
	}

	if bytes.Contains(haystack, needle) {
		return true
	}

	b64RawURL := []byte(base64.RawURLEncoding.EncodeToString(needle))
	if bytes.Contains(haystack, b64RawURL) {
		return true
	}

	b64Std := []byte(base64.StdEncoding.EncodeToString(needle))

	return bytes.Contains(haystack, b64Std)
}

func inspectOfflineSQLiteCapture(
	ctx context.Context,
	t *testing.T,
	dbPath string,
	masterKey []byte,
	needles []offlineCaptureNeedle,
) offlineCaptureReport {
	t.Helper()

	dbRaw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("offline capture read sqlite db %s: %v", dbPath, err)
	}

	if len(dbRaw) == 0 {
		t.Fatalf("offline capture sqlite db %s is empty", dbPath)
	}

	snapDir := t.TempDir()
	snapDB := filepath.Join(snapDir, "capture.db")

	if writeErr := os.WriteFile(snapDB, dbRaw, 0o600); writeErr != nil {
		t.Fatalf("write offline snapshot db: %v", writeErr)
	}

	var (
		walRaw     []byte
		walPresent bool
	)

	walPath := dbPath + "-wal"

	walData, walErr := os.ReadFile(walPath)
	switch {
	case walErr == nil:
		walRaw = walData
		walPresent = true

		if writeErr := os.WriteFile(snapDB+"-wal", walRaw, 0o600); writeErr != nil {
			t.Fatalf("write offline snapshot wal: %v", writeErr)
		}
	case errors.Is(walErr, os.ErrNotExist):
		// WAL file may legitimately not exist if no uncommitted/uncheckpointed WAL exists.
	default:
		t.Fatalf("offline capture read sqlite wal %s: %v", walPath, walErr)
	}

	report := offlineCaptureReport{
		matchedRaw:       make(map[string]bool, len(needles)),
		matchedDecrypted: make(map[string]bool, len(needles)),
		walPresent:       walPresent,
	}

	for _, n := range needles {
		if matchNeedleInBytes(dbRaw, n.raw) || matchNeedleInBytes(walRaw, n.raw) {
			report.matchedRaw[n.label] = true
		}
	}

	offlineDB, err := sql.Open("sqlite", snapDB)
	if err != nil {
		t.Fatalf("open offline sqlite snapshot: %v", err)
	}
	defer func() { _ = offlineDB.Close() }()

	headRows, headErr := offlineDB.QueryContext(ctx, `SELECT grant_id, generation, state, expires_at, pending_until FROM mcp_grant_heads`)
	if headErr != nil {
		t.Fatalf("offline snapshot query mcp_grant_heads: %v", headErr)
	}
	defer func() { _ = headRows.Close() }()

	for headRows.Next() {
		var (
			gid          []byte
			gen          int64
			stateStr     string
			expiresAt    int64
			pendingUntil sql.NullInt64
		)
		if scanErr := headRows.Scan(&gid, &gen, &stateStr, &expiresAt, &pendingUntil); scanErr != nil {
			t.Fatalf("offline snapshot scan mcp_grant_heads: %v", scanErr)
		}

		var pendingPtr *int64

		if pendingUntil.Valid {
			v := pendingUntil.Int64
			pendingPtr = &v
		}

		report.grantHeads = append(report.grantHeads, offlineGrantHeadSnapshot{
			GrantID:      bytes.Clone(gid),
			Generation:   gen,
			State:        GrantState(stateStr),
			ExpiresAt:    expiresAt,
			PendingUntil: pendingPtr,
		})
	}

	if headRowsErr := headRows.Err(); headRowsErr != nil {
		t.Fatalf("offline snapshot iterate mcp_grant_heads: %v", headRowsErr)
	}

	report.grantHeadCount = len(report.grantHeads)

	tokenStoreKey, err := deriveSubkey(masterKey, "workit-mcp:tokenstore")
	if err != nil {
		t.Fatalf("offline snapshot derive tokenstore subkey: %v", err)
	}

	rows, err := offlineDB.QueryContext(ctx, `SELECT issuer, subject, provider, account, refresh_token_ct FROM mcp_provider_tokens`)
	if err != nil {
		t.Fatalf("offline snapshot query mcp_provider_tokens: %v", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			issuer   string
			subject  string
			provider string
			account  string
			ct       []byte
		)
		if scanErr := rows.Scan(&issuer, &subject, &provider, &account, &ct); scanErr != nil {
			t.Fatalf("offline snapshot scan mcp_provider_tokens: %v", scanErr)
		}

		aad := credentialAAD(TenantKey{Issuer: issuer, Subject: subject}, Provider(provider), account)

		plain, decErr := decryptWithAAD(tokenStoreKey, aad, ct)
		if decErr != nil {
			t.Fatalf("offline snapshot decrypt mcp_provider_tokens row (%s/%s/%s): %v", subject, provider, account, decErr)
		}

		for _, n := range needles {
			if matchNeedleInBytes(plain, n.raw) {
				report.matchedDecrypted[n.label] = true
			}
		}
	}

	if rowsErr := rows.Err(); rowsErr != nil {
		t.Fatalf("offline snapshot iterate mcp_provider_tokens: %v", rowsErr)
	}

	return report
}

func assertOfflineSQLiteCustodyClean(
	ctx context.Context,
	t *testing.T,
	dbPath string,
	masterKey []byte,
	phase string,
	sharedPositiveToken string,
	wantGrantHeads int,
	wantHead *offlineExpectedGrantHead,
	forbiddenRefreshTokens []string,
	forbiddenBlobs [][]byte,
) {
	t.Helper()

	if sharedPositiveToken == "" {
		t.Fatalf("[%s] offline capture requires non-empty shared positive control token", phase)
	}

	if len(forbiddenRefreshTokens) == 0 {
		t.Fatalf("[%s] offline capture requires at least one expected forbidden refresh token", phase)
	}

	if len(forbiddenBlobs) == 0 {
		t.Fatalf("[%s] offline capture requires at least one expected forbidden blob", phase)
	}

	const posLabel = "shared_positive_control"

	needles := make([]offlineCaptureNeedle, 0, 1+len(forbiddenRefreshTokens)+len(forbiddenBlobs)*4)
	needles = append(needles, offlineCaptureNeedle{label: posLabel, raw: []byte(sharedPositiveToken)})

	var forbiddenLabels []string

	for i, rt := range forbiddenRefreshTokens {
		if rt == "" {
			t.Fatalf("[%s] offline capture forbidden refresh token[%d] is empty", phase, i)
		}

		lbl := fmt.Sprintf("refresh_%d", i)
		needles = append(needles, offlineCaptureNeedle{label: lbl, raw: []byte(rt)})
		forbiddenLabels = append(forbiddenLabels, lbl)
	}

	for i, blob := range forbiddenBlobs {
		if len(blob) == 0 {
			t.Fatalf("[%s] offline capture expected forbidden blob[%d] is empty", phase, i)
		}

		fullLbl := fmt.Sprintf("blob_%d_full", i)
		needles = append(needles, offlineCaptureNeedle{label: fullLbl, raw: blob})
		forbiddenLabels = append(forbiddenLabels, fullLbl)

		const fragLen = 32
		if len(blob) >= fragLen*3 {
			mid := len(blob) / 2
			frags := []struct {
				suffix string
				slice  []byte
			}{
				{"head", blob[:fragLen]},
				{"mid", blob[mid : mid+fragLen]},
				{"tail", blob[len(blob)-fragLen:]},
			}

			for _, f := range frags {
				lbl := fmt.Sprintf("blob_%d_%s", i, f.suffix)
				needles = append(needles, offlineCaptureNeedle{label: lbl, raw: f.slice})
				forbiddenLabels = append(forbiddenLabels, lbl)
			}
		}
	}

	report := inspectOfflineSQLiteCapture(ctx, t, dbPath, masterKey, needles)

	if !report.matchedDecrypted[posLabel] {
		t.Fatalf("[%s] offline SQLite+WAL+KEK positive control FAILED to recover shared credential token", phase)
	}

	if report.grantHeadCount != wantGrantHeads {
		t.Fatalf("[%s] offline snapshot grant head count = %d, want exact %d", phase, report.grantHeadCount, wantGrantHeads)
	}

	if wantHead != nil {
		matched := false

		for _, got := range report.grantHeads {
			if bytes.Equal(got.GrantID, wantHead.GrantID) {
				pendingMatch := (got.PendingUntil == nil && wantHead.PendingUntil == nil) ||
					(got.PendingUntil != nil && wantHead.PendingUntil != nil && *got.PendingUntil == *wantHead.PendingUntil)

				if got.Generation != wantHead.Generation ||
					got.State != wantHead.State ||
					got.ExpiresAt != wantHead.ExpiresAt ||
					!pendingMatch {
					t.Fatalf(
						"[%s] offline snapshot mcp_grant_heads row = (gen=%d state=%q expires_at=%d pending_until=%v), want (gen=%d state=%q expires_at=%d pending_until=%v)",
						phase,
						got.Generation,
						got.State,
						got.ExpiresAt,
						formatOptionalInt64(got.PendingUntil),
						wantHead.Generation,
						wantHead.State,
						wantHead.ExpiresAt,
						formatOptionalInt64(wantHead.PendingUntil),
					)
				}

				matched = true

				break
			}
		}

		if !matched {
			t.Fatalf("[%s] offline snapshot mcp_grant_heads missing expected grant_id row (rows=%+v)", phase, report.grantHeads)
		}
	}

	for _, lbl := range forbiddenLabels {
		if report.matchedRaw[lbl] || report.matchedDecrypted[lbl] {
			t.Fatalf("[%s] offline SQLite+WAL+KEK capture leaked forbidden sealed material %q (raw=%v decrypted=%v)", phase, lbl, report.matchedRaw[lbl], report.matchedDecrypted[lbl])
		}
	}
}

func formatOptionalInt64(v *int64) string {
	if v == nil {
		return "<nil>"
	}

	return fmt.Sprintf("%d", *v)
}

type faultInjectingGrantStore struct {
	ProviderTokenStore
	oauthStateStore
	GrantStore
	failFinishErr error
	failStageErr  error
}

func (f *faultInjectingGrantStore) FinishGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if f.failFinishErr != nil {
		return GrantHead{}, f.failFinishErr
	}

	head, err := f.GrantStore.FinishGrantExchange(ctx, expected)
	if err != nil {
		return GrantHead{}, fmt.Errorf("fault store finish grant exchange: %w", err)
	}

	return head, nil
}

func (f *faultInjectingGrantStore) StageGrantReplacement(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
	nextExpiresAt int64,
	pendingUntil int64,
) (GrantHead, error) {
	if f.failStageErr != nil {
		return GrantHead{}, f.failStageErr
	}

	head, err := f.GrantStore.StageGrantReplacement(ctx, expected, nextGeneration, nextBlobHash, nextBindingHash, nextExpiresAt, pendingUntil)
	if err != nil {
		return GrantHead{}, fmt.Errorf("fault store stage grant replacement: %w", err)
	}

	return head, nil
}

func TestClientCustodyFinding1_CommittedAckLostResponseAndFinalSaveRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x81, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x82, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x83)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-f1"}
	bobTenant := TenantKey{Issuer: "https://id.example.test", Subject: "bob-f1"}
	now := time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)

	for _, isSQLite := range []bool{false, true} {
		name := "memory"
		if isSQLite {
			name = "sqlite"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var rotateNext atomic.Bool

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/google/token":
					_ = r.ParseForm()
					if r.Form.Get("grant_type") == "refresh_token" {
						resp := map[string]any{
							"access_token": "at-f1-1",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
						}
						if rotateNext.Swap(false) {
							resp["refresh_token"] = "rt-f1-2222"
						}

						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(resp)

						return
					}

					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "at-f1-0",
						"refresh_token": "rt-f1-1111",
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
					})

				case r.URL.Path == "/google/userinfo":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"email": "alice-f1@example.test"})

				case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"messages": []map[string]string{{"id": "msg-f1-1", "threadId": "thr-f1-1"}},
					})

				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockGoogle.Close)

			var (
				store      ProviderTokenStore
				grantStore GrantStore
			)

			if isSQLite {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "f1.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }

				t.Cleanup(func() { _ = st.Close() })
				store = st
				grantStore = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }
				store = st
				grantStore = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-f1": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-f1",
						JTI:      "jti-alice-f1",
					},
					"tok-bob-f1": {
						Issuer:   bobTenant.Issuer,
						Subject:  bobTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-f1",
						JTI:      "jti-bob-f1",
					},
				},
			}

			srv, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: true,
				Environment:         "staging",
				GuestSignerKey:      guestPriv,
				GuestSignerID:       guestID,
				GoogleClientID:      "gid-f1",
				GoogleClientSecret:  "gcred-f1",
				GoogleAuthURL:       mockGoogle.URL + "/google/auth",
				GoogleTokenURL:      mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:   mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:   mockGoogle.URL,
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-f1"}
			trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        trustSet,
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             func() time.Time { return now },
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			// 1. Initial enrollment (gen 1): server commits ACK -> HTTP 200 lost!
			api.onAfterAck = func(req grantclient.AckRequest) error {
				if req.Generation == 1 && len(req.ClaimSecret) > 0 {
					return errTestAckDropped
				}

				return nil
			}

			roTrue := true
			if _, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-f1-1")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			}); !errors.Is(enrollErr, errTestAckDropped) {
				t.Fatalf("Enroll with lost HTTP 200 = %v, want errTestAckDropped", enrollErr)
			}
			api.onAfterAck = nil

			recs, err := localStore.ListRecords("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject)
			if err != nil || len(recs) != 1 || !recs[0].PendingAck || recs[0].Generation != 1 {
				t.Fatalf("local records after lost gen 1 ACK = (%+v, %v), want 1 pending gen 1 record", recs, err)
			}

			grantID := recs[0].GrantID
			recGen1 := recs[0]

			head1, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
			if err != nil || head1.State != GrantStateCurrent || head1.Generation != 1 {
				t.Fatalf("server head after lost gen 1 ACK = (%+v, %v), want current gen 1", head1, err)
			}

			// RecoverPendingAck reconciles already-committed gen 1 head and clears PendingAck durably!
			recovered1, err := adapter.RecoverPendingAck(ctx, grantID, "cli-f1")
			if err != nil || recovered1.PendingAck || recovered1.Generation != 1 {
				t.Fatalf("RecoverPendingAck gen 1 = (%+v, %v), want PendingAck=false gen=1", recovered1, err)
			}

			reloaded1, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil || reloaded1.PendingAck {
				t.Fatalf("reloaded gen 1 after RecoverPendingAck = (pending=%v, err=%v), want pending=false", reloaded1.PendingAck, err)
			}

			// 2. Gen 1 interrupted local final save (PendingAck=true on disk while server is current):
			//    ExecuteRead reconciles cleanly, clears PendingAck durably, and completes the read!
			lock, err := localStore.LockGrant(ctx, "https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LockGrant gen 1: %v", err)
			}

			reloaded1.PendingAck = true
			if saveErr := localStore.SaveRecordLocked(lock, reloaded1); saveErr != nil {
				t.Fatalf("SaveRecordLocked pending gen 1: %v", saveErr)
			}
			_ = lock.Unlock()

			read1, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-f1",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"account": "alice-f1@example.test",
					"calls":   []map[string]any{{"id": "r1", "op": "gmail.users.messages.list"}},
				},
			})
			if err != nil || !strings.Contains(string(read1.Body), "msg-f1-1") {
				t.Fatalf("ExecuteRead reconciling pending gen 1 = (%+v, %v)", read1, err)
			}

			reloaded1, err = localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil || reloaded1.PendingAck {
				t.Fatalf("reloaded gen 1 after ExecuteRead = (pending=%v, err=%v), want pending=false", reloaded1.PendingAck, err)
			}

			// 3. Replacement (gen 2): server commits replacement ACK -> HTTP 200 lost!
			rotateNext.Store(true)
			api.onAfterAck = func(req grantclient.AckRequest) error {
				if req.Generation == 2 && len(req.ClaimSecret) > 0 {
					return errTestAckDropped
				}

				return nil
			}

			if _, rotErr := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-f1",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"account": "alice-f1@example.test",
					"calls":   []map[string]any{{"id": "r2", "op": "gmail.users.messages.list"}},
				},
			}); !errors.Is(rotErr, errTestAckDropped) {
				t.Fatalf("ExecuteRead with lost gen 2 ACK = %v, want errTestAckDropped", rotErr)
			}
			api.onAfterAck = nil

			recGen2, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil || !recGen2.PendingAck || recGen2.Generation != 2 {
				t.Fatalf("local record after lost gen 2 ACK = (gen=%d pending=%v err=%v), want gen=2 pending=true", recGen2.Generation, recGen2.PendingAck, err)
			}

			head2, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
			if err != nil || head2.State != GrantStateCurrent || head2.Generation != 2 {
				t.Fatalf("server head after lost gen 2 ACK = (%+v, %v), want current gen 2", head2, err)
			}

			// RecoverPendingAck reconciles already-committed gen 2 head!
			recovered2, err := adapter.RecoverPendingAck(ctx, grantID, "cli-f1")
			if err != nil || recovered2.PendingAck || recovered2.Generation != 2 {
				t.Fatalf("RecoverPendingAck gen 2 = (%+v, %v), want PendingAck=false gen=2", recovered2, err)
			}

			// 4. Gen 2 interrupted local final save -> ExecuteRead reconciles cleanly and succeeds!
			lock2, err := localStore.LockGrant(ctx, "https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LockGrant gen 2: %v", err)
			}

			recovered2.PendingAck = true
			if saveErr := localStore.SaveRecordLocked(lock2, recovered2); saveErr != nil {
				t.Fatalf("SaveRecordLocked pending gen 2: %v", saveErr)
			}
			_ = lock2.Unlock()

			read2, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-f1",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"account": "alice-f1@example.test",
					"calls":   []map[string]any{{"id": "r2b", "op": "gmail.users.messages.list"}},
				},
			})
			if err != nil || read2.Generation != 2 || !strings.Contains(string(read2.Body), "msg-f1-1") {
				t.Fatalf("ExecuteRead reconciling pending gen 2 = (%+v, %v)", read2, err)
			}

			reloaded2, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil || reloaded2.PendingAck {
				t.Fatalf("reloaded gen 2 after ExecuteRead = (pending=%v, err=%v), want pending=false", reloaded2.PendingAck, err)
			}

			// 5. Negative security checks: stale gen 1, mismatched digests, wrong owner, locked, deleted MUST ALL fail!
			ownerPriv, err := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadPrivateKey: %v", err)
			}

			var gen1Digest [grantseal.DigestSize]byte
			copy(gen1Digest[:], recGen1.BlobHash)

			// 5a. Stale gen 1 recovery offer against current gen 2 MUST be rejected.
			if _, staleErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           recGen1.Blob,
				SignerID:       recGen1.SignerID,
				Receipt:        recGen1.Receipt,
				OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				Proposal: grantseal.OperationProposal{
					Action:              custodyActionAckReplace,
					ClientID:            "cli-f1",
					AllowedOps:          []string{custodyOpAck},
					ResourceConstraints: map[string]string{"provider": "google", "account": "alice-f1@example.test"},
					MaxCalls:            1,
					Deadline:            uint64(now.Add(30 * time.Second).Unix()),
					RequestHash:         gen1Digest,
				},
			}); staleErr == nil {
				t.Fatal("expected stale gen 1 recovery offer against current gen 2 to fail")
			}

			// 5b. Mismatched blob_hash on recovery ACK MUST fail.
			var gen2Digest [grantseal.DigestSize]byte
			copy(gen2Digest[:], reloaded2.BlobHash)

			badDigest := gen2Digest
			badDigest[0] ^= 0xff

			if _, badOfferErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           reloaded2.Blob,
				SignerID:       reloaded2.SignerID,
				Receipt:        reloaded2.Receipt,
				OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				Proposal: grantseal.OperationProposal{
					Action:              custodyActionAckReplace,
					ClientID:            "cli-f1",
					AllowedOps:          []string{custodyOpAck},
					ResourceConstraints: map[string]string{"provider": "google", "account": "alice-f1@example.test"},
					MaxCalls:            1,
					Deadline:            uint64(now.Add(30 * time.Second).Unix()),
					RequestHash:         badDigest,
				},
			}); badOfferErr == nil {
				t.Fatal("expected mismatched request_hash on recovery offer to fail")
			}

			// 5c. Wrong owner MUST fail.
			bobAPI := &inProcessCustodyAPI{srv: srv, bearer: "tok-bob-f1"}
			if _, wrongOwnerErr := bobAPI.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           reloaded2.Blob,
				SignerID:       reloaded2.SignerID,
				Receipt:        reloaded2.Receipt,
				OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				Proposal: grantseal.OperationProposal{
					Action:              custodyActionAckReplace,
					ClientID:            "cli-f1",
					AllowedOps:          []string{custodyOpAck},
					ResourceConstraints: map[string]string{"provider": "google", "account": "alice-f1@example.test"},
					MaxCalls:            1,
					Deadline:            uint64(now.Add(30 * time.Second).Unix()),
					RequestHash:         gen2Digest,
				},
			}); wrongOwnerErr == nil {
				t.Fatal("expected wrong owner recovery offer to fail")
			}

			// 5d. Locked grant MUST reject recovery!
			curHead, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
			if err != nil {
				t.Fatalf("GetGrant before lock: %v", err)
			}

			if _, lockErr := grantStore.LockGrant(ctx, grantExpectedFromHead(aliceTenant, curHead)); lockErr != nil {
				t.Fatalf("LockGrant: %v", lockErr)
			}

			if _, lockedRecErr := adapter.RecoverPendingAck(ctx, grantID, "cli-f1"); lockedRecErr == nil {
				t.Fatal("expected RecoverPendingAck on locked grant to fail")
			}

			// 5e. Deleted grant MUST reject recovery!
			if err := api.DeleteClientCustodyGrant(ctx, grantID); err != nil {
				t.Fatalf("DeleteClientCustodyGrant: %v", err)
			}

			if _, deletedRecErr := adapter.RecoverPendingAck(ctx, grantID, "cli-f1"); deletedRecErr == nil {
				t.Fatal("expected RecoverPendingAck on deleted grant to fail")
			}
		})
	}
}

func TestClientCustodyFinding2_AlwaysRotatingM365SingleRefreshAndWithheldGuards(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x84, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x85, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x86)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-f2"}
	now := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)

	for _, isSQLite := range []bool{false, true} {
		name := "memory"
		if isSQLite {
			name = "sqlite"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				refreshCalls atomic.Int64
				graphCalls   atomic.Int64
			)

			// Always-rotating mock M365 provider: EVERY refresh returns a brand-new refresh token!
			mockM365 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
					_ = r.ParseForm()

					w.Header().Set("Content-Type", "application/json")

					if r.Form.Get("grant_type") == "authorization_code" {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token":  "at-rot-0",
							"refresh_token": "rt-rot-0000",
							"token_type":    "Bearer",
							"expires_in":    3600,
							"scope":         "offline_access Mail.Read Calendars.Read",
						})

						return
					}

					n := refreshCalls.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  fmt.Sprintf("at-rot-%d", n),
						"refresh_token": fmt.Sprintf("rt-rot-%04d", n),
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "offline_access Mail.Read Calendars.Read",
					})

				case r.URL.Path == "/m365/me":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"mail": "alice-rot@example.test"})

				case strings.HasPrefix(r.URL.Path, "/graph/me/messages"):
					graphCalls.Add(1)

					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"value": []map[string]any{
							{"id": "m365-rot-msg-1", "subject": "Always Rotating Read"},
						},
					})

				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockM365.Close)

			var store ProviderTokenStore

			if isSQLite {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "f2.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }

				t.Cleanup(func() { _ = st.Close() })
				store = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }
				store = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-f2": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-f2",
						JTI:      "jti-alice-f2",
					},
					"tok-alice-f2-other": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-f2",
						JTI:      "jti-alice-f2-other",
					},
				},
			}

			srv, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: true,
				Environment:         "staging",
				GuestSignerKey:      guestPriv,
				GuestSignerID:       guestID,
				M365ClientID:        "mid-f2",
				M365TenantID:        "organizations",
				M365AuthBaseURL:     mockM365.URL,
				M365GraphMeURL:      mockM365.URL + "/m365/me",
				M365GraphBaseURL:    mockM365.URL + "/graph",
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-f2"}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        map[string]ed25519.PublicKey{string(guestID): guestPub},
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             func() time.Time { return now },
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			roTrue := true

			enrolled, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "m365",
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, authURL, "code-f2-1")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: m365 callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			})
			if err != nil {
				t.Fatalf("Enroll M365: %v", err)
			}

			grantID, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

			// 1. First always-rotating approved read: EXACTLY 1 refresh and EXACTLY 1 Graph call!
			res1, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-f2",
				ToolName:   "m365_outlook_search",
				AllowedOps: []string{"m365_outlook_search"},
				ToolArguments: map[string]any{
					"account": "alice-rot@example.test",
					"query":   "Rotating",
					"top":     5,
				},
			})
			if err != nil {
				t.Fatalf("always-rotating read 1 failed: %v", err)
			}

			if !res1.Rotated || res1.Generation != 2 || !strings.Contains(string(res1.Body), "Always Rotating Read") {
				t.Fatalf("always-rotating read 1 unexpected result: %+v", res1)
			}

			if refreshCalls.Load() != 1 || graphCalls.Load() != 1 {
				t.Fatalf("after read 1: refreshCalls=%d graphCalls=%d, want 1 and 1", refreshCalls.Load(), graphCalls.Load())
			}

			// 2. Second consecutive always-rotating approved read: EXACTLY 1 more refresh and 1 more Graph call!
			res2, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantID,
				ClientID:   "cli-f2",
				ToolName:   "m365_outlook_search",
				AllowedOps: []string{"m365_outlook_search"},
				ToolArguments: map[string]any{
					"account": "alice-rot@example.test",
					"query":   "Rotating",
					"top":     5,
				},
			})
			if err != nil {
				t.Fatalf("always-rotating read 2 failed: %v", err)
			}

			if !res2.Rotated || res2.Generation != 3 || !strings.Contains(string(res2.Body), "Always Rotating Read") {
				t.Fatalf("always-rotating read 2 unexpected result: %+v", res2)
			}

			if refreshCalls.Load() != 2 || graphCalls.Load() != 2 {
				t.Fatalf("after read 2: refreshCalls=%d graphCalls=%d, want 2 and 2", refreshCalls.Load(), graphCalls.Load())
			}

			// 3. Verify withheld handle is NEVER released before ACK, NEVER re-issued on replayed ACK,
			//    TTL <= 60s, and strictly bound to exact POST body SHA-256 and single-use!
			rec3, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadRecord gen 3: %v", err)
			}

			ownerPriv, err := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
			if err != nil {
				t.Fatalf("LoadPrivateKey: %v", err)
			}

			exactBody := []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"m365_outlook_search","arguments":{"account":"alice-rot@example.test","query":"Check","top":1}}}`)
			exactHash := sha256.Sum256(exactBody)
			prop := grantseal.OperationProposal{
				Action:              custodyActionMCPRead,
				ClientID:            "cli-f2",
				AllowedOps:          []string{"m365_outlook_search"},
				ResourceConstraints: map[string]string{"provider": "m365", "account": "alice-rot@example.test", "tool": "m365_outlook_search"},
				MaxCalls:            1,
				Deadline:            uint64(now.Add(45 * time.Second).Unix()),
				RequestHash:         exactHash,
			}

			offerResp, err := api.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           rec3.Blob,
				SignerID:       rec3.SignerID,
				Receipt:        rec3.Receipt,
				OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				Proposal:       prop,
			})
			if err != nil {
				t.Fatalf("Offer gen 3: %v", err)
			}

			gPub, _ := grantseal.ParsePublicKey(offerResp.GuestPublicKey)
			b3, bd3, _ := grantseal.InspectGrant(rec3.Blob)
			trBytes, _ := (grantseal.GuestOfferTranscript{
				Binding: b3, BlobDigest: bd3, Proposal: prop,
				BootID: offerResp.BootID, Challenge: offerResp.Challenge, GuestPublicKey: gPub, OfferExpiry: offerResp.OfferExpiry,
			}).MarshalBinary()
			dek3, _, _ := grantseal.OpenGrantDEK(ownerPriv, rec3.Blob)
			frame3, _ := grantseal.SealGuestUse(gPub, dek3, trBytes)
			clear(dek3)

			useResp, err := api.UseClientCustody(ctx, grantclient.UseRequest{OfferID: offerResp.OfferID, GuestFrame: frame3})
			if err != nil {
				t.Fatalf("Use gen 3: %v", err)
			}

			if !useResp.ReplacementRequired || useResp.WorkitGrant != "" || useResp.Generation != 4 {
				t.Fatalf("use gen 3 = %+v, want replacement_required=true gen=4 empty workit_grant", useResp)
			}

			b4, bd4, _ := grantseal.InspectGrant(useResp.Blob)
			bind4, _ := b4.BindingDigest()

			ackResp, err := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID:     grantID,
				Generation:  4,
				BlobHash:    bd4[:],
				BindingHash: bind4[:],
				ClaimSecret: offerResp.ReplacementClaimSecret,
			})
			if err != nil {
				t.Fatalf("Ack gen 4: %v", err)
			}

			if ackResp.WorkitGrant == "" || ackResp.WorkitGrantExpiresAt.IsZero() || ackResp.WorkitGrantExpiresAt.Sub(now) > defaultExecHandleTTL {
				t.Fatalf("ACK gen 4 withheld handle = (%q, %v), want non-empty handle with TTL <= 60s", ackResp.WorkitGrant, ackResp.WorkitGrantExpiresAt)
			}

			// Replayed ACK MUST NOT return a Workit-Grant handle!
			replayAck, err := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID:     grantID,
				Generation:  4,
				BlobHash:    bd4[:],
				BindingHash: bind4[:],
				ClaimSecret: offerResp.ReplacementClaimSecret,
			})
			if err != nil || replayAck.WorkitGrant != "" {
				t.Fatalf("replayed ACK = (handle=%q, err=%v), want empty handle and nil err", replayAck.WorkitGrant, err)
			}

			// 1-byte mutated POST body MUST reject ACK-released handle with 0 Graph calls and consume it atomically!
			graphBeforeMut := graphCalls.Load()

			mutBody := bytes.Replace(exactBody, []byte(`"id":9`), []byte(`"id":8`), 1)
			if _, mutErr := api.ExecuteMCPWithGrant(ctx, res2.SessionID, mutBody, ackResp.WorkitGrant); mutErr == nil {
				t.Fatal("expected mutated POST body to reject ACK-released Workit-Grant")
			}

			if graphCalls.Load() != graphBeforeMut {
				t.Fatal("Graph API was called despite mutated POST body on ACK-released Workit-Grant")
			}

			// Replaying the consumed handle on the exact body MUST also fail!
			if _, repErr := api.ExecuteMCPWithGrant(ctx, res2.SessionID, exactBody, ackResp.WorkitGrant); repErr == nil {
				t.Fatal("expected consumed ACK-released Workit-Grant replay to fail")
			}
		})
	}
}

func TestClientCustodyFinding3_ProviderTimeoutAndFailedTransitionsLockGrant(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x87, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x88, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x89)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-f3"}
	now := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)

	scenarios := []struct {
		name string
		mode string // "timeout", "fail_stage", "fail_finish"
	}{
		{name: "provider_timeout", mode: "timeout"},
		{name: "failed_stage_replacement", mode: "fail_stage"},
		{name: "failed_finish_exchange", mode: "fail_finish"},
	}

	for _, isSQLite := range []bool{false, true} {
		backendName := "memory"
		if isSQLite {
			backendName = "sqlite"
		}

		for _, sc := range scenarios {
			t.Run(backendName+"/"+sc.name, func(t *testing.T) {
				t.Parallel()

				var (
					delayRefresh  atomic.Bool
					rotateRefresh atomic.Bool
				)

				mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/google/token":
						_ = r.ParseForm()
						if r.Form.Get("grant_type") == "refresh_token" {
							if delayRefresh.Load() {
								select {
								case <-time.After(300 * time.Millisecond):
								case <-r.Context().Done():
									return
								}
							}

							resp := map[string]any{
								"access_token": "at-f3-1",
								"token_type":   "Bearer",
								"expires_in":   3600,
								"scope":        "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
							}
							if rotateRefresh.Load() {
								resp["refresh_token"] = "rt-f3-2222"
							}

							w.Header().Set("Content-Type", "application/json")
							_ = json.NewEncoder(w).Encode(resp)

							return
						}

						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token":  "at-f3-0",
							"refresh_token": "rt-f3-1111",
							"token_type":    "Bearer",
							"expires_in":    3600,
							"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
						})

					case "/google/userinfo":
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{"email": "alice-f3@example.test"})

					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(mockGoogle.Close)

				var (
					baseStore  ProviderTokenStore
					baseOAuth  oauthStateStore
					grantStore GrantStore
				)

				if isSQLite {
					st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "f3.db"), masterKey)
					if err != nil {
						t.Fatalf("NewSQLiteTokenStore: %v", err)
					}
					st.nowFn = func() time.Time { return now }

					t.Cleanup(func() { _ = st.Close() })
					baseStore = st
					baseOAuth = st
					grantStore = st
				} else {
					st, err := NewMemoryTokenStore(masterKey)
					if err != nil {
						t.Fatalf("NewMemoryTokenStore: %v", err)
					}
					st.nowFn = func() time.Time { return now }
					baseStore = st
					baseOAuth = st
					grantStore = st
				}

				faultStore := &faultInjectingGrantStore{
					ProviderTokenStore: baseStore,
					oauthStateStore:    baseOAuth,
					GrantStore:         grantStore,
				}

				validator := &staticDirectValidator{
					tokens: map[string]TokenClaims{
						"tok-alice-f3": {
							Issuer:   aliceTenant.Issuer,
							Subject:  aliceTenant.Subject,
							Scopes:   []string{scopeRead, scopeWrite},
							ClientID: "cli-f3",
							JTI:      "jti-alice-f3",
						},
					},
				}

				srv, err := NewServer(Config{
					BaseURL:                "https://workit.example.test",
					ResourceURL:            "https://workit.example.test",
					UpstreamIssuer:         aliceTenant.Issuer,
					MasterKey:              masterKey,
					TokenStore:             faultStore,
					BearerValidator:        validator,
					BrokerSigningKey:       brokerKey,
					EnableClientCustody:    true,
					Environment:            "staging",
					GuestSignerKey:         guestPriv,
					GuestSignerID:          guestID,
					CustodyExchangeTimeout: 80 * time.Millisecond,
					GoogleClientID:         "gid-f3",
					GoogleClientSecret:     "gcred-f3",
					GoogleAuthURL:          mockGoogle.URL + "/google/auth",
					GoogleTokenURL:         mockGoogle.URL + "/google/token",
					GoogleUserinfoURL:      mockGoogle.URL + "/google/userinfo",
					GoogleAPIEndpoint:      mockGoogle.URL,
					Now:                    func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				t.Cleanup(func() { _ = srv.Close() })

				localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
				if err != nil {
					t.Fatalf("NewStore: %v", err)
				}

				api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-f3"}

				adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
					Store:           localStore,
					API:             api,
					TrustSet:        map[string]ed25519.PublicKey{string(guestID): guestPub},
					Environment:     "staging",
					ResourceURL:     "https://workit.example.test",
					ExpectedIssuer:  aliceTenant.Issuer,
					ExpectedSubject: aliceTenant.Subject,
					PollInterval:    time.Millisecond,
					Now:             func() time.Time { return now },
					ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
				})
				if err != nil {
					t.Fatalf("NewAdapter: %v", err)
				}

				roTrue := true

				enrolled, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
					Provider: "google",
					Services: []string{"gmail"},
					Readonly: &roTrue,
					OnAuthorizeURL: func(authURL string) error {
						cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-f3-1")
						if cbRec.Code != http.StatusOK {
							return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
						}

						return nil
					},
				})
				if err != nil {
					t.Fatalf("Enroll: %v", err)
				}

				grantID, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

				switch sc.mode {
				case "timeout":
					delayRefresh.Store(true)
				case "fail_stage":
					rotateRefresh.Store(true)
					faultStore.failStageErr = errTestStoreFault
				case "fail_finish":
					faultStore.failFinishErr = errTestStoreFault
				}

				if _, readErr := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    grantID,
					ClientID:   "cli-f3",
					ToolName:   "workit_read",
					AllowedOps: []string{"gmail.users.messages.list"},
					ToolArguments: map[string]any{
						"account": "alice-f3@example.test",
						"calls":   []map[string]any{{"id": "m1", "op": "gmail.users.messages.list"}},
					},
				}); readErr == nil {
					t.Fatalf("scenario %s: expected ExecuteRead to fail", sc.name)
				}

				// CRITICAL: Assert durable state == locked BEFORE any server restart!
				head, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
				if err != nil {
					t.Fatalf("GetGrant after %s: %v", sc.name, err)
				}

				if head.State != GrantStateLocked {
					t.Fatalf("grant state after %s BEFORE restart = %q, want %q", sc.name, head.State, GrantStateLocked)
				}
			})
		}
	}
}

func TestClientCustodyFinding4_IdempotentDeleteAndDisabledEndpointGuard(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x8a, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x8b, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x8c)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-f4"}
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)

	for _, isSQLite := range []bool{false, true} {
		name := "memory"
		if isSQLite {
			name = "sqlite"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/google/token":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "at-f4-0",
						"refresh_token": "rt-f4-1111",
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
					})
				case "/google/userinfo":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"email": "alice-f4@example.test"})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockGoogle.Close)

			var store ProviderTokenStore

			if isSQLite {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "f4.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }

				t.Cleanup(func() { _ = st.Close() })
				store = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }
				store = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-f4": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-f4",
						JTI:      "jti-alice-f4",
					},
				},
			}

			srvEnabled, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: true,
				Environment:         "staging",
				GuestSignerKey:      guestPriv,
				GuestSignerID:       guestID,
				GoogleClientID:      "gid-f4",
				GoogleClientSecret:  "gcred-f4",
				GoogleAuthURL:       mockGoogle.URL + "/google/auth",
				GoogleTokenURL:      mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:   mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:   mockGoogle.URL,
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer(enabled): %v", err)
			}

			t.Cleanup(func() { _ = srvEnabled.Close() })

			srvDisabled, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: false,
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer(disabled): %v", err)
			}

			t.Cleanup(func() { _ = srvDisabled.Close() })

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srvEnabled, bearer: "tok-alice-f4"}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        map[string]ed25519.PublicKey{string(guestID): guestPub},
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             func() time.Time { return now },
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			roTrue := true

			enrolled, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srvEnabled, ProviderGoogle, authURL, "code-f4-1")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			})
			if err != nil {
				t.Fatalf("Enroll: %v", err)
			}

			grantID, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

			// 1. Disabled custody endpoint (plain 404, NOT structured grant_not_found) MUST fail
			//    and MUST NOT delete local record or keyring seed!
			api.setServer(srvDisabled)

			if delErr := adapter.DeleteGrant(ctx, grantID); delErr == nil {
				t.Fatal("expected DeleteGrant against disabled custody endpoint to fail")
			}

			if _, loadErr := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID); loadErr != nil {
				t.Fatalf("local record should survive disabled endpoint error: %v", loadErr)
			}

			if _, keyErr := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID); keyErr != nil {
				t.Fatalf("keyring seed should survive disabled endpoint error: %v", keyErr)
			}

			// 2. Complete server deletion directly first (simulating lost 204 / interrupted local cleanup).
			api.setServer(srvEnabled)

			if err := api.DeleteClientCustodyGrant(ctx, grantID); err != nil {
				t.Fatalf("direct remote delete: %v", err)
			}

			// Retry DeleteGrant via adapter: receives structured 404 grant_not_found -> finishes local cleanup!
			if err := adapter.DeleteGrant(ctx, grantID); err != nil {
				t.Fatalf("adapter.DeleteGrant retry after lost 204: %v", err)
			}

			if _, loadErr := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID); !errors.Is(loadErr, grantclient.ErrRecordNotFound) {
				t.Fatalf("local record after retry DeleteGrant = %v, want ErrRecordNotFound", loadErr)
			}

			if _, keyErr := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID); keyErr == nil {
				t.Fatal("expected OS-keyring seed to be removed after retry DeleteGrant")
			}
		})
	}
}

func TestClientCustodyR2_Finding1_InitialGrantUndeliveredAckRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x91, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x92, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x93)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-r2f1"}
	bobTenant := TenantKey{Issuer: "https://id.example.test", Subject: "bob-r2f1"}
	baseNow := time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)

	for _, isSQLite := range []bool{false, true} {
		backendName := "memory"
		if isSQLite {
			backendName = "sqlite"
		}

		t.Run(backendName, func(t *testing.T) {
			t.Parallel()

			var (
				clockMu    sync.Mutex
				curTime    = baseNow
				accountSeq atomic.Int64
				refreshTTL atomic.Int64
			)

			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()

				return curTime
			}
			setTime := func(ts time.Time) {
				clockMu.Lock()
				curTime = ts
				clockMu.Unlock()
			}

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/google/token":
					_ = r.ParseForm()

					w.Header().Set("Content-Type", "application/json")

					if r.Form.Get("grant_type") == "refresh_token" {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token": "at-r2f1-1",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
						})

						return
					}

					resp := map[string]any{
						"access_token":  "at-r2f1-0",
						"refresh_token": "rt-r2f1-1111",
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
					}
					if ttl := refreshTTL.Load(); ttl > 0 {
						resp["refresh_token_expires_in"] = ttl
					}

					_ = json.NewEncoder(w).Encode(resp)

				case r.URL.Path == "/google/userinfo":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"email": fmt.Sprintf("alice-r2f1-%d@example.test", accountSeq.Load()),
					})

				case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"messages": []map[string]string{{"id": "msg-r2f1-1", "threadId": "thr-r2f1-1"}},
					})

				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockGoogle.Close)

			var (
				store      ProviderTokenStore
				grantStore GrantStore
			)

			if isSQLite {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "r2f1.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = nowFn

				t.Cleanup(func() { _ = st.Close() })
				store = st
				grantStore = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = nowFn
				store = st
				grantStore = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-r2f1": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-r2f1",
						JTI:      "jti-alice-r2f1",
					},
					"tok-bob-r2f1": {
						Issuer:   bobTenant.Issuer,
						Subject:  bobTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-r2f1",
						JTI:      "jti-bob-r2f1",
					},
				},
			}

			newSrv := func() *Server {
				s, err := NewServer(Config{
					BaseURL:             "https://workit.example.test",
					ResourceURL:         "https://workit.example.test",
					UpstreamIssuer:      aliceTenant.Issuer,
					MasterKey:           masterKey,
					TokenStore:          store,
					BearerValidator:     validator,
					BrokerSigningKey:    brokerKey,
					EnableClientCustody: true,
					Environment:         "staging",
					GuestSignerKey:      guestPriv,
					GuestSignerID:       guestID,
					GoogleClientID:      "gid-r2f1",
					GoogleClientSecret:  "gcred-r2f1",
					GoogleAuthURL:       mockGoogle.URL + "/google/auth",
					GoogleTokenURL:      mockGoogle.URL + "/google/token",
					GoogleUserinfoURL:   mockGoogle.URL + "/google/userinfo",
					GoogleAPIEndpoint:   mockGoogle.URL,
					Now:                 nowFn,
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				t.Cleanup(func() { _ = s.Close() })

				return s
			}

			srv := newSrv()

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-r2f1"}
			trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        trustSet,
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             nowFn,
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			roTrue := true

			// Case A: Pre-dispatch HTTP loss BEFORE server receives initial ACK (server stays pending at gen 1).
			accountSeq.Store(1)
			api.onBeforeAckErr = func(req grantclient.AckRequest) error {
				if req.Generation == 1 && len(req.ClaimSecret) > 0 {
					return errTestPreDispatchAckLoss
				}

				return nil
			}

			if _, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-r2f1-a")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			}); !errors.Is(enrollErr, errTestPreDispatchAckLoss) {
				t.Fatalf("Enroll pre-dispatch loss = %v, want errTestPreDispatchAckLoss", enrollErr)
			}
			api.onBeforeAckErr = nil

			recs, err := localStore.ListRecords("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject)
			if err != nil || len(recs) != 1 || !recs[0].PendingAck || recs[0].Generation != 1 {
				t.Fatalf("local records after pre-dispatch loss = (%+v, %v), want 1 pending gen 1 record", recs, err)
			}

			grantA := recs[0].GrantID

			headA, err := grantStore.GetGrant(ctx, aliceTenant, grantA)
			if err != nil || headA.State != GrantStatePending || headA.Generation != 1 {
				t.Fatalf("server head after pre-dispatch loss = (%+v, %v), want pending gen 1", headA, err)
			}

			// Negative checks while headA is pending gen 1:
			ownerPrivA, err := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantA)
			if err != nil {
				t.Fatalf("LoadPrivateKey A: %v", err)
			}

			var digestA [grantseal.DigestSize]byte
			copy(digestA[:], recs[0].BlobHash)

			// Wrong owner MUST be rejected on pending gen 1 recovery offer.
			bobAPI := &inProcessCustodyAPI{srv: srv, bearer: "tok-bob-r2f1"}
			if _, bobErr := bobAPI.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           recs[0].Blob,
				SignerID:       recs[0].SignerID,
				Receipt:        recs[0].Receipt,
				OwnerPublicKey: ownerPrivA.PublicKeyBytes(),
				Proposal: grantseal.OperationProposal{
					Action:              custodyActionAckReplace,
					ClientID:            "cli-r2f1",
					AllowedOps:          []string{custodyOpAck},
					ResourceConstraints: map[string]string{"provider": "google", "account": "alice-r2f1-1@example.test"},
					MaxCalls:            1,
					Deadline:            uint64(nowFn().Add(30 * time.Second).Unix()),
					RequestHash:         digestA,
				},
			}); bobErr == nil {
				t.Fatal("expected wrong owner recovery offer on pending gen 1 to fail")
			}

			// Mismatched request_hash MUST be rejected on pending gen 1 recovery offer.
			badDigestA := digestA
			badDigestA[0] ^= 0xff

			if _, badDigErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
				Blob:           recs[0].Blob,
				SignerID:       recs[0].SignerID,
				Receipt:        recs[0].Receipt,
				OwnerPublicKey: ownerPrivA.PublicKeyBytes(),
				Proposal: grantseal.OperationProposal{
					Action:              custodyActionAckReplace,
					ClientID:            "cli-r2f1",
					AllowedOps:          []string{custodyOpAck},
					ResourceConstraints: map[string]string{"provider": "google", "account": "alice-r2f1-1@example.test"},
					MaxCalls:            1,
					Deadline:            uint64(nowFn().Add(30 * time.Second).Unix()),
					RequestHash:         badDigestA,
				},
			}); badDigErr == nil {
				t.Fatal("expected mismatched digest recovery offer on pending gen 1 to fail")
			}

			// Wrong generation (2 instead of 1) on recovery ACK MUST be rejected.
			if _, badGenErr := api.AckClientCustody(ctx, grantclient.AckRequest{
				GrantID:     grantA,
				Generation:  2,
				BlobHash:    recs[0].BlobHash,
				BindingHash: recs[0].BindingHash,
				OfferID:     "nonexistent-offer",
				GuestFrame:  testFixedBytes(0x11, grantseal.Frame32Size),
			}); badGenErr == nil {
				t.Fatal("expected wrong generation on pending gen 1 recovery ACK to fail")
			}

			// RecoverPendingAck succeeds for unexpired pending gen 1 head, commits to current, and clears PendingAck durably!
			recA, err := adapter.RecoverPendingAck(ctx, grantA, "cli-r2f1")
			if err != nil || recA.PendingAck || recA.Generation != 1 {
				t.Fatalf("RecoverPendingAck pending gen 1 = (%+v, %v), want PendingAck=false gen=1", recA, err)
			}

			reloadedA, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantA)
			if err != nil || reloadedA.PendingAck {
				t.Fatalf("reloaded local record A = (pending=%v, err=%v), want pending=false", reloadedA.PendingAck, err)
			}

			headACommitted, err := grantStore.GetGrant(ctx, aliceTenant, grantA)
			if err != nil || headACommitted.State != GrantStateCurrent || headACommitted.Generation != 1 || headACommitted.PendingUntil != nil {
				t.Fatalf("server head A after recovery = (%+v, %v), want current gen 1 nil pending_until", headACommitted, err)
			}

			// Case B: Server RESTART BEFORE initial gen 1 commit (drops RAM claims while DB head is pending gen 1).
			accountSeq.Store(2)
			var restartedSrv *Server
			api.onBeforeAck = func(req grantclient.AckRequest) {
				if req.Generation == 1 && len(req.ClaimSecret) > 0 {
					_ = srv.Close()
					restartedSrv = newSrv()
					api.setServer(restartedSrv)
				}
			}

			if _, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-r2f1-b")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			}); !errors.Is(enrollErr, grantclient.ErrRecoveryOfferRequired) {
				t.Fatalf("Enroll with server restart before gen 1 commit = %v, want ErrRecoveryOfferRequired", enrollErr)
			}
			api.onBeforeAck = nil
			srv = restartedSrv

			recsB, err := localStore.ListRecords("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject)
			if err != nil || len(recsB) != 2 {
				t.Fatalf("ListRecords after case B = (%d, %v), want 2", len(recsB), err)
			}

			var grantB []byte

			for _, r := range recsB {
				if !bytes.Equal(r.GrantID, grantA) {
					grantB = r.GrantID
					if !r.PendingAck || r.Generation != 1 {
						t.Fatalf("local record B = (pending=%v gen=%d), want pending=true gen=1", r.PendingAck, r.Generation)
					}
				}
			}

			headB, err := grantStore.GetGrant(ctx, aliceTenant, grantB)
			if err != nil || headB.State != GrantStatePending || headB.Generation != 1 {
				t.Fatalf("server head B after restart = (%+v, %v), want pending gen 1", headB, err)
			}

			// ExecuteRead automatically recovers pending gen 1 after server restart, clears PendingAck durably, and executes read!
			readB, err := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
				GrantID:    grantB,
				ClientID:   "cli-r2f1",
				ToolName:   "workit_read",
				AllowedOps: []string{"gmail.users.messages.list"},
				ToolArguments: map[string]any{
					"account": "alice-r2f1-2@example.test",
					"calls":   []map[string]any{{"id": "b1", "op": "gmail.users.messages.list"}},
				},
			})
			if err != nil || readB.Generation != 1 || !strings.Contains(string(readB.Body), "msg-r2f1-1") {
				t.Fatalf("ExecuteRead recovering pending gen 1 after restart = (%+v, %v)", readB, err)
			}

			reloadedB, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantB)
			if err != nil || reloadedB.PendingAck {
				t.Fatalf("reloaded local record B = (pending=%v, err=%v), want pending=false", reloadedB.PendingAck, err)
			}

			// Case C: Expired pending_until MUST reject recovery on pending gen 1!
			accountSeq.Store(3)

			api.onBeforeAckErr = func(req grantclient.AckRequest) error { return errTestPreDispatchAckLoss }

			if _, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-r2f1-c")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			}); !errors.Is(enrollErr, errTestPreDispatchAckLoss) {
				t.Fatalf("Enroll case C = %v, want errTestPreDispatchAckLoss", enrollErr)
			}
			api.onBeforeAckErr = nil

			headC, err := grantStore.GetGrantByAccount(ctx, aliceTenant, ProviderGoogle, "alice-r2f1-3@example.test")
			if err != nil {
				t.Fatalf("GetGrantByAccount C: %v", err)
			}

			// Advance past pending_until (5m + 1s): recovery MUST fail!
			setTime(baseNow.Add(defaultSealedPendingTTL + time.Second))

			if _, expPendErr := adapter.RecoverPendingAck(ctx, headC.GrantID, "cli-r2f1"); expPendErr == nil {
				t.Fatal("expected RecoverPendingAck with expired pending_until on gen 1 to fail")
			}

			// Case D: Expired expires_at (short refresh_token_expires_in = 120s) MUST reject recovery!
			setTime(baseNow)
			accountSeq.Store(4)
			refreshTTL.Store(120)

			api.onBeforeAckErr = func(req grantclient.AckRequest) error { return errTestPreDispatchAckLoss }

			if _, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-r2f1-d")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			}); !errors.Is(enrollErr, errTestPreDispatchAckLoss) {
				t.Fatalf("Enroll case D = %v, want errTestPreDispatchAckLoss", enrollErr)
			}

			api.onBeforeAckErr = nil

			refreshTTL.Store(0)

			headD, err := grantStore.GetGrantByAccount(ctx, aliceTenant, ProviderGoogle, "alice-r2f1-4@example.test")
			if err != nil {
				t.Fatalf("GetGrantByAccount D: %v", err)
			}

			setTime(baseNow.Add(121 * time.Second))

			if _, expGrantErr := adapter.RecoverPendingAck(ctx, headD.GrantID, "cli-r2f1"); expGrantErr == nil {
				t.Fatal("expected RecoverPendingAck with expired expires_at on gen 1 to fail")
			}

			// Case E: Locked and deleted pending gen 1 MUST reject recovery!
			setTime(baseNow)
			accountSeq.Store(5)

			api.onBeforeAckErr = func(req grantclient.AckRequest) error { return errTestPreDispatchAckLoss }

			if _, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "google",
				Services: []string{"gmail"},
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, "code-r2f1-e")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			}); !errors.Is(enrollErr, errTestPreDispatchAckLoss) {
				t.Fatalf("Enroll case E = %v, want errTestPreDispatchAckLoss", enrollErr)
			}
			api.onBeforeAckErr = nil

			headE, err := grantStore.GetGrantByAccount(ctx, aliceTenant, ProviderGoogle, "alice-r2f1-5@example.test")
			if err != nil {
				t.Fatalf("GetGrantByAccount E: %v", err)
			}

			if _, lockErr := grantStore.LockGrant(ctx, grantExpectedFromHead(aliceTenant, headE)); lockErr != nil {
				t.Fatalf("LockGrant E: %v", lockErr)
			}

			if _, lockedErr := adapter.RecoverPendingAck(ctx, headE.GrantID, "cli-r2f1"); lockedErr == nil {
				t.Fatal("expected RecoverPendingAck on locked pending gen 1 to fail")
			}

			if delErr := api.DeleteClientCustodyGrant(ctx, headE.GrantID); delErr != nil {
				t.Fatalf("DeleteClientCustodyGrant E: %v", delErr)
			}

			if _, delRecErr := adapter.RecoverPendingAck(ctx, headE.GrantID, "cli-r2f1"); delRecErr == nil {
				t.Fatal("expected RecoverPendingAck on deleted gen 1 to fail")
			}
		})
	}
}

func TestClientCustodyR2_Finding2_ScheduledExpirySweepsRAMState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x94, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x95, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x96)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-r2f2"}
	baseNow := time.Date(2026, 12, 15, 22, 0, 0, 0, time.UTC)

	for _, isSQLite := range []bool{false, true} {
		backendName := "memory"
		if isSQLite {
			backendName = "sqlite"
		}

		t.Run(backendName, func(t *testing.T) {
			t.Parallel()

			var (
				clockMu      sync.Mutex
				curTime      = baseNow
				refreshCalls atomic.Int64
				rotateM365   atomic.Bool
				acctSeq      atomic.Int64
			)

			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()

				return curTime
			}
			setTime := func(ts time.Time) {
				clockMu.Lock()
				curTime = ts
				clockMu.Unlock()
			}

			mockM365 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
					_ = r.ParseForm()

					w.Header().Set("Content-Type", "application/json")

					if r.Form.Get("grant_type") == "authorization_code" {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"access_token":  "at-swp-0",
							"refresh_token": fmt.Sprintf("rt-swp-init-%d", acctSeq.Load()),
							"token_type":    "Bearer",
							"expires_in":    3600,
							"scope":         "offline_access Mail.Read Calendars.Read",
						})

						return
					}

					n := refreshCalls.Add(1)

					resp := map[string]any{
						"access_token": fmt.Sprintf("at-swp-%d", n),
						"token_type":   "Bearer",
						"expires_in":   3600,
						"scope":        "offline_access Mail.Read Calendars.Read",
					}
					if rotateM365.Load() {
						resp["refresh_token"] = fmt.Sprintf("rt-swp-rot-%d", n)
					}

					_ = json.NewEncoder(w).Encode(resp)

				case r.URL.Path == "/v1.0/me":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"mail": fmt.Sprintf("alice-swp-%d@example.test", acctSeq.Load()),
					})

				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockM365.Close)

			var (
				store      ProviderTokenStore
				grantStore GrantStore
			)

			if isSQLite {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "r2f2.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = nowFn

				t.Cleanup(func() { _ = st.Close() })
				store = st
				grantStore = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = nowFn
				store = st
				grantStore = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-r2f2": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-r2f2",
						JTI:      "jti-alice-r2f2",
					},
				},
			}

			srv, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: true,
				Environment:         "staging",
				GuestSignerKey:      guestPriv,
				GuestSignerID:       guestID,
				M365ClientID:        "mid-r2f2",
				M365TenantID:        "common",
				M365AuthBaseURL:     mockM365.URL,
				M365GraphMeURL:      mockM365.URL + "/v1.0/me",
				M365GraphBaseURL:    mockM365.URL,
				GrantPurgeInterval:  10 * time.Millisecond,
				Now:                 nowFn,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-r2f2"}
			trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        trustSet,
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             nowFn,
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			roTrue := true

			// Enroll Grant 1 (always-rotating: paused before replacement ACK so RAM holds claim + withheld op).
			acctSeq.Store(1)

			enr1, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "m365",
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, authURL, "code-swp-1")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: m365 callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			})
			if err != nil {
				t.Fatalf("Enroll grant 1: %v", err)
			}

			gid1, _ := decodeCanonicalBase64URL(enr1.GrantID, grantIDLen)

			// Enroll Grant 2 (non-rotating: used to populate an unused offer AND an unused handle in RAM).
			acctSeq.Store(2)

			enr2, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
				Provider: "m365",
				Readonly: &roTrue,
				OnAuthorizeURL: func(authURL string) error {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, authURL, "code-swp-2")
					if cbRec.Code != http.StatusOK {
						return fmt.Errorf("%w: m365 callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
					}

					return nil
				},
			})
			if err != nil {
				t.Fatalf("Enroll grant 2: %v", err)
			}

			gid2, _ := decodeCanonicalBase64URL(enr2.GrantID, grantIDLen)

			makeOfferAndUse := func(gid []byte, acct string, doUse bool) {
				rec, rErr := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gid)
				if rErr != nil {
					t.Fatalf("LoadRecord: %v", rErr)
				}

				priv, pErr := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, gid)
				if pErr != nil {
					t.Fatalf("LoadPrivateKey: %v", pErr)
				}

				body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"m365_outlook_search","arguments":{"account":"` + acct + `","query":"Q","top":1}}}`)
				prop := grantseal.OperationProposal{
					Action:              custodyActionMCPRead,
					ClientID:            "cli-r2f2",
					AllowedOps:          []string{"m365_outlook_search"},
					ResourceConstraints: map[string]string{"provider": "m365", "account": acct, "tool": "m365_outlook_search"},
					MaxCalls:            1,
					Deadline:            uint64(nowFn().Add(defaultGuestOfferTTL).Unix()),
					RequestHash:         sha256.Sum256(body),
				}

				off, oErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
					Blob:           rec.Blob,
					SignerID:       rec.SignerID,
					Receipt:        rec.Receipt,
					OwnerPublicKey: priv.PublicKeyBytes(),
					Proposal:       prop,
				})
				if oErr != nil {
					t.Fatalf("Offer: %v", oErr)
				}

				if !doUse {
					return
				}

				gPub, _ := grantseal.ParsePublicKey(off.GuestPublicKey)
				b, bd, _ := grantseal.InspectGrant(rec.Blob)
				trBytes, _ := (grantseal.GuestOfferTranscript{
					Binding: b, BlobDigest: bd, Proposal: prop,
					BootID: off.BootID, Challenge: off.Challenge, GuestPublicKey: gPub, OfferExpiry: off.OfferExpiry,
				}).MarshalBinary()
				dek, _, _ := grantseal.OpenGrantDEK(priv, rec.Blob)
				frame, _ := grantseal.SealGuestUse(gPub, dek, trBytes)
				clear(dek)

				if _, uErr := api.UseClientCustody(ctx, grantclient.UseRequest{OfferID: off.OfferID, GuestFrame: frame}); uErr != nil {
					t.Fatalf("Use: %v", uErr)
				}
			}

			// Populate RAM:
			// 1. Always-rotating Use on grant 1 -> pauses before ACK -> 1 pending claim + 1 withheld op in RAM.
			rotateM365.Store(true)
			makeOfferAndUse(gid1, "alice-swp-1@example.test", true)

			// 2. Non-rotating Use on grant 2 -> 1 unused handle in RAM.
			rotateM365.Store(false)
			makeOfferAndUse(gid2, "alice-swp-2@example.test", true)

			// 3. Unused Offer on grant 2 -> 1 unused offer in RAM.
			makeOfferAndUse(gid2, "alice-swp-2@example.test", false)

			// 4. Two pending client starts: one awaiting browser consent (sealedBeginTxs) and one
			//    approved to provider redirect (sealedCallbackTxs).
			startPendingConsent := func(advanceToCallback bool) {
				pendingPriv, _, kErr := grantseal.GenerateKeyPair()
				if kErr != nil {
					t.Fatalf("GenerateKeyPair: %v", kErr)
				}

				started, sErr := api.StartClientCustody(ctx, grantclient.StartRequest{
					Mode:           string(CustodyClient),
					Provider:       "m365",
					Readonly:       &roTrue,
					OwnerPublicKey: pendingPriv.PublicKeyBytes(),
				})
				if sErr != nil {
					t.Fatalf("StartClientCustody: %v", sErr)
				}

				if !advanceToCallback {
					return
				}

				postReq := prepareConnectionBeginPost(ctx, t, srv, ProviderM365, started.AuthorizeURL)
				postRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(postRec, postReq)

				if postRec.Code != http.StatusSeeOther && postRec.Code != http.StatusFound {
					t.Fatalf("begin POST HTTP %d, want redirect", postRec.Code)
				}
			}

			startPendingConsent(false)
			startPendingConsent(true)

			// Inspect RAM before advancing clock.
			inspectRAM := func() (claims, withheld, offers, handles, startTxs, callbackTxs int) {
				srv.custody.mu.Lock()

				claims = len(srv.custody.claims)
				for _, c := range srv.custody.claims {
					if c.withheld != nil {
						withheld++
					}
				}

				offers = len(srv.custody.offers)
				handles = len(srv.custody.handles)
				srv.custody.mu.Unlock()

				srv.connections.mu.Lock()
				startTxs = len(srv.connections.sealedBeginTxs)
				callbackTxs = len(srv.connections.sealedCallbackTxs)
				srv.connections.mu.Unlock()

				return claims, withheld, offers, handles, startTxs, callbackTxs
			}

			c0, w0, o0, h0, s0, cb0 := inspectRAM()
			if c0 != 3 || w0 != 1 || o0 != 1 || h0 != 1 || s0 != 1 || cb0 != 1 {
				t.Fatalf("initial RAM counts = (claims=%d withheld=%d offers=%d handles=%d start=%d callback=%d), want (3,1,1,1,1,1)", c0, w0, o0, h0, s0, cb0)
			}

			// Advance clock +61s WITHOUT sending ANY further custody or connection request and run server sweep!
			setTime(baseNow.Add(61 * time.Second))
			srv.sweepExpiredGrants(grantStore) //nolint:contextcheck // Server sweep uses server-lifetime grantPurgeContext.

			c1, w1, o1, h1, s1, cb1 := inspectRAM()
			if w1 != 0 || o1 != 0 || h1 != 0 || c1 != 3 || s1 != 1 || cb1 != 1 {
				t.Fatalf("after +61s sweep RAM counts = (claims=%d withheld=%d offers=%d handles=%d start=%d callback=%d), want (3,0,0,0,1,1)", c1, w1, o1, h1, s1, cb1)
			}

			// Advance clock +301s WITHOUT sending ANY further custody or connection request and run server sweep!
			setTime(baseNow.Add(301 * time.Second))
			srv.sweepExpiredGrants(grantStore) //nolint:contextcheck // Server sweep uses server-lifetime grantPurgeContext.

			c2, w2, o2, h2, s2, cb2 := inspectRAM()
			if c2 != 0 || w2 != 0 || o2 != 0 || h2 != 0 || s2 != 0 || cb2 != 0 {
				t.Fatalf("after +301s sweep RAM counts = (claims=%d withheld=%d offers=%d handles=%d start=%d callback=%d), want (0,0,0,0,0,0)", c2, w2, o2, h2, s2, cb2)
			}

			// Also verify idle periodic background sweep evicts expired offer AND pending start/callback
			// entries automatically with ZERO manual Sweep calls and ZERO further requests!
			setTime(baseNow.Add(400 * time.Second))
			makeOfferAndUse(gid2, "alice-swp-2@example.test", false)
			startPendingConsent(false)
			startPendingConsent(true)

			if _, _, oBefore, _, sBefore, cbBefore := inspectRAM(); oBefore != 1 || sBefore != 1 || cbBefore != 1 {
				t.Fatalf("before idle ticker sweep (offers=%d start=%d callback=%d), want (1,1,1)", oBefore, sBefore, cbBefore)
			}

			setTime(baseNow.Add(701 * time.Second))

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				cNow, _, oNow, _, sNow, cbNow := inspectRAM()
				if cNow == 0 && oNow == 0 && sNow == 0 && cbNow == 0 {
					break
				}

				time.Sleep(5 * time.Millisecond)
			}

			if cAfter, _, oAfter, _, sAfter, cbAfter := inspectRAM(); cAfter != 0 || oAfter != 0 || sAfter != 0 || cbAfter != 0 {
				t.Fatalf("idle background ticker did not evict expired state (claims=%d offers=%d start=%d callback=%d)", cAfter, oAfter, sAfter, cbAfter)
			}

			// Verify Close() stops background purge worker & sweep timer cleanly with no leaks.
			if closeErr := srv.Close(); closeErr != nil {
				t.Fatalf("srv.Close(): %v", closeErr)
			}

			select {
			case <-srv.grantPurgeDone:
			default:
				t.Fatal("expected grantPurgeDone channel to be closed after Server.Close")
			}

			srv.custody.mu.Lock()
			closed := srv.custody.closed
			timerNil := srv.custody.sweepTimer == nil
			srv.custody.mu.Unlock()

			srv.connections.mu.Lock()
			connClosed := srv.connections.closed
			connStarts := len(srv.connections.sealedBeginTxs)
			connCallbacks := len(srv.connections.sealedCallbackTxs)
			srv.connections.mu.Unlock()

			if !closed || !timerNil || !connClosed || connStarts != 0 || connCallbacks != 0 {
				t.Fatalf("after Close(): custody closed=%v timerNil=%v connClosed=%v start=%d callback=%d", closed, timerNil, connClosed, connStarts, connCallbacks)
			}
		})
	}
}

func (m *connectionManager) sealedGrantLockCount() int {
	m.sealedGrantLocksMu.Lock()
	defer m.sealedGrantLocksMu.Unlock()

	return len(m.sealedGrantLocks)
}

func TestClientCustodyR2_Finding5_RefCountedGrantLockRegistryAndSerialization(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x97, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x98, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x99)

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-r2f5"}
	now := time.Date(2026, 12, 15, 23, 0, 0, 0, time.UTC)

	for _, isSQLite := range []bool{false, true} {
		backendName := "memory"
		if isSQLite {
			backendName = "sqlite"
		}

		t.Run(backendName, func(t *testing.T) {
			t.Parallel()

			var acctSeq atomic.Int64

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/google/token":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "at-r2f5-0",
						"refresh_token": "rt-r2f5-1111",
						"token_type":    "Bearer",
						"expires_in":    3600,
						"scope":         "openid email https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.readonly",
					})
				case r.URL.Path == "/google/userinfo":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"email": fmt.Sprintf("alice-r2f5-%d@example.test", acctSeq.Load()),
					})
				case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"messages": []map[string]string{{"id": "msg-r2f5-1", "threadId": "thr-r2f5-1"}},
					})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockGoogle.Close)

			var store ProviderTokenStore

			if isSQLite {
				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "r2f5.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }

				t.Cleanup(func() { _ = st.Close() })
				store = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}
				st.nowFn = func() time.Time { return now }
				store = st
			}

			validator := &staticDirectValidator{
				tokens: map[string]TokenClaims{
					"tok-alice-r2f5": {
						Issuer:   aliceTenant.Issuer,
						Subject:  aliceTenant.Subject,
						Scopes:   []string{scopeRead, scopeWrite},
						ClientID: "cli-r2f5",
						JTI:      "jti-alice-r2f5",
					},
				},
			}

			srv, err := NewServer(Config{
				BaseURL:             "https://workit.example.test",
				ResourceURL:         "https://workit.example.test",
				UpstreamIssuer:      aliceTenant.Issuer,
				MasterKey:           masterKey,
				TokenStore:          store,
				BearerValidator:     validator,
				BrokerSigningKey:    brokerKey,
				EnableClientCustody: true,
				Environment:         "staging",
				GuestSignerKey:      guestPriv,
				GuestSignerID:       guestID,
				GoogleClientID:      "gid-r2f5",
				GoogleClientSecret:  "gcred-r2f5",
				GoogleAuthURL:       mockGoogle.URL + "/google/auth",
				GoogleTokenURL:      mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:   mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:   mockGoogle.URL,
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-r2f5"}
			trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

			adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
				Store:           localStore,
				API:             api,
				TrustSet:        trustSet,
				Environment:     "staging",
				ResourceURL:     "https://workit.example.test",
				ExpectedIssuer:  aliceTenant.Issuer,
				ExpectedSubject: aliceTenant.Subject,
				PollInterval:    time.Millisecond,
				Now:             func() time.Time { return now },
				ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}

			roTrue := true

			// 1. Repeated create -> use -> delete cycles MUST leave 0 retained entries in grant lock registry!
			for i := range 10 {
				acctSeq.Store(int64(i + 1))

				enrolled, enrollErr := adapter.Enroll(ctx, grantclient.EnrollRequest{
					Provider: "google",
					Services: []string{"gmail"},
					Readonly: &roTrue,
					OnAuthorizeURL: func(authURL string) error {
						cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, authURL, fmt.Sprintf("code-r2f5-%d", i))
						if cbRec.Code != http.StatusOK {
							return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
						}

						return nil
					},
				})
				if enrollErr != nil {
					t.Fatalf("cycle %d Enroll: %v", i, enrollErr)
				}

				gid, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

				if _, readErr := adapter.ExecuteRead(ctx, grantclient.ReadRequest{
					GrantID:    gid,
					ClientID:   "cli-r2f5",
					ToolName:   "workit_read",
					AllowedOps: []string{"gmail.users.messages.list"},
					ToolArguments: map[string]any{
						"account": fmt.Sprintf("alice-r2f5-%d@example.test", i+1),
						"calls":   []map[string]any{{"id": "c1", "op": "gmail.users.messages.list"}},
					},
				}); readErr != nil {
					t.Fatalf("cycle %d ExecuteRead: %v", i, readErr)
				}

				if delErr := adapter.DeleteGrant(ctx, gid); delErr != nil {
					t.Fatalf("cycle %d DeleteGrant: %v", i, delErr)
				}

				if gotLocks := srv.connections.sealedGrantLockCount(); gotLocks != 0 {
					t.Fatalf("cycle %d: sealedGrantLockCount() = %d, want 0", i, gotLocks)
				}
			}

			// 2. Concurrent goroutines contending on the SAME grant ID MUST serialize strictly without overlap
			//    and leave 0 retained entries once all waiters finish!
			contendedGrantID := testFixedBytes(0x55, grantIDLen)

			var (
				wg        sync.WaitGroup
				active    atomic.Int32
				overlaps  atomic.Int32
				totalRuns atomic.Int32
			)

			const (
				workers    = 16
				iterations = 25
			)

			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()

					for range iterations {
						unlock := srv.connections.lockSealedGrant(contendedGrantID)

						cur := active.Add(1)
						if cur != 1 {
							overlaps.Add(1)
						}

						totalRuns.Add(1)
						active.Add(-1)
						unlock()
					}
				}()
			}

			wg.Wait()

			if overlaps.Load() != 0 {
				t.Fatalf("concurrent lockSealedGrant had %d overlapping critical sections, want 0", overlaps.Load())
			}

			if totalRuns.Load() != workers*iterations {
				t.Fatalf("totalRuns = %d, want %d", totalRuns.Load(), workers*iterations)
			}

			if gotLocks := srv.connections.sealedGrantLockCount(); gotLocks != 0 {
				t.Fatalf("sealedGrantLockCount() after concurrent contention = %d, want 0", gotLocks)
			}
		})
	}
}

func TestClientCustodyFinding4_ShutdownDuringInFlightRefreshLeavesRAMEmpty(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x91, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x92, ed25519.SeedSize))
	guestPriv, guestPub, guestID := newTestGuestIdentity(0x93)
	trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

	aliceTenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-shutdown-f4"}
	now := time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC)

	validator := &staticDirectValidator{
		tokens: map[string]TokenClaims{
			"tok-alice-f4": {
				Issuer:   aliceTenant.Issuer,
				Subject:  aliceTenant.Subject,
				ClientID: "cli-f4",
				JTI:      "jti-f4-1",
				Scopes:   []string{scopeRead, scopeWrite},
			},
		},
	}

	roTrue := true

	for _, isSQLite := range []bool{false, true} {
		storeName := "memory"
		if isSQLite {
			storeName = "sqlite"
		}

		for _, rotating := range []bool{true, false} {
			modeName := "non_rotating"
			if rotating {
				modeName = "rotating"
			}

			t.Run(storeName+"/"+modeName, func(t *testing.T) {
				t.Parallel()

				refreshEntered := make(chan struct{})
				releaseRefresh := make(chan struct{})

				mockM365 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
						_ = r.ParseForm()

						w.Header().Set("Content-Type", "application/json")

						if r.Form.Get("grant_type") == "authorization_code" {
							_ = json.NewEncoder(w).Encode(map[string]any{
								"access_token":  "at-f4-0",
								"refresh_token": "rt-f4-1111",
								"token_type":    "Bearer",
								"expires_in":    3600,
								"scope":         "offline_access Mail.Read",
							})

							return
						}

						close(refreshEntered)
						<-releaseRefresh

						resp := map[string]any{
							"access_token": "at-f4-1",
							"token_type":   "Bearer",
							"expires_in":   3600,
							"scope":        "offline_access Mail.Read",
						}
						if rotating {
							resp["refresh_token"] = "rt-f4-2222"
						}

						_ = json.NewEncoder(w).Encode(resp)

					case r.URL.Path == "/m365/me":
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{"mail": "alice-f4@example.test"})

					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(mockM365.Close)

				var (
					store      ProviderTokenStore
					grantStore GrantStore
				)

				if isSQLite {
					st, stErr := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "f4.db"), masterKey)
					if stErr != nil {
						t.Fatalf("NewSQLiteTokenStore: %v", stErr)
					}
					st.nowFn = func() time.Time { return now }

					t.Cleanup(func() { _ = st.Close() })
					store = st
					grantStore = st
				} else {
					st, stErr := NewMemoryTokenStore(masterKey)
					if stErr != nil {
						t.Fatalf("NewMemoryTokenStore: %v", stErr)
					}
					st.nowFn = func() time.Time { return now }
					store = st
					grantStore = st
				}

				srv, err := NewServer(Config{
					BaseURL:             "https://workit.example.test",
					ResourceURL:         "https://workit.example.test",
					UpstreamIssuer:      aliceTenant.Issuer,
					MasterKey:           masterKey,
					TokenStore:          store,
					BearerValidator:     validator,
					BrokerSigningKey:    brokerKey,
					EnableClientCustody: true,
					Environment:         "staging",
					GuestSignerKey:      guestPriv,
					GuestSignerID:       guestID,
					M365ClientID:        "m365-f4-cid",
					M365TenantID:        "common",
					M365AuthBaseURL:     mockM365.URL,
					M365GraphBaseURL:    mockM365.URL + "/graph",
					M365GraphMeURL:      mockM365.URL + "/m365/me",
					Now:                 func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				t.Cleanup(func() { _ = srv.Close() })

				localStore, err := grantclient.NewStore(t.TempDir(), newTestOSClientSeedStore())
				if err != nil {
					t.Fatalf("NewStore: %v", err)
				}

				api := &inProcessCustodyAPI{srv: srv, bearer: "tok-alice-f4"}

				adapter, err := grantclient.NewAdapter(grantclient.AdapterConfig{
					Store:           localStore,
					API:             api,
					TrustSet:        trustSet,
					Environment:     "staging",
					ResourceURL:     "https://workit.example.test",
					ExpectedIssuer:  aliceTenant.Issuer,
					ExpectedSubject: aliceTenant.Subject,
					PollInterval:    time.Millisecond,
					Now:             func() time.Time { return now },
					ApproveFunc:     func(context.Context, grantclient.ApprovalPrompt) error { return nil },
				})
				if err != nil {
					t.Fatalf("NewAdapter: %v", err)
				}

				enrolled, err := adapter.Enroll(ctx, grantclient.EnrollRequest{
					Provider: "m365",
					Services: []string{"outlook"},
					Readonly: &roTrue,
					OnAuthorizeURL: func(authURL string) error {
						cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, authURL, "code-f4-1")
						if cbRec.Code != http.StatusOK {
							return fmt.Errorf("%w: callback HTTP %d", errTestCustodyHTTP, cbRec.Code)
						}

						return nil
					},
				})
				if err != nil {
					t.Fatalf("Enroll: %v", err)
				}

				grantID, _ := decodeCanonicalBase64URL(enrolled.GrantID, grantIDLen)

				rec1, err := localStore.LoadRecord("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
				if err != nil {
					t.Fatalf("LoadRecord: %v", err)
				}

				ownerPriv, err := localStore.LoadPrivateKey("https://workit.example.test", aliceTenant.Issuer, aliceTenant.Subject, grantID)
				if err != nil {
					t.Fatalf("LoadPrivateKey: %v", err)
				}

				mcpBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"m365_outlook_search","arguments":{"account":"alice-f4@example.test","query":"Hi","top":5}}}`)
				prop := grantseal.OperationProposal{
					Action:              custodyActionMCPRead,
					ClientID:            "cli-f4",
					AllowedOps:          []string{"m365_outlook_search"},
					ResourceConstraints: map[string]string{"provider": "m365", "account": "alice-f4@example.test", "tool": "m365_outlook_search"},
					MaxCalls:            1,
					Deadline:            uint64(now.Add(30 * time.Second).Unix()),
					RequestHash:         sha256.Sum256(mcpBody),
				}

				offerResp, err := api.OfferClientCustody(ctx, grantclient.OfferRequest{
					Blob:           rec1.Blob,
					SignerID:       rec1.SignerID,
					Receipt:        rec1.Receipt,
					OwnerPublicKey: ownerPriv.PublicKeyBytes(),
					Proposal:       prop,
				})
				if err != nil {
					t.Fatalf("OfferClientCustody: %v", err)
				}

				gPub, _ := grantseal.ParsePublicKey(offerResp.GuestPublicKey)
				binding, blobDigest, _ := grantseal.InspectGrant(rec1.Blob)
				transcriptBytes, _ := (grantseal.GuestOfferTranscript{
					Binding:        binding,
					BlobDigest:     blobDigest,
					Proposal:       prop,
					BootID:         offerResp.BootID,
					Challenge:      offerResp.Challenge,
					GuestPublicKey: gPub,
					OfferExpiry:    offerResp.OfferExpiry,
				}).MarshalBinary()
				dek, _, _ := grantseal.OpenGrantDEK(ownerPriv, rec1.Blob)
				frame, _ := grantseal.SealGuestUse(gPub, dek, transcriptBytes)
				clear(dek)

				type useResult struct {
					resp grantclient.UseResponse
					err  error
				}

				useDone := make(chan useResult, 1)

				go func() {
					resp, useErr := api.UseClientCustody(ctx, grantclient.UseRequest{
						OfferID:    offerResp.OfferID,
						GuestFrame: frame,
					})
					useDone <- useResult{resp: resp, err: useErr}
				}()

				// Wait deterministically until the in-flight provider refresh request is inside the mock server.
				<-refreshEntered

				// Populate additional pending browser consent state before Close():
				// 1. One pending start awaiting consent (sealedBeginTxs).
				// 2. One approved consent awaiting provider callback (sealedCallbackTxs).
				// 3. One racing begin-to-callback transition parked right before callback map insertion.
				startExtra := func() grantclient.StartResponse {
					extraPriv, _, kErr := grantseal.GenerateKeyPair()
					if kErr != nil {
						t.Fatalf("GenerateKeyPair: %v", kErr)
					}

					started, sErr := api.StartClientCustody(ctx, grantclient.StartRequest{
						Mode:           string(CustodyClient),
						Provider:       "m365",
						Services:       []string{"outlook"},
						Readonly:       &roTrue,
						OwnerPublicKey: extraPriv.PublicKeyBytes(),
					})
					if sErr != nil {
						t.Fatalf("StartClientCustody before Close(): %v", sErr)
					}

					return started
				}

				_ = startExtra()

				cbStart := startExtra()
				cbPostReq := prepareConnectionBeginPost(ctx, t, srv, ProviderM365, cbStart.AuthorizeURL)
				cbPostRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(cbPostRec, cbPostReq)

				if cbPostRec.Code != http.StatusSeeOther && cbPostRec.Code != http.StatusFound {
					t.Fatalf("callback-pending begin POST HTTP %d, want redirect", cbPostRec.Code)
				}

				raceStart := startExtra()
				racePostReq := prepareConnectionBeginPost(ctx, t, srv, ProviderM365, raceStart.AuthorizeURL)

				beginTransitionEntered := make(chan struct{})
				releaseBeginTransition := make(chan struct{})
				srv.connections.onBeforeStoreSealedCallback = func() {
					close(beginTransitionEntered)
					<-releaseBeginTransition
				}

				racePostDone := make(chan int, 1)

				go func() {
					raceRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(raceRec, racePostReq)

					racePostDone <- raceRec.Code
				}()

				<-beginTransitionEntered

				srv.connections.mu.Lock()
				preCloseStarts := len(srv.connections.sealedBeginTxs)
				preCloseCallbacks := len(srv.connections.sealedCallbackTxs)
				srv.connections.mu.Unlock()

				if preCloseStarts != 1 || preCloseCallbacks != 1 {
					t.Fatalf("pre-Close() connection maps = (start=%d callback=%d), want (1,1)", preCloseStarts, preCloseCallbacks)
				}

				// Close the server mid-exchange & mid-consent-transition, then release both blocked operations.
				if closeErr := srv.Close(); closeErr != nil {
					t.Fatalf("srv.Close: %v", closeErr)
				}

				close(releaseRefresh)
				close(releaseBeginTransition)

				res := <-useDone
				if res.err == nil {
					t.Fatalf("expected UseClientCustody to fail after mid-exchange Close(), got %+v", res.resp)
				}

				if raceCode := <-racePostDone; raceCode != http.StatusServiceUnavailable {
					t.Fatalf("racing begin-to-callback POST HTTP %d, want 503 after Close()", raceCode)
				}

				// Post-close OfferClientCustody and StartClientCustody MUST fail and never repopulate RAM.
				if _, postOfferErr := api.OfferClientCustody(ctx, grantclient.OfferRequest{
					Blob:           rec1.Blob,
					SignerID:       rec1.SignerID,
					Receipt:        rec1.Receipt,
					OwnerPublicKey: ownerPriv.PublicKeyBytes(),
					Proposal:       prop,
				}); postOfferErr == nil {
					t.Fatal("expected OfferClientCustody after Close() to fail")
				}

				if _, postStartErr := api.StartClientCustody(ctx, grantclient.StartRequest{
					Mode:           string(CustodyClient),
					Provider:       "m365",
					Services:       []string{"outlook"},
					Readonly:       &roTrue,
					OwnerPublicKey: ownerPriv.PublicKeyBytes(),
				}); postStartErr == nil {
					t.Fatal("expected StartClientCustody after Close() to fail")
				}

				if _, directStartErr := srv.connections.startSealedConnection(SealedStartRequest{
					Mode:          CustodyClient,
					Tenant:        aliceTenant,
					Provider:      ProviderM365,
					RecipientHash: make([]byte, grantHashLen),
					Services:      []string{"outlook"},
					Readonly:      &roTrue,
					Sink:          &clientCustodyGrantSink{engine: srv.custody},
				}); !errors.Is(directStartErr, errCustodyEngineClosed) {
					t.Fatalf("direct startSealedConnection after Close() = %v, want errCustodyEngineClosed", directStartErr)
				}

				// Assert ZERO entries across ALL custody RAM maps, nil sweep timer, AND empty connection maps!
				srv.custody.mu.Lock()
				gotClaims := len(srv.custody.claims)
				gotOffers := len(srv.custody.offers)
				gotHandles := len(srv.custody.handles)
				gotGrantAccounts := len(srv.custody.grantAccounts)
				gotTimerNil := srv.custody.sweepTimer == nil
				gotClosed := srv.custody.closed
				srv.custody.mu.Unlock()

				srv.connections.mu.Lock()
				gotConnClosed := srv.connections.closed
				gotStartTxs := len(srv.connections.sealedBeginTxs)
				gotCallbackTxs := len(srv.connections.sealedCallbackTxs)
				srv.connections.mu.Unlock()

				if !gotClosed || gotClaims != 0 || gotOffers != 0 || gotHandles != 0 || gotGrantAccounts != 0 || !gotTimerNil ||
					!gotConnClosed || gotStartTxs != 0 || gotCallbackTxs != 0 {
					t.Fatalf(
						"closed server RAM not clean: closed=%v claims=%d offers=%d handles=%d grantAccounts=%d timerNil=%v connClosed=%v start=%d callback=%d",
						gotClosed,
						gotClaims,
						gotOffers,
						gotHandles,
						gotGrantAccounts,
						gotTimerNil,
						gotConnClosed,
						gotStartTxs,
						gotCallbackTxs,
					)
				}

				// Assert durable grant head was cleanly transitioned (NEVER left in exchanging)!
				head, err := grantStore.GetGrant(ctx, aliceTenant, grantID)
				if err != nil {
					t.Fatalf("GetGrant after mid-exchange Close(): %v", err)
				}

				wantState := GrantStateCurrent
				if rotating {
					wantState = GrantStateLocked
				}

				if head.State != wantState || head.PendingUntil != nil {
					t.Fatalf("durable grant head after %s mid-exchange Close() = %+v, want state=%q nil pending_until", modeName, head, wantState)
				}
			})
		}
	}
}

// TestSecurityMutation_25_VaultStoreAuthCSPandWebAuthnVerify is Blue-Team Case 25:
// proves strict feature gating, zero-JS preservation on legacy pages, CSP3 external
// hash integrity on /vault & /unlock, dedicated OAuth+PKCE browser login with
// __Host-wk-vault + CSRF + exact Origin + 5m cap + discarded refresh token, real
// WebAuthn L3 assertion verification against Plane A ID-2(b) (ES256, EdDSA, synced
// zero-counter, atomic /counter CAS, null & non-null userHandle, negative proofs,
// PRF rejection), synchronized Close/Sweep RAM hygiene, and SQLite/Memory VaultStore parity.
func TestSecurityMutation_25_VaultStoreAuthCSPandWebAuthnVerify(t *testing.T) {
	ctx := context.Background()
	masterKey := bytes.Repeat([]byte{0x5a}, masterKeyLen)
	resourceURL := "https://workit.automagik.si"

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 15, 14, 30, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return curTime
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

	// 1 & 2. Disabled gate (EnableBrowserVault == false): all vault routes return 404,
	// existing pages stay strictly zero-JS browserCSP.
	t.Run("disabled_gate_and_legacy_zero_js", func(t *testing.T) {
		memStore, err := NewMemoryTokenStore(masterKey)
		if err != nil {
			t.Fatal(err)
		}

		srv, err := NewServer(Config{
			BaseURL:              resourceURL,
			ResourceURL:          resourceURL,
			UpstreamIssuer:       planeA.issuer,
			UpstreamAuthURL:      planeA.issuer + "/oauth2/authorize",
			UpstreamTokenURL:     planeA.issuer + "/oauth2/token",
			UpstreamJWKSURL:      planeA.issuer + "/jwks",
			UpstreamClientID:     planeA.clientID,
			UpstreamClientSecret: planeA.clientAuth,
			MasterKey:            masterKey,
			TokenStore:           memStore,
			EnableBrowserVault:   false,
			Now:                  nowFn,
		})
		if err != nil {
			// Hosted mode requires SQLite when UpstreamClientID is set; construct with SQLite.
			dbPath := filepath.Join(t.TempDir(), "case25-disabled.db")

			sqStore, sqErr := NewSQLiteTokenStore(ctx, dbPath, masterKey)
			if sqErr != nil {
				t.Fatal(sqErr)
			}

			t.Cleanup(func() { _ = sqStore.Close() })

			srv, err = NewServer(Config{
				BaseURL:              resourceURL,
				ResourceURL:          resourceURL,
				UpstreamIssuer:       planeA.issuer,
				UpstreamAuthURL:      planeA.issuer + "/oauth2/authorize",
				UpstreamTokenURL:     planeA.issuer + "/oauth2/token",
				UpstreamJWKSURL:      planeA.issuer + "/jwks",
				UpstreamClientID:     planeA.clientID,
				UpstreamClientSecret: planeA.clientAuth,
				MasterKey:            masterKey,
				TokenStore:           sqStore,
				EnableBrowserVault:   false,
				Now:                  nowFn,
			})
			if err != nil {
				t.Fatalf("NewServer disabled: %v", err)
			}
		}
		defer func() { _ = srv.Close() }()

		for _, ep := range []struct{ method, path string }{
			{http.MethodGet, "/vault"},
			{http.MethodGet, "/unlock"},
			{http.MethodGet, "/vault/auth/start"},
			{http.MethodGet, "/vault/auth/callback"},
			{http.MethodPost, "/vault/auth/logout"},
			{http.MethodGet, "/vault/v1/session"},
			{http.MethodPost, "/vault/v1/challenge"},
			{http.MethodPost, "/vault/v1/verify"},
			{http.MethodGet, vaultBundle.assetPath},
			{http.MethodGet, "/assets/vault.js"},
		} {
			req := httptest.NewRequestWithContext(ctx, ep.method, ep.path, nil)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Fatalf("disabled %s %s = %d, want 404", ep.method, ep.path, rec.Code)
			}
		}

		for _, legacy := range []string{"/", "/privacy", "/terms"} {
			rec := tokenBrokerRequest(srv, http.MethodGet, legacy, "")
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") != browserCSP {
				t.Fatalf("legacy %s = (%d, %q), want (200, browserCSP)", legacy, rec.Code, rec.Header().Get("Content-Security-Policy"))
			}

			if strings.Contains(rec.Header().Get("Content-Security-Policy"), "sha384-") {
				t.Fatalf("legacy %s CSP must never include sha384 hash", legacy)
			}
		}
	})

	// Build enabled hosted SQLite server for subtests 3..6.
	dbPath := filepath.Join(t.TempDir(), "case25-enabled.db")

	sqStore, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = sqStore.Close() })

	srv, err := NewServer(Config{
		BaseURL:                   resourceURL,
		ResourceURL:               resourceURL,
		UpstreamIssuer:            planeA.issuer,
		UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
		UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
		UpstreamJWKSURL:           planeA.issuer + "/jwks",
		UpstreamClientID:          planeA.clientID,
		UpstreamClientSecret:      planeA.clientAuth,
		UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
		UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
		MasterKey:                 masterKey,
		TokenStore:                sqStore,
		EnableBrowserVault:        true,
		VaultRPID:                 defaultVaultRPID,
		HTTPClient:                planeA.httpServer.Client(),
		Now:                       nowFn,
	})
	if err != nil {
		t.Fatalf("NewServer enabled: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// 3. Enabled CSP3 external hash + SRI + strict security headers + zero CORS + legacy pages untouched.
	t.Run("enabled_csp3_headers_and_script_integrity", func(t *testing.T) {
		jsRec := tokenBrokerRequest(srv, http.MethodGet, vaultBundle.assetPath, "")
		if jsRec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", vaultBundle.assetPath, jsRec.Code)
		}

		sum := sha512.Sum384(jsRec.Body.Bytes())
		wantSRI := "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
		wantCSP := "default-src 'none'; script-src '" + wantSRI + "'; script-src-attr 'none'; " +
			"style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
			"worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

		for _, path := range []string{"/vault", "/unlock"} {
			rec := tokenBrokerRequest(srv, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d", path, rec.Code)
			}

			if rec.Header().Get("Content-Security-Policy") != wantCSP {
				t.Fatalf("%s CSP mismatch:\ngot:  %s\nwant: %s", path, rec.Header().Get("Content-Security-Policy"), wantCSP)
			}

			for k, want := range map[string]string{
				"Cache-Control":              "no-store",
				"Referrer-Policy":            "no-referrer",
				"X-Content-Type-Options":     "nosniff",
				"X-Frame-Options":            "DENY",
				"Cross-Origin-Opener-Policy": "same-origin",
				"Permissions-Policy":         "publickey-credentials-get=(self)",
			} {
				if rec.Header().Get(k) != want {
					t.Fatalf("%s header %s = %q, want %q", path, k, rec.Header().Get(k), want)
				}
			}

			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("%s emitted forbidden CORS header", path)
			}

			if !strings.Contains(rec.Body.String(), `integrity="`+wantSRI+`"`) {
				t.Fatalf("%s missing matching SRI attribute %q", path, wantSRI)
			}
		}

		// Legacy pages remain zero-JS browserCSP.
		for _, legacy := range []string{"/", "/privacy", "/terms"} {
			rec := tokenBrokerRequest(srv, http.MethodGet, legacy, "")
			if rec.Header().Get("Content-Security-Policy") != browserCSP {
				t.Fatalf("enabled legacy %s CSP changed: %q", legacy, rec.Header().Get("Content-Security-Policy"))
			}
		}
	})

	// 4. Browser OAuth login + PKCE S256 + __Host-wk-vault + discarded refresh + 5m cap + mutation guards.
	t.Run("oauth_login_session_cap_csrf_origin_and_broker_rejection", func(t *testing.T) {
		sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-case25-auth", "/vault")

		if sessCookie.Name != "__Host-wk-vault" || !sessCookie.Secure || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode || sessCookie.Path != "/" {
			t.Fatalf("unexpected vault session cookie attributes: %+v", sessCookie)
		}

		// Verify 5-minute session cap even though upstream access token TTL was 15m, and refresh token was discarded!
		srv.vaultAuth.mu.Lock()
		ramSess := srv.vaultAuth.sessions[sessCookie.Value]
		srv.vaultAuth.mu.Unlock()

		if ramSess == nil {
			t.Fatal("expected active RAM session")
		}

		if ramSess.ExpiresAt.Sub(ramSess.CreatedAt) != 5*time.Minute {
			t.Fatalf("session TTL = %v, want 5m cap", ramSess.ExpiresAt.Sub(ramSess.CreatedAt))
		}

		// Missing Origin -> 403.
		reqNoOrig := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		reqNoOrig.Header.Set(vaultCSRFHeader, csrfToken)
		reqNoOrig.AddCookie(sessCookie)
		recNoOrig := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recNoOrig, reqNoOrig)

		if recNoOrig.Code != http.StatusForbidden {
			t.Fatalf("missing Origin = %d, want 403", recNoOrig.Code)
		}

		// Wrong / sibling Origin -> 403.
		reqBadOrig := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		reqBadOrig.Header.Set("Origin", "https://evil.automagik.si")
		reqBadOrig.Header.Set(vaultCSRFHeader, csrfToken)
		reqBadOrig.AddCookie(sessCookie)
		recBadOrig := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recBadOrig, reqBadOrig)

		if recBadOrig.Code != http.StatusForbidden {
			t.Fatalf("sibling Origin = %d, want 403", recBadOrig.Code)
		}

		// Cookie-only POST (missing CSRF) -> 403.
		reqNoCSRF := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		reqNoCSRF.Header.Set("Origin", resourceURL)
		reqNoCSRF.AddCookie(sessCookie)
		recNoCSRF := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recNoCSRF, reqNoCSRF)

		if recNoCSRF.Code != http.StatusForbidden {
			t.Fatalf("cookie-only POST = %d, want 403", recNoCSRF.Code)
		}

		// Wrong CSRF -> 403.
		reqBadCSRF := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		reqBadCSRF.Header.Set("Origin", resourceURL)
		reqBadCSRF.Header.Set(vaultCSRFHeader, "wrong-csrf-token")
		reqBadCSRF.AddCookie(sessCookie)
		recBadCSRF := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recBadCSRF, reqBadCSRF)

		if recBadCSRF.Code != http.StatusForbidden {
			t.Fatalf("wrong CSRF = %d, want 403", recBadCSRF.Code)
		}

		// Broker Authorization header rejected -> 403.
		reqBroker := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		reqBroker.Header.Set("Origin", resourceURL)
		reqBroker.Header.Set(vaultCSRFHeader, csrfToken)
		reqBroker.Header.Set("Authorization", "Bearer fake-broker-jwt")
		reqBroker.AddCookie(sessCookie)
		recBroker := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recBroker, reqBroker)

		if recBroker.Code != http.StatusForbidden {
			t.Fatalf("broker token on /vault/v1/challenge = %d, want 403", recBroker.Code)
		}

		// Read-only session cannot request state-changing action (vault_create) -> 403 insufficient_scope.
		planeA.mu.Lock()
		planeA.accessScopes = "openid profile workit:read"
		planeA.mu.Unlock()

		roCookie, roCSRF := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-case25-ro", "/vault")

		planeA.mu.Lock()
		planeA.accessScopes = "openid profile workit:read workit:write"
		planeA.mu.Unlock()

		reqROWrite := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_create"}`))
		reqROWrite.Header.Set("Origin", resourceURL)
		reqROWrite.Header.Set(vaultCSRFHeader, roCSRF)
		reqROWrite.AddCookie(roCookie)
		recROWrite := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recROWrite, reqROWrite)

		if recROWrite.Code != http.StatusForbidden {
			t.Fatalf("read-only vault_create = %d, want 403", recROWrite.Code)
		}

		// Expired session (> 5m) -> 401.
		advanceClock(6 * time.Minute)
		reqExp := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		reqExp.Header.Set("Origin", resourceURL)
		reqExp.Header.Set(vaultCSRFHeader, csrfToken)
		reqExp.AddCookie(sessCookie)
		recExp := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recExp, reqExp)

		if recExp.Code != http.StatusUnauthorized {
			t.Fatalf("expired session = %d, want 401", recExp.Code)
		}
	})

	// 5. Full WebAuthn assertion verification against mock Plane A ID-2(b).
	t.Run("webauthn_verify_plane_a_contract_and_negative_cases", func(t *testing.T) {
		sub := "user-case25-webauthn"
		sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/unlock")

		// Register ES256 (P-256) singleDevice counter-based passkey (counter=42) and EdDSA multiDevice synced passkey (counter=0).
		p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		esCredRaw := bytes.Repeat([]byte{0x61}, 20)
		esCredID := planeA.registerPasskeyWithDeviceType(sub, esCredRaw, encodeTestCOSEEC2(t, &p256Key.PublicKey, vaultCOSEAlgES256, vaultCOSECrvP256, 32), 42, true, "singleDevice", false)

		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		edCredRaw := bytes.Repeat([]byte{0x62}, 20)
		edCredID := planeA.registerPasskeyWithDeviceType(sub, edCredRaw, encodeTestCOSEEd25519(edPub), 0, true, "multiDevice", true)

		revokedRaw := bytes.Repeat([]byte{0x63}, 20)
		revokedID := planeA.registerPasskeyWithDeviceType(sub, revokedRaw, encodeTestCOSEEd25519(edPub), 0, false, "multiDevice", true)

		const (
			singleDeviceFlags  = byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV)
			syncedFlags        = byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
			multiUnbackedFlags = byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE)
		)

		issueChallengeWithMeta := func(action string, epoch, revision int64, proposalDigest []byte) vaultChallengeHTTPResponse {
			t.Helper()

			chPayload := vaultChallengeHTTPRequest{
				Action:   action,
				Epoch:    epoch,
				Revision: revision,
			}
			if len(proposalDigest) > 0 {
				chPayload.ProposalDigest = encodeCanonicalBase64URL(proposalDigest)
			}

			bodyBytes, _ := json.Marshal(chPayload)
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", bytes.NewReader(bodyBytes))
			req.Header.Set("Origin", resourceURL)
			req.Header.Set(vaultCSRFHeader, csrfToken)
			req.AddCookie(sessCookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("POST /vault/v1/challenge(%s) = %d, body = %s", action, rec.Code, rec.Body.String())
			}

			var out vaultChallengeHTTPResponse
			if unmErr := json.Unmarshal(rec.Body.Bytes(), &out); unmErr != nil {
				t.Fatal(unmErr)
			}

			return out
		}

		issueChallenge := func(action string) vaultChallengeHTTPResponse {
			t.Helper()

			return issueChallengeWithMeta(action, 1, 1, nil)
		}

		postVerifyRaw := func(rawBody string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/verify", strings.NewReader(rawBody))
			req.Header.Set("Origin", resourceURL)
			req.Header.Set(vaultCSRFHeader, csrfToken)
			req.AddCookie(sessCookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			return rec
		}

		buildVerifyJSON := func(ch vaultChallengeHTTPResponse, credID string, signer any, alg int64, flags byte, signCount uint32, origin string, rpID string, crossOrigin *bool, userHandle *string) string {
			chBytes, decErr := decodeCanonicalBase64URL(ch.Challenge, vaultChallengeBytes)
			if decErr != nil {
				t.Fatal(decErr)
			}

			cd := buildTestClientDataJSON("webauthn.get", chBytes, origin, crossOrigin)
			ad := buildTestAuthData(rpID, flags, signCount, nil)
			sig := signTestAssertion(t, signer, alg, ad, cd)

			payload := vaultVerifyHTTPRequest{
				ChallengeID:       ch.ChallengeID,
				RawID:             credID,
				ClientDataJSON:    encodeCanonicalBase64URL(cd),
				AuthenticatorData: encodeCanonicalBase64URL(ad),
				Signature:         encodeCanonicalBase64URL(sig),
				UserHandle:        userHandle,
			}
			raw, _ := json.Marshal(payload)

			return string(raw)
		}

		// 5a. ES256 singleDevice passkey with counter 42 -> 43 + random Better Auth userHandle while userHandleB64Url == null PASSES!
		randomBetterAuthHandle := encodeCanonicalBase64URL(bytes.Repeat([]byte{0x77}, 24))
		chES := issueChallenge("vault_create")

		recES := postVerifyRaw(buildVerifyJSON(chES, esCredID, p256Key, vaultCOSEAlgES256, singleDeviceFlags, 43, resourceURL, defaultVaultRPID, nil, &randomBetterAuthHandle))
		if recES.Code != http.StatusOK {
			t.Fatalf("ES256 verify = %d, body = %s", recES.Code, recES.Body.String())
		}

		var permitES vaultVerifyHTTPResponse
		if unmErr := json.Unmarshal(recES.Body.Bytes(), &permitES); unmErr != nil {
			t.Fatal(unmErr)
		}

		// Verify /counter was atomically incremented to 43!
		planeA.mu.Lock()
		gotCounter := planeA.passkeys[sub+"|"+esCredID].counter
		gotCalls := planeA.counterCalls
		planeA.mu.Unlock()

		if gotCounter != 43 || gotCalls != 1 {
			t.Fatalf("after ES256 verify: counter=%d calls=%d, want (43, 1)", gotCounter, gotCalls)
		}

		// Challenge replay MUST fail closed (410).
		if replayRec := postVerifyRaw(buildVerifyJSON(chES, esCredID, p256Key, vaultCOSEAlgES256, singleDeviceFlags, 44, resourceURL, defaultVaultRPID, nil, nil)); replayRec.Code != http.StatusGone {
			t.Fatalf("challenge replay = %d, want 410", replayRec.Code)
		}

		// Permit binding checks: wrong action fails (and consumes permit!), then fresh permit succeeds once and rejects replay!
		tenant := TenantKey{Issuer: planeA.issuer, Subject: sub}
		if _, misErr := srv.vaultAuth.consumePermit(tenant, sessCookie.Value, permitES.PermitID, "vault_reset", 1, 1, nil); !errors.Is(misErr, errVaultPermitMismatch) {
			t.Fatalf("wrong-action consumePermit err = %v, want errVaultPermitMismatch", misErr)
		}

		// 5b. Synced EdDSA multiDevice zero-counter passkey (counter=0, signCount=0, UP|UV|BE|BS) PASSES WITHOUT calling /counter!
		propDigest := bytes.Repeat([]byte{0xab}, grantHashLen)
		chEd := issueChallengeWithMeta("vault_unlock", 2, 3, propDigest)

		recEd := postVerifyRaw(buildVerifyJSON(chEd, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, nil))
		if recEd.Code != http.StatusOK {
			t.Fatalf("EdDSA synced verify = %d, body = %s", recEd.Code, recEd.Body.String())
		}

		// Legitimate multiDevice backup state transition (UP|UV|BE with BS=0) also PASSES!
		chEdBS0 := issueChallenge("vault_unlock")
		if recBS0 := postVerifyRaw(buildVerifyJSON(chEdBS0, edCredID, edPriv, vaultCOSEAlgEdDSA, multiUnbackedFlags, 0, resourceURL, defaultVaultRPID, nil, nil)); recBS0.Code != http.StatusOK {
			t.Fatalf("EdDSA multiDevice BS=0 transition = %d, body = %s", recBS0.Code, recBS0.Body.String())
		}

		// BE/BS negative checks: multiDevice with BE=0, singleDevice with BE=1, and invalid BS=1/BE=0 ALL FAIL CLOSED!
		chMultiNoBE := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chMultiNoBE, edCredID, edPriv, vaultCOSEAlgEdDSA, singleDeviceFlags, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("multiDevice with BE=0 = %d, want 403", rec.Code)
		}

		chSingleWithBE := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chSingleWithBE, esCredID, p256Key, vaultCOSEAlgES256, multiUnbackedFlags, 44, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("singleDevice with BE=1 = %d, want 403", rec.Code)
		}

		chBSNoBE := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chBSNoBE, edCredID, edPriv, vaultCOSEAlgEdDSA, vaultWebAuthnFlagUP|vaultWebAuthnFlagUV|vaultWebAuthnFlagBS, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("BS=1 with BE=0 = %d, want 403", rec.Code)
		}

		planeA.mu.Lock()
		callsAfterSynced := planeA.counterCalls
		planeA.mu.Unlock()

		if callsAfterSynced != 1 {
			t.Fatalf("synced zero-counter passkey must NOT call /counter; calls = %d", callsAfterSynced)
		}

		var permitEd vaultVerifyHTTPResponse
		if unmErr := json.Unmarshal(recEd.Body.Bytes(), &permitEd); unmErr != nil {
			t.Fatal(unmErr)
		}

		gotCred, err := srv.vaultAuth.consumePermit(tenant, sessCookie.Value, permitEd.PermitID, "vault_unlock", 2, 3, propDigest)
		if err != nil || !bytes.Equal(gotCred, edCredRaw) {
			t.Fatalf("consumePermit valid = (%x, %v)", gotCred, err)
		}

		if _, repErr := srv.vaultAuth.consumePermit(tenant, sessCookie.Value, permitEd.PermitID, "vault_unlock", 2, 3, propDigest); !errors.Is(repErr, errVaultPermitNotFound) {
			t.Fatalf("permit replay err = %v, want errVaultPermitNotFound", repErr)
		}

		// 5c. Regressed counter (43 <= 43) FAILS CLOSED!
		chReg := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chReg, esCredID, p256Key, vaultCOSEAlgES256, singleDeviceFlags, 43, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("counter regression = %d, want 403", rec.Code)
		}

		// 5d. Plane A 409 counter_conflict FAILS CLOSED!
		planeA.mu.Lock()
		planeA.forceCounter409 = true
		planeA.mu.Unlock()

		chConf := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chConf, esCredID, p256Key, vaultCOSEAlgES256, singleDeviceFlags, 44, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusConflict {
			t.Fatalf("counter 409 conflict = %d, want 409", rec.Code)
		}

		planeA.mu.Lock()
		planeA.forceCounter409 = false
		planeA.mu.Unlock()

		// 5e. Non-null userHandleB64Url mismatch FAILS CLOSED; exact match PASSES!
		expectedHandle := encodeCanonicalBase64URL(bytes.Repeat([]byte{0x88}, 16))
		wrongHandle := encodeCanonicalBase64URL(bytes.Repeat([]byte{0x99}, 16))

		planeA.mu.Lock()
		planeA.userHandles[sub] = &expectedHandle
		planeA.mu.Unlock()

		chUHBad := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chUHBad, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, &wrongHandle)); rec.Code != http.StatusForbidden {
			t.Fatalf("non-null userHandle mismatch = %d, want 403", rec.Code)
		}

		chUHOK := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chUHOK, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, &expectedHandle)); rec.Code != http.StatusOK {
			t.Fatalf("non-null userHandle exact match = %d, want 200", rec.Code)
		}

		planeA.mu.Lock()
		planeA.userHandles[sub] = nil
		planeA.mu.Unlock()

		// 5f. PRF / clientExtensionResults / extra fields in /vault/v1/verify MUST FAIL CLOSED (400)!
		chPRF := issueChallenge("vault_unlock")
		validJSON := buildVerifyJSON(chPRF, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, nil)

		for _, badField := range []string{
			`,"prf":{"results":{"first":"AAAA"}}`,
			`,"clientExtensionResults":{"prf":{}}`,
			`,"extensions":{"prf":{}}`,
		} {
			mutated := strings.TrimSuffix(validJSON, "}") + badField + "}"
			if rec := postVerifyRaw(mutated); rec.Code != http.StatusBadRequest {
				t.Fatalf("verify with %s = %d, want 400", badField, rec.Code)
			}
		}

		// 5g. Revoked credential, unknown credential, missing UV, missing UP, wrong rpId, wrong origin, crossOrigin=true ALL FAIL CLOSED!
		chRev := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chRev, revokedID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("revoked credential = %d, want 403", rec.Code)
		}

		chMiss := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chMiss, encodeCanonicalBase64URL(bytes.Repeat([]byte{0xfe}, 16)), edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("unknown/404 credential = %d, want 403", rec.Code)
		}

		chNoUV := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chNoUV, edCredID, edPriv, vaultCOSEAlgEdDSA, vaultWebAuthnFlagUP|vaultWebAuthnFlagBE|vaultWebAuthnFlagBS, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("missing UV = %d, want 403", rec.Code)
		}

		chNoUP := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chNoUP, edCredID, edPriv, vaultCOSEAlgEdDSA, vaultWebAuthnFlagUV|vaultWebAuthnFlagBE|vaultWebAuthnFlagBS, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("missing UP = %d, want 403", rec.Code)
		}

		chBadRP := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chBadRP, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, "evil.example", nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("wrong rpIdHash = %d, want 403", rec.Code)
		}

		chBadOrig := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chBadOrig, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, "https://other.automagik.si", defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("wrong clientData origin = %d, want 403", rec.Code)
		}

		crossTrue := true

		chCross := issueChallenge("vault_unlock")
		if rec := postVerifyRaw(buildVerifyJSON(chCross, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, &crossTrue, nil)); rec.Code != http.StatusForbidden {
			t.Fatalf("crossOrigin=true = %d, want 403", rec.Code)
		}

		// 5h. Tampered proofJws (typ, iss, aud, nonce, exp, outer mismatch) ALL FAIL CLOSED!
		proofCases := []struct {
			name   string
			mutate func(hdr map[string]string, payload *idPasskeyProofPayload, outer *idPasskeyLookupResponse)
		}{
			{"bad_typ", func(hdr map[string]string, _ *idPasskeyProofPayload, _ *idPasskeyLookupResponse) { hdr["typ"] = "JWT" }},
			{"bad_iss", func(_ map[string]string, p *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
				p.Iss = "https://evil.example/api/auth"
				o.Iss = p.Iss
			}},
			{"bad_aud", func(_ map[string]string, p *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
				p.Aud = "https://other.automagik.si"
				o.Aud = p.Aud
			}},
			{"bad_nonce", func(_ map[string]string, p *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
				p.Nonce = "wrong-nonce"
				o.Nonce = p.Nonce
			}},
			{"expired_proof", func(_ map[string]string, p *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
				p.IAT -= 120
				p.EXP -= 120
				o.IssuedAt = p.IAT
				o.ExpiresAt = p.EXP
			}},
			{"outer_mismatch", func(_ map[string]string, _ *idPasskeyProofPayload, o *idPasskeyLookupResponse) {
				o.Sub = "other-user"
			}},
		}

		for _, pc := range proofCases {
			planeA.mu.Lock()
			planeA.mutateProof = pc.mutate
			planeA.mu.Unlock()

			chMut := issueChallenge("vault_unlock")
			if rec := postVerifyRaw(buildVerifyJSON(chMut, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, nil)); rec.Code != http.StatusForbidden {
				t.Fatalf("proof mutation %s = %d, want 403", pc.name, rec.Code)
			}
		}

		planeA.mu.Lock()
		planeA.mutateProof = nil
		planeA.mu.Unlock()

		// 5i. Expired permit (> 60s) FAILS CLOSED!
		chExpPermit := issueChallenge("vault_unlock")

		recExpPermit := postVerifyRaw(buildVerifyJSON(chExpPermit, edCredID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0, resourceURL, defaultVaultRPID, nil, nil))
		if recExpPermit.Code != http.StatusOK {
			t.Fatalf("verify before permit expiry = %d", recExpPermit.Code)
		}

		var expPermit vaultVerifyHTTPResponse
		if unmErr := json.Unmarshal(recExpPermit.Body.Bytes(), &expPermit); unmErr != nil {
			t.Fatal(unmErr)
		}

		advanceClock(65 * time.Second)

		if _, expErr := srv.vaultAuth.consumePermit(tenant, sessCookie.Value, expPermit.PermitID, "vault_unlock", 1, 1, nil); !errors.Is(expErr, errVaultPermitNotFound) {
			t.Fatalf("expired permit consume err = %v, want errVaultPermitNotFound", expErr)
		}
	})

	// 6. Synchronized Sweep() and Close() leave ZERO RAM loginStates/sessions/challenges/permits!
	t.Run("synchronized_sweep_and_close_ram_hygiene", func(t *testing.T) {
		// Create a pending login state, session, challenge, and permit, then advance clock and Sweep().
		startReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil)
		srv.Handler().ServeHTTP(httptest.NewRecorder(), startReq)

		advanceClock(10 * time.Minute)
		srv.vaultAuth.Sweep(nowFn())

		srv.vaultAuth.mu.Lock()
		afterSweep := len(srv.vaultAuth.loginStates) + len(srv.vaultAuth.sessions) + len(srv.vaultAuth.challenges) + len(srv.vaultAuth.permits)
		srv.vaultAuth.mu.Unlock()

		if afterSweep != 0 {
			t.Fatalf("expected 0 RAM entries after Sweep, got %d", afterSweep)
		}

		// Create fresh live entries, then Close() server and verify 0 entries + closed rejection!
		sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, "user-case25-close", "/vault")
		chReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", strings.NewReader(`{"action":"vault_unlock"}`))
		chReq.Header.Set("Origin", resourceURL)
		chReq.Header.Set(vaultCSRFHeader, csrfToken)
		chReq.AddCookie(sessCookie)
		srv.Handler().ServeHTTP(httptest.NewRecorder(), chReq)

		if closeErr := srv.Close(); closeErr != nil {
			t.Fatalf("srv.Close: %v", closeErr)
		}

		srv.vaultAuth.mu.Lock()
		gotClosed := srv.vaultAuth.closed
		gotLogins := len(srv.vaultAuth.loginStates)
		gotSessions := len(srv.vaultAuth.sessions)
		gotChallenges := len(srv.vaultAuth.challenges)
		gotPermits := len(srv.vaultAuth.permits)
		gotTimerNil := srv.vaultAuth.sweepTimer == nil
		srv.vaultAuth.mu.Unlock()

		if !gotClosed || gotLogins != 0 || gotSessions != 0 || gotChallenges != 0 || gotPermits != 0 || !gotTimerNil {
			t.Fatalf("post-Close vaultAuth RAM not clean: closed=%v logins=%d sessions=%d challenges=%d permits=%d timerNil=%v",
				gotClosed, gotLogins, gotSessions, gotChallenges, gotPermits, gotTimerNil)
		}

		// Late auth start after Close() must fail closed (503).
		lateRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(lateRec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/auth/start", nil))

		if lateRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET /vault/auth/start after Close() = %d, want 503", lateRec.Code)
		}
	})

	// 7. VaultStore SQLite + Memory parity: migration idempotency, foreign_key_check,
	// cascade delete, idx_one_recovery, rejecting client-mode head, CAS conflict, epoch reset.
	t.Run("vault_store_sqlite_and_memory_parity", func(t *testing.T) {
		alice := TenantKey{Issuer: planeA.issuer, Subject: "user-case25-store"}
		now := time.Now().UTC()
		pendingUntil := now.Add(3 * time.Minute).Unix()
		expiresAt := now.Add(24 * time.Hour).Unix()

		for _, fx := range openVaultStoreFixtures(ctx, t) {
			if fx.sqlite != nil {
				if migErr := ensureVaultSchema(ctx, fx.sqlite.db); migErr != nil {
					t.Fatalf("sqlite idempotent ensureVaultSchema: %v", migErr)
				}
			}

			vRec := sampleVaultRecord(0x81)

			created, createErr := fx.vaults.CreateVault(ctx, alice, vRec, samplePasskeySlot(vRec.VaultID, 1, 0x82), sampleRecoverySlot(vRec.VaultID, 1, 0x83))
			if createErr != nil {
				t.Fatalf("%s CreateVault: %v", fx.name, createErr)
			}

			// idx_one_recovery rejects a second recovery slot.
			if _, recErr := fx.vaults.AddVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 1,
			}, sampleRecoverySlot(created.VaultID, 1, 0x84)); !errors.Is(recErr, errVaultRecoverySlotConflict) {
				t.Fatalf("%s second recovery slot err = %v, want errVaultRecoverySlotConflict", fx.name, recErr)
			}

			// CAS revision conflict on stale revision.
			updated, addErr := fx.vaults.AddVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 1,
			}, samplePasskeySlot(created.VaultID, 1, 0x85))
			if addErr != nil || updated.Revision != 2 || updated.Epoch != 1 {
				t.Fatalf("%s AddVaultSlot = (%+v, %v)", fx.name, updated, addErr)
			}

			if _, staleErr := fx.vaults.AddVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 1,
			}, samplePasskeySlot(created.VaultID, 1, 0x86)); !errors.Is(staleErr, errVaultCASConflict) {
				t.Fatalf("%s stale revision err = %v, want errVaultCASConflict", fx.name, staleErr)
			}

			// Client-mode grant head MUST be rejected by PutVaultGrant!
			cBlob := bytes.Repeat([]byte{0x12}, 64)
			cHash := sha256.Sum256(cBlob)
			cGrantID := bytes.Repeat([]byte{0xc5}, grantIDLen)

			cHead, cliHeadErr := fx.grants.CreatePendingGrant(ctx, alice, "c@example.test", GrantHead{
				GrantID:       cGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyClient,
				Epoch:         0,
				RecipientHash: bytes.Repeat([]byte{0x22}, grantHashLen),
				Generation:    1,
				BlobHash:      cHash[:],
				BindingHash:   bytes.Repeat([]byte{0x23}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if cliHeadErr != nil {
				t.Fatalf("%s client head: %v", fx.name, cliHeadErr)
			}

			if putCliErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, cHead), VaultGrantBody{
				GrantID:    cGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       cBlob,
				SignerID:   []byte("signer-a"),
				Receipt:    bytes.Repeat([]byte{0x44}, vaultReceiptLen),
			}); !errors.Is(putCliErr, errVaultGrantModeMismatch) {
				t.Fatalf("%s client head PutVaultGrant = %v, want errVaultGrantModeMismatch", fx.name, putCliErr)
			}

			// Vault-mode grant head + body + epoch reset deletes vault grant heads/bodies!
			vBlob := bytes.Repeat([]byte{0x34}, 96)
			vHash := sha256.Sum256(vBlob)
			vGrantID := bytes.Repeat([]byte{0xd5}, grantIDLen)
			vRecipHash := vaultRecipientHash(created.RecipientPK)

			vHead, vHeadErr := fx.grants.CreatePendingGrant(ctx, alice, "v@example.test", GrantHead{
				GrantID:       vGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: vRecipHash,
				Generation:    1,
				BlobHash:      vHash[:],
				BindingHash:   bytes.Repeat([]byte{0x25}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if vHeadErr != nil {
				t.Fatalf("%s vault head: %v", fx.name, vHeadErr)
			}

			if putVErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, vHead), VaultGrantBody{
				GrantID:    vGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       vBlob,
				SignerID:   []byte("signer-a"),
				Receipt:    bytes.Repeat([]byte{0x45}, vaultReceiptLen),
			}); putVErr != nil {
				t.Fatalf("%s PutVaultGrant: %v", fx.name, putVErr)
			}

			resetRec, resetErr := fx.vaults.ResetVaultEpoch(ctx, VaultResetInput{
				Expected: VaultExpected{
					VaultID:  created.VaultID,
					Tenant:   alice,
					Epoch:    1,
					Revision: 2,
				},
				RecipientPK:  bytes.Repeat([]byte{0x95}, vaultRecipientPKLen),
				SeedSalt:     bytes.Repeat([]byte{0x96}, vaultSaltLen),
				WrappedSeed:  bytes.Repeat([]byte{0x97}, vaultWrappedKeyLen),
				PasskeySlot:  samplePasskeySlot(created.VaultID, 2, 0x98),
				RecoverySlot: sampleRecoverySlot(created.VaultID, 2, 0x99),
			})
			if resetErr != nil || resetRec.Epoch != 2 || resetRec.Revision != 3 {
				t.Fatalf("%s ResetVaultEpoch = (%+v, %v)", fx.name, resetRec, resetErr)
			}

			if _, goneErr := fx.vaults.GetVaultGrant(ctx, alice, vGrantID); !errors.Is(goneErr, errVaultGrantNotFound) {
				t.Fatalf("%s GetVaultGrant after reset = %v, want errVaultGrantNotFound", fx.name, goneErr)
			}

			if fx.sqlite != nil {
				conn, connErr := fx.sqlite.db.Conn(ctx)
				if connErr != nil {
					t.Fatal(connErr)
				}

				if fkErr := verifySQLiteForeignKeyCheck(ctx, conn); fkErr != nil {
					_ = conn.Close()

					t.Fatalf("sqlite foreign_key_check: %v", fkErr)
				}

				_ = conn.Close()
			}
		}
	})
}

// TestSecurityMutation_26_VaultMultiPasskeyPRFRecoveryAndReset validates RFC v3 Phase 2B-6:
// multi-passkey PRF vault creation & slot add (including synced BE=1/BS=1 zero-counter passkeys),
// CAS revision conflict refusal, unsupported PRF refusal without downgrade, vault grant enrollment
// & returning-tab ACK for Google & M365, interactive 1B read execution with atomic Tier 1B rotation
// CAS before read dispatch, altered wrap/ciphertext rejection, recovery via 52-char base32 code +
// replacement passkey advancing epoch and retiring old grants/stale ACKs, destructive reset,
// and offline SQLite+WAL+KEK capture audit with a synthetic shared positive control.
func TestSecurityMutation_26_VaultMultiPasskeyPRFRecoveryAndReset(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	resourceURL := "https://workit.automagik.si"
	masterKey := bytes.Repeat([]byte{0x5a}, masterKeyLen)
	brokerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5b}, ed25519.SeedSize))
	guestPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5c}, ed25519.SeedSize))
	guestPub := guestPriv.Public().(ed25519.PublicKey)
	guestID := []byte("guest-vault-26-01")
	trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

	const (
		singleFlags = byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV)
		syncedFlags = byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
	)

	for _, backend := range []string{"sqlite", "memory"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()

			var clockMu sync.Mutex
			curTime := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()

				return curTime
			}

			planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

			// Mock Google provider with initial refresh token + rotation + scope narrowing + shortened expiry.
			var googleMu sync.Mutex
			googleRefreshCount := 0
			const (
				googleInitialRefresh = "test-google-refresh-v1"
				googleRotatedRefresh = "test-google-refresh-v2"
				googleAccess1        = "test-google-access-v1"
				googleAccess2        = "test-google-access-v2"
				m365InitialRefresh   = "test-m365-refresh-v1"
				m365RotatedRefresh   = "test-m365-refresh-v2"
				m365Access1          = "test-m365-access-v1"
				sharedControlToken   = "test-shared-control-refresh-26"
			)

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/google/token":
					_ = r.ParseForm()
					switch r.Form.Get("grant_type") {
					case "authorization_code":
						writeJSONResponse(w, http.StatusOK, map[string]any{
							"access_token":  googleAccess1,
							"refresh_token": googleInitialRefresh,
							"expires_in":    3600,
							"scope":         "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly",
							"token_type":    "Bearer",
						})
					case "refresh_token":
						googleMu.Lock()
						googleRefreshCount++
						callNum := googleRefreshCount
						googleMu.Unlock()

						gotRT := r.Form.Get("refresh_token")
						if callNum == 1 {
							if gotRT != googleInitialRefresh {
								w.WriteHeader(http.StatusBadRequest)
								return
							}
							// Rotate refresh token, narrow scopes, and shorten refresh lifetime!
							shortExp := int64(3600 * 24 * 7)
							writeJSONResponse(w, http.StatusOK, map[string]any{
								"access_token":             googleAccess1,
								"refresh_token":            googleRotatedRefresh,
								"expires_in":               1800,
								"refresh_token_expires_in": shortExp,
								"scope":                    "https://www.googleapis.com/auth/gmail.readonly",
								"token_type":               "Bearer",
							})

							return
						}

						if gotRT != googleRotatedRefresh {
							w.WriteHeader(http.StatusBadRequest)
							return
						}

						writeJSONResponse(w, http.StatusOK, map[string]any{
							"access_token": googleAccess2,
							"expires_in":   1800,
							"token_type":   "Bearer",
						})
					default:
						w.WriteHeader(http.StatusBadRequest)
					}
				case r.URL.Path == "/google/userinfo":
					writeJSONResponse(w, http.StatusOK, map[string]any{"email": "alice-vault@example.test"})
				case strings.HasPrefix(r.URL.Path, "/gmail/v1/users/me/messages"):
					auth := r.Header.Get("Authorization")
					if auth != "Bearer "+googleAccess1 && auth != "Bearer "+googleAccess2 {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}

					writeJSONResponse(w, http.StatusOK, map[string]any{
						"messages":           []map[string]any{{"id": "msg-vault-1", "threadId": "thr-1"}},
						"resultSizeEstimate": 1,
					})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockGoogle.Close)

			mockM365 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
					_ = r.ParseForm()
					switch r.Form.Get("grant_type") {
					case "authorization_code":
						writeJSONResponse(w, http.StatusOK, map[string]any{
							"access_token":  m365Access1,
							"refresh_token": m365InitialRefresh,
							"expires_in":    3600,
							"scope":         "Mail.Read User.Read offline_access",
							"token_type":    "Bearer",
						})
					case "refresh_token":
						if r.Form.Get("refresh_token") != m365InitialRefresh {
							w.WriteHeader(http.StatusBadRequest)
							return
						}

						writeJSONResponse(w, http.StatusOK, map[string]any{
							"access_token":  m365Access1,
							"refresh_token": m365RotatedRefresh,
							"expires_in":    3600,
							"scope":         "Mail.Read User.Read offline_access",
							"token_type":    "Bearer",
						})
					default:
						w.WriteHeader(http.StatusBadRequest)
					}
				case r.URL.Path == "/v1.0/me":
					writeJSONResponse(w, http.StatusOK, map[string]any{"mail": "alice-m365@example.test"})
				case strings.HasPrefix(r.URL.Path, "/v1.0/me/messages"):
					if r.Header.Get("Authorization") != "Bearer "+m365Access1 {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}

					writeJSONResponse(w, http.StatusOK, map[string]any{
						"value": []map[string]any{{"id": "m365-msg-1", "subject": "Vault M365 Read"}},
					})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(mockM365.Close)

			var (
				store   ProviderTokenStore
				dbPath  string
				sqStore *SQLiteTokenStore
			)
			if backend == "sqlite" {
				dbPath = filepath.Join(t.TempDir(), "case26-vault.db")

				st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
				if err != nil {
					t.Fatal(err)
				}
				st.nowFn = nowFn

				t.Cleanup(func() { _ = st.Close() })
				store = st
				sqStore = st
			} else {
				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatal(err)
				}
				st.nowFn = nowFn
				store = st
			}

			cfg := Config{
				BaseURL:                   resourceURL,
				ResourceURL:               resourceURL,
				Environment:               "staging",
				UpstreamIssuer:            planeA.issuer,
				UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
				UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
				UpstreamJWKSURL:           planeA.issuer + "/jwks",
				UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
				UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
				MasterKey:                 masterKey,
				TokenStore:                store,
				BrokerSigningKey:          brokerKey,
				EnableBrowserVault:        true,
				VaultRPID:                 defaultVaultRPID,
				GuestSignerKey:            guestPriv,
				GuestSignerID:             guestID,
				GuestTrustSet:             trustSet,
				GoogleClientID:            "gid-vault-26",
				GoogleClientSecret:        "test",
				GoogleAuthURL:             mockGoogle.URL + "/google/auth",
				GoogleTokenURL:            mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:         mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:         mockGoogle.URL,
				M365ClientID:              "m365-vault-26",
				M365TenantID:              "common",
				M365AuthBaseURL:           mockM365.URL,
				M365GraphMeURL:            mockM365.URL + "/v1.0/me",
				M365GraphBaseURL:          mockM365.URL + "/v1.0",
				HTTPClient:                planeA.httpServer.Client(),
				Now:                       nowFn,
			}
			if backend == "sqlite" {
				cfg.UpstreamClientID = planeA.clientID
				cfg.UpstreamClientSecret = planeA.clientAuth
			}

			srv, err := NewServer(cfg)
			if err != nil {
				t.Fatalf("NewServer(%s): %v", backend, err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			sub := "user-case26-" + backend
			tenant := TenantKey{Issuer: planeA.issuer, Subject: sub}

			// Configure client credentials for ID-2(b) on memory backend (bypassing hosted SQLite-only check).
			var (
				sessCookie *http.Cookie
				csrfToken  string
			)
			if backend == "sqlite" {
				sessCookie, csrfToken = loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")
			} else {
				srv.vaultAuth.upstreamClientID = planeA.clientID
				srv.vaultAuth.upstreamClientKey = planeA.clientAuth
				sessID := encodeCanonicalBase64URL(bytes.Repeat([]byte{0x7a}, 32))

				csrfToken = encodeCanonicalBase64URL(bytes.Repeat([]byte{0x7b}, 32))
				if insErr := srv.vaultAuth.insertSession(&vaultSession{
					SessionID: sessID,
					CSRFToken: csrfToken,
					Tenant:    tenant.normalized(),
					Subject:   sub,
					Scopes:    []string{scopeRead, scopeWrite},
					CreatedAt: nowFn(),
					ExpiresAt: nowFn().Add(5 * time.Minute),
				}, nowFn()); insErr != nil {
					t.Fatal(insErr)
				}
				sessCookie = &http.Cookie{Name: srv.vaultAuth.sessionCookieName, Value: sessID, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
			}

			// Put synthetic shared positive control for Bob in SQLite so offline disk audit proves scanner works!
			if sqStore != nil {
				bob := TenantKey{Issuer: planeA.issuer, Subject: "bob-shared-control"}
				if putErr := sqStore.Put(ctx, StoredCredential{
					Tenant:       bob,
					Provider:     ProviderGoogle,
					Account:      "bob-control@example.test",
					RefreshToken: sharedControlToken,
					Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
				}); putErr != nil {
					t.Fatalf("Put shared positive control: %v", putErr)
				}
			}

			// Register 3 active passkeys in Plane A:
			// #1: singleDevice ES256 (counter=10)
			// #2: synced multiDevice Ed25519 (BE=1, BS=1, zero counter!)
			// #3: replacement multiDevice Ed25519 for recovery/reset
			pk1Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pk1Raw := bytes.Repeat([]byte{0x11}, 20)
			pk1ID := planeA.registerPasskeyWithDeviceType(sub, pk1Raw, encodeTestCOSEEC2(t, &pk1Key.PublicKey, vaultCOSEAlgES256, vaultCOSECrvP256, 32), 10, true, "singleDevice", false)

			pk2Pub, pk2Priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pk2Raw := bytes.Repeat([]byte{0x22}, 20)
			pk2ID := planeA.registerPasskeyWithDeviceType(sub, pk2Raw, encodeTestCOSEEd25519(pk2Pub), 0, true, "multiDevice", true)

			pk3Pub, pk3Priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pk3Raw := bytes.Repeat([]byte{0x33}, 20)
			pk3ID := planeA.registerPasskeyWithDeviceType(sub, pk3Raw, encodeTestCOSEEd25519(pk3Pub), 0, true, "multiDevice", true)

			doVaultJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
				t.Helper()

				var bodyReader *bytes.Reader

				if payload != nil {
					switch v := payload.(type) {
					case string:
						bodyReader = bytes.NewReader([]byte(v))
					default:
						raw, _ := json.Marshal(v)
						bodyReader = bytes.NewReader(raw)
					}
				} else {
					bodyReader = bytes.NewReader(nil)
				}

				req := httptest.NewRequestWithContext(ctx, method, path, bodyReader)
				req.Header.Set("Origin", resourceURL)

				if method != http.MethodGet {
					req.Header.Set(vaultCSRFHeader, csrfToken)
				}

				req.AddCookie(sessCookie)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)

				return rec
			}

			// 1. Create vault (epoch 1) with passkey #1 + recovery code slot!
			vaultID := bytes.Repeat([]byte{0xa1}, vaultIDLen)
			vmk1 := bytes.Repeat([]byte{0xb1}, 32)

			xPriv1, xPub1, err := grantseal.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}

			xSeed1, err := xPriv1.SeedBytes()
			if err != nil {
				t.Fatal(err)
			}
			prfIn1 := bytes.Repeat([]byte{0xc1}, vaultPRFInputLen)
			prfOut1 := bytes.Repeat([]byte{0xd1}, 32)
			pk1Salt := bytes.Repeat([]byte{0xe1}, vaultSaltLen)
			rec1SlotID := bytes.Repeat([]byte{0xf1}, vaultIDLen)
			rec1Bytes := bytes.Repeat([]byte{0xc9}, 32)
			rec1Salt := bytes.Repeat([]byte{0xe2}, vaultSaltLen)
			seed1Salt := bytes.Repeat([]byte{0xe3}, vaultSaltLen)

			v1 := testBuildVaultContextV(t, "staging", resourceURL, planeA.issuer, sub, defaultVaultRPID, vaultID, 1, xPub1.Bytes())
			pk1Wrap := testWrapVaultVMK(t, v1, VaultSlotPasskey, pk1Raw, prfIn1, pk1Salt, prfOut1, vmk1)
			rec1Wrap := testWrapVaultVMK(t, v1, VaultSlotRecovery, rec1SlotID, nil, rec1Salt, rec1Bytes, vmk1)
			seed1Wrap := testWrapVaultSeed(t, v1, seed1Salt, vmk1, xSeed1)

			pCreate := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionCreate, 0, 0, nil, pk1ID, pk1Key, vaultCOSEAlgES256, singleFlags, 11)

			recCreate := doVaultJSON(http.MethodPost, "/vault/v1/create", vaultCreateHTTPRequest{
				PermitID:    pCreate,
				VaultID:     encodeCanonicalBase64URL(vaultID),
				RecipientPK: encodeCanonicalBase64URL(xPub1.Bytes()),
				SeedSalt:    encodeCanonicalBase64URL(seed1Salt),
				WrappedSeed: encodeCanonicalBase64URL(seed1Wrap),
				PasskeySlot: vaultCreateSlotInput{
					SlotID:     pk1ID,
					PRFInput:   encodeCanonicalBase64URL(prfIn1),
					Salt:       encodeCanonicalBase64URL(pk1Salt),
					WrappedVMK: encodeCanonicalBase64URL(pk1Wrap),
				},
				RecoverySlot: vaultCreateSlotInput{
					SlotID:     encodeCanonicalBase64URL(rec1SlotID),
					Salt:       encodeCanonicalBase64URL(rec1Salt),
					WrappedVMK: encodeCanonicalBase64URL(rec1Wrap),
				},
			})
			if recCreate.Code != http.StatusCreated {
				t.Fatalf("create vault = %d, body = %s", recCreate.Code, recCreate.Body.String())
			}

			// 2. Add passkey #2 (synced multiDevice, BE=1, BS=1, zero counter) wrapping the SAME VMK!
			prfIn2 := bytes.Repeat([]byte{0xc2}, vaultPRFInputLen)
			prfOut2 := bytes.Repeat([]byte{0xd2}, 32)
			pk2Salt := bytes.Repeat([]byte{0xe4}, vaultSaltLen)
			pk2Wrap := testWrapVaultVMK(t, v1, VaultSlotPasskey, pk2Raw, prfIn2, pk2Salt, prfOut2, vmk1)

			pAdd := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionAddSlot, 1, 1, nil, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recAdd := doVaultJSON(http.MethodPost, "/vault/v1/slots/add", vaultSlotAddHTTPRequest{
				PermitID:         pAdd,
				VaultID:          encodeCanonicalBase64URL(vaultID),
				ExpectedEpoch:    1,
				ExpectedRevision: 1,
				Slot: vaultSlotHTTP{
					Kind:       string(VaultSlotPasskey),
					SlotID:     pk2ID,
					Epoch:      1,
					PRFInput:   encodeCanonicalBase64URL(prfIn2),
					Salt:       encodeCanonicalBase64URL(pk2Salt),
					WrappedVMK: encodeCanonicalBase64URL(pk2Wrap),
				},
			})
			if recAdd.Code != http.StatusOK {
				t.Fatalf("add slot #2 = %d, body = %s", recAdd.Code, recAdd.Body.String())
			}

			// Failed CAS conflict on stale revision 1 MUST return 409!
			pAddStale := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionAddSlot, 1, 1, nil, pk3ID, pk3Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recStale := doVaultJSON(http.MethodPost, "/vault/v1/slots/add", vaultSlotAddHTTPRequest{
				PermitID:         pAddStale,
				VaultID:          encodeCanonicalBase64URL(vaultID),
				ExpectedEpoch:    1,
				ExpectedRevision: 1,
				Slot: vaultSlotHTTP{
					Kind:       string(VaultSlotPasskey),
					SlotID:     pk3ID,
					Epoch:      1,
					PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0xc3}, vaultPRFInputLen)),
					Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0xe5}, vaultSaltLen)),
					WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0xe6}, vaultWrappedKeyLen)),
				},
			})
			if recStale.Code != http.StatusConflict {
				t.Fatalf("stale CAS slots/add = %d, want 409", recStale.Code)
			}

			// Verify BOTH passkey #1, passkey #2, AND recovery slot open the exact same VMK -> X-Wing seed -> matching recipient_pk!
			for _, tc := range []struct {
				name     string
				kind     VaultSlotKind
				slotID   []byte
				prfInput []byte
				salt     []byte
				wrapped  []byte
				ikm      []byte
			}{
				{"passkey1", VaultSlotPasskey, pk1Raw, prfIn1, pk1Salt, pk1Wrap, prfOut1},
				{"passkey2_synced", VaultSlotPasskey, pk2Raw, prfIn2, pk2Salt, pk2Wrap, prfOut2},
				{"recovery", VaultSlotRecovery, rec1SlotID, nil, rec1Salt, rec1Wrap, rec1Bytes},
			} {
				gotVMK, unErr := testUnwrapVaultVMK(v1, tc.kind, tc.slotID, tc.prfInput, tc.salt, tc.wrapped, tc.ikm)
				if unErr != nil || !bytes.Equal(gotVMK, vmk1) {
					t.Fatalf("%s unwrap VMK failed: err=%v", tc.name, unErr)
				}

				gotSeed, seedErr := testUnwrapVaultSeed(v1, seed1Salt, seed1Wrap, gotVMK)
				if seedErr != nil || !bytes.Equal(gotSeed, xSeed1) {
					t.Fatalf("%s unwrap seed failed: err=%v", tc.name, seedErr)
				}
				// Altered wrap MUST fail authentication!
				tampered := cloneBytes(tc.wrapped)

				tampered[len(tampered)-1] ^= 0xff
				if _, badErr := testUnwrapVaultVMK(v1, tc.kind, tc.slotID, tc.prfInput, tc.salt, tampered, tc.ikm); badErr == nil {
					t.Fatalf("%s tampered wrap unexpectedly opened", tc.name)
				}
			}

			// 3. Enroll Google vault grant -> OAuth callback -> manifest shows pending -> ACK commits current!
			roTrue := true
			pStartG := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 1, 2, nil, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recStartG := doVaultJSON(http.MethodPost, "/vault/v1/grants/start", vaultGrantStartHTTPRequest{
				PermitID:         pStartG,
				Provider:         "google",
				Services:         []string{"gmail", "calendar"},
				Readonly:         &roTrue,
				ExpectedEpoch:    1,
				ExpectedRevision: 2,
			})
			if recStartG.Code != http.StatusOK {
				t.Fatalf("grants/start google = %d, body = %s", recStartG.Code, recStartG.Body.String())
			}

			var startG vaultGrantStartHTTPResponse
			if unmErr := json.Unmarshal(recStartG.Body.Bytes(), &startG); unmErr != nil {
				t.Fatal(unmErr)
			}

			cbG, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, startG.AuthorizeURL, "code-vault-g-1")
			if cbG.Code != http.StatusOK {
				t.Fatalf("google callback = %d, body = %s", cbG.Code, cbG.Body.String())
			}

			// Returning-tab flow MUST work from a BRAND-NEW browser login session (NOT reusing the start session)!
			var (
				returnCookie *http.Cookie
				returnCSRF   string
			)
			if backend == "sqlite" {
				returnCookie, returnCSRF = loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")
				if returnCookie.Value == sessCookie.Value || returnCSRF == csrfToken {
					t.Fatal("returning-tab login session must be distinct from start session")
				}
			} else {
				retSessID := encodeCanonicalBase64URL(bytes.Repeat([]byte{0x7c}, 32))

				returnCSRF = encodeCanonicalBase64URL(bytes.Repeat([]byte{0x7d}, 32))
				if insErr := srv.vaultAuth.insertSession(&vaultSession{
					SessionID: retSessID,
					CSRFToken: returnCSRF,
					Tenant:    tenant.normalized(),
					Subject:   sub,
					Scopes:    []string{scopeRead, scopeWrite},
					CreatedAt: nowFn(),
					ExpiresAt: nowFn().Add(5 * time.Minute),
				}, nowFn()); insErr != nil {
					t.Fatal(insErr)
				}
				returnCookie = &http.Cookie{Name: srv.vaultAuth.sessionCookieName, Value: retSessID, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
			}

			doVaultJSONWithSession := func(cookie *http.Cookie, csrf, method, path string, payload any) *httptest.ResponseRecorder {
				t.Helper()

				var bodyReader *bytes.Reader

				if payload != nil {
					switch v := payload.(type) {
					case string:
						bodyReader = bytes.NewReader([]byte(v))
					case []byte:
						bodyReader = bytes.NewReader(v)
					default:
						raw, mErr := json.Marshal(v)
						if mErr != nil {
							t.Fatal(mErr)
						}
						bodyReader = bytes.NewReader(raw)
					}
				} else {
					bodyReader = bytes.NewReader(nil)
				}

				req := httptest.NewRequestWithContext(ctx, method, path, bodyReader)
				req.AddCookie(cookie)

				if method != http.MethodGet && method != http.MethodHead {
					req.Header.Set("Origin", resourceURL)
					req.Header.Set(vaultCSRFHeader, csrf)
					req.Header.Set("Content-Type", "application/json")
				}
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)

				return rec
			}

			unlockVaultMaterial := func(cookie *http.Cookie, csrf, credID string, signer any, alg int64, flags byte, counter uint32) vaultUnlockHTTPResponse {
				t.Helper()

				pUnlock := issueTestVaultPermit(ctx, t, srv, resourceURL, cookie, csrf, vaultActionUnlock, 1, 2, nil, credID, signer, alg, flags, counter)

				recU := doVaultJSONWithSession(cookie, csrf, http.MethodPost, "/vault/v1/unlock", vaultUnlockHTTPRequest{
					PermitID:         pUnlock,
					Action:           vaultActionUnlock,
					ExpectedEpoch:    1,
					ExpectedRevision: 2,
				})
				if recU.Code != http.StatusOK {
					t.Fatalf("POST /vault/v1/unlock = %d, body = %s", recU.Code, recU.Body.String())
				}

				var out vaultUnlockHTTPResponse
				if unmErr := json.Unmarshal(recU.Body.Bytes(), &out); unmErr != nil {
					t.Fatal(unmErr)
				}

				return out
			}

			// Returning-tab GET /vault/v1/manifest on the BRAND-NEW session sees pending grant summary (NO raw blobs/wraps!).
			recMan1 := doVaultJSONWithSession(returnCookie, returnCSRF, http.MethodGet, "/vault/v1/manifest", nil)
			if recMan1.Code != http.StatusOK {
				t.Fatalf("manifest after google callback = %d", recMan1.Code)
			}

			if strings.Contains(recMan1.Body.String(), `"blob":`) || strings.Contains(recMan1.Body.String(), `"wrapped_seed"`) {
				t.Fatalf("bootstrap manifest leaked wrapped material or blob: %s", recMan1.Body.String())
			}

			var man1 vaultManifestHTTPResponse
			if unmErr := json.Unmarshal(recMan1.Body.Bytes(), &man1); unmErr != nil {
				t.Fatal(unmErr)
			}

			if len(man1.Grants) != 1 || man1.Grants[0].State != GrantStatePending || man1.Grants[0].Account != "alice-vault@example.test" {
				t.Fatalf("unexpected pending manifest grants: %+v", man1.Grants)
			}

			// Verified POST /vault/v1/unlock on the BRAND-NEW returning-tab session retrieves matching wraps + pending grant blob/receipt!
			unlocked1 := unlockVaultMaterial(returnCookie, returnCSRF, pk1ID, pk1Key, vaultCOSEAlgES256, singleFlags, 12)
			if len(unlocked1.Grants) != 1 || unlocked1.Grants[0].State != GrantStatePending {
				t.Fatalf("unexpected unlocked pending grants: %+v", unlocked1.Grants)
			}

			// Client verifies guest receipt & test-opens W before ACKing on the returning-tab session!
			gBlob1, _ := decodeCanonicalBase64URLRange(unlocked1.Grants[0].Blob, 1, grantseal.MaxSealedGrantBlobBytes)
			gSig1, _ := decodeCanonicalBase64URL(unlocked1.Grants[0].Receipt, grantseal.SignatureSize)

			gSigner1, _ := decodeCanonicalBase64URLRange(unlocked1.Grants[0].SignerID, 1, grantseal.MaxSignerIDBytes)
			if verErr := grantseal.VerifyReceipt(trustSet, grantseal.Receipt{SignerID: gSigner1, Signature: gSig1}, gBlob1); verErr != nil {
				t.Fatalf("VerifyReceipt google: %v", verErr)
			}

			if dek, _, dekErr := grantseal.OpenGrantDEK(xPriv1, gBlob1); dekErr != nil || len(dek) != 32 {
				t.Fatalf("OpenGrantDEK google pending: %v", dekErr)
			}

			gBlobHash1, _ := decodeCanonicalBase64URL(unlocked1.Grants[0].BlobHash, grantHashLen)
			pAckG := issueTestVaultPermit(ctx, t, srv, resourceURL, returnCookie, returnCSRF, vaultActionConnect, 1, 2, gBlobHash1, pk1ID, pk1Key, vaultCOSEAlgES256, singleFlags, 13)

			recAckG := doVaultJSONWithSession(returnCookie, returnCSRF, http.MethodPost, "/vault/v1/grants/ack", vaultGrantAckHTTPRequest{
				PermitID:         pAckG,
				GrantID:          unlocked1.Grants[0].GrantID,
				Epoch:            1,
				ExpectedRevision: 2,
				Generation:       1,
				BlobHash:         unlocked1.Grants[0].BlobHash,
				BindingHash:      unlocked1.Grants[0].BindingHash,
			})
			if recAckG.Code != http.StatusOK {
				t.Fatalf("grants/ack google on returning-tab session = %d, body = %s", recAckG.Code, recAckG.Body.String())
			}

			// 4. Interactive 1B Google read execution WITH Tier 1B rotation CAS (gen 1 -> gen 2)!
			execVaultRead := func(grant vaultManifestGrantHTTP, toolName string, rawArgs string, allowedOps []string, credID string, signer any, alg int64, flags byte, counter uint32) vaultExecuteHTTPResponse {
				t.Helper()

				reqRaw := `{"tool":"` + toolName + `","arguments":` + rawArgs + `}`
				reqHash := sha256.Sum256([]byte(reqRaw))
				pOffer := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 2, reqHash[:], credID, signer, alg, flags, counter)

				proposal := custodyProposalHTTP{
					Action:     custodyActionMCPRead,
					ClientID:   vaultExecuteClientID,
					SID:        "",
					AllowedOps: allowedOps,
					ResourceConstraints: map[string]string{
						custodyConstraintProvider: string(grant.Provider),
						custodyConstraintAccount:  grant.Account,
						custodyConstraintTool:     toolName,
					},
					MaxCalls:    1,
					Deadline:    uint64(nowFn().Add(45 * time.Second).Unix()),
					RequestHash: encodeCanonicalBase64URL(reqHash[:]),
				}

				recOff := doVaultJSON(http.MethodPost, "/vault/v1/grants/"+grant.GrantID+"/offer", vaultGrantOfferHTTPRequest{
					PermitID:         pOffer,
					ExpectedEpoch:    1,
					ExpectedRevision: 2,
					Proposal:         proposal,
				})
				if recOff.Code != http.StatusOK {
					t.Fatalf("grants/offer(%s) = %d, body = %s", toolName, recOff.Code, recOff.Body.String())
				}

				var off vaultGrantOfferHTTPResponse
				if unmErr := json.Unmarshal(recOff.Body.Bytes(), &off); unmErr != nil {
					t.Fatal(unmErr)
				}

				blobBytes, _ := decodeCanonicalBase64URLRange(grant.Blob, 1, grantseal.MaxSealedGrantBlobBytes)

				dek, binding, dekErr := grantseal.OpenGrantDEK(xPriv1, blobBytes)
				if dekErr != nil {
					t.Fatalf("OpenGrantDEK(%s): %v", toolName, dekErr)
				}
				defer clear(dek)

				bootID, _ := decodeCanonicalBase64URL(off.BootID, grantseal.IDSize)
				challenge, _ := decodeCanonicalBase64URL(off.Challenge, grantseal.ChallengeSize)
				guestPubBytes, _ := decodeCanonicalBase64URL(off.GuestPublicKey, grantseal.PublicKeySize)

				guestXPub, parseErr := grantseal.ParsePublicKey(guestPubBytes)
				if parseErr != nil {
					t.Fatal(parseErr)
				}

				blobDigest := sha256.Sum256(blobBytes)

				tBytes, tErr := (grantseal.GuestOfferTranscript{
					Binding:    binding,
					BlobDigest: blobDigest,
					Proposal: grantseal.OperationProposal{
						Action:              proposal.Action,
						ClientID:            proposal.ClientID,
						SID:                 proposal.SID,
						AllowedOps:          proposal.AllowedOps,
						ResourceConstraints: proposal.ResourceConstraints,
						MaxCalls:            proposal.MaxCalls,
						Deadline:            proposal.Deadline,
						RequestHash:         reqHash,
					},
					BootID:         bootID,
					Challenge:      challenge,
					GuestPublicKey: guestXPub,
					OfferExpiry:    off.OfferExpiry,
				}).MarshalBinary()
				if tErr != nil {
					t.Fatal(tErr)
				}

				offSigner, _ := decodeCanonicalBase64URLRange(off.SignerID, 1, grantseal.MaxSignerIDBytes)

				offSig, _ := decodeCanonicalBase64URL(off.OfferSignature, grantseal.SignatureSize)
				if verErr := grantseal.VerifyOffer(trustSet, grantseal.OfferSignature{SignerID: offSigner, Signature: offSig}, tBytes); verErr != nil {
					t.Fatalf("VerifyOffer(%s): %v", toolName, verErr)
				}

				guestFrame, sealErr := grantseal.SealGuestUse(guestXPub, dek, tBytes)
				if sealErr != nil {
					t.Fatal(sealErr)
				}

				execCounter := counter
				if execCounter > 0 {
					execCounter++
				}
				pExec := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 2, reqHash[:], credID, signer, alg, flags, execCounter)
				execBody := `{"permit_id":"` + pExec + `","expected_epoch":1,"expected_revision":2,"offer_id":"` + off.OfferID + `","guest_frame":"` + encodeCanonicalBase64URL(guestFrame) + `","request":` + reqRaw + `}`

				recExec := doVaultJSON(http.MethodPost, "/vault/v1/execute", execBody)
				if recExec.Code != http.StatusOK {
					t.Fatalf("execute(%s) = %d, body = %s", toolName, recExec.Code, recExec.Body.String())
				}

				var execOut vaultExecuteHTTPResponse
				if unmErr := json.Unmarshal(recExec.Body.Bytes(), &execOut); unmErr != nil {
					t.Fatal(unmErr)
				}

				return execOut
			}

			// First Google execute rotates refresh token + narrows confirmed scopes + shortens expiry -> generation 2!
			execG1 := execVaultRead(unlocked1.Grants[0], toolGmailSearch, `{"account":"alice-vault@example.test","query":"in:inbox"}`, []string{toolGmailSearch}, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)
			if !execG1.Rotated || execG1.Generation != 2 || execG1.IsError {
				t.Fatalf("first Google vault execute = %+v, want Rotated=true Generation=2 IsError=false", execG1)
			}
			// Verify no raw tokens leaked in response!
			execG1JSON, _ := json.Marshal(execG1)
			if strings.Contains(string(execG1JSON), googleAccess1) || strings.Contains(string(execG1JSON), googleRotatedRefresh) {
				t.Fatal("execute response leaked raw access or refresh token")
			}

			// Fetch manifest summary + verified unlock -> generation 2 is committed & usable on second execute!
			recMan2 := doVaultJSON(http.MethodGet, "/vault/v1/manifest", nil)
			var man2 vaultManifestHTTPResponse

			_ = json.Unmarshal(recMan2.Body.Bytes(), &man2)
			if len(man2.Grants) != 1 || man2.Grants[0].Generation != 2 || man2.Grants[0].State != GrantStateCurrent {
				t.Fatalf("manifest after Google rotation = %+v", man2.Grants)
			}

			unlocked2 := unlockVaultMaterial(sessCookie, csrfToken, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)
			if len(unlocked2.Grants) != 1 || unlocked2.Grants[0].Generation != 2 {
				t.Fatalf("unlocked grants after Google rotation = %+v", unlocked2.Grants)
			}

			execG2 := execVaultRead(unlocked2.Grants[0], toolGmailSearch, `{"account":"alice-vault@example.test","query":"in:inbox"}`, []string{toolGmailSearch}, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)
			if execG2.Rotated || execG2.Generation != 2 || execG2.IsError {
				t.Fatalf("second Google vault execute = %+v, want Rotated=false Generation=2 IsError=false", execG2)
			}

			// Reject write tool proposal on offer!
			writeReqHash := sha256.Sum256([]byte(`{"tool":"gmail_send"}`))
			pWriteOff := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionExecute, 1, 2, writeReqHash[:], pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recWriteOff := doVaultJSON(http.MethodPost, "/vault/v1/grants/"+man2.Grants[0].GrantID+"/offer", vaultGrantOfferHTTPRequest{
				PermitID:         pWriteOff,
				ExpectedEpoch:    1,
				ExpectedRevision: 2,
				Proposal: custodyProposalHTTP{
					Action:      custodyActionMCPRead,
					ClientID:    vaultExecuteClientID,
					AllowedOps:  []string{"gmail_send"},
					MaxCalls:    1,
					Deadline:    uint64(nowFn().Add(45 * time.Second).Unix()),
					RequestHash: encodeCanonicalBase64URL(writeReqHash[:]),
				},
			})
			if recWriteOff.Code != http.StatusForbidden {
				t.Fatalf("write tool offer = %d, want 403", recWriteOff.Code)
			}

			// 5. Enroll M365 read-only vault grant -> callback -> ACK -> interactive M365 execute with rotation!
			pStartM := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 1, 2, nil, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recStartM := doVaultJSON(http.MethodPost, "/vault/v1/grants/start", vaultGrantStartHTTPRequest{
				PermitID:         pStartM,
				Provider:         "m365",
				Readonly:         &roTrue,
				ExpectedEpoch:    1,
				ExpectedRevision: 2,
			})
			if recStartM.Code != http.StatusOK {
				t.Fatalf("grants/start m365 = %d, body = %s", recStartM.Code, recStartM.Body.String())
			}
			var startM vaultGrantStartHTTPResponse
			_ = json.Unmarshal(recStartM.Body.Bytes(), &startM)

			cbM, _ := runConnectionConsentFlow(ctx, t, srv, ProviderM365, startM.AuthorizeURL, "code-vault-m-1")
			if cbM.Code != http.StatusOK {
				t.Fatalf("m365 callback = %d, body = %s", cbM.Code, cbM.Body.String())
			}

			unlocked3 := unlockVaultMaterial(sessCookie, csrfToken, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)
			var m365Grant vaultManifestGrantHTTP

			for _, g := range unlocked3.Grants {
				if g.Provider == ProviderM365 {
					m365Grant = g
				}
			}

			if m365Grant.GrantID == "" || m365Grant.State != GrantStatePending {
				t.Fatalf("missing pending M365 grant in unlocked response: %+v", unlocked3.Grants)
			}

			mBlobHash, _ := decodeCanonicalBase64URL(m365Grant.BlobHash, grantHashLen)
			pAckM := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 1, 2, mBlobHash, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recAckM := doVaultJSON(http.MethodPost, "/vault/v1/grants/ack", vaultGrantAckHTTPRequest{
				PermitID:         pAckM,
				GrantID:          m365Grant.GrantID,
				Epoch:            1,
				ExpectedRevision: 2,
				Generation:       1,
				BlobHash:         m365Grant.BlobHash,
				BindingHash:      m365Grant.BindingHash,
			})
			if recAckM.Code != http.StatusOK {
				t.Fatalf("grants/ack m365 = %d, body = %s", recAckM.Code, recAckM.Body.String())
			}

			execM := execVaultRead(m365Grant, toolM365OutlookSearch, `{"account":"alice-m365@example.test","query":"vault"}`, []string{toolM365OutlookSearch}, pk2ID, pk2Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)
			if !execM.Rotated || execM.Generation != 2 || execM.IsError {
				t.Fatalf("M365 vault execute = %+v, want Rotated=true Generation=2 IsError=false", execM)
			}

			// 6. Offline SQLite + WAL + KEK capture audit BEFORE reset (while both sealed grants are live on disk!).
			if backend == "sqlite" {
				needles := []offlineCaptureNeedle{
					{label: "shared_positive_control", raw: []byte(sharedControlToken)},
					{label: "google_rt_1", raw: []byte(googleInitialRefresh)},
					{label: "google_rt_2", raw: []byte(googleRotatedRefresh)},
					{label: "m365_rt_1", raw: []byte(m365InitialRefresh)},
					{label: "m365_rt_2", raw: []byte(m365RotatedRefresh)},
					{label: "vmk1", raw: vmk1},
					{label: "xseed1", raw: xSeed1},
					{label: "prf1", raw: prfOut1},
					{label: "prf2", raw: prfOut2},
					{label: "recovery1", raw: rec1Bytes},
				}

				report := inspectOfflineSQLiteCapture(ctx, t, dbPath, masterKey, needles)
				if !report.matchedDecrypted["shared_positive_control"] {
					t.Fatal("offline SQLite+WAL+KEK positive control FAILED to recover shared credential token")
				}

				for _, forbidden := range []string{"google_rt_1", "google_rt_2", "m365_rt_1", "m365_rt_2", "vmk1", "xseed1", "prf1", "prf2", "recovery1"} {
					if report.matchedRaw[forbidden] || report.matchedDecrypted[forbidden] {
						t.Fatalf("offline SQLite+WAL+KEK leaked %q (raw=%v dec=%v)", forbidden, report.matchedRaw[forbidden], report.matchedDecrypted[forbidden])
					}
				}
			}

			// 7. Recovery epoch reset (epoch 1 -> 2) with replacement passkey #3: retires old epoch grants & rejects stale ACKs!
			_, xPub2, err := grantseal.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			pRec := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionRecover, 1, 2, nil, pk3ID, pk3Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recRecover := doVaultJSON(http.MethodPost, "/vault/v1/reset", vaultResetHTTPRequest{
				PermitID:           pRec,
				Action:             vaultActionRecover,
				ConfirmDestructive: false,
				VaultID:            encodeCanonicalBase64URL(vaultID),
				ExpectedEpoch:      1,
				ExpectedRevision:   2,
				RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
				SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x21}, vaultSaltLen)),
				WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x22}, vaultWrappedKeyLen)),
				PasskeySlot: vaultCreateSlotInput{
					SlotID:     pk3ID,
					PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x23}, vaultPRFInputLen)),
					Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x24}, vaultSaltLen)),
					WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x25}, vaultWrappedKeyLen)),
				},
				RecoverySlot: vaultCreateSlotInput{
					SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x26}, vaultIDLen)),
					Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x27}, vaultSaltLen)),
					WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x28}, vaultWrappedKeyLen)),
				},
			})
			if recRecover.Code != http.StatusOK {
				t.Fatalf("vault recover reset = %d, body = %s", recRecover.Code, recRecover.Body.String())
			}

			// Stale ACK from retired epoch 1 MUST be rejected (409)!
			pStaleAck := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 1, 2, gBlobHash1, pk3ID, pk3Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recStaleAck := doVaultJSON(http.MethodPost, "/vault/v1/grants/ack", vaultGrantAckHTTPRequest{
				PermitID:         pStaleAck,
				GrantID:          man1.Grants[0].GrantID,
				Epoch:            1,
				ExpectedRevision: 2,
				Generation:       1,
				BlobHash:         man1.Grants[0].BlobHash,
				BindingHash:      man1.Grants[0].BindingHash,
			})
			if recStaleAck.Code != http.StatusConflict {
				t.Fatalf("stale epoch ACK after reset = %d, want 409", recStaleAck.Code)
			}

			// Manifest after reset MUST show epoch 2, rev 3, and 0 grants!
			recManReset := doVaultJSON(http.MethodGet, "/vault/v1/manifest", nil)
			var manReset vaultManifestHTTPResponse

			_ = json.Unmarshal(recManReset.Body.Bytes(), &manReset)
			if !manReset.HasVault || manReset.Vault.Epoch != 2 || manReset.Vault.Revision != 3 || len(manReset.Grants) != 0 {
				t.Fatalf("manifest after epoch reset = %+v", manReset)
			}

			// 8. Destructive all-methods-lost reset (epoch 2 -> 3) with confirm_destructive=true!
			_, xPub3, err := grantseal.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			pDestr := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionReset, 2, 3, nil, pk3ID, pk3Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recDestr := doVaultJSON(http.MethodPost, "/vault/v1/reset", vaultResetHTTPRequest{
				PermitID:           pDestr,
				Action:             vaultActionReset,
				ConfirmDestructive: true,
				VaultID:            encodeCanonicalBase64URL(vaultID),
				ExpectedEpoch:      2,
				ExpectedRevision:   3,
				RecipientPK:        encodeCanonicalBase64URL(xPub3.Bytes()),
				SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x31}, vaultSaltLen)),
				WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x32}, vaultWrappedKeyLen)),
				PasskeySlot: vaultCreateSlotInput{
					SlotID:     pk3ID,
					PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x33}, vaultPRFInputLen)),
					Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x34}, vaultSaltLen)),
					WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x35}, vaultWrappedKeyLen)),
				},
				RecoverySlot: vaultCreateSlotInput{
					SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x36}, vaultIDLen)),
					Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x37}, vaultSaltLen)),
					WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x38}, vaultWrappedKeyLen)),
				},
			})
			if recDestr.Code != http.StatusOK {
				t.Fatalf("destructive reset = %d, body = %s", recDestr.Code, recDestr.Body.String())
			}

			// 9. Grant deletion (DELETE /vault/v1/grants/{id}) returns 204 and purges head + body.
			pStartDel := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 3, 4, nil, pk3ID, pk3Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recStartDel := doVaultJSON(http.MethodPost, "/vault/v1/grants/start", vaultGrantStartHTTPRequest{
				PermitID:         pStartDel,
				Provider:         "google",
				Services:         []string{"gmail"},
				Readonly:         &roTrue,
				ExpectedEpoch:    3,
				ExpectedRevision: 4,
			})
			if recStartDel.Code != http.StatusOK {
				t.Fatalf("start for delete = %d", recStartDel.Code)
			}
			var startDel vaultGrantStartHTTPResponse
			_ = json.Unmarshal(recStartDel.Body.Bytes(), &startDel)

			cbDel, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, startDel.AuthorizeURL, "code-vault-del")
			if cbDel.Code != http.StatusOK {
				t.Fatalf("callback for delete = %d", cbDel.Code)
			}

			pDelGrant := issueTestVaultPermit(ctx, t, srv, resourceURL, sessCookie, csrfToken, vaultActionConnect, 3, 1, nil, pk3ID, pk3Priv, vaultCOSEAlgEdDSA, syncedFlags, 0)

			recDelGrant := doVaultJSON(http.MethodDelete, "/vault/v1/grants/"+startDel.GrantID, vaultGrantDeleteHTTPRequest{
				PermitID:           pDelGrant,
				Action:             vaultActionConnect,
				ExpectedEpoch:      3,
				ExpectedGeneration: 1,
				ExpectedRevision:   1,
			})
			if recDelGrant.Code != http.StatusNoContent {
				t.Fatalf("DELETE /vault/v1/grants/{id} = %d, want 204, body = %s", recDelGrant.Code, recDelGrant.Body.String())
			}
		})
	}
}

// TestSecurityMutation_27_BrowserGoVectorsAndVaultUIHardening validates RFC v3 Phase 2B-6 Case 27:
//  1. Bidirectional Go 1.26 <-> Browser JS (committed self-contained ui/assets/vault.js) X-Wing +
//     RFC 9180 HPKE + Ed25519 vectors:
//     - JS opens BOTH frozen vectors in internal/grantseal/testdata/v1/vectors.json and seals fresh
//     "guest-use" frames that Go 1.26 grantseal.OpenGuestUse opens back to exact dek_hex!
//     - JS generates fresh X-Wing keypair + VMK + wrappedSeed + passkey/recovery wraps -> Go 1.26
//     grantseal.SealGrant seals a vault grant to JS's public key -> JS verifies receipt & offer,
//     unwraps VMK -> seed -> W -> DEK, seals "guest-use" frame -> Go 1.26 OpenGuestUse + OpenGrantWithDEK
//     recovers exact refresh token!
//  2. Cold server restart recovery (SQLite vault survives restart; RAM sessions/offers evicted).
//  3. CSP3 SHA-384 integrity match and offline Node UI hardening suite (zero web storage, zero leaked bytes).
func TestSecurityMutation_27_BrowserGoVectorsAndVaultUIHardening(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. Bidirectional Go <-> committed self-contained ui/assets/vault.js X-Wing/HPKE/Ed25519 vectors.
	t.Run("bidirectional_go_js_vectors", func(t *testing.T) {
		t.Parallel()

		nodeBin, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node not found in PATH")
		}

		// 1a. Frozen vectors: JS loads ui/assets/vault.js, opens both frozen vectors, and seals fresh
		// "guest-use" frames -> Go 1.26 grantseal.OpenGuestUse verifies and decrypts JS's fresh frames!
		vecPath := filepath.Join("..", "grantseal", "testdata", "v1", "vectors.json")

		vecRaw, err := os.ReadFile(vecPath)
		if err != nil {
			t.Fatalf("read vectors.json: %v", err)
		}

		var vecFile struct {
			Cases []struct {
				Name          string `json:"name"`
				GuestSeedHex  string `json:"guest_seed_hex"`
				DEKHex        string `json:"dek_hex"`
				TranscriptHex string `json:"transcript_hex"`
			} `json:"cases"`
		}
		if unmErr := json.Unmarshal(vecRaw, &vecFile); unmErr != nil {
			t.Fatal(unmErr)
		}

		jsFrozenScript := `
import { readFileSync } from "node:fs";
import vm from "node:vm";
const code = readFileSync("ui/assets/vault.js", "utf8");
const sb = { module: { exports: {} }, crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, BigInt, btoa, atob, Buffer, AbortController, setTimeout, clearTimeout };
vm.runInNewContext(code, sb);
const v = sb.module.exports;
const vecs = JSON.parse(readFileSync("../grantseal/testdata/v1/vectors.json", "utf8"));
const fromHex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const toHex = (u) => Buffer.from(u).toString("hex");
const out = {};
for (const c of vecs.cases) {
  const ownerSeed = fromHex(c.owner_seed_hex);
  const ownerPub = fromHex(c.owner_pub_hex);
  if (toHex(v.deriveXWingPublicKey(ownerSeed)) !== c.owner_pub_hex) throw new Error("owner pub mismatch");
  const signerId = fromHex(c.signer_id_hex);
  const trustSet = new Map([[Buffer.from(signerId).toString("utf8"), fromHex(c.signer_pub_hex)]]);
  const blob = fromHex(c.blob_hex);
  v.verifyReceipt(trustSet, signerId, fromHex(c.receipt_sig_hex), blob);
  const opened = await v.openGrantDEK(ownerSeed, blob, ownerPub);
  if (toHex(opened.dek) !== c.dek_hex) throw new Error("dek mismatch");
  const tBytes = fromHex(c.transcript_hex);
  v.verifyOffer(trustSet, signerId, fromHex(c.offer_sig_hex), tBytes);
  const freshFrame = await v.sealGuestUse(fromHex(c.guest_pub_hex), opened.dek, tBytes);
  out[c.name] = toHex(freshFrame);
}
process.stdout.write(JSON.stringify(out));
`
		cmd1 := exec.CommandContext(ctx, nodeBin, "--input-type=module", "-e", jsFrozenScript)

		out1, err := cmd1.CombinedOutput()
		if err != nil {
			t.Fatalf("node frozen vector check failed: %v\n%s", err, string(out1))
		}

		var jsFrames map[string]string
		if unmErr := json.Unmarshal(out1, &jsFrames); unmErr != nil {
			t.Fatalf("decode node frozen vector output: %v (%s)", unmErr, string(out1))
		}

		for _, c := range vecFile.Cases {
			frameHex, ok := jsFrames[c.Name]
			if !ok {
				t.Fatalf("missing JS guest frame for vector %s", c.Name)
			}

			frameBytes, decErr := hex.DecodeString(frameHex)
			if decErr != nil {
				t.Fatal(decErr)
			}
			guestSeed, _ := hex.DecodeString(c.GuestSeedHex)
			wantDEK, _ := hex.DecodeString(c.DEKHex)
			transcript, _ := hex.DecodeString(c.TranscriptHex)

			guestPriv, _, derErr := grantseal.DeriveKeyPair(guestSeed)
			if derErr != nil {
				t.Fatalf("DeriveKeyPair(%s): %v", c.Name, derErr)
			}

			gotDEK, openErr := grantseal.OpenGuestUse(guestPriv, frameBytes, transcript)
			if openErr != nil {
				t.Fatalf("Go OpenGuestUse on JS frame (%s): %v", c.Name, openErr)
			}

			if !bytes.Equal(gotDEK, wantDEK) {
				t.Fatalf("Go opened JS frame DEK mismatch for %s", c.Name)
			}
		}

		// 1b. Fresh round-trip: JS generates X-Wing keypair + VMK + wrappedSeed + passkey wrap ->
		// Go seals a vault grant to JS's pubkey + signs receipt & offer -> JS unwraps VMK -> seed ->
		// W -> DEK and seals guest-use frame -> Go opens guest-use frame & recovers exact refresh token!
		jsGenScript := `
import { readFileSync } from "node:fs";
import vm from "node:vm";
const code = readFileSync("ui/assets/vault.js", "utf8");
const sb = { module: { exports: {} }, crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, BigInt, btoa, atob, Buffer, AbortController, setTimeout, clearTimeout };
vm.runInNewContext(code, sb);
const v = sb.module.exports;
const toHex = (u) => Buffer.from(u).toString("hex");
const kp = v.generateXWingKeyPair();
const vaultId = v.randomBytes(16);
const vmk = v.randomBytes(32);
const prfInput = v.randomBytes(32);
const prfOut = v.randomBytes(32);
const salt = v.randomBytes(32);
const seedSalt = v.randomBytes(32);
const slotId = new Uint8Array([1,2,3,4,5,6,7,8]);
const vCtx = v.buildVaultContextV({
  environment: "staging",
  resourceURL: "https://workit.automagik.si",
  issuer: "https://id.automagik.si/api/auth",
  subject: "user-bidi-27",
  rpId: "automagik.si",
  vaultId,
  epoch: 1n,
  vaultPublicKey: kp.publicKey,
});
const wrappedVmk = await v.wrapVMK(vCtx, { kind: "passkey", slotId, prfInput, salt }, prfOut, vmk);
const wrappedSeed = await v.wrapSeed(vCtx, seedSalt, vmk, kp.seed);
process.stdout.write(JSON.stringify({
  vault_id_hex: toHex(vaultId),
  owner_pub_hex: toHex(kp.publicKey),
  prf_input_hex: toHex(prfInput),
  prf_out_hex: toHex(prfOut),
  salt_hex: toHex(salt),
  seed_salt_hex: toHex(seedSalt),
  slot_id_hex: toHex(slotId),
  wrapped_vmk_hex: toHex(wrappedVmk),
  wrapped_seed_hex: toHex(wrappedSeed),
}));
`
		cmdGen := exec.CommandContext(ctx, nodeBin, "--input-type=module", "-e", jsGenScript)

		genOut, err := cmdGen.CombinedOutput()
		if err != nil {
			t.Fatalf("node keygen failed: %v\n%s", err, string(genOut))
		}

		var jsVault map[string]string
		if unmErr := json.Unmarshal(genOut, &jsVault); unmErr != nil {
			t.Fatal(unmErr)
		}

		jsPubBytes, _ := hex.DecodeString(jsVault["owner_pub_hex"])

		jsPub, err := grantseal.ParsePublicKey(jsPubBytes)
		if err != nil {
			t.Fatalf("Go ParsePublicKey on JS X-Wing pubkey: %v", err)
		}
		vaultID, _ := hex.DecodeString(jsVault["vault_id_hex"])
		grantID := bytes.Repeat([]byte{0x47}, grantseal.IDSize)
		wantRefresh := "test-bidi-refresh-token-27"

		binding := grantseal.GrantBinding{
			Environment:        "staging",
			ResourceURL:        "https://workit.automagik.si",
			Issuer:             "https://id.automagik.si/api/auth",
			Subject:            "user-bidi-27",
			Mode:               grantseal.ModeVault,
			VaultID:            vaultID,
			Epoch:              1,
			GrantID:            grantID,
			Generation:         1,
			Provider:           "google",
			Account:            "alice-bidi@example.test",
			RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
			ConfirmedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
			OwnerPublicKeyHash: jsPub.Digest(),
			IssuedAt:           1797331200,
			ExpiresAt:          1805107200,
		}

		blob, goDEK, err := grantseal.SealGrant(jsPub, binding, []byte(wantRefresh))
		if err != nil {
			t.Fatalf("Go SealGrant to JS pubkey: %v", err)
		}
		defer clear(goDEK)

		signerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
		signerPub := signerPriv.Public().(ed25519.PublicKey)
		signerID := []byte("guest-bidi-27")

		receipt, err := grantseal.SignReceipt(signerPriv, signerID, blob)
		if err != nil {
			t.Fatal(err)
		}

		guestPriv, guestPub, err := grantseal.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}

		blobDigest := sha256.Sum256(blob)
		reqHash := sha256.Sum256([]byte(`{"tool":"gmail_search"}`))

		transcriptBytes, err := (grantseal.GuestOfferTranscript{
			Binding:    binding,
			BlobDigest: blobDigest,
			Proposal: grantseal.OperationProposal{
				Action:      custodyActionMCPRead,
				ClientID:    vaultExecuteClientID,
				AllowedOps:  []string{toolGmailSearch},
				MaxCalls:    1,
				Deadline:    1797331260,
				RequestHash: reqHash,
			},
			BootID:         bytes.Repeat([]byte{0x72}, grantseal.IDSize),
			Challenge:      bytes.Repeat([]byte{0x73}, grantseal.ChallengeSize),
			GuestPublicKey: guestPub,
			OfferExpiry:    1797331260,
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}

		offerSig, err := grantseal.SignOffer(signerPriv, signerID, transcriptBytes)
		if err != nil {
			t.Fatal(err)
		}

		jsUnwrapPayload, _ := json.Marshal(map[string]string{
			"vault_id_hex":     jsVault["vault_id_hex"],
			"owner_pub_hex":    jsVault["owner_pub_hex"],
			"prf_input_hex":    jsVault["prf_input_hex"],
			"prf_out_hex":      jsVault["prf_out_hex"],
			"salt_hex":         jsVault["salt_hex"],
			"seed_salt_hex":    jsVault["seed_salt_hex"],
			"slot_id_hex":      jsVault["slot_id_hex"],
			"wrapped_vmk_hex":  jsVault["wrapped_vmk_hex"],
			"wrapped_seed_hex": jsVault["wrapped_seed_hex"],
			"signer_id_hex":    hex.EncodeToString(signerID),
			"signer_pub_hex":   hex.EncodeToString(signerPub),
			"blob_hex":         hex.EncodeToString(blob),
			"receipt_sig_hex":  hex.EncodeToString(receipt.Signature),
			"transcript_hex":   hex.EncodeToString(transcriptBytes),
			"offer_sig_hex":    hex.EncodeToString(offerSig.Signature),
			"guest_pub_hex":    hex.EncodeToString(guestPub.Bytes()),
		})

		jsOpenScript := `
import { readFileSync } from "node:fs";
import vm from "node:vm";
const code = readFileSync("ui/assets/vault.js", "utf8");
const sb = { module: { exports: {} }, crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, BigInt, btoa, atob, Buffer, AbortController, setTimeout, clearTimeout };
vm.runInNewContext(code, sb);
const v = sb.module.exports;
const p = JSON.parse(readFileSync(0, "utf8"));
const fromHex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const toHex = (u) => Buffer.from(u).toString("hex");
const ownerPub = fromHex(p.owner_pub_hex);
const vCtx = v.buildVaultContextV({
  environment: "staging",
  resourceURL: "https://workit.automagik.si",
  issuer: "https://id.automagik.si/api/auth",
  subject: "user-bidi-27",
  rpId: "automagik.si",
  vaultId: fromHex(p.vault_id_hex),
  epoch: 1n,
  vaultPublicKey: ownerPub,
});
const vmk = await v.unwrapVMK(vCtx, {
  kind: "passkey",
  slotId: fromHex(p.slot_id_hex),
  prfInput: fromHex(p.prf_input_hex),
  salt: fromHex(p.salt_hex),
  wrappedVMK: fromHex(p.wrapped_vmk_hex),
}, fromHex(p.prf_out_hex));
const seed = await v.unwrapSeedAndVerify(vCtx, fromHex(p.seed_salt_hex), fromHex(p.wrapped_seed_hex), vmk, ownerPub);
const signerId = fromHex(p.signer_id_hex);
const trustSet = new Map([[Buffer.from(signerId).toString("utf8"), fromHex(p.signer_pub_hex)]]);
const blob = fromHex(p.blob_hex);
const tBytes = fromHex(p.transcript_hex);
v.verifyReceipt(trustSet, signerId, fromHex(p.receipt_sig_hex), blob);
v.verifyOffer(trustSet, signerId, fromHex(p.offer_sig_hex), tBytes);
const opened = await v.openGrantDEK(seed, blob, ownerPub);
const guestFrame = await v.sealGuestUse(fromHex(p.guest_pub_hex), opened.dek, tBytes);
process.stdout.write(toHex(guestFrame));
`
		cmdOpen := exec.CommandContext(ctx, nodeBin, "--input-type=module", "-e", jsOpenScript)
		cmdOpen.Stdin = bytes.NewReader(jsUnwrapPayload)

		openOut, err := cmdOpen.CombinedOutput()
		if err != nil {
			t.Fatalf("node unwrap+seal failed: %v\n%s", err, string(openOut))
		}

		jsGuestFrame, err := hex.DecodeString(strings.TrimSpace(string(openOut)))
		if err != nil {
			t.Fatalf("decode JS guest frame hex: %v", err)
		}

		recoveredDEK, err := grantseal.OpenGuestUse(guestPriv, jsGuestFrame, transcriptBytes)
		if err != nil {
			t.Fatalf("Go OpenGuestUse on JS frame: %v", err)
		}
		defer clear(recoveredDEK)

		if !bytes.Equal(recoveredDEK, goDEK) {
			t.Fatal("Go recovered DEK from JS frame does not match original DEK")
		}

		recoveredRefresh, innerB, err := grantseal.OpenGrantWithDEK(recoveredDEK, blob)
		if err != nil {
			t.Fatalf("Go OpenGrantWithDEK: %v", err)
		}

		if string(recoveredRefresh) != wantRefresh || innerB.Mode != grantseal.ModeVault || innerB.Epoch != 1 {
			t.Fatalf("recovered grant = (%q, mode=%q, epoch=%d), want (%q, vault, 1)", string(recoveredRefresh), innerB.Mode, innerB.Epoch, wantRefresh)
		}
	})

	// 2. Cold server restart recovery: SQLite vault & persisted grant survive restart while RAM sessions & RAM offers are evicted!
	t.Run("cold_server_restart_evicts_ram_and_preserves_vault", func(t *testing.T) {
		t.Parallel()

		resourceURL := "https://workit.automagik.si"
		masterKey := bytes.Repeat([]byte{0x6a}, masterKeyLen)
		now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return now }
		planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)
		guestPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6b}, ed25519.SeedSize))
		guestPub := guestPriv.Public().(ed25519.PublicKey)
		guestID := []byte("guest-cold-27")
		trustSet := map[string]ed25519.PublicKey{string(guestID): guestPub}

		mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch {
			case r.URL.Path == "/google/token":
				_ = r.ParseForm()
				if r.FormValue("grant_type") == "authorization_code" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "cold-google-at-1",
						"refresh_token": "cold-google-rt-1",
						"expires_in":    3600,
						"scope":         "https://www.googleapis.com/auth/gmail.readonly",
						"token_type":    "Bearer",
					})

					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "cold-google-at-2",
					"expires_in":   3600,
					"scope":        "https://www.googleapis.com/auth/gmail.readonly",
					"token_type":   "Bearer",
				})
			case r.URL.Path == "/google/userinfo":
				_ = json.NewEncoder(w).Encode(map[string]any{"email": "cold-restart@example.test"})
			case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": "cold-msg-1"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mockGoogle.Close)

		dbPath := filepath.Join(t.TempDir(), "case27-cold.db")

		newColdSrv := func() (*Server, *SQLiteTokenStore) {
			st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
			if err != nil {
				t.Fatal(err)
			}
			st.nowFn = nowFn

			s, err := NewServer(Config{
				BaseURL:                   resourceURL,
				ResourceURL:               resourceURL,
				Environment:               "staging",
				UpstreamIssuer:            planeA.issuer,
				UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
				UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
				UpstreamJWKSURL:           planeA.issuer + "/jwks",
				UpstreamClientID:          planeA.clientID,
				UpstreamClientSecret:      planeA.clientAuth,
				UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
				UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
				MasterKey:                 masterKey,
				TokenStore:                st,
				EnableBrowserVault:        true,
				VaultRPID:                 defaultVaultRPID,
				GuestSignerKey:            guestPriv,
				GuestSignerID:             guestID,
				GuestTrustSet:             trustSet,
				GoogleClientID:            "gid-cold-27",
				GoogleClientSecret:        "test",
				GoogleAuthURL:             mockGoogle.URL + "/google/auth",
				GoogleTokenURL:            mockGoogle.URL + "/google/token",
				GoogleUserinfoURL:         mockGoogle.URL + "/google/userinfo",
				GoogleAPIEndpoint:         mockGoogle.URL,
				HTTPClient:                planeA.httpServer.Client(),
				Now:                       nowFn,
			})
			if err != nil {
				_ = st.Close()

				t.Fatal(err)
			}

			return s, st
		}

		sub := "user-cold-27"

		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		credID := planeA.registerPasskeyWithDeviceType(sub, bytes.Repeat([]byte{0x81}, 16), encodeTestCOSEEd25519(edPub), 0, true, "multiDevice", true)
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)

		srv1, st1 := newColdSrv()
		cookie1, csrf1 := loginTestVaultBrowserSession(ctx, t, srv1, planeA, sub, "/vault")

		xPriv, xPub, err := grantseal.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		vaultID := bytes.Repeat([]byte{0x82}, vaultIDLen)
		pCreate := issueTestVaultPermit(ctx, t, srv1, resourceURL, cookie1, csrf1, vaultActionCreate, 0, 0, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		cRaw, _ := json.Marshal(vaultCreateHTTPRequest{
			PermitID:    pCreate,
			VaultID:     encodeCanonicalBase64URL(vaultID),
			RecipientPK: encodeCanonicalBase64URL(xPub.Bytes()),
			SeedSalt:    encodeCanonicalBase64URL(bytes.Repeat([]byte{0x83}, vaultSaltLen)),
			WrappedSeed: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x84}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x85}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x86}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x87}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x88}, vaultIDLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x89}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x8a}, vaultWrappedKeyLen)),
			},
		})
		cReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", bytes.NewReader(cRaw))
		cReq.Header.Set("Origin", resourceURL)
		cReq.Header.Set(vaultCSRFHeader, csrf1)
		cReq.AddCookie(cookie1)
		cRec := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(cRec, cReq)

		if cRec.Code != http.StatusCreated {
			t.Fatalf("create before restart = %d, body = %s", cRec.Code, cRec.Body.String())
		}

		// Enroll and ACK a persisted Google grant BEFORE cold restart!
		roTrue := true
		pStart := issueTestVaultPermit(ctx, t, srv1, resourceURL, cookie1, csrf1, vaultActionConnect, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		startBody, _ := json.Marshal(vaultGrantStartHTTPRequest{
			PermitID:         pStart,
			Provider:         "google",
			Services:         []string{"gmail"},
			Readonly:         &roTrue,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(startBody))
		sReq.Header.Set("Origin", resourceURL)
		sReq.Header.Set(vaultCSRFHeader, csrf1)
		sReq.AddCookie(cookie1)
		sRec := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(sRec, sReq)

		if sRec.Code != http.StatusOK {
			t.Fatalf("grants/start before restart = %d, body = %s", sRec.Code, sRec.Body.String())
		}
		var started vaultGrantStartHTTPResponse
		_ = json.Unmarshal(sRec.Body.Bytes(), &started)

		cbRec, _ := runConnectionConsentFlow(ctx, t, srv1, ProviderGoogle, started.AuthorizeURL, "code-cold-27")
		if cbRec.Code != http.StatusOK {
			t.Fatalf("callback before restart = %d", cbRec.Code)
		}

		// Unlock to get pending grant digest & ACK it so it is persisted as current!
		pUnl1 := issueTestVaultPermit(ctx, t, srv1, resourceURL, cookie1, csrf1, vaultActionUnlock, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		uRaw1, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnl1, Action: vaultActionUnlock, ExpectedEpoch: 1, ExpectedRevision: 1})
		uReq1 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(uRaw1))
		uReq1.Header.Set("Origin", resourceURL)
		uReq1.Header.Set(vaultCSRFHeader, csrf1)
		uReq1.AddCookie(cookie1)
		uRec1 := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(uRec1, uReq1)
		var unl1 vaultUnlockHTTPResponse

		_ = json.Unmarshal(uRec1.Body.Bytes(), &unl1)
		if len(unl1.Grants) != 1 {
			t.Fatalf("expected 1 grant before restart, got %d", len(unl1.Grants))
		}

		blobHashBytes, _ := decodeCanonicalBase64URL(unl1.Grants[0].BlobHash, grantHashLen)
		pAck := issueTestVaultPermit(ctx, t, srv1, resourceURL, cookie1, csrf1, vaultActionConnect, 1, 1, blobHashBytes, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		ackRaw, _ := json.Marshal(vaultGrantAckHTTPRequest{
			PermitID:         pAck,
			GrantID:          unl1.Grants[0].GrantID,
			Epoch:            1,
			ExpectedRevision: 1,
			Generation:       1,
			BlobHash:         unl1.Grants[0].BlobHash,
			BindingHash:      unl1.Grants[0].BindingHash,
		})
		aReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/ack", bytes.NewReader(ackRaw))
		aReq.Header.Set("Origin", resourceURL)
		aReq.Header.Set(vaultCSRFHeader, csrf1)
		aReq.AddCookie(cookie1)
		aRec := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(aRec, aReq)

		if aRec.Code != http.StatusOK {
			t.Fatalf("grants/ack before restart = %d, body = %s", aRec.Code, aRec.Body.String())
		}

		// Create an outstanding RAM offer BEFORE cold restart!
		reqRaw := `{"tool":"gmail_search","arguments":{"account":"cold-restart@example.test","query":"in:inbox"}}`
		reqHash := sha256.Sum256([]byte(reqRaw))
		pOff1 := issueTestVaultPermit(ctx, t, srv1, resourceURL, cookie1, csrf1, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		prop := custodyProposalHTTP{
			Action:     custodyActionMCPRead,
			ClientID:   vaultExecuteClientID,
			AllowedOps: []string{toolGmailSearch},
			ResourceConstraints: map[string]string{
				custodyConstraintProvider: "google",
				custodyConstraintAccount:  "cold-restart@example.test",
				custodyConstraintTool:     toolGmailSearch,
			},
			MaxCalls:    1,
			Deadline:    uint64(nowFn().Add(45 * time.Second).Unix()),
			RequestHash: encodeCanonicalBase64URL(reqHash[:]),
		}
		offBody1, _ := json.Marshal(vaultGrantOfferHTTPRequest{PermitID: pOff1, ExpectedEpoch: 1, ExpectedRevision: 1, Proposal: prop})
		oReq1 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/"+unl1.Grants[0].GrantID+"/offer", bytes.NewReader(offBody1))
		oReq1.Header.Set("Origin", resourceURL)
		oReq1.Header.Set(vaultCSRFHeader, csrf1)
		oReq1.AddCookie(cookie1)
		oRec1 := httptest.NewRecorder()
		srv1.Handler().ServeHTTP(oRec1, oReq1)

		if oRec1.Code != http.StatusOK {
			t.Fatalf("offer before restart = %d, body = %s", oRec1.Code, oRec1.Body.String())
		}
		var staleOffer vaultGrantOfferHTTPResponse
		_ = json.Unmarshal(oRec1.Body.Bytes(), &staleOffer)

		// Cold restart: close server & SQLite store, then reopen fresh!
		_ = srv1.Close()
		_ = st1.Close()

		srv2, st2 := newColdSrv()

		t.Cleanup(func() {
			_ = srv2.Close()
			_ = st2.Close()
		})

		// 1. Old RAM session cookie MUST be rejected (401) after cold restart!
		oldReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/manifest", nil)
		oldReq.AddCookie(cookie1)
		oldRec := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(oldRec, oldReq)

		if oldRec.Code != http.StatusUnauthorized {
			t.Fatalf("old session after cold restart = %d, want 401", oldRec.Code)
		}

		// 2. Fresh login after restart recovers BOTH persisted vault AND persisted grant!
		cookie2, csrf2 := loginTestVaultBrowserSession(ctx, t, srv2, planeA, sub, "/vault")
		newReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/manifest", nil)
		newReq.AddCookie(cookie2)
		newRec := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(newRec, newReq)

		if newRec.Code != http.StatusOK {
			t.Fatalf("manifest after cold restart = %d", newRec.Code)
		}
		var man vaultManifestHTTPResponse

		_ = json.Unmarshal(newRec.Body.Bytes(), &man)
		if !man.HasVault || man.Vault.VaultID != encodeCanonicalBase64URL(vaultID) || man.Vault.Epoch != 1 || len(man.Grants) != 1 || man.Grants[0].State != GrantStateCurrent {
			t.Fatalf("unexpected manifest after cold restart: %+v", man)
		}

		// 3. Old RAM offer from before restart MUST be evicted (404/410) when presented on fresh session!
		pExecStale := issueTestVaultPermit(ctx, t, srv2, resourceURL, cookie2, csrf2, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		staleExecBody := `{"permit_id":"` + pExecStale + `","expected_epoch":1,"expected_revision":1,"offer_id":"` + staleOffer.OfferID + `","guest_frame":"` + encodeCanonicalBase64URL(bytes.Repeat([]byte{0x11}, grantseal.Frame32Size)) + `","request":` + reqRaw + `}`
		seReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/execute", strings.NewReader(staleExecBody))
		seReq.Header.Set("Origin", resourceURL)
		seReq.Header.Set(vaultCSRFHeader, csrf2)
		seReq.AddCookie(cookie2)
		seRec := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(seRec, seReq)

		if seRec.Code != http.StatusNotFound && seRec.Code != http.StatusGone {
			t.Fatalf("stale pre-restart RAM offer execute = %d, want 404 or 410", seRec.Code)
		}

		// 4. Fresh verified unlock + fresh offer + execute SUCCEEDS on the persisted grant after cold restart!
		pUnl2 := issueTestVaultPermit(ctx, t, srv2, resourceURL, cookie2, csrf2, vaultActionUnlock, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		uRaw2, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnl2, Action: vaultActionUnlock, ExpectedEpoch: 1, ExpectedRevision: 1})
		uReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(uRaw2))
		uReq2.Header.Set("Origin", resourceURL)
		uReq2.Header.Set(vaultCSRFHeader, csrf2)
		uReq2.AddCookie(cookie2)
		uRec2 := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(uRec2, uReq2)

		if uRec2.Code != http.StatusOK {
			t.Fatalf("unlock after restart = %d, body = %s", uRec2.Code, uRec2.Body.String())
		}
		var unl2 vaultUnlockHTTPResponse

		_ = json.Unmarshal(uRec2.Body.Bytes(), &unl2)
		if len(unl2.Grants) != 1 {
			t.Fatalf("expected 1 unlocked grant after restart, got %d", len(unl2.Grants))
		}

		pOff2 := issueTestVaultPermit(ctx, t, srv2, resourceURL, cookie2, csrf2, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		offBody2, _ := json.Marshal(vaultGrantOfferHTTPRequest{PermitID: pOff2, ExpectedEpoch: 1, ExpectedRevision: 1, Proposal: prop})
		oReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/"+unl2.Grants[0].GrantID+"/offer", bytes.NewReader(offBody2))
		oReq2.Header.Set("Origin", resourceURL)
		oReq2.Header.Set(vaultCSRFHeader, csrf2)
		oReq2.AddCookie(cookie2)
		oRec2 := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(oRec2, oReq2)

		if oRec2.Code != http.StatusOK {
			t.Fatalf("fresh offer after restart = %d, body = %s", oRec2.Code, oRec2.Body.String())
		}
		var freshOff vaultGrantOfferHTTPResponse
		_ = json.Unmarshal(oRec2.Body.Bytes(), &freshOff)

		blobBytes2, _ := decodeCanonicalBase64URLRange(unl2.Grants[0].Blob, 1, grantseal.MaxSealedGrantBlobBytes)

		dek2, bind2, err := grantseal.OpenGrantDEK(xPriv, blobBytes2)
		if err != nil {
			t.Fatalf("OpenGrantDEK after restart: %v", err)
		}
		defer clear(dek2)

		bootID2, _ := decodeCanonicalBase64URL(freshOff.BootID, grantseal.IDSize)
		ch2, _ := decodeCanonicalBase64URL(freshOff.Challenge, grantseal.ChallengeSize)
		gPubBytes2, _ := decodeCanonicalBase64URL(freshOff.GuestPublicKey, grantseal.PublicKeySize)
		gPub2, _ := grantseal.ParsePublicKey(gPubBytes2)

		tBytes2, err := (grantseal.GuestOfferTranscript{
			Binding:    bind2,
			BlobDigest: sha256.Sum256(blobBytes2),
			Proposal: grantseal.OperationProposal{
				Action:              prop.Action,
				ClientID:            prop.ClientID,
				AllowedOps:          prop.AllowedOps,
				ResourceConstraints: prop.ResourceConstraints,
				MaxCalls:            prop.MaxCalls,
				Deadline:            prop.Deadline,
				RequestHash:         reqHash,
			},
			BootID:         bootID2,
			Challenge:      ch2,
			GuestPublicKey: gPub2,
			OfferExpiry:    freshOff.OfferExpiry,
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}

		frame2, err := grantseal.SealGuestUse(gPub2, dek2, tBytes2)
		if err != nil {
			t.Fatal(err)
		}
		pExec2 := issueTestVaultPermit(ctx, t, srv2, resourceURL, cookie2, csrf2, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		execBody2 := `{"permit_id":"` + pExec2 + `","expected_epoch":1,"expected_revision":1,"offer_id":"` + freshOff.OfferID + `","guest_frame":"` + encodeCanonicalBase64URL(frame2) + `","request":` + reqRaw + `}`
		eReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/execute", strings.NewReader(execBody2))
		eReq2.Header.Set("Origin", resourceURL)
		eReq2.Header.Set(vaultCSRFHeader, csrf2)
		eReq2.AddCookie(cookie2)
		eRec2 := httptest.NewRecorder()
		srv2.Handler().ServeHTTP(eRec2, eReq2)

		if eRec2.Code != http.StatusOK {
			t.Fatalf("fresh execute after restart = %d, body = %s", eRec2.Code, eRec2.Body.String())
		}
	})
}

// TestSecurityMutation_27b_VaultLifecycleDrainAndReversibleFreeze covers:
//   - Finding 8: synchronized tracking and draining of in-flight vault executions (between refresh
//     return and tool dispatch) and callbacks (before DB publication) on Reset, Delete, and Server.Close().
//   - Finding 9: reversible freeze + CAS validation BEFORE irreversible cancellation (stale 409 Reset/Delete
//     leaves existing pending starts, active RAM offers, lease cancel hooks, disconnect markers, and account
//     artifacts intact), AND reliable account enumeration failing cleanly without partial retirement.
func TestSecurityMutation_27b_VaultLifecycleDrainAndReversibleFreeze(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	setupFixture := func(t *testing.T, sub string) (
		*Server,
		*SQLiteTokenStore,
		*mockPlaneAIDServer,
		*http.Cookie,
		string,
		string,
		ed25519.PrivateKey,
		grantseal.PrivateKey,
		[]byte,
		*atomic.Int64,
	) {
		t.Helper()

		resourceURL := "https://workit.automagik.si"
		masterKey := bytes.Repeat([]byte{0x71}, masterKeyLen)
		now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return now }
		planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)
		guestPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
		guestPub := guestPriv.Public().(ed25519.PublicKey)
		guestID := []byte("guest-drain-27b")

		var gmailCalls atomic.Int64
		mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch {
			case r.URL.Path == "/google/token":
				_ = r.ParseForm()
				if r.FormValue("grant_type") == "authorization_code" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token":  "drain-at-1",
						"refresh_token": "drain-rt-1",
						"expires_in":    3600,
						"scope":         "https://www.googleapis.com/auth/gmail.readonly",
						"token_type":    "Bearer",
					})

					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "drain-at-2",
					"expires_in":   3600,
					"scope":        "https://www.googleapis.com/auth/gmail.readonly",
					"token_type":   "Bearer",
				})
			case r.URL.Path == "/google/userinfo":
				_ = json.NewEncoder(w).Encode(map[string]any{"email": "drain-user@example.test"})
			case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
				gmailCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{"id": "m-1"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(mockGoogle.Close)

		dbPath := filepath.Join(t.TempDir(), sub+".db")

		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatal(err)
		}
		store.nowFn = nowFn

		t.Cleanup(func() { _ = store.Close() })

		srv, err := NewServer(Config{
			BaseURL:                   resourceURL,
			ResourceURL:               resourceURL,
			Environment:               "staging",
			UpstreamIssuer:            planeA.issuer,
			UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
			UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
			UpstreamJWKSURL:           planeA.issuer + "/jwks",
			UpstreamClientID:          planeA.clientID,
			UpstreamClientSecret:      planeA.clientAuth,
			UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
			UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
			MasterKey:                 masterKey,
			TokenStore:                store,
			EnableBrowserVault:        true,
			VaultRPID:                 defaultVaultRPID,
			GuestSignerKey:            guestPriv,
			GuestSignerID:             guestID,
			GuestTrustSet:             map[string]ed25519.PublicKey{string(guestID): guestPub},
			GoogleClientID:            "gid-drain",
			GoogleClientSecret:        "test",
			GoogleAuthURL:             mockGoogle.URL + "/google/auth",
			GoogleTokenURL:            mockGoogle.URL + "/google/token",
			GoogleUserinfoURL:         mockGoogle.URL + "/google/userinfo",
			GoogleAPIEndpoint:         mockGoogle.URL,
			HTTPClient:                planeA.httpServer.Client(),
			Now:                       nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		credID := planeA.registerPasskeyWithDeviceType(sub, bytes.Repeat([]byte{0x91}, 16), encodeTestCOSEEd25519(edPub), 0, true, "multiDevice", true)
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		cookie, csrf := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

		xPriv, xPub, err := grantseal.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		vaultID := bytes.Repeat([]byte{0x92}, vaultIDLen)
		pCreate := issueTestVaultPermit(ctx, t, srv, resourceURL, cookie, csrf, vaultActionCreate, 0, 0, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		cRaw, _ := json.Marshal(vaultCreateHTTPRequest{
			PermitID:    pCreate,
			VaultID:     encodeCanonicalBase64URL(vaultID),
			RecipientPK: encodeCanonicalBase64URL(xPub.Bytes()),
			SeedSalt:    encodeCanonicalBase64URL(bytes.Repeat([]byte{0x93}, vaultSaltLen)),
			WrappedSeed: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x94}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x95}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x96}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x97}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x98}, vaultIDLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x99}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x9a}, vaultWrappedKeyLen)),
			},
		})
		cReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", bytes.NewReader(cRaw))
		cReq.Header.Set("Origin", resourceURL)
		cReq.Header.Set(vaultCSRFHeader, csrf)
		cReq.AddCookie(cookie)
		cRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cRec, cReq)

		if cRec.Code != http.StatusCreated {
			t.Fatalf("create = %d, body = %s", cRec.Code, cRec.Body.String())
		}

		return srv, store, planeA, cookie, csrf, credID, edPriv, xPriv, vaultID, &gmailCalls
	}

	enrollAndAckGrant := func(
		t *testing.T,
		srv *Server,
		cookie *http.Cookie,
		csrf, credID string,
		edPriv ed25519.PrivateKey,
	) vaultManifestGrantHTTP {
		t.Helper()

		resourceURL := srv.cfg.ResourceURL
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		roTrue := true
		pStart := issueTestVaultPermit(ctx, t, srv, resourceURL, cookie, csrf, vaultActionConnect, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		sRaw, _ := json.Marshal(vaultGrantStartHTTPRequest{
			PermitID:         pStart,
			Provider:         "google",
			Services:         []string{"gmail"},
			Readonly:         &roTrue,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(sRaw))
		sReq.Header.Set("Origin", resourceURL)
		sReq.Header.Set(vaultCSRFHeader, csrf)
		sReq.AddCookie(cookie)
		sRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(sRec, sReq)

		if sRec.Code != http.StatusOK {
			t.Fatalf("grants/start = %d, body = %s", sRec.Code, sRec.Body.String())
		}
		var stResp vaultGrantStartHTTPResponse
		_ = json.Unmarshal(sRec.Body.Bytes(), &stResp)

		cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, stResp.AuthorizeURL, "code-drain")
		if cbRec.Code != http.StatusOK {
			t.Fatalf("callback = %d", cbRec.Code)
		}

		pUnl := issueTestVaultPermit(ctx, t, srv, resourceURL, cookie, csrf, vaultActionUnlock, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		uRaw, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnl, Action: vaultActionUnlock, ExpectedEpoch: 1, ExpectedRevision: 1})
		uReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(uRaw))
		uReq.Header.Set("Origin", resourceURL)
		uReq.Header.Set(vaultCSRFHeader, csrf)
		uReq.AddCookie(cookie)
		uRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(uRec, uReq)
		var unl vaultUnlockHTTPResponse

		_ = json.Unmarshal(uRec.Body.Bytes(), &unl)
		if len(unl.Grants) != 1 {
			t.Fatalf("expected 1 grant, got %d", len(unl.Grants))
		}

		bHash, _ := decodeCanonicalBase64URL(unl.Grants[0].BlobHash, grantHashLen)
		pAck := issueTestVaultPermit(ctx, t, srv, resourceURL, cookie, csrf, vaultActionConnect, 1, 1, bHash, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		aRaw, _ := json.Marshal(vaultGrantAckHTTPRequest{
			PermitID:         pAck,
			GrantID:          unl.Grants[0].GrantID,
			Epoch:            1,
			ExpectedRevision: 1,
			Generation:       1,
			BlobHash:         unl.Grants[0].BlobHash,
			BindingHash:      unl.Grants[0].BindingHash,
		})
		aReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/ack", bytes.NewReader(aRaw))
		aReq.Header.Set("Origin", resourceURL)
		aReq.Header.Set(vaultCSRFHeader, csrf)
		aReq.AddCookie(cookie)
		aRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(aRec, aReq)

		if aRec.Code != http.StatusOK {
			t.Fatalf("ack = %d, body = %s", aRec.Code, aRec.Body.String())
		}

		return unl.Grants[0]
	}

	makeOfferAndFrame := func(
		t *testing.T,
		srv *Server,
		cookie *http.Cookie,
		csrf, credID string,
		edPriv ed25519.PrivateKey,
		xPriv grantseal.PrivateKey,
		grant vaultManifestGrantHTTP,
	) (string, string, string, [sha256.Size]byte) {
		t.Helper()

		resourceURL := srv.cfg.ResourceURL
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		reqRaw := `{"tool":"gmail_search","arguments":{"account":"drain-user@example.test","query":"in:inbox"}}`
		reqHash := sha256.Sum256([]byte(reqRaw))
		pOff := issueTestVaultPermit(ctx, t, srv, resourceURL, cookie, csrf, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		prop := custodyProposalHTTP{
			Action:     custodyActionMCPRead,
			ClientID:   vaultExecuteClientID,
			AllowedOps: []string{toolGmailSearch},
			ResourceConstraints: map[string]string{
				custodyConstraintProvider: "google",
				custodyConstraintAccount:  "drain-user@example.test",
				custodyConstraintTool:     toolGmailSearch,
			},
			MaxCalls:    1,
			Deadline:    uint64(srv.cfg.Now().Add(45 * time.Second).Unix()),
			RequestHash: encodeCanonicalBase64URL(reqHash[:]),
		}
		oRaw, _ := json.Marshal(vaultGrantOfferHTTPRequest{PermitID: pOff, ExpectedEpoch: 1, ExpectedRevision: 1, Proposal: prop})
		oReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/"+grant.GrantID+"/offer", bytes.NewReader(oRaw))
		oReq.Header.Set("Origin", resourceURL)
		oReq.Header.Set(vaultCSRFHeader, csrf)
		oReq.AddCookie(cookie)
		oRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(oRec, oReq)

		if oRec.Code != http.StatusOK {
			t.Fatalf("offer = %d, body = %s", oRec.Code, oRec.Body.String())
		}
		var off vaultGrantOfferHTTPResponse
		_ = json.Unmarshal(oRec.Body.Bytes(), &off)

		blobBytes, _ := decodeCanonicalBase64URLRange(grant.Blob, 1, grantseal.MaxSealedGrantBlobBytes)

		dek, bind, err := grantseal.OpenGrantDEK(xPriv, blobBytes)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(dek)
		bootID, _ := decodeCanonicalBase64URL(off.BootID, grantseal.IDSize)
		ch, _ := decodeCanonicalBase64URL(off.Challenge, grantseal.ChallengeSize)
		gPubBytes, _ := decodeCanonicalBase64URL(off.GuestPublicKey, grantseal.PublicKeySize)
		gPub, _ := grantseal.ParsePublicKey(gPubBytes)

		tBytes, err := (grantseal.GuestOfferTranscript{
			Binding:    bind,
			BlobDigest: sha256.Sum256(blobBytes),
			Proposal: grantseal.OperationProposal{
				Action:              prop.Action,
				ClientID:            prop.ClientID,
				AllowedOps:          prop.AllowedOps,
				ResourceConstraints: prop.ResourceConstraints,
				MaxCalls:            prop.MaxCalls,
				Deadline:            prop.Deadline,
				RequestHash:         reqHash,
			},
			BootID:         bootID,
			Challenge:      ch,
			GuestPublicKey: gPub,
			OfferExpiry:    off.OfferExpiry,
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}

		frame, err := grantseal.SealGuestUse(gPub, dek, tBytes)
		if err != nil {
			t.Fatal(err)
		}

		return off.OfferID, encodeCanonicalBase64URL(frame), reqRaw, reqHash
	}

	// 1. Finding 8a: Refresh-return / tool-entry barrier proves retired read NEVER dispatches after Reset!
	t.Run("reset_drains_in_flight_execute_before_tool_dispatch", func(t *testing.T) {
		t.Parallel()

		srv, _, _, cookie, csrf, credID, edPriv, xPriv, vaultID, gmailCalls := setupFixture(t, "user-drain-exec")
		grant := enrollAndAckGrant(t, srv, cookie, csrf, credID, edPriv)
		offerID, frameB64, reqRaw, reqHash := makeOfferAndFrame(t, srv, cookie, csrf, credID, edPriv, xPriv, grant)

		enteredBarrier := make(chan struct{})

		srv.vaultGrants.mu.Lock()
		srv.vaultGrants.testHookAfterRefreshBeforeDispatch = func(opCtx context.Context) {
			close(enteredBarrier)
			<-opCtx.Done()
		}
		srv.vaultGrants.mu.Unlock()

		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		pExec := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		execBody := `{"permit_id":"` + pExec + `","expected_epoch":1,"expected_revision":1,"offer_id":"` + offerID + `","guest_frame":"` + frameB64 + `","request":` + reqRaw + `}`

		execCodeCh := make(chan int, 1)

		go func() {
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/execute", strings.NewReader(execBody))
			req.Header.Set("Origin", srv.cfg.ResourceURL)
			req.Header.Set(vaultCSRFHeader, csrf)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			execCodeCh <- rec.Code
		}()

		<-enteredBarrier

		// Trigger destructive Reset while execute is paused between refresh return and tool dispatch!
		_, xPub2, _ := grantseal.GenerateKeyPair()
		pReset := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionReset, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		resetRaw, _ := json.Marshal(vaultResetHTTPRequest{
			PermitID:           pReset,
			Action:             vaultActionReset,
			ConfirmDestructive: true,
			VaultID:            encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:      1,
			ExpectedRevision:   1,
			RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
			SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x41}, vaultSaltLen)),
			WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x42}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x43}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x44}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x45}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x46}, vaultIDLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x47}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x48}, vaultWrappedKeyLen)),
			},
		})
		rReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(resetRaw))
		rReq.Header.Set("Origin", srv.cfg.ResourceURL)
		rReq.Header.Set(vaultCSRFHeader, csrf)
		rReq.AddCookie(cookie)
		rRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rRec, rReq)

		if rRec.Code != http.StatusOK {
			t.Fatalf("reset while execute paused = %d, body = %s", rRec.Code, rRec.Body.String())
		}

		execCode := <-execCodeCh
		if execCode == http.StatusOK {
			t.Fatalf("retired execute must not succeed after reset, got 200")
		}

		if gmailCalls.Load() != 0 {
			t.Fatalf("retired tool dispatched %d times after reset, want 0", gmailCalls.Load())
		}
	})

	// 2. Finding 8b: Callback publication barrier proves Reset cancels & drains callback with zero late grant rows!
	t.Run("reset_drains_in_flight_callback_publication", func(t *testing.T) {
		t.Parallel()

		srv, store, planeA, cookie, csrf, credID, edPriv, _, vaultID, _ := setupFixture(t, "user-drain-cb")
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		roTrue := true
		pStart := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		sRaw, _ := json.Marshal(vaultGrantStartHTTPRequest{
			PermitID:         pStart,
			Provider:         "google",
			Services:         []string{"gmail"},
			Readonly:         &roTrue,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(sRaw))
		sReq.Header.Set("Origin", srv.cfg.ResourceURL)
		sReq.Header.Set(vaultCSRFHeader, csrf)
		sReq.AddCookie(cookie)
		sRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(sRec, sReq)
		var stResp vaultGrantStartHTTPResponse
		_ = json.Unmarshal(sRec.Body.Bytes(), &stResp)

		cbBarrier := make(chan struct{})

		srv.vaultGrants.mu.Lock()
		srv.vaultGrants.testHookBeforeCallbackCommit = func(opCtx context.Context) {
			close(cbBarrier)
			<-opCtx.Done()
		}
		srv.vaultGrants.mu.Unlock()

		cbDone := make(chan int, 1)

		go func() {
			cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, stResp.AuthorizeURL, "code-drain-cb")
			cbDone <- cbRec.Code
		}()

		<-cbBarrier

		_, xPub2, _ := grantseal.GenerateKeyPair()
		pReset := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionReset, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		resetRaw, _ := json.Marshal(vaultResetHTTPRequest{
			PermitID:           pReset,
			Action:             vaultActionReset,
			ConfirmDestructive: true,
			VaultID:            encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:      1,
			ExpectedRevision:   1,
			RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
			SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x51}, vaultSaltLen)),
			WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x52}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x53}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x54}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x55}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x56}, vaultIDLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x57}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x58}, vaultWrappedKeyLen)),
			},
		})
		rReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(resetRaw))
		rReq.Header.Set("Origin", srv.cfg.ResourceURL)
		rReq.Header.Set(vaultCSRFHeader, csrf)
		rReq.AddCookie(cookie)
		rRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rRec, rReq)

		if rRec.Code != http.StatusOK {
			t.Fatalf("reset during callback = %d, body = %s", rRec.Code, rRec.Body.String())
		}

		if code := <-cbDone; code == http.StatusOK {
			t.Fatalf("canceled callback returned 200 after reset")
		}

		heads, err := store.ListGrantsByOwner(ctx, TenantKey{Issuer: planeA.issuer, Subject: "user-drain-cb"})
		if err != nil {
			t.Fatal(err)
		}

		if len(heads) != 0 {
			t.Fatalf("expected 0 committed grant heads after canceled callback, got %d", len(heads))
		}
	})

	// 2b. Pending-delete callback publication barrier proves DELETE /vault/v1/grants/{id}
	// discovers, validates, cancels, and drains an in-flight callback after pendingStarts was popped
	// and before CreatePendingVaultGrant writes, returning 204 with zero committed heads!
	t.Run("delete_drains_in_flight_pending_callback", func(t *testing.T) {
		t.Parallel()

		srv, store, planeA, cookie, csrf, credID, edPriv, _, _, _ := setupFixture(t, "user-drain-del-cb")
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		roTrue := true
		pStart := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		sRaw, _ := json.Marshal(vaultGrantStartHTTPRequest{
			PermitID:         pStart,
			Provider:         "google",
			Services:         []string{"gmail"},
			Readonly:         &roTrue,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(sRaw))
		sReq.Header.Set("Origin", srv.cfg.ResourceURL)
		sReq.Header.Set(vaultCSRFHeader, csrf)
		sReq.AddCookie(cookie)
		sRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(sRec, sReq)

		if sRec.Code != http.StatusOK {
			t.Fatalf("start pending grant = %d, body = %s", sRec.Code, sRec.Body.String())
		}

		var stResp vaultGrantStartHTTPResponse
		_ = json.Unmarshal(sRec.Body.Bytes(), &stResp)

		cbBarrier := make(chan struct{})

		srv.vaultGrants.mu.Lock()
		srv.vaultGrants.testHookBeforeCallbackCommit = func(opCtx context.Context) {
			close(cbBarrier)
			<-opCtx.Done()
		}
		srv.vaultGrants.mu.Unlock()

		cbDone := make(chan int, 1)

		go func() {
			cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, stResp.AuthorizeURL, "code-drain-del-cb")
			cbDone <- cbRec.Code
		}()

		<-cbBarrier

		// Matching pending DELETE (epoch 1, generation 0, revision 0) MUST find the in-flight callback,
		// cancel & drain it, and return 204 with zero committed heads!
		pDel := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 1, 0, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		delRaw, _ := json.Marshal(vaultGrantDeleteHTTPRequest{
			PermitID:           pDel,
			Action:             vaultActionConnect,
			ExpectedEpoch:      1,
			ExpectedGeneration: 0,
			ExpectedRevision:   0,
		})
		dReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/grants/"+stResp.GrantID, bytes.NewReader(delRaw))
		dReq.Header.Set("Origin", srv.cfg.ResourceURL)
		dReq.Header.Set(vaultCSRFHeader, csrf)
		dReq.AddCookie(cookie)
		dRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(dRec, dReq)

		if dRec.Code != http.StatusNoContent {
			t.Fatalf("pending delete during in-flight callback = %d, want 204, body = %s", dRec.Code, dRec.Body.String())
		}

		if code := <-cbDone; code == http.StatusOK {
			t.Fatalf("canceled callback returned 200 after pending delete")
		}

		heads, err := store.ListGrantsByOwner(ctx, TenantKey{Issuer: planeA.issuer, Subject: "user-drain-del-cb"})
		if err != nil {
			t.Fatal(err)
		}

		if len(heads) != 0 {
			t.Fatalf("expected 0 committed grant heads after pending delete drained callback, got %d", len(heads))
		}
	})

	// 3. Finding 8c: Server.Close() cancels and drains in-flight vault execute cleanly before returning!
	t.Run("server_close_drains_in_flight_vault_work", func(t *testing.T) {
		t.Parallel()

		srv, _, _, cookie, csrf, credID, edPriv, xPriv, _, gmailCalls := setupFixture(t, "user-drain-close")
		grant := enrollAndAckGrant(t, srv, cookie, csrf, credID, edPriv)
		offerID, frameB64, reqRaw, reqHash := makeOfferAndFrame(t, srv, cookie, csrf, credID, edPriv, xPriv, grant)

		entered := make(chan struct{})
		allowExit := make(chan struct{})

		srv.vaultGrants.mu.Lock()
		srv.vaultGrants.testHookBeforeToolDispatch = func(opCtx context.Context) {
			close(entered)
			<-opCtx.Done()
			<-allowExit
		}
		srv.vaultGrants.mu.Unlock()

		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		pExec := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		execBody := `{"permit_id":"` + pExec + `","expected_epoch":1,"expected_revision":1,"offer_id":"` + offerID + `","guest_frame":"` + frameB64 + `","request":` + reqRaw + `}`

		execDone := make(chan struct{})
		go func() {
			defer close(execDone)
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/execute", strings.NewReader(execBody))
			req.Header.Set("Origin", srv.cfg.ResourceURL)
			req.Header.Set(vaultCSRFHeader, csrf)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
		}()

		<-entered

		closeDone := make(chan struct{})
		go func() {
			defer close(closeDone)
			_ = srv.Close()
		}()

		// Close MUST wait until the in-flight op finishes draining!
		select {
		case <-closeDone:
			t.Fatal("Server.Close() returned before in-flight vault execute drained")
		case <-time.After(40 * time.Millisecond):
		}

		close(allowExit)
		<-closeDone
		<-execDone

		if gmailCalls.Load() != 0 {
			t.Fatalf("tool dispatched %d times after Close(), want 0", gmailCalls.Load())
		}
	})

	// 4. Finding 9: Stale 409 Reset/Delete leaves pending starts, active offers, lease cancel hook, and artifacts 100% untouched;
	// failed account enumeration on Reset fails cleanly without partial retirement!
	t.Run("stale_cas_and_failed_enumeration_leave_live_work_intact", func(t *testing.T) {
		t.Parallel()

		srv, store, planeA, cookie, csrf, credID, edPriv, xPriv, vaultID, _ := setupFixture(t, "user-f9-cas")
		tenant := TenantKey{Issuer: planeA.issuer, Subject: "user-f9-cas"}
		grant := enrollAndAckGrant(t, srv, cookie, csrf, credID, edPriv)
		offerID, _, _, _ := makeOfferAndFrame(t, srv, cookie, csrf, credID, edPriv, xPriv, grant)

		// Put a real account artifact and record a lease cancel hook counter!
		artGen := srv.artifacts.CaptureGeneration(tenant, ProviderGoogle, "drain-user@example.test")

		art, artErr := srv.artifacts.Put(tenant, artifactPutParams{
			Provider: ProviderGoogle,
			Account:  "drain-user@example.test",
			SourceOp: "drive.files.export",
			SourceID: "doc-1",
			Filename: "doc.txt",
			MimeType: "text/plain",
		}, artGen, strings.NewReader("keep-me"))
		if artErr != nil {
			t.Fatal(artErr)
		}

		var cancelHookCalls atomic.Int64

		srv.vaultGrants.mu.Lock()
		srv.vaultGrants.onVaultCancel = func(_ TenantKey, _ []byte) {
			cancelHookCalls.Add(1)
		}
		srv.vaultGrants.mu.Unlock()

		// Stale 409 Reset (expected_revision=99 != 1) MUST leave offer, artifact, and cancelHook untouched!
		syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
		_, xPub2, _ := grantseal.GenerateKeyPair()
		pStaleReset := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionReset, 1, 99, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		staleResetRaw, _ := json.Marshal(vaultResetHTTPRequest{
			PermitID:           pStaleReset,
			Action:             vaultActionReset,
			ConfirmDestructive: true,
			VaultID:            encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:      1,
			ExpectedRevision:   99,
			RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
			SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x61}, vaultSaltLen)),
			WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x62}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x63}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x64}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x65}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x66}, vaultIDLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x67}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x68}, vaultWrappedKeyLen)),
			},
		})
		srReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(staleResetRaw))
		srReq.Header.Set("Origin", srv.cfg.ResourceURL)
		srReq.Header.Set(vaultCSRFHeader, csrf)
		srReq.AddCookie(cookie)
		srRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(srRec, srReq)

		if srRec.Code != http.StatusConflict {
			t.Fatalf("stale reset = %d, want 409", srRec.Code)
		}

		// Verify offer, artifact, and lease cancel hook are 100% intact!
		srv.vaultGrants.mu.Lock()
		_, offerStillPresent := srv.vaultGrants.offers[offerID]
		srv.vaultGrants.mu.Unlock()

		if !offerStillPresent {
			t.Fatal("stale 409 reset wiped live RAM offer")
		}

		if cancelHookCalls.Load() != 0 {
			t.Fatalf("stale 409 reset invoked cancel hook %d times, want 0", cancelHookCalls.Load())
		}

		if _, f, rel, openErr := srv.artifacts.OpenVerified(tenant, art.ID); openErr != nil {
			t.Fatalf("stale 409 reset purged account artifact: %v", openErr)
		} else {
			_ = f.Close()

			rel()
		}

		// Stale 409 Delete Grant (expected_revision=99 != 2) MUST also leave offer & artifact intact!
		pStaleDel := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 1, 99, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		staleDelRaw, _ := json.Marshal(vaultGrantDeleteHTTPRequest{
			PermitID:           pStaleDel,
			Action:             vaultActionConnect,
			ExpectedEpoch:      1,
			ExpectedGeneration: 1,
			ExpectedRevision:   99,
		})
		sdReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/grants/"+grant.GrantID, bytes.NewReader(staleDelRaw))
		sdReq.Header.Set("Origin", srv.cfg.ResourceURL)
		sdReq.Header.Set(vaultCSRFHeader, csrf)
		sdReq.AddCookie(cookie)
		sdRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(sdRec, sdReq)

		if sdRec.Code != http.StatusConflict {
			t.Fatalf("stale grant delete = %d, want 409, body = %s", sdRec.Code, sdRec.Body.String())
		}

		srv.vaultGrants.mu.Lock()
		_, offerAfterStaleDel := srv.vaultGrants.offers[offerID]
		srv.vaultGrants.mu.Unlock()

		if !offerAfterStaleDel {
			t.Fatal("stale 409 grant delete wiped live RAM offer")
		}

		if _, f, rel, openErr := srv.artifacts.OpenVerified(tenant, art.ID); openErr != nil {
			t.Fatalf("stale 409 grant delete purged account artifact: %v", openErr)
		} else {
			_ = f.Close()

			rel()
		}

		// Failed account enumeration on Reset (clear RAM caches & delete body directly in SQLite so GetVaultGrant fails):
		// Reset MUST fail cleanly (503) WITHOUT partial vault reset and WITHOUT invoking cancelHook!
		grantIDBytes, _ := decodeCanonicalBase64URL(grant.GrantID, grantIDLen)

		srv.vaultGrants.mu.Lock()
		clear(srv.vaultGrants.grantAccounts)
		clear(srv.vaultGrants.offers)
		srv.vaultGrants.mu.Unlock()

		if _, execErr := store.db.ExecContext(ctx, `DELETE FROM mcp_vault_grants WHERE grant_id = ?`, grantIDBytes); execErr != nil {
			t.Fatal(execErr)
		}

		pFailEnum := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionReset, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
		failEnumRaw, _ := json.Marshal(vaultResetHTTPRequest{
			PermitID:           pFailEnum,
			Action:             vaultActionReset,
			ConfirmDestructive: true,
			VaultID:            encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:      1,
			ExpectedRevision:   1,
			RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
			SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x61}, vaultSaltLen)),
			WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x62}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x63}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x64}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x65}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x66}, vaultIDLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x67}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x68}, vaultWrappedKeyLen)),
			},
		})
		feReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(failEnumRaw))
		feReq.Header.Set("Origin", srv.cfg.ResourceURL)
		feReq.Header.Set(vaultCSRFHeader, csrf)
		feReq.AddCookie(cookie)
		feRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(feRec, feReq)

		if feRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("failed account enumeration reset = %d, want 503, body = %s", feRec.Code, feRec.Body.String())
		}

		if cancelHookCalls.Load() != 0 {
			t.Fatalf("failed enumeration reset invoked cancel hook %d times, want 0", cancelHookCalls.Load())
		}

		stillVault, vErr := store.GetVaultByOwner(ctx, tenant)
		if vErr != nil || stillVault.Epoch != 1 || stillVault.Revision != 1 {
			t.Fatalf("vault partially mutated on failed enumeration: err=%v vault=%+v", vErr, stillVault)
		}
	})

	// 5. Provisional pause vs confirmed retirement: stale 409 Reset and stale 409 Delete MUST NOT abort
	// already-admitted live reads OR already-admitted live callbacks while holding their provisional pause!
	t.Run("stale_409_reset_and_delete_allow_admitted_live_reads_to_succeed", func(t *testing.T) {
		t.Parallel()

		for _, staleKind := range []string{"reset", "delete"} {
			t.Run(staleKind, func(t *testing.T) {
				t.Parallel()

				srv, _, _, cookie, csrf, credID, edPriv, xPriv, vaultID, gmailCalls := setupFixture(t, "user-stale-read-"+staleKind)
				grant := enrollAndAckGrant(t, srv, cookie, csrf, credID, edPriv)
				offerID, frameB64, reqRaw, reqHash := makeOfferAndFrame(t, srv, cookie, csrf, credID, edPriv, xPriv, grant)

				readEntered := make(chan struct{})
				releaseRead := make(chan struct{})
				staleEntered := make(chan struct{})
				releaseStale := make(chan struct{})

				srv.vaultGrants.mu.Lock()
				srv.vaultGrants.testHookAfterRefreshBeforeDispatch = func(_ context.Context) {
					close(readEntered)
					<-releaseRead
				}
				srv.vaultGrants.testHookAfterProvisionalPause = func(_ context.Context) {
					close(staleEntered)
					<-releaseStale
				}
				srv.vaultGrants.mu.Unlock()

				syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
				pExec := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionExecute, 1, 1, reqHash[:], credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
				execBody := `{"permit_id":"` + pExec + `","expected_epoch":1,"expected_revision":1,"offer_id":"` + offerID + `","guest_frame":"` + frameB64 + `","request":` + reqRaw + `}`

				execCodeCh := make(chan int, 1)

				go func() {
					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/execute", strings.NewReader(execBody))
					req.Header.Set("Origin", srv.cfg.ResourceURL)
					req.Header.Set(vaultCSRFHeader, csrf)
					req.AddCookie(cookie)
					rec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(rec, req)

					execCodeCh <- rec.Code
				}()

				<-readEntered

				staleCodeCh := make(chan int, 1)

				go func() {
					if staleKind == "reset" {
						_, xPub2, _ := grantseal.GenerateKeyPair()
						pReset := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionReset, 1, 99, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
						resetRaw, _ := json.Marshal(vaultResetHTTPRequest{
							PermitID:           pReset,
							Action:             vaultActionReset,
							ConfirmDestructive: true,
							VaultID:            encodeCanonicalBase64URL(vaultID),
							ExpectedEpoch:      1,
							ExpectedRevision:   99,
							RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
							SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x71}, vaultSaltLen)),
							WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x72}, vaultWrappedKeyLen)),
							PasskeySlot: vaultCreateSlotInput{
								SlotID:     credID,
								PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x73}, vaultPRFInputLen)),
								Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x74}, vaultSaltLen)),
								WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x75}, vaultWrappedKeyLen)),
							},
							RecoverySlot: vaultCreateSlotInput{
								SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x76}, vaultIDLen)),
								Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x77}, vaultSaltLen)),
								WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x78}, vaultWrappedKeyLen)),
							},
						})
						req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(resetRaw))
						req.Header.Set("Origin", srv.cfg.ResourceURL)
						req.Header.Set(vaultCSRFHeader, csrf)
						req.AddCookie(cookie)
						rec := httptest.NewRecorder()
						srv.Handler().ServeHTTP(rec, req)

						staleCodeCh <- rec.Code

						return
					}

					pDel := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 1, 99, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
					delRaw, _ := json.Marshal(vaultGrantDeleteHTTPRequest{
						PermitID:           pDel,
						Action:             vaultActionConnect,
						ExpectedEpoch:      1,
						ExpectedGeneration: 1,
						ExpectedRevision:   99,
					})
					req := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/grants/"+grant.GrantID, bytes.NewReader(delRaw))
					req.Header.Set("Origin", srv.cfg.ResourceURL)
					req.Header.Set(vaultCSRFHeader, csrf)
					req.AddCookie(cookie)
					rec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(rec, req)

					staleCodeCh <- rec.Code
				}()

				<-staleEntered

				// Release the already-admitted live read WHILE the stale request is holding its provisional pause!
				close(releaseRead)

				if code := <-execCodeCh; code != http.StatusOK {
					close(releaseStale)
					t.Fatalf("already-admitted live read returned %d during stale %s provisional pause, want 200", code, staleKind)
				}

				close(releaseStale)

				if code := <-staleCodeCh; code != http.StatusConflict {
					t.Fatalf("stale %s returned %d, want 409", staleKind, code)
				}

				if gmailCalls.Load() < 1 {
					t.Fatalf("live read tool calls = %d during stale %s, want >= 1", gmailCalls.Load(), staleKind)
				}
			})
		}
	})

	t.Run("stale_409_reset_and_delete_allow_admitted_live_callbacks_to_succeed", func(t *testing.T) {
		t.Parallel()

		for _, staleKind := range []string{"reset", "delete"} {
			t.Run(staleKind, func(t *testing.T) {
				t.Parallel()

				sub := "user-stale-cb-" + staleKind
				srv, store, planeA, cookie, csrf, credID, edPriv, _, vaultID, _ := setupFixture(t, sub)
				syncedFlags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
				roTrue := true
				pStart := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 1, 1, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
				sRaw, _ := json.Marshal(vaultGrantStartHTTPRequest{
					PermitID:         pStart,
					Provider:         "google",
					Services:         []string{"gmail"},
					Readonly:         &roTrue,
					ExpectedEpoch:    1,
					ExpectedRevision: 1,
				})
				sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(sRaw))
				sReq.Header.Set("Origin", srv.cfg.ResourceURL)
				sReq.Header.Set(vaultCSRFHeader, csrf)
				sReq.AddCookie(cookie)
				sRec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(sRec, sReq)

				if sRec.Code != http.StatusOK {
					t.Fatalf("start pending grant = %d, body = %s", sRec.Code, sRec.Body.String())
				}

				var stResp vaultGrantStartHTTPResponse
				_ = json.Unmarshal(sRec.Body.Bytes(), &stResp)

				cbEntered := make(chan struct{})
				releaseCB := make(chan struct{})
				staleEntered := make(chan struct{})
				releaseStale := make(chan struct{})

				srv.vaultGrants.mu.Lock()
				srv.vaultGrants.testHookBeforeCallbackCommit = func(_ context.Context) {
					close(cbEntered)
					<-releaseCB
				}
				srv.vaultGrants.testHookAfterProvisionalPause = func(_ context.Context) {
					close(staleEntered)
					<-releaseStale
				}
				srv.vaultGrants.mu.Unlock()

				cbCodeCh := make(chan int, 1)

				go func() {
					cbRec, _ := runConnectionConsentFlow(ctx, t, srv, ProviderGoogle, stResp.AuthorizeURL, "code-stale-cb-"+staleKind)
					cbCodeCh <- cbRec.Code
				}()

				<-cbEntered

				staleCodeCh := make(chan int, 1)

				go func() {
					if staleKind == "reset" {
						_, xPub2, _ := grantseal.GenerateKeyPair()
						pReset := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionReset, 1, 99, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
						resetRaw, _ := json.Marshal(vaultResetHTTPRequest{
							PermitID:           pReset,
							Action:             vaultActionReset,
							ConfirmDestructive: true,
							VaultID:            encodeCanonicalBase64URL(vaultID),
							ExpectedEpoch:      1,
							ExpectedRevision:   99,
							RecipientPK:        encodeCanonicalBase64URL(xPub2.Bytes()),
							SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x81}, vaultSaltLen)),
							WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x82}, vaultWrappedKeyLen)),
							PasskeySlot: vaultCreateSlotInput{
								SlotID:     credID,
								PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x83}, vaultPRFInputLen)),
								Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x84}, vaultSaltLen)),
								WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x85}, vaultWrappedKeyLen)),
							},
							RecoverySlot: vaultCreateSlotInput{
								SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x86}, vaultIDLen)),
								Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x87}, vaultSaltLen)),
								WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x88}, vaultWrappedKeyLen)),
							},
						})
						req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(resetRaw))
						req.Header.Set("Origin", srv.cfg.ResourceURL)
						req.Header.Set(vaultCSRFHeader, csrf)
						req.AddCookie(cookie)
						rec := httptest.NewRecorder()
						srv.Handler().ServeHTTP(rec, req)

						staleCodeCh <- rec.Code

						return
					}

					// Stale pending delete with mismatched expected_epoch=99 (or non-zero expected_revision=99).
					pDel := issueTestVaultPermit(ctx, t, srv, srv.cfg.ResourceURL, cookie, csrf, vaultActionConnect, 99, 0, nil, credID, edPriv, vaultCOSEAlgEdDSA, syncedFlags, 0)
					delRaw, _ := json.Marshal(vaultGrantDeleteHTTPRequest{
						PermitID:           pDel,
						Action:             vaultActionConnect,
						ExpectedEpoch:      99,
						ExpectedGeneration: 0,
						ExpectedRevision:   0,
					})
					req := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/grants/"+stResp.GrantID, bytes.NewReader(delRaw))
					req.Header.Set("Origin", srv.cfg.ResourceURL)
					req.Header.Set(vaultCSRFHeader, csrf)
					req.AddCookie(cookie)
					rec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(rec, req)

					staleCodeCh <- rec.Code
				}()

				<-staleEntered

				// Release the already-admitted live callback WHILE the stale request is holding its provisional pause!
				close(releaseCB)

				if code := <-cbCodeCh; code != http.StatusOK {
					close(releaseStale)
					t.Fatalf("already-admitted live callback returned %d during stale %s provisional pause, want 200", code, staleKind)
				}

				close(releaseStale)

				if code := <-staleCodeCh; code != http.StatusConflict {
					t.Fatalf("stale %s returned %d, want 409", staleKind, code)
				}

				heads, err := store.ListGrantsByOwner(ctx, TenantKey{Issuer: planeA.issuer, Subject: sub})
				if err != nil {
					t.Fatal(err)
				}

				if len(heads) != 1 || heads[0].State != GrantStatePending {
					t.Fatalf("expected 1 committed pending grant head after live callback during stale %s, got %+v", staleKind, heads)
				}
			})
		}
	})
}

var (
	errInjectedLeaseAuditBind  = errors.New("injected audit bind failure")
	errInjectedLeaseAuditWrite = errors.New("injected audit write failure")
)

type faultInjectingLeaseStore struct {
	inner            LeaseStore
	failBindAndEvent atomic.Bool
	failRecordEvent  atomic.Bool

	mu              sync.Mutex
	blockRecordCh   chan struct{}
	enteredRecordCh chan struct{}
	ignoreBlockCtx  bool
	onBindAndEvent  func(ev LeaseEventInput)
	onRecordEvent   func(ev LeaseEventInput)
}

func (f *faultInjectingLeaseStore) setBlockGate(blockCh, enteredCh chan struct{}) {
	f.mu.Lock()
	f.blockRecordCh = blockCh
	f.enteredRecordCh = enteredCh
	f.ignoreBlockCtx = false
	f.mu.Unlock()
}

func (f *faultInjectingLeaseStore) setUncooperativeBlockGate(blockCh, enteredCh chan struct{}) {
	f.mu.Lock()
	f.blockRecordCh = blockCh
	f.enteredRecordCh = enteredCh
	f.ignoreBlockCtx = true
	f.mu.Unlock()
}

func (f *faultInjectingLeaseStore) setHooks(onBind, onRecord func(ev LeaseEventInput)) {
	f.mu.Lock()
	f.onBindAndEvent = onBind
	f.onRecordEvent = onRecord
	f.mu.Unlock()
}

func (f *faultInjectingLeaseStore) BindLeaseFamily(ctx context.Context, familyID string, boundAt time.Time) error {
	if err := f.inner.BindLeaseFamily(ctx, familyID, boundAt); err != nil {
		return fmt.Errorf("fault store bind lease family: %w", err)
	}

	return nil
}

func (f *faultInjectingLeaseStore) IsLeaseFamilyBound(ctx context.Context, familyID string) (bool, error) {
	bound, err := f.inner.IsLeaseFamilyBound(ctx, familyID)
	if err != nil {
		return false, fmt.Errorf("fault store is lease family bound: %w", err)
	}

	return bound, nil
}

func (f *faultInjectingLeaseStore) BindLeaseFamilyAndRecordEvent(ctx context.Context, familyID string, boundAt time.Time, ev LeaseEventInput) error {
	if f.failBindAndEvent.Load() {
		return errInjectedLeaseAuditBind
	}

	if err := f.inner.BindLeaseFamilyAndRecordEvent(ctx, familyID, boundAt, ev); err != nil {
		return fmt.Errorf("fault store bind and record lease event: %w", err)
	}

	f.mu.Lock()
	hook := f.onBindAndEvent
	f.mu.Unlock()

	if hook != nil {
		hook(ev)
	}

	return nil
}

func (f *faultInjectingLeaseStore) RecordLeaseEvent(ctx context.Context, ev LeaseEventInput) error {
	f.mu.Lock()
	blockCh := f.blockRecordCh
	enteredCh := f.enteredRecordCh
	ignoreCtx := f.ignoreBlockCtx
	hook := f.onRecordEvent
	f.mu.Unlock()

	if blockCh != nil {
		if enteredCh != nil {
			select {
			case enteredCh <- struct{}{}:
			default:
			}
		}

		if ignoreCtx {
			<-blockCh
		} else {
			select {
			case <-blockCh:
			case <-ctx.Done():
				return fmt.Errorf("fault store record lease event canceled: %w", ctx.Err())
			}
		}
	}

	if f.failRecordEvent.Load() {
		return errInjectedLeaseAuditWrite
	}

	if err := f.inner.RecordLeaseEvent(ctx, ev); err != nil {
		return fmt.Errorf("fault store record lease event: %w", err)
	}

	if hook != nil {
		hook(ev)
	}

	return nil
}

func waitForLeaseEventKind(ctx context.Context, t *testing.T, store LeaseStore, want LeaseEventKind) []LeaseEventRecord {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)

	for {
		evs, err := store.ListLeaseEvents(ctx, 0)
		if err == nil {
			for _, ev := range evs {
				if ev.Event == want {
					return evs
				}
			}
		}

		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for lease audit event %q (last=%+v)", want, evs)
		}

		time.Sleep(5 * time.Millisecond)
	}
}

func (f *faultInjectingLeaseStore) ListLeaseEvents(ctx context.Context, limit int) ([]LeaseEventRecord, error) {
	evs, err := f.inner.ListLeaseEvents(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("fault store list lease events: %w", err)
	}

	return evs, nil
}

func (f *faultInjectingLeaseStore) MarkActiveLeasesInterruptedOnBoot(ctx context.Context, now time.Time) (int64, error) {
	n, err := f.inner.MarkActiveLeasesInterruptedOnBoot(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("fault store mark interrupted: %w", err)
	}

	return n, nil
}

func (f *faultInjectingLeaseStore) PurgeExpiredLeaseEvents(ctx context.Context, cutoffUnix int64) (int64, error) {
	n, err := f.inner.PurgeExpiredLeaseEvents(ctx, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("fault store purge expired: %w", err)
	}

	return n, nil
}

// TestSecurityMutation_28_DelegatedLeasesIsolationAndRevocation is Blue-Team Case 28
// covering RFC v3 Phase 2B-7 Tier 2 RAM-only delegated leases across BOTH SQLite and
// Memory backends: feature gate, full pairing/unlock/approve flow, seamless Tier 2
// broker reads across broker refresh rotation, strict policy & lease-family isolation
// with zero shared fallback, concurrent call-cap races under -race, exact <=1h and
// provider access-token cutoffs, immediate revocation across every invalidation trigger
// (including mid-exchange barrier revocation), required-vs-best-effort audit semantics,
// cold restart boot interruption with zero RAM restoration, and offline SQLite+WAL capture audit.
func TestSecurityMutation_28_DelegatedLeasesIsolationAndRevocation(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"sqlite", "memory"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()

			t.Run("1_feature_gate_off", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, false)
				brokerJWT, _, _ := h.issueBrokerFamily(ctx, "cli-gate-off", []string{scopeRead}, time.Hour)

				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(`{}`))
				req.Header.Set("Authorization", "Bearer "+brokerJWT)

				rec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(rec, req)

				if rec.Code != http.StatusNotFound {
					t.Fatalf("POST /leases/v1/proposals while disabled = %d, want 404", rec.Code)
				}

				sessID := h.mcpInit(ctx, brokerJWT)
				listReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
				listReq.Header.Set("Authorization", "Bearer "+brokerJWT)
				listReq.Header.Set(headerMCPSessionID, sessID)

				listRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(listRec, listReq)

				if strings.Contains(listRec.Body.String(), toolNameWorkitLeaseRequest) {
					t.Fatalf("workit_lease_request must be hidden when EnableDelegatedLeases=false")
				}
			})

			t.Run("2_lifecycle_rotation_and_session_isolation", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)
				h.googleMu.Lock()
				h.googleRotateRefresh = true
				h.googleMu.Unlock()

				brokerJWT1, brokerRT1, famID := h.issueBrokerFamily(ctx, "cli-tier2", []string{scopeRead}, 24*time.Hour)
				sessID := h.mcpInit(ctx, brokerJWT1)

				// Request proposal via metadata-only MCP tool workit_lease_request.
				code, propCallResp := h.mcpCall(ctx, brokerJWT1, sessID, toolNameWorkitLeaseRequest, map[string]any{
					"provider":    "google",
					"account":     "lease-alice@example.test",
					"allowed_ops": []string{toolGmailSearch, "gmail.users.messages.list"},
					"resource_constraints": map[string]string{
						"label":     "INBOX",
						"max_limit": "5",
					},
					"duration_s": 1800,
					"max_calls":  3,
				})
				if code != http.StatusOK || propCallResp.Error != nil {
					t.Fatalf("workit_lease_request failed: code=%d err=%+v", code, propCallResp.Error)
				}

				resBytes, _ := json.Marshal(propCallResp.Result)
				var toolRes mcpToolResult
				_ = json.Unmarshal(resBytes, &toolRes)

				var propOut leaseProposalCreateHTTPResponse
				if err := json.Unmarshal([]byte(toolRes.Content[0].Text), &propOut); err != nil {
					t.Fatalf("decode workit_lease_request output: %v", err)
				}

				if propOut.PairingRef == "" || propOut.ClientID != "cli-tier2" || !strings.HasSuffix(propOut.UnlockURL, "/unlock") {
					t.Fatalf("unexpected workit_lease_request output: %+v", propOut)
				}

				// Human approves at /unlock (triggers Tier 1B rotation too!).
				summary, appCode, appBody := h.approveProposalEndToEnd(ctx, propOut.PairingRef, 1, 1)
				if appCode != http.StatusCreated || !summary.Rotated || summary.Generation != 2 {
					t.Fatalf("approveProposalEndToEnd = %d (%s), summary=%+v", appCode, appBody, summary)
				}

				// Seamless Tier 2 broker read with NO custom header succeeds (call 1 of 3).
				httpCode, readResp1 := h.mcpCall(ctx, brokerJWT1, sessID, toolGmailSearch, map[string]any{
					"query":       "label:INBOX subject:hello",
					"max_results": 3,
				})
				if httpCode != http.StatusOK || readResp1.Error != nil {
					t.Fatalf("Tier 2 seamless gmail_search failed: code=%d err=%+v", httpCode, readResp1.Error)
				}

				// Rotate broker refresh token on the SAME sid; new broker JWT seamlessly finds active lease (call 2 of 3).
				brokerJWT2, brokerRT2, rotCode := h.rotateBrokerToken(ctx, "cli-tier2", brokerRT1)
				if rotCode != http.StatusOK || brokerJWT2 == "" || brokerRT2 == "" {
					t.Fatalf("rotateBrokerToken = %d", rotCode)
				}

				httpCode2, readResp2 := h.mcpCall(ctx, brokerJWT2, sessID, toolNameWorkitRead, map[string]any{
					"calls": []map[string]any{
						{
							"id": "c1",
							"op": "gmail.users.messages.list",
							"args": map[string]any{
								"labelIds":   []string{"INBOX"},
								"maxResults": 4,
							},
						},
					},
				})
				if httpCode2 != http.StatusOK || readResp2.Error != nil {
					t.Fatalf("Tier 2 workit_read after broker rotation failed: code=%d err=%+v", httpCode2, readResp2.Error)
				}

				// Transport session ID alone confers NOTHING to another broker family on the same tenant!
				otherBrokerJWT, _, _ := h.issueBrokerFamily(ctx, "cli-other", []string{scopeRead}, time.Hour)

				otherCode, otherResp := h.mcpCall(ctx, otherBrokerJWT, sessID, toolGmailSearch, map[string]any{
					"account":     "lease-alice@example.test",
					"query":       "label:INBOX",
					"max_results": 2,
				})
				if otherCode == http.StatusOK && otherResp.Error == nil {
					var tr mcpToolResult
					raw, _ := json.Marshal(otherResp.Result)
					_ = json.Unmarshal(raw, &tr)

					if !tr.IsError {
						t.Fatalf("unrelated broker family reused active lease via Mcp-Session-Id alone!")
					}
				}

				// Call 3 of 3 exhausts lease; call 4 on LIVE family returns unlock_required (NOT 401)!
				_, readResp3 := h.mcpCall(ctx, brokerJWT2, sessID, toolGmailSearch, map[string]any{
					"query":       "label:INBOX third",
					"max_results": 2,
				})
				if readResp3.Error != nil {
					t.Fatalf("call 3 of 3 failed: %+v", readResp3.Error)
				}

				httpCode4, readResp4 := h.mcpCall(ctx, brokerJWT2, sessID, toolGmailSearch, map[string]any{
					"query":       "label:INBOX fourth",
					"max_results": 2,
				})
				if httpCode4 != http.StatusOK || readResp4.Error == nil || !strings.Contains(readResp4.Error.Message, "unlock_required") {
					t.Fatalf("call 4 after exhaustion = (%d, %+v), want unlock_required", httpCode4, readResp4.Error)
				}

				// Kill broker family via DELETE /oauth/sessions -> dead family MUST return standard 401!
				directJWT := h.issueDirectToken(h.sub, []string{scopeRead, scopeWrite})
				delSessReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/oauth/sessions", nil)
				delSessReq.Header.Set("Authorization", "Bearer "+directJWT)

				delSessRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(delSessRec, delSessReq)

				if delSessRec.Code != http.StatusNoContent {
					t.Fatalf("DELETE /oauth/sessions = %d, want 204", delSessRec.Code)
				}

				deadCode, _ := h.mcpCall(ctx, brokerJWT2, sessID, toolGmailSearch, map[string]any{
					"query":       "label:INBOX dead",
					"max_results": 2,
				})
				if deadCode != http.StatusUnauthorized {
					t.Fatalf("dead broker family returned %d, want 401", deadCode)
				}

				_ = famID
			})

			t.Run("3_policy_and_approved_family_isolation_no_shared_fallback", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				// Also link a standing SHARED Google account on the SAME tenant to prove:
				// (a) lease-bound family NEVER falls back to standing shared credentials,
				// (b) unrelated non-bound broker family continues reading standing shared unaffected!
				if err := h.store.Put(ctx, StoredCredential{
					Tenant:       h.tenant,
					Provider:     ProviderGoogle,
					Account:      "shared-alice@example.test",
					Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
					RefreshToken: "shared-rt-positive",
					UpdatedAt:    h.currentTime(),
				}); err != nil {
					t.Fatalf("store shared cred: %v", err)
				}

				boundJWT, _, _ := h.issueBrokerFamily(ctx, "cli-bound", []string{scopeRead, scopeWrite}, 24*time.Hour)
				unboundJWT, _, _ := h.issueBrokerFamily(ctx, "cli-unbound", []string{scopeRead}, 24*time.Hour)

				// Propose & approve lease restricted to gmail_search with label=INBOX, query=label:INBOX, max_limit=3.
				pReqBody := `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"resource_constraints":{"label":"INBOX","query":"label:INBOX","max_limit":"3"},"duration_s":1800,"max_calls":10}`
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(pReqBody))
				pReq.Header.Set("Authorization", "Bearer "+boundJWT)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				if pRec.Code != http.StatusCreated {
					t.Fatalf("proposal = %d (%s)", pRec.Code, pRec.Body.String())
				}

				var propResp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &propResp)

				summary, appCode, appBody := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1)
				if appCode != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", appCode, appBody)
				}

				boundSess := h.mcpInit(ctx, boundJWT)

				// tools/list on bound family MUST hide writes, doctor, artifacts, and unapproved tools!
				listReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
				listReq.Header.Set("Authorization", "Bearer "+boundJWT)
				listReq.Header.Set(headerMCPSessionID, boundSess)

				listRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(listRec, listReq)

				for _, forbidden := range []string{"workit_apply", "gmail_send", "workit_connection_status", "workit_artifact_fetch", "drive_list"} {
					if strings.Contains(listRec.Body.String(), forbidden) {
						t.Fatalf("tools/list on lease-bound family leaked %q", forbidden)
					}
				}

				readsBefore := h.googleReadCount.Load()

				deniedCalls := []struct {
					name string
					tool string
					args any
				}{
					{"unapproved_op", toolDriveList, map[string]any{"account": "lease-alice@example.test"}},
					{"wrong_account_shared_fallback", toolGmailSearch, map[string]any{"account": "shared-alice@example.test", "query": "label:INBOX", "max_results": 2}},
					{"mismatched_query", toolGmailSearch, map[string]any{"query": "label:SENT", "max_results": 2}},
					{"exceeds_max_limit", toolGmailSearch, map[string]any{"query": "label:INBOX", "max_results": 5}},
					{"generic_url", toolGmailSearch, map[string]any{"query": "https://evil.example/a", "max_results": 2}},
					{"write_gmail_send", "gmail_send", map[string]any{"to": "a@example.test", "subject": "hi", "body": "no"}},
					{"write_workit_apply", toolNameWorkitApply, map[string]any{"op": "gmail.users.messages.send", "dry_run": true}},
					{"doctor_status", "workit_connection_status", map[string]any{"check": true}},
					{"artifact_fetch", "workit_artifact_fetch", map[string]any{"source": "drive", "file_id": "f1"}},
					{"docx_inspect", "workit_docx_inspect", map[string]any{"artifact_id": "a1"}},
				}

				for _, dc := range deniedCalls {
					_, resp := h.mcpCall(ctx, boundJWT, boundSess, dc.tool, dc.args)
					if resp.Error == nil || resp.Error.Code != -32003 {
						t.Fatalf("denied case %s got %+v, want -32003 policy denied", dc.name, resp)
					}
				}

				// Management and token export HTTP routes MUST be rejected for lease-bound family!
				for _, mc := range []struct {
					method string
					path   string
				}{
					{http.MethodGet, "/connections"},
					{http.MethodPost, "/connections/google/start"},
					{http.MethodPost, "/connections/google/token"},
				} {
					mReq := httptest.NewRequestWithContext(ctx, mc.method, mc.path, strings.NewReader(`{}`))
					mReq.Header.Set("Authorization", "Bearer "+boundJWT)

					mRec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(mRec, mReq)

					if mRec.Code != http.StatusForbidden {
						t.Fatalf("lease-bound %s %s = %d, want 403", mc.method, mc.path, mRec.Code)
					}
				}

				if h.googleReadCount.Load() != readsBefore {
					t.Fatalf("denied calls triggered %d upstream provider reads, want 0", h.googleReadCount.Load()-readsBefore)
				}

				// Revoke lease -> bound family MUST get unlock_required even for shared-alice@example.test (ZERO shared fallback!).
				directJWT := h.issueDirectToken(h.sub, []string{scopeRead, scopeWrite})
				delReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/leases/v1/"+summary.LeaseID, nil)
				delReq.Header.Set("Authorization", "Bearer "+directJWT)

				delRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(delRec, delReq)

				if delRec.Code != http.StatusNoContent {
					t.Fatalf("DELETE lease = %d", delRec.Code)
				}

				_, postRevoke := h.mcpCall(ctx, boundJWT, boundSess, toolGmailSearch, map[string]any{
					"account":     "shared-alice@example.test",
					"query":       "label:INBOX",
					"max_results": 2,
				})
				if postRevoke.Error == nil || !strings.Contains(postRevoke.Error.Message, "unlock_required") {
					t.Fatalf("revoked bound family targeting shared account = %+v, want unlock_required", postRevoke)
				}

				// Meanwhile, unrelated non-bound broker family reads its standing shared account unaffected!
				unboundSess := h.mcpInit(ctx, unboundJWT)

				_, sharedResp := h.mcpCall(ctx, unboundJWT, unboundSess, toolGmailSearch, map[string]any{
					"account":          "shared-alice@example.test",
					"query":            "in:inbox",
					"max_results":      2,
					"include_metadata": false,
				})
				if sharedResp.Error != nil {
					t.Fatalf("unrelated non-bound family failed to read shared account: %+v", sharedResp.Error)
				}

				if h.googleReadCount.Load() != readsBefore+1 {
					t.Fatalf("expected exactly 1 upstream read from unbound family, got %d", h.googleReadCount.Load()-readsBefore)
				}
			})

			t.Run("4_concurrent_call_cap_race", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)
				h.googleMu.Lock()
				h.googleReadDelay = 10 * time.Millisecond
				h.googleMu.Unlock()

				brokerJWT, _, _ := h.issueBrokerFamily(ctx, "cli-race", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":1800,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+brokerJWT)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var propResp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &propResp)

				_, appCode, appBody := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1)
				if appCode != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", appCode, appBody)
				}

				sessID := h.mcpInit(ctx, brokerJWT)
				startGate := make(chan struct{})

				var (
					wg       sync.WaitGroup
					okCount  atomic.Int64
					rejCount atomic.Int64
				)

				const workers = 20
				for range workers {
					wg.Add(1)

					go func() {
						defer wg.Done()

						<-startGate

						_, resp := h.mcpCall(ctx, brokerJWT, sessID, toolGmailSearch, map[string]any{
							"query":            "race",
							"include_metadata": false,
						})
						if resp.Error == nil {
							var tr mcpToolResult
							raw, _ := json.Marshal(resp.Result)
							_ = json.Unmarshal(raw, &tr)

							if !tr.IsError {
								okCount.Add(1)
								return
							}
						}

						rejCount.Add(1)
					}()
				}

				close(startGate)
				wg.Wait()

				if okCount.Load() != 5 || rejCount.Load() != 15 || h.googleReadCount.Load() != 5 {
					t.Fatalf("concurrent cap race: ok=%d rej=%d upstream=%d, want 5/15/5", okCount.Load(), rejCount.Load(), h.googleReadCount.Load())
				}
			})

			t.Run("5_exact_cutoffs_and_zero_extension", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				// Provider access token expires in 120s -> cutoff MUST be now + (120s - 30s) = now + 90s!
				h.googleMu.Lock()
				h.googleAccessExpSec = 120
				h.googleMu.Unlock()

				brokerJWT, brokerRT, _ := h.issueBrokerFamily(ctx, "cli-cutoff", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":3600,"max_calls":10}`))
				pReq.Header.Set("Authorization", "Bearer "+brokerJWT)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var propResp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &propResp)

				baseNow := h.currentTime()

				summary, appCode, appBody := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1)
				if appCode != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", appCode, appBody)
				}

				wantExp := baseNow.Add(90 * time.Second)
				if !summary.ExpiresAt.Equal(wantExp) {
					t.Fatalf("lease expires_at = %v, want %v (access_exp - 30s)", summary.ExpiresAt, wantExp)
				}

				// Activity + broker refresh rotation MUST NOT extend lease expiry!
				sessID := h.mcpInit(ctx, brokerJWT)
				h.advanceTime(45 * time.Second)

				_, r1 := h.mcpCall(ctx, brokerJWT, sessID, toolGmailSearch, map[string]any{"query": "mid"})
				if r1.Error != nil {
					t.Fatalf("mid-lifetime read failed: %+v", r1.Error)
				}

				brokerJWT2, _, rotCode := h.rotateBrokerToken(ctx, "cli-cutoff", brokerRT)
				if rotCode != http.StatusOK {
					t.Fatalf("rotateBrokerToken = %d", rotCode)
				}

				// Advance past exact cutoff (46s more -> total 91s > 90s). Lease MUST NOT have been extended!
				h.advanceTime(46 * time.Second)

				_, r2 := h.mcpCall(ctx, brokerJWT2, sessID, toolGmailSearch, map[string]any{"query": "after-cutoff"})
				if r2.Error == nil || !strings.Contains(r2.Error.Message, "unlock_required") {
					t.Fatalf("post-cutoff read = %+v, want unlock_required (zero extension)", r2)
				}

				// Also verify family_exp shorter than 1h clamps expiry accurately.
				h.googleMu.Lock()
				h.googleAccessExpSec = 3600
				h.googleMu.Unlock()

				shortFamJWT, _, _ := h.issueBrokerFamily(ctx, "cli-short-fam", []string{scopeRead}, 180*time.Second)
				pReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":3600,"max_calls":10}`))
				pReq2.Header.Set("Authorization", "Bearer "+shortFamJWT)

				pRec2 := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec2, pReq2)

				var propResp2 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec2.Body.Bytes(), &propResp2)

				now2 := h.currentTime()

				sum2, appCode2, appBody2 := h.approveProposalEndToEnd(ctx, propResp2.PairingRef, 1, 1)
				if appCode2 != http.StatusCreated {
					t.Fatalf("approve short family = %d (%s)", appCode2, appBody2)
				}

				if !sum2.ExpiresAt.Equal(now2.Add(180 * time.Second)) {
					t.Fatalf("short family lease expires_at = %v, want %v", sum2.ExpiresAt, now2.Add(180*time.Second))
				}
			})

			t.Run("6_immediate_revocation_all_triggers", func(t *testing.T) {
				t.Parallel()

				createActiveLease := func(h *leaseTestHarness, clientID string, epoch, revision int64) (string, string, string, leaseSummary) {
					jwt, rt, _ := h.issueBrokerFamily(ctx, clientID, []string{scopeRead}, 24*time.Hour)
					pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
						strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":1800,"max_calls":10}`))
					pReq.Header.Set("Authorization", "Bearer "+jwt)

					pRec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(pRec, pReq)

					if pRec.Code != http.StatusCreated {
						t.Fatalf("proposal(%s) = %d (%s)", clientID, pRec.Code, pRec.Body.String())
					}

					var propResp leaseProposalCreateHTTPResponse
					_ = json.Unmarshal(pRec.Body.Bytes(), &propResp)

					sum, code, body := h.approveProposalEndToEnd(ctx, propResp.PairingRef, epoch, revision)
					if code != http.StatusCreated {
						t.Fatalf("approve(%s) = %d (%s)", clientID, code, body)
					}

					sessID := h.mcpInit(ctx, jwt)

					return jwt, rt, sessID, sum
				}

				// 6a. Broker refresh reuse revokes family & immediately evicts RAM lease.
				hReuse := newLeaseTestHarness(ctx, t, backend, true)
				hReuse.enrollVaultAndGoogleGrant(ctx)
				jwtA, rtA1, sessA, _ := createActiveLease(hReuse, "cli-reuse", 1, 1)

				jwtA2, _, rotCode := hReuse.rotateBrokerToken(ctx, "cli-reuse", rtA1)
				if rotCode != http.StatusOK {
					t.Fatalf("first rotation failed: %d", rotCode)
				}
				// Replay old refresh token rtA1 -> reuse detection!
				_, _, reuseCode := hReuse.rotateBrokerToken(ctx, "cli-reuse", rtA1)
				if reuseCode != http.StatusBadRequest {
					t.Fatalf("replayed refresh token returned %d, want 400", reuseCode)
				}

				if len(hReuse.srv.leases.ListOwnerLeases(hReuse.tenant)) != 0 {
					t.Fatalf("expected 0 active leases after broker refresh reuse")
				}

				httpCodeReuse, _ := hReuse.mcpCall(ctx, jwtA2, sessA, toolGmailSearch, map[string]any{"query": "after-reuse"})
				if httpCodeReuse != http.StatusUnauthorized {
					t.Fatalf("post-reuse broker call returned %d, want 401", httpCodeReuse)
				}

				_ = jwtA

				// 6b. Upstream 401 invalid provider token disables lease immediately & records invalid_token!
				h401 := newLeaseTestHarness(ctx, t, backend, true)
				h401.enrollVaultAndGoogleGrant(ctx)
				jwt401, _, sess401, _ := createActiveLease(h401, "cli-401", 1, 1)
				h401.googleMu.Lock()
				h401.googleReturn401 = true
				h401.googleMu.Unlock()

				_, _ = h401.mcpCall(ctx, jwt401, sess401, toolGmailSearch, map[string]any{"query": "trigger-401"})

				if len(h401.srv.leases.ListOwnerLeases(h401.tenant)) != 0 {
					t.Fatalf("expected lease evicted immediately after upstream 401")
				}

				// Subsequent call gets unlock_required even if upstream stops returning 401!
				h401.googleMu.Lock()
				h401.googleReturn401 = false
				h401.googleMu.Unlock()

				_, after401 := h401.mcpCall(ctx, jwt401, sess401, toolGmailSearch, map[string]any{"query": "after-401"})
				if after401.Error == nil || !strings.Contains(after401.Error.Message, "unlock_required") {
					t.Fatalf("post-401 call = %+v, want unlock_required", after401)
				}

				_ = waitForLeaseEventKind(ctx, t, h401.leaseStore, LeaseEventInvalidToken)

				// 6c. Vault slot removal evicts active lease immediately.
				hSlot := newLeaseTestHarness(ctx, t, backend, true)
				hSlot.enrollVaultAndGoogleGrant(ctx)

				// Add a second passkey slot so we can remove one.
				edPub2, edPriv2, _ := ed25519.GenerateKey(nil)
				rawCred2 := bytes.Repeat([]byte{0x4b}, 16)
				credID2 := hSlot.planeA.registerPasskeyWithDeviceType(hSlot.sub, rawCred2, encodeTestCOSEEd25519(edPub2), 0, true, "multiDevice", true)
				flags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
				pAdd := issueTestVaultPermit(ctx, t, hSlot.srv, hSlot.resourceURL, hSlot.cookie, hSlot.csrf, vaultActionAddSlot, 1, 1, nil, credID2, edPriv2, vaultCOSEAlgEdDSA, flags, 0)
				addBody, _ := json.Marshal(vaultSlotAddHTTPRequest{
					PermitID:         pAdd,
					VaultID:          encodeCanonicalBase64URL(hSlot.vaultID),
					ExpectedEpoch:    1,
					ExpectedRevision: 1,
					Slot: vaultSlotHTTP{
						Kind:       string(VaultSlotPasskey),
						SlotID:     credID2,
						Epoch:      1,
						PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x31}, 32)),
						Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x32}, 32)),
						WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x33}, 60)),
					},
				})
				addReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/slots/add", bytes.NewReader(addBody))
				addReq.Header.Set("Origin", hSlot.resourceURL)
				addReq.Header.Set(vaultCSRFHeader, hSlot.csrf)
				addReq.AddCookie(hSlot.cookie)

				addRec := httptest.NewRecorder()
				hSlot.srv.Handler().ServeHTTP(addRec, addReq)

				if addRec.Code != http.StatusOK {
					t.Fatalf("add slot = %d (%s)", addRec.Code, addRec.Body.String())
				}

				jwtSlot, _, sessSlot, _ := createActiveLease(hSlot, "cli-slot", 1, 2)
				pRem := issueTestVaultPermit(ctx, t, hSlot.srv, hSlot.resourceURL, hSlot.cookie, hSlot.csrf, vaultActionRemoveSlot, 1, 2, nil, hSlot.credID, hSlot.edPriv, vaultCOSEAlgEdDSA, flags, 0)
				remBody, _ := json.Marshal(vaultSlotDeleteHTTPRequest{
					PermitID:         pRem,
					VaultID:          encodeCanonicalBase64URL(hSlot.vaultID),
					ExpectedEpoch:    1,
					ExpectedRevision: 2,
				})
				remReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/slots/"+credID2, bytes.NewReader(remBody))
				remReq.Header.Set("Origin", hSlot.resourceURL)
				remReq.Header.Set(vaultCSRFHeader, hSlot.csrf)
				remReq.AddCookie(hSlot.cookie)

				remRec := httptest.NewRecorder()
				hSlot.srv.Handler().ServeHTTP(remRec, remReq)

				if remRec.Code != http.StatusOK {
					t.Fatalf("remove slot = %d (%s)", remRec.Code, remRec.Body.String())
				}

				if len(hSlot.srv.leases.ListOwnerLeases(hSlot.tenant)) != 0 {
					t.Fatalf("expected active lease evicted on vault slot removal")
				}

				_, afterSlot := hSlot.mcpCall(ctx, jwtSlot, sessSlot, toolGmailSearch, map[string]any{"query": "after-slot"})
				if afterSlot.Error == nil || !strings.Contains(afterSlot.Error.Message, "unlock_required") {
					t.Fatalf("post-slot-removal call = %+v, want unlock_required", afterSlot)
				}

				// 6d. Vault epoch reset evicts active lease immediately.
				hReset := newLeaseTestHarness(ctx, t, backend, true)
				hReset.enrollVaultAndGoogleGrant(ctx)
				jwtReset, _, sessReset, _ := createActiveLease(hReset, "cli-reset", 1, 1)
				_, xPubNew, _ := grantseal.GenerateKeyPair()
				pReset := issueTestVaultPermit(ctx, t, hReset.srv, hReset.resourceURL, hReset.cookie, hReset.csrf, vaultActionReset, 1, 1, nil, hReset.credID, hReset.edPriv, vaultCOSEAlgEdDSA, flags, 0)
				resetBody, _ := json.Marshal(vaultResetHTTPRequest{
					PermitID:           pReset,
					Action:             vaultActionReset,
					ConfirmDestructive: true,
					VaultID:            encodeCanonicalBase64URL(hReset.vaultID),
					ExpectedEpoch:      1,
					ExpectedRevision:   1,
					RecipientPK:        encodeCanonicalBase64URL(xPubNew.Bytes()),
					SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x41}, 32)),
					WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x42}, 60)),
					PasskeySlot: vaultCreateSlotInput{
						SlotID:     hReset.credID,
						PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x43}, 32)),
						Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x44}, 32)),
						WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x45}, 60)),
					},
					RecoverySlot: vaultCreateSlotInput{
						SlotID:     encodeCanonicalBase64URL(bytes.Repeat([]byte{0x46}, 16)),
						Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x47}, 32)),
						WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x48}, 60)),
					},
				})
				rstReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(resetBody))
				rstReq.Header.Set("Origin", hReset.resourceURL)
				rstReq.Header.Set(vaultCSRFHeader, hReset.csrf)
				rstReq.AddCookie(hReset.cookie)

				rstRec := httptest.NewRecorder()
				hReset.srv.Handler().ServeHTTP(rstRec, rstReq)

				if rstRec.Code != http.StatusOK {
					t.Fatalf("vault reset = %d (%s)", rstRec.Code, rstRec.Body.String())
				}

				if len(hReset.srv.leases.ListOwnerLeases(hReset.tenant)) != 0 {
					t.Fatalf("expected active lease evicted on vault epoch reset")
				}

				_, afterReset := hReset.mcpCall(ctx, jwtReset, sessReset, toolGmailSearch, map[string]any{"query": "after-reset"})
				if afterReset.Error == nil || !strings.Contains(afterReset.Error.Message, "unlock_required") {
					t.Fatalf("post-reset call = %+v, want unlock_required", afterReset)
				}

				// 6e. Vault grant delete evicts active lease immediately.
				hGDel := newLeaseTestHarness(ctx, t, backend, true)
				hGDel.enrollVaultAndGoogleGrant(ctx)
				jwtGDel, _, sessGDel, sumGDel := createActiveLease(hGDel, "cli-gdel", 1, 1)

				rawGrantID, _ := decodeCanonicalBase64URL(hGDel.grantID, grantIDLen)

				curGrantHead, gErr := hGDel.srv.connections.grants.GetGrant(ctx, hGDel.tenant, rawGrantID)
				if gErr != nil {
					t.Fatalf("GetGrant for delete revision: %v", gErr)
				}

				pGDel := issueTestVaultPermit(ctx, t, hGDel.srv, hGDel.resourceURL, hGDel.cookie, hGDel.csrf, vaultActionConnect, 1, curGrantHead.Revision, nil, hGDel.credID, hGDel.edPriv, vaultCOSEAlgEdDSA, flags, 0)
				gDelBody, _ := json.Marshal(vaultGrantDeleteHTTPRequest{
					PermitID:           pGDel,
					Action:             vaultActionConnect,
					ExpectedEpoch:      1,
					ExpectedGeneration: sumGDel.Generation,
					ExpectedRevision:   curGrantHead.Revision,
				})
				gDelReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/grants/"+hGDel.grantID, bytes.NewReader(gDelBody))
				gDelReq.Header.Set("Origin", hGDel.resourceURL)
				gDelReq.Header.Set(vaultCSRFHeader, hGDel.csrf)
				gDelReq.AddCookie(hGDel.cookie)

				gDelRec := httptest.NewRecorder()
				hGDel.srv.Handler().ServeHTTP(gDelRec, gDelReq)

				if gDelRec.Code != http.StatusNoContent {
					t.Fatalf("grant delete = %d (%s)", gDelRec.Code, gDelRec.Body.String())
				}

				if len(hGDel.srv.leases.ListOwnerLeases(hGDel.tenant)) != 0 {
					t.Fatalf("expected active lease evicted on vault grant delete")
				}

				_, afterGDel := hGDel.mcpCall(ctx, jwtGDel, sessGDel, toolGmailSearch, map[string]any{"query": "after-gdel"})
				if afterGDel.Error == nil || !strings.Contains(afterGDel.Error.Message, "unlock_required") {
					t.Fatalf("post-grant-delete call = %+v, want unlock_required", afterGDel)
				}

				// 6f. Provider disconnect (DELETE /connections/google/{account}) evicts active lease immediately.
				hDisc := newLeaseTestHarness(ctx, t, backend, true)
				hDisc.enrollVaultAndGoogleGrant(ctx)
				jwtDisc, _, sessDisc, _ := createActiveLease(hDisc, "cli-disc", 1, 1)
				directDisc := hDisc.issueDirectToken(hDisc.sub, []string{scopeRead, scopeWrite})
				discReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/connections/google/lease-alice@example.test", nil)
				discReq.Header.Set("Authorization", "Bearer "+directDisc)

				discRec := httptest.NewRecorder()
				hDisc.srv.Handler().ServeHTTP(discRec, discReq)

				if discRec.Code != http.StatusNoContent {
					t.Fatalf("provider disconnect = %d (%s)", discRec.Code, discRec.Body.String())
				}

				if len(hDisc.srv.leases.ListOwnerLeases(hDisc.tenant)) != 0 {
					t.Fatalf("expected active lease evicted on provider disconnect")
				}

				_, afterDisc := hDisc.mcpCall(ctx, jwtDisc, sessDisc, toolGmailSearch, map[string]any{"query": "after-disc"})
				if afterDisc.Error == nil || !strings.Contains(afterDisc.Error.Message, "unlock_required") {
					t.Fatalf("post-disconnect call = %+v, want unlock_required", afterDisc)
				}

				// 6g. Revocation DURING in-flight refresh exchange (barrier-synchronized) MUST prevent publication!
				hBarrier := newLeaseTestHarness(ctx, t, backend, true)
				hBarrier.enrollVaultAndGoogleGrant(ctx)
				jwtBar, _, _ := hBarrier.issueBrokerFamily(ctx, "cli-barrier", []string{scopeRead}, 24*time.Hour)

				pReqBar := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":1800,"max_calls":10}`))
				pReqBar.Header.Set("Authorization", "Bearer "+jwtBar)

				pRecBar := httptest.NewRecorder()
				hBarrier.srv.Handler().ServeHTTP(pRecBar, pReqBar)

				var propBar leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRecBar.Body.Bytes(), &propBar)

				enteredExch := make(chan struct{})
				releaseExch := make(chan struct{})

				hBarrier.srv.leases.mu.Lock()
				hBarrier.srv.leases.testHookAfterExch = func(_ context.Context) {
					close(enteredExch)
					<-releaseExch
				}
				hBarrier.srv.leases.mu.Unlock()

				approveDone := make(chan int, 1)

				go func() {
					_, code, _ := hBarrier.approveProposalEndToEnd(ctx, propBar.PairingRef, 1, 1)
					approveDone <- code
				}()

				<-enteredExch

				// Trigger DELETE /oauth/sessions WHILE approve is paused right after provider refresh exchange!
				directBar := hBarrier.issueDirectToken(hBarrier.sub, []string{scopeRead, scopeWrite})
				revBarReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/oauth/sessions", nil)
				revBarReq.Header.Set("Authorization", "Bearer "+directBar)

				revBarRec := httptest.NewRecorder()
				hBarrier.srv.Handler().ServeHTTP(revBarRec, revBarReq)

				if revBarRec.Code != http.StatusNoContent {
					close(releaseExch)
					t.Fatalf("DELETE /oauth/sessions during exchange = %d", revBarRec.Code)
				}

				close(releaseExch)

				if appCode := <-approveDone; appCode == http.StatusCreated {
					t.Fatalf("lease approve published despite mid-exchange revocation!")
				}

				if len(hBarrier.srv.leases.ListOwnerLeases(hBarrier.tenant)) != 0 {
					t.Fatalf("lease leaked into RAM after mid-exchange revocation")
				}
			})

			t.Run("7_audit_failure_semantics_zero_pii_and_ttl_purge", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				faultStore := &faultInjectingLeaseStore{inner: h.leaseStore}
				h.srv.leaseStore = faultStore
				h.srv.leases.mu.Lock()
				h.srv.leases.leaseStore = faultStore
				h.srv.leases.mu.Unlock()

				brokerJWT, _, famID := h.issueBrokerFamily(ctx, "cli-audit", []string{scopeRead}, 24*time.Hour)
				pReq1 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":1800,"max_calls":5}`))
				pReq1.Header.Set("Authorization", "Bearer "+brokerJWT)

				pRec1 := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec1, pReq1)

				var prop1 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec1.Body.Bytes(), &prop1)

				// 7a. Required audit failure on issuance MUST fail cleanly WITHOUT publishing any RAM lease!
				faultStore.failBindAndEvent.Store(true)

				_, failCode, _ := h.approveProposalEndToEnd(ctx, prop1.PairingRef, 1, 1)
				if failCode != http.StatusServiceUnavailable {
					t.Fatalf("approve with failing audit store = %d, want 503", failCode)
				}

				if len(h.srv.leases.ListOwnerLeases(h.tenant)) != 0 {
					t.Fatalf("lease published despite required audit failure!")
				}

				// 7b. Re-enable audit -> approve succeeds; then fail audit on dispatch -> dispatch fails with 0 provider calls!
				faultStore.failBindAndEvent.Store(false)

				pReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":1800,"max_calls":5}`))
				pReq2.Header.Set("Authorization", "Bearer "+brokerJWT)

				pRec2 := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec2, pReq2)

				var prop2 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec2.Body.Bytes(), &prop2)

				sum, okCode, okBody := h.approveProposalEndToEnd(ctx, prop2.PairingRef, 1, 1)
				if okCode != http.StatusCreated {
					t.Fatalf("approve after audit recovery = %d (%s)", okCode, okBody)
				}

				sessID := h.mcpInit(ctx, brokerJWT)

				faultStore.failRecordEvent.Store(true)

				readsBefore := h.googleReadCount.Load()

				_, failDisp := h.mcpCall(ctx, brokerJWT, sessID, toolGmailSearch, map[string]any{"query": "private-query-never-logged"})
				if failDisp.Error == nil || failDisp.Error.Code != -32000 {
					t.Fatalf("dispatch with failing required audit = %+v, want -32000", failDisp)
				}

				if h.googleReadCount.Load() != readsBefore {
					t.Fatalf("failed audit dispatch still hit upstream provider!")
				}

				// 7c. Blocking/failing audit store MUST NEVER delay or block DELETE /leases/v1/{id} revocation!
				// Finding 8: DELETE returns 204 IMMEDIATELY while the background audit writer is STILL blocked on the gate!
				blockCh := make(chan struct{})
				enteredCh := make(chan struct{}, 1)

				faultStore.failRecordEvent.Store(false)
				faultStore.setBlockGate(blockCh, enteredCh)

				directJWT := h.issueDirectToken(h.sub, []string{scopeRead, scopeWrite})
				start := time.Now()
				delReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/leases/v1/"+sum.LeaseID, nil)
				delReq.Header.Set("Authorization", "Bearer "+directJWT)

				delRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(delRec, delReq)

				elapsed := time.Since(start)

				if delRec.Code != http.StatusNoContent {
					close(blockCh)
					t.Fatalf("DELETE lease while audit blocked = %d, want 204", delRec.Code)
				}

				if elapsed > 50*time.Millisecond {
					close(blockCh)
					t.Fatalf("DELETE lease blocked on audit logging for %v (want immediate non-blocking return)", elapsed)
				}

				// Confirm the background audit worker IS currently blocked on blockCh AFTER DELETE already returned 204!
				select {
				case <-enteredCh:
				case <-time.After(time.Second):
					close(blockCh)
					t.Fatalf("background audit worker did not enter blocked RecordLeaseEvent")
				}

				// Unblock audit writer and verify the revoked event lands asynchronously.
				close(blockCh)
				faultStore.setBlockGate(nil, nil)
				_ = waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventRevoked)

				if len(h.srv.leases.ListOwnerLeases(h.tenant)) != 0 {
					t.Fatalf("lease still active after DELETE")
				}

				// 7d. Zero PII/tokens/accounts/raw sid in mcp_lease_events & 30-day TTL purge.
				events, err := h.leaseStore.ListLeaseEvents(ctx, 0)
				if err != nil || len(events) == 0 {
					t.Fatalf("ListLeaseEvents = (%d, %v)", len(events), err)
				}

				for _, ev := range events {
					for _, forbidden := range []string{
						"lease-alice@example.test",
						famID,
						sum.LeaseID,
						"cli-audit",
						h.googleAccessToken,
						h.googleRefreshToken,
						"private-query-never-logged",
					} {
						if leaseEventHasRawSubstring(ev, forbidden) {
							t.Fatalf("audit row leaked %q: %+v", forbidden, ev)
						}
					}
				}

				// Advance clock +31 days and trigger sweepExpiredGrants -> purges old audit rows!
				h.advanceTime(31 * 24 * time.Hour)
				h.srv.sweepExpiredGrants(h.srv.connections.grants) //nolint:contextcheck // Server sweep uses server-lifetime grantPurgeContext.

				remaining, err := h.leaseStore.ListLeaseEvents(ctx, 0)
				if err != nil || len(remaining) != 0 {
					t.Fatalf("expected 0 audit events after 31-day TTL purge, got %d (%v)", len(remaining), err)
				}
			})

			if backend == "sqlite" {
				t.Run("8_cold_restart_and_9_offline_capture_audit", func(t *testing.T) {
					t.Parallel()

					h := newLeaseTestHarness(ctx, t, "sqlite", true)
					h.enrollVaultAndGoogleGrant(ctx)

					// Also plant a standing shared account on same tenant to verify restarted bound family NEVER falls back!
					if err := h.store.Put(ctx, StoredCredential{
						Tenant:       h.tenant,
						Provider:     ProviderGoogle,
						Account:      "shared-restart@example.test",
						Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
						RefreshToken: "shared-rt-positive-control",
						UpdatedAt:    h.currentTime(),
					}); err != nil {
						t.Fatalf("store shared cred: %v", err)
					}

					h.googleMu.Lock()
					h.googleAccessToken = "goog-at-ram-only-never-on-disk"
					h.googleRefreshToken = "goog-rt-sealed-only-never-plain"
					h.googleMu.Unlock()

					brokerJWT, _, famID := h.issueBrokerFamily(ctx, "cli-cold", []string{scopeRead}, 24*time.Hour)
					pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
						strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":3600,"max_calls":10}`))
					pReq.Header.Set("Authorization", "Bearer "+brokerJWT)

					pRec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(pRec, pReq)

					var propResp leaseProposalCreateHTTPResponse
					_ = json.Unmarshal(pRec.Body.Bytes(), &propResp)

					sum, appCode, appBody := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1)
					if appCode != http.StatusCreated {
						t.Fatalf("approve before restart = %d (%s)", appCode, appBody)
					}

					sess1 := h.mcpInit(ctx, brokerJWT)

					_, r1 := h.mcpCall(ctx, brokerJWT, sess1, toolGmailSearch, map[string]any{"query": "pre-restart"})
					if r1.Error != nil {
						t.Fatalf("pre-restart read failed: %+v", r1.Error)
					}

					// 9. Offline SQLite + WAL + KEK capture audit BEFORE close (while active in RAM) and AFTER close!
					for _, phase := range []string{"live_disk", "after_close"} {
						if phase == "after_close" {
							_ = h.srv.Close()
							_ = h.sqliteStore.Close()
						}

						for _, suffix := range []string{"", "-wal"} {
							rawBytes, readErr := os.ReadFile(h.dbPath + suffix)
							if readErr != nil {
								continue
							}

							for _, tokenMarker := range []string{
								"goog-at-ram-only-never-on-disk",
								"goog-rt-sealed-only-never-plain",
								sum.LeaseID,
							} {
								if bytes.Contains(rawBytes, []byte(tokenMarker)) {
									t.Fatalf("offline capture (%s, %s) leaked %q on disk!", phase, suffix, tokenMarker)
								}
							}
						}
					}

					// 8. Cold restart: reopen SQLite DB and build fresh Server!
					st2, err := NewSQLiteTokenStore(ctx, h.dbPath, h.masterKey)
					if err != nil {
						t.Fatalf("reopen sqlite after restart: %v", err)
					}

					st2.nowFn = h.currentTime
					h.sqliteStore = st2
					h.store = st2
					h.leaseStore = st2

					t.Cleanup(func() { _ = st2.Close() })

					srv2 := h.buildServer(true)
					h.srv = srv2

					t.Cleanup(func() { _ = srv2.Close() })

					// Previously active lease audit row MUST be marked interrupted on boot!
					evs, err := st2.ListLeaseEvents(ctx, 0)
					if err != nil {
						t.Fatalf("ListLeaseEvents after restart: %v", err)
					}

					hasInterrupted := false

					for _, ev := range evs {
						if ev.Event == LeaseEventInterrupted && ev.Calls == 1 && ev.Reason == leaseReasonBootAbort {
							hasInterrupted = true
						}
					}

					if !hasInterrupted {
						t.Fatalf("expected interrupted boot audit row with calls=1, got %+v", evs)
					}

					// ZERO leases restored into RAM!
					if len(srv2.leases.ListOwnerLeases(h.tenant)) != 0 {
						t.Fatalf("cold restart restored leases into RAM!")
					}

					// mcp_lease_families STILL marks famID -> live broker family stays locked (unlock_required) with ZERO shared fallback!
					bound, err := st2.IsLeaseFamilyBound(ctx, famID)
					if err != nil || !bound {
						t.Fatalf("IsLeaseFamilyBound after restart = (%v, %v), want (true, nil)", bound, err)
					}

					sess2 := h.mcpInit(ctx, brokerJWT)

					_, postRestart := h.mcpCall(ctx, brokerJWT, sess2, toolGmailSearch, map[string]any{
						"account": "shared-restart@example.test",
						"query":   "after-restart",
					})
					if postRestart.Error == nil || !strings.Contains(postRestart.Error.Message, "unlock_required") {
						t.Fatalf("restarted bound family = %+v, want unlock_required without shared fallback", postRestart)
					}
				})
			}

			t.Run("9_r1_finding1_q_deadline_clamp_and_expiry_during_bind", func(t *testing.T) {
				t.Parallel()

				// 9a. Delayed approval (+5s advance after exchange on 120s proposal): expiresAt MUST clamp to signed Q.Deadline!
				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt1, _, _ := h.issueBrokerFamily(ctx, "cli-f1-delay", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":120,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt1)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				if pRec.Code != http.StatusCreated {
					t.Fatalf("proposal = %d (%s)", pRec.Code, pRec.Body.String())
				}

				var prop1 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop1)

				wantQDeadline := h.currentTime().Add(120 * time.Second)

				h.srv.leases.mu.Lock()
				h.srv.leases.testHookAfterExch = func(_ context.Context) {
					h.advanceTime(5 * time.Second)
				}
				h.srv.leases.mu.Unlock()

				sum1, code1, body1 := h.approveProposalEndToEnd(ctx, prop1.PairingRef, 1, 1)
				if code1 != http.StatusCreated {
					t.Fatalf("delayed approve = %d (%s)", code1, body1)
				}

				if !sum1.ExpiresAt.Equal(wantQDeadline) {
					t.Fatalf("delayed approve expires_at = %v, want clamped Q.Deadline %v (never +5s past Q)", sum1.ExpiresAt, wantQDeadline)
				}

				// 9b. Clock advances +121s DURING BindLeaseFamilyAndRecordEvent -> MUST reject (409), 0 RAM leases, terminal expired audit event!
				hBind := newLeaseTestHarness(ctx, t, backend, true)
				hBind.enrollVaultAndGoogleGrant(ctx)

				faultStore := &faultInjectingLeaseStore{inner: hBind.leaseStore}
				faultStore.setHooks(func(_ LeaseEventInput) {
					hBind.advanceTime(121 * time.Second)
				}, nil)
				hBind.srv.leases.mu.Lock()
				hBind.srv.leases.leaseStore = faultStore
				hBind.srv.leases.mu.Unlock()

				jwt2, _, _ := hBind.issueBrokerFamily(ctx, "cli-f1-bind", []string{scopeRead}, 24*time.Hour)
				pReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":120,"max_calls":5}`))
				pReq2.Header.Set("Authorization", "Bearer "+jwt2)

				pRec2 := httptest.NewRecorder()
				hBind.srv.Handler().ServeHTTP(pRec2, pReq2)

				var prop2 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec2.Body.Bytes(), &prop2)

				_, code2, body2 := hBind.approveProposalEndToEnd(ctx, prop2.PairingRef, 1, 1)
				if code2 != http.StatusConflict {
					t.Fatalf("approve expired during bind = %d (%s), want 409", code2, body2)
				}

				if len(hBind.srv.leases.ListOwnerLeases(hBind.tenant)) != 0 {
					t.Fatalf("expired-during-bind lease leaked into RAM!")
				}

				_ = waitForLeaseEventKind(ctx, t, hBind.leaseStore, LeaseEventExpired)
			})

			t.Run("10_r1_finding2_family_reservation_across_activation", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt, _, _ := h.issueBrokerFamily(ctx, "cli-f2-reserve", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				concurrentStatus := 0

				h.srv.leases.mu.Lock()
				h.srv.leases.testHookAfterExch = func(_ context.Context) {
					dupReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
						strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
					dupReq.Header.Set("Authorization", "Bearer "+jwt)

					dupRec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(dupRec, dupReq)
					concurrentStatus = dupRec.Code
				}
				h.srv.leases.mu.Unlock()

				_, code, body := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1)
				if code != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", code, body)
				}

				if concurrentStatus != http.StatusConflict {
					t.Fatalf("concurrent CreateProposal during post-exchange activation = %d, want 409", concurrentStatus)
				}

				if got := len(h.srv.leases.ListOwnerLeases(h.tenant)); got != 1 {
					t.Fatalf("active lease count = %d, want 1", got)
				}
			})

			t.Run("11_r1_finding3_grant_replacement_invalidates_old_gen_leases", func(t *testing.T) {
				t.Parallel()

				// 11a. Delegated rotation sharing a grant evicts old-gen lease immediately!
				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt1, _, _ := h.issueBrokerFamily(ctx, "cli-f3-fam1", []string{scopeRead}, 24*time.Hour)
				pReq1 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
				pReq1.Header.Set("Authorization", "Bearer "+jwt1)

				pRec1 := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec1, pReq1)

				var prop1 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec1.Body.Bytes(), &prop1)

				sum1, code1, body1 := h.approveProposalEndToEnd(ctx, prop1.PairingRef, 1, 1)
				if code1 != http.StatusCreated || sum1.Generation != 1 {
					t.Fatalf("approve fam1 = (%d, gen=%d, %s)", code1, sum1.Generation, body1)
				}

				// Enable Google refresh rotation for fam2 approval -> rotates grant gen 1 -> gen 2!
				h.googleMu.Lock()
				h.googleRotateRefresh = true
				h.googleMu.Unlock()

				jwt2, _, _ := h.issueBrokerFamily(ctx, "cli-f3-fam2", []string{scopeRead}, 24*time.Hour)
				pReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
				pReq2.Header.Set("Authorization", "Bearer "+jwt2)

				pRec2 := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec2, pReq2)

				var prop2 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec2.Body.Bytes(), &prop2)

				sum2, code2, body2 := h.approveProposalEndToEnd(ctx, prop2.PairingRef, 1, 1)
				if code2 != http.StatusCreated || sum2.Generation != 2 || !sum2.Rotated {
					t.Fatalf("approve fam2 rotated = (%d, gen=%d, rot=%v, %s)", code2, sum2.Generation, sum2.Rotated, body2)
				}

				listed := h.srv.leases.ListOwnerLeases(h.tenant)
				if len(listed) != 1 || listed[0].LeaseID != sum2.LeaseID || listed[0].Generation != 2 {
					t.Fatalf("after delegated rotation, owner leases = %+v, want ONLY gen-2 lease %s", listed, sum2.LeaseID)
				}

				// 11b. Interactive 1B execution rotating the same grant (gen 2 -> gen 3) evicts active gen-2 lease immediately!
				execResp, execCode, execBody := h.executeInteractiveVaultRead(ctx, h.grantID, 1, 1)
				if execCode != http.StatusOK || execResp.Generation != 3 || !execResp.Rotated {
					t.Fatalf("interactive 1B rotation = (%d, gen=%d, rot=%v, %s)", execCode, execResp.Generation, execResp.Rotated, execBody)
				}

				afterInteractive := h.srv.leases.ListOwnerLeases(h.tenant)
				if len(afterInteractive) != 0 {
					t.Fatalf("after interactive 1B rotation, owner leases = %+v, want 0", afterInteractive)
				}
			})

			t.Run("12_r1_finding4_exact_expiry_equality_during_dispatch_audit", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt, _, _ := h.issueBrokerFamily(ctx, "cli-f4-eq", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":120,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				sum, code, body := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1)
				if code != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", code, body)
				}

				// Advance clock to exact equality (now == sum.ExpiresAt) DURING synchronous dispatch audit!
				faultStore := &faultInjectingLeaseStore{inner: h.leaseStore}
				faultStore.setHooks(nil, func(ev LeaseEventInput) {
					if ev.Event == LeaseEventDispatch {
						h.clockMu.Lock()
						h.now = sum.ExpiresAt
						h.clockMu.Unlock()
					}
				})
				h.srv.leases.mu.Lock()
				h.srv.leases.leaseStore = faultStore
				h.srv.leases.mu.Unlock()

				sessID := h.mcpInit(ctx, jwt)
				readsBefore := h.googleReadCount.Load()

				_, rpc := h.mcpCall(ctx, jwt, sessID, toolGmailSearch, map[string]any{"query": "exact-eq"})
				if rpc.Error == nil || !strings.Contains(rpc.Error.Message, "unlock_required") {
					t.Fatalf("dispatch at exact equality now==expiresAt = %+v, want unlock_required", rpc)
				}

				if h.googleReadCount.Load() != readsBefore {
					t.Fatalf("upstream provider was called despite exact expiry during audit!")
				}

				if len(h.srv.leases.ListOwnerLeases(h.tenant)) != 0 {
					t.Fatalf("expired lease remained active after post-audit exact equality rejection")
				}
			})

			t.Run("13_r1_finding5_out_of_order_completion_exhaustion", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt, _, famID := h.issueBrokerFamily(ctx, "cli-f5-ooo", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":2}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				_, code, body := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1)
				if code != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", code, body)
				}

				claims := TokenClaims{
					Issuer:         h.resourceURL,
					Subject:        h.sub,
					ClientID:       "cli-f5-ooo",
					SessionID:      famID,
					Scopes:         []string{scopeRead},
					UpstreamIssuer: h.planeA.issuer,
				}
				rawArgs := json.RawMessage(`{"query":"ooo"}`)

				_, _, release1, err1 := h.srv.leases.PrepareDispatch(ctx, claims, toolGmailSearch, rawArgs)
				if err1 != nil {
					t.Fatalf("PrepareDispatch #1: %v", err1)
				}

				_, _, release2, err2 := h.srv.leases.PrepareDispatch(ctx, claims, toolGmailSearch, rawArgs)
				if err2 != nil {
					t.Fatalf("PrepareDispatch #2: %v", err2)
				}

				// Release #2 FIRST (it was the reservation that reached max_calls=2), then #1 LAST!
				release2()

				if got := len(h.srv.leases.ListOwnerLeases(h.tenant)); got != 1 {
					t.Fatalf("while call #1 still in flight, active leases = %d, want 1", got)
				}

				release1()

				if got := len(h.srv.leases.ListOwnerLeases(h.tenant)); got != 0 {
					t.Fatalf("after out-of-order completion (#2 then #1), active leases = %d, want 0", got)
				}

				evs := waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventExhausted)
				exhaustedCount := 0

				for _, ev := range evs {
					if ev.Event == LeaseEventExhausted {
						exhaustedCount++
					}
				}

				if exhaustedCount != 1 {
					t.Fatalf("exhausted event count = %d, want exactly 1", exhaustedCount)
				}

				// Fresh proposal for the same family MUST now succeed (HTTP 201)!
				freshReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":2}`))
				freshReq.Header.Set("Authorization", "Bearer "+jwt)

				freshRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(freshRec, freshReq)

				if freshRec.Code != http.StatusCreated {
					t.Fatalf("fresh proposal after out-of-order exhaustion = %d (%s), want 201", freshRec.Code, freshRec.Body.String())
				}
			})

			t.Run("14_r1_finding6_single_http_call_budget_gmail_and_drive", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				// 14a. drive_read (2-step metadata+content) MUST be rejected at proposal time!
				jwtDrvRead, _, _ := h.issueBrokerFamily(ctx, "cli-f6-dr", []string{scopeRead}, 24*time.Hour)
				drReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["drive_read"],"duration_s":600,"max_calls":1}`))
				drReq.Header.Set("Authorization", "Bearer "+jwtDrvRead)

				drRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(drRec, drReq)

				if drRec.Code != http.StatusBadRequest {
					t.Fatalf("drive_read proposal = %d (%s), want 400", drRec.Code, drRec.Body.String())
				}

				// 14b. Default gmail_search (omitting include_metadata) under max_calls=1 MUST perform <= 1 upstream HTTP call!
				jwtGmail, _, _ := h.issueBrokerFamily(ctx, "cli-f6-gmail", []string{scopeRead}, 24*time.Hour)
				gReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":1}`))
				gReq.Header.Set("Authorization", "Bearer "+jwtGmail)

				gRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(gRec, gReq)

				var gProp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(gRec.Body.Bytes(), &gProp)

				_, gCode, gBody := h.approveProposalEndToEnd(ctx, gProp.PairingRef, 1, 1)
				if gCode != http.StatusCreated {
					t.Fatalf("approve gmail max_calls=1 = %d (%s)", gCode, gBody)
				}

				sessGmail := h.mcpInit(ctx, jwtGmail)

				// Explicit include_metadata:true MUST be rejected with 0 upstream calls!
				readsBefore := h.googleReadCount.Load()

				_, metaDenied := h.mcpCall(ctx, jwtGmail, sessGmail, toolGmailSearch, map[string]any{
					"query":            "label:INBOX",
					"include_metadata": true,
				})
				if metaDenied.Error == nil || metaDenied.Error.Code != -32003 {
					t.Fatalf("gmail_search include_metadata=true = %+v, want -32003 policy denied", metaDenied)
				}

				if h.googleReadCount.Load() != readsBefore {
					t.Fatalf("include_metadata=true still hit upstream provider!")
				}

				// Default gmail_search (include_metadata omitted) MUST succeed with EXACTLY 1 upstream HTTP call!
				_, okGmail := h.mcpCall(ctx, jwtGmail, sessGmail, toolGmailSearch, map[string]any{"query": "label:INBOX"})
				if okGmail.Error != nil {
					t.Fatalf("default gmail_search under max_calls=1 failed: %+v", okGmail.Error)
				}

				if delta := h.googleReadCount.Load() - readsBefore; delta != 1 {
					t.Fatalf("default gmail_search upstream HTTP calls = %d, want exactly 1", delta)
				}

				// 14c. Single-request Drive op (drive_list) under max_calls=1 performs <= 1 upstream HTTP call!
				jwtDrive, _, _ := h.issueBrokerFamily(ctx, "cli-f6-drive", []string{scopeRead}, 24*time.Hour)
				dReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["drive_list"],"duration_s":600,"max_calls":1}`))
				dReq.Header.Set("Authorization", "Bearer "+jwtDrive)

				dRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(dRec, dReq)

				var dProp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(dRec.Body.Bytes(), &dProp)

				_, dCode, dBody := h.approveProposalEndToEnd(ctx, dProp.PairingRef, 1, 1)
				if dCode != http.StatusCreated {
					t.Fatalf("approve drive_list max_calls=1 = %d (%s)", dCode, dBody)
				}

				sessDrive := h.mcpInit(ctx, jwtDrive)
				driveBefore := h.googleReadCount.Load()

				_, okDrive := h.mcpCall(ctx, jwtDrive, sessDrive, toolDriveList, map[string]any{"page_size": 2})
				if okDrive.Error != nil {
					t.Fatalf("drive_list under max_calls=1 failed: %+v", okDrive.Error)
				}

				if delta := h.googleReadCount.Load() - driveBefore; delta != 1 {
					t.Fatalf("drive_list upstream HTTP calls = %d, want exactly 1", delta)
				}
			})

			t.Run("15_r1_finding7_canonical_typed_validation_and_provider_urls", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)
				h.enrollM365Grant(ctx)

				// 15a. Reject unsupported constraint+op combinations at proposal time!
				badCombos := []struct {
					name string
					body string
				}{
					{"cal_on_gmail", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"resource_constraints":{"calendar_id":"primary"}}`},
					{"folder_on_drive_search", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["drive_search"],"resource_constraints":{"folder":"fld-1"}}`},
					{"label_on_drive_list", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["drive_list"],"resource_constraints":{"label":"INBOX"}}`},
					{"target_on_gmail_search", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"resource_constraints":{"target":"msg-1"}}`},
					{"max_limit_on_gmail_get", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_get"],"resource_constraints":{"max_limit":"5"}}`},
					{"freebusy_over_cap_limit", `{"provider":"m365","account":"lease-m365@example.test","allowed_ops":["m365_calendar_freebusy"],"resource_constraints":{"max_limit":"6"}}`},
				}

				for _, tc := range badCombos {
					jwt, _, famID := h.issueBrokerFamily(ctx, "cli-f7-bad-"+tc.name, []string{scopeRead}, 24*time.Hour)
					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(tc.body))
					req.Header.Set("Authorization", "Bearer "+jwt)

					rec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(rec, req)
					h.srv.leases.RevokeByFamily(famID, "cleanup")

					if rec.Code != http.StatusBadRequest {
						t.Fatalf("unsupported combo %s = %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
					}
				}

				// 15b. Drive folder constraint on drive_list: verifies exact upstream URL and rejects OR injection!
				jwtDrive, _, _ := h.issueBrokerFamily(ctx, "cli-f7-drive", []string{scopeRead}, 24*time.Hour)
				pReqD := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["drive_list"],"resource_constraints":{"folder":"fld_123","max_limit":"3"},"duration_s":600,"max_calls":5}`))
				pReqD.Header.Set("Authorization", "Bearer "+jwtDrive)

				pRecD := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRecD, pReqD)

				var propD leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRecD.Body.Bytes(), &propD)

				if _, c, b := h.approveProposalEndToEnd(ctx, propD.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve drive_list = %d (%s)", c, b)
				}

				sessD := h.mcpInit(ctx, jwtDrive)

				// Injection attempt MUST be rejected!
				_, injRes := h.mcpCall(ctx, jwtDrive, sessD, toolDriveList, map[string]any{
					"query":     "'fld_123' in parents or trashed = false",
					"page_size": 2,
				})
				if injRes.Error == nil || injRes.Error.Code != -32003 {
					t.Fatalf("drive_list OR injection = %+v, want -32003", injRes)
				}

				// Alias smuggling (unknown param maxResults instead of page_size) MUST be rejected!
				_, aliasRes := h.mcpCall(ctx, jwtDrive, sessD, toolDriveList, map[string]any{
					"query":      "'fld_123' in parents and trashed = false",
					"maxResults": 2,
				})
				if aliasRes.Error == nil || aliasRes.Error.Code != -32003 {
					t.Fatalf("drive_list unknown field alias = %+v, want -32003", aliasRes)
				}

				// Canonical request succeeds and hits exact upstream URL with q and pageSize=3!
				_, okD := h.mcpCall(ctx, jwtDrive, sessD, toolDriveList, map[string]any{
					"query":     "'fld_123' in parents and trashed = false",
					"page_size": 3,
				})
				if okD.Error != nil {
					t.Fatalf("canonical drive_list failed: %+v", okD.Error)
				}

				h.googleMu.Lock()
				gotDriveURL := h.lastGoogleURL
				h.googleMu.Unlock()

				parsedDriveURL, _ := url.Parse(gotDriveURL)
				if parsedDriveURL.Query().Get("q") != "'fld_123' in parents and trashed = false" || parsedDriveURL.Query().Get("pageSize") != "3" {
					t.Fatalf("drive_list upstream URL = %q, want canonical q and pageSize=3", gotDriveURL)
				}

				// 15c. M365 freebusy schedule cap (<= 5 schedules) + target constraint + actual JSON body check!
				jwtFB, _, _ := h.issueBrokerFamily(ctx, "cli-f7-fb", []string{scopeRead}, 24*time.Hour)
				pReqFB := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"m365","account":"lease-m365@example.test","allowed_ops":["m365_calendar_freebusy"],"resource_constraints":{"target":"lease-m365@example.test","max_limit":"2"},"duration_s":600,"max_calls":5}`))
				pReqFB.Header.Set("Authorization", "Bearer "+jwtFB)

				pRecFB := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRecFB, pReqFB)

				if pRecFB.Code != http.StatusCreated {
					t.Fatalf("freebusy proposal = %d (%s)", pRecFB.Code, pRecFB.Body.String())
				}

				var propFB leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRecFB.Body.Bytes(), &propFB)

				if _, c, b := h.approveProposalEndToEnd(ctx, propFB.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve freebusy = %d (%s)", c, b)
				}

				sessFB := h.mcpInit(ctx, jwtFB)

				// 6 schedules MUST be rejected!
				_, overFB := h.mcpCall(ctx, jwtFB, sessFB, toolM365CalendarFreeBusy, map[string]any{
					"users": []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test", "f@example.test"},
					"from":  "2026-12-15T18:00:00Z",
					"to":    "2026-12-15T19:00:00Z",
				})
				if overFB.Error == nil || overFB.Error.Code != -32003 {
					t.Fatalf("freebusy 6 schedules = %+v, want -32003", overFB)
				}

				// Mismatched target user MUST be rejected!
				_, wrongTargetFB := h.mcpCall(ctx, jwtFB, sessFB, toolM365CalendarFreeBusy, map[string]any{
					"users": []string{"other@example.test"},
					"from":  "2026-12-15T18:00:00Z",
					"to":    "2026-12-15T19:00:00Z",
				})
				if wrongTargetFB.Error == nil || wrongTargetFB.Error.Code != -32003 {
					t.Fatalf("freebusy mismatched target = %+v, want -32003", wrongTargetFB)
				}

				// Matching single target succeeds and sends exact Graph POST body!
				_, okFB := h.mcpCall(ctx, jwtFB, sessFB, toolM365CalendarFreeBusy, map[string]any{
					"users": []string{"lease-m365@example.test"},
					"from":  "2026-12-15T18:00:00Z",
					"to":    "2026-12-15T19:00:00Z",
				})
				if okFB.Error != nil {
					t.Fatalf("canonical freebusy failed: %+v", okFB.Error)
				}

				h.m365Mu.Lock()
				gotFBBody := h.lastM365Body
				h.m365Mu.Unlock()

				if !strings.Contains(gotFBBody, `"schedules":["lease-m365@example.test"]`) {
					t.Fatalf("freebusy Graph POST body = %q, want single matching schedule", gotFBBody)
				}
			})

			t.Run("16_r2_finding1_post_bind_commit_to_notify_barrier", func(t *testing.T) {
				t.Parallel()

				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt, _, _ := h.issueBrokerFamily(ctx, "cli-r2-f1-barrier", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				if pRec.Code != http.StatusCreated {
					t.Fatalf("proposal = %d (%s)", pRec.Code, pRec.Body.String())
				}

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				// Wrap onGrantReplaced so interactive rotation pauses at callback entry (after DB commit,
				// while still holding lockSealedGrant) until released!
				notifyEntered := make(chan struct{})
				releaseNotify := make(chan struct{})

				h.srv.vaultGrants.mu.Lock()
				origOnReplaced := h.srv.vaultGrants.onGrantReplaced
				h.srv.vaultGrants.onGrantReplaced = func(tenant TenantKey, grantID []byte, newGen int64, ownerOpSeq uint64) {
					if ownerOpSeq == 0 {
						close(notifyEntered)
						<-releaseNotify
					}

					if origOnReplaced != nil {
						origOnReplaced(tenant, grantID, newGen, ownerOpSeq)
					}
				}
				h.srv.vaultGrants.mu.Unlock()

				type interactiveResult struct {
					resp vaultExecuteHTTPResponse
					code int
					body string
				}

				interactiveDone := make(chan interactiveResult, 1)

				faultStore := &faultInjectingLeaseStore{inner: h.leaseStore}
				faultStore.setHooks(func(_ LeaseEventInput) {
					// Enable rotation for the interactive read so it commits gen 2 while lease approval is
					// right between BindLeaseFamilyAndRecordEvent and finalizeLeasePublication!
					h.googleMu.Lock()
					h.googleRotateRefresh = true
					h.googleMu.Unlock()

					go func() {
						resp, code, body := h.executeInteractiveVaultRead(ctx, h.grantID, 1, 1)
						interactiveDone <- interactiveResult{resp: resp, code: code, body: body}
					}()

					select {
					case <-notifyEntered:
					case <-time.After(5 * time.Second):
						t.Errorf("timed out waiting for interactive rotation to enter onGrantReplaced")
						return
					}

					// Confirm gen 2 is already durably committed in grantStore before finalizeLeasePublication proceeds.
					rawGrantID, decErr := decodeCanonicalBase64URL(h.grantID, grantIDLen)
					if decErr != nil {
						t.Errorf("decode grantID: %v", decErr)
						return
					}

					head, headErr := h.srv.leases.grantStore.GetGrant(ctx, h.tenant, rawGrantID)
					if headErr != nil || head.Generation != 2 {
						t.Errorf("grant head at notify barrier = (%+v, %v), want generation 2", head, headErr)
					}
				}, nil)

				h.srv.leases.mu.Lock()
				h.srv.leases.leaseStore = faultStore
				h.srv.leases.mu.Unlock()

				type approveResult struct {
					sum  leaseSummary
					code int
					body string
				}

				approveDone := make(chan approveResult, 1)

				go func() {
					sum, code, body := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1)
					approveDone <- approveResult{sum: sum, code: code, body: body}
				}()

				// Wait until interactive rotation has committed gen 2 and entered onGrantReplaced.
				select {
				case <-notifyEntered:
				case <-time.After(5 * time.Second):
					close(releaseNotify)
					t.Fatalf("interactive rotation never reached onGrantReplaced barrier")
				}

				// finalizeLeasePublication MUST block on lockSealedGrant rather than racing ahead to return 201!
				select {
				case res := <-approveDone:
					close(releaseNotify)
					t.Fatalf("stale approval completed prematurely while commit-to-notify lock was held: code=%d gen=%d body=%s", res.code, res.sum.Generation, res.body)
				case <-time.After(40 * time.Millisecond):
				}

				close(releaseNotify)

				appRes := <-approveDone
				if appRes.code != http.StatusConflict {
					t.Fatalf("stale post-bind approval = %d (gen=%d, body=%s), want 409 conflict", appRes.code, appRes.sum.Generation, appRes.body)
				}

				intRes := <-interactiveDone
				if intRes.code != http.StatusOK || intRes.resp.Generation != 2 || !intRes.resp.Rotated {
					t.Fatalf("interactive rotation = (%d, gen=%d, rot=%v, %s), want 200 gen=2 rotated", intRes.code, intRes.resp.Generation, intRes.resp.Rotated, intRes.body)
				}

				if active := h.srv.leases.ListOwnerLeases(h.tenant); len(active) != 0 {
					t.Fatalf("owner leases after rejected stale publication = %+v, want 0", active)
				}

				evs := waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventRevoked)
				hasIssued := false
				hasRevokedRotated := false

				for _, ev := range evs {
					if ev.Event == LeaseEventIssued {
						hasIssued = true
					}

					if ev.Event == LeaseEventRevoked && ev.Reason == "grant_rotated" {
						hasRevokedRotated = true
					}
				}

				if !hasIssued || !hasRevokedRotated {
					t.Fatalf("expected issued + reconciling grant_rotated revoked audit events, got %+v", evs)
				}
			})

			t.Run("17_r2_finding3_workit_read_local_validation_before_reservation", func(t *testing.T) {
				t.Parallel()

				// 17a. Invalid-only batch on a 1-call gmail.users.messages.list lease (no max_limit) MUST NOT
				// reserve calls, emit dispatch/exhausted, or exhaust the lease!
				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt1, _, _ := h.issueBrokerFamily(ctx, "cli-r2-f3-invalid", []string{scopeRead}, 24*time.Hour)
				pReq1 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail.users.messages.list","gmail.users.messages.get"],"duration_s":600,"max_calls":1}`))
				pReq1.Header.Set("Authorization", "Bearer "+jwt1)

				pRec1 := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec1, pReq1)

				if pRec1.Code != http.StatusCreated {
					t.Fatalf("proposal 17a = %d (%s)", pRec1.Code, pRec1.Body.String())
				}

				var prop1 leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec1.Body.Bytes(), &prop1)

				if _, c, b := h.approveProposalEndToEnd(ctx, prop1.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve 17a = %d (%s)", c, b)
				}

				sess1 := h.mcpInit(ctx, jwt1)
				readsBefore := h.googleReadCount.Load()

				_, badOnlyResp := h.mcpCall(ctx, jwt1, sess1, toolNameWorkitRead, map[string]any{
					"calls": []map[string]any{
						{"id": "bad1", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": "not-an-int"}},
					},
				})
				if badOnlyResp.Error != nil {
					t.Fatalf("invalid-only workit_read returned RPC error %+v, want local item error result", badOnlyResp.Error)
				}

				rawBad, _ := json.Marshal(badOnlyResp.Result)
				if !strings.Contains(string(rawBad), errCodeInvalidArguments) {
					t.Fatalf("invalid-only workit_read result = %s, want %s", string(rawBad), errCodeInvalidArguments)
				}

				if h.googleReadCount.Load() != readsBefore {
					t.Fatalf("invalid-only workit_read hit upstream provider (%d reads)", h.googleReadCount.Load()-readsBefore)
				}

				active1 := h.srv.leases.ListOwnerLeases(h.tenant)
				if len(active1) != 1 || active1[0].UsedCalls != 0 || active1[0].MaxCalls != 1 {
					t.Fatalf("after invalid-only batch, active leases = %+v, want 1 active lease with 0/1 used", active1)
				}

				evs1, err := h.leaseStore.ListLeaseEvents(ctx, 0)
				if err != nil {
					t.Fatalf("ListLeaseEvents 17a: %v", err)
				}

				for _, ev := range evs1 {
					if ev.Event == LeaseEventDispatch || ev.Event == LeaseEventExhausted {
						t.Fatalf("invalid-only batch emitted unexpected %q event: %+v", ev.Event, evs1)
					}
				}

				// Missing call IDs and duplicate call IDs MUST also consume 0 calls and emit 0 dispatch events!
				for _, badEnvelope := range []map[string]any{
					{"calls": []map[string]any{{"id": "", "op": "gmail.users.messages.list"}}},
					{"calls": []map[string]any{
						{"id": "dup", "op": "gmail.users.messages.list"},
						{"id": "dup", "op": "gmail.users.messages.list"},
					}},
				} {
					_, envResp := h.mcpCall(ctx, jwt1, sess1, toolNameWorkitRead, badEnvelope)
					if envResp.Error != nil {
						t.Fatalf("missing/dup id returned RPC error %+v, want MCP tool IsError result", envResp.Error)
					}

					rawEnv, _ := json.Marshal(envResp.Result)
					if !strings.Contains(string(rawEnv), `"isError":true`) {
						t.Fatalf("missing/dup id result = %s, want isError:true", string(rawEnv))
					}
				}

				if h.googleReadCount.Load() != readsBefore {
					t.Fatalf("missing/dup id hit upstream provider!")
				}

				activeAfterEnv := h.srv.leases.ListOwnerLeases(h.tenant)
				if len(activeAfterEnv) != 1 || activeAfterEnv[0].UsedCalls != 0 {
					t.Fatalf("after missing/dup id, active leases = %+v, want 0/1 used", activeAfterEnv)
				}

				// 17b. Mixed batch on the SAME 1-call lease: invalid type + missing required param + 1 valid item!
				// Must reserve ONLY 1 call, execute ONLY the valid item, and return all 3 results cleanly!
				_, mixedResp := h.mcpCall(ctx, jwt1, sess1, toolNameWorkitRead, map[string]any{
					"calls": []map[string]any{
						{"id": "bad-type", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": "nope"}},
						{"id": "missing-req", "op": "gmail.users.messages.get", "args": map[string]any{}},
						{"id": "good-list", "op": "gmail.users.messages.list", "args": map[string]any{"maxResults": 5}},
					},
				})
				if mixedResp.Error != nil {
					t.Fatalf("mixed batch on 1-call lease failed: %+v", mixedResp.Error)
				}

				if gotReads := h.googleReadCount.Load() - readsBefore; gotReads != 1 {
					t.Fatalf("mixed batch upstream provider reads = %d, want exactly 1", gotReads)
				}

				var toolRes mcpToolResult
				rawMixed, _ := json.Marshal(mixedResp.Result)
				_ = json.Unmarshal(rawMixed, &toolRes)

				var envOut readEnvelopeResponse
				if len(toolRes.Content) == 0 || json.Unmarshal([]byte(toolRes.Content[0].Text), &envOut) != nil {
					t.Fatalf("decode mixed batch response failed: %s", string(rawMixed))
				}

				if len(envOut.Results) != 3 {
					t.Fatalf("mixed batch result count = %d, want 3", len(envOut.Results))
				}

				if envOut.Results[0].Error == nil || envOut.Results[0].Error.Code != errCodeInvalidArguments {
					t.Fatalf("mixed[0] = %+v, want invalid_arguments", envOut.Results[0])
				}

				if envOut.Results[1].Error == nil || envOut.Results[1].Error.Code != errCodeMissingRequiredParam {
					t.Fatalf("mixed[1] = %+v, want missing_required_param", envOut.Results[1])
				}

				if envOut.Results[2].Error != nil || !envOut.Results[2].Complete {
					t.Fatalf("mixed[2] = %+v, want completed live result", envOut.Results[2])
				}

				evsFinal := waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventExhausted)
				dispatchCount := 0

				for _, ev := range evsFinal {
					if ev.Event == LeaseEventDispatch {
						dispatchCount++

						if ev.Calls != 1 || ev.Ops != "gmail.users.messages.list" {
							t.Fatalf("mixed batch dispatch audit = %+v, want calls=1 ops=gmail.users.messages.list", ev)
						}
					}
				}

				if dispatchCount != 1 {
					t.Fatalf("expected exactly 1 dispatch audit event, got %d (%+v)", dispatchCount, evsFinal)
				}
			})

			t.Run("18_r2_finding4_bounded_close_audit_drain_timeout", func(t *testing.T) {
				t.Parallel()

				// 18a. Uncooperative blocked audit writer ignoring ctx.Done(): Close() MUST return at auditDrainTimeout
				// (< 150ms for 25ms timeout) BEFORE the blocked writer is released!
				h := newLeaseTestHarness(ctx, t, backend, true)
				h.enrollVaultAndGoogleGrant(ctx)

				jwt, _, _ := h.issueBrokerFamily(ctx, "cli-r2-f4-close", []string{scopeRead}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				sum, c, b := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1)
				if c != http.StatusCreated {
					t.Fatalf("approve 18a = %d (%s)", c, b)
				}

				blockCh := make(chan struct{})
				enteredCh := make(chan struct{}, 1)
				unblocked := false

				defer func() {
					if !unblocked {
						close(blockCh)
					}
				}()

				faultStore := &faultInjectingLeaseStore{inner: h.leaseStore}
				faultStore.setUncooperativeBlockGate(blockCh, enteredCh)

				h.srv.leases.mu.Lock()
				h.srv.leases.leaseStore = faultStore
				h.srv.leases.auditDrainTimeout = 25 * time.Millisecond
				auditDone := h.srv.leases.auditDone
				h.srv.leases.mu.Unlock()

				directJWT := h.issueDirectToken(h.sub, []string{scopeRead, scopeWrite})
				delReq := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/leases/v1/"+sum.LeaseID, nil)
				delReq.Header.Set("Authorization", "Bearer "+directJWT)

				delRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(delRec, delReq)

				if delRec.Code != http.StatusNoContent {
					t.Fatalf("DELETE 18a = %d, want 204", delRec.Code)
				}

				select {
				case <-enteredCh:
				case <-time.After(time.Second):
					t.Fatalf("audit worker did not enter uncooperative blocked writer")
				}

				closeStart := time.Now()
				_ = h.srv.Close()
				closeElapsed := time.Since(closeStart)

				if closeElapsed > 150*time.Millisecond {
					t.Fatalf("Close() with uncooperative blocked audit writer took %v, want < 150ms (auditDrainTimeout=25ms)", closeElapsed)
				}

				// Confirm writer is STILL blocked after Close() already returned!
				select {
				case <-auditDone:
					t.Fatalf("auditDone was already closed while uncooperative gate was still held")
				default:
				}

				// Release uncooperative gate and ensure background goroutine finishes cleanly without panic or race.
				close(blockCh)
				unblocked = true

				select {
				case <-auditDone:
				case <-time.After(time.Second):
					t.Fatalf("audit worker did not exit after uncooperative gate released")
				}

				// 18b. Built-in MemoryTokenStore mutex held across Close(): Close() returns promptly AND
				// canceled best-effort write MUST NOT append a stale event after mutex unlock!
				if backend == "memory" {
					hMem := newLeaseTestHarness(ctx, t, "memory", true)
					hMem.enrollVaultAndGoogleGrant(ctx)

					jwtM, _, _ := hMem.issueBrokerFamily(ctx, "cli-r2-f4-memmu", []string{scopeRead}, 24*time.Hour)
					pReqM := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
						strings.NewReader(`{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
					pReqM.Header.Set("Authorization", "Bearer "+jwtM)

					pRecM := httptest.NewRecorder()
					hMem.srv.Handler().ServeHTTP(pRecM, pReqM)

					var propM leaseProposalCreateHTTPResponse
					_ = json.Unmarshal(pRecM.Body.Bytes(), &propM)

					sumM, cM, bM := hMem.approveProposalEndToEnd(ctx, propM.PairingRef, 1, 1)
					if cM != http.StatusCreated {
						t.Fatalf("approve 18b = %d (%s)", cM, bM)
					}

					memStore, ok := hMem.leaseStore.(*MemoryTokenStore)
					if !ok {
						t.Fatalf("expected *MemoryTokenStore")
					}

					beforeEvents, _ := memStore.ListLeaseEvents(ctx, 0)

					hMem.srv.leases.mu.Lock()
					hMem.srv.leases.auditDrainTimeout = 25 * time.Millisecond
					memAuditDone := hMem.srv.leases.auditDone
					hMem.srv.leases.mu.Unlock()

					// Hold MemoryTokenStore mutex so the background audit write blocks on m.mu.Lock().
					memStore.mu.Lock()
					memUnlocked := false

					defer func() {
						if !memUnlocked {
							memStore.mu.Unlock()
						}
					}()

					if !hMem.srv.leases.RevokeByID(hMem.tenant, sumM.LeaseID, "owner_revoke") {
						t.Fatalf("RevokeByID failed")
					}

					memCloseStart := time.Now()
					_ = hMem.srv.Close()
					memCloseElapsed := time.Since(memCloseStart)

					if memCloseElapsed > 150*time.Millisecond {
						t.Fatalf("Close() with MemoryTokenStore.mu held took %v, want < 150ms", memCloseElapsed)
					}

					memStore.mu.Unlock()
					memUnlocked = true

					select {
					case <-memAuditDone:
					case <-time.After(time.Second):
						t.Fatalf("memory audit worker did not exit after store mutex unlocked")
					}

					afterEvents, _ := memStore.ListLeaseEvents(ctx, 0)
					if len(afterEvents) != len(beforeEvents) {
						t.Fatalf("canceled best-effort audit wrote stale event after MemoryTokenStore.mu unlock: before=%d after=%d", len(beforeEvents), len(afterEvents))
					}
				}
			})
		})
	}
}

type leaseWriteTestHarness struct {
	*leaseTestHarness

	writeMu             sync.Mutex
	writeCalls          atomic.Int64
	lastWriteReq        *capturedWriteReq
	writeRespFn         func(req *http.Request, body []byte) (*http.Response, error)
	authCodeScopes      string
	refreshScopeSet     bool
	refreshScopeRawJSON string
	refreshRedirect     bool
	refreshCalls        atomic.Int64
}

func newLeaseWriteTestHarness(
	ctx context.Context,
	t *testing.T,
	backend string,
	enableWrites bool,
	readOnly bool,
) *leaseWriteTestHarness {
	t.Helper()

	base := &leaseTestHarness{
		t:                  t,
		resourceURL:        "https://workit.automagik.si",
		masterKey:          bytes.Repeat([]byte{0x71}, masterKeyLen),
		guestPriv:          ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize)),
		guestID:            []byte("guest-lease-write-v1"),
		now:                time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC),
		googleAccessExpSec: 3600,
		googleAccessToken:  "goog-write-at-1",
		googleRefreshToken: "goog-write-rt-1",
		m365AccessExp:      3600,
		m365AccessToken:    "m365-at-1",
		sub:                "lease-write-owner-1",
	}
	base.guestPub = base.guestPriv.Public().(ed25519.PublicKey)

	h := &leaseWriteTestHarness{
		leaseTestHarness: base,
		authCodeScopes: strings.Join([]string{
			writepolicy.ScopeDriveFile,
			writepolicy.ScopeTasks,
			"https://www.googleapis.com/auth/gmail.readonly",
			"https://www.googleapis.com/auth/drive.readonly",
		}, " "),
	}

	nowFn := base.currentTime
	base.planeA = newMockPlaneAIDServer(t, base.resourceURL, nowFn)
	base.tenant = TenantKey{Issuer: base.planeA.issuer, Subject: base.sub}

	base.mockGoogle = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/google/token":
			_ = r.ParseForm()

			h.writeMu.Lock()
			authScopes := h.authCodeScopes
			refScopeSet := h.refreshScopeSet
			refScopeRaw := h.refreshScopeRawJSON
			refRedirect := h.refreshRedirect
			h.writeMu.Unlock()

			base.googleMu.Lock()
			expSec := base.googleAccessExpSec
			at := base.googleAccessToken
			rt := base.googleRefreshToken
			base.googleMu.Unlock()

			if r.FormValue("grant_type") == "authorization_code" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  at,
					"refresh_token": rt,
					"expires_in":    expSec,
					"scope":         authScopes,
					"token_type":    "Bearer",
				})

				return
			}

			h.refreshCalls.Add(1)

			if refRedirect {
				http.Redirect(w, r, "https://redirect.example.test/steal", http.StatusFound)
				return
			}

			w.Header().Set("Content-Type", "application/json")

			if refScopeSet {
				_, _ = fmt.Fprintf(
					w,
					`{"access_token":%q,"expires_in":%d,"token_type":"Bearer","scope":%s}`,
					at,
					expSec,
					refScopeRaw,
				)

				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": at,
				"expires_in":   expSec,
				"scope":        authScopes,
				"token_type":   "Bearer",
			})
		case r.URL.Path == "/google/userinfo":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "lease-write-alice@example.test"})
		case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages"):
			base.googleReadCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{{"id": "msg-w-1", "threadId": "thr-w-1"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(base.mockGoogle.Close)

	base.mockM365 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
	}))
	t.Cleanup(base.mockM365.Close)

	switch backend {
	case "sqlite":
		base.dbPath = filepath.Join(t.TempDir(), "lease_writes.db")

		st, err := NewSQLiteTokenStore(ctx, base.dbPath, base.masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		st.nowFn = nowFn
		base.sqliteStore = st
		base.store = st
		base.leaseStore = st

		t.Cleanup(func() { _ = st.Close() })
	case "memory":
		st, err := NewMemoryTokenStore(base.masterKey)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		st.nowFn = nowFn
		base.memStore = st
		base.store = st
		base.leaseStore = st
	default:
		t.Fatalf("unknown backend %q", backend)
	}

	upstreamClientID := base.planeA.clientID
	upstreamClientKey := base.planeA.clientAuth

	if base.memStore != nil {
		upstreamClientID = ""
		upstreamClientKey = ""
	}

	srv, err := NewServer(Config{
		BaseURL:                    base.resourceURL,
		ResourceURL:                base.resourceURL,
		UpstreamIssuer:             base.planeA.issuer,
		UpstreamAuthURL:            base.planeA.issuer + "/oauth2/authorize",
		UpstreamTokenURL:           base.planeA.issuer + "/oauth2/token",
		UpstreamJWKSURL:            base.planeA.issuer + "/jwks",
		UpstreamClientID:           upstreamClientID,
		UpstreamClientSecret:       upstreamClientKey,
		UpstreamPasskeyLookupURL:   base.planeA.httpServer.URL + vaultLookupPath,
		UpstreamPasskeyCounterURL:  base.planeA.httpServer.URL + vaultCounterPath,
		GoogleClientID:             "goog-write-cid",
		GoogleClientSecret:         "test",
		GoogleAuthURL:              base.mockGoogle.URL + "/google/auth",
		GoogleTokenURL:             base.mockGoogle.URL + "/google/token",
		GoogleUserinfoURL:          base.mockGoogle.URL + "/google/userinfo",
		GoogleAPIEndpoint:          base.mockGoogle.URL,
		M365ClientID:               "m365-cid",
		M365TenantID:               "common",
		M365AuthBaseURL:            base.mockM365.URL,
		M365GraphMeURL:             base.mockM365.URL + "/v1.0/me",
		M365GraphBaseURL:           base.mockM365.URL + "/v1.0",
		MasterKey:                  base.masterKey,
		TokenStore:                 base.store,
		EnableBrowserVault:         true,
		EnableDelegatedLeases:      true,
		EnableDelegatedLeaseWrites: enableWrites,
		ReadOnly:                   readOnly,
		Environment:                "test",
		GuestSignerKey:             base.guestPriv,
		GuestSignerID:              base.guestID,
		GuestTrustSet:              map[string]ed25519.PublicKey{string(base.guestID): base.guestPub},
		HTTPClient:                 base.planeA.httpServer.Client(),
		Now:                        nowFn,
		ArtifactDir:                t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	if base.memStore != nil && srv.vaultAuth != nil {
		srv.vaultAuth.upstreamClientID = base.planeA.clientID
		srv.vaultAuth.upstreamClientKey = base.planeA.clientAuth
	}

	srv.tools.providers.googleWriteBaseTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		h.writeCalls.Add(1)

		var bodyBytes []byte
		if req.Body != nil {
			bodyBytes, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
		}

		h.writeMu.Lock()
		h.lastWriteReq = &capturedWriteReq{
			Method:        req.Method,
			URL:           req.URL.String(),
			Scheme:        req.URL.Scheme,
			Host:          req.URL.Host,
			EscapedPath:   req.URL.EscapedPath(),
			RawQuery:      req.URL.RawQuery,
			Accept:        req.Header.Get("Accept"),
			ContentType:   req.Header.Get("Content-Type"),
			Authorization: req.Header.Get("Authorization"),
			HasGetBody:    req.GetBody != nil,
			Body:          string(bodyBytes),
		}
		fn := h.writeRespFn
		h.writeMu.Unlock()

		if fn != nil {
			return fn(req, bodyBytes)
		}

		return jsonHTTPResponse(http.StatusOK, defaultMockGoogleWriteResponse(req)), nil
	})

	base.srv = srv

	t.Cleanup(func() { _ = srv.Close() })

	return h
}

func defaultMockGoogleWriteResponse(req *http.Request) map[string]any {
	switch {
	case req.URL.Host == "docs.googleapis.com":
		return map[string]any{
			"documentId":   "doc-created-29",
			"revisionId":   "rev-doc-29",
			"writeControl": map[string]any{"requiredRevisionId": "rev-doc-29"},
			"replies":      []any{map[string]any{"replaceAllText": map[string]any{"occurrencesChanged": 1}}},
		}
	case req.URL.Host == "sheets.googleapis.com" && strings.Contains(req.URL.Path, ":append"):
		return map[string]any{
			"spreadsheetId": "sheet-created-29",
			"updates": map[string]any{
				"updatedRange":   "Sheet1!A1:B1",
				"updatedRows":    1,
				"updatedColumns": 2,
				"updatedCells":   2,
			},
		}
	case req.URL.Host == "sheets.googleapis.com" && strings.Contains(req.URL.Path, "/values/"):
		return map[string]any{
			"spreadsheetId":  "sheet-created-29",
			"updatedRange":   "Sheet1!A1:B1",
			"updatedRows":    1,
			"updatedColumns": 2,
			"updatedCells":   2,
		}
	case req.URL.Host == "sheets.googleapis.com" && strings.Contains(req.URL.Path, ":batchUpdate"):
		return map[string]any{
			"spreadsheetId": "sheet-created-29",
			"replies": []any{
				map[string]any{"addSheet": map[string]any{"properties": map[string]any{"sheetId": 77}}},
			},
		}
	case req.URL.Host == "sheets.googleapis.com":
		return map[string]any{"spreadsheetId": "sheet-created-29"}
	case req.URL.Host == "slides.googleapis.com":
		return map[string]any{
			"presentationId": "deck-created-29",
			"revisionId":     "rev-deck-29",
			"writeControl":   map[string]any{"requiredRevisionId": "rev-deck-29"},
			"replies":        []any{map[string]any{"replaceAllText": map[string]any{"occurrencesChanged": 1}}},
		}
	default:
		return map[string]any{"id": "task-created-29"}
	}
}

func (h *leaseWriteTestHarness) enrollGoogleVaultGrant(ctx context.Context, services []string, readonly bool) {
	h.t.Helper()

	edPub, edPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		h.t.Fatal(err)
	}

	h.edPriv = edPriv
	rawCredID := bytes.Repeat([]byte{0x7a}, 16)
	h.credID = h.planeA.registerPasskeyWithDeviceType(h.sub, rawCredID, encodeTestCOSEEd25519(edPub), 0, true, "multiDevice", true)
	h.cookie, h.csrf = loginTestVaultBrowserSession(ctx, h.t, h.srv, h.planeA, h.sub, "/unlock")

	seedBytes := bytes.Repeat([]byte{0x39}, grantseal.SeedSize)

	xPriv, xPub, err := grantseal.DeriveKeyPair(seedBytes)
	if err != nil {
		h.t.Fatal(err)
	}

	h.xPriv = xPriv
	h.xPub = xPub
	h.vaultID = bytes.Repeat([]byte{0x7b}, vaultIDLen)

	vmk := bytes.Repeat([]byte{0x31}, 32)
	prfInput := bytes.Repeat([]byte{0x32}, 32)
	prfOut := bytes.Repeat([]byte{0x33}, 32)
	pkSalt := bytes.Repeat([]byte{0x34}, 32)
	recSlotID := bytes.Repeat([]byte{0x35}, 16)
	recKeyBytes := bytes.Repeat([]byte{0x36}, 32)
	recSalt := bytes.Repeat([]byte{0x37}, 32)
	seedSalt := bytes.Repeat([]byte{0x38}, 32)

	vBytes := testBuildVaultContextV(h.t, "test", h.resourceURL, h.planeA.issuer, h.sub, defaultVaultRPID, h.vaultID, 1, xPub.Bytes())
	wrappedSeed := testWrapVaultSeed(h.t, vBytes, seedSalt, vmk, seedBytes)
	wrappedPK := testWrapVaultVMK(h.t, vBytes, VaultSlotPasskey, rawCredID, prfInput, pkSalt, prfOut, vmk)
	wrappedRec := testWrapVaultVMK(h.t, vBytes, VaultSlotRecovery, recSlotID, nil, recSalt, recKeyBytes, vmk)

	flags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
	permitCreate := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionCreate, 0, 0, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)

	createBody, _ := json.Marshal(vaultCreateHTTPRequest{
		PermitID:    permitCreate,
		VaultID:     encodeCanonicalBase64URL(h.vaultID),
		RecipientPK: encodeCanonicalBase64URL(xPub.Bytes()),
		SeedSalt:    encodeCanonicalBase64URL(seedSalt),
		WrappedSeed: encodeCanonicalBase64URL(wrappedSeed),
		PasskeySlot: vaultCreateSlotInput{
			SlotID:     h.credID,
			PRFInput:   encodeCanonicalBase64URL(prfInput),
			Salt:       encodeCanonicalBase64URL(pkSalt),
			WrappedVMK: encodeCanonicalBase64URL(wrappedPK),
		},
		RecoverySlot: vaultCreateSlotInput{
			SlotID:     encodeCanonicalBase64URL(recSlotID),
			Salt:       encodeCanonicalBase64URL(recSalt),
			WrappedVMK: encodeCanonicalBase64URL(wrappedRec),
		},
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", bytes.NewReader(createBody))
	req.Header.Set("Origin", h.resourceURL)
	req.Header.Set(vaultCSRFHeader, h.csrf)
	req.AddCookie(h.cookie)

	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		h.t.Fatalf("vault create = %d (%s)", rec.Code, rec.Body.String())
	}

	permitConnect := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionConnect, 1, 1, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	startBody, _ := json.Marshal(vaultGrantStartHTTPRequest{
		PermitID:         permitConnect,
		ExpectedEpoch:    1,
		ExpectedRevision: 1,
		Provider:         string(ProviderGoogle),
		Services:         services,
		Readonly:         &readonly,
	})
	sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(startBody))
	sReq.Header.Set("Origin", h.resourceURL)
	sReq.Header.Set(vaultCSRFHeader, h.csrf)
	sReq.AddCookie(h.cookie)

	sRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(sRec, sReq)

	if sRec.Code != http.StatusOK {
		h.t.Fatalf("vault grants/start = %d (%s)", sRec.Code, sRec.Body.String())
	}

	var startResp vaultGrantStartHTTPResponse
	if err := json.Unmarshal(sRec.Body.Bytes(), &startResp); err != nil {
		h.t.Fatalf("decode startResp: %v", err)
	}

	cbRec, _ := runConnectionConsentFlow(ctx, h.t, h.srv, ProviderGoogle, startResp.AuthorizeURL, "auth-code-write-1")
	if cbRec.Code != http.StatusOK {
		h.t.Fatalf("callback = %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	pUnl := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionUnlock, 1, 1, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	uBody, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnl, Action: vaultActionUnlock, ExpectedEpoch: 1, ExpectedRevision: 1})
	uReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(uBody))
	uReq.Header.Set("Origin", h.resourceURL)
	uReq.Header.Set(vaultCSRFHeader, h.csrf)
	uReq.AddCookie(h.cookie)

	uRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(uRec, uReq)

	if uRec.Code != http.StatusOK {
		h.t.Fatalf("unlock = %d (%s)", uRec.Code, uRec.Body.String())
	}

	var unl vaultUnlockHTTPResponse
	_ = json.Unmarshal(uRec.Body.Bytes(), &unl)

	if len(unl.Grants) != 1 {
		h.t.Fatalf("unlock grants = %d, want 1", len(unl.Grants))
	}

	g := unl.Grants[0]
	h.grantID = g.GrantID
	h.grantGen = g.Generation

	blobHash, _ := decodeCanonicalBase64URL(g.BlobHash, grantHashLen)
	pAck := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionConnect, 1, 1, blobHash, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	ackBody, _ := json.Marshal(vaultGrantAckHTTPRequest{
		PermitID:         pAck,
		GrantID:          g.GrantID,
		Epoch:            1,
		ExpectedRevision: 1,
		Generation:       g.Generation,
		BlobHash:         g.BlobHash,
		BindingHash:      g.BindingHash,
	})
	aReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/ack", bytes.NewReader(ackBody))
	aReq.Header.Set("Origin", h.resourceURL)
	aReq.Header.Set(vaultCSRFHeader, h.csrf)
	aReq.AddCookie(h.cookie)

	aRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(aRec, aReq)

	if aRec.Code != http.StatusOK {
		h.t.Fatalf("ack = %d (%s)", aRec.Code, aRec.Body.String())
	}
}

func decodeApplyToolResult(t *testing.T, rpc jsonRPCResponse) (mcpToolResult, map[string]any) {
	t.Helper()

	if rpc.Error != nil {
		t.Fatalf("expected MCP tool result, got JSON-RPC error %+v", rpc.Error)
	}

	raw, err := json.Marshal(rpc.Result)
	if err != nil {
		t.Fatalf("marshal rpc.Result: %v", err)
	}

	var tr mcpToolResult
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("unmarshal mcpToolResult: %v", err)
	}

	if len(tr.Content) == 0 {
		t.Fatalf("empty tool content in %+v", tr)
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(tr.Content[0].Text), &payload); err != nil {
		t.Fatalf("unmarshal tool content JSON %q: %v", tr.Content[0].Text, err)
	}

	return tr, payload
}

func assertApplyErrorCode(t *testing.T, tr mcpToolResult, payload map[string]any, wantCode, wantOutcome string) {
	t.Helper()

	if !tr.IsError {
		t.Fatalf("expected isError=true, got payload=%v", payload)
	}

	if gotOutcome, _ := payload["outcome"].(string); wantOutcome != "" && gotOutcome != wantOutcome {
		t.Fatalf("outcome = %q, want %q (payload=%v)", gotOutcome, wantOutcome, payload)
	}

	errObj, _ := payload["error"].(map[string]any)
	if gotCode, _ := errObj["code"].(string); gotCode != wantCode {
		t.Fatalf("error.code = %q, want %q (payload=%v)", gotCode, wantCode, payload)
	}
}

func TestSecurityMutation29_DelegatedLeaseSingleWrite(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"sqlite", "memory"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()

			t.Run("29_1_all_ten_compiled_google_write_ops", func(t *testing.T) {
				t.Parallel()

				h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				h.enrollGoogleVaultGrant(ctx, []string{"drive_file", "tasks"}, false)

				allTen := []struct {
					op       string
					wantHost string
					args     map[string]any
					body     map[string]any
					useTool  bool
				}{
					{
						op:       "docs.documents.create",
						wantHost: "docs.googleapis.com",
						body:     map[string]any{"title": "Case29 Doc"},
						useTool:  false,
					},
					{
						op:       "docs.documents.batchUpdate",
						wantHost: "docs.googleapis.com",
						args:     map[string]any{"documentId": "doc-29-id"},
						body: map[string]any{
							"requests": []any{
								map[string]any{
									"insertText": map[string]any{
										"text":     "hello",
										"location": map[string]any{"index": 1},
									},
								},
							},
						},
						useTool: true,
					},
					{
						op:       "sheets.spreadsheets.create",
						wantHost: "sheets.googleapis.com",
						body:     map[string]any{"properties": map[string]any{"title": "Case29 Sheet"}},
						useTool:  false,
					},
					{
						op:       "sheets.spreadsheets.batchUpdate",
						wantHost: "sheets.googleapis.com",
						args:     map[string]any{"spreadsheetId": "sheet-29-id"},
						body: map[string]any{
							"requests": []any{
								map[string]any{
									"addSheet": map[string]any{
										"properties": map[string]any{"title": "Tab29"},
									},
								},
							},
						},
						useTool: true,
					},
					{
						op:       "sheets.spreadsheets.values.update",
						wantHost: "sheets.googleapis.com",
						args: map[string]any{
							"spreadsheetId":    "sheet-29-id",
							"range":            "Sheet1!A1:B1",
							"valueInputOption": "RAW",
						},
						body: map[string]any{
							"values":         []any{[]any{"k", 29}},
							"majorDimension": "ROWS",
						},
						useTool: false,
					},
					{
						op:       "sheets.spreadsheets.values.append",
						wantHost: "sheets.googleapis.com",
						args: map[string]any{
							"spreadsheetId":    "sheet-29-id",
							"range":            "Sheet1!A1:B1",
							"valueInputOption": "RAW",
							"insertDataOption": "INSERT_ROWS",
						},
						body: map[string]any{
							"values": []any{[]any{"row", true}},
						},
						useTool: true,
					},
					{
						op:       "slides.presentations.create",
						wantHost: "slides.googleapis.com",
						body:     map[string]any{"title": "Case29 Deck"},
						useTool:  false,
					},
					{
						op:       "slides.presentations.batchUpdate",
						wantHost: "slides.googleapis.com",
						args:     map[string]any{"presentationId": "deck-29-id"},
						body: map[string]any{
							"requests": []any{
								map[string]any{
									"replaceAllText": map[string]any{
										"containsText": map[string]any{"text": "OLD", "matchCase": true},
										"replaceText":  "NEW",
									},
								},
							},
						},
						useTool: true,
					},
					{
						op:       "tasks.tasks.insert",
						wantHost: "tasks.googleapis.com",
						args:     map[string]any{"tasklist": "@default"},
						body: map[string]any{
							"title":  "Case29 Task",
							"notes":  "note",
							"due":    "2026-12-20T00:00:00Z",
							"status": "needsAction",
						},
						useTool: false,
					},
					{
						op:       "tasks.tasks.patch",
						wantHost: "tasks.googleapis.com",
						args:     map[string]any{"tasklist": "@default", "task": "task-29-id"},
						body:     map[string]any{"status": "completed"},
						useTool:  true,
					},
				}

				if len(allTen) != len(writepolicy.Operations()) {
					t.Fatalf("test covers %d ops, policy has %d", len(allTen), len(writepolicy.Operations()))
				}

				for idx, tc := range allTen {
					brokerJWT, _, _ := h.issueBrokerFamily(ctx, fmt.Sprintf("cli-29-1-%d", idx), []string{scopeRead, scopeWrite}, 24*time.Hour)
					sessID := h.mcpInit(ctx, brokerJWT)

					wr := map[string]any{"op": tc.op, "body": tc.body}
					if tc.args != nil {
						wr["args"] = tc.args
					}

					propPayload := map[string]any{
						"provider":      "google",
						"account":       "lease-write-alice@example.test",
						"allowed_ops":   []string{tc.op},
						"duration_s":    600,
						"write_request": wr,
					}

					var propResp leaseProposalCreateHTTPResponse

					if tc.useTool {
						code, rpc := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitLeaseRequest, propPayload)
						if code != http.StatusOK || rpc.Error != nil {
							t.Fatalf("op %s workit_lease_request failed: code=%d err=%+v", tc.op, code, rpc.Error)
						}

						tr, _ := decodeApplyToolResult(t, rpc)
						if tr.IsError {
							t.Fatalf("op %s workit_lease_request isError: %s", tc.op, tr.Content[0].Text)
						}

						if err := json.Unmarshal([]byte(tr.Content[0].Text), &propResp); err != nil {
							t.Fatalf("decode tool proposal %s: %v", tc.op, err)
						}
					} else {
						rawBody, _ := json.Marshal(propPayload)
						req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawBody))
						req.Header.Set("Authorization", "Bearer "+brokerJWT)

						rec := httptest.NewRecorder()
						h.srv.Handler().ServeHTTP(rec, req)

						if rec.Code != http.StatusCreated {
							t.Fatalf("op %s POST /leases/v1/proposals = %d (%s)", tc.op, rec.Code, rec.Body.String())
						}

						if err := json.Unmarshal(rec.Body.Bytes(), &propResp); err != nil {
							t.Fatalf("decode HTTP proposal %s: %v", tc.op, err)
						}
					}

					if propResp.MaxCalls != 1 || propResp.WritePreview == nil || propResp.WritePreview.Op != tc.op {
						t.Fatalf("op %s unexpected proposal response: %+v", tc.op, propResp)
					}

					if !strings.HasPrefix(propResp.WritePreview.URLTemplate, "https://") ||
						propResp.WritePreview.CanonicalBody == "" ||
						propResp.WritePreview.BodyBytes != len(propResp.WritePreview.CanonicalBody) {
						t.Fatalf("op %s incomplete write_preview: %+v", tc.op, propResp.WritePreview)
					}

					wantBodySum := sha256.Sum256([]byte(propResp.WritePreview.CanonicalBody))
					if propResp.WritePreview.BodySHA256 != hex.EncodeToString(wantBodySum[:]) {
						t.Fatalf("op %s write_preview canonical_body digest mismatch", tc.op)
					}

					if !strings.Contains(propResp.DisclosureSummary, "Explicit one-write approval only") ||
						!strings.Contains(propResp.DisclosureSummary, "App op constraints may be narrower than provider OAuth permissions.") {
						t.Fatalf("op %s disclosure_summary missing required wording: %q", tc.op, propResp.DisclosureSummary)
					}

					// Approve at /unlock (lookup -> offer -> approve).
					summary, appCode, appBody := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1)
					if appCode != http.StatusCreated || summary.MaxCalls != 1 || len(summary.AllowedOps) != 1 || summary.AllowedOps[0] != tc.op {
						t.Fatalf("op %s approve = %d (%s) summary=%+v", tc.op, appCode, appBody, summary)
					}

					// tools/list on active write lease exposes workit_apply and hides read tools & non-catalog writes.
					listReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
					listReq.Header.Set("Authorization", "Bearer "+brokerJWT)
					listReq.Header.Set(headerMCPSessionID, sessID)

					listRec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(listRec, listReq)

					if !strings.Contains(listRec.Body.String(), toolNameWorkitApply) {
						t.Fatalf("op %s tools/list missing workit_apply on active write lease: %s", tc.op, listRec.Body.String())
					}

					for _, hidden := range []string{toolGmailSearch, toolNameWorkitRead, "gmail_send", "calendar_create_event"} {
						if strings.Contains(listRec.Body.String(), `"`+hidden+`"`) {
							t.Fatalf("op %s tools/list leaked %q on active write lease", tc.op, hidden)
						}
					}

					// Read tool on active write lease MUST be denied without consuming the single write call.
					_, readOnWriteResp := h.mcpCall(ctx, brokerJWT, sessID, toolGmailSearch, map[string]any{"query": "in:inbox"})
					if readOnWriteResp.Error == nil || readOnWriteResp.Error.Code != -32003 {
						t.Fatalf("op %s read tool on write lease = %+v, want -32003", tc.op, readOnWriteResp)
					}

					// Dry run MUST validate & succeed with 0 upstream HTTP calls and 0 calls consumed.
					callsBefore := h.writeCalls.Load()

					applyArgs := map[string]any{"op": tc.op, "body": tc.body, "dry_run": true}
					if tc.args != nil {
						applyArgs["args"] = tc.args
					}

					_, dryRPC := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitApply, applyArgs)
					dryTR, dryPayload := decodeApplyToolResult(t, dryRPC)

					if dryTR.IsError || dryPayload["authorized"] != true || dryPayload["dry_run"] != true {
						t.Fatalf("op %s dry_run failed: isError=%v payload=%v", tc.op, dryTR.IsError, dryPayload)
					}

					if h.writeCalls.Load() != callsBefore {
						t.Fatalf("op %s dry_run dispatched upstream write!", tc.op)
					}

					activeMid := h.srv.leases.ListOwnerLeases(h.tenant)
					if len(activeMid) != 1 || activeMid[0].UsedCalls != 0 {
						t.Fatalf("op %s after dry_run active leases = %+v, want 1 active with 0 used", tc.op, activeMid)
					}

					// Live write MUST dispatch EXACTLY 1 host-pinned HTTP request and immediately evict lease.
					applyArgs["dry_run"] = false

					_, liveRPC := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitApply, applyArgs)
					liveTR, livePayload := decodeApplyToolResult(t, liveRPC)

					if liveTR.IsError || livePayload["outcome"] != outcomeApplied || livePayload["op"] != tc.op {
						t.Fatalf("op %s live write failed: isError=%v payload=%v", tc.op, liveTR.IsError, livePayload)
					}

					if delta := h.writeCalls.Load() - callsBefore; delta != 1 {
						t.Fatalf("op %s upstream write count = %d, want exactly 1", tc.op, delta)
					}

					h.writeMu.Lock()
					gotReq := h.lastWriteReq
					h.writeMu.Unlock()

					if gotReq == nil || gotReq.Host != tc.wantHost || gotReq.Scheme != httpsScheme || gotReq.HasGetBody || gotReq.Authorization != "Bearer goog-write-at-1" {
						t.Fatalf("op %s captured write req = %+v, want host=%s https GetBody=false Bearer", tc.op, gotReq, tc.wantHost)
					}

					if activeAfter := h.srv.leases.ListOwnerLeases(h.tenant); len(activeAfter) != 0 {
						t.Fatalf("op %s write lease not evicted after single use: %+v", tc.op, activeAfter)
					}

					// Second attempt MUST fail closed with unlock_required and 0 extra upstream calls.
					_, replayRPC := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitApply, applyArgs)
					replayTR, replayPayload := decodeApplyToolResult(t, replayRPC)
					assertApplyErrorCode(t, replayTR, replayPayload, errCodeLeaseUnlockRequired, outcomeNotSent)

					if h.writeCalls.Load() != callsBefore+1 {
						t.Fatalf("op %s replay triggered extra upstream call!", tc.op)
					}
				}
			})

			t.Run("29_2_exact_preview_body_target_op_account_binding", func(t *testing.T) {
				t.Parallel()

				h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				h.enrollGoogleVaultGrant(ctx, []string{"drive_file", "tasks"}, false)

				brokerJWT, _, _ := h.issueBrokerFamily(ctx, "cli-29-2", []string{scopeRead, scopeWrite}, 24*time.Hour)
				sessID := h.mcpInit(ctx, brokerJWT)

				origArgs := map[string]any{
					"spreadsheetId":    "sheet-exact-1",
					"range":            "Sheet1!A1:B1",
					"valueInputOption": "RAW",
				}
				origBody := map[string]any{"values": []any{[]any{"alpha", "beta"}}}

				rawProp, _ := json.Marshal(map[string]any{
					"provider":    "google",
					"account":     "lease-write-alice@example.test",
					"allowed_ops": []string{"sheets.spreadsheets.values.update"},
					"duration_s":  600,
					"write_request": map[string]any{
						"op":   "sheets.spreadsheets.values.update",
						"args": origArgs,
						"body": origBody,
					},
				})
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawProp))
				pReq.Header.Set("Authorization", "Bearer "+brokerJWT)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				if pRec.Code != http.StatusCreated {
					t.Fatalf("proposal = %d (%s)", pRec.Code, pRec.Body.String())
				}

				var propResp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &propResp)

				if _, c, b := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", c, b)
				}

				mismatches := []struct {
					name string
					args map[string]any
				}{
					{
						name: "one_byte_body_mutation",
						args: map[string]any{
							"op":   "sheets.spreadsheets.values.update",
							"args": origArgs,
							"body": map[string]any{"values": []any{[]any{"alpha", "betb"}}},
						},
					},
					{
						name: "changed_path_arg",
						args: map[string]any{
							"op": "sheets.spreadsheets.values.update",
							"args": map[string]any{
								"spreadsheetId":    "sheet-exact-2",
								"range":            "Sheet1!A1:B1",
								"valueInputOption": "RAW",
							},
							"body": origBody,
						},
					},
					{
						name: "changed_query_arg",
						args: map[string]any{
							"op": "sheets.spreadsheets.values.update",
							"args": map[string]any{
								"spreadsheetId":    "sheet-exact-1",
								"range":            "Sheet1!A1:B1",
								"valueInputOption": "USER_ENTERED",
							},
							"body": origBody,
						},
					},
					{
						name: "different_compiled_op",
						args: map[string]any{
							"op":   "docs.documents.create",
							"body": map[string]any{"title": "Other"},
						},
					},
					{
						name: "different_account",
						args: map[string]any{
							"account": "other@example.test",
							"op":      "sheets.spreadsheets.values.update",
							"args":    origArgs,
							"body":    origBody,
						},
					},
				}

				for _, mc := range mismatches {
					for _, dryRun := range []bool{true, false} {
						callArgs := make(map[string]any, len(mc.args)+1)
						for k, v := range mc.args {
							callArgs[k] = v
						}

						callArgs["dry_run"] = dryRun

						_, rpc := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitApply, callArgs)
						tr, payload := decodeApplyToolResult(t, rpc)
						assertApplyErrorCode(t, tr, payload, applyErrPolicyDenied, outcomeNotSent)
					}
				}

				// Local invalid body validation failure MUST also consume 0 calls and preserve the active lease.
				_, badRPC := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitApply, map[string]any{
					"op":      "sheets.spreadsheets.values.update",
					"args":    origArgs,
					"body":    map[string]any{"values": []any{[]any{"ok"}}, "unknownKey": true},
					"dry_run": false,
				})
				badTR, badPayload := decodeApplyToolResult(t, badRPC)
				assertApplyErrorCode(t, badTR, badPayload, errCodeInvalidArguments, outcomeNotSent)

				if h.writeCalls.Load() != 0 {
					t.Fatalf("mismatched/invalid calls dispatched %d upstream writes, want 0", h.writeCalls.Load())
				}

				// Exact matching live call MUST still succeed once!
				_, okRPC := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitApply, map[string]any{
					"op":      "sheets.spreadsheets.values.update",
					"args":    origArgs,
					"body":    origBody,
					"dry_run": false,
				})
				okTR, okPayload := decodeApplyToolResult(t, okRPC)

				if okTR.IsError || okPayload["outcome"] != outcomeApplied {
					t.Fatalf("exact match after mismatches failed: isError=%v payload=%v", okTR.IsError, okPayload)
				}

				if h.writeCalls.Load() != 1 {
					t.Fatalf("expected exactly 1 upstream write, got %d", h.writeCalls.Load())
				}

				evs := waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventDenied)
				deniedFound := false

				for _, ev := range evs {
					if ev.Event == LeaseEventDenied && ev.Reason == applyErrPolicyDenied {
						deniedFound = true
					}
				}

				if !deniedFound {
					t.Fatalf("expected denied audit event with policy_denied, got %+v", evs)
				}
			})

			t.Run("29_3_gate_readonly_scope_and_sealed_unbound", func(t *testing.T) {
				t.Parallel()

				writeProposalBody := `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"Gated"}}}`

				// 29.3a EnableDelegatedLeaseWrites=false -> write proposal rejected (403) & write_request omitted from tool schema.
				hOff := newLeaseWriteTestHarness(ctx, t, backend, false, false)
				hOff.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				jwtOff, _, _ := hOff.issueBrokerFamily(ctx, "cli-29-3a", []string{scopeRead, scopeWrite}, 24*time.Hour)
				reqOff := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(writeProposalBody))
				reqOff.Header.Set("Authorization", "Bearer "+jwtOff)

				recOff := httptest.NewRecorder()
				hOff.srv.Handler().ServeHTTP(recOff, reqOff)

				if recOff.Code != http.StatusForbidden {
					t.Fatalf("write proposal with EnableDelegatedLeaseWrites=false = %d (%s), want 403", recOff.Code, recOff.Body.String())
				}

				sessOff := hOff.mcpInit(ctx, jwtOff)
				listOffReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
				listOffReq.Header.Set("Authorization", "Bearer "+jwtOff)
				listOffReq.Header.Set(headerMCPSessionID, sessOff)

				listOffRec := httptest.NewRecorder()
				hOff.srv.Handler().ServeHTTP(listOffRec, listOffReq)

				if strings.Contains(listOffRec.Body.String(), `"write_request"`) {
					t.Fatalf("tools/list exposed write_request when EnableDelegatedLeaseWrites=false")
				}

				// Non-lease-bound sealed account attempting workit_apply MUST return unlock_required and NEVER fall back to shared.
				if err := hOff.store.Put(ctx, StoredCredential{
					Tenant:          hOff.tenant,
					Provider:        ProviderGoogle,
					Account:         "shared-write@example.test",
					Scopes:          []string{writepolicy.ScopeDriveFile},
					ConfirmedScopes: []string{writepolicy.ScopeDriveFile},
					RefreshToken:    "shared-rt-1",
					UpdatedAt:       hOff.currentTime(),
				}); err != nil {
					t.Fatalf("seed shared cred: %v", err)
				}

				_, sealedRPC := hOff.mcpCall(ctx, jwtOff, sessOff, toolNameWorkitApply, map[string]any{
					"account": "lease-write-alice@example.test",
					"op":      "docs.documents.create",
					"body":    map[string]any{"title": "Sealed Unbound"},
					"dry_run": false,
				})
				sealedTR, sealedPayload := decodeApplyToolResult(t, sealedRPC)
				assertApplyErrorCode(t, sealedTR, sealedPayload, errCodeLeaseUnlockRequired, outcomeNotSent)

				// 29.3b ReadOnly=true (even with EnableDelegatedLeaseWrites=true!) -> proposal rejected, workit_apply hidden & denied.
				hRO := newLeaseWriteTestHarness(ctx, t, backend, true, true)
				hRO.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				jwtRO, _, _ := hRO.issueBrokerFamily(ctx, "cli-29-3b", []string{scopeRead, scopeWrite}, 24*time.Hour)
				reqRO := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(writeProposalBody))
				reqRO.Header.Set("Authorization", "Bearer "+jwtRO)

				recRO := httptest.NewRecorder()
				hRO.srv.Handler().ServeHTTP(recRO, reqRO)

				if recRO.Code != http.StatusForbidden {
					t.Fatalf("write proposal on ReadOnly server = %d (%s), want 403", recRO.Code, recRO.Body.String())
				}

				sessRO := hRO.mcpInit(ctx, jwtRO)
				listROReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
				listROReq.Header.Set("Authorization", "Bearer "+jwtRO)
				listROReq.Header.Set(headerMCPSessionID, sessRO)

				listRORec := httptest.NewRecorder()
				hRO.srv.Handler().ServeHTTP(listRORec, listROReq)

				if strings.Contains(listRORec.Body.String(), toolNameWorkitApply) || strings.Contains(listRORec.Body.String(), `"write_request"`) {
					t.Fatalf("ReadOnly server leaked workit_apply or write_request in tools/list")
				}

				_, applyRO := hRO.mcpCall(ctx, jwtRO, sessRO, toolNameWorkitApply, map[string]any{
					"op":      "docs.documents.create",
					"body":    map[string]any{"title": "Blocked"},
					"dry_run": false,
				})
				if applyRO.Error == nil || applyRO.Error.Code != -32003 {
					t.Fatalf("workit_apply on ReadOnly server = %+v, want -32003", applyRO)
				}

				// 29.3c Read-only broker token (workit:read only, missing workit:write) -> rejected on HTTP, tool, and workit_apply.
				hOn := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				hOn.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				jwtReadOnly, _, _ := hOn.issueBrokerFamily(ctx, "cli-29-3c", []string{scopeRead}, 24*time.Hour)
				reqScope := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(writeProposalBody))
				reqScope.Header.Set("Authorization", "Bearer "+jwtReadOnly)

				recScope := httptest.NewRecorder()
				hOn.srv.Handler().ServeHTTP(recScope, reqScope)

				if recScope.Code != http.StatusForbidden || !strings.Contains(recScope.Body.String(), errCodeInsufficientScope) {
					t.Fatalf("read-only broker token write proposal = %d (%s), want 403 insufficient_scope", recScope.Code, recScope.Body.String())
				}

				sessReadOnly := hOn.mcpInit(ctx, jwtReadOnly)
				_, toolScopeRPC := hOn.mcpCall(ctx, jwtReadOnly, sessReadOnly, toolNameWorkitLeaseRequest, map[string]any{
					"provider":      "google",
					"account":       "lease-write-alice@example.test",
					"allowed_ops":   []string{"docs.documents.create"},
					"write_request": map[string]any{"op": "docs.documents.create", "body": map[string]any{"title": "NoScope"}},
				})
				toolScopeTR, toolScopePayload := decodeApplyToolResult(t, toolScopeRPC)

				if !toolScopeTR.IsError || toolScopePayload[leaseFieldError] != errCodeInsufficientScope {
					t.Fatalf("workit_lease_request without workit:write = %+v, want insufficient_scope", toolScopePayload)
				}

				_, applyScopeRPC := hOn.mcpCall(ctx, jwtReadOnly, sessReadOnly, toolNameWorkitApply, map[string]any{
					"op":      "docs.documents.create",
					"body":    map[string]any{"title": "NoScope"},
					"dry_run": false,
				})
				if applyScopeRPC.Error == nil || applyScopeRPC.Error.Code != -32003 {
					t.Fatalf("workit_apply without workit:write = %+v, want -32003", applyScopeRPC)
				}
			})

			t.Run("29_4_no_m365_writes_no_non_catalog_no_multicall_no_readonly_fallback", func(t *testing.T) {
				t.Parallel()

				h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				h.enrollGoogleVaultGrant(ctx, []string{"drive_file", "gmail"}, false)

				// Also seed a standing shared Google write credential on the same tenant to prove ZERO shared fallback!
				if err := h.store.Put(ctx, StoredCredential{
					Tenant:          h.tenant,
					Provider:        ProviderGoogle,
					Account:         "shared-write-alice@example.test",
					Scopes:          []string{writepolicy.ScopeDriveFile},
					ConfirmedScopes: []string{writepolicy.ScopeDriveFile},
					RefreshToken:    "shared-write-rt",
					UpdatedAt:       h.currentTime(),
				}); err != nil {
					t.Fatalf("put shared write cred: %v", err)
				}

				badProposals := []struct {
					name string
					body string
				}{
					{"m365_write", `{"provider":"m365","account":"u@contoso.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"gmail_send", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["gmail_send"],"write_request":{"op":"gmail_send","body":{"to":"a@example.test","subject":"s","body":"b"}}}`},
					{"calendar_create_event", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["calendar_create_event"],"write_request":{"op":"calendar_create_event","body":{"summary":"s"}}}`},
					{"docx_replace", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["workit_docx_track_replace"],"write_request":{"op":"workit_docx_track_replace","body":{"artifact_id":"a1"}}}`},
					{"unknown_op", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["drive.files.delete"],"write_request":{"op":"drive.files.delete","body":{"title":"No"}}}`},
					{"max_calls_2", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"max_calls":2,"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"max_calls_null", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"max_calls":null,"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"mixed_read_and_write", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["gmail_search","docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"two_write_ops", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create","slides.presentations.create"],"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"caller_supplied_write_constraint", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"resource_constraints":{"write_op":"docs.documents.create"},"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"read_constraint_on_write", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"resource_constraints":{"label":"INBOX"},"write_request":{"op":"docs.documents.create","body":{"title":"No"}}}`},
					{"write_constraint_on_readonly", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["gmail_search"],"resource_constraints":{"write_op":"docs.documents.create"}}`},
					{"write_op_without_write_request", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"]}`},
					{"duplicate_key_in_write_body", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"A","title":"B"}}}`},
					{"unknown_field_in_write_request", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"A"},"extra":1}}`},
					{"null_write_request", `{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["gmail_search"],"write_request":null}`},
				}

				for _, tc := range badProposals {
					jwt, _, famID := h.issueBrokerFamily(ctx, "cli-29-4-"+tc.name, []string{scopeRead, scopeWrite}, 24*time.Hour)
					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", strings.NewReader(tc.body))
					req.Header.Set("Authorization", "Bearer "+jwt)

					rec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(rec, req)
					h.srv.leases.RevokeByFamily(famID, "cleanup")

					if rec.Code != http.StatusBadRequest {
						t.Fatalf("bad proposal %s = %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
					}
				}

				// Active READ-ONLY lease attempting workit_apply (both dry_run=true and dry_run=false)
				// MUST be rejected with policy_denied and NEVER fall back to shared storage!
				roJWT, _, _ := h.issueBrokerFamily(ctx, "cli-29-4-ro", []string{scopeRead, scopeWrite}, 24*time.Hour)
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["gmail_search"],"duration_s":600,"max_calls":5}`))
				pReq.Header.Set("Authorization", "Bearer "+roJWT)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				if pRec.Code != http.StatusCreated {
					t.Fatalf("readonly proposal = %d (%s)", pRec.Code, pRec.Body.String())
				}

				var roProp leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &roProp)

				if _, c, b := h.approveProposalEndToEnd(ctx, roProp.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve readonly = %d (%s)", c, b)
				}

				roSess := h.mcpInit(ctx, roJWT)

				for _, dryRun := range []bool{true, false} {
					for _, targetAcct := range []string{"lease-write-alice@example.test", "shared-write-alice@example.test"} {
						_, rpc := h.mcpCall(ctx, roJWT, roSess, toolNameWorkitApply, map[string]any{
							"account": targetAcct,
							"op":      "docs.documents.create",
							"body":    map[string]any{"title": "Blocked on RO Lease"},
							"dry_run": dryRun,
						})
						tr, payload := decodeApplyToolResult(t, rpc)
						assertApplyErrorCode(t, tr, payload, applyErrPolicyDenied, outcomeNotSent)
					}
				}

				if h.writeCalls.Load() != 0 {
					t.Fatalf("readonly lease dispatched %d upstream writes, want 0", h.writeCalls.Load())
				}
			})

			t.Run("29_5_confirmed_scopes_and_google_refresh_narrowing", func(t *testing.T) {
				t.Parallel()

				// 29.5a Vault grant with readonly confirmed scopes -> approval fails closed (403 missing_scope).
				hROGrant := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				hROGrant.writeMu.Lock()
				hROGrant.authCodeScopes = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/drive.readonly"
				hROGrant.writeMu.Unlock()
				hROGrant.enrollGoogleVaultGrant(ctx, []string{"gmail", "drive"}, true)

				jwtA, _, _ := hROGrant.issueBrokerFamily(ctx, "cli-29-5a", []string{scopeRead, scopeWrite}, 24*time.Hour)
				pReqA := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"NoWriteScope"}}}`))
				pReqA.Header.Set("Authorization", "Bearer "+jwtA)

				pRecA := httptest.NewRecorder()
				hROGrant.srv.Handler().ServeHTTP(pRecA, pReqA)

				if pRecA.Code != http.StatusCreated {
					t.Fatalf("proposal 29.5a = %d (%s)", pRecA.Code, pRecA.Body.String())
				}

				var propA leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRecA.Body.Bytes(), &propA)

				_, appCodeA, appBodyA := hROGrant.approveProposalEndToEnd(ctx, propA.PairingRef, 1, 1)
				if appCodeA != http.StatusForbidden || !strings.Contains(appBodyA, applyErrMissingScope) || !strings.Contains(appBodyA, "hint") {
					t.Fatalf("readonly vault grant approval = %d (%s), want 403 missing_scope with hint", appCodeA, appBodyA)
				}

				if hROGrant.refreshCalls.Load() != 0 || len(hROGrant.srv.leases.ListOwnerLeases(hROGrant.tenant)) != 0 {
					t.Fatalf("readonly vault grant triggered refresh (%d) or published lease!", hROGrant.refreshCalls.Load())
				}

				// 29.5b/c/d Vault grant with write confirmed scopes where Google refresh narrows, empties, or returns non-string scope -> 403 grant_changed!
				narrowCases := []struct {
					name         string
					refreshScope string
				}{
					{"narrowed_to_readonly", `"https://www.googleapis.com/auth/drive.readonly"`},
					{"explicit_empty_string", `""`},
					{"non_string_number", `12345`},
					{"non_string_null", `null`},
				}

				for _, nc := range narrowCases {
					hN := newLeaseWriteTestHarness(ctx, t, backend, true, false)
					hN.enrollGoogleVaultGrant(ctx, []string{"drive_file", "tasks"}, false)

					hN.writeMu.Lock()
					hN.refreshScopeSet = true
					hN.refreshScopeRawJSON = nc.refreshScope
					hN.writeMu.Unlock()

					jwtN, _, _ := hN.issueBrokerFamily(ctx, "cli-29-5-"+nc.name, []string{scopeRead, scopeWrite}, 24*time.Hour)
					pReqN := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
						strings.NewReader(`{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"Narrowed"}}}`))
					pReqN.Header.Set("Authorization", "Bearer "+jwtN)

					pRecN := httptest.NewRecorder()
					hN.srv.Handler().ServeHTTP(pRecN, pReqN)

					if pRecN.Code != http.StatusCreated {
						t.Fatalf("proposal %s = %d (%s)", nc.name, pRecN.Code, pRecN.Body.String())
					}

					var propN leaseProposalCreateHTTPResponse
					_ = json.Unmarshal(pRecN.Body.Bytes(), &propN)

					_, appCodeN, appBodyN := hN.approveProposalEndToEnd(ctx, propN.PairingRef, 1, 1)
					if appCodeN != http.StatusForbidden || !strings.Contains(appBodyN, applyErrGrantChanged) {
						t.Fatalf("narrow case %s approval = %d (%s), want 403 grant_changed", nc.name, appCodeN, appBodyN)
					}

					if len(hN.srv.leases.ListOwnerLeases(hN.tenant)) != 0 || hN.writeCalls.Load() != 0 {
						t.Fatalf("narrow case %s published lease or dispatched writes!", nc.name)
					}
				}

				// 29.5e Strictly monotonic non-widening: empty or readonly ConfirmedScopes MUST NEVER widen
				// even if Google refresh returns write scopes matching RequestedScopes!
				hMono := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				hMono.writeMu.Lock()
				hMono.refreshScopeSet = true
				hMono.refreshScopeRawJSON = `"https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/gmail.readonly"`
				hMono.writeMu.Unlock()

				resEmpty, errEmpty := hMono.srv.custody.exchangeGoogleRefresh(ctx, grantseal.GrantBinding{
					Provider:        string(ProviderGoogle),
					RequestedScopes: []string{"https://www.googleapis.com/auth/drive.file"},
					ConfirmedScopes: nil,
				}, "mock-refresh-token")
				if errEmpty != nil {
					t.Fatalf("exchangeGoogleRefresh empty confirmed: %v", errEmpty)
				}

				if !resEmpty.HasReturnedScopes || len(resEmpty.ConfirmedScopes) != 0 {
					t.Fatalf("empty confirmed scopes widened on refresh: %+v", resEmpty.ConfirmedScopes)
				}

				resReadOnly, errRO := hMono.srv.custody.exchangeGoogleRefresh(ctx, grantseal.GrantBinding{
					Provider:        string(ProviderGoogle),
					RequestedScopes: []string{"https://www.googleapis.com/auth/drive.file", "https://www.googleapis.com/auth/gmail.readonly"},
					ConfirmedScopes: []string{"https://www.googleapis.com/auth/gmail.readonly"},
				}, "mock-refresh-token")
				if errRO != nil {
					t.Fatalf("exchangeGoogleRefresh readonly confirmed: %v", errRO)
				}

				if len(resReadOnly.ConfirmedScopes) != 1 || resReadOnly.ConfirmedScopes[0] != "https://www.googleapis.com/auth/gmail.readonly" {
					t.Fatalf("readonly confirmed scopes widened on refresh: %+v", resReadOnly.ConfirmedScopes)
				}
			})

			t.Run("29_6_no_retry_no_redirects_timeout_and_reconciliation", func(t *testing.T) {
				t.Parallel()

				errCases := []struct {
					name        string
					applyTime   time.Duration
					wantOutcome string
					wantCode    string
					wantRecon   bool
					respFn      func(req *http.Request, body []byte) (*http.Response, error)
				}{
					{
						name:        "upstream_500",
						wantOutcome: outcomeUnknown,
						wantCode:    applyErrUpstreamError,
						wantRecon:   true,
						respFn: func(*http.Request, []byte) (*http.Response, error) {
							return jsonHTTPResponse(http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": 500, "status": "INTERNAL"}}), nil
						},
					},
					{
						name:        "upstream_503",
						wantOutcome: outcomeUnknown,
						wantCode:    applyErrUpstreamError,
						wantRecon:   true,
						respFn: func(*http.Request, []byte) (*http.Response, error) {
							return jsonHTTPResponse(http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"code": 503, "status": "UNAVAILABLE"}}), nil
						},
					},
					{
						name:        "upstream_429",
						wantOutcome: outcomeRejected,
						wantCode:    applyErrRateLimited,
						wantRecon:   false,
						respFn: func(*http.Request, []byte) (*http.Response, error) {
							return jsonHTTPResponse(http.StatusTooManyRequests, map[string]any{"error": map[string]any{"code": 429, "status": "RESOURCE_EXHAUSTED"}}), nil
						},
					},
					{
						name:        "upstream_401",
						wantOutcome: outcomeRejected,
						wantCode:    applyErrUnauthenticated,
						wantRecon:   false,
						respFn: func(*http.Request, []byte) (*http.Response, error) {
							return jsonHTTPResponse(http.StatusUnauthorized, map[string]any{"error": map[string]any{"code": 401, "status": "UNAUTHENTICATED"}}), nil
						},
					},
					{
						name:        "transport_drop",
						wantOutcome: outcomeUnknown,
						wantCode:    applyErrTransport,
						wantRecon:   true,
						respFn: func(*http.Request, []byte) (*http.Response, error) {
							return nil, io.ErrUnexpectedEOF
						},
					},
					{
						name:        "upstream_timeout",
						applyTime:   40 * time.Millisecond,
						wantOutcome: outcomeUnknown,
						wantCode:    applyErrTimeout,
						wantRecon:   true,
						respFn: func(req *http.Request, _ []byte) (*http.Response, error) {
							<-req.Context().Done()
							return nil, req.Context().Err()
						},
					},
					{
						name:        "upstream_302_redirect",
						wantOutcome: outcomeUnknown,
						wantCode:    applyErrRedirectBlocked,
						wantRecon:   true,
						respFn: func(*http.Request, []byte) (*http.Response, error) {
							return &http.Response{
								StatusCode: http.StatusFound,
								Header:     http.Header{"Location": []string{"https://evil.example.test/steal"}},
								Body:       io.NopCloser(strings.NewReader("")),
							}, nil
						},
					},
				}

				for _, ec := range errCases {
					h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
					if ec.applyTime > 0 {
						h.srv.tools.applyTimeout = ec.applyTime
					}

					h.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

					h.writeMu.Lock()
					h.writeRespFn = ec.respFn
					h.writeMu.Unlock()

					jwt, _, _ := h.issueBrokerFamily(ctx, "cli-29-6-"+ec.name, []string{scopeRead, scopeWrite}, 24*time.Hour)
					sessID := h.mcpInit(ctx, jwt)

					pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
						strings.NewReader(`{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"ErrCase"}}}`))
					pReq.Header.Set("Authorization", "Bearer "+jwt)

					pRec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(pRec, pReq)

					var prop leaseProposalCreateHTTPResponse
					_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

					if _, c, b := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1); c != http.StatusCreated {
						t.Fatalf("%s approve = %d (%s)", ec.name, c, b)
					}

					_, rpc := h.mcpCall(ctx, jwt, sessID, toolNameWorkitApply, map[string]any{
						"op":      "docs.documents.create",
						"body":    map[string]any{"title": "ErrCase"},
						"dry_run": false,
					})
					tr, payload := decodeApplyToolResult(t, rpc)
					assertApplyErrorCode(t, tr, payload, ec.wantCode, ec.wantOutcome)

					if ec.wantRecon {
						errObj, _ := payload["error"].(map[string]any)
						msg, _ := errObj["message"].(string)

						if !strings.Contains(msg, reconcileReadGuidance) {
							t.Fatalf("%s message = %q, want reconciliation guidance", ec.name, msg)
						}
					}

					if got := h.writeCalls.Load(); got != 1 {
						t.Fatalf("%s upstream attempts = %d, want EXACTLY 1 (zero retries!)", ec.name, got)
					}

					if len(h.srv.leases.ListOwnerLeases(h.tenant)) != 0 {
						t.Fatalf("%s lease still active after failure!", ec.name)
					}

					// Subsequent retry MUST return unlock_required with 0 extra calls.
					_, retryRPC := h.mcpCall(ctx, jwt, sessID, toolNameWorkitApply, map[string]any{
						"op":      "docs.documents.create",
						"body":    map[string]any{"title": "ErrCase"},
						"dry_run": false,
					})
					retryTR, retryPayload := decodeApplyToolResult(t, retryRPC)
					assertApplyErrorCode(t, retryTR, retryPayload, errCodeLeaseUnlockRequired, outcomeNotSent)

					if got := h.writeCalls.Load(); got != 1 {
						t.Fatalf("%s retry sent extra upstream call (%d)", ec.name, got)
					}
				}

				// Google refresh exchange 302 redirect MUST also be blocked (redirect_not_allowed, 1 attempt, 0 leases)!
				hRedir := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				hRedir.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				hRedir.writeMu.Lock()
				hRedir.refreshRedirect = true
				hRedir.writeMu.Unlock()

				jwtR, _, _ := hRedir.issueBrokerFamily(ctx, "cli-29-6-refredir", []string{scopeRead, scopeWrite}, 24*time.Hour)
				pReqR := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"RedirRef"}}}`))
				pReqR.Header.Set("Authorization", "Bearer "+jwtR)

				pRecR := httptest.NewRecorder()
				hRedir.srv.Handler().ServeHTTP(pRecR, pReqR)

				var propR leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRecR.Body.Bytes(), &propR)

				_, rCode, rBody := hRedir.approveProposalEndToEnd(ctx, propR.PairingRef, 1, 1)
				if rCode != http.StatusBadGateway || !strings.Contains(rBody, applyErrRedirectBlocked) {
					t.Fatalf("refresh 302 redirect = %d (%s), want 502 redirect_not_allowed", rCode, rBody)
				}

				if hRedir.refreshCalls.Load() != 1 || len(hRedir.srv.leases.ListOwnerLeases(hRedir.tenant)) != 0 {
					t.Fatalf("refresh 302 attempts=%d active=%d, want 1 and 0", hRedir.refreshCalls.Load(), len(hRedir.srv.leases.ListOwnerLeases(hRedir.tenant)))
				}
			})

			t.Run("29_7_single_dispatch_concurrency_race", func(t *testing.T) {
				t.Parallel()

				h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				h.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				h.writeMu.Lock()
				h.writeRespFn = func(req *http.Request, _ []byte) (*http.Response, error) {
					select {
					case <-time.After(15 * time.Millisecond):
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}

					return jsonHTTPResponse(http.StatusOK, defaultMockGoogleWriteResponse(req)), nil
				}
				h.writeMu.Unlock()

				jwt, _, _ := h.issueBrokerFamily(ctx, "cli-29-7-race", []string{scopeRead, scopeWrite}, 24*time.Hour)
				sessID := h.mcpInit(ctx, jwt)

				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals",
					strings.NewReader(`{"provider":"google","account":"lease-write-alice@example.test","allowed_ops":["docs.documents.create"],"write_request":{"op":"docs.documents.create","body":{"title":"RaceDoc"}}}`))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				if _, c, b := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", c, b)
				}

				const workers = 10
				startGate := make(chan struct{})

				var (
					wg       sync.WaitGroup
					okCount  atomic.Int64
					rejCount atomic.Int64
				)

				for range workers {
					wg.Add(1)

					go func() {
						defer wg.Done()

						<-startGate

						_, rpc := h.mcpCall(ctx, jwt, sessID, toolNameWorkitApply, map[string]any{
							"op":      "docs.documents.create",
							"body":    map[string]any{"title": "RaceDoc"},
							"dry_run": false,
						})
						tr, payload := decodeApplyToolResult(t, rpc)

						if !tr.IsError && payload["outcome"] == outcomeApplied {
							okCount.Add(1)
							return
						}

						errObj, _ := payload["error"].(map[string]any)
						code, _ := errObj["code"].(string)

						if code == errCodeLeaseUnlockRequired || code == applyErrCallCapExceeded {
							rejCount.Add(1)
						}
					}()
				}

				close(startGate)
				wg.Wait()

				if okCount.Load() != 1 || rejCount.Load() != workers-1 || h.writeCalls.Load() != 1 {
					t.Fatalf("concurrency race: ok=%d rej=%d upstream=%d, want 1/%d/1", okCount.Load(), rejCount.Load(), h.writeCalls.Load(), workers-1)
				}

				if len(h.srv.leases.ListOwnerLeases(h.tenant)) != 0 {
					t.Fatalf("write lease not evicted after concurrent race")
				}
			})

			t.Run("29_8_audit_zero_leakage_and_required_audit_rollback", func(t *testing.T) {
				t.Parallel()

				const (
					bodyCanary   = "audit-canary-body-29"
					docIDCanary  = "audit-canary-doc-29"
					bearerCanary = "audit-canary-bearer-29"
				)

				h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				h.googleMu.Lock()
				h.googleAccessToken = bearerCanary
				h.googleMu.Unlock()
				h.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				jwt, _, famID := h.issueBrokerFamily(ctx, "cli-29-8-audit", []string{scopeRead, scopeWrite}, 24*time.Hour)
				sessID := h.mcpInit(ctx, jwt)

				rawProp, _ := json.Marshal(map[string]any{
					"provider":    "google",
					"account":     "lease-write-alice@example.test",
					"allowed_ops": []string{"docs.documents.batchUpdate"},
					"duration_s":  600,
					"write_request": map[string]any{
						"op":   "docs.documents.batchUpdate",
						"args": map[string]any{"documentId": docIDCanary},
						"body": map[string]any{
							"requests": []any{
								map[string]any{
									"insertText": map[string]any{
										"text":     bodyCanary,
										"location": map[string]any{"index": 1},
									},
								},
							},
						},
					},
				})
				pReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawProp))
				pReq.Header.Set("Authorization", "Bearer "+jwt)

				pRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(pRec, pReq)

				if pRec.Code != http.StatusCreated {
					t.Fatalf("proposal = %d (%s)", pRec.Code, pRec.Body.String())
				}

				var prop leaseProposalCreateHTTPResponse
				_ = json.Unmarshal(pRec.Body.Bytes(), &prop)

				if _, c, b := h.approveProposalEndToEnd(ctx, prop.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve = %d (%s)", c, b)
				}

				// 1. Trigger a denied audit row via body mismatch.
				_, denyRPC := h.mcpCall(ctx, jwt, sessID, toolNameWorkitApply, map[string]any{
					"op":   "docs.documents.batchUpdate",
					"args": map[string]any{"documentId": docIDCanary},
					"body": map[string]any{
						"requests": []any{
							map[string]any{
								"insertText": map[string]any{
									"text":     "TAMPERED_BODY",
									"location": map[string]any{"index": 1},
								},
							},
						},
					},
					"dry_run": false,
				})
				denyTR, denyPayload := decodeApplyToolResult(t, denyRPC)
				assertApplyErrorCode(t, denyTR, denyPayload, applyErrPolicyDenied, outcomeNotSent)

				// Flush async best-effort denied event before injecting audit write faults.
				waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventDenied)

				// 2. Inject required audit failure on RecordLeaseEvent -> MUST fail closed, roll back reservation, 0 upstream calls!
				faultStore := &faultInjectingLeaseStore{inner: h.leaseStore}
				faultStore.failRecordEvent.Store(true)

				h.srv.leases.mu.Lock()
				h.srv.leases.leaseStore = faultStore
				h.srv.leases.mu.Unlock()

				exactArgs := map[string]any{
					"op":   "docs.documents.batchUpdate",
					"args": map[string]any{"documentId": docIDCanary},
					"body": map[string]any{
						"requests": []any{
							map[string]any{
								"insertText": map[string]any{
									"text":     bodyCanary,
									"location": map[string]any{"index": 1},
								},
							},
						},
					},
					"dry_run": false,
				}

				_, auditFailRPC := h.mcpCall(ctx, jwt, sessID, toolNameWorkitApply, exactArgs)
				auditFailTR, auditFailPayload := decodeApplyToolResult(t, auditFailRPC)
				assertApplyErrorCode(t, auditFailTR, auditFailPayload, errCodeLeaseAuditUnavailable, outcomeNotSent)

				if h.writeCalls.Load() != 0 {
					t.Fatalf("audit failure still dispatched %d upstream writes, want 0", h.writeCalls.Load())
				}

				activeAfterRollback := h.srv.leases.ListOwnerLeases(h.tenant)
				if len(activeAfterRollback) != 1 || activeAfterRollback[0].UsedCalls != 0 {
					t.Fatalf("after audit rollback active leases = %+v, want 1 active with 0 used", activeAfterRollback)
				}

				// 3. Clear audit fault -> exact write succeeds once and emits dispatch + exhausted!
				faultStore.failRecordEvent.Store(false)

				_, okRPC := h.mcpCall(ctx, jwt, sessID, toolNameWorkitApply, exactArgs)
				okTR, okPayload := decodeApplyToolResult(t, okRPC)

				if okTR.IsError || okPayload["outcome"] != outcomeApplied {
					t.Fatalf("write after clearing audit fault failed: isError=%v payload=%v", okTR.IsError, okPayload)
				}

				if h.writeCalls.Load() != 1 {
					t.Fatalf("upstream write calls = %d, want 1", h.writeCalls.Load())
				}

				evs := waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventExhausted)

				var hasIssued, hasDenied, hasDispatch, hasExhausted bool

				for _, ev := range evs {
					switch ev.Event {
					case LeaseEventIssued:
						hasIssued = true
					case LeaseEventDenied:
						hasDenied = true
					case LeaseEventDispatch:
						hasDispatch = true

						if ev.Calls != 1 || ev.Ops != "docs.documents.batchUpdate" || ev.Provider != ProviderGoogle {
							t.Fatalf("unexpected dispatch audit row: %+v", ev)
						}
					case LeaseEventExhausted:
						hasExhausted = true
					}

					rawRow := fmt.Sprintf("%+v", ev)
					for _, forbidden := range []string{
						bodyCanary,
						docIDCanary,
						bearerCanary,
						"lease-write-alice@example.test",
						famID,
					} {
						if strings.Contains(rawRow, forbidden) {
							t.Fatalf("audit row leaked forbidden secret %q: %s", forbidden, rawRow)
						}
					}
				}

				if !hasIssued || !hasDenied || !hasDispatch || !hasExhausted {
					t.Fatalf("missing required audit events (issued=%v denied=%v dispatch=%v exhausted=%v): %+v", hasIssued, hasDenied, hasDispatch, hasExhausted, evs)
				}

				// On SQLite, verify raw mcp_lease_events columns contain zero sensitive data as well.
				if backend == "sqlite" && h.sqliteStore != nil {
					rows, qErr := h.sqliteStore.db.QueryContext(ctx, `SELECT provider, ops, event, reason, hex(lease_tag), hex(owner_tag), hex(family_tag), hex(client_tag) FROM mcp_lease_events`)
					if qErr != nil {
						t.Fatalf("query raw mcp_lease_events: %v", qErr)
					}
					defer func() { _ = rows.Close() }()

					rowCount := 0

					for rows.Next() {
						var p, o, e, r, lt, ot, ft, ct string
						if scanErr := rows.Scan(&p, &o, &e, &r, &lt, &ot, &ft, &ct); scanErr != nil {
							t.Fatalf("scan mcp_lease_events: %v", scanErr)
						}

						rowCount++
						combined := strings.Join([]string{p, o, e, r, lt, ot, ft, ct}, "|")

						for _, forbidden := range []string{
							bodyCanary,
							docIDCanary,
							bearerCanary,
							"lease-write-alice@example.test",
							famID,
						} {
							if strings.Contains(combined, forbidden) {
								t.Fatalf("raw SQLite mcp_lease_events row leaked %q: %s", forbidden, combined)
							}
						}
					}

					if rowsErr := rows.Err(); rowsErr != nil {
						t.Fatalf("iterate mcp_lease_events: %v", rowsErr)
					}

					if rowCount < 4 {
						t.Fatalf("raw SQLite mcp_lease_events rows = %d, want >= 4", rowCount)
					}
				}
			})

			t.Run("29_9_complete_review_canonical_body_and_size_boundaries", func(t *testing.T) {
				t.Parallel()

				h := newLeaseWriteTestHarness(ctx, t, backend, true, false)
				h.enrollGoogleVaultGrant(ctx, []string{"drive_file"}, false)

				lookupProposal := func(pairingRef string) leaseProposalLookupHTTPResponse {
					t.Helper()

					raw, _ := json.Marshal(leaseProposalLookupHTTPRequest{PairingRef: pairingRef})
					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals/lookup", bytes.NewReader(raw))
					req.Header.Set("Origin", h.resourceURL)
					req.Header.Set(vaultCSRFHeader, h.csrf)
					req.AddCookie(h.cookie)

					rec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(rec, req)

					if rec.Code != http.StatusOK {
						t.Fatalf("POST /leases/v1/proposals/lookup = %d (%s)", rec.Code, rec.Body.String())
					}

					var out leaseProposalLookupHTTPResponse
					if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
						t.Fatalf("decode lookup response: %v", err)
					}

					return out
				}

				// 1. Exact 2,048-byte boundary multi-row Sheets update:
				// Sheet1!A1:A2, valueInputOption=RAW, A1=2050 'q's, A2="January" vs "October" (both 2,079 bytes).
				a1Pad := strings.Repeat("q", 2050)
				makeMonthProposal := func(month string) (string, string, leaseProposalCreateHTTPResponse, leaseProposalLookupHTTPResponse) {
					jwt, _, famID := h.issueBrokerFamily(ctx, "cli-29-9-"+month, []string{scopeRead, scopeWrite}, 24*time.Hour)
					sessID := h.mcpInit(ctx, jwt)

					bodyObj := map[string]any{
						"values": []any{
							[]any{a1Pad},
							[]any{month},
						},
					}
					rawProp, _ := json.Marshal(map[string]any{
						"provider":    "google",
						"account":     "lease-write-alice@example.test",
						"allowed_ops": []string{"sheets.spreadsheets.values.update"},
						"duration_s":  600,
						"write_request": map[string]any{
							"op": "sheets.spreadsheets.values.update",
							"args": map[string]any{
								"spreadsheetId":    "sheet-29-9-id",
								"range":            "Sheet1!A1:A2",
								"valueInputOption": "RAW",
							},
							"body": bodyObj,
						},
					})

					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawProp))
					req.Header.Set("Authorization", "Bearer "+jwt)

					rec := httptest.NewRecorder()
					h.srv.Handler().ServeHTTP(rec, req)

					if rec.Code != http.StatusCreated {
						t.Fatalf("month %s proposal = %d (%s)", month, rec.Code, rec.Body.String())
					}

					var propResp leaseProposalCreateHTTPResponse
					if err := json.Unmarshal(rec.Body.Bytes(), &propResp); err != nil {
						t.Fatalf("decode month %s proposal: %v", month, err)
					}

					lookupResp := lookupProposal(propResp.PairingRef)
					_ = famID

					return jwt, sessID, propResp, lookupResp
				}

				janJWT, janSess, janProp, janLookup := makeMonthProposal("January")
				_, _, octProp, octLookup := makeMonthProposal("October")

				for _, tc := range []struct {
					month  string
					prop   leaseProposalCreateHTTPResponse
					lookup leaseProposalLookupHTTPResponse
				}{
					{"January", janProp, janLookup},
					{"October", octProp, octLookup},
				} {
					if tc.prop.WritePreview == nil || tc.lookup.WritePreview == nil {
						t.Fatalf("month %s missing write_preview", tc.month)
					}

					for _, wp := range []*leaseWritePreviewHTTP{tc.prop.WritePreview, tc.lookup.WritePreview} {
						if wp.BodyBytes != 2079 {
							t.Fatalf("month %s body_bytes = %d, want 2079", tc.month, wp.BodyBytes)
						}

						if len(wp.CanonicalBody) != 2079 {
							t.Fatalf("month %s len(canonical_body) = %d, want 2079", tc.month, len(wp.CanonicalBody))
						}

						if !strings.Contains(wp.CanonicalBody, tc.month) {
							t.Fatalf("month %s canonical_body missing %q", tc.month, tc.month)
						}

						if wp.URLTemplate != "https://sheets.googleapis.com/v4/spreadsheets/{spreadsheetId}/values/{range}" {
							t.Fatalf("month %s url_template = %q", tc.month, wp.URLTemplate)
						}

						wantTarget := "sheets.googleapis.com/v4/spreadsheets/sheet-29-9-id/values/Sheet1%21A1:A2?valueInputOption=RAW"
						if wp.Target != wantTarget {
							t.Fatalf("month %s target = %q, want %q", tc.month, wp.Target, wantTarget)
						}

						sum := sha256.Sum256([]byte(wp.CanonicalBody))
						if wp.BodySHA256 != hex.EncodeToString(sum[:]) {
							t.Fatalf("month %s body_sha256 mismatch", tc.month)
						}
					}
				}

				if janProp.WritePreview.CanonicalBody == octProp.WritePreview.CanonicalBody ||
					janProp.WritePreview.BodySHA256 == octProp.WritePreview.BodySHA256 ||
					janProp.WritePreview.PreviewSHA256 == octProp.WritePreview.PreviewSHA256 {
					t.Fatalf("January and October canonical bodies and digests must differ")
				}

				// Verify pending RAM write-body accounting tracks both live proposals (2079 + 2079).
				h.srv.leases.mu.Lock()
				pendingTwo := h.srv.leases.pendingWriteBodyBytes
				h.srv.leases.mu.Unlock()

				if pendingTwo != 4158 {
					t.Fatalf("pendingWriteBodyBytes = %d, want 4158", pendingTwo)
				}

				// Approve & execute January; verify audit rows contain ZERO bytes of canonical_body.
				if _, c, b := h.approveProposalEndToEnd(ctx, janProp.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve January = %d (%s)", c, b)
				}

				_, janRPC := h.mcpCall(ctx, janJWT, janSess, toolNameWorkitApply, map[string]any{
					"op": "sheets.spreadsheets.values.update",
					"args": map[string]any{
						"spreadsheetId":    "sheet-29-9-id",
						"range":            "Sheet1!A1:A2",
						"valueInputOption": "RAW",
					},
					"body": map[string]any{
						"values": []any{
							[]any{a1Pad},
							[]any{"January"},
						},
					},
					"dry_run": false,
				})
				janTR, janPayload := decodeApplyToolResult(t, janRPC)

				if janTR.IsError || janPayload["outcome"] != outcomeApplied {
					t.Fatalf("January execute failed: isError=%v payload=%v", janTR.IsError, janPayload)
				}

				evs := waitForLeaseEventKind(ctx, t, h.leaseStore, LeaseEventExhausted)
				for _, ev := range evs {
					rawRow := fmt.Sprintf("%+v", ev)
					for _, forbidden := range []string{"qqqqqqqqqq", "January", "October", "sheet-29-9-id"} {
						if strings.Contains(rawRow, forbidden) {
							t.Fatalf("audit row leaked %q: %s", forbidden, rawRow)
						}
					}
				}

				if backend == "sqlite" && h.sqliteStore != nil {
					rows, qErr := h.sqliteStore.db.QueryContext(ctx, `SELECT provider, ops, event, reason, hex(lease_tag), hex(owner_tag), hex(family_tag), hex(client_tag) FROM mcp_lease_events`)
					if qErr != nil {
						t.Fatalf("query raw mcp_lease_events: %v", qErr)
					}
					defer func() { _ = rows.Close() }()

					for rows.Next() {
						var p, o, e, r, lt, ot, ft, ct string
						if scanErr := rows.Scan(&p, &o, &e, &r, &lt, &ot, &ft, &ct); scanErr != nil {
							t.Fatalf("scan mcp_lease_events: %v", scanErr)
						}

						combined := strings.Join([]string{p, o, e, r, lt, ot, ft, ct}, "|")
						for _, forbidden := range []string{"qqqqqqqqqq", "January", "October", "sheet-29-9-id"} {
							if strings.Contains(combined, forbidden) {
								t.Fatalf("raw SQLite mcp_lease_events row leaked %q: %s", forbidden, combined)
							}
						}
					}

					if rowsErr := rows.Err(); rowsErr != nil {
						t.Fatalf("iterate mcp_lease_events: %v", rowsErr)
					}
				}

				// Expire October proposal via Sweep and confirm pendingWriteBodyBytes returns to 0.
				h.srv.leases.Sweep(h.currentTime().Add(leaseProposalTTL + time.Second))

				h.srv.leases.mu.Lock()
				pendingAfterSweep := h.srv.leases.pendingWriteBodyBytes
				h.srv.leases.mu.Unlock()

				if pendingAfterSweep != 0 {
					t.Fatalf("pendingWriteBodyBytes after approve+sweep = %d, want 0", pendingAfterSweep)
				}

				// 2. Exact largest executable write body: 65,536 bytes (= leaseMaxWriteBodyBytes).
				// Compact JSON is `{"values":[["<pad>"]]}` -> 17 bytes overhead.
				makeExactSizeSheetsBody := func(totalBytes int) (map[string]any, []byte) {
					t.Helper()

					const overhead = len(`{"values":[["` + `"]]}`)
					padLen := totalBytes - overhead
					bodyObj := map[string]any{
						"values": []any{
							[]any{strings.Repeat("x", padLen)},
						},
					}

					compacted, err := compactStrictJSON(bodyObj)
					if err != nil {
						t.Fatalf("compactStrictJSON: %v", err)
					}

					if len(compacted) != totalBytes {
						t.Fatalf("compacted len = %d, want %d", len(compacted), totalBytes)
					}

					return bodyObj, compacted
				}

				maxBodyObj, maxCompacted := makeExactSizeSheetsBody(leaseMaxWriteBodyBytes)
				maxArgs := map[string]any{
					"spreadsheetId":    "sheet-29-9-max",
					"range":            "Sheet1!A1",
					"valueInputOption": "RAW",
				}
				maxJWT, _, _ := h.issueBrokerFamily(ctx, "cli-29-9-max64k", []string{scopeRead, scopeWrite}, 24*time.Hour)
				maxSess := h.mcpInit(ctx, maxJWT)

				rawMaxProp, _ := json.Marshal(map[string]any{
					"provider":    "google",
					"account":     "lease-write-alice@example.test",
					"allowed_ops": []string{"sheets.spreadsheets.values.update"},
					"duration_s":  600,
					"write_request": map[string]any{
						"op":   "sheets.spreadsheets.values.update",
						"args": maxArgs,
						"body": maxBodyObj,
					},
				})
				maxPropReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawMaxProp))
				maxPropReq.Header.Set("Authorization", "Bearer "+maxJWT)

				maxPropRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(maxPropRec, maxPropReq)

				if maxPropRec.Code != http.StatusCreated {
					t.Fatalf("65536-byte proposal = %d (%s), want 201", maxPropRec.Code, maxPropRec.Body.String())
				}

				var maxPropResp leaseProposalCreateHTTPResponse
				if err := json.Unmarshal(maxPropRec.Body.Bytes(), &maxPropResp); err != nil {
					t.Fatalf("decode 65536-byte proposal: %v", err)
				}

				maxLookup := lookupProposal(maxPropResp.PairingRef)
				if maxLookup.WritePreview == nil ||
					maxLookup.WritePreview.BodyBytes != leaseMaxWriteBodyBytes ||
					len(maxLookup.WritePreview.CanonicalBody) != leaseMaxWriteBodyBytes ||
					maxLookup.WritePreview.CanonicalBody != string(maxCompacted) {
					t.Fatalf("65536-byte lookup write_preview mismatch: bytes=%d len=%d", maxLookup.WritePreview.BodyBytes, len(maxLookup.WritePreview.CanonicalBody))
				}

				if _, c, b := h.approveProposalEndToEnd(ctx, maxPropResp.PairingRef, 1, 1); c != http.StatusCreated {
					t.Fatalf("approve 65536-byte proposal = %d (%s)", c, b)
				}

				writesBefore := h.writeCalls.Load()

				// Real handleMCPPost dry_run: true -> HTTP 200, 0 upstream calls.
				dryCode, dryRPC := h.mcpCall(ctx, maxJWT, maxSess, toolNameWorkitApply, map[string]any{
					"op":      "sheets.spreadsheets.values.update",
					"args":    maxArgs,
					"body":    maxBodyObj,
					"account": "lease-write-alice@example.test",
					"dry_run": true,
				})
				if dryCode != http.StatusOK || dryRPC.Error != nil {
					t.Fatalf("65536-byte dry_run = %d err=%+v, want 200", dryCode, dryRPC.Error)
				}

				dryTR, _ := decodeApplyToolResult(t, dryRPC)
				if dryTR.IsError {
					t.Fatalf("65536-byte dry_run isError: %s", dryTR.Content[0].Text)
				}

				if h.writeCalls.Load() != writesBefore {
					t.Fatalf("65536-byte dry_run dispatched upstream write")
				}

				// Real handleMCPPost dry_run: false -> HTTP 200, exactly 1 upstream call with exact 65,536-byte body!
				liveCode, liveRPC := h.mcpCall(ctx, maxJWT, maxSess, toolNameWorkitApply, map[string]any{
					"op":      "sheets.spreadsheets.values.update",
					"args":    maxArgs,
					"body":    maxBodyObj,
					"account": "lease-write-alice@example.test",
					"dry_run": false,
				})
				if liveCode != http.StatusOK || liveRPC.Error != nil {
					t.Fatalf("65536-byte live apply = %d err=%+v, want 200", liveCode, liveRPC.Error)
				}

				liveTR, livePayload := decodeApplyToolResult(t, liveRPC)
				if liveTR.IsError || livePayload["outcome"] != outcomeApplied {
					t.Fatalf("65536-byte live apply failed: isError=%v payload=%v", liveTR.IsError, livePayload)
				}

				if h.writeCalls.Load() != writesBefore+1 {
					t.Fatalf("65536-byte live apply writeCalls = %d, want %d", h.writeCalls.Load(), writesBefore+1)
				}

				h.writeMu.Lock()
				gotUpstreamBody := h.lastWriteReq.Body
				h.writeMu.Unlock()

				if len(gotUpstreamBody) != leaseMaxWriteBodyBytes || gotUpstreamBody != string(maxCompacted) {
					t.Fatalf("upstream received %d bytes, want exact %d-byte canonical body", len(gotUpstreamBody), leaseMaxWriteBodyBytes)
				}

				// 3. Next byte over (65,537 bytes): rejected by BOTH POST /leases/v1/proposals AND workit_lease_request!
				overBodyObj, _ := makeExactSizeSheetsBody(leaseMaxWriteBodyBytes + 1)
				overJWT, _, _ := h.issueBrokerFamily(ctx, "cli-29-9-over64k", []string{scopeRead, scopeWrite}, 24*time.Hour)
				overSess := h.mcpInit(ctx, overJWT)

				overPropPayload := map[string]any{
					"provider":    "google",
					"account":     "lease-write-alice@example.test",
					"allowed_ops": []string{"sheets.spreadsheets.values.update"},
					"duration_s":  600,
					"write_request": map[string]any{
						"op":   "sheets.spreadsheets.values.update",
						"args": maxArgs,
						"body": overBodyObj,
					},
				}

				rawOverProp, _ := json.Marshal(overPropPayload)
				overHTTPReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawOverProp))
				overHTTPReq.Header.Set("Authorization", "Bearer "+overJWT)

				overHTTPRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(overHTTPRec, overHTTPReq)

				if overHTTPRec.Code != http.StatusBadRequest || !strings.Contains(overHTTPRec.Body.String(), "64 KiB") {
					t.Fatalf("65537-byte HTTP proposal = %d (%s), want 400 mentioning 64 KiB", overHTTPRec.Code, overHTTPRec.Body.String())
				}

				if strings.Contains(overHTTPRec.Body.String(), "pairing_ref") {
					t.Fatalf("65537-byte HTTP proposal must NOT issue pairing_ref: %s", overHTTPRec.Body.String())
				}

				overToolCode, overToolRPC := h.mcpCall(ctx, overJWT, overSess, toolNameWorkitLeaseRequest, overPropPayload)
				if overToolCode != http.StatusOK || overToolRPC.Error != nil {
					t.Fatalf("65537-byte workit_lease_request RPC = %d err=%+v", overToolCode, overToolRPC.Error)
				}

				overToolTR, overToolPayload := decodeApplyToolResult(t, overToolRPC)
				if !overToolTR.IsError || overToolPayload[leaseFieldError] != errCodeLeaseProposalInvalid {
					t.Fatalf("65537-byte workit_lease_request = isError:%v payload:%+v, want invalid_lease_proposal", overToolTR.IsError, overToolPayload)
				}

				// 4. Exact 1 MiB (1,048,576-byte) repro: rejected cleanly by POST /leases/v1/proposals!
				oneMiBBodyObj, oneMiBCompacted := makeExactSizeSheetsBody(maxMCPRequestBodySize)
				rawOneMiBProp, _ := json.Marshal(map[string]any{
					"provider":    "google",
					"account":     "lease-write-alice@example.test",
					"allowed_ops": []string{"sheets.spreadsheets.values.update"},
					"duration_s":  600,
					"write_request": map[string]any{
						"op":   "sheets.spreadsheets.values.update",
						"args": maxArgs,
						"body": oneMiBBodyObj,
					},
				})
				oneMiBReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals", bytes.NewReader(rawOneMiBProp))
				oneMiBReq.Header.Set("Authorization", "Bearer "+overJWT)

				oneMiBRec := httptest.NewRecorder()
				h.srv.Handler().ServeHTTP(oneMiBRec, oneMiBReq)

				if oneMiBRec.Code != http.StatusRequestEntityTooLarge {
					t.Fatalf("1 MiB HTTP proposal = %d (%s), want 413", oneMiBRec.Code, oneMiBRec.Body.String())
				}

				if strings.Contains(oneMiBRec.Body.String(), "pairing_ref") {
					t.Fatalf("1 MiB HTTP proposal must NOT issue pairing_ref")
				}

				// 5. Direct estimateCompactApplyMCPRequestBytes envelope-cap helper check.
				validatedParams := map[string]string{
					"spreadsheetId":    "sheet-29-9-max",
					"range":            "Sheet1!A1",
					"valueInputOption": "RAW",
				}

				est64K, err := estimateCompactApplyMCPRequestBytes(
					"sheets.spreadsheets.values.update",
					validatedParams,
					maxCompacted,
					"lease-write-alice@example.test",
				)
				if err != nil {
					t.Fatalf("estimateCompactApplyMCPRequestBytes(64K): %v", err)
				}

				if est64K >= maxMCPRequestBodySize || est64K <= leaseMaxWriteBodyBytes {
					t.Fatalf("estimateCompactApplyMCPRequestBytes(64K) = %d, want (%d, %d)", est64K, leaseMaxWriteBodyBytes, maxMCPRequestBodySize)
				}

				est1MiB, err := estimateCompactApplyMCPRequestBytes(
					"sheets.spreadsheets.values.update",
					validatedParams,
					oneMiBCompacted,
					"lease-write-alice@example.test",
				)
				if err != nil {
					t.Fatalf("estimateCompactApplyMCPRequestBytes(1MiB): %v", err)
				}

				if est1MiB <= maxMCPRequestBodySize {
					t.Fatalf("estimateCompactApplyMCPRequestBytes(1MiB) = %d, want > %d", est1MiB, maxMCPRequestBodySize)
				}
			})
		})
	}
}
