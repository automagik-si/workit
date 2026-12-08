package mcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestConnections_GoogleStartTriStateAndCallbackReplayAndIsolation(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	var googleTokenCalls int

	googleOAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			googleTokenCalls++

			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("parse google token form: %v", parseErr)
			}

			if r.Form.Get("client_id") != "g-cid" || r.Form.Get("client_secret") != "g-csec" {
				t.Fatalf("unexpected google client creds: %v", r.Form)
			}

			if r.Form.Get("code_verifier") == "" {
				t.Fatalf("missing PKCE code_verifier")
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "google-access-token",
				"refresh_token": "google-refresh-token-alice",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/userinfo":
			if got := r.Header.Get("Authorization"); got != "Bearer google-access-token" {
				t.Fatalf("unexpected userinfo auth: %q", got)
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"email": "alice.workspace@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleOAuthSrv.Close()

	m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/organizations/oauth2/v2.0/token":
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("parse m365 token form: %v", parseErr)
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "m365-access-token",
				"refresh_token": "m365-refresh-token-alice",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/v1.0/me":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mail": "alice.m365@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer m365Srv.Close()

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "g-cid",
		GoogleClientSecret: "g-csec",
		GoogleTokenURL:     googleOAuthSrv.URL + "/token",
		GoogleUserinfoURL:  googleOAuthSrv.URL + "/userinfo",
		M365ClientID:       "m365-cid",
		M365TenantID:       "organizations",
		M365AuthBaseURL:    m365Srv.URL,
		M365GraphMeURL:     m365Srv.URL + "/v1.0/me",
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tokAlice := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	tokBob := mintTestDirectToken(t, priv, "bob", DefaultResourceURL, "workit:read")

	// 1. drive_file + omitted readonly -> drive.file + access_type=offline + include_granted_scopes=true
	startReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{"services":["drive_file"]}`))
	startReq.Header.Set("Authorization", "Bearer "+tokAlice)
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, startReq)

	if startRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on drive_file start, got %d (%s)", startRec.Code, startRec.Body.String())
	}

	var startBody struct {
		AuthURL   string   `json:"auth_url"`
		ExpiresAt string   `json:"expires_at"`
		Scopes    []string `json:"scopes"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startBody)

	authParsed, err := url.Parse(startBody.AuthURL)
	if err != nil {
		t.Fatalf("parse auth_url: %v", err)
	}

	q := authParsed.Query()
	if q.Get("access_type") != "offline" ||
		q.Get("include_granted_scopes") != "true" ||
		q.Get("code_challenge_method") != "S256" ||
		!strings.Contains(q.Get("scope"), googleDriveFileScope) ||
		strings.Contains(q.Get("scope"), "drive.readonly") {
		t.Fatalf("unexpected google start query params: %v", q)
	}

	// 2. drive_file + readonly: true -> 400 Bad Request
	conflictReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{"services":["drive_file"],"readonly":true}`))
	conflictReq.Header.Set("Authorization", "Bearer "+tokAlice)
	conflictRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(conflictRec, conflictReq)

	if conflictRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on drive_file + readonly=true, got %d", conflictRec.Code)
	}

	// 3. drive with omitted readonly -> drive.readonly (least-privilege default)
	driveReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{"services":["drive"]}`))
	driveReq.Header.Set("Authorization", "Bearer "+tokAlice)
	driveRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(driveRec, driveReq)

	if driveRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on drive start, got %d", driveRec.Code)
	}

	var driveBody struct {
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(driveRec.Body.Bytes(), &driveBody)
	driveParsed, _ := url.Parse(driveBody.AuthURL)

	if !strings.Contains(driveParsed.Query().Get("scope"), "https://www.googleapis.com/auth/drive.readonly") {
		t.Fatalf("expected drive.readonly when readonly omitted, got %q", driveParsed.Query().Get("scope"))
	}

	// 4. Bearer-less Google callback stores encrypted token under Alice's TenantKey
	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=g-code-1&state="+url.QueryEscape(q.Get("state")),
		nil,
	)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusOK || googleTokenCalls != 1 {
		t.Fatalf("expected 200 callback, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}

	// Replay of same callback state MUST fail with 400
	replayReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=g-code-1&state="+url.QueryEscape(q.Get("state")),
		nil,
	)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)

	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replayed callback state, got %d", replayRec.Code)
	}

	// 5. Connect M365 for Alice too
	m365StartReq := httptest.NewRequest(http.MethodPost, "/connections/m365/start", strings.NewReader(`{}`))
	m365StartReq.Header.Set("Authorization", "Bearer "+tokAlice)
	m365StartRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(m365StartRec, m365StartReq)

	if m365StartRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on m365 start, got %d (%s)", m365StartRec.Code, m365StartRec.Body.String())
	}

	var m365StartBody struct {
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(m365StartRec.Body.Bytes(), &m365StartBody)
	m365Parsed, _ := url.Parse(m365StartBody.AuthURL)

	m365CBReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/m365/callback?code=m-code-1&state="+url.QueryEscape(m365Parsed.Query().Get("state")),
		nil,
	)
	m365CBRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(m365CBRec, m365CBReq)

	if m365CBRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on m365 callback, got %d (%s)", m365CBRec.Code, m365CBRec.Body.String())
	}

	// 6. GET /connections is redacted and tenant-isolated
	listAliceReq := httptest.NewRequest(http.MethodGet, "/connections", nil)
	listAliceReq.Header.Set("Authorization", "Bearer "+tokAlice)
	listAliceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listAliceRec, listAliceReq)

	if listAliceRec.Code != http.StatusOK {
		t.Fatalf("GET /connections alice = %d", listAliceRec.Code)
	}

	if strings.Contains(listAliceRec.Body.String(), "google-refresh-token-alice") ||
		strings.Contains(listAliceRec.Body.String(), "m365-refresh-token-alice") {
		t.Fatalf("GET /connections leaked refresh token: %s", listAliceRec.Body.String())
	}

	if !strings.Contains(listAliceRec.Body.String(), "alice.workspace@example.com") ||
		!strings.Contains(listAliceRec.Body.String(), "alice.m365@example.com") {
		t.Fatalf("GET /connections missing connected accounts: %s", listAliceRec.Body.String())
	}

	// Bob sees empty connections and cannot delete Alice's connection
	listBobReq := httptest.NewRequest(http.MethodGet, "/connections", nil)
	listBobReq.Header.Set("Authorization", "Bearer "+tokBob)
	listBobRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listBobRec, listBobReq)

	if strings.Contains(listBobRec.Body.String(), "alice") {
		t.Fatalf("Bob saw Alice's connections: %s", listBobRec.Body.String())
	}

	delBobReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice.workspace@example.com", nil)
	delBobReq.Header.Set("Authorization", "Bearer "+tokBob)
	delBobRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delBobRec, delBobReq)

	if delBobRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when Bob tries to delete Alice's connection, got %d", delBobRec.Code)
	}

	// Alice deletes her Google connection -> 204
	delAliceReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice.workspace@example.com", nil)
	delAliceReq.Header.Set("Authorization", "Bearer "+tokAlice)
	delAliceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delAliceRec, delAliceReq)

	if delAliceRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 when Alice deletes her connection, got %d", delAliceRec.Code)
	}

	if _, getErr := store.Get(context.Background(), TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}, ProviderGoogle, "alice.workspace@example.com"); getErr == nil {
		t.Fatalf("expected Google credential to be deleted")
	}
}

func TestConnections_ExpiredStateRejected(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	clock := now

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")
	store, _ := NewMemoryTokenStore(nil)

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "g-cid",
		GoogleClientSecret: "g-csec",
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		Now:                func() time.Time { return clock },
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			Now:        func() time.Time { return clock },
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")

	startReq := httptest.NewRequest(http.MethodPost, "/connections/google/start", strings.NewReader(`{}`))
	startReq.Header.Set("Authorization", "Bearer "+tok)
	startRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(startRec, startReq)

	var body struct {
		AuthURL string `json:"auth_url"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &body)
	parsed, _ := url.Parse(body.AuthURL)

	// Advance clock past 10m state TTL.
	clock = now.Add(15 * time.Minute)

	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/connections/google/callback?code=c1&state="+url.QueryEscape(parsed.Query().Get("state")),
		nil,
	)
	cbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cbRec, cbReq)

	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on expired callback state, got %d", cbRec.Code)
	}
}
