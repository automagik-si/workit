package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/secrets"
)

type testEdDSAKeyPair struct {
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestEdDSAKeyPair(t *testing.T, kid string) testEdDSAKeyPair {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	return testEdDSAKeyPair{kid: kid, pub: pub, priv: priv}
}

func (k testEdDSAKeyPair) jwk() map[string]any {
	return map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"alg": "EdDSA",
		"use": "sig",
		"kid": k.kid,
		"x":   base64.RawURLEncoding.EncodeToString(k.pub),
	}
}

func signTestEdDSAJWT(t *testing.T, header, claims map[string]any, priv ed25519.PrivateKey) string {
	t.Helper()

	hBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}

	cBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(cBytes)
	sig := ed25519.Sign(priv, []byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestAuthIDLogin_Loopback_AndStatusLogout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "test-keyring-password")

	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	origOpenBrowser := idOpenBrowser
	origHTTP := idHTTPClient
	t.Cleanup(func() {
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
		idOpenBrowser = origOpenBrowser
		idHTTPClient = origHTTP
	})

	ensureKeychainAccess = func() error { return nil }
	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }

	kp := newTestEdDSAKeyPair(t, "kid-cmd-loopback")

	var gotRedirectURI string
	var gotAuthScope string
	var rawAccessJWT string
	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(automagikid.DiscoveryDocument{
				Issuer:                            srv.URL + "/api/auth",
				AuthorizationEndpoint:             srv.URL + "/api/auth/oauth2/authorize",
				TokenEndpoint:                     srv.URL + "/api/auth/oauth2/token",
				UserinfoEndpoint:                  srv.URL + "/api/auth/oauth2/userinfo",
				JWKSURI:                           srv.URL + "/api/auth/jwks",
				AuthResponseIssParameterSupported: true,
			})
		case "/api/auth/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{kp.jwk()}})
		case "/api/auth/oauth2/token":
			now := time.Now().UTC()
			rawAccessJWT = signTestEdDSAJWT(t,
				map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
				map[string]any{
					"iss":       srv.URL + "/api/auth",
					"sub":       "sub-loopback-42",
					"aud":       []string{automagikid.DefaultResourceURL, srv.URL + "/api/auth/oauth2/userinfo"},
					"exp":       now.Add(5 * time.Minute).Unix(),
					"scope":     "openid workit:read workit:write",
					"client_id": automagikid.DefaultCLIClientID,
				},
				kp.priv,
			)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  rawAccessJWT,
				"refresh_token": "secret-refresh-token-loopback",
				"token_type":    "Bearer",
				"expires_in":    300,
			})
		case "/api/auth/oauth2/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub":   "sub-loopback-42",
				"email": "alice@example.com",
				"name":  "Alice Test",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	idHTTPClient = srv.Client()
	idOpenBrowser = func(ctx context.Context, authURL string) error {
		parsed, err := url.Parse(authURL)
		if err != nil {
			return err
		}
		q := parsed.Query()
		gotRedirectURI = q.Get("redirect_uri")
		gotAuthScope = q.Get("scope")

		cbURL, err := url.Parse(gotRedirectURI)
		if err != nil {
			return err
		}
		cbQ := cbURL.Query()
		cbQ.Set("code", "code-loopback-1")
		cbQ.Set("state", q.Get("state"))
		cbQ.Set("iss", srv.URL+"/api/auth")
		cbURL.RawQuery = cbQ.Encode()

		go func() {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, cbURL.String(), nil)
			if reqErr != nil {
				return
			}
			if resp, doErr := http.DefaultClient.Do(req); doErr == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	}

	loginOut := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{
				"--json",
				"auth", "id-login",
				"--issuer", srv.URL + "/api/auth",
			}); err != nil {
				t.Fatalf("Execute id-login: %v", err)
			}
		})
	})

	if !strings.HasPrefix(gotRedirectURI, "http://127.0.0.1:") || !strings.HasSuffix(gotRedirectURI, "/callback") {
		t.Fatalf("expected 127.0.0.1 loopback redirect URI, got %q", gotRedirectURI)
	}
	if strings.Contains(gotRedirectURI, "localhost") {
		t.Fatalf("redirect URI must not use localhost: %q", gotRedirectURI)
	}
	if gotAuthScope != "openid profile offline_access workit:read workit:write" {
		t.Fatalf("unexpected default auth scope %q (must omit email scope)", gotAuthScope)
	}

	if strings.Contains(loginOut, "secret-refresh-token-loopback") || strings.Contains(loginOut, rawAccessJWT) {
		t.Fatalf("id-login output leaked raw token: %s", loginOut)
	}

	var loginResp struct {
		Stored   bool     `json:"stored"`
		Account  string   `json:"account"`
		Subject  string   `json:"subject"`
		Email    string   `json:"email"`
		Resource string   `json:"resource"`
		Scopes   []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(loginOut), &loginResp); err != nil {
		t.Fatalf("unmarshal id-login JSON: %v\nout=%q", err, loginOut)
	}
	if !loginResp.Stored || loginResp.Account != "alice@example.com" || loginResp.Subject != "sub-loopback-42" {
		t.Fatalf("unexpected id-login response: %+v", loginResp)
	}

	// Verify id-status redacts tokens in both JSON and text output.
	statusOut := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "id-status"}); err != nil {
				t.Fatalf("Execute id-status json: %v", err)
			}
		})
	})

	if strings.Contains(statusOut, "secret-refresh-token-loopback") || strings.Contains(statusOut, rawAccessJWT) {
		t.Fatalf("id-status JSON leaked raw token: %s", statusOut)
	}

	var statusResp struct {
		Count    int                 `json:"count"`
		Sessions []redactedIDSession `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(statusOut), &statusResp); err != nil {
		t.Fatalf("unmarshal id-status JSON: %v\nout=%q", err, statusOut)
	}
	if statusResp.Count != 1 || len(statusResp.Sessions) != 1 {
		t.Fatalf("expected 1 session, got %+v", statusResp)
	}
	sess := statusResp.Sessions[0]
	if sess.Subject != "sub-loopback-42" || !sess.HasAccessToken || !sess.HasRefreshToken {
		t.Fatalf("unexpected redacted session: %+v", sess)
	}

	statusText := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"auth", "id-status", "--plain"}); err != nil {
				t.Fatalf("Execute id-status text: %v", err)
			}
		})
	})
	if strings.Contains(statusText, "secret-refresh-token-loopback") || strings.Contains(statusText, rawAccessJWT) {
		t.Fatalf("id-status text leaked raw token: %s", statusText)
	}
	if !strings.Contains(statusText, "alice@example.com") || !strings.Contains(statusText, "sub-loopback-42") {
		t.Fatalf("unexpected id-status text: %q", statusText)
	}

	// Logout by subject.
	logoutOut := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "--force", "auth", "id-logout", "--subject", "sub-loopback-42"}); err != nil {
				t.Fatalf("Execute id-logout: %v", err)
			}
		})
	})

	var logoutResp struct {
		Deleted bool   `json:"deleted"`
		Subject string `json:"subject"`
	}
	if err := json.Unmarshal([]byte(logoutOut), &logoutResp); err != nil {
		t.Fatalf("unmarshal id-logout JSON: %v\nout=%q", err, logoutOut)
	}
	if !logoutResp.Deleted || logoutResp.Subject != "sub-loopback-42" {
		t.Fatalf("unexpected id-logout resp: %+v", logoutResp)
	}

	sessions, err := automagikid.ListSessions(store)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 sessions after logout, got %d", len(sessions))
	}
}

func TestAuthIDLogin_DeviceCode_AndLogoutAll(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "test-keyring-password")

	origOpen := openSecretsStore
	origKeychain := ensureKeychainAccess
	origHTTP := idHTTPClient
	origPollUnit := idDevicePollUnit
	t.Cleanup(func() {
		openSecretsStore = origOpen
		ensureKeychainAccess = origKeychain
		idHTTPClient = origHTTP
		idDevicePollUnit = origPollUnit
	})

	ensureKeychainAccess = func() error { return nil }
	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	idDevicePollUnit = 5 * time.Millisecond

	kp := newTestEdDSAKeyPair(t, "kid-cmd-device")
	var pollCount atomic.Int32
	var deviceHadUserID atomic.Bool
	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(automagikid.DiscoveryDocument{
				Issuer:                      srv.URL + "/api/auth",
				AuthorizationEndpoint:       srv.URL + "/api/auth/oauth2/authorize",
				TokenEndpoint:               srv.URL + "/api/auth/oauth2/token",
				DeviceAuthorizationEndpoint: srv.URL + "/api/auth/device/code",
				JWKSURI:                     srv.URL + "/api/auth/jwks",
			})
		case "/api/auth/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{kp.jwk()}})
		case "/api/auth/device/code":
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm device/code: %v", err)
			}
			if r.Form.Has("user_id") {
				deviceHadUserID.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-1",
				"user_code":        "WXYZ-9876",
				"verification_uri": "https://id.automagik.si/device",
				"expires_in":       60,
				"interval":         1,
			})
		case "/api/auth/oauth2/token":
			n := pollCount.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			now := time.Now().UTC()
			accessJWT := signTestEdDSAJWT(t,
				map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
				map[string]any{
					"iss":       srv.URL + "/api/auth",
					"sub":       "sub-device-99",
					"aud":       automagikid.DefaultResourceURL,
					"exp":       now.Add(5 * time.Minute).Unix(),
					"scope":     "workit:read",
					"client_id": automagikid.DefaultCLIClientID,
				},
				kp.priv,
			)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  accessJWT,
				"refresh_token": "secret-device-rt",
				"token_type":    "Bearer",
				"expires_in":    300,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	idHTTPClient = srv.Client()

	var stderrOut string
	stdoutOut := captureStdout(t, func() {
		stderrOut = captureStderr(t, func() {
			if err := Execute([]string{
				"--json",
				"auth", "id-login",
				"--device-code",
				"--issuer", srv.URL + "/api/auth",
				"--scopes", "workit:read",
			}); err != nil {
				t.Fatalf("Execute id-login --device-code: %v", err)
			}
		})
	})

	if deviceHadUserID.Load() {
		t.Fatal("device authorization request must NOT send user_id")
	}
	if !strings.Contains(stderrOut, "WXYZ-9876") || !strings.Contains(stderrOut, "https://id.automagik.si/device") {
		t.Fatalf("expected device code prompt on stderr, got: %q", stderrOut)
	}
	if strings.Contains(stdoutOut, "secret-device-rt") {
		t.Fatalf("id-login --device-code leaked refresh_token: %s", stdoutOut)
	}

	var loginResp struct {
		Stored  bool   `json:"stored"`
		Account string `json:"account"`
		Subject string `json:"subject"`
	}
	if err := json.Unmarshal([]byte(stdoutOut), &loginResp); err != nil {
		t.Fatalf("unmarshal device login JSON: %v\nout=%q", err, stdoutOut)
	}
	if !loginResp.Stored || loginResp.Subject != "sub-device-99" || loginResp.Account != "sub-device-99" {
		t.Fatalf("unexpected device login response: %+v", loginResp)
	}

	// Add a second session and test --all logout.
	if _, err := automagikid.SaveSession(store, automagikid.LoginResult{
		Issuer:       automagikid.DefaultIssuer,
		ClientID:     automagikid.DefaultCLIClientID,
		Subject:      "sub-extra-2",
		Email:        "bob@example.com",
		RefreshToken: "rt-bob",
	}); err != nil {
		t.Fatalf("SaveSession extra: %v", err)
	}

	logoutAllOut := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "--force", "auth", "id-logout", "--all"}); err != nil {
				t.Fatalf("Execute id-logout --all: %v", err)
			}
		})
	})

	var logoutAllResp struct {
		Deleted      bool `json:"deleted"`
		DeletedCount int  `json:"deleted_count"`
		All          bool `json:"all"`
	}
	if err := json.Unmarshal([]byte(logoutAllOut), &logoutAllResp); err != nil {
		t.Fatalf("unmarshal id-logout --all: %v\nout=%q", err, logoutAllOut)
	}
	if !logoutAllResp.Deleted || logoutAllResp.DeletedCount != 2 || !logoutAllResp.All {
		t.Fatalf("unexpected id-logout --all resp: %+v", logoutAllResp)
	}
}

func TestAuthIDLogin_NoBrowserFlag(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))

	origOpenBrowser := idOpenBrowser
	origHTTP := idHTTPClient
	t.Cleanup(func() {
		idOpenBrowser = origOpenBrowser
		idHTTPClient = origHTTP
	})

	browserCalled := false
	idOpenBrowser = func(context.Context, string) error {
		browserCalled = true
		return nil
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(automagikid.DiscoveryDocument{
				Issuer:                srv.URL + "/api/auth",
				AuthorizationEndpoint: srv.URL + "/api/auth/oauth2/authorize",
				TokenEndpoint:         srv.URL + "/api/auth/oauth2/token",
				JWKSURI:               srv.URL + "/api/auth/jwks",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	idHTTPClient = srv.Client()

	cmd := &AuthIDLoginCmd{
		Issuer:    srv.URL + "/api/auth",
		NoBrowser: true,
		Timeout:   150 * time.Millisecond,
	}
	err := cmd.Run(context.Background(), &RootFlags{})
	if err == nil {
		t.Fatal("expected timeout error when no callback arrives")
	}
	if browserCalled {
		t.Fatal("expected --no-browser to prevent OpenBrowser invocation")
	}
}

func TestAuthIDLogout_ValidationErrors(t *testing.T) {
	err := Execute([]string{"--force", "auth", "id-logout"})
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("expected exit code 2 without --subject/--all, got %v", err)
	}

	err = Execute([]string{"--force", "auth", "id-logout", "--subject", "sub-1", "--all"})
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("expected exit code 2 when combining --subject and --all, got %v", err)
	}
}
