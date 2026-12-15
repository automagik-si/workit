package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/secrets"
)

func TestAuthSessionsRevokeSuccessJSONAndHuman(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodDelete || r.URL.Path != "/oauth/sessions" || r.URL.RawQuery != "" {
			t.Errorf("unexpected request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "Bearer fixture-id-access" {
			t.Errorf("missing expected Automagik ID bearer token")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	setupConnectedCLI(t, srv.URL)

	jsonOut := captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "sessions", "revoke"}); err != nil {
			t.Fatalf("sessions revoke --json: %v", err)
		}
	})

	var payload struct {
		Revoked bool   `json:"revoked"`
		Server  string `json:"server"`
		Note    string `json:"note"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("decode json output %q: %v", jsonOut, err)
	}
	if !payload.Revoked || payload.Server != srv.URL ||
		!strings.Contains(payload.Note, "Once revocation commits, Workit rejects new requests using those broker sessions.") ||
		!strings.Contains(payload.Note, "Work already accepted may finish.") ||
		!strings.Contains(payload.Note, "330 seconds") {
		t.Fatalf("unexpected json payload: %+v", payload)
	}

	humanOut := captureStdout(t, func() {
		if err := Execute([]string{"auth", "sessions", "revoke", "--server", srv.URL}); err != nil {
			t.Fatalf("sessions revoke human: %v", err)
		}
	})
	if !strings.Contains(humanOut, "revoked\ttrue") ||
		!strings.Contains(humanOut, "Once revocation commits, Workit rejects new requests using those broker sessions.") ||
		!strings.Contains(humanOut, "330 seconds") {
		t.Fatalf("unexpected human output: %q", humanOut)
	}

	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 DELETE /oauth/sessions calls, got %d", got)
	}
}

func TestAuthSessionsRevokeRejectsForeignServerOrigin(t *testing.T) {
	var requests atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer foreign.Close()

	setupConnectedCLI(t, "https://resource.example.test")

	err := Execute([]string{"auth", "sessions", "revoke", "--server", foreign.URL})
	if err == nil || !strings.Contains(err.Error(), "wk auth id-login --resource <server>") {
		t.Fatalf("expected resource origin mismatch error, got %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("foreign server received %d HTTP requests, want zero", got)
	}
}

func TestAuthSessionsRevokeRequires204AndPropagatesErrors(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	setupConnectedCLI(t, srv.URL)

	for _, tc := range []struct {
		name    string
		code    int
		wantSub string
	}{
		{name: "unexpected_200", code: http.StatusOK, wantSub: "expected 204"},
		{name: "unauthorized_401", code: http.StatusUnauthorized, wantSub: "rejected the Automagik ID session"},
		{name: "forbidden_403", code: http.StatusForbidden, wantSub: "lacks permission"},
		{name: "unavailable_503", code: http.StatusServiceUnavailable, wantSub: "HTTP 503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status.Store(int32(tc.code))
			err := Execute([]string{"auth", "sessions", "revoke", "--server", srv.URL})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("status %d: expected error containing %q, got %v", tc.code, tc.wantSub, err)
			}
		})
	}
}

func TestAuthSessionsRevokeDryRunAndRefresh(t *testing.T) {
	var refreshCalls atomic.Int32
	var revokeCalls atomic.Int32
	var seenBearer atomic.Value
	kp := newTestEdDSAKeyPair(t, "kid-sessions-refresh")
	var refreshedJWT atomic.Value

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/oauth2/authorize",
				"token_endpoint":         srv.URL + "/oauth2/token",
				"jwks_uri":               srv.URL + "/jwks",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{kp.jwk()}})
		case r.Method == http.MethodPost && r.URL.Path == "/oauth2/token":
			refreshCalls.Add(1)
			now := time.Now().UTC()
			jwt := signTestEdDSAJWT(t,
				map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
				map[string]any{
					"iss":   srv.URL,
					"sub":   "subject-refresh",
					"aud":   srv.URL,
					"scope": "openid offline_access workit:read workit:write",
					"iat":   now.Unix(),
					"exp":   now.Add(5 * time.Minute).Unix(),
				},
				kp.priv,
			)
			refreshedJWT.Store(jwt)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  jwt,
				"refresh_token": "refreshed-direct-rt",
				"token_type":    "Bearer",
				"expires_in":    300,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/oauth/sessions":
			revokeCalls.Add(1)
			seenBearer.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "fixture-keyring-password")
	t.Setenv("WK_ACCOUNT", "")
	t.Setenv("WK_ID_SUBJECT", "")

	origHTTP := idHTTPClient
	idHTTPClient = srv.Client()
	t.Cleanup(func() { idHTTPClient = origHTTP })

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := automagikid.SaveSession(store, automagikid.LoginResult{
		Issuer:       srv.URL,
		ClientID:     "workit-cli",
		Subject:      "subject-refresh",
		Resource:     srv.URL,
		AccessToken:  "expired-direct-token",
		RefreshToken: "initial-direct-rt",
		ExpiresAt:    time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	_ = captureStdout(t, func() {
		if err := Execute([]string{"--dry-run", "--json", "auth", "sessions", "revoke", "--server", srv.URL}); err != nil {
			t.Fatalf("dry-run sessions revoke: %v", err)
		}
	})
	if revokeCalls.Load() != 0 || refreshCalls.Load() != 0 {
		t.Fatalf("dry-run should not send HTTP requests (revoke=%d refresh=%d)", revokeCalls.Load(), refreshCalls.Load())
	}

	_ = captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "sessions", "revoke"}); err != nil {
			t.Fatalf("sessions revoke after refresh: %v", err)
		}
	})
	if refreshCalls.Load() != 1 || revokeCalls.Load() != 1 {
		t.Fatalf("expected 1 refresh and 1 revoke call, got refresh=%d revoke=%d", refreshCalls.Load(), revokeCalls.Load())
	}
	wantBearer := "Bearer " + refreshedJWT.Load().(string)
	if got, _ := seenBearer.Load().(string); got != wantBearer {
		t.Fatalf("expected refreshed bearer token %q, got %q", wantBearer, got)
	}
}

func TestAuthSessionsHelpText(t *testing.T) {
	helpOut := captureStdout(t, func() {
		if err := Execute([]string{"auth", "sessions", "--help"}); err != nil {
			t.Fatalf("auth sessions --help: %v", err)
		}
	})

	normalized := strings.Join(strings.Fields(helpOut), " ")
	for _, want := range []string{
		"revoke",
		"Workit rejects new requests once revocation commits",
		"work already accepted may finish",
		"older servers may allow up to 330s",
	} {
		if !strings.Contains(normalized, want) {
			t.Fatalf("auth sessions --help missing %q in:\n%s", want, helpOut)
		}
	}
}
