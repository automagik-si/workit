package automagikid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestLoginLoopback_SuccessPKCEAnd127001Redirect(t *testing.T) {
	t.Parallel()

	kp := newTestKeyPair(t, "kid-loopback")

	var mu sync.Mutex
	var gotRedirectURI string
	var gotScopeAuth string
	var gotResourceAuth string
	var gotCodeChallenge string
	var gotChallengeMethod string
	var gotVerifier string
	var gotResourceToken string
	var gotGrantType string

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer:                            srv.URL + "/api/auth",
				AuthorizationEndpoint:             srv.URL + "/api/auth/oauth2/authorize",
				TokenEndpoint:                     srv.URL + "/api/auth/oauth2/token",
				UserinfoEndpoint:                  srv.URL + "/api/auth/oauth2/userinfo",
				JWKSURI:                           srv.URL + "/api/auth/jwks",
				AuthResponseIssParameterSupported: true,
			})
		case "/api/auth/jwks":
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{kp.jwk()}})
		case "/api/auth/oauth2/token":
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}

			mu.Lock()
			gotGrantType = r.Form.Get("grant_type")
			gotVerifier = r.Form.Get("code_verifier")
			gotResourceToken = r.Form.Get("resource")

			mu.Unlock()

			now := time.Now().UTC()
			accessJWT := signTestJWT(t,
				map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
				map[string]any{
					"iss":       srv.URL + "/api/auth",
					"sub":       "user-loopback-1",
					"aud":       []string{DefaultResourceURL, srv.URL + "/api/auth/oauth2/userinfo"},
					"exp":       now.Add(5 * time.Minute).Unix(),
					"scope":     "openid workit:read workit:write",
					"client_id": DefaultCLIClientID,
				},
				kp.priv,
			)

			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  accessJWT,
				"refresh_token": "rt-loopback-1",
				"token_type":    "Bearer",
				"expires_in":    300,
			})
		case "/api/auth/oauth2/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub":   "user-loopback-1",
				"email": "alice@example.com",
				"name":  "Alice Example",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewCLIAuthClient()
	var promptBuf bytes.Buffer

	res, err := client.LoginLoopback(context.Background(), LoopbackConfig{
		Issuer:       srv.URL + "/api/auth",
		HTTPClient:   srv.Client(),
		PromptWriter: &promptBuf,
		Timeout:      10 * time.Second,
		OpenBrowser: func(ctx context.Context, rawAuthURL string) error {
			parsed, parseErr := url.Parse(rawAuthURL)
			if parseErr != nil {
				return fmt.Errorf("parse auth url: %w", parseErr)
			}

			q := parsed.Query()

			mu.Lock()
			gotRedirectURI = q.Get("redirect_uri")
			gotScopeAuth = q.Get("scope")
			gotResourceAuth = q.Get("resource")
			gotCodeChallenge = q.Get("code_challenge")
			gotChallengeMethod = q.Get("code_challenge_method")

			mu.Unlock()

			cbURL, parseErr := url.Parse(q.Get("redirect_uri"))
			if parseErr != nil {
				return fmt.Errorf("parse callback url: %w", parseErr)
			}

			cbQ := cbURL.Query()
			cbQ.Set("code", "auth-code-123")
			cbQ.Set("state", q.Get("state"))
			cbQ.Set("iss", srv.URL+"/api/auth")
			cbURL.RawQuery = cbQ.Encode()

			go func() {
				req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, cbURL.String(), nil)
				if reqErr != nil {
					return
				}

				resp, doErr := http.DefaultClient.Do(req)
				if doErr == nil {
					_ = resp.Body.Close()
				}
			}()

			return nil
		},
	})
	if err != nil {
		t.Fatalf("LoginLoopback: %v", err)
	}

	if !strings.HasPrefix(gotRedirectURI, "http://127.0.0.1:") || !strings.HasSuffix(gotRedirectURI, "/callback") {
		t.Fatalf("expected http://127.0.0.1:<port>/callback, got %q", gotRedirectURI)
	}

	if strings.Contains(gotRedirectURI, "localhost") {
		t.Fatalf("redirect_uri must never use localhost: %q", gotRedirectURI)
	}

	if gotResourceAuth != DefaultResourceURL || gotResourceToken != DefaultResourceURL {
		t.Fatalf("unexpected resource auth=%q token=%q", gotResourceAuth, gotResourceToken)
	}

	wantDefaultScopes := []string{"openid", "profile", "offline_access", DefaultScopeRead, DefaultScopeWrite}
	gotAuthScopes := strings.Fields(gotScopeAuth)

	if !slices.Equal(gotAuthScopes, wantDefaultScopes) || slices.Contains(gotAuthScopes, "email") {
		t.Fatalf("unexpected default loopback scopes %v, want %v (without email)", gotAuthScopes, wantDefaultScopes)
	}

	if gotGrantType != "authorization_code" || gotChallengeMethod != "S256" {
		t.Fatalf("unexpected grant=%q challenge_method=%q", gotGrantType, gotChallengeMethod)
	}

	sum := sha256.Sum256([]byte(gotVerifier))
	expectedChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if gotCodeChallenge != expectedChallenge {
		t.Fatalf("PKCE S256 mismatch: challenge=%q want=%q", gotCodeChallenge, expectedChallenge)
	}

	if res.Subject != "user-loopback-1" || res.Email != "alice@example.com" || res.RefreshToken != "rt-loopback-1" {
		t.Fatalf("unexpected login result: %+v", res)
	}
}

func TestLoginLoopback_RejectsLocalhostAndIssuerMismatch(t *testing.T) {
	t.Parallel()

	client := NewCLIAuthClient()

	t.Run("rejects localhost listen address", func(t *testing.T) {
		t.Parallel()

		_, err := client.LoginLoopback(context.Background(), LoopbackConfig{
			ListenAddr: "localhost:8085",
		})
		if !errors.Is(err, ErrNonLoopbackAddress) {
			t.Fatalf("expected ErrNonLoopbackAddress, got %v", err)
		}
	})

	t.Run("rejects RFC 9207 iss mismatch on callback", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server

		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/auth/.well-known/openid-configuration" {
				_ = json.NewEncoder(w).Encode(DiscoveryDocument{
					Issuer:                            srv.URL + "/api/auth",
					AuthorizationEndpoint:             srv.URL + "/api/auth/oauth2/authorize",
					TokenEndpoint:                     srv.URL + "/api/auth/oauth2/token",
					JWKSURI:                           srv.URL + "/api/auth/jwks",
					AuthResponseIssParameterSupported: true,
				})

				return
			}

			http.NotFound(w, r)
		}))
		defer srv.Close()

		_, err := client.LoginLoopback(context.Background(), LoopbackConfig{
			Issuer:       srv.URL + "/api/auth",
			HTTPClient:   srv.Client(),
			PromptWriter: &bytes.Buffer{},
			Timeout:      5 * time.Second,
			OpenBrowser: func(ctx context.Context, rawAuthURL string) error {
				parsed, _ := url.Parse(rawAuthURL)
				q := parsed.Query()
				cbURL, _ := url.Parse(q.Get("redirect_uri"))
				cbQ := cbURL.Query()
				cbQ.Set("code", "auth-code")
				cbQ.Set("state", q.Get("state"))
				cbQ.Set("iss", "https://attacker.example/api/auth")
				cbURL.RawQuery = cbQ.Encode()

				go func() {
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cbURL.String(), nil)
					if resp, doErr := http.DefaultClient.Do(req); doErr == nil {
						_ = resp.Body.Close()
					}
				}()

				return nil
			},
		})
		if !errors.Is(err, ErrCallbackIssuerMismatch) {
			t.Fatalf("expected ErrCallbackIssuerMismatch, got %v", err)
		}
	})
}

func TestLoginDeviceCode_SuccessOmitsUserIDAndHandlesSlowDown(t *testing.T) {
	t.Parallel()

	kp := newTestKeyPair(t, "kid-device")

	var mu sync.Mutex
	var pollTimes []time.Time
	var pollCount atomic.Int32
	var hadUserID bool
	var gotDeviceScope string

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer:                      srv.URL + "/api/auth",
				AuthorizationEndpoint:       srv.URL + "/api/auth/oauth2/authorize",
				TokenEndpoint:               srv.URL + "/api/auth/oauth2/token",
				DeviceAuthorizationEndpoint: srv.URL + "/api/auth/device/code",
				UserinfoEndpoint:            srv.URL + "/api/auth/oauth2/userinfo",
				JWKSURI:                     srv.URL + "/api/auth/jwks",
			})
		case "/api/auth/jwks":
			_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{kp.jwk()}})
		case "/api/auth/device/code":
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}

			mu.Lock()
			hadUserID = r.Form.Has("user_id")
			gotDeviceScope = r.Form.Get("scope")

			mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dc-abc",
				"user_code":                 "WXYZ-1234",
				"verification_uri":          "https://id.automagik.si/device",
				"verification_uri_complete": "https://id.automagik.si/device?user_code=WXYZ-1234",
				"expires_in":                600,
				"interval":                  1,
			})
		case "/api/auth/oauth2/token":
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}

			if r.Form.Get("grant_type") != deviceCodeGrantType {
				t.Fatalf("unexpected grant_type: %q", r.Form.Get("grant_type"))
			}

			mu.Lock()

			pollTimes = append(pollTimes, time.Now())

			mu.Unlock()

			step := pollCount.Add(1)
			switch step {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"slow_down"}`))
			default:
				now := time.Now().UTC()
				accessJWT := signTestJWT(t,
					map[string]any{"alg": "EdDSA", "typ": "at+jwt", "kid": kp.kid},
					map[string]any{
						"iss":       srv.URL + "/api/auth",
						"sub":       "user-device-1",
						"aud":       DefaultResourceURL,
						"exp":       now.Add(5 * time.Minute).Unix(),
						"scope":     "workit:read workit:write",
						"client_id": DefaultCLIClientID,
					},
					kp.priv,
				)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  accessJWT,
					"refresh_token": "rt-device-1",
					"token_type":    "Bearer",
					"expires_in":    300,
				})
			}
		case "/api/auth/oauth2/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub":   "user-device-1",
				"email": "bob@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var promptBuf bytes.Buffer
	client := NewCLIAuthClient()

	res, err := client.LoginDeviceCode(context.Background(), DeviceLoginConfig{
		Issuer:       srv.URL + "/api/auth",
		HTTPClient:   srv.Client(),
		PromptWriter: &promptBuf,
		PollUnit:     10 * time.Millisecond,
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("LoginDeviceCode: %v", err)
	}

	if hadUserID {
		t.Fatalf("POST /api/auth/device/code MUST NOT send user_id")
	}

	wantDeviceScopes := []string{"openid", "profile", "offline_access", DefaultScopeRead, DefaultScopeWrite}
	gotDeviceScopes := strings.Fields(gotDeviceScope)

	if !slices.Equal(gotDeviceScopes, wantDeviceScopes) || slices.Contains(gotDeviceScopes, "email") {
		t.Fatalf("unexpected default device scopes %v, want %v (without email)", gotDeviceScopes, wantDeviceScopes)
	}

	out := promptBuf.String()
	if !strings.Contains(out, "https://id.automagik.si/device") || !strings.Contains(out, "WXYZ-1234") {
		t.Fatalf("expected verification_uri and user_code in prompt output, got %q", out)
	}

	if pollCount.Load() != 3 {
		t.Fatalf("expected 3 token polls, got %d", pollCount.Load())
	}

	if len(pollTimes) == 3 {
		gapAfterSlowDown := pollTimes[2].Sub(pollTimes[1])
		// Interval started at 1*10ms, after slow_down became (1+5)*10ms = 60ms.
		if gapAfterSlowDown < 45*time.Millisecond {
			t.Fatalf("expected slow_down backoff >= 45ms, got %v", gapAfterSlowDown)
		}
	}

	if res.Subject != "user-device-1" || res.Email != "bob@example.com" || res.RefreshToken != "rt-device-1" {
		t.Fatalf("unexpected device login result: %+v", res)
	}
}

func TestLoginDeviceCode_DiagnosticsOn400And403(t *testing.T) {
	t.Parallel()

	client := NewCLIAuthClient()

	for _, tc := range []struct {
		name       string
		statusCode int
		body       string
		wantSubstr string
	}{
		{
			name:       "400 invalid_request",
			statusCode: http.StatusBadRequest,
			body:       `{"error":"invalid_request","error_description":"user_id is forbidden"}`,
			wantSubstr: "HTTP 400 (invalid_request)",
		},
		{
			name:       "403 client disabled",
			statusCode: http.StatusForbidden,
			body:       `{"error":"unauthorized_client","error_description":"client disabled"}`,
			wantSubstr: "HTTP 403 (unauthorized_client)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var srv *httptest.Server

			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/auth/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(DiscoveryDocument{
						Issuer:                      srv.URL + "/api/auth",
						AuthorizationEndpoint:       srv.URL + "/api/auth/oauth2/authorize",
						TokenEndpoint:               srv.URL + "/api/auth/oauth2/token",
						DeviceAuthorizationEndpoint: srv.URL + "/api/auth/device/code",
						JWKSURI:                     srv.URL + "/api/auth/jwks",
					})
				case "/api/auth/device/code":
					w.WriteHeader(tc.statusCode)
					_, _ = w.Write([]byte(tc.body))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			_, err := client.LoginDeviceCode(context.Background(), DeviceLoginConfig{
				Issuer:       srv.URL + "/api/auth",
				HTTPClient:   srv.Client(),
				PromptWriter: &bytes.Buffer{},
			})
			if !errors.Is(err, ErrDeviceCodeRequestFailed) {
				t.Fatalf("expected ErrDeviceCodeRequestFailed, got %v", err)
			}

			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("expected diagnostic %q in %q", tc.wantSubstr, err.Error())
			}
		})
	}
}

func TestLoginDeviceCode_TokenPollingErrors(t *testing.T) {
	t.Parallel()

	client := NewCLIAuthClient()

	for _, tc := range []struct {
		name    string
		errCode string
		wantErr error
	}{
		{name: "expired_token", errCode: "expired_token", wantErr: ErrDeviceCodeExpired},
		{name: "access_denied", errCode: "access_denied", wantErr: ErrAccessDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var srv *httptest.Server

			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/auth/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(DiscoveryDocument{
						Issuer:                      srv.URL + "/api/auth",
						AuthorizationEndpoint:       srv.URL + "/api/auth/oauth2/authorize",
						TokenEndpoint:               srv.URL + "/api/auth/oauth2/token",
						DeviceAuthorizationEndpoint: srv.URL + "/api/auth/device/code",
						JWKSURI:                     srv.URL + "/api/auth/jwks",
					})
				case "/api/auth/device/code":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"device_code":      "dc-1",
						"user_code":        "ABCD-1234",
						"verification_uri": "https://id.automagik.si/device",
						"expires_in":       60,
						"interval":         1,
					})
				case "/api/auth/oauth2/token":
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": tc.errCode})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			_, err := client.LoginDeviceCode(context.Background(), DeviceLoginConfig{
				Issuer:       srv.URL + "/api/auth",
				HTTPClient:   srv.Client(),
				PromptWriter: &bytes.Buffer{},
				PollUnit:     5 * time.Millisecond,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestLoginDeviceCode_RateLimitBackoff(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		headerName string
		header     func() string
		wantWait   time.Duration
		expiresIn  int
		wantErr    error
	}{
		{
			name: "Retry-After seconds", headerName: "Retry-After",
			header: func() string { return "12" }, wantWait: 12 * time.Second,
		},
		{
			name: "X-Retry-After date", headerName: "X-Retry-After",
			header:   func() string { return time.Now().Add(9 * time.Second).UTC().Format(http.TimeFormat) },
			wantWait: 9 * time.Second,
		},
		{name: "no header", wantWait: 6 * time.Second},
		{
			name: "short header", headerName: "Retry-After",
			header: func() string { return "2" }, wantWait: 6 * time.Second,
		},
		{
			name: "bounded header", headerName: "Retry-After",
			header: func() string { return "300" }, wantWait: 120 * time.Second,
		},
		{
			name: "device code expires during backoff", headerName: "Retry-After",
			header: func() string { return "60" }, expiresIn: 4,
			wantWait: 3 * time.Second, wantErr: ErrDeviceCodeExpired,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				const issuer = "https://id.example.test"
				var firstPoll time.Time
				var polls int

				client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
					var body string

					switch req.URL.Path {
					case "/.well-known/openid-configuration":
						body = `{
							"issuer":"https://id.example.test",
							"authorization_endpoint":"https://id.example.test/authorize",
							"token_endpoint":"https://id.example.test/token",
							"device_authorization_endpoint":"https://id.example.test/device",
							"jwks_uri":"https://id.example.test/jwks"
						}`
					case "/device":
						body = fmt.Sprintf(`{"device_code":"fixture","user_code":"ABCD-1234",
							"verification_uri":"https://id.example.test/verify","interval":1,"expires_in":%d}`, tc.expiresIn)
					case "/token":
						polls++
						if polls == 1 {
							firstPoll = time.Now()
							resp.StatusCode = http.StatusTooManyRequests

							if tc.header != nil {
								resp.Header.Set(tc.headerName, tc.header())
							}
							body = `{"message":"Too many requests"}`
						} else {
							resp.StatusCode = http.StatusBadRequest
							body = `{"error":"access_denied"}`
						}
					default:
						t.Fatalf("unexpected request: %s", req.URL)
					}
					resp.Body = io.NopCloser(strings.NewReader(body))

					return resp, nil
				})}

				_, err := NewCLIAuthClient().LoginDeviceCode(t.Context(), DeviceLoginConfig{
					Issuer: issuer, HTTPClient: client, PromptWriter: io.Discard,
				})

				wantErr, wantPolls := ErrAccessDenied, 2
				if tc.wantErr != nil {
					wantErr, wantPolls = tc.wantErr, 1
				}

				if !errors.Is(err, wantErr) || polls != wantPolls {
					t.Fatalf("expected %v after %d polls, got %v after %d polls", wantErr, wantPolls, err, polls)
				}

				if got := time.Since(firstPoll); got != tc.wantWait {
					t.Fatalf("wait after HTTP 429 = %v, want %v", got, tc.wantWait)
				}
			})
		})
	}
}
