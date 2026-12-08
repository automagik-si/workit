package googleauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/automagik-dev/workit/internal/config"
)

func setFastDevicePollUnit(t *testing.T) {
	t.Helper()

	orig := devicePollUnit

	t.Cleanup(func() { devicePollUnit = orig })

	devicePollUnit = time.Millisecond
}

func TestStartDeviceAuthorization_GoogleAndRFC8628(t *testing.T) {
	t.Run("google verification_url", func(t *testing.T) {
		var gotClientID, gotScope string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}

			gotClientID = r.Form.Get("client_id")
			gotScope = r.Form.Get("scope")

			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"device_code": "dev-code-1",
				"user_code": "ABCD-EFGH",
				"verification_url": "https://www.google.com/device",
				"verification_url_complete": "https://www.google.com/device?user_code=ABCD-EFGH",
				"expires_in": 1800,
				"interval": 5
			}`))
		}))
		t.Cleanup(srv.Close)

		start, err := StartDeviceAuthorization(context.Background(), DeviceAuthConfig{
			ClientID:      "cid-1",
			DeviceCodeURL: srv.URL,
			Scopes:        []string{"openid", "email"},
			HTTPClient:    srv.Client(),
		})
		if err != nil {
			t.Fatalf("StartDeviceAuthorization: %v", err)
		}

		if gotClientID != "cid-1" || gotScope != "openid email" {
			t.Fatalf("unexpected form params client_id=%q scope=%q", gotClientID, gotScope)
		}

		if start.DeviceCode != "dev-code-1" || start.UserCode != "ABCD-EFGH" {
			t.Fatalf("unexpected start: %+v", start)
		}

		if start.VerificationURL != "https://www.google.com/device" {
			t.Fatalf("unexpected verification_url: %q", start.VerificationURL)
		}

		if start.Interval != 5 {
			t.Fatalf("expected interval 5, got %d", start.Interval)
		}
	})

	t.Run("rfc8628 verification_uri and default interval", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"device_code": "dev-code-2",
				"user_code": "WXYZ-1234",
				"verification_uri": "https://example.com/device",
				"verification_uri_complete": "https://example.com/device?code=WXYZ-1234",
				"expires_in": 600
			}`))
		}))
		t.Cleanup(srv.Close)

		start, err := StartDeviceAuthorization(context.Background(), DeviceAuthConfig{
			ClientID:      "cid-2",
			DeviceCodeURL: srv.URL,
			Scopes:        []string{"openid"},
			HTTPClient:    srv.Client(),
		})
		if err != nil {
			t.Fatalf("StartDeviceAuthorization: %v", err)
		}

		if start.VerificationURL != "https://example.com/device" || start.Interval != 5 {
			t.Fatalf("unexpected start: %+v", start)
		}
	})

	t.Run("unauthorized_client returns guidance", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"Client is not enabled for device flow"}`))
		}))
		t.Cleanup(srv.Close)

		_, err := StartDeviceAuthorization(context.Background(), DeviceAuthConfig{
			ClientID:      "web-client",
			DeviceCodeURL: srv.URL,
			Scopes:        []string{"openid"},
			HTTPClient:    srv.Client(),
		})
		if !errors.Is(err, ErrDeviceClientUnsupported) {
			t.Fatalf("expected ErrDeviceClientUnsupported, got %v", err)
		}

		if !strings.Contains(err.Error(), "TV/Limited-Input") {
			t.Fatalf("expected TV/Limited-Input guidance, got %v", err)
		}
	})

	t.Run("validation", func(t *testing.T) {
		if _, err := StartDeviceAuthorization(context.Background(), DeviceAuthConfig{Scopes: []string{"openid"}}); !errors.Is(err, errMissingClientID) {
			t.Fatalf("expected errMissingClientID, got %v", err)
		}

		if _, err := StartDeviceAuthorization(context.Background(), DeviceAuthConfig{ClientID: "cid"}); !errors.Is(err, errMissingScopes) {
			t.Fatalf("expected errMissingScopes, got %v", err)
		}
	})
}

func TestPollDeviceToken_PendingSlowDownAndSuccess(t *testing.T) {
	setFastDevicePollUnit(t)

	var calls atomic.Int32
	var timestamps []time.Time

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}

		if r.Form.Get("grant_type") != deviceCodeGrantType {
			t.Fatalf("unexpected grant_type: %q", r.Form.Get("grant_type"))
		}

		timestamps = append(timestamps, time.Now())

		n := calls.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
		case 2:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"slow_down"}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"at-dev","refresh_token":"rt-dev","token_type":"Bearer","expires_in":3600}`))
		}
	}))
	t.Cleanup(srv.Close)

	tok, err := PollDeviceToken(context.Background(), DeviceAuthConfig{
		ClientID:     "cid",
		ClientSecret: "csecret",
		TokenURL:     srv.URL,
		HTTPClient:   srv.Client(),
	}, DeviceAuthStart{
		DeviceCode: "dc-1",
		ExpiresIn:  1000,
		Interval:   5,
	})
	if err != nil {
		t.Fatalf("PollDeviceToken: %v", err)
	}

	if tok.RefreshToken != "rt-dev" || tok.AccessToken != "at-dev" {
		t.Fatalf("unexpected token: %+v", tok)
	}

	if len(timestamps) != 3 {
		t.Fatalf("expected 3 poll calls, got %d", len(timestamps))
	}

	// After slow_down on call 2, gap before call 3 should be at least 10ms (5 + 5 units).
	if gap := timestamps[2].Sub(timestamps[1]); gap < 9*time.Millisecond {
		t.Fatalf("expected slow_down backoff >= ~10ms, got %v", gap)
	}
}

func TestPollDeviceToken_TerminalErrors(t *testing.T) {
	setFastDevicePollUnit(t)

	cases := []struct {
		name    string
		status  int
		body    string
		wantErr error
	}{
		{
			name:    "expired_token",
			status:  http.StatusBadRequest,
			body:    `{"error":"expired_token"}`,
			wantErr: ErrDeviceCodeExpired,
		},
		{
			name:    "access_denied",
			status:  http.StatusBadRequest,
			body:    `{"error":"access_denied"}`,
			wantErr: ErrDeviceCodeDenied,
		},
		{
			name:    "unsupported_grant_type",
			status:  http.StatusBadRequest,
			body:    `{"error":"unsupported_grant_type"}`,
			wantErr: ErrDeviceClientUnsupported,
		},
		{
			name:    "missing refresh token",
			status:  http.StatusOK,
			body:    `{"access_token":"at-only"}`,
			wantErr: errNoRefreshToken,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)

			_, err := PollDeviceToken(context.Background(), DeviceAuthConfig{
				ClientID:   "cid",
				TokenURL:   srv.URL,
				HTTPClient: srv.Client(),
			}, DeviceAuthStart{
				DeviceCode: "dc-err",
				ExpiresIn:  500,
				Interval:   1,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestAuthorizeDeviceCode_EndToEnd(t *testing.T) {
	setFastDevicePollUnit(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/device/code":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"device_code": "dc-e2e",
				"user_code": "USER-9999",
				"verification_url": "https://www.google.com/device",
				"expires_in": 500,
				"interval": 2
			}`))
		case "/token":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"access_token": "at-e2e",
				"refresh_token": "rt-e2e",
				"token_type": "Bearer",
				"expires_in": 3600
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	origReadCreds := readClientCredentials
	origDeviceEP := deviceCodeEndpoint
	origOAuthEP := oauthEndpoint
	origWriter := deviceOutputWriter

	t.Cleanup(func() {
		readClientCredentials = origReadCreds
		deviceCodeEndpoint = origDeviceEP
		oauthEndpoint = origOAuthEP
		deviceOutputWriter = origWriter
	})

	var buf bytes.Buffer

	readClientCredentials = func(_ string) (config.ClientCredentials, error) {
		return config.ClientCredentials{ClientID: "cid-e2e", ClientSecret: "csec-e2e"}, nil
	}
	deviceCodeEndpoint = srv.URL + "/device/code"
	oauthEndpoint = oauth2.Endpoint{TokenURL: srv.URL + "/token"}
	deviceOutputWriter = &buf

	rt, err := AuthorizeDeviceCode(context.Background(), AuthorizeOptions{
		Scopes:  []string{"openid", "email"},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("AuthorizeDeviceCode: %v", err)
	}

	if rt != "rt-e2e" {
		t.Fatalf("expected rt-e2e, got %q", rt)
	}

	out := buf.String()
	if !strings.Contains(out, "https://www.google.com/device") || !strings.Contains(out, "USER-9999") {
		t.Fatalf("expected verification URL and user code in output, got %q", out)
	}
}
