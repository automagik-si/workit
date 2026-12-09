package msauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthorizeDeviceCodeRequiresReadonlyFailClosed(t *testing.T) {
	_, err := AuthorizeDeviceCode(context.Background(), DeviceAuthorizeOptions{
		ExpectedEmail: "pilot@example.com",
		Readonly:      false,
	})
	if !errors.Is(err, ErrPilotScopeNotAllowed) {
		t.Fatalf("expected ErrPilotScopeNotAllowed, got %v", err)
	}
}

func TestAuthorizeDeviceCodeSucceedsAfterPendingAndSlowDown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("WK_M365_CLIENT_ID", "test-client-id")
	t.Setenv("WK_M365_TENANT_ID", "contoso")

	origEntra := entraBaseURL
	origGraph := graphMeURL
	origSleep := deviceSleepFn

	t.Cleanup(func() {
		entraBaseURL = origEntra
		graphMeURL = origGraph
		deviceSleepFn = origSleep
	})

	var mu sync.Mutex
	var pollCount int
	var gotDeviceScope string
	var gotGrantType string

	entraServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/contoso/oauth2/v2.0/devicecode":
			gotDeviceScope = r.Form.Get("scope")
			_, _ = w.Write([]byte(`{
				"device_code": "dc-123",
				"user_code": "ABCD-EFGH",
				"verification_uri": "https://microsoft.com/devicelogin",
				"expires_in": 900,
				"interval": 2,
				"message": "To sign in, open https://microsoft.com/devicelogin and enter ABCD-EFGH"
			}`))
		case "/contoso/oauth2/v2.0/token":
			gotGrantType = r.Form.Get("grant_type")

			mu.Lock()

			pollCount++
			step := pollCount

			mu.Unlock()

			switch step {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"slow_down"}`))
			default:
				_, _ = w.Write([]byte(`{"access_token":"at-xyz","refresh_token":"rt-xyz","token_type":"Bearer","expires_in":3600}`))
			}
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer entraServer.Close()

	graphServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer at-xyz" {
			t.Fatalf("Authorization = %q", got)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mail":"Pilot@Example.com"}`))
	}))
	defer graphServer.Close()

	entraBaseURL = entraServer.URL
	graphMeURL = graphServer.URL

	var sleepDurations []time.Duration
	deviceSleepFn = func(_ context.Context, d time.Duration) error {
		sleepDurations = append(sleepDurations, d)
		return nil
	}

	var prompt bytes.Buffer

	res, err := AuthorizeDeviceCode(context.Background(), DeviceAuthorizeOptions{
		ExpectedEmail: "pilot@example.com",
		Readonly:      true,
		PromptWriter:  &prompt,
	})
	if err != nil {
		t.Fatalf("AuthorizeDeviceCode: %v", err)
	}

	if res.Email != "Pilot@Example.com" || res.RefreshToken != "rt-xyz" {
		t.Fatalf("unexpected result: %#v", res)
	}

	if gotGrantType != deviceCodeGrantType {
		t.Fatalf("grant_type = %q, want %q", gotGrantType, deviceCodeGrantType)
	}

	for _, wantScope := range []string{"offline_access", "User.Read", "Mail.Read", "Calendars.Read"} {
		if !strings.Contains(gotDeviceScope, wantScope) {
			t.Fatalf("devicecode scope %q missing %s", gotDeviceScope, wantScope)
		}
	}

	for _, forbidden := range []string{"Mail.Send", "Calendars.ReadWrite"} {
		if strings.Contains(gotDeviceScope, forbidden) {
			t.Fatalf("devicecode scope %q contains forbidden %s", gotDeviceScope, forbidden)
		}
	}

	if !strings.Contains(prompt.String(), "ABCD-EFGH") {
		t.Fatalf("prompt output missing user code: %q", prompt.String())
	}

	if len(sleepDurations) != 3 {
		t.Fatalf("sleepDurations = %v, want 3 intervals", sleepDurations)
	}

	if sleepDurations[0] != 2*time.Second || sleepDurations[1] != 2*time.Second || sleepDurations[2] != 7*time.Second {
		t.Fatalf("expected slow_down +5s backoff (2s, 2s, 7s), got %v", sleepDurations)
	}
}

func TestAuthorizeDeviceCodeTerminalErrors(t *testing.T) {
	tests := []struct {
		name      string
		tokenBody string
		expected  string
		wantErr   error
	}{
		{
			name:      "expired token",
			tokenBody: `{"error":"expired_token"}`,
			wantErr:   ErrDeviceCodeExpired,
		},
		{
			name:      "authorization declined",
			tokenBody: `{"error":"authorization_declined"}`,
			wantErr:   ErrAuthorizationDeclined,
		},
		{
			name:      "missing refresh token",
			tokenBody: `{"access_token":"at","token_type":"Bearer"}`,
			wantErr:   ErrNoRefreshToken,
		},
		{
			name:      "email mismatch",
			tokenBody: `{"access_token":"at","refresh_token":"rt","token_type":"Bearer"}`,
			expected:  "other@example.com",
			wantErr:   ErrEmailMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", home)
			t.Setenv("WK_M365_CLIENT_ID", "client-id")
			t.Setenv("WK_M365_TENANT_ID", "organizations")

			origEntra := entraBaseURL
			origGraph := graphMeURL
			origSleep := deviceSleepFn

			t.Cleanup(func() {
				entraBaseURL = origEntra
				graphMeURL = origGraph
				deviceSleepFn = origSleep
			})

			entraServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				if strings.HasSuffix(r.URL.Path, "/devicecode") {
					_, _ = w.Write([]byte(`{"device_code":"dc","user_code":"CODE","verification_uri":"https://microsoft.com/devicelogin","expires_in":60,"interval":1}`))
					return
				}

				if strings.Contains(tc.tokenBody, `"error"`) {
					w.WriteHeader(http.StatusBadRequest)
				}
				_, _ = w.Write([]byte(tc.tokenBody))
			}))
			defer entraServer.Close()

			graphServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"mail":"pilot@example.com"}`))
			}))
			defer graphServer.Close()

			entraBaseURL = entraServer.URL
			graphMeURL = graphServer.URL
			deviceSleepFn = func(_ context.Context, _ time.Duration) error { return nil }

			_, err := AuthorizeDeviceCode(context.Background(), DeviceAuthorizeOptions{
				ExpectedEmail: tc.expected,
				Readonly:      true,
				PromptWriter:  &bytes.Buffer{},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}
}
