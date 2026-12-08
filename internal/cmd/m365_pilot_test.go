package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/automagik-dev/workit/internal/msauth"
	"github.com/automagik-dev/workit/internal/msgraph"
	"github.com/automagik-dev/workit/internal/secrets"
)

func TestM365ReadOnlyPilotCommandsDryRunPreview(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "outlook search",
			args: []string{"--json", "--dry-run", "--read-only", "m365", "outlook", "search", "--query", "from:sam"},
			want: "m365.outlook.search",
		},
		{
			name: "outlook message get",
			args: []string{"--json", "--dry-run", "--read-only", "m365", "outlook", "message", "get", "AAMk-message-id"},
			want: "m365.outlook.message.get",
		},
		{
			name: "calendar events",
			args: []string{"--json", "--dry-run", "--read-only", "m365", "calendar", "events", "--from", "2026-05-31T00:00:00Z", "--to", "2026-06-01T00:00:00Z"},
			want: "m365.calendar.events",
		},
		{
			name: "calendar freebusy",
			args: []string{"--json", "--dry-run", "--read-only", "m365", "calendar", "freebusy", "--users", "alex@example.com,sam@example.com"},
			want: "m365.calendar.freebusy",
		},
		{
			name: "calendar freebusy without users",
			args: []string{"--json", "--dry-run", "--read-only", "m365", "calendar", "freebusy"},
			want: "m365.calendar.freebusy",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				_ = captureStderr(t, func() {
					if err := Execute(tt.args); err != nil {
						t.Fatalf("Execute(%v): %v", tt.args, err)
					}
				})
			})

			var got map[string]any
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatalf("json output: %v\n%s", err, out)
			}
			if got["operation"] != tt.want {
				t.Fatalf("operation = %v, want %s; output=%s", got["operation"], tt.want, out)
			}
			if got["provider"] != "microsoft_graph" {
				t.Fatalf("provider = %v, want microsoft_graph; output=%s", got["provider"], out)
			}
			if got["mode"] != "read_only_pilot" {
				t.Fatalf("mode = %v, want read_only_pilot; output=%s", got["mode"], out)
			}
			if got["status"] != "ready_for_m365_auth" {
				t.Fatalf("status = %v, want ready_for_m365_auth; output=%s", got["status"], out)
			}
			if tt.name == "calendar freebusy without users" {
				request, ok := got["request"].(map[string]any)
				if !ok {
					t.Fatalf("request has type %T, want object; output=%s", got["request"], out)
				}
				users, ok := request["users"].([]any)
				if !ok {
					t.Fatalf("request.users has type %T, want empty array; output=%s", request["users"], out)
				}
				if len(users) != 0 {
					t.Fatalf("request.users = %#v, want empty array", users)
				}
			}
		})
	}
}

func TestM365LiveCommandsRequireAuthenticatedAccountFailClosed(t *testing.T) {
	origOpen := openSecretsStore
	t.Cleanup(func() { openSecretsStore = origOpen })

	store := newMemSecretsStore()
	openSecretsStore = func() (secrets.Store, error) { return store, nil }
	t.Setenv("WK_ACCOUNT", "")

	_ = captureStderr(t, func() {
		err := Execute([]string{"--json", "--read-only", "m365", "outlook", "search", "--query", "from:sam"})
		if err == nil {
			t.Fatal("expected unauthenticated m365 live command to fail closed")
		}
		if !strings.Contains(err.Error(), "missing m365 account") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestM365LiveCommandsExecuteAgainstMicrosoftGraph(t *testing.T) {
	origOpen := openSecretsStore
	origNewClient := newM365GraphClient
	t.Cleanup(func() {
		openSecretsStore = origOpen
		newM365GraphClient = origNewClient
	})

	store := newMemSecretsStore()
	_ = store.SetToken(msauth.ClientName, "pilot@example.com", secrets.Token{
		Client:       msauth.ClientName,
		Email:        "pilot@example.com",
		Services:     []string{"m365"},
		Scopes:       msauth.PilotAllowedScopes(),
		RefreshToken: "m365-refresh-token",
	})
	openSecretsStore = func() (secrets.Store, error) { return store, nil }

	graphServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer live-access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"InvalidAuthenticationToken","message":"unauthorized"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/me/messages":
			_, _ = w.Write([]byte(`{"value":[{"id":"msg-1","subject":"Hello M365","from":{"emailAddress":{"name":"Sam","address":"sam@example.com"}},"receivedDateTime":"2026-12-08T10:00:00Z","bodyPreview":"Preview","isRead":true}]}`))
		case "/me/messages/msg-1":
			_, _ = w.Write([]byte(`{"id":"msg-1","subject":"Hello M365","from":{"emailAddress":{"name":"Sam","address":"sam@example.com"}},"receivedDateTime":"2026-12-08T10:00:00Z","body":{"contentType":"text","content":"Body text"},"isRead":true}`))
		case "/me/calendarView":
			_, _ = w.Write([]byte(`{"value":[{"id":"ev-1","subject":"Standup","start":{"dateTime":"2026-12-08T09:00:00Z","timeZone":"UTC"},"end":{"dateTime":"2026-12-08T09:30:00Z","timeZone":"UTC"},"location":{"displayName":"Teams"}}]}`))
		case "/me/calendar/getSchedule":
			_, _ = w.Write([]byte(`{"value":[{"scheduleId":"alex@example.com","availabilityView":"020","scheduleItems":[{"status":"busy","subject":"Sync"}]}]}`))
		default:
			t.Fatalf("unexpected Graph path: %s", r.URL.Path)
		}
	}))
	defer graphServer.Close()

	newM365GraphClient = func(_ context.Context, _ secrets.Store, email string) (*msgraph.Client, error) {
		if email != "pilot@example.com" {
			t.Fatalf("resolved account = %q, want pilot@example.com", email)
		}
		return msgraph.NewClientWithTokenSource(
			oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "live-access-token", TokenType: "Bearer"}),
			msgraph.WithBaseURL(graphServer.URL),
		), nil
	}

	t.Run("outlook search json", func(t *testing.T) {
		out := captureStdout(t, func() {
			_ = captureStderr(t, func() {
				if err := Execute([]string{"--json", "--read-only", "m365", "outlook", "search", "--query", "from:sam"}); err != nil {
					t.Fatalf("outlook search: %v", err)
				}
			})
		})
		var got map[string]any
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("json: %v\n%s", err, out)
		}
		if got["account"] != "pilot@example.com" || got["count"] != float64(1) {
			t.Fatalf("unexpected output: %#v", got)
		}
	})

	t.Run("outlook message get json", func(t *testing.T) {
		out := captureStdout(t, func() {
			_ = captureStderr(t, func() {
				if err := Execute([]string{"--json", "--read-only", "m365", "outlook", "message", "get", "msg-1"}); err != nil {
					t.Fatalf("outlook message get: %v", err)
				}
			})
		})
		if !strings.Contains(out, "Body text") {
			t.Fatalf("missing message body: %s", out)
		}
	})

	t.Run("calendar events json", func(t *testing.T) {
		out := captureStdout(t, func() {
			_ = captureStderr(t, func() {
				if err := Execute([]string{"--json", "--read-only", "m365", "calendar", "events", "--from", "2026-12-08T00:00:00Z", "--to", "2026-12-09T00:00:00Z"}); err != nil {
					t.Fatalf("calendar events: %v", err)
				}
			})
		})
		if !strings.Contains(out, "Standup") {
			t.Fatalf("missing calendar event: %s", out)
		}
	})

	t.Run("calendar freebusy plain", func(t *testing.T) {
		out := captureStdout(t, func() {
			_ = captureStderr(t, func() {
				if err := Execute([]string{"--plain", "--read-only", "m365", "calendar", "freebusy", "--users", "alex@example.com", "--from", "2026-12-08T09:00:00Z", "--to", "2026-12-08T10:30:00Z"}); err != nil {
					t.Fatalf("calendar freebusy: %v", err)
				}
			})
		})
		if !strings.Contains(out, "alex@example.com") || !strings.Contains(out, "020") {
			t.Fatalf("unexpected freebusy plain output: %s", out)
		}
	})
}

func TestM365PilotCommandsRequireExplicitReadOnlyFlag(t *testing.T) {
	_ = captureStderr(t, func() {
		err := Execute([]string{"--json", "m365", "outlook", "search", "--query", "from:sam"})
		if err == nil {
			t.Fatal("expected m365 pilot command without --read-only to fail closed")
		}
		if !strings.Contains(err.Error(), "--read-only") {
			t.Fatalf("expected --read-only error, got: %v", err)
		}
	})
}

func TestAuthServicesJSONIncludesM365PilotReadOnlyScopes(t *testing.T) {
	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "auth", "services"}); err != nil {
				t.Fatalf("auth services: %v", err)
			}
		})
	})

	var payload struct {
		Services []struct {
			Service string   `json:"service"`
			Scopes  []string `json:"scopes"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("json output: %v\n%s", err, out)
	}

	var scopes []string
	for _, service := range payload.Services {
		if service.Service == "m365" {
			scopes = service.Scopes
			break
		}
	}
	if len(scopes) == 0 {
		t.Fatalf("auth services missing m365 service: %s", out)
	}
	for _, scope := range []string{"User.Read", "Mail.Read", "Calendars.Read"} {
		if !slices.Contains(scopes, scope) {
			t.Fatalf("m365 auth services missing %s: %#v", scope, scopes)
		}
	}
	for _, forbidden := range []string{"Mail.Send", "Calendars.ReadWrite"} {
		if slices.Contains(scopes, forbidden) {
			t.Fatalf("m365 auth services exposed write scope %s: %#v", forbidden, scopes)
		}
	}
}
