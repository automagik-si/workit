package msgraph

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func testTokenSource() oauth2.TokenSource {
	return oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: "graph-token",
		TokenType:   "Bearer",
	})
}

func TestSearchMessagesAndGetMessage(t *testing.T) {
	var sawSearchPath string
	var sawConsistency string
	var sawGetPath string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer graph-token" {
			t.Fatalf("Authorization = %q", got)
		}

		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/me/messages":
			sawSearchPath = r.URL.RawQuery
			sawConsistency = r.Header.Get("ConsistencyLevel")
			_, _ = w.Write([]byte(`{
				"value": [{
					"id": "msg-1",
					"subject": "Quarterly Review",
					"from": {"emailAddress": {"name": "Sam", "address": "sam@example.com"}},
					"receivedDateTime": "2026-12-08T10:00:00Z",
					"bodyPreview": "See attached summary",
					"isRead": false
				}]
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/me/messages/msg-1":
			sawGetPath = r.URL.Path
			_, _ = w.Write([]byte(`{
				"id": "msg-1",
				"subject": "Quarterly Review",
				"from": {"emailAddress": {"name": "Sam", "address": "sam@example.com"}},
				"receivedDateTime": "2026-12-08T10:00:00Z",
				"bodyPreview": "See attached summary",
				"body": {"contentType": "text", "content": "Full quarterly review body"},
				"isRead": true,
				"webLink": "https://outlook.office.com/mail/id/msg-1"
			}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	client := NewClientWithTokenSource(testTokenSource(), WithBaseURL(server.URL))

	msgs, err := client.SearchMessages(context.Background(), "from:sam", 5)
	if err != nil {
		t.Fatalf("SearchMessages: %v", err)
	}

	if len(msgs) != 1 || msgs[0].ID != "msg-1" || msgs[0].From == nil || msgs[0].From.Address != "sam@example.com" {
		t.Fatalf("unexpected messages: %#v", msgs)
	}

	if sawConsistency != "eventual" {
		t.Fatalf("ConsistencyLevel = %q, want eventual", sawConsistency)
	}

	if !strings.Contains(sawSearchPath, "%24search=") || !strings.Contains(sawSearchPath, "%24top=5") {
		t.Fatalf("unexpected query: %s", sawSearchPath)
	}

	msg, err := client.GetMessage(context.Background(), "msg-1")
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}

	if sawGetPath != "/me/messages/msg-1" {
		t.Fatalf("get path = %q", sawGetPath)
	}

	if msg.Body != "Full quarterly review body" || !msg.IsRead {
		t.Fatalf("unexpected message: %#v", msg)
	}

	if _, err := client.GetMessage(context.Background(), "  "); !errors.Is(err, ErrMissingMessageID) {
		t.Fatalf("expected ErrMissingMessageID, got %v", err)
	}
}

func TestListCalendarEventsAndGetFreeBusy(t *testing.T) {
	var paths []string
	var gotFreeBusyBody graphScheduleRequest

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)

		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/me/calendarView":
			_, _ = w.Write([]byte(`{
				"value": [{
					"id": "ev-1",
					"subject": "Sync",
					"start": {"dateTime": "2026-12-08T14:00:00", "timeZone": "UTC"},
					"end": {"dateTime": "2026-12-08T14:30:00", "timeZone": "UTC"},
					"location": {"displayName": "Room A"},
					"organizer": {"emailAddress": {"name": "Alex", "address": "alex@example.com"}},
					"isAllDay": false
				}]
			}`))
		case "/me/events":
			_, _ = w.Write([]byte(`{"value": []}`))
		case "/me/calendar/getSchedule":
			if err := json.NewDecoder(r.Body).Decode(&gotFreeBusyBody); err != nil {
				t.Fatalf("decode schedule request: %v", err)
			}
			_, _ = w.Write([]byte(`{
				"value": [{
					"scheduleId": "alex@example.com",
					"availabilityView": "0200",
					"scheduleItems": [{
						"status": "busy",
						"subject": "Meeting",
						"start": {"dateTime": "2026-12-08T14:30:00", "timeZone": "UTC"},
						"end": {"dateTime": "2026-12-08T15:00:00", "timeZone": "UTC"}
					}]
				}]
			}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := NewClientWithTokenSource(testTokenSource(), WithBaseURL(server.URL))

	events, err := client.ListCalendarEvents(context.Background(), "2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z", 15)
	if err != nil {
		t.Fatalf("ListCalendarEvents: %v", err)
	}

	if len(events) != 1 || events[0].Location != "Room A" || events[0].Organizer.Address != "alex@example.com" {
		t.Fatalf("unexpected events: %#v", events)
	}

	if _, listErr := client.ListCalendarEvents(context.Background(), "", "", 10); listErr != nil {
		t.Fatalf("ListCalendarEvents without range: %v", listErr)
	}

	if _, rangeErr := client.ListCalendarEvents(context.Background(), "2026-12-08T00:00:00Z", "", 10); !errors.Is(rangeErr, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange, got %v", rangeErr)
	}

	schedules, err := client.GetFreeBusy(context.Background(), []string{"alex@example.com"}, "2026-12-08T14:00:00Z", "2026-12-08T16:00:00Z")
	if err != nil {
		t.Fatalf("GetFreeBusy: %v", err)
	}

	if len(schedules) != 1 || schedules[0].ScheduleID != "alex@example.com" || schedules[0].AvailabilityView != "0200" {
		t.Fatalf("unexpected schedules: %#v", schedules)
	}

	if len(gotFreeBusyBody.Schedules) != 1 || gotFreeBusyBody.Schedules[0] != "alex@example.com" {
		t.Fatalf("unexpected request body: %#v", gotFreeBusyBody)
	}

	if _, err := client.GetFreeBusy(context.Background(), nil, "2026-12-08T14:00:00Z", "2026-12-08T16:00:00Z"); !errors.Is(err, ErrMissingScheduleUsers) {
		t.Fatalf("expected ErrMissingScheduleUsers, got %v", err)
	}

	if len(paths) != 3 || !strings.HasPrefix(paths[0], "GET /me/calendarView?") || !strings.HasPrefix(paths[1], "GET /me/events?") || !strings.HasPrefix(paths[2], "POST /me/calendar/getSchedule?") {
		t.Fatalf("unexpected paths: %#v", paths)
	}
}

func TestGraphErrorAndBoundedRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/me/messages/denied":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"ErrorAccessDenied","message":"Access is denied."}}`))
		case "/me/messages/toolarge":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat("a", maxGraphResponseBytes+10)))
		default:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
		}
	}))
	defer server.Close()

	client := NewClientWithTokenSource(testTokenSource(), WithBaseURL(server.URL))

	_, err := client.GetMessage(context.Background(), "denied")

	var gerr *GraphError
	if !errors.As(err, &gerr) {
		t.Fatalf("expected GraphError, got %v", err)
	}

	if gerr.Status != http.StatusForbidden || gerr.Code != "ErrorAccessDenied" || gerr.Message != "Access is denied." {
		t.Fatalf("unexpected GraphError: %#v", gerr)
	}

	_, err = client.GetMessage(context.Background(), "toolarge")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestSearchMessagesEscapesBackslashAndQuotesAndGetMessageRejectsTraversal(t *testing.T) {
	var gotSearch string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSearch = r.URL.Query().Get("$search")

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":[]}`))
	}))
	defer server.Close()

	client := NewClientWithTokenSource(testTokenSource(), WithBaseURL(server.URL))

	if _, err := client.SearchMessages(context.Background(), `foo\" OR subject:secret`, 5); err != nil {
		t.Fatalf("SearchMessages: %v", err)
	}

	wantSearch := `"foo\\\" OR subject:secret"`
	if gotSearch != wantSearch {
		t.Fatalf("$search = %q, want %q", gotSearch, wantSearch)
	}

	if _, err := client.SearchMessages(context.Background(), `trailing\`, 5); err != nil {
		t.Fatalf("SearchMessages trailing backslash: %v", err)
	}

	if gotSearch != `"trailing\\"` {
		t.Fatalf("trailing backslash $search = %q, want %q", gotSearch, `"trailing\\"`)
	}

	for _, badID := range []string{".", "..", "../users", "a/b", `a\b`} {
		if _, err := client.GetMessage(context.Background(), badID); !errors.Is(err, ErrInvalidMessageID) {
			t.Fatalf("GetMessage(%q) error = %v, want ErrInvalidMessageID", badID, err)
		}
	}
}
