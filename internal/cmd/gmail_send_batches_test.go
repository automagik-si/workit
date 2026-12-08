package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"google.golang.org/api/gmail/v1"
	"google.golang.org/api/option"

	"github.com/automagik-si/workit/internal/outfmt"
	"github.com/automagik-si/workit/internal/ui"
)

func TestReplyHeaders_Message(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/gmail/v1")
		switch {
		case r.Method == http.MethodGet && path == "/users/me/messages/m1":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "m1",
				"threadId": "t1",
				"payload": map[string]any{
					"headers": []map[string]any{
						{"name": "Message-ID", "value": "<m1>"},
						{"name": "References", "value": "<ref1>"},
					},
				},
			})
			return
		default:
			http.NotFound(w, r)
			return
		}
	}))
	defer srv.Close()

	svc, err := gmail.NewService(context.Background(),
		option.WithoutAuthentication(),
		option.WithHTTPClient(srv.Client()),
		option.WithEndpoint(srv.URL+"/"),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	info, err := fetchReplyInfo(context.Background(), svc, "m1", "", false)
	if err != nil {
		t.Fatalf("fetchReplyInfo: %v", err)
	}
	if info.InReplyTo != "<m1>" || info.References == "" || info.ThreadID != "t1" {
		t.Fatalf("unexpected reply headers: %q %q %q", info.InReplyTo, info.References, info.ThreadID)
	}
}

func TestWriteSendResults_TextMultiple(t *testing.T) {
	out := captureStdout(t, func() {
		u, err := ui.New(ui.Options{Stdout: os.Stdout, Stderr: io.Discard, Color: "never"})
		if err != nil {
			t.Fatalf("ui.New: %v", err)
		}
		ctx := outfmt.WithMode(context.Background(), outfmt.Mode{JSON: false})

		if err := writeSendResults(ctx, u, "from@example.com", []sendResult{
			{MessageID: "m1", ThreadID: "t1", To: "a@example.com"},
			{MessageID: "m2", ThreadID: "t2", To: "b@example.com"},
		}); err != nil {
			t.Fatalf("writeSendResults: %v", err)
		}
	})
	if !strings.Contains(out, "message_id") || !strings.Contains(out, "to\ta@example.com") {
		t.Fatalf("unexpected output: %q", out)
	}
}
