package googleapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestNewHTTPClientFromRefreshToken_Validation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	if _, err := NewHTTPClientFromRefreshToken(ctx, "", "sec", "rt", nil); !errors.Is(err, errMissingMCPClientID) {
		t.Fatalf("expected errMissingMCPClientID, got %v", err)
	}

	if _, err := NewHTTPClientFromRefreshToken(ctx, "cid", "", "rt", nil); !errors.Is(err, errMissingMCPClientSecret) {
		t.Fatalf("expected errMissingMCPClientSecret, got %v", err)
	}

	if _, err := NewHTTPClientFromRefreshToken(ctx, "cid", "sec", "", nil); !errors.Is(err, errMissingMCPRefreshToken) {
		t.Fatalf("expected errMissingMCPRefreshToken, got %v", err)
	}
}

func TestNewHTTPClientFromRefreshTokenWithOptions_RefreshesAndRetries(t *testing.T) {
	t.Parallel()

	var tokenCalls atomic.Int32
	var apiCalls atomic.Int32

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)

		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse token form: %v", err)
		}

		if got := r.Form.Get("refresh_token"); got != "rt-secret" {
			t.Fatalf("unexpected refresh_token %q", got)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mcp-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer tokenSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer mcp-access-token" {
			t.Fatalf("unexpected Authorization header %q", got)
		}

		if apiCalls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer apiSrv.Close()

	client, err := NewHTTPClientFromRefreshTokenWithOptions(
		context.Background(),
		"mcp-cid",
		"mcp-csec",
		"rt-secret",
		[]string{"https://www.googleapis.com/auth/drive.file"},
		WithMCPTokenURL(tokenSrv.URL),
	)
	if err != nil {
		t.Fatalf("NewHTTPClientFromRefreshTokenWithOptions: %v", err)
	}

	if client.Timeout != 0 {
		t.Fatalf("expected client.Timeout == 0 (body streaming safe), got %v", client.Timeout)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, apiSrv.URL+"/drive/v3/files", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after retry, got %d", resp.StatusCode)
	}

	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 token exchange call, got %d", tokenCalls.Load())
	}

	if apiCalls.Load() != 2 {
		t.Fatalf("expected 2 API calls (1 retry), got %d", apiCalls.Load())
	}
}

func TestNewRefreshTokenSource_WithMCPNoRedirectsRejectsSameAndCrossHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		location string
	}{
		{name: "same host redirect", location: "/next-token"},
		{name: "cross host redirect", location: "https://other.example.com/token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", tc.location)
				w.WriteHeader(http.StatusFound)
			}))
			defer srv.Close()

			ts, err := NewRefreshTokenSource(
				context.Background(),
				"cid-1",
				"val-1",
				"ref-1",
				[]string{"https://www.googleapis.com/auth/drive.file"},
				WithMCPTokenURL(srv.URL+"/token"),
				WithMCPNoRedirects(),
			)
			if err != nil {
				t.Fatalf("NewRefreshTokenSource: %v", err)
			}

			if _, tokErr := ts.Token(); !errors.Is(tokErr, ErrRedirectNotAllowed) {
				t.Fatalf("expected ErrRedirectNotAllowed, got %v", tokErr)
			}

			if got := calls.Load(); got != 1 {
				t.Fatalf("expected exactly 1 refresh attempt without following redirect, got %d", got)
			}
		})
	}
}
