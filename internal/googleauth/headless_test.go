package googleauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var errOtherPoll = errors.New("something else")

func setFastPollInterval(t *testing.T) {
	t.Helper()

	orig := pollInterval

	t.Cleanup(func() { pollInterval = orig })

	pollInterval = 5 * time.Millisecond
}

func TestIsPollTimeout(t *testing.T) {
	// Direct poll timeout error.
	if !IsPollTimeout(errPollTimeout) {
		t.Fatal("expected IsPollTimeout(errPollTimeout) = true")
	}

	// Wrapped poll timeout error.
	wrapped := fmt.Errorf("outer: %w", errPollTimeout)
	if !IsPollTimeout(wrapped) {
		t.Fatal("expected IsPollTimeout(wrapped) = true")
	}

	// Unrelated error.
	if IsPollTimeout(errOtherPoll) {
		t.Fatal("expected IsPollTimeout(other) = false")
	}

	// Nil error.
	if IsPollTimeout(nil) {
		t.Fatal("expected IsPollTimeout(nil) = false")
	}
}

func TestPollOnce_Classification(t *testing.T) {
	t.Run("200 ready", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"at","refresh_token":"rt-123"}`))
		}))
		t.Cleanup(srv.Close)

		tok, done, err := pollOnce(context.Background(), srv.Client(), srv.URL)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !done || tok != "rt-123" {
			t.Fatalf("expected done=true tok=rt-123, got done=%v tok=%q", done, tok)
		}
	})

	t.Run("200 missing refresh_token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"at"}`))
		}))
		t.Cleanup(srv.Close)

		_, _, err := pollOnce(context.Background(), srv.Client(), srv.URL)
		if !errors.Is(err, errNoRefreshToken) {
			t.Fatalf("expected errNoRefreshToken, got %v", err)
		}
	})

	t.Run("200 non-JSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Not JSON</body></html>`))
		}))
		t.Cleanup(srv.Close)

		_, _, err := pollOnce(context.Background(), srv.Client(), srv.URL)
		if !errors.Is(err, ErrRelayInvalidResponse) || !errors.Is(err, ErrRelayUnavailable) {
			t.Fatalf("expected ErrRelayUnavailable + ErrRelayInvalidResponse, got %v", err)
		}
	})

	t.Run("202 and 404 pending", func(t *testing.T) {
		for _, status := range []int{http.StatusAccepted, http.StatusNotFound} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"status":"pending"}`))
			}))

			_, done, err := pollOnce(context.Background(), srv.Client(), srv.URL)
			srv.Close()

			if err != nil || done {
				t.Fatalf("status %d: expected pending (done=false, err=nil), got done=%v err=%v", status, done, err)
			}
		}
	})

	t.Run("410 consumed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"error":"consumed"}`))
		}))
		t.Cleanup(srv.Close)

		_, _, err := pollOnce(context.Background(), srv.Client(), srv.URL)
		if !errors.Is(err, ErrTokenConsumed) {
			t.Fatalf("expected ErrTokenConsumed, got %v", err)
		}
	})

	t.Run("503 JSON error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"relay_storage_unavailable","message":"KV down"}`))
		}))
		t.Cleanup(srv.Close)

		_, _, err := pollOnce(context.Background(), srv.Client(), srv.URL)
		if !errors.Is(err, ErrRelayUnavailable) {
			t.Fatalf("expected ErrRelayUnavailable, got %v", err)
		}

		if errors.Is(err, ErrRelayInvalidResponse) {
			t.Fatalf("did not expect ErrRelayInvalidResponse for JSON body, got %v", err)
		}

		if !strings.Contains(err.Error(), "relay_storage_unavailable: KV down") {
			t.Fatalf("expected extracted detail in error, got %v", err)
		}
	})

	t.Run("502 large HTML snippet bounded", func(t *testing.T) {
		longBody := "<html>" + strings.Repeat("A", 2000) + "</html>"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(longBody))
		}))
		t.Cleanup(srv.Close)

		_, _, err := pollOnce(context.Background(), srv.Client(), srv.URL)
		if !errors.Is(err, ErrRelayUnavailable) || !errors.Is(err, ErrRelayInvalidResponse) {
			t.Fatalf("expected ErrRelayUnavailable + ErrRelayInvalidResponse, got %v", err)
		}

		if len(err.Error()) > 800 {
			t.Fatalf("expected bounded error snippet, got len=%d", len(err.Error()))
		}
	})
}

func TestPollForToken_AbortsFastOnConsecutive5xx(t *testing.T) {
	setFastPollInterval(t)

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"relay_storage_unavailable","message":"KV offline"}`))
	}))
	t.Cleanup(srv.Close)

	start := time.Now()
	_, err := PollForToken(context.Background(), srv.URL, "state-1", 5*time.Second)
	elapsed := time.Since(start)

	if !errors.Is(err, ErrRelayUnavailable) {
		t.Fatalf("expected ErrRelayUnavailable, got %v", err)
	}

	if IsPollTimeout(err) {
		t.Fatalf("expected abort before poll timeout, got timeout: %v", err)
	}

	if !strings.Contains(err.Error(), "--no-relay") ||
		!strings.Contains(err.Error(), "wk auth id-login && wk auth connect google") {
		t.Fatalf("expected cloud connection and --no-relay guidance, got %v", err)
	}

	if got := calls.Load(); got != maxConsecutivePollErrors {
		t.Fatalf("expected %d poll attempts, got %d", maxConsecutivePollErrors, got)
	}

	if elapsed > time.Second {
		t.Fatalf("expected fast abort, took %v", elapsed)
	}
}

func TestPollForToken_AbortsFastOnConsecutiveNonJSON(t *testing.T) {
	setFastPollInterval(t)

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><body>502 Bad Gateway</body></html>`))
	}))
	t.Cleanup(srv.Close)

	_, err := PollForToken(context.Background(), srv.URL, "state-2", 5*time.Second)
	if !errors.Is(err, ErrRelayUnavailable) || !errors.Is(err, ErrRelayInvalidResponse) {
		t.Fatalf("expected ErrRelayUnavailable + ErrRelayInvalidResponse, got %v", err)
	}

	if got := calls.Load(); got != maxConsecutivePollErrors {
		t.Fatalf("expected %d poll attempts, got %d", maxConsecutivePollErrors, got)
	}
}

func TestPollForToken_ResetsConsecutiveErrorsOnPending(t *testing.T) {
	setFastPollInterval(t)

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		switch n {
		case 1, 2, 4, 5:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"transient"}`))
		case 3:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"refresh_token":"rt-recovered"}`))
		}
	}))
	t.Cleanup(srv.Close)

	tok, err := PollForToken(context.Background(), srv.URL, "state-3", 5*time.Second)
	if err != nil {
		t.Fatalf("expected recovery after pending reset, got %v", err)
	}

	if tok != "rt-recovered" {
		t.Fatalf("expected rt-recovered, got %q", tok)
	}
}

func TestPollForToken_Client4xxFailsFastImmediately(t *testing.T) {
	setFastPollInterval(t)

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_state","message":"bad state parameter"}`))
	}))
	t.Cleanup(srv.Close)

	_, err := PollForToken(context.Background(), srv.URL, "bad", 5*time.Second)
	if !errors.Is(err, ErrRelayUnavailable) {
		t.Fatalf("expected ErrRelayUnavailable on 400, got %v", err)
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected immediate fail-fast after 1 attempt, got %d", got)
	}
}

func TestPollForToken_RateLimit429RetriesAndRecovers(t *testing.T) {
	setFastPollInterval(t)

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))

			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"refresh_token":"rt-after-429"}`))
	}))
	t.Cleanup(srv.Close)

	tok, err := PollForToken(context.Background(), srv.URL, "state-429", 5*time.Second)
	if err != nil {
		t.Fatalf("expected recovery after 429s, got %v", err)
	}

	if tok != "rt-after-429" {
		t.Fatalf("expected rt-after-429, got %q", tok)
	}
}

func TestPollForToken_Timeout(t *testing.T) {
	setFastPollInterval(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	}))
	t.Cleanup(srv.Close)

	_, err := PollForToken(context.Background(), srv.URL, "state-timeout", 40*time.Millisecond)
	if !IsPollTimeout(err) {
		t.Fatalf("expected poll timeout, got %v", err)
	}
}
