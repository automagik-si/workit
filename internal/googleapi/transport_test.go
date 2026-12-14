package googleapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// mockTransport implements http.RoundTripper for testing
type mockTransport struct {
	responses []*http.Response
	errors    []error
	calls     int
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	idx := m.calls
	m.calls++

	if idx < len(m.errors) && m.errors[idx] != nil {
		return nil, m.errors[idx]
	}

	if idx < len(m.responses) {
		return m.responses[idx], nil
	}

	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func TestRetryTransport_Success(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))},
		},
	}

	rt := NewRetryTransport(mock)
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 200 {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	if mock.calls != 1 {
		t.Errorf("expected 1 call, got %d", mock.calls)
	}
}

func TestRetryTransport_RateLimit_Retry(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
			{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))},
		},
	}

	rt := NewRetryTransport(mock)
	rt.BaseDelay = 10 * time.Millisecond // Speed up test

	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 200 {
		t.Errorf("expected 200 after retry, got %d", resp.StatusCode)
	}

	if mock.calls != 2 {
		t.Errorf("expected 2 calls (1 retry), got %d", mock.calls)
	}
}

func TestRetryTransport_RateLimit_MaxRetries(t *testing.T) {
	// All responses are 429
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
		},
	}

	rt := NewRetryTransport(mock)
	rt.BaseDelay = 1 * time.Millisecond
	rt.MaxRetries429 = 2

	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 429 {
		t.Errorf("expected 429 after max retries, got %d", resp.StatusCode)
	}
	// 1 initial + 2 retries = 3 total

	if mock.calls != 3 {
		t.Errorf("expected 3 calls, got %d", mock.calls)
	}
}

func TestRetryTransport_ServerError_Retry(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 503, Body: io.NopCloser(strings.NewReader("service unavailable"))},
			{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))},
		},
	}

	rt := NewRetryTransport(mock)

	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 200 {
		t.Errorf("expected 200 after retry, got %d", resp.StatusCode)
	}

	if mock.calls != 2 {
		t.Errorf("expected 2 calls, got %d", mock.calls)
	}
}

func TestRetryTransport_ClientError_NoRetry(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 404, Body: io.NopCloser(strings.NewReader("not found"))},
		},
	}

	rt := NewRetryTransport(mock)

	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 404 {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}

	if mock.calls != 1 {
		t.Errorf("expected 1 call (no retry for 4xx), got %d", mock.calls)
	}
}

func TestRetryTransport_ContextCanceled(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
		},
	}

	rt := NewRetryTransport(mock)
	rt.BaseDelay = 1 * time.Second // Long delay

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com", nil)

	// Cancel context during the backoff
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()

	var resp *http.Response
	var err error

	if r, errCall := rt.RoundTrip(req); errCall != nil {
		err = errCall
	} else {
		resp = r
	}

	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestRetryTransport_CircuitBreakerOpen(t *testing.T) {
	mock := &mockTransport{}

	rt := NewRetryTransport(mock)
	// Force circuit breaker open
	for i := 0; i < CircuitBreakerThreshold; i++ {
		rt.CircuitBreaker.RecordFailure()
	}

	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response
	var err error

	if r, errCall := rt.RoundTrip(req); errCall != nil {
		err = errCall
	} else {
		resp = r
	}

	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}

	if err == nil {
		t.Fatal("expected error when circuit breaker is open")
	}

	var cbErr *CircuitBreakerError
	if !errors.As(err, &cbErr) {
		t.Errorf("expected CircuitBreakerError, got %T", err)
	}

	if mock.calls != 0 {
		t.Errorf("expected 0 calls when circuit open, got %d", mock.calls)
	}
}

func TestRetryTransport_CircuitBreakerReset(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))},
		},
	}

	rt := NewRetryTransport(mock)
	// Record failures but not enough to open
	for i := 0; i < CircuitBreakerThreshold-1; i++ {
		rt.CircuitBreaker.RecordFailure()
	}

	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 200 {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	// After success, failures should be reset
	if rt.CircuitBreaker.failures != 0 {
		t.Errorf("expected failures reset to 0, got %d", rt.CircuitBreaker.failures)
	}
}

func TestRetryTransport_RetryAfterHeader(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{
				StatusCode: 429,
				Header:     http.Header{"Retry-After": []string{"1"}},
				Body:       io.NopCloser(strings.NewReader("rate limited")),
			},
			{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))},
		},
	}

	rt := NewRetryTransport(mock)
	rt.BaseDelay = 1 * time.Hour // Would be very long without Retry-After

	start := time.Now()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://example.com", nil)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}
	elapsed := time.Since(start)

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 200 {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	// Should have waited ~1 second based on Retry-After header
	if elapsed < 900*time.Millisecond || elapsed > 2*time.Second {
		t.Errorf("expected ~1s delay from Retry-After, got %v", elapsed)
	}
}

func TestRetryTransport_CalculateBackoff_NoPanic(t *testing.T) {
	rt := NewRetryTransport(&mockTransport{})
	resp := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{},
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("calculateBackoff panicked: %v", r)
		}
	}()

	rt.BaseDelay = 0
	_ = rt.calculateBackoff(0, resp)

	rt.BaseDelay = 1 * time.Nanosecond
	_ = rt.calculateBackoff(0, resp)
}

func TestRetryTransport_WithRequestBody(t *testing.T) {
	mock := &mockTransport{
		responses: []*http.Response{
			{StatusCode: 429, Body: io.NopCloser(strings.NewReader("rate limited"))},
			{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))},
		},
	}

	rt := NewRetryTransport(mock)
	rt.BaseDelay = 1 * time.Millisecond

	body := strings.NewReader("request body")
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://example.com", body)
	var resp *http.Response

	if r, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else {
		resp = r
	}

	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if resp.StatusCode != 200 {
		t.Errorf("expected 200 after retry, got %d", resp.StatusCode)
	}

	if mock.calls != 2 {
		t.Errorf("expected 2 calls, got %d", mock.calls)
	}
}

func TestEnsureReplayableBody(t *testing.T) {
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://example.com", io.NopCloser(strings.NewReader("hello")))
	if req.GetBody != nil {
		t.Fatalf("expected nil GetBody")
	}

	if err := ensureReplayableBody(req); err != nil {
		t.Fatalf("ensureReplayableBody: %v", err)
	}

	if req.GetBody == nil {
		t.Fatalf("expected GetBody to be set")
	}
	var first []byte

	if b, err := io.ReadAll(req.Body); err != nil {
		t.Fatalf("read body: %v", err)
	} else {
		first = b
	}
	_ = req.Body.Close()
	var body io.ReadCloser

	if b, err := req.GetBody(); err != nil {
		t.Fatalf("GetBody: %v", err)
	} else {
		body = b
	}
	var second []byte

	if b, err := io.ReadAll(body); err != nil {
		t.Fatalf("read replay body: %v", err)
	} else {
		second = b
	}
	_ = body.Close()

	if string(first) != "hello" || string(second) != "hello" {
		t.Fatalf("unexpected body replay: %q %q", string(first), string(second))
	}
}

func TestRetryTransport_IdempotentMethodsRetry5xxAnd429(t *testing.T) {
	for _, method := range []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodOptions,
		http.MethodPut,
		http.MethodDelete,
	} {
		t.Run(method+"_5xx", func(t *testing.T) {
			mock := &mockTransport{
				responses: []*http.Response{
					{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable"))},
					{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))},
				},
			}

			rt := NewRetryTransport(mock)
			rt.BaseDelay = 1 * time.Millisecond

			req, _ := http.NewRequestWithContext(context.Background(), method, "https://example.com", nil)

			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Errorf("expected 200 after retry, got %d", resp.StatusCode)
			}

			if mock.calls != 2 {
				t.Errorf("expected 2 calls for %s 5xx, got %d", method, mock.calls)
			}
		})

		t.Run(method+"_429", func(t *testing.T) {
			mock := &mockTransport{
				responses: []*http.Response{
					{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("rate limited"))},
					{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))},
				},
			}

			rt := NewRetryTransport(mock)
			rt.BaseDelay = 1 * time.Millisecond

			req, _ := http.NewRequestWithContext(context.Background(), method, "https://example.com", nil)

			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Errorf("expected 200 after retry, got %d", resp.StatusCode)
			}

			if mock.calls != 2 {
				t.Errorf("expected 2 calls for %s 429, got %d", method, mock.calls)
			}
		})
	}
}

func TestRetryTransport_NonIdempotentMethodsDoNotRetry5xx(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPatch} {
		t.Run(method, func(t *testing.T) {
			mock := &mockTransport{
				responses: []*http.Response{
					{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("internal error"))},
					{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("should not be reached"))},
				},
			}

			rt := NewRetryTransport(mock)
			rt.BaseDelay = 1 * time.Millisecond

			req, _ := http.NewRequestWithContext(
				context.Background(),
				method,
				"https://example.com/send",
				io.NopCloser(strings.NewReader(`{"raw":"abc"}`)),
			)

			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusInternalServerError {
				t.Errorf("expected 500 returned immediately, got %d", resp.StatusCode)
			}

			if mock.calls != 1 {
				t.Errorf("expected exactly 1 call (no 5xx retry for %s), got %d", method, mock.calls)
			}
		})
	}
}

func TestRetryTransport_PostWithIdempotentRetryOptInRetries5xx(t *testing.T) {
	var seenBodies []string

	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, fmt.Errorf("read request body: %w", err)
		}

		seenBodies = append(seenBodies, string(b))

		if len(seenBodies) == 1 {
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Body:       io.NopCloser(strings.NewReader("bad gateway")),
			}, nil
		}

		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})

	rt := NewRetryTransport(base)
	rt.BaseDelay = 1 * time.Millisecond

	ctx := WithIdempotentRetry(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/freeBusy", io.NopCloser(strings.NewReader(`{"timeMin":"2026-01-01T00:00:00Z"}`)))

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after opted-in POST 5xx retry, got %d", resp.StatusCode)
	}

	if len(seenBodies) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(seenBodies))
	}

	if seenBodies[0] != seenBodies[1] || seenBodies[0] == "" {
		t.Fatalf("expected replayed request body, got %#v", seenBodies)
	}
}

type trackingReadCloser struct {
	r          io.Reader
	reads      int
	closeCount int
	closed     bool
}

func (tr *trackingReadCloser) Read(p []byte) (int, error) {
	tr.reads++

	n, err := tr.r.Read(p)
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}

	if err != nil {
		return n, fmt.Errorf("read tracking body: %w", err)
	}

	return n, nil
}

func (tr *trackingReadCloser) Close() error {
	tr.closeCount++
	tr.closed = true

	return nil
}

func TestRetryTransport_OversizedBodyStreamsIntactWithoutRetry(t *testing.T) {
	const limit int64 = 1024
	payload := bytes.Repeat([]byte("0123456789abcdef"), 200) // 3200 bytes > 1024

	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			tracker := &trackingReadCloser{r: bytes.NewReader(payload)}
			calls := 0
			var gotBody []byte

			base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++

				if req.GetBody != nil {
					t.Errorf("expected nil GetBody for oversized body")
				}

				b, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, fmt.Errorf("read oversized body: %w", err)
				}
				_ = req.Body.Close()
				gotBody = b

				return &http.Response{
					StatusCode: status,
					Body:       io.NopCloser(strings.NewReader("transient")),
				}, nil
			})

			rt := NewRetryTransport(base)
			rt.BaseDelay = 1 * time.Millisecond
			rt.MaxReplayableBodyBytes = limit

			// Use PUT so 5xx would normally be retried if the body were replayable.
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, "https://example.com/upload", tracker)

			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != status {
				t.Fatalf("expected status %d, got %d", status, resp.StatusCode)
			}

			if calls != 1 {
				t.Fatalf("expected exactly 1 call for oversized body, got %d", calls)
			}

			if !bytes.Equal(gotBody, payload) {
				t.Fatalf("streamed body mismatch: got %d bytes, want %d bytes", len(gotBody), len(payload))
			}

			if !tracker.closed {
				t.Fatalf("expected original body Close() to be preserved")
			}
		})
	}
}

func TestRetryTransport_NoBufferingWhenRetriesDisabled(t *testing.T) {
	tracker := &trackingReadCloser{r: strings.NewReader("streaming-payload")}
	var readsBeforeRoundTrip int

	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		readsBeforeRoundTrip = tracker.reads

		if req.GetBody != nil {
			t.Errorf("expected nil GetBody when retries are disabled")
		}
		_, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()

		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})

	rt := &RetryTransport{
		Base:          base,
		MaxRetries429: 0,
		MaxRetries5xx: 0,
	}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com/upload", tracker)

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if readsBeforeRoundTrip != 0 {
		t.Fatalf("expected 0 body reads before base RoundTrip when retries disabled, got %d", readsBeforeRoundTrip)
	}

	if !tracker.closed {
		t.Fatalf("expected body closed")
	}
}

func TestRetryTransport_PostNoBufferingWhen429RetriesDisabled(t *testing.T) {
	tracker := &trackingReadCloser{r: strings.NewReader("post-payload")}
	var readsBeforeRoundTrip int

	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		readsBeforeRoundTrip = tracker.reads

		if req.GetBody != nil {
			t.Errorf("expected nil GetBody when POST cannot retry 429 or 5xx")
		}
		_, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()

		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Body:       io.NopCloser(strings.NewReader("err")),
		}, nil
	})

	rt := &RetryTransport{
		Base:          base,
		MaxRetries429: 0,
		MaxRetries5xx: 2,
	}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com/create", tracker)

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if readsBeforeRoundTrip != 0 {
		t.Fatalf("expected 0 body reads before base RoundTrip for non-retryable POST, got %d", readsBeforeRoundTrip)
	}
}

var errTestBodyRead = errors.New("boom read failure")

type failingReadCloser struct {
	err        error
	closeCount int
}

func (f *failingReadCloser) Read([]byte) (int, error) {
	return 0, f.err
}

func (f *failingReadCloser) Close() error {
	f.closeCount++

	return nil
}

func TestRetryTransport_BodyOwnership_CloseExactlyOnce(t *testing.T) {
	t.Run("open circuit breaker", func(t *testing.T) {
		baseCalls := 0
		base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			baseCalls++

			if req.Body != nil {
				_ = req.Body.Close()
			}

			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})

		rt := NewRetryTransport(base)
		for i := 0; i < CircuitBreakerThreshold; i++ {
			rt.CircuitBreaker.RecordFailure()
		}

		body := &trackingReadCloser{r: strings.NewReader("payload")}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com", body)

		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			defer resp.Body.Close()
		}

		var cbErr *CircuitBreakerError
		if !errors.As(err, &cbErr) {
			t.Fatalf("expected CircuitBreakerError, got %v", err)
		}

		if baseCalls != 0 {
			t.Fatalf("expected 0 base calls, got %d", baseCalls)
		}

		if body.closeCount != 1 {
			t.Fatalf("expected body closeCount == 1, got %d", body.closeCount)
		}
	})

	t.Run("prefix read error", func(t *testing.T) {
		baseCalls := 0
		base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			baseCalls++

			if req.Body != nil {
				_ = req.Body.Close()
			}

			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})

		rt := NewRetryTransport(base)
		body := &failingReadCloser{err: errTestBodyRead}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com", body)

		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			defer resp.Body.Close()
		}

		if !errors.Is(err, errTestBodyRead) {
			t.Fatalf("expected errTestBodyRead, got %v", err)
		}

		if baseCalls != 0 {
			t.Fatalf("expected 0 base calls, got %d", baseCalls)
		}

		if body.closeCount != 1 {
			t.Fatalf("expected failing body closeCount == 1, got %d", body.closeCount)
		}
	})

	t.Run("429 retry with pre-existing GetBody allows larger replays without mutating caller req", func(t *testing.T) {
		const limit int64 = 64
		payload := bytes.Repeat([]byte("abcdefgh"), 32) // 256 bytes > limit

		initialBody := &trackingReadCloser{r: bytes.NewReader(payload)}
		retryBodies := make([]*trackingReadCloser, 0, 1)

		var seenBodies [][]byte

		base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, fmt.Errorf("read body: %w", err)
			}

			_ = req.Body.Close()

			seenBodies = append(seenBodies, b)

			if len(seenBodies) == 1 {
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Body:       io.NopCloser(strings.NewReader("rate limited")),
				}, nil
			}

			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})

		rt := NewRetryTransport(base)
		rt.BaseDelay = 1 * time.Millisecond
		rt.MaxReplayableBodyBytes = limit

		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com/upload", initialBody)
		req.ContentLength = int64(len(payload))
		origGetBody := func() (io.ReadCloser, error) {
			rb := &trackingReadCloser{r: bytes.NewReader(payload)}
			retryBodies = append(retryBodies, rb)

			return rb, nil
		}
		req.GetBody = origGetBody

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 after retry, got %d", resp.StatusCode)
		}

		if len(seenBodies) != 2 {
			t.Fatalf("expected 2 attempts, got %d", len(seenBodies))
		}

		if !bytes.Equal(seenBodies[0], payload) || !bytes.Equal(seenBodies[1], payload) {
			t.Fatalf("expected full payload replayed on both attempts")
		}

		if initialBody.closeCount != 1 {
			t.Fatalf("expected initial body closeCount == 1, got %d", initialBody.closeCount)
		}

		if len(retryBodies) != 1 || retryBodies[0].closeCount != 1 {
			t.Fatalf("expected 1 retry body with closeCount == 1, got %+v", retryBodies)
		}

		if req.Body != initialBody {
			t.Fatalf("expected caller req.Body not to be mutated")
		}
	})

	t.Run("oversized non-retryable stream", func(t *testing.T) {
		const limit int64 = 128
		payload := bytes.Repeat([]byte("0123456789abcdef"), 32) // 512 bytes > limit

		tracker := &trackingReadCloser{r: bytes.NewReader(payload)}
		calls := 0

		base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++

			b, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, fmt.Errorf("read stream: %w", err)
			}
			_ = req.Body.Close()

			if !bytes.Equal(b, payload) {
				t.Errorf("stream mismatch: got %d bytes, want %d", len(b), len(payload))
			}

			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Body:       io.NopCloser(strings.NewReader("rate limited")),
			}, nil
		})

		rt := NewRetryTransport(base)
		rt.BaseDelay = 1 * time.Millisecond
		rt.MaxReplayableBodyBytes = limit

		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com/upload", tracker)

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 returned without retry, got %d", resp.StatusCode)
		}

		if calls != 1 {
			t.Fatalf("expected 1 attempt, got %d", calls)
		}

		if tracker.closeCount != 1 {
			t.Fatalf("expected oversized stream closeCount == 1, got %d", tracker.closeCount)
		}

		if req.Body != tracker || req.GetBody != nil {
			t.Fatalf("expected caller req not to be mutated")
		}
	})

	t.Run("200 success", func(t *testing.T) {
		tracker := &trackingReadCloser{r: strings.NewReader("small-body")}

		base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, fmt.Errorf("read body: %w", err)
			}
			_ = req.Body.Close()

			if string(b) != "small-body" {
				t.Errorf("unexpected body: %q", string(b))
			}

			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})

		rt := NewRetryTransport(base)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com", tracker)

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}

		if tracker.closeCount != 1 {
			t.Fatalf("expected 200 success closeCount == 1, got %d", tracker.closeCount)
		}

		if req.Body != tracker || req.GetBody != nil {
			t.Fatalf("expected caller req not to be mutated")
		}
	})
}
