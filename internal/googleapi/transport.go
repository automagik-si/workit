package googleapi

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MaxReplayableBodyBytes is the maximum request body size buffered in memory
// to enable safe HTTP retries. Larger bodies stream directly in a single attempt.
const MaxReplayableBodyBytes int64 = 4 << 20

type idempotentRetryContextKey struct{}

// WithIdempotentRetry marks a request context as safe to auto-retry on 5xx
// server errors even when using a non-idempotent HTTP method such as POST
// (for example, read-only query endpoints like Calendar freeBusy.query).
func WithIdempotentRetry(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, idempotentRetryContextKey{}, true)
}

func hasIdempotentRetry(ctx context.Context) bool {
	if ctx == nil {
		return false
	}

	v, ok := ctx.Value(idempotentRetryContextKey{}).(bool)

	return ok && v
}

func isIdempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

// RetryTransport wraps an http.RoundTripper with retry logic for
// rate limits (429) and server errors (5xx).
type RetryTransport struct {
	Base                   http.RoundTripper
	MaxRetries429          int
	MaxRetries5xx          int
	BaseDelay              time.Duration
	MaxReplayableBodyBytes int64
	CircuitBreaker         *CircuitBreaker
}

// NewRetryTransport creates a RetryTransport with sensible defaults.
func NewRetryTransport(base http.RoundTripper) *RetryTransport {
	if base == nil {
		base = http.DefaultTransport
	}

	return &RetryTransport{
		Base:           base,
		MaxRetries429:  MaxRateLimitRetries,
		MaxRetries5xx:  Max5xxRetries,
		BaseDelay:      RateLimitBaseDelay,
		CircuitBreaker: NewCircuitBreaker(),
	}
}

func (t *RetryTransport) canRetry5xx(req *http.Request) bool {
	if t.MaxRetries5xx <= 0 || req == nil {
		return false
	}

	return isIdempotentMethod(req.Method) || hasIdempotentRetry(req.Context())
}

// RoundTrip implements http.RoundTripper with retry logic.
func (t *RetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.CircuitBreaker != nil && t.CircuitBreaker.IsOpen() {
		return nil, &CircuitBreakerError{}
	}

	canRetry429 := t.MaxRetries429 > 0
	canRetry5xx := t.canRetry5xx(req)

	if canRetry429 || canRetry5xx {
		var bodyErr error
		if t.MaxReplayableBodyBytes > 0 {
			bodyErr = ensureReplayableBodyWithLimit(req, t.MaxReplayableBodyBytes)
		} else {
			bodyErr = ensureReplayableBody(req)
		}

		if bodyErr != nil {
			return nil, bodyErr
		}
	}

	bodyReplayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil

	var resp *http.Response
	var err error
	retries429 := 0
	retries5xx := 0

	for attempt := 0; ; attempt++ {
		// Reset body for retry attempts.
		if attempt > 0 && req.GetBody != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}

			if body, getErr := req.GetBody(); getErr != nil {
				return nil, fmt.Errorf("reset request body: %w", getErr)
			} else {
				req.Body = body
			}
		}

		resp, err = t.Base.RoundTrip(req)
		if err != nil {
			return nil, fmt.Errorf("round trip: %w", err)
		}

		// Success
		if resp.StatusCode < 400 {
			if t.CircuitBreaker != nil {
				t.CircuitBreaker.RecordSuccess()
			}

			return resp, nil
		}

		// Only retry transient errors (429 rate-limit and 5xx server errors).
		if !IsTransientStatusCode(resp.StatusCode) {
			return resp, nil
		}

		// Rate limit (429): exponential backoff with Retry-After support.
		if resp.StatusCode == http.StatusTooManyRequests {
			if !bodyReplayable || retries429 >= t.MaxRetries429 {
				return resp, nil // Return the 429 response after max retries or when body is not replayable.
			}

			delay := t.calculateBackoff(retries429, resp)
			slog.Debug("rate limited, retrying",
				"delay", delay,
				"attempt", retries429+1,
				"max_retries", t.MaxRetries429)

			drainAndClose(resp.Body)

			if err := t.sleep(req.Context(), delay); err != nil {
				return nil, err
			}

			retries429++

			continue
		}

		// Server error (5xx): fixed delay retry only for idempotent or opted-in requests.
		if t.CircuitBreaker != nil {
			t.CircuitBreaker.RecordFailure()
		}

		if !canRetry5xx || !bodyReplayable || retries5xx >= t.MaxRetries5xx {
			return resp, nil
		}

		slog.Debug("server error, retrying",
			"status", resp.StatusCode,
			"attempt", retries5xx+1)

		drainAndClose(resp.Body)

		if err := t.sleep(req.Context(), ServerErrorRetryDelay); err != nil {
			return nil, err
		}

		retries5xx++
	}
}

func (t *RetryTransport) calculateBackoff(attempt int, resp *http.Response) time.Duration {
	// Check Retry-After header
	if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" {
		if seconds, err := strconv.Atoi(retryAfter); err == nil {
			if seconds < 0 {
				return 0
			}

			return time.Duration(seconds) * time.Second
		}

		if t, err := http.ParseTime(retryAfter); err == nil {
			d := time.Until(t)
			if d < 0 {
				return 0
			}

			return d
		}
	}

	// Exponential backoff with jitter: 1s, 2s, 4s...
	if t.BaseDelay <= 0 {
		return 0
	}

	var baseDelay time.Duration

	if bd := t.BaseDelay * time.Duration(1<<attempt); bd <= 0 {
		return 0
	} else {
		baseDelay = bd
	}

	jitterRange := baseDelay / 2
	if jitterRange <= 0 {
		return baseDelay
	}
	jitter := time.Duration(rand.Int64N(int64(jitterRange))) //nolint:gosec // non-crypto jitter

	return baseDelay + jitter
}

func (t *RetryTransport) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)

	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("sleep interrupted: %w", ctx.Err())
	}
}

type multiReadCloser struct {
	io.Reader
	closer io.Closer
}

func (m *multiReadCloser) Close() error {
	if m.closer == nil {
		return nil
	}

	if err := m.closer.Close(); err != nil {
		return fmt.Errorf("close request body: %w", err)
	}

	return nil
}

func ensureReplayableBody(req *http.Request) error {
	return ensureReplayableBodyWithLimit(req, MaxReplayableBodyBytes)
}

func ensureReplayableBodyWithLimit(req *http.Request, maxBytes int64) error {
	if req == nil || req.Body == nil || req.Body == http.NoBody || req.GetBody != nil {
		return nil
	}

	if maxBytes <= 0 {
		maxBytes = MaxReplayableBodyBytes
	}

	if req.ContentLength > maxBytes {
		return nil
	}

	origBody := req.Body

	prefix, err := io.ReadAll(io.LimitReader(origBody, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}

	if int64(len(prefix)) > maxBytes {
		req.Body = &multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(prefix), origBody),
			closer: origBody,
		}
		req.GetBody = nil

		return nil
	}

	_ = origBody.Close()

	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(prefix)), nil
	}
	req.Body = io.NopCloser(bytes.NewReader(prefix))

	return nil
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
	_ = body.Close()
}
