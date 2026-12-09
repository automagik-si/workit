package msgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/msauth"
	"github.com/automagik-si/workit/internal/secrets"
)

const (
	defaultRequestTimeout  = 30 * time.Second
	maxGraphResponseBytes  = 10 << 20
	maxGraphErrorBodyBytes = 16 << 10
)

var graphBaseURL = "https://graph.microsoft.com/v1.0"

var (
	ErrMissingMessageID     = errors.New("msgraph message id is required")
	ErrInvalidMessageID     = errors.New("msgraph message id is invalid")
	ErrInvalidTimeRange     = errors.New("msgraph both from and to timestamps are required together")
	ErrMissingScheduleUsers = errors.New("msgraph at least one user email is required for freebusy")
	ErrResponseTooLarge     = errors.New("msgraph response exceeded maximum allowed size")
	ErrNilTokenSource       = errors.New("msgraph token source is nil")
)

// GraphError represents an error returned by the Microsoft Graph API.
type GraphError struct {
	Status  int    `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

func (e *GraphError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("microsoft graph error (HTTP %d, %s): %s", e.Status, e.Code, e.Message)
	}

	return fmt.Sprintf("microsoft graph error (HTTP %d): %s", e.Status, e.Message)
}

// Client is a strictly read-only Microsoft Graph v1.0 HTTP client.
type Client struct {
	httpClient *http.Client
	baseURL    string
}

// Option customizes a Microsoft Graph Client.
type Option func(*clientConfig)

type clientConfig struct {
	baseURL    string
	httpClient *http.Client
}

// WithBaseURL overrides the Microsoft Graph v1.0 base URL (primarily for tests).
func WithBaseURL(baseURL string) Option {
	return func(cfg *clientConfig) {
		if trimmed := strings.TrimSpace(baseURL); trimmed != "" {
			cfg.baseURL = strings.TrimRight(trimmed, "/")
		}
	}
}

// WithHTTPClient sets a custom underlying HTTP client (its Transport is wrapped with OAuth2 bearer auth).
func WithHTTPClient(httpClient *http.Client) Option {
	return func(cfg *clientConfig) {
		cfg.httpClient = httpClient
	}
}

// NewClient constructs a read-only Microsoft Graph client backed by a stored M365 refresh token.
func NewClient(ctx context.Context, store secrets.Store, email string, opts ...Option) (*Client, error) {
	ts, err := msauth.TokenSource(ctx, store, email)
	if err != nil {
		return nil, fmt.Errorf("create m365 token source: %w", err)
	}

	return NewClientWithTokenSource(ts, opts...), nil
}

// NewClientWithTokenSource constructs a read-only Microsoft Graph client using a caller-supplied TokenSource.
func NewClientWithTokenSource(ts oauth2.TokenSource, opts ...Option) *Client {
	cfg := clientConfig{
		baseURL: strings.TrimRight(graphBaseURL, "/"),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	baseTransport := http.RoundTripper(&http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ResponseHeaderTimeout: defaultRequestTimeout,
	})

	timeout := defaultRequestTimeout

	if cfg.httpClient != nil {
		if cfg.httpClient.Transport != nil {
			baseTransport = cfg.httpClient.Transport
		}

		if cfg.httpClient.Timeout > 0 {
			timeout = cfg.httpClient.Timeout
		}
	}

	transport := baseTransport
	if ts != nil {
		transport = &oauth2.Transport{
			Source: ts,
			Base:   baseTransport,
		}
	}

	return &Client{
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
		baseURL: cfg.baseURL,
	}
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	pathAndQuery string,
	reqBody any,
	headers map[string]string,
	out any,
) error {
	if c == nil || c.httpClient == nil {
		return ErrNilTokenSource
	}

	var bodyReader io.Reader

	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode graph request: %w", err)
		}

		bodyReader = bytes.NewReader(raw)
	}

	targetURL := strings.TrimRight(c.baseURL, "/") + pathAndQuery

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return fmt.Errorf("build graph request: %w", err)
	}

	req.Header.Set("Accept", "application/json")

	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute graph request: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseGraphError(resp)
	}

	data, err := readBoundedBody(resp.Body, maxGraphResponseBytes)
	if err != nil {
		return err
	}

	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode graph response: %w", err)
		}
	}

	return nil
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read graph response: %w", err)
	}

	if int64(len(data)) > maxBytes {
		return nil, ErrResponseTooLarge
	}

	return data, nil
}

type graphErrorEnvelope struct {
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseGraphError(resp *http.Response) error {
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxGraphErrorBodyBytes))
	if err != nil {
		return &GraphError{
			Status:  resp.StatusCode,
			Message: http.StatusText(resp.StatusCode),
		}
	}

	var env graphErrorEnvelope
	if len(data) > 0 && json.Unmarshal(data, &env) == nil && env.Error != nil {
		msg := strings.TrimSpace(env.Error.Message)
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}

		return &GraphError{
			Status:  resp.StatusCode,
			Code:    strings.TrimSpace(env.Error.Code),
			Message: msg,
		}
	}

	snippet := strings.TrimSpace(string(data))
	if len(snippet) > 256 {
		snippet = snippet[:256]
	}

	if snippet == "" {
		snippet = http.StatusText(resp.StatusCode)
	}

	return &GraphError{
		Status:  resp.StatusCode,
		Message: snippet,
	}
}
