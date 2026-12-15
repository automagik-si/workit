package cloudconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/oauth2"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/secrets"
)

const (
	Google = "google"
	M365   = "m365"
)

var (
	errInvalidServer      = errors.New("connection server must be an HTTPS URL or an HTTP loopback URL")
	errServerOrigin       = errors.New("connection server origin must match the Automagik ID session resource. Run 'wk auth id-login --resource <server>' for that server")
	errAuthURL            = errors.New("connection server returned an invalid authorization URL")
	errSessionChanged     = errors.New("the Automagik ID session changed. Retry the command")
	errUnauthorized       = errors.New("connection server rejected the Automagik ID session. Check the resource or run 'wk auth id-login' again")
	errForbidden          = errors.New("the Automagik ID session lacks permission for this connection operation")
	errConnectionNotFound = errors.New("connection not found. Run 'wk auth connections' to list linked accounts")
	errServerStatus       = errors.New("connection server returned HTTP")
	errMultipleAccounts   = errors.New("multiple connected accounts. Specify --account")
	errNoConnectedAccount = errors.New("no connected account")
	errInvalidToken       = errors.New("connection server returned an invalid provider access token")
)

type Connection struct {
	Provider  string    `json:"provider"`
	Account   string    `json:"account"`
	Scopes    []string  `json:"scopes,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type StartRequest struct {
	Services []string `json:"services,omitempty"`
	Readonly *bool    `json:"readonly,omitempty"`
}

type StartResult struct {
	AuthURL   string    `json:"auth_url"`
	ExpiresAt time.Time `json:"expires_at"`
	Scopes    []string  `json:"scopes,omitempty"`
}

type Client struct {
	store    secrets.Store
	opts     automagikid.SessionOptions
	subject  string
	issuer   string
	resource string
	server   string
	http     *http.Client
}

// New uses the stored ID resource by default and pins subsequent refreshes to
// the identity selected at construction.
func New(ctx context.Context, store secrets.Store, server string, hc *http.Client) (*Client, error) {
	opts := automagikid.SessionOptions{Subject: os.Getenv("WK_ID_SUBJECT"), HTTPClient: hc}

	session, err := automagikid.SelectSession(ctx, store, opts.Subject)
	if err != nil {
		return nil, fmt.Errorf("select Automagik ID session: %w", err)
	}
	opts.Subject = session.Subject

	resource := sessionResource(session)
	server = strings.TrimSpace(server)

	explicitServer := server != ""
	if !explicitServer {
		server = resource
	}

	u, err := url.Parse(server)
	if err != nil || !validServerURL(u) || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errInvalidServer
	}

	if explicitServer {
		resourceURL, parseErr := url.Parse(strings.TrimSpace(session.Resource))
		if parseErr != nil || !validServerURL(resourceURL) || !sameOrigin(u, resourceURL) {
			return nil, errServerOrigin
		}
	}

	if hc == nil {
		hc = &http.Client{Timeout: automagikid.DefaultHTTPTimeout}
	}
	noRedirects := *hc
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &Client{
		store: store, opts: opts, subject: session.Subject, issuer: session.Issuer,
		resource: resource, server: strings.TrimRight(u.String(), "/"), http: &noRedirects,
	}, nil
}

func sessionResource(session automagikid.StoredSession) string {
	if resource := strings.TrimSpace(session.Resource); resource != "" {
		return resource
	}

	return automagikid.DefaultResourceURL
}

func validServerURL(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil {
		return false
	}

	if u.Scheme == "https" {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())

	return u.Scheme == "http" && err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback()
}

func sameOrigin(a, b *url.URL) bool {
	if a.Scheme != b.Scheme || effectivePort(a) != effectivePort(b) {
		return false
	}

	ipA, errA := netip.ParseAddr(a.Hostname())

	ipB, errB := netip.ParseAddr(b.Hostname())
	if errA == nil || errB == nil {
		return ipA == ipB
	}

	hostA, errA := idna.Lookup.ToASCII(a.Hostname())
	hostB, errB := idna.Lookup.ToASCII(b.Hostname())

	return errA == nil && errB == nil && strings.EqualFold(hostA, hostB)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return strings.TrimLeft(port, "0")
	}

	if u.Scheme == "https" {
		return "443"
	}

	return "80"
}

func (c *Client) Start(ctx context.Context, provider string, in StartRequest) (StartResult, error) {
	var result StartResult
	if err := c.do(ctx, http.MethodPost, "/connections/"+url.PathEscape(provider)+"/start", in, &result); err != nil {
		return StartResult{}, err
	}
	u, err := url.Parse(result.AuthURL)

	server, _ := url.Parse(c.server)
	if err != nil || !validServerURL(u) || u.Scheme != server.Scheme || !strings.EqualFold(u.Host, server.Host) {
		return StartResult{}, errAuthURL
	}

	return result, nil
}

func (c *Client) List(ctx context.Context) ([]Connection, error) {
	var result struct {
		Connections []Connection `json:"connections"`
	}
	if err := c.do(ctx, http.MethodGet, "/connections", nil, &result); err != nil {
		return nil, err
	}

	if result.Connections == nil {
		return []Connection{}, nil
	}

	return result.Connections, nil
}

func (c *Client) Server() string {
	return c.server
}

func (c *Client) Disconnect(ctx context.Context, provider, account string) error {
	return c.do(ctx, http.MethodDelete, connectionPath(provider, account), nil, nil)
}

// RevokeOAuthSessions calls DELETE /oauth/sessions using the direct Automagik ID
// session bearer token and requires a 204 No Content response.
func (c *Client) RevokeOAuthSessions(ctx context.Context) error {
	return c.doExpecting(ctx, http.MethodDelete, "/oauth/sessions", nil, nil, http.StatusNoContent)
}

func connectionPath(provider, account string) string {
	path := "/connections/" + url.PathEscape(provider)
	if account != "" {
		path += "/" + url.PathEscape(account)
	}

	return path
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doExpecting(ctx, method, path, in, out, 0)
}

func (c *Client) doExpecting(ctx context.Context, method, path string, in, out any, exactStatus int) error {
	session, err := automagikid.ValidAccessToken(ctx, c.store, c.opts)
	if err != nil {
		return fmt.Errorf("get Automagik ID access token: %w", err)
	}

	if session.Issuer != c.issuer || session.Subject != c.subject || sessionResource(session) != c.resource {
		return errSessionChanged
	}
	var body io.Reader

	if in != nil {
		payload, encodeErr := json.Marshal(in)
		if encodeErr != nil {
			return fmt.Errorf("encode connection request: %w", encodeErr)
		}
		body = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.server+path, body)
	if err != nil {
		return fmt.Errorf("prepare connection request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+session.AccessToken)
	req.Header.Set("Accept", "application/json")

	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach Workit connection server: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return connectionHTTPError(resp)
	}

	if exactStatus != 0 && resp.StatusCode != exactStatus {
		return fmt.Errorf("%w %d (expected %d)", errServerStatus, resp.StatusCode, exactStatus)
	}

	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return fmt.Errorf("invalid response from Workit connection server: %w", err)
		}
	}

	return nil
}

func connectionHTTPError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return errUnauthorized
	case http.StatusForbidden:
		return errForbidden
	case http.StatusNotFound:
		return errConnectionNotFound
	case http.StatusConflict:
		var result struct {
			Accounts []string `json:"accounts"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result) == nil && len(result.Accounts) > 0 {
			return multipleAccounts(result.Accounts)
		}

		return multipleAccounts(nil)
	default:
		return fmt.Errorf("%w %d", errServerStatus, resp.StatusCode)
	}
}

func multipleAccounts(accounts []string) error {
	if len(accounts) == 0 {
		return errMultipleAccounts
	}

	return fmt.Errorf("%w (%s)", errMultipleAccounts, strings.Join(accounts, ", "))
}

// ResolveAccount uses the cloud connection list when there is no local account.
func ResolveAccount(ctx context.Context, store secrets.Store, provider string) (string, error) {
	client, err := New(ctx, store, "", nil)
	if err != nil {
		return "", err
	}

	list, err := client.List(ctx)
	if err != nil {
		return "", err
	}
	var accounts []string

	for _, conn := range list {
		if conn.Provider == provider {
			accounts = append(accounts, conn.Account)
		}
	}

	switch len(accounts) {
	case 0:
		return "", fmt.Errorf("%w for %s. Run 'wk auth connect %s'", errNoConnectedAccount, provider, provider)
	case 1:
		return accounts[0], nil
	default:
		return "", multipleAccounts(accounts)
	}
}

// TokenSource keeps provider access tokens in memory until they approach expiry.
func (c *Client) TokenSource(ctx context.Context, provider, account string) oauth2.TokenSource {
	return oauth2.ReuseTokenSource(nil, tokenSourceFunc(func() (*oauth2.Token, error) {
		return c.providerToken(ctx, provider, account)
	}))
}

type tokenSourceFunc func() (*oauth2.Token, error)

func (f tokenSourceFunc) Token() (*oauth2.Token, error) { return f() }

func (c *Client) providerToken(ctx context.Context, provider, account string) (*oauth2.Token, error) {
	var result struct {
		AccessToken string    `json:"access_token"`
		TokenType   string    `json:"token_type"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	if err := c.do(ctx, http.MethodPost, connectionPath(provider, account)+"/token", nil, &result); err != nil {
		return nil, fmt.Errorf("get %s cloud access token: %w", provider, err)
	}

	if strings.TrimSpace(result.AccessToken) == "" || !strings.EqualFold(result.TokenType, "Bearer") || !result.ExpiresAt.After(time.Now()) {
		return nil, errInvalidToken
	}

	return &oauth2.Token{AccessToken: result.AccessToken, TokenType: "Bearer", Expiry: result.ExpiresAt}, nil
}
