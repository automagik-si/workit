package cloudconn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/grantclient"
	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	headerWorkitGrant   = "Workit-Grant"
	headerMCPSessionID  = "Mcp-Session-Id"
	maxCustodyRespBytes = grantseal.MaxHTTPJSONBodyBytes
	maxMCPRespBytes     = 2 << 20
)

var (
	errInvalidCustodyResponse = errors.New("connection server returned an invalid custody response")
	errClaimSecretInAuthURL   = errors.New("connection server leaked claim_secret into authorize_url")
	errMissingMCPSessionID    = errors.New("MCP server did not return Mcp-Session-Id header")
)

// Issuer returns the pinned Automagik ID issuer for this client.
func (c *Client) Issuer() string {
	if iss := strings.TrimSpace(c.issuer); iss != "" {
		return iss
	}

	return automagikid.DefaultIssuer
}

// Subject returns the pinned Automagik ID subject for this client.
func (c *Client) Subject() string {
	return c.subject
}

// Resource returns the pinned Automagik ID resource URL for this client.
func (c *Client) Resource() string {
	return c.resource
}

// Compile-time check that *Client implements grantclient.CustodyAPI.
var _ grantclient.CustodyAPI = (*Client)(nil)

type custodyStartWireReq struct {
	Mode           string   `json:"mode"`
	Provider       string   `json:"provider"`
	Services       []string `json:"services,omitempty"`
	Readonly       *bool    `json:"readonly,omitempty"`
	OwnerPublicKey string   `json:"owner_public_key"`
}

type custodyStartWireResp struct {
	GrantID      string    `json:"grant_id"`
	AuthorizeURL string    `json:"authorize_url"`
	ExpiresAt    time.Time `json:"expires_at"`
	ClaimSecret  string    `json:"claim_secret"`
	Scopes       []string  `json:"scopes,omitempty"`
}

type custodyClaimWireReq struct {
	GrantID     string `json:"grant_id"`
	ClaimSecret string `json:"claim_secret"`
}

type custodyClaimWireResp struct {
	Status     string    `json:"status,omitempty"`
	GrantID    string    `json:"grant_id"`
	Generation uint64    `json:"generation,omitempty"`
	Blob       string    `json:"blob,omitempty"`
	SignerID   string    `json:"signer_id,omitempty"`
	Receipt    string    `json:"receipt,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type custodyAckWireReq struct {
	GrantID     string `json:"grant_id"`
	Generation  uint64 `json:"generation"`
	BlobHash    string `json:"blob_hash"`
	BindingHash string `json:"binding_hash"`
	ClaimSecret string `json:"claim_secret,omitempty"`
	OfferID     string `json:"offer_id,omitempty"`
	GuestFrame  string `json:"guest_frame,omitempty"`
}

type custodyAckWireResp struct {
	GrantID              string     `json:"grant_id"`
	Generation           uint64     `json:"generation"`
	State                string     `json:"state"`
	Revision             int64      `json:"revision"`
	ExpiresAt            time.Time  `json:"expires_at"`
	WorkitGrant          string     `json:"workit_grant,omitempty"`
	WorkitGrantExpiresAt *time.Time `json:"workit_grant_expires_at,omitempty"`
}

type custodyProposalWire struct {
	Action              string            `json:"action"`
	ClientID            string            `json:"client_id"`
	SID                 string            `json:"sid,omitempty"`
	AllowedOps          []string          `json:"allowed_ops"`
	ResourceConstraints map[string]string `json:"resource_constraints,omitempty"`
	MaxCalls            uint64            `json:"max_calls"`
	Deadline            uint64            `json:"deadline"`
	RequestHash         string            `json:"request_hash"`
}

type custodyOfferWireReq struct {
	Blob           string              `json:"blob"`
	SignerID       string              `json:"signer_id"`
	Receipt        string              `json:"receipt"`
	OwnerPublicKey string              `json:"owner_public_key"`
	Proposal       custodyProposalWire `json:"proposal"`
}

type custodyOfferWireResp struct {
	OfferID                string `json:"offer_id"`
	BootID                 string `json:"boot_id"`
	Challenge              string `json:"challenge"`
	GuestPublicKey         string `json:"guest_public_key"`
	OfferExpiry            uint64 `json:"offer_expiry"`
	SignerID               string `json:"signer_id"`
	OfferSignature         string `json:"offer_signature"`
	ReplacementClaimSecret string `json:"replacement_claim_secret,omitempty"`
}

type custodyUseWireReq struct {
	OfferID    string `json:"offer_id"`
	GuestFrame string `json:"guest_frame"`
}

type custodyUseWireResp struct {
	ReplacementRequired bool      `json:"replacement_required"`
	WorkitGrant         string    `json:"workit_grant,omitempty"`
	ExpiresAt           time.Time `json:"expires_at"`
	GrantID             string    `json:"grant_id,omitempty"`
	Generation          uint64    `json:"generation,omitempty"`
	Blob                string    `json:"blob,omitempty"`
	SignerID            string    `json:"signer_id,omitempty"`
	Receipt             string    `json:"receipt,omitempty"`
}

// StartClientCustody initiates a Tier 1A client-held sealed grant via POST /custody/v1/start.
func (c *Client) StartClientCustody(ctx context.Context, req grantclient.StartRequest) (grantclient.StartResponse, error) {
	wireReq := custodyStartWireReq{
		Mode:           req.Mode,
		Provider:       req.Provider,
		Services:       req.Services,
		Readonly:       req.Readonly,
		OwnerPublicKey: base64.RawURLEncoding.EncodeToString(req.OwnerPublicKey),
	}

	var wireResp custodyStartWireResp

	status, err := c.postCustodyJSON(ctx, "/custody/v1/start", wireReq, &wireResp)
	if err != nil {
		return grantclient.StartResponse{}, err
	}

	if status != http.StatusOK {
		return grantclient.StartResponse{}, fmt.Errorf("%w %d", errServerStatus, status)
	}

	u, parseErr := url.Parse(wireResp.AuthorizeURL)
	serverURL, _ := url.Parse(c.server)

	if parseErr != nil || !validServerURL(u) || u.Scheme != serverURL.Scheme || !strings.EqualFold(u.Host, serverURL.Host) {
		return grantclient.StartResponse{}, errAuthURL
	}

	if wireResp.ClaimSecret != "" && strings.Contains(wireResp.AuthorizeURL, wireResp.ClaimSecret) {
		return grantclient.StartResponse{}, errClaimSecretInAuthURL
	}

	grantID, err := decodeCanonicalCustodyB64(wireResp.GrantID, grantseal.IDSize, grantseal.IDSize)
	if err != nil {
		return grantclient.StartResponse{}, fmt.Errorf("%w: grant_id: %w", errInvalidCustodyResponse, err)
	}

	claimSecret, err := decodeCanonicalCustodyB64(wireResp.ClaimSecret, 32, 32)
	if err != nil {
		return grantclient.StartResponse{}, fmt.Errorf("%w: claim_secret: %w", errInvalidCustodyResponse, err)
	}

	return grantclient.StartResponse{
		GrantID:      grantID,
		AuthorizeURL: wireResp.AuthorizeURL,
		ExpiresAt:    wireResp.ExpiresAt,
		ClaimSecret:  claimSecret,
		Scopes:       wireResp.Scopes,
	}, nil
}

// ClaimClientCustody polls POST /custody/v1/claim for a sealed grant blob and receipt.
func (c *Client) ClaimClientCustody(ctx context.Context, req grantclient.ClaimRequest) (grantclient.ClaimResponse, bool, error) {
	wireReq := custodyClaimWireReq{
		GrantID:     base64.RawURLEncoding.EncodeToString(req.GrantID),
		ClaimSecret: base64.RawURLEncoding.EncodeToString(req.ClaimSecret),
	}

	var wireResp custodyClaimWireResp

	status, err := c.postCustodyJSON(ctx, "/custody/v1/claim", wireReq, &wireResp)
	if err != nil {
		return grantclient.ClaimResponse{}, false, err
	}

	if status == http.StatusAccepted {
		return grantclient.ClaimResponse{
			GrantID:   bytes.Clone(req.GrantID),
			ExpiresAt: wireResp.ExpiresAt,
		}, true, nil
	}

	if status != http.StatusOK {
		return grantclient.ClaimResponse{}, false, fmt.Errorf("%w %d", errServerStatus, status)
	}

	grantID, err := decodeCanonicalCustodyB64(wireResp.GrantID, grantseal.IDSize, grantseal.IDSize)
	if err != nil {
		return grantclient.ClaimResponse{}, false, fmt.Errorf("%w: grant_id: %w", errInvalidCustodyResponse, err)
	}

	blob, err := decodeCanonicalCustodyB64(wireResp.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
	if err != nil {
		return grantclient.ClaimResponse{}, false, fmt.Errorf("%w: blob: %w", errInvalidCustodyResponse, err)
	}

	signerID, err := decodeCanonicalCustodyB64(wireResp.SignerID, 1, grantseal.MaxSignerIDBytes)
	if err != nil {
		return grantclient.ClaimResponse{}, false, fmt.Errorf("%w: signer_id: %w", errInvalidCustodyResponse, err)
	}

	receipt, err := decodeCanonicalCustodyB64(wireResp.Receipt, grantseal.SignatureSize, grantseal.SignatureSize)
	if err != nil {
		return grantclient.ClaimResponse{}, false, fmt.Errorf("%w: receipt: %w", errInvalidCustodyResponse, err)
	}

	return grantclient.ClaimResponse{
		GrantID:    grantID,
		Generation: wireResp.Generation,
		Blob:       blob,
		SignerID:   signerID,
		Receipt:    receipt,
		ExpiresAt:  wireResp.ExpiresAt,
	}, false, nil
}

// AckClientCustody acknowledges durable local persistence via POST /custody/v1/ack.
func (c *Client) AckClientCustody(ctx context.Context, req grantclient.AckRequest) (grantclient.AckResponse, error) {
	wireReq := custodyAckWireReq{
		GrantID:     base64.RawURLEncoding.EncodeToString(req.GrantID),
		Generation:  req.Generation,
		BlobHash:    base64.RawURLEncoding.EncodeToString(req.BlobHash),
		BindingHash: base64.RawURLEncoding.EncodeToString(req.BindingHash),
		OfferID:     req.OfferID,
	}
	if len(req.ClaimSecret) > 0 {
		wireReq.ClaimSecret = base64.RawURLEncoding.EncodeToString(req.ClaimSecret)
	}

	if len(req.GuestFrame) > 0 {
		wireReq.GuestFrame = base64.RawURLEncoding.EncodeToString(req.GuestFrame)
	}

	var wireResp custodyAckWireResp

	status, err := c.postCustodyJSON(ctx, "/custody/v1/ack", wireReq, &wireResp)
	if err != nil {
		return grantclient.AckResponse{}, err
	}

	if status != http.StatusOK {
		return grantclient.AckResponse{}, fmt.Errorf("%w %d", errServerStatus, status)
	}

	grantID, err := decodeCanonicalCustodyB64(wireResp.GrantID, grantseal.IDSize, grantseal.IDSize)
	if err != nil {
		return grantclient.AckResponse{}, fmt.Errorf("%w: grant_id: %w", errInvalidCustodyResponse, err)
	}

	resp := grantclient.AckResponse{
		GrantID:     grantID,
		Generation:  wireResp.Generation,
		State:       wireResp.State,
		Revision:    wireResp.Revision,
		ExpiresAt:   wireResp.ExpiresAt,
		WorkitGrant: wireResp.WorkitGrant,
	}
	if wireResp.WorkitGrantExpiresAt != nil {
		resp.WorkitGrantExpiresAt = *wireResp.WorkitGrantExpiresAt
	}

	return resp, nil
}

// OfferClientCustody requests a fresh one-shot ephemeral guest offer via POST /custody/v1/offer.
func (c *Client) OfferClientCustody(ctx context.Context, req grantclient.OfferRequest) (grantclient.OfferResponse, error) {
	wireReq := custodyOfferWireReq{
		Blob:           base64.RawURLEncoding.EncodeToString(req.Blob),
		SignerID:       base64.RawURLEncoding.EncodeToString(req.SignerID),
		Receipt:        base64.RawURLEncoding.EncodeToString(req.Receipt),
		OwnerPublicKey: base64.RawURLEncoding.EncodeToString(req.OwnerPublicKey),
		Proposal: custodyProposalWire{
			Action:              req.Proposal.Action,
			ClientID:            req.Proposal.ClientID,
			SID:                 req.Proposal.SID,
			AllowedOps:          req.Proposal.AllowedOps,
			ResourceConstraints: req.Proposal.ResourceConstraints,
			MaxCalls:            req.Proposal.MaxCalls,
			Deadline:            req.Proposal.Deadline,
			RequestHash:         base64.RawURLEncoding.EncodeToString(req.Proposal.RequestHash[:]),
		},
	}

	var wireResp custodyOfferWireResp

	status, err := c.postCustodyJSON(ctx, "/custody/v1/offer", wireReq, &wireResp)
	if err != nil {
		return grantclient.OfferResponse{}, err
	}

	if status != http.StatusOK {
		return grantclient.OfferResponse{}, fmt.Errorf("%w %d", errServerStatus, status)
	}

	bootID, err := decodeCanonicalCustodyB64(wireResp.BootID, grantseal.IDSize, grantseal.IDSize)
	if err != nil {
		return grantclient.OfferResponse{}, fmt.Errorf("%w: boot_id: %w", errInvalidCustodyResponse, err)
	}

	challenge, err := decodeCanonicalCustodyB64(wireResp.Challenge, grantseal.ChallengeSize, grantseal.ChallengeSize)
	if err != nil {
		return grantclient.OfferResponse{}, fmt.Errorf("%w: challenge: %w", errInvalidCustodyResponse, err)
	}

	guestPub, err := decodeCanonicalCustodyB64(wireResp.GuestPublicKey, grantseal.PublicKeySize, grantseal.PublicKeySize)
	if err != nil {
		return grantclient.OfferResponse{}, fmt.Errorf("%w: guest_public_key: %w", errInvalidCustodyResponse, err)
	}

	signerID, err := decodeCanonicalCustodyB64(wireResp.SignerID, 1, grantseal.MaxSignerIDBytes)
	if err != nil {
		return grantclient.OfferResponse{}, fmt.Errorf("%w: signer_id: %w", errInvalidCustodyResponse, err)
	}

	offerSig, err := decodeCanonicalCustodyB64(wireResp.OfferSignature, grantseal.SignatureSize, grantseal.SignatureSize)
	if err != nil {
		return grantclient.OfferResponse{}, fmt.Errorf("%w: offer_signature: %w", errInvalidCustodyResponse, err)
	}

	var replSecret []byte
	if wireResp.ReplacementClaimSecret != "" {
		replSecret, err = decodeCanonicalCustodyB64(wireResp.ReplacementClaimSecret, 32, 32)
		if err != nil {
			return grantclient.OfferResponse{}, fmt.Errorf("%w: replacement_claim_secret: %w", errInvalidCustodyResponse, err)
		}
	}

	return grantclient.OfferResponse{
		OfferID:                wireResp.OfferID,
		BootID:                 bootID,
		Challenge:              challenge,
		GuestPublicKey:         guestPub,
		OfferExpiry:            wireResp.OfferExpiry,
		SignerID:               signerID,
		OfferSignature:         offerSig,
		ReplacementClaimSecret: replSecret,
	}, nil
}

// UseClientCustody submits a sealed "guest-use" frame via POST /custody/v1/use.
func (c *Client) UseClientCustody(ctx context.Context, req grantclient.UseRequest) (grantclient.UseResponse, error) {
	wireReq := custodyUseWireReq{
		OfferID:    req.OfferID,
		GuestFrame: base64.RawURLEncoding.EncodeToString(req.GuestFrame),
	}

	var wireResp custodyUseWireResp

	status, err := c.postCustodyJSON(ctx, "/custody/v1/use", wireReq, &wireResp)
	if err != nil {
		return grantclient.UseResponse{}, err
	}

	if status != http.StatusOK {
		return grantclient.UseResponse{}, fmt.Errorf("%w %d", errServerStatus, status)
	}

	if !wireResp.ReplacementRequired {
		return grantclient.UseResponse{
			ReplacementRequired: false,
			WorkitGrant:         wireResp.WorkitGrant,
			ExpiresAt:           wireResp.ExpiresAt,
		}, nil
	}

	grantID, err := decodeCanonicalCustodyB64(wireResp.GrantID, grantseal.IDSize, grantseal.IDSize)
	if err != nil {
		return grantclient.UseResponse{}, fmt.Errorf("%w: grant_id: %w", errInvalidCustodyResponse, err)
	}

	blob, err := decodeCanonicalCustodyB64(wireResp.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
	if err != nil {
		return grantclient.UseResponse{}, fmt.Errorf("%w: blob: %w", errInvalidCustodyResponse, err)
	}

	signerID, err := decodeCanonicalCustodyB64(wireResp.SignerID, 1, grantseal.MaxSignerIDBytes)
	if err != nil {
		return grantclient.UseResponse{}, fmt.Errorf("%w: signer_id: %w", errInvalidCustodyResponse, err)
	}

	receipt, err := decodeCanonicalCustodyB64(wireResp.Receipt, grantseal.SignatureSize, grantseal.SignatureSize)
	if err != nil {
		return grantclient.UseResponse{}, fmt.Errorf("%w: receipt: %w", errInvalidCustodyResponse, err)
	}

	return grantclient.UseResponse{
		ReplacementRequired: true,
		ExpiresAt:           wireResp.ExpiresAt,
		GrantID:             grantID,
		Generation:          wireResp.Generation,
		Blob:                blob,
		SignerID:            signerID,
		Receipt:             receipt,
	}, nil
}

// DeleteClientCustodyGrant deletes a client-custody grant via DELETE /custody/v1/grants/{id}.
func (c *Client) DeleteClientCustodyGrant(ctx context.Context, grantID []byte) error {
	if len(grantID) != grantseal.IDSize {
		return fmt.Errorf("%w: grant_id must be %d bytes", errInvalidCustodyResponse, grantseal.IDSize)
	}

	encodedID := base64.RawURLEncoding.EncodeToString(grantID)

	status, err := c.doCustodyJSON(ctx, http.MethodDelete, "/custody/v1/grants/"+encodedID, nil, nil)
	if err != nil {
		return err
	}

	if status != http.StatusNoContent {
		return fmt.Errorf("%w %d (expected %d)", errServerStatus, status, http.StatusNoContent)
	}

	return nil
}

// ExecuteMCPWithGrant sends a single exact MCP POST /mcp request carrying the
// single-use Workit-Grant header (initializing an MCP session first if needed).
// It NEVER uses cloudconn.Client.TokenSource or exports provider access tokens.
func (c *Client) ExecuteMCPWithGrant(
	ctx context.Context,
	sessionID string,
	mcpBody []byte,
	workitGrant string,
) (grantclient.MCPExecutionResponse, error) {
	session, err := automagikid.ValidAccessToken(ctx, c.store, c.opts)
	if err != nil {
		return grantclient.MCPExecutionResponse{}, fmt.Errorf("get Automagik ID access token: %w", err)
	}

	if session.Issuer != c.issuer || session.Subject != c.subject || sessionResource(session) != c.resource {
		return grantclient.MCPExecutionResponse{}, errSessionChanged
	}

	activeSessionID := strings.TrimSpace(sessionID)
	if activeSessionID == "" {
		initID, initErr := c.initializeMCPSession(ctx, session.AccessToken)
		if initErr != nil {
			return grantclient.MCPExecutionResponse{}, initErr
		}

		activeSessionID = initID
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.server+"/mcp", bytes.NewReader(mcpBody))
	if err != nil {
		return grantclient.MCPExecutionResponse{}, fmt.Errorf("prepare MCP request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+session.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(headerMCPSessionID, activeSessionID)
	req.Header.Set(headerWorkitGrant, workitGrant)

	resp, err := c.http.Do(req)
	if err != nil {
		return grantclient.MCPExecutionResponse{}, fmt.Errorf("cannot reach Workit MCP endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPRespBytes))
	if err != nil {
		return grantclient.MCPExecutionResponse{}, fmt.Errorf("read MCP response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return grantclient.MCPExecutionResponse{}, fmt.Errorf("%w %d on /mcp", errServerStatus, resp.StatusCode)
	}

	return grantclient.MCPExecutionResponse{
		SessionID: activeSessionID,
		Body:      respBody,
	}, nil
}

func (c *Client) initializeMCPSession(ctx context.Context, bearerToken string) (string, error) {
	initBody := []byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"wk-custody","version":"1"}}}`)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.server+"/mcp", bytes.NewReader(initBody))
	if err != nil {
		return "", fmt.Errorf("prepare MCP initialize request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("cannot reach Workit MCP initialize endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxMCPRespBytes))

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w %d on /mcp initialize", errServerStatus, resp.StatusCode)
	}

	sessionID := strings.TrimSpace(resp.Header.Get(headerMCPSessionID))
	if sessionID == "" {
		return "", errMissingMCPSessionID
	}

	return sessionID, nil
}

func (c *Client) postCustodyJSON(ctx context.Context, path string, in, out any) (int, error) {
	return c.doCustodyJSON(ctx, http.MethodPost, path, in, out)
}

func (c *Client) doCustodyJSON(ctx context.Context, method, path string, in, out any) (int, error) {
	session, err := automagikid.ValidAccessToken(ctx, c.store, c.opts)
	if err != nil {
		return 0, fmt.Errorf("get Automagik ID access token: %w", err)
	}

	if session.Issuer != c.issuer || session.Subject != c.subject || sessionResource(session) != c.resource {
		return 0, errSessionChanged
	}

	var body io.Reader

	if in != nil {
		payload, encodeErr := json.Marshal(in)
		if encodeErr != nil {
			return 0, fmt.Errorf("encode custody request: %w", encodeErr)
		}

		body = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.server+path, body)
	if err != nil {
		return 0, fmt.Errorf("prepare custody request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+session.AccessToken)
	req.Header.Set("Accept", "application/json")

	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("cannot reach Workit connection server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxCustodyRespBytes+1))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read custody response: %w", err)
	}

	if len(rawResp) > maxCustodyRespBytes {
		return resp.StatusCode, fmt.Errorf("%w: response exceeds 128 KiB", errInvalidCustodyResponse)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, mapCustodyHTTPError(resp.StatusCode, rawResp)
	}

	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rawResp))
		dec.DisallowUnknownFields()

		if err := dec.Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: %w", errInvalidCustodyResponse, err)
		}
	}

	return resp.StatusCode, nil
}

func mapCustodyHTTPError(status int, body []byte) error {
	var errPayload struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &errPayload)

	switch status {
	case http.StatusUnauthorized:
		return errUnauthorized
	case http.StatusForbidden:
		return errForbidden
	case http.StatusNotFound:
		if errPayload.Error == "grant_not_found" {
			return grantclient.ErrGrantNotFound
		}

		if errPayload.Error != "" {
			return fmt.Errorf("%w %d (%s)", errServerStatus, status, errPayload.Error)
		}

		return fmt.Errorf("%w %d", errServerStatus, status)
	case http.StatusGone:
		return grantclient.ErrClaimGone
	case http.StatusConflict:
		if errPayload.Error == "recovery_offer_required" {
			return grantclient.ErrRecoveryOfferRequired
		}

		return fmt.Errorf("%w %d (%s)", errServerStatus, status, errPayload.Error)
	default:
		if errPayload.Error != "" {
			return fmt.Errorf("%w %d (%s)", errServerStatus, status, errPayload.Error)
		}

		return fmt.Errorf("%w %d", errServerStatus, status)
	}
}

func decodeCanonicalCustodyB64(raw string, minLen, maxLen int) ([]byte, error) {
	if raw == "" || strings.ContainsAny(raw, "= \t\r\n+/") {
		return nil, errInvalidCustodyResponse
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidCustodyResponse, err)
	}

	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, errInvalidCustodyResponse
	}

	if len(decoded) < minLen || len(decoded) > maxLen {
		return nil, errInvalidCustodyResponse
	}

	return decoded, nil
}
