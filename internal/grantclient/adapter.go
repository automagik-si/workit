package grantclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	defaultPollInterval = 2 * time.Second
	maxOfferTTL         = 60 * time.Second
	actionMCPRead       = "mcp_read"
	actionAckReplace    = "ack_replacement"
	opCustodyAck        = "custody.ack"
)

var (
	// ErrRecoveryOfferRequired is returned by CustodyAPI.AckClientCustody when a
	// server restart dropped the RAM replacement outbox and requires a fresh guest offer.
	ErrRecoveryOfferRequired = errors.New("grantclient: server requires a fresh guest offer to acknowledge staged replacement")
	// ErrClaimGone is returned when a pending claim expired, was lost on restart, or was deleted.
	ErrClaimGone = errors.New("grantclient: sealed grant claim expired or unavailable")
	// ErrApprovalDenied indicates the local user approval callback declined or was not configured.
	ErrApprovalDenied = errors.New("grantclient: local user approval is required and was denied")
	// ErrVerificationFailed indicates a guest receipt, offer signature, binding, or freshness check failed.
	ErrVerificationFailed = errors.New("grantclient: guest cryptographic verification failed")
	// ErrMissingTrustSet indicates no pinned/configured guest verification keys were supplied.
	ErrMissingTrustSet = errors.New("grantclient: guest verification trust set is required")
	// ErrReplacementLoop indicates the server repeatedly demanded replacement without converging.
	ErrReplacementLoop = errors.New("grantclient: repeated grant replacement without execution handle")
	// ErrGrantNotFound indicates the server confirmed after owner authentication that the grant is absent.
	ErrGrantNotFound = errors.New("grantclient: grant not found on server")
)

// StartRequest mirrors POST /custody/v1/start.
type StartRequest struct {
	Mode           string
	Provider       string
	Services       []string
	Readonly       *bool
	OwnerPublicKey []byte
}

// StartResponse mirrors the response from POST /custody/v1/start.
type StartResponse struct {
	GrantID      []byte
	AuthorizeURL string
	ExpiresAt    time.Time
	ClaimSecret  []byte
	Scopes       []string
}

// ClaimRequest mirrors POST /custody/v1/claim.
type ClaimRequest struct {
	GrantID     []byte
	ClaimSecret []byte
}

// ClaimResponse mirrors the 200 OK response from POST /custody/v1/claim.
type ClaimResponse struct {
	GrantID    []byte
	Generation uint64
	Blob       []byte
	SignerID   []byte
	Receipt    []byte
	ExpiresAt  time.Time
}

// AckRequest mirrors POST /custody/v1/ack.
type AckRequest struct {
	GrantID     []byte
	Generation  uint64
	BlobHash    []byte
	BindingHash []byte
	ClaimSecret []byte
	OfferID     string
	GuestFrame  []byte
}

// AckResponse mirrors POST /custody/v1/ack response.
type AckResponse struct {
	GrantID              []byte
	Generation           uint64
	State                string
	Revision             int64
	ExpiresAt            time.Time
	WorkitGrant          string
	WorkitGrantExpiresAt time.Time
}

// OfferRequest mirrors POST /custody/v1/offer.
type OfferRequest struct {
	Blob           []byte
	SignerID       []byte
	Receipt        []byte
	OwnerPublicKey []byte
	Proposal       grantseal.OperationProposal
}

// OfferResponse mirrors POST /custody/v1/offer response.
type OfferResponse struct {
	OfferID                string
	BootID                 []byte
	Challenge              []byte
	GuestPublicKey         []byte
	OfferExpiry            uint64
	SignerID               []byte
	OfferSignature         []byte
	ReplacementClaimSecret []byte
}

// UseRequest mirrors POST /custody/v1/use.
type UseRequest struct {
	OfferID    string
	GuestFrame []byte
}

// UseResponse mirrors POST /custody/v1/use response.
type UseResponse struct {
	ReplacementRequired bool
	WorkitGrant         string
	ExpiresAt           time.Time
	GrantID             []byte
	Generation          uint64
	Blob                []byte
	SignerID            []byte
	Receipt             []byte
}

// MCPExecutionResponse holds the raw MCP POST /mcp response and session ID.
type MCPExecutionResponse struct {
	SessionID string
	Body      []byte
}

// CustodyAPI is the transport interface implemented by cloudconn.Client for
// Tier 1A custody endpoints and Workit-Grant MCP execution.
type CustodyAPI interface {
	StartClientCustody(ctx context.Context, req StartRequest) (StartResponse, error)
	ClaimClientCustody(ctx context.Context, req ClaimRequest) (ClaimResponse, bool, error)
	AckClientCustody(ctx context.Context, req AckRequest) (AckResponse, error)
	OfferClientCustody(ctx context.Context, req OfferRequest) (OfferResponse, error)
	UseClientCustody(ctx context.Context, req UseRequest) (UseResponse, error)
	DeleteClientCustodyGrant(ctx context.Context, grantID []byte) error
	ExecuteMCPWithGrant(ctx context.Context, sessionID string, mcpBody []byte, workitGrant string) (MCPExecutionResponse, error)
}

// ApprovalPrompt describes the verified operation displayed to the local user
// before opening W and sealing the one-shot guest return frame.
type ApprovalPrompt struct {
	Environment         string
	ResourceURL         string
	Issuer              string
	Subject             string
	Provider            string
	Account             string
	GrantID             string
	Generation          uint64
	Action              string
	AllowedOps          []string
	ResourceConstraints map[string]string
	ExpiresAt           time.Time
}

// AdapterConfig configures a local Tier 1A client custody adapter.
type AdapterConfig struct {
	Store           *Store
	API             CustodyAPI
	TrustSet        map[string]ed25519.PublicKey
	Environment     string
	ResourceURL     string
	ExpectedIssuer  string
	ExpectedSubject string
	ApproveFunc     func(ctx context.Context, prompt ApprovalPrompt) error
	PollInterval    time.Duration
	Now             func() time.Time
}

// Adapter performs client-side verification, enrollment, replacement ACK,
// crash recovery, and Workit-Grant MCP read execution.
type Adapter struct {
	store           *Store
	api             CustodyAPI
	trustSet        map[string]ed25519.PublicKey
	environment     string
	resourceURL     string
	expectedIssuer  string
	expectedSubject string
	approveFn       func(ctx context.Context, prompt ApprovalPrompt) error
	pollInterval    time.Duration
	nowFn           func() time.Time
}

// NewAdapter constructs a verified Tier 1A client custody adapter.
func NewAdapter(cfg AdapterConfig) (*Adapter, error) {
	if cfg.Store == nil {
		return nil, ErrUnsupportedSecretStore
	}

	if cfg.API == nil {
		return nil, fmt.Errorf("%w: custody API client is required", ErrVerificationFailed)
	}

	if len(cfg.TrustSet) == 0 {
		return nil, ErrMissingTrustSet
	}

	trustCopy := make(map[string]ed25519.PublicKey, len(cfg.TrustSet))
	for id, pub := range cfg.TrustSet {
		if len(id) == 0 || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid trust set entry", ErrMissingTrustSet)
		}

		trustCopy[id] = bytes.Clone(pub)
	}

	env := strings.TrimSpace(cfg.Environment)
	if env == "" {
		env = "production"
	}

	resURL := strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/")
	iss := strings.TrimRight(strings.TrimSpace(cfg.ExpectedIssuer), "/")
	sub := strings.TrimSpace(cfg.ExpectedSubject)

	if resURL == "" || iss == "" || sub == "" {
		return nil, fmt.Errorf("%w: resource URL, expected issuer, and expected subject are required", ErrVerificationFailed)
	}

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Adapter{
		store:           cfg.Store,
		api:             cfg.API,
		trustSet:        trustCopy,
		environment:     env,
		resourceURL:     resURL,
		expectedIssuer:  iss,
		expectedSubject: sub,
		approveFn:       cfg.ApproveFunc,
		pollInterval:    pollInterval,
		nowFn:           nowFn,
	}, nil
}

// EnrollRequest configures a Tier 1A client-custody enrollment ceremony.
type EnrollRequest struct {
	Provider       string
	Services       []string
	Readonly       *bool
	OnAuthorizeURL func(authorizeURL string) error
}

// EnrollResult contains strictly non-secret enrollment metadata safe for stdout/JSON.
type EnrollResult struct {
	Custody    string    `json:"custody"`
	Provider   string    `json:"provider"`
	Account    string    `json:"account"`
	GrantID    string    `json:"grant_id"`
	Generation uint64    `json:"generation"`
	ExpiresAt  time.Time `json:"expires_at"`
	Connected  bool      `json:"connected"`
}

// Enroll runs the full Tier 1A client-custody enrollment flow:
// verify OS keyring -> generate X-Wing keypair -> start -> browser consent ->
// poll claim -> verify receipt & open W -> atomic fsync -> ack -> mark acked.
func (a *Adapter) Enroll(ctx context.Context, req EnrollRequest) (EnrollResult, error) {
	if err := a.store.VerifyStorageReady(); err != nil {
		return EnrollResult{}, err
	}

	ownerPriv, ownerPub, err := grantseal.GenerateKeyPair()
	if err != nil {
		return EnrollResult{}, fmt.Errorf("generate client custody keypair: %w", err)
	}

	seed, err := ownerPriv.SeedBytes()
	if err != nil {
		return EnrollResult{}, fmt.Errorf("extract client custody seed: %w", err)
	}
	defer clear(seed)

	started, err := a.api.StartClientCustody(ctx, StartRequest{
		Mode:           grantseal.ModeClient,
		Provider:       req.Provider,
		Services:       req.Services,
		Readonly:       req.Readonly,
		OwnerPublicKey: ownerPub.Bytes(),
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("start client custody: %w", err)
	}
	defer clear(started.ClaimSecret)

	if len(started.GrantID) != grantseal.IDSize {
		return EnrollResult{}, fmt.Errorf("%w: server returned invalid grant_id", ErrVerificationFailed)
	}

	if saveErr := a.store.SaveSeed(a.resourceURL, a.expectedIssuer, a.expectedSubject, started.GrantID, seed); saveErr != nil {
		return EnrollResult{}, saveErr
	}

	seedCommitted := false
	defer func() {
		if !seedCommitted {
			_ = a.store.DeleteSeed(a.resourceURL, a.expectedIssuer, a.expectedSubject, started.GrantID)
		}
	}()

	if req.OnAuthorizeURL != nil {
		if authErr := req.OnAuthorizeURL(started.AuthorizeURL); authErr != nil {
			return EnrollResult{}, authErr
		}
	}

	claimed, err := a.pollForClaim(ctx, started.GrantID, started.ClaimSecret)
	if err != nil {
		return EnrollResult{}, err
	}

	rec, err := a.verifySealedBlob(ownerPriv, claimed.GrantID, 1, req.Provider, "", claimed.Blob, claimed.SignerID, claimed.Receipt)
	if err != nil {
		return EnrollResult{}, err
	}

	lock, err := a.store.LockGrant(ctx, a.resourceURL, a.expectedIssuer, a.expectedSubject, started.GrantID)
	if err != nil {
		return EnrollResult{}, err
	}
	defer func() { _ = lock.Unlock() }()

	rec.PendingAck = true
	if saveErr := a.store.SaveRecordLocked(lock, rec); saveErr != nil {
		return EnrollResult{}, saveErr
	}

	seedCommitted = true

	ackResp, err := a.api.AckClientCustody(ctx, AckRequest{
		GrantID:     rec.GrantID,
		Generation:  rec.Generation,
		BlobHash:    rec.BlobHash,
		BindingHash: rec.BindingHash,
		ClaimSecret: started.ClaimSecret,
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("acknowledge initial sealed grant: %w", err)
	}

	if verifyErr := verifyAckCommitted(rec, ackResp); verifyErr != nil {
		return EnrollResult{}, verifyErr
	}

	rec.PendingAck = false
	if saveErr := a.store.SaveRecordLocked(lock, rec); saveErr != nil {
		return EnrollResult{}, saveErr
	}

	return EnrollResult{
		Custody:    grantseal.ModeClient,
		Provider:   rec.Provider,
		Account:    rec.Account,
		GrantID:    base64.RawURLEncoding.EncodeToString(rec.GrantID),
		Generation: rec.Generation,
		ExpiresAt:  time.Unix(int64(rec.ExpiresAt), 0).UTC(), //nolint:gosec // Validated positive timestamp.
		Connected:  true,
	}, nil
}

func (a *Adapter) pollForClaim(ctx context.Context, grantID, claimSecret []byte) (ClaimResponse, error) {
	tick := time.NewTicker(a.pollInterval)
	defer tick.Stop()

	for {
		claimed, pending, err := a.api.ClaimClientCustody(ctx, ClaimRequest{
			GrantID:     grantID,
			ClaimSecret: claimSecret,
		})
		if err != nil {
			return ClaimResponse{}, fmt.Errorf("claim sealed grant: %w", err)
		}

		if !pending {
			return claimed, nil
		}

		select {
		case <-ctx.Done():
			return ClaimResponse{}, fmt.Errorf("claim sealed grant: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

// ReadRequest configures a single verified Tier 1A read operation executed via POST /mcp.
type ReadRequest struct {
	GrantID             []byte
	ClientID            string
	SID                 string
	SessionID           string
	ToolName            string
	ToolArguments       map[string]any
	AllowedOps          []string
	ResourceConstraints map[string]string
	MCPBodyOverride     []byte
}

// ReadResult holds the MCP response and resulting grant generation after any rotation.
type ReadResult struct {
	SessionID   string
	Body        []byte
	Generation  uint64
	Rotated     bool
	Account     string
	Provider    string
	GrantIDBase string
}

// ExecuteRead performs a single verified read via POST /custody/v1/offer,
// local user approval, POST /custody/v1/use (handling provider refresh rotation
// and replacement ACK automatically), and POST /mcp with Workit-Grant.
func (a *Adapter) ExecuteRead(ctx context.Context, req ReadRequest) (ReadResult, error) {
	if err := a.store.VerifyStorageReady(); err != nil {
		return ReadResult{}, err
	}

	if a.approveFn == nil {
		return ReadResult{}, ErrApprovalDenied
	}

	lock, err := a.store.LockGrant(ctx, a.resourceURL, a.expectedIssuer, a.expectedSubject, req.GrantID)
	if err != nil {
		return ReadResult{}, err
	}
	defer func() { _ = lock.Unlock() }()

	rec, err := a.store.LoadRecord(a.resourceURL, a.expectedIssuer, a.expectedSubject, req.GrantID)
	if err != nil {
		return ReadResult{}, err
	}

	ownerPriv, err := a.store.LoadPrivateKey(a.resourceURL, a.expectedIssuer, a.expectedSubject, req.GrantID)
	if err != nil {
		return ReadResult{}, err
	}

	if rec.PendingAck {
		rec, err = a.finishRecoveryAckLocked(ctx, lock, rec, ownerPriv, req.ClientID)
		if err != nil {
			return ReadResult{}, err
		}
	}

	mcpBody := req.MCPBodyOverride
	if len(mcpBody) == 0 {
		mcpBody, err = buildMCPToolCallBody(req.ToolName, req.ToolArguments)
		if err != nil {
			return ReadResult{}, err
		}
	}

	reqHash := sha256.Sum256(mcpBody)
	allowedOps := sortedUniqueStrings(req.AllowedOps)

	constraints := make(map[string]string, len(req.ResourceConstraints)+2)
	for k, v := range req.ResourceConstraints {
		constraints[k] = v
	}

	if _, hasProv := constraints["provider"]; !hasProv {
		constraints["provider"] = rec.Provider
	}

	if _, hasAcct := constraints["account"]; !hasAcct {
		constraints["account"] = rec.Account
	}

	if req.ToolName != "" {
		if _, hasTool := constraints["tool"]; !hasTool {
			constraints["tool"] = req.ToolName
		}
	}

	rotated := false

	for attempt := range 2 {
		now := a.nowFn().UTC()
		proposal := grantseal.OperationProposal{
			Action:              actionMCPRead,
			ClientID:            strings.TrimSpace(req.ClientID),
			SID:                 strings.TrimSpace(req.SID),
			AllowedOps:          allowedOps,
			ResourceConstraints: constraints,
			MaxCalls:            1,
			Deadline:            uint64(now.Add(maxOfferTTL).Unix()), //nolint:gosec // Validated positive timestamp.
			RequestHash:         reqHash,
		}

		offerResp, guestPub, transcriptBytes, err := a.requestAndVerifyOffer(ctx, rec, ownerPriv, proposal)
		if err != nil {
			return ReadResult{}, err
		}

		// Require explicit local user approval on the first attempt before opening W.
		if attempt == 0 {
			prompt := ApprovalPrompt{
				Environment:         rec.Environment,
				ResourceURL:         rec.ResourceURL,
				Issuer:              rec.Issuer,
				Subject:             rec.Subject,
				Provider:            rec.Provider,
				Account:             rec.Account,
				GrantID:             base64.RawURLEncoding.EncodeToString(rec.GrantID),
				Generation:          rec.Generation,
				Action:              proposal.Action,
				AllowedOps:          append([]string(nil), proposal.AllowedOps...),
				ResourceConstraints: cloneConstraints(proposal.ResourceConstraints),
				ExpiresAt:           time.Unix(int64(offerResp.OfferExpiry), 0).UTC(), //nolint:gosec // Validated positive timestamp.
			}
			if approveErr := a.approveFn(ctx, prompt); approveErr != nil {
				clear(offerResp.ReplacementClaimSecret)
				return ReadResult{}, fmt.Errorf("%w: %w", ErrApprovalDenied, approveErr)
			}
		}

		guestFrame, err := sealGuestUseFromRecord(ownerPriv, rec.Blob, guestPub, transcriptBytes)
		if err != nil {
			clear(offerResp.ReplacementClaimSecret)
			return ReadResult{}, err
		}

		useResp, err := a.api.UseClientCustody(ctx, UseRequest{
			OfferID:    offerResp.OfferID,
			GuestFrame: guestFrame,
		})
		if err != nil {
			clear(offerResp.ReplacementClaimSecret)
			return ReadResult{}, fmt.Errorf("use guest offer: %w", err)
		}

		var workitGrant string

		if useResp.ReplacementRequired {
			nextRec, ackWorkitGrant, replErr := a.verifyAndCommitReplacementLocked(ctx, lock, rec, ownerPriv, useResp, offerResp.ReplacementClaimSecret, req.ClientID)
			clear(offerResp.ReplacementClaimSecret)

			if replErr != nil {
				return ReadResult{}, replErr
			}

			rec = nextRec
			rotated = true

			if strings.TrimSpace(ackWorkitGrant) == "" {
				continue
			}

			workitGrant = ackWorkitGrant
		} else {
			clear(offerResp.ReplacementClaimSecret)
			workitGrant = useResp.WorkitGrant
		}

		if strings.TrimSpace(workitGrant) == "" {
			return ReadResult{}, fmt.Errorf("%w: server returned empty workit_grant handle", ErrVerificationFailed)
		}

		execResp, err := a.api.ExecuteMCPWithGrant(ctx, req.SessionID, mcpBody, workitGrant)
		if err != nil {
			return ReadResult{}, fmt.Errorf("execute mcp request with Workit-Grant: %w", err)
		}

		return ReadResult{
			SessionID:   execResp.SessionID,
			Body:        execResp.Body,
			Generation:  rec.Generation,
			Rotated:     rotated,
			Account:     rec.Account,
			Provider:    rec.Provider,
			GrantIDBase: base64.RawURLEncoding.EncodeToString(rec.GrantID),
		}, nil
	}

	return ReadResult{}, ErrReplacementLoop
}

// RecoverPendingAck completes a pending initial or replacement ACK after an
// undelivered ACK or server restart by proving possession of the saved generation
// via a fresh guest offer.
func (a *Adapter) RecoverPendingAck(ctx context.Context, grantID []byte, clientID string) (GrantRecord, error) {
	if err := a.store.VerifyStorageReady(); err != nil {
		return GrantRecord{}, err
	}

	lock, err := a.store.LockGrant(ctx, a.resourceURL, a.expectedIssuer, a.expectedSubject, grantID)
	if err != nil {
		return GrantRecord{}, err
	}
	defer func() { _ = lock.Unlock() }()

	rec, err := a.store.LoadRecord(a.resourceURL, a.expectedIssuer, a.expectedSubject, grantID)
	if err != nil {
		return GrantRecord{}, err
	}

	ownerPriv, err := a.store.LoadPrivateKey(a.resourceURL, a.expectedIssuer, a.expectedSubject, grantID)
	if err != nil {
		return GrantRecord{}, err
	}

	return a.finishRecoveryAckLocked(ctx, lock, rec, ownerPriv, clientID)
}

// DeleteGrant revokes the grant on the server and removes the local encrypted
// blob/receipt file and OS-backed X-Wing seed.
func (a *Adapter) DeleteGrant(ctx context.Context, grantID []byte) error {
	if err := a.store.VerifyStorageReady(); err != nil {
		return err
	}

	lock, err := a.store.LockGrant(ctx, a.resourceURL, a.expectedIssuer, a.expectedSubject, grantID)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()

	if err := a.api.DeleteClientCustodyGrant(ctx, grantID); err != nil && !errors.Is(err, ErrGrantNotFound) {
		return fmt.Errorf("delete server grant head: %w", err)
	}

	return a.store.DeleteRecordLocked(lock)
}

func (a *Adapter) verifyAndCommitReplacementLocked(
	ctx context.Context,
	lock *GrantLock,
	prev GrantRecord,
	ownerPriv grantseal.PrivateKey,
	useResp UseResponse,
	replacementClaimSecret []byte,
	clientID string,
) (GrantRecord, string, error) {
	if useResp.Generation != prev.Generation+1 {
		return GrantRecord{}, "", fmt.Errorf("%w: replacement generation %d != %d", ErrVerificationFailed, useResp.Generation, prev.Generation+1)
	}

	nextRec, err := a.verifySealedBlob(
		ownerPriv,
		prev.GrantID,
		prev.Generation+1,
		prev.Provider,
		prev.Account,
		useResp.Blob,
		useResp.SignerID,
		useResp.Receipt,
	)
	if err != nil {
		return GrantRecord{}, "", err
	}

	nextRec.PendingAck = true
	if err := a.store.SaveRecordLocked(lock, nextRec); err != nil {
		return GrantRecord{}, "", err
	}

	ackResp, ackErr := a.api.AckClientCustody(ctx, AckRequest{
		GrantID:     nextRec.GrantID,
		Generation:  nextRec.Generation,
		BlobHash:    nextRec.BlobHash,
		BindingHash: nextRec.BindingHash,
		ClaimSecret: replacementClaimSecret,
	})
	if ackErr != nil {
		if errors.Is(ackErr, ErrRecoveryOfferRequired) {
			rec, recErr := a.finishRecoveryAckLocked(ctx, lock, nextRec, ownerPriv, clientID)
			return rec, "", recErr
		}

		return GrantRecord{}, "", fmt.Errorf("acknowledge replacement sealed grant: %w", ackErr)
	}

	if err := verifyAckCommitted(nextRec, ackResp); err != nil {
		return GrantRecord{}, "", err
	}

	nextRec.PendingAck = false
	if err := a.store.SaveRecordLocked(lock, nextRec); err != nil {
		return GrantRecord{}, "", err
	}

	return nextRec, ackResp.WorkitGrant, nil
}

func (a *Adapter) finishRecoveryAckLocked(
	ctx context.Context,
	lock *GrantLock,
	rec GrantRecord,
	ownerPriv grantseal.PrivateKey,
	clientID string,
) (GrantRecord, error) {
	var blobDigest [grantseal.DigestSize]byte
	copy(blobDigest[:], rec.BlobHash)

	now := a.nowFn().UTC()
	proposal := grantseal.OperationProposal{
		Action:     actionAckReplace,
		ClientID:   strings.TrimSpace(clientID),
		SID:        "",
		AllowedOps: []string{opCustodyAck},
		ResourceConstraints: map[string]string{
			"provider": rec.Provider,
			"account":  rec.Account,
		},
		MaxCalls:    1,
		Deadline:    uint64(now.Add(maxOfferTTL).Unix()), //nolint:gosec // Validated positive timestamp.
		RequestHash: blobDigest,
	}

	offerResp, guestPub, transcriptBytes, err := a.requestAndVerifyOffer(ctx, rec, ownerPriv, proposal)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("request recovery ack offer: %w", err)
	}

	guestFrame, err := sealGuestUseFromRecord(ownerPriv, rec.Blob, guestPub, transcriptBytes)
	if err != nil {
		return GrantRecord{}, err
	}

	ackResp, err := a.api.AckClientCustody(ctx, AckRequest{
		GrantID:     rec.GrantID,
		Generation:  rec.Generation,
		BlobHash:    rec.BlobHash,
		BindingHash: rec.BindingHash,
		OfferID:     offerResp.OfferID,
		GuestFrame:  guestFrame,
	})
	if err != nil {
		return GrantRecord{}, fmt.Errorf("submit recovery ack: %w", err)
	}

	if err := verifyAckCommitted(rec, ackResp); err != nil {
		return GrantRecord{}, err
	}

	rec.PendingAck = false
	if err := a.store.SaveRecordLocked(lock, rec); err != nil {
		return GrantRecord{}, err
	}

	return rec, nil
}

func verifyAckCommitted(rec GrantRecord, ackResp AckResponse) error {
	if ackResp.State != "current" || ackResp.Generation != rec.Generation || !bytes.Equal(ackResp.GrantID, rec.GrantID) {
		return fmt.Errorf(
			"%w: ack did not confirm current commit (state=%q gen=%d want_gen=%d)",
			ErrVerificationFailed,
			ackResp.State,
			ackResp.Generation,
			rec.Generation,
		)
	}

	return nil
}

func (a *Adapter) requestAndVerifyOffer(
	ctx context.Context,
	rec GrantRecord,
	ownerPriv grantseal.PrivateKey,
	proposal grantseal.OperationProposal,
) (OfferResponse, grantseal.PublicKey, []byte, error) {
	// Re-verify local blob & receipt before sending to guest.
	binding, blobDigest, err := a.verifyLocalRecordIntegrity(rec, ownerPriv)
	if err != nil {
		return OfferResponse{}, grantseal.PublicKey{}, nil, err
	}

	offerResp, err := a.api.OfferClientCustody(ctx, OfferRequest{
		Blob:           rec.Blob,
		SignerID:       rec.SignerID,
		Receipt:        rec.Receipt,
		OwnerPublicKey: ownerPriv.PublicKeyBytes(),
		Proposal:       proposal,
	})
	if err != nil {
		return OfferResponse{}, grantseal.PublicKey{}, nil, fmt.Errorf("request guest offer: %w", err)
	}

	now := a.nowFn().UTC()
	nowSec := now.Unix()
	maxExpirySec := now.Add(maxOfferTTL).Unix()

	if offerResp.OfferExpiry == 0 ||
		int64(offerResp.OfferExpiry) <= nowSec || //nolint:gosec // Checked non-zero bounded timestamp.
		int64(offerResp.OfferExpiry) > maxExpirySec { //nolint:gosec // Checked bounded timestamp.
		clear(offerResp.ReplacementClaimSecret)
		return OfferResponse{}, grantseal.PublicKey{}, nil, fmt.Errorf("%w: offer_expiry outside valid freshness window", ErrVerificationFailed)
	}

	guestPub, err := grantseal.ParsePublicKey(offerResp.GuestPublicKey)
	if err != nil {
		clear(offerResp.ReplacementClaimSecret)
		return OfferResponse{}, grantseal.PublicKey{}, nil, fmt.Errorf("%w: invalid guest_public_key: %w", ErrVerificationFailed, err)
	}

	transcript := grantseal.GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigest,
		Proposal:       proposal,
		BootID:         offerResp.BootID,
		Challenge:      offerResp.Challenge,
		GuestPublicKey: guestPub,
		OfferExpiry:    offerResp.OfferExpiry,
	}

	transcriptBytes, err := transcript.MarshalBinary()
	if err != nil {
		clear(offerResp.ReplacementClaimSecret)
		return OfferResponse{}, grantseal.PublicKey{}, nil, fmt.Errorf("%w: canonical transcript: %w", ErrVerificationFailed, err)
	}

	offerSig := grantseal.OfferSignature{
		SignerID:  offerResp.SignerID,
		Signature: offerResp.OfferSignature,
	}

	if err := grantseal.VerifyOffer(a.trustSet, offerSig, transcriptBytes); err != nil {
		clear(offerResp.ReplacementClaimSecret)
		return OfferResponse{}, grantseal.PublicKey{}, nil, fmt.Errorf("%w: offer signature verification failed: %w", ErrVerificationFailed, err)
	}

	return offerResp, guestPub, transcriptBytes, nil
}

func (a *Adapter) verifySealedBlob(
	ownerPriv grantseal.PrivateKey,
	expectedGrantID []byte,
	expectedGeneration uint64,
	expectedProvider string,
	expectedAccount string,
	blob []byte,
	signerID []byte,
	receiptSig []byte,
) (GrantRecord, error) {
	receipt := grantseal.Receipt{
		SignerID:  signerID,
		Signature: receiptSig,
	}

	if err := grantseal.VerifyReceipt(a.trustSet, receipt, blob); err != nil {
		return GrantRecord{}, fmt.Errorf("%w: receipt verification failed: %w", ErrVerificationFailed, err)
	}

	binding, blobDigest, err := grantseal.InspectGrant(blob)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: inspect sealed grant: %w", ErrVerificationFailed, err)
	}

	if bindErr := a.verifyBinding(binding, ownerPriv, expectedGrantID, expectedGeneration, expectedProvider, expectedAccount); bindErr != nil {
		return GrantRecord{}, bindErr
	}

	// Prove local X-Wing key opens W before persisting or ACKing.
	dek, _, err := grantseal.OpenGrantDEK(ownerPriv, blob)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: cannot unwrap grant DEK with local key: %w", ErrVerificationFailed, err)
	}

	clear(dek)

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: compute binding digest: %w", ErrVerificationFailed, err)
	}

	return GrantRecord{
		Version:     grantRecordSchemaVersion,
		Environment: binding.Environment,
		ResourceURL: binding.ResourceURL,
		Issuer:      binding.Issuer,
		Subject:     binding.Subject,
		GrantID:     bytes.Clone(binding.GrantID),
		Generation:  binding.Generation,
		Provider:    binding.Provider,
		Account:     binding.Account,
		Blob:        bytes.Clone(blob),
		SignerID:    bytes.Clone(signerID),
		Receipt:     bytes.Clone(receiptSig),
		BlobHash:    bytes.Clone(blobDigest[:]),
		BindingHash: bytes.Clone(bindingDigest[:]),
		ExpiresAt:   binding.ExpiresAt,
	}, nil
}

func (a *Adapter) verifyLocalRecordIntegrity(
	rec GrantRecord,
	ownerPriv grantseal.PrivateKey,
) (grantseal.GrantBinding, [grantseal.DigestSize]byte, error) {
	receipt := grantseal.Receipt{
		SignerID:  rec.SignerID,
		Signature: rec.Receipt,
	}

	if err := grantseal.VerifyReceipt(a.trustSet, receipt, rec.Blob); err != nil {
		return grantseal.GrantBinding{}, [grantseal.DigestSize]byte{}, fmt.Errorf("%w: local receipt failed verification: %w", ErrVerificationFailed, err)
	}

	binding, blobDigest, err := grantseal.InspectGrant(rec.Blob)
	if err != nil {
		return grantseal.GrantBinding{}, [grantseal.DigestSize]byte{}, fmt.Errorf("%w: inspect local blob: %w", ErrVerificationFailed, err)
	}

	if err := a.verifyBinding(binding, ownerPriv, rec.GrantID, rec.Generation, rec.Provider, rec.Account); err != nil {
		return grantseal.GrantBinding{}, [grantseal.DigestSize]byte{}, err
	}

	if subtle.ConstantTimeCompare(blobDigest[:], rec.BlobHash) != 1 {
		return grantseal.GrantBinding{}, [grantseal.DigestSize]byte{}, fmt.Errorf("%w: local blob digest mismatch", ErrVerificationFailed)
	}

	return binding, blobDigest, nil
}

func (a *Adapter) verifyBinding(
	binding grantseal.GrantBinding,
	ownerPriv grantseal.PrivateKey,
	expectedGrantID []byte,
	expectedGeneration uint64,
	expectedProvider string,
	expectedAccount string,
) error {
	if binding.Mode != grantseal.ModeClient || len(binding.VaultID) != 0 || binding.Epoch != 0 {
		return fmt.Errorf("%w: unexpected custody mode or vault epoch", ErrVerificationFailed)
	}

	if binding.Environment != a.environment ||
		binding.ResourceURL != a.resourceURL ||
		binding.Issuer != a.expectedIssuer ||
		binding.Subject != a.expectedSubject {
		return fmt.Errorf("%w: grant binding environment/resource/tenant mismatch", ErrVerificationFailed)
	}

	if !bytes.Equal(binding.GrantID, expectedGrantID) {
		return fmt.Errorf("%w: grant_id mismatch", ErrVerificationFailed)
	}

	if binding.Generation != expectedGeneration {
		return fmt.Errorf("%w: generation mismatch (%d != %d)", ErrVerificationFailed, binding.Generation, expectedGeneration)
	}

	if expectedProvider != "" && binding.Provider != expectedProvider {
		return fmt.Errorf("%w: provider mismatch (%q != %q)", ErrVerificationFailed, binding.Provider, expectedProvider)
	}

	if expectedAccount != "" && binding.Account != expectedAccount {
		return fmt.Errorf("%w: account mismatch (%q != %q)", ErrVerificationFailed, binding.Account, expectedAccount)
	}

	ownerDigest := ownerPriv.PublicKeyDigest()
	if subtle.ConstantTimeCompare(ownerDigest[:], binding.OwnerPublicKeyHash[:]) != 1 {
		return fmt.Errorf("%w: full recipient public key digest mismatch", ErrVerificationFailed)
	}

	if int64(binding.ExpiresAt) <= a.nowFn().UTC().Unix() { //nolint:gosec // Validated positive timestamp.
		return fmt.Errorf("%w: grant has expired", ErrVerificationFailed)
	}

	return nil
}

func sealGuestUseFromRecord(
	ownerPriv grantseal.PrivateKey,
	blob []byte,
	guestPub grantseal.PublicKey,
	transcriptBytes []byte,
) ([]byte, error) {
	dek, _, err := grantseal.OpenGrantDEK(ownerPriv, blob)
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap local DEK: %w", ErrVerificationFailed, err)
	}
	defer clear(dek)

	frame, err := grantseal.SealGuestUse(guestPub, dek, transcriptBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: seal guest-use frame: %w", ErrVerificationFailed, err)
	}

	return frame, nil
}

func buildMCPToolCallBody(toolName string, args map[string]any) ([]byte, error) {
	trimmed := strings.TrimSpace(toolName)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: tool name is required", ErrVerificationFailed)
	}

	if args == nil {
		args = map[string]any{}
	}

	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      trimmed,
			"arguments": args,
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal mcp tool call: %w", err)
	}

	return raw, nil
}

func sortedUniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))

	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}

		if _, exists := seen[trimmed]; exists {
			continue
		}

		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}

	sort.Strings(out)

	return out
}

func cloneConstraints(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}

	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}

	return out
}
