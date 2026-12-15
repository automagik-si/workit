package grantclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

var (
	errTestUserDenied      = errors.New("test user clicked deny")
	errTestCustodyDisabled = errors.New("custody disabled 404")
)

type stubCustodyAPI struct {
	signerPriv     ed25519.PrivateKey
	signerID       []byte
	bootID         []byte
	nowFn          func() time.Time
	env            string
	resourceURL    string
	issuer         string
	subject        string
	grantID        []byte
	ownerPub       grantseal.PublicKey
	claimPolls     atomic.Int32
	ackCalls       atomic.Int32
	useCalls       atomic.Int32
	mcpCalls       atomic.Int32
	corruptOffer   bool
	staleOffer     bool
	rotateOnce     bool
	alwaysRotate   bool
	nextGen        uint64
	restartBeforeA bool
	pendingGen2    bool
	deleteErr      error
	lastOfferPriv  grantseal.PrivateKey
	lastOfferT     []byte
}

func (s *stubCustodyAPI) StartClientCustody(_ context.Context, req StartRequest) (StartResponse, error) {
	pub, err := grantseal.ParsePublicKey(req.OwnerPublicKey)
	if err != nil {
		return StartResponse{}, fmt.Errorf("parse public key: %w", err)
	}

	s.ownerPub = pub

	return StartResponse{
		GrantID:      bytes.Clone(s.grantID),
		AuthorizeURL: s.resourceURL + "/connections/google/begin?ticket=stx1.aaa",
		ExpiresAt:    s.nowFn().Add(5 * time.Minute),
		ClaimSecret:  testFixedBytes(0x33, 32),
	}, nil
}

func (s *stubCustodyAPI) ClaimClientCustody(_ context.Context, _ ClaimRequest) (ClaimResponse, bool, error) {
	if s.claimPolls.Add(1) == 1 {
		return ClaimResponse{GrantID: bytes.Clone(s.grantID), ExpiresAt: s.nowFn().Add(5 * time.Minute)}, true, nil
	}

	blob, receipt := s.sealBlob(1, "tok-aaa-1")

	return ClaimResponse{
		GrantID:    bytes.Clone(s.grantID),
		Generation: 1,
		Blob:       blob,
		SignerID:   receipt.SignerID,
		Receipt:    receipt.Signature,
		ExpiresAt:  s.nowFn().Add(5 * time.Minute),
	}, false, nil
}

func (s *stubCustodyAPI) AckClientCustody(_ context.Context, req AckRequest) (AckResponse, error) {
	s.ackCalls.Add(1)

	if s.restartBeforeA && len(req.ClaimSecret) > 0 && req.Generation == 2 {
		s.restartBeforeA = false
		return AckResponse{}, ErrRecoveryOfferRequired
	}

	if len(req.GuestFrame) > 0 {
		dek, err := grantseal.OpenGuestUse(s.lastOfferPriv, req.GuestFrame, s.lastOfferT)
		if err != nil {
			return AckResponse{}, fmt.Errorf("open recovery guest frame: %w", err)
		}

		clear(dek)
	}

	s.pendingGen2 = false

	resp := AckResponse{
		GrantID:    bytes.Clone(req.GrantID),
		Generation: req.Generation,
		State:      "current",
		Revision:   int64(req.Generation) + 1,
		ExpiresAt:  s.nowFn().Add(24 * time.Hour),
	}
	if s.alwaysRotate && len(req.ClaimSecret) > 0 && req.Generation > 1 {
		resp.WorkitGrant = fmt.Sprintf("wg-ack-gen-%d", req.Generation)
		resp.WorkitGrantExpiresAt = s.nowFn().Add(45 * time.Second)
	}

	return resp, nil
}

func (s *stubCustodyAPI) OfferClientCustody(_ context.Context, req OfferRequest) (OfferResponse, error) {
	guestPriv, guestPub, err := grantseal.GenerateKeyPair()
	if err != nil {
		return OfferResponse{}, fmt.Errorf("generate key pair: %w", err)
	}

	binding, blobDigest, err := grantseal.InspectGrant(req.Blob)
	if err != nil {
		return OfferResponse{}, fmt.Errorf("inspect grant: %w", err)
	}

	offerExp := uint64(s.nowFn().Add(30 * time.Second).Unix())
	if s.staleOffer {
		offerExp = uint64(s.nowFn().Add(-10 * time.Second).Unix())
	}

	challenge := testFixedBytes(0x44, grantseal.ChallengeSize)
	transcript := grantseal.GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigest,
		Proposal:       req.Proposal,
		BootID:         s.bootID,
		Challenge:      challenge,
		GuestPublicKey: guestPub,
		OfferExpiry:    offerExp,
	}

	tBytes, err := transcript.MarshalBinary()
	if err != nil {
		return OfferResponse{}, fmt.Errorf("marshal transcript: %w", err)
	}

	sig, err := grantseal.SignOffer(s.signerPriv, s.signerID, tBytes)
	if err != nil {
		return OfferResponse{}, fmt.Errorf("sign offer: %w", err)
	}

	if s.corruptOffer {
		sig.Signature[0] ^= 0xff
	}

	s.lastOfferPriv = guestPriv
	s.lastOfferT = tBytes

	return OfferResponse{
		OfferID:                "offer-aaa-1",
		BootID:                 bytes.Clone(s.bootID),
		Challenge:              challenge,
		GuestPublicKey:         guestPub.Bytes(),
		OfferExpiry:            offerExp,
		SignerID:               sig.SignerID,
		OfferSignature:         sig.Signature,
		ReplacementClaimSecret: testFixedBytes(0x55, 32),
	}, nil
}

func (s *stubCustodyAPI) UseClientCustody(_ context.Context, req UseRequest) (UseResponse, error) {
	s.useCalls.Add(1)

	dek, err := grantseal.OpenGuestUse(s.lastOfferPriv, req.GuestFrame, s.lastOfferT)
	if err != nil {
		return UseResponse{}, fmt.Errorf("open guest use frame: %w", err)
	}

	clear(dek)

	if s.alwaysRotate {
		if s.nextGen < 2 {
			s.nextGen = 2
		}
		gen := s.nextGen
		s.nextGen++
		blobN, receiptN := s.sealBlob(gen, fmt.Sprintf("tok-aaa-%d", gen))

		return UseResponse{
			ReplacementRequired: true,
			GrantID:             bytes.Clone(s.grantID),
			Generation:          gen,
			Blob:                blobN,
			SignerID:            receiptN.SignerID,
			Receipt:             receiptN.Signature,
			ExpiresAt:           s.nowFn().Add(5 * time.Minute),
		}, nil
	}

	if s.rotateOnce {
		s.rotateOnce = false
		s.pendingGen2 = true
		blob2, receipt2 := s.sealBlob(2, "tok-aaa-2")

		return UseResponse{
			ReplacementRequired: true,
			GrantID:             bytes.Clone(s.grantID),
			Generation:          2,
			Blob:                blob2,
			SignerID:            receipt2.SignerID,
			Receipt:             receipt2.Signature,
			ExpiresAt:           s.nowFn().Add(5 * time.Minute),
		}, nil
	}

	return UseResponse{
		ReplacementRequired: false,
		WorkitGrant:         "wg-handle-aaa",
		ExpiresAt:           s.nowFn().Add(30 * time.Second),
	}, nil
}

func (s *stubCustodyAPI) DeleteClientCustodyGrant(_ context.Context, _ []byte) error {
	return s.deleteErr
}

func (s *stubCustodyAPI) ExecuteMCPWithGrant(_ context.Context, _ string, _ []byte, _ string) (MCPExecutionResponse, error) {
	s.mcpCalls.Add(1)

	return MCPExecutionResponse{
		SessionID: "sess-aaa-1",
		Body:      []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"ok\":true}"}]}}`),
	}, nil
}

func (s *stubCustodyAPI) sealBlob(gen uint64, tok string) ([]byte, grantseal.Receipt) {
	binding := grantseal.GrantBinding{
		Environment:        s.env,
		ResourceURL:        s.resourceURL,
		Issuer:             s.issuer,
		Subject:            s.subject,
		Mode:               grantseal.ModeClient,
		GrantID:            bytes.Clone(s.grantID),
		Generation:         gen,
		Provider:           "google",
		Account:            "alice@example.test",
		RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		ConfirmedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		OwnerPublicKeyHash: s.ownerPub.Digest(),
		IssuedAt:           uint64(s.nowFn().Unix()),
		ExpiresAt:          uint64(s.nowFn().Add(90 * 24 * time.Hour).Unix()),
	}

	blob, dek, err := grantseal.SealGrant(s.ownerPub, binding, []byte(tok))
	if err != nil {
		panic(err)
	}

	clear(dek)

	receipt, err := grantseal.SignReceipt(s.signerPriv, s.signerID, blob)
	if err != nil {
		panic(err)
	}

	return blob, receipt
}

func TestAdapterVerificationApprovalRotationAndRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	signerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0x61, ed25519.SeedSize))
	signerPub := signerPriv.Public().(ed25519.PublicKey)
	signerID := []byte("guest-key-1")

	store, err := NewStore(t.TempDir(), newFakeOSSeedStore())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	api := &stubCustodyAPI{
		signerPriv:  signerPriv,
		signerID:    signerID,
		bootID:      testFixedBytes(0x71, grantseal.IDSize),
		nowFn:       func() time.Time { return now },
		env:         "staging",
		resourceURL: "https://workit.example.test",
		issuer:      "https://id.example.test",
		subject:     "alice-adapter",
		grantID:     testFixedBytes(0x81, grantseal.IDSize),
	}

	var approved atomic.Bool
	denyApproval := false

	adapter, err := NewAdapter(AdapterConfig{
		Store:           store,
		API:             api,
		TrustSet:        map[string]ed25519.PublicKey{string(signerID): signerPub},
		Environment:     api.env,
		ResourceURL:     api.resourceURL,
		ExpectedIssuer:  api.issuer,
		ExpectedSubject: api.subject,
		PollInterval:    time.Millisecond,
		Now:             func() time.Time { return now },
		ApproveFunc: func(_ context.Context, _ ApprovalPrompt) error {
			if denyApproval {
				return errTestUserDenied
			}

			approved.Store(true)

			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}

	// 1. Enroll polls claim (202 -> 200), verifies receipt + W, fsyncs, and ACKs.
	enrolled, err := adapter.Enroll(ctx, EnrollRequest{
		Provider: "google",
		Services: []string{"gmail"},
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	if !enrolled.Connected || enrolled.Generation != 1 || enrolled.Account != "alice@example.test" {
		t.Fatalf("unexpected EnrollResult: %+v", enrolled)
	}

	if api.claimPolls.Load() != 2 || api.ackCalls.Load() != 1 {
		t.Fatalf("claimPolls=%d ackCalls=%d, want 2 and 1", api.claimPolls.Load(), api.ackCalls.Load())
	}

	// 2. Corrupted offer signature MUST be rejected BEFORE opening W or calling /use.
	api.corruptOffer = true

	if _, badSigErr := adapter.ExecuteRead(ctx, ReadRequest{
		GrantID:    api.grantID,
		ClientID:   "cli-1",
		ToolName:   "workit_read",
		AllowedOps: []string{"gmail.users.messages.list"},
	}); !errors.Is(badSigErr, ErrVerificationFailed) {
		t.Fatalf("corrupted offer = %v, want ErrVerificationFailed", badSigErr)
	}

	api.corruptOffer = false

	if api.useCalls.Load() != 0 {
		t.Fatalf("useCalls=%d after bad offer sig, want 0", api.useCalls.Load())
	}

	// 3. Stale offer expiry MUST be rejected BEFORE opening W or calling /use.
	api.staleOffer = true

	if _, staleErr := adapter.ExecuteRead(ctx, ReadRequest{
		GrantID:    api.grantID,
		ClientID:   "cli-1",
		ToolName:   "workit_read",
		AllowedOps: []string{"gmail.users.messages.list"},
	}); !errors.Is(staleErr, ErrVerificationFailed) {
		t.Fatalf("stale offer = %v, want ErrVerificationFailed", staleErr)
	}

	api.staleOffer = false

	// 4. Local user denial MUST abort BEFORE calling /use.
	denyApproval = true

	if _, denyErr := adapter.ExecuteRead(ctx, ReadRequest{
		GrantID:    api.grantID,
		ClientID:   "cli-1",
		ToolName:   "workit_read",
		AllowedOps: []string{"gmail.users.messages.list"},
	}); !errors.Is(denyErr, ErrApprovalDenied) {
		t.Fatalf("denied approval = %v, want ErrApprovalDenied", denyErr)
	}

	denyApproval = false

	if api.useCalls.Load() != 0 {
		t.Fatalf("useCalls=%d after approval denial, want 0", api.useCalls.Load())
	}

	// 5. Rotation + simulated server restart before ACK -> automatic recovery offer ACK -> gen 2 read!
	api.rotateOnce = true
	api.restartBeforeA = true

	res, err := adapter.ExecuteRead(ctx, ReadRequest{
		GrantID:    api.grantID,
		ClientID:   "cli-1",
		ToolName:   "workit_read",
		AllowedOps: []string{"gmail.users.messages.list"},
	})
	if err != nil {
		t.Fatalf("ExecuteRead with rotation+recovery: %v", err)
	}

	if !approved.Load() || !res.Rotated || res.Generation != 2 || api.mcpCalls.Load() != 1 {
		t.Fatalf("unexpected ExecuteRead result: %+v mcpCalls=%d", res, api.mcpCalls.Load())
	}

	// Confirm local file is durably at generation 2 with PendingAck == false.
	rec, err := store.LoadRecord(api.resourceURL, api.issuer, api.subject, api.grantID)
	if err != nil {
		t.Fatalf("LoadRecord: %v", err)
	}

	if rec.Generation != 2 || rec.PendingAck {
		t.Fatalf("stored record = gen %d pending=%v, want gen 2 pending=false", rec.Generation, rec.PendingAck)
	}

	// Verify blob digest matches stored BlobHash.
	sum := sha256.Sum256(rec.Blob)
	if !bytes.Equal(sum[:], rec.BlobHash) {
		t.Fatal("stored blob_hash mismatch")
	}

	// 5b. Always-rotating provider completes each read in 1 /use + 1 ACK-released handle + 1 /mcp.
	api.alwaysRotate = true
	api.nextGen = 3
	useBefore := api.useCalls.Load()
	mcpBefore := api.mcpCalls.Load()

	res3, err := adapter.ExecuteRead(ctx, ReadRequest{
		GrantID:    api.grantID,
		ClientID:   "cli-1",
		ToolName:   "workit_read",
		AllowedOps: []string{"gmail.users.messages.list"},
	})
	if err != nil {
		t.Fatalf("ExecuteRead always-rotating gen 3: %v", err)
	}

	if !res3.Rotated || res3.Generation != 3 || api.useCalls.Load()-useBefore != 1 || api.mcpCalls.Load()-mcpBefore != 1 {
		t.Fatalf("always-rotating read 1 = (%+v, uses=%d, mcps=%d), want gen=3 uses=1 mcps=1", res3, api.useCalls.Load()-useBefore, api.mcpCalls.Load()-mcpBefore)
	}

	res4, err := adapter.ExecuteRead(ctx, ReadRequest{
		GrantID:    api.grantID,
		ClientID:   "cli-1",
		ToolName:   "workit_read",
		AllowedOps: []string{"gmail.users.messages.list"},
	})
	if err != nil {
		t.Fatalf("ExecuteRead always-rotating gen 4: %v", err)
	}

	if !res4.Rotated || res4.Generation != 4 || api.useCalls.Load()-useBefore != 2 || api.mcpCalls.Load()-mcpBefore != 2 {
		t.Fatalf("always-rotating read 2 = (%+v, uses=%d, mcps=%d), want gen=4 uses=2 mcps=2", res4, api.useCalls.Load()-useBefore, api.mcpCalls.Load()-mcpBefore)
	}
	api.alwaysRotate = false

	// 6. DeleteGrant treats confirmed ErrGrantNotFound as remote deletion complete and cleans up locally,
	//    while preserving local state on non-ErrGrantNotFound errors.
	api.deleteErr = errTestCustodyDisabled
	if err := adapter.DeleteGrant(ctx, api.grantID); err == nil {
		t.Fatal("expected DeleteGrant to fail on disabled endpoint error")
	}

	if _, err := store.LoadRecord(api.resourceURL, api.issuer, api.subject, api.grantID); err != nil {
		t.Fatalf("local record should remain intact after non-ErrGrantNotFound delete error: %v", err)
	}

	api.deleteErr = ErrGrantNotFound
	if err := adapter.DeleteGrant(ctx, api.grantID); err != nil {
		t.Fatalf("DeleteGrant(ErrGrantNotFound): %v", err)
	}

	if _, err := store.LoadRecord(api.resourceURL, api.issuer, api.subject, api.grantID); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("LoadRecord after DeleteGrant = %v, want ErrRecordNotFound", err)
	}
}
