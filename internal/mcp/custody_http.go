package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	errCodeDirectTokenRequired   = "direct_token_required" //nolint:gosec // OAuth error code, not a credential.
	errCodeInsufficientScope     = "insufficient_scope"
	errCodeCustodyDisabled       = "client_custody_disabled"
	errCodeCustodyClaimGone      = "claim_expired"
	errCodeCustodyGrantDeleted   = "grant_deleted"
	errCodeInvalidClaimSecret    = "invalid_claim_secret"
	errCodeRecoveryOfferRequired = "recovery_offer_required"
	errCodeOfferNotFound         = "offer_not_found"
	errCodeProposalRejected      = "proposal_rejected"
	errCodeGrantConflict         = "grant_conflict"
	errCodeGrantNotFound         = "grant_not_found"
	errCodeGrantExpired          = "grant_expired"
	errCodeProviderExchange      = "provider_exchange_failed"
	errCodePayloadTooLarge       = "payload_too_large"
	errCodeMethodNotAllowed      = "method_not_allowed"
)

var (
	errCustodyJSONBodyTooLarge = errors.New("mcp: custody json body exceeds 128 KiB limit")
	errCustodyJSONInvalid      = errors.New("mcp: invalid custody json payload")
	errCustodyBase64Invalid    = errors.New("mcp: invalid canonical unpadded base64url field")
)

type custodyStartHTTPRequest struct {
	Mode           string   `json:"mode"`
	Provider       string   `json:"provider"`
	Services       []string `json:"services,omitempty"`
	Readonly       *bool    `json:"readonly,omitempty"`
	OwnerPublicKey string   `json:"owner_public_key"`
}

type custodyStartHTTPResponse struct {
	GrantID      string    `json:"grant_id"`
	AuthorizeURL string    `json:"authorize_url"`
	ExpiresAt    time.Time `json:"expires_at"`
	ClaimSecret  string    `json:"claim_secret"`
	Scopes       []string  `json:"scopes,omitempty"`
}

type custodyClaimHTTPRequest struct {
	GrantID     string `json:"grant_id"`
	ClaimSecret string `json:"claim_secret"`
}

type custodyClaimPendingHTTPResponse struct {
	Status    string    `json:"status"`
	GrantID   string    `json:"grant_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type custodyClaimReadyHTTPResponse struct {
	GrantID    string    `json:"grant_id"`
	Generation int64     `json:"generation"`
	Blob       string    `json:"blob"`
	SignerID   string    `json:"signer_id"`
	Receipt    string    `json:"receipt"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type custodyAckHTTPRequest struct {
	GrantID     string `json:"grant_id"`
	Generation  int64  `json:"generation"`
	BlobHash    string `json:"blob_hash"`
	BindingHash string `json:"binding_hash"`
	ClaimSecret string `json:"claim_secret,omitempty"`
	OfferID     string `json:"offer_id,omitempty"`
	GuestFrame  string `json:"guest_frame,omitempty"`
}

type custodyAckHTTPResponse struct {
	GrantID              string     `json:"grant_id"`
	Generation           int64      `json:"generation"`
	State                GrantState `json:"state"`
	Revision             int64      `json:"revision"`
	ExpiresAt            time.Time  `json:"expires_at"`
	WorkitGrant          string     `json:"workit_grant,omitempty"`
	WorkitGrantExpiresAt *time.Time `json:"workit_grant_expires_at,omitempty"`
}

type custodyProposalHTTP struct {
	Action              string            `json:"action"`
	ClientID            string            `json:"client_id"`
	SID                 string            `json:"sid,omitempty"`
	AllowedOps          []string          `json:"allowed_ops"`
	ResourceConstraints map[string]string `json:"resource_constraints,omitempty"`
	MaxCalls            uint64            `json:"max_calls"`
	Deadline            uint64            `json:"deadline"`
	RequestHash         string            `json:"request_hash"`
}

type custodyOfferHTTPRequest struct {
	Blob           string              `json:"blob"`
	SignerID       string              `json:"signer_id"`
	Receipt        string              `json:"receipt"`
	OwnerPublicKey string              `json:"owner_public_key"`
	Proposal       custodyProposalHTTP `json:"proposal"`
}

type custodyOfferHTTPResponse struct {
	OfferID                string `json:"offer_id"`
	BootID                 string `json:"boot_id"`
	Challenge              string `json:"challenge"`
	GuestPublicKey         string `json:"guest_public_key"`
	OfferExpiry            uint64 `json:"offer_expiry"`
	SignerID               string `json:"signer_id"`
	OfferSignature         string `json:"offer_signature"`
	ReplacementClaimSecret string `json:"replacement_claim_secret,omitempty"`
}

type custodyUseHTTPRequest struct {
	OfferID    string `json:"offer_id"`
	GuestFrame string `json:"guest_frame"`
}

type custodyUseHTTPResponse struct {
	ReplacementRequired bool      `json:"replacement_required"`
	WorkitGrant         string    `json:"workit_grant,omitempty"`
	ExpiresAt           time.Time `json:"expires_at"`
	GrantID             string    `json:"grant_id,omitempty"`
	Generation          int64     `json:"generation,omitempty"`
	Blob                string    `json:"blob,omitempty"`
	SignerID            string    `json:"signer_id,omitempty"`
	Receipt             string    `json:"receipt,omitempty"`
}

func (s *Server) registerCustodyRoutes() {
	if !s.cfg.EnableClientCustody || s.custody == nil {
		return
	}

	s.mux.HandleFunc("/custody/v1/start", noStoreUnbuffered(s.handleCustodyStart))
	s.mux.HandleFunc("/custody/v1/claim", noStoreUnbuffered(s.handleCustodyClaim))
	s.mux.HandleFunc("/custody/v1/ack", noStoreUnbuffered(s.handleCustodyAck))
	s.mux.HandleFunc("/custody/v1/offer", noStoreUnbuffered(s.handleCustodyOffer))
	s.mux.HandleFunc("/custody/v1/use", noStoreUnbuffered(s.handleCustodyUse))
	s.mux.HandleFunc("/custody/v1/grants/", noStoreUnbuffered(s.handleCustodyGrantDelete))
}

func (s *Server) authenticateDirectCustodyWrite(w http.ResponseWriter, r *http.Request) (TokenClaims, bool) {
	if !s.validateOrigin(w, r) {
		return TokenClaims{}, false
	}

	claims, ok := s.authenticateBearerWithScope(w, r, scopeWrite)
	if !ok {
		return TokenClaims{}, false
	}

	if claims.IsBrokerIssued() {
		writeOAuthError(w, http.StatusForbidden, errCodeDirectTokenRequired, "direct Automagik ID token required for custody mutation")
		return TokenClaims{}, false
	}

	if !claims.HasScope(scopeWrite) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", scope="%s"`, scopeWrite))
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")

		return TokenClaims{}, false
	}

	return claims, true
}

func (s *Server) handleCustodyStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	claims, ok := s.authenticateDirectCustodyWrite(w, r)
	if !ok {
		return
	}

	var req custodyStartHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	ownerPubBytes, err := decodeCanonicalBase64URL(req.OwnerPublicKey, grantseal.PublicKeySize)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "owner_public_key must be canonical 1216-byte base64url")
		return
	}

	ownerPub, err := grantseal.ParsePublicKey(ownerPubBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid owner_public_key")
		return
	}

	out, err := s.custody.startClientGrant(claims, clientCustodyStartInput{
		Mode:           CustodyMode(strings.TrimSpace(req.Mode)),
		Provider:       Provider(strings.ToLower(strings.TrimSpace(req.Provider))),
		Services:       req.Services,
		Readonly:       req.Readonly,
		OwnerPublicKey: ownerPub,
	})
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}
	defer clear(out.ClaimSecret)

	writeJSONResponse(w, http.StatusOK, custodyStartHTTPResponse{
		GrantID:      encodeCanonicalBase64URL(out.GrantID),
		AuthorizeURL: out.AuthorizeURL,
		ExpiresAt:    out.ExpiresAt,
		ClaimSecret:  encodeCanonicalBase64URL(out.ClaimSecret),
		Scopes:       out.Scopes,
	})
}

func (s *Server) handleCustodyClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	claims, ok := s.authenticateDirectCustodyWrite(w, r)
	if !ok {
		return
	}

	var req custodyClaimHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	grantID, err := decodeCanonicalBase64URL(req.GrantID, grantIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant_id must be canonical 16-byte base64url")
		return
	}

	claimSecret, err := decodeCanonicalBase64URL(req.ClaimSecret, claimSecretBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "claim_secret must be canonical 32-byte base64url")
		return
	}
	defer clear(claimSecret)

	out, err := s.custody.claimClientGrant(r.Context(), claims, grantID, claimSecret)
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}

	if out.Pending {
		writeJSONResponse(w, http.StatusAccepted, custodyClaimPendingHTTPResponse{
			Status:    "pending",
			GrantID:   encodeCanonicalBase64URL(out.GrantID),
			ExpiresAt: out.ExpiresAt,
		})

		return
	}

	writeJSONResponse(w, http.StatusOK, custodyClaimReadyHTTPResponse{
		GrantID:    encodeCanonicalBase64URL(out.GrantID),
		Generation: out.Generation,
		Blob:       encodeCanonicalBase64URL(out.Blob),
		SignerID:   encodeCanonicalBase64URL(out.Receipt.SignerID),
		Receipt:    encodeCanonicalBase64URL(out.Receipt.Signature),
		ExpiresAt:  out.ExpiresAt,
	})
}

func (s *Server) handleCustodyAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	claims, ok := s.authenticateDirectCustodyWrite(w, r)
	if !ok {
		return
	}

	var req custodyAckHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	grantID, err := decodeCanonicalBase64URL(req.GrantID, grantIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant_id must be canonical 16-byte base64url")
		return
	}

	blobHash, err := decodeCanonicalBase64URL(req.BlobHash, grantHashLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "blob_hash must be canonical 32-byte base64url")
		return
	}

	bindingHash, err := decodeCanonicalBase64URL(req.BindingHash, grantHashLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "binding_hash must be canonical 32-byte base64url")
		return
	}

	var claimSecret []byte
	if req.ClaimSecret != "" {
		claimSecret, err = decodeCanonicalBase64URL(req.ClaimSecret, claimSecretBytes)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "claim_secret must be canonical 32-byte base64url")
			return
		}
		defer clear(claimSecret)
	}

	var guestFrame []byte
	if req.GuestFrame != "" {
		guestFrame, err = decodeCanonicalBase64URL(req.GuestFrame, grantseal.Frame32Size)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "guest_frame must be canonical 1191-byte base64url")
			return
		}
	}

	out, err := s.custody.ackClientGrant(r.Context(), claims, clientCustodyAckInput{
		GrantID:     grantID,
		Generation:  req.Generation,
		BlobHash:    blobHash,
		BindingHash: bindingHash,
		ClaimSecret: claimSecret,
		OfferID:     req.OfferID,
		GuestFrame:  guestFrame,
	})
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}

	resp := custodyAckHTTPResponse{
		GrantID:    encodeCanonicalBase64URL(out.GrantID),
		Generation: out.Generation,
		State:      out.State,
		Revision:   out.Revision,
		ExpiresAt:  out.ExpiresAt,
	}
	if out.WorkitGrant != "" {
		resp.WorkitGrant = out.WorkitGrant
		if !out.WorkitGrantExpiresAt.IsZero() {
			exp := out.WorkitGrantExpiresAt.UTC()
			resp.WorkitGrantExpiresAt = &exp
		}
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (s *Server) handleCustodyOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	if !s.validateOrigin(w, r) {
		return
	}

	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:read or workit:write scope required")
		return
	}

	var req custodyOfferHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	blob, err := decodeCanonicalBase64URLRange(req.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "blob must be canonical base64url within 48 KiB")
		return
	}

	signerID, err := decodeCanonicalBase64URLRange(req.SignerID, 1, grantseal.MaxSignerIDBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "signer_id must be canonical base64url")
		return
	}

	receiptSig, err := decodeCanonicalBase64URL(req.Receipt, grantseal.SignatureSize)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "receipt must be canonical 64-byte base64url")
		return
	}

	ownerPubBytes, err := decodeCanonicalBase64URL(req.OwnerPublicKey, grantseal.PublicKeySize)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "owner_public_key must be canonical 1216-byte base64url")
		return
	}

	ownerPub, err := grantseal.ParsePublicKey(ownerPubBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid owner_public_key")
		return
	}

	reqHashBytes, err := decodeCanonicalBase64URL(req.Proposal.RequestHash, grantseal.DigestSize)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "proposal.request_hash must be canonical 32-byte base64url")
		return
	}

	var reqHash [grantseal.DigestSize]byte
	copy(reqHash[:], reqHashBytes)

	out, err := s.custody.createOffer(r.Context(), claims, clientCustodyOfferInput{
		Blob: blob,
		Receipt: grantseal.Receipt{
			SignerID:  signerID,
			Signature: receiptSig,
		},
		OwnerPublicKey: ownerPub,
		Proposal: grantseal.OperationProposal{
			Action:              req.Proposal.Action,
			ClientID:            req.Proposal.ClientID,
			SID:                 req.Proposal.SID,
			AllowedOps:          req.Proposal.AllowedOps,
			ResourceConstraints: req.Proposal.ResourceConstraints,
			MaxCalls:            req.Proposal.MaxCalls,
			Deadline:            req.Proposal.Deadline,
			RequestHash:         reqHash,
		},
	})
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}
	defer clear(out.ReplacementClaimSecret)

	resp := custodyOfferHTTPResponse{
		OfferID:        out.OfferID,
		BootID:         encodeCanonicalBase64URL(out.BootID),
		Challenge:      encodeCanonicalBase64URL(out.Challenge),
		GuestPublicKey: encodeCanonicalBase64URL(out.GuestPublicKey.Bytes()),
		OfferExpiry:    out.OfferExpiry,
		SignerID:       encodeCanonicalBase64URL(out.OfferSignature.SignerID),
		OfferSignature: encodeCanonicalBase64URL(out.OfferSignature.Signature),
	}
	if len(out.ReplacementClaimSecret) > 0 {
		resp.ReplacementClaimSecret = encodeCanonicalBase64URL(out.ReplacementClaimSecret)
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (s *Server) handleCustodyUse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	if !s.validateOrigin(w, r) {
		return
	}

	claims, ok := s.authenticateBearer(w, r)
	if !ok {
		return
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:read or workit:write scope required")
		return
	}

	var req custodyUseHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.OfferID, offerIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "offer_id must be canonical 32-byte base64url")
		return
	}

	guestFrame, err := decodeCanonicalBase64URL(req.GuestFrame, grantseal.Frame32Size)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "guest_frame must be canonical 1191-byte base64url")
		return
	}

	out, err := s.custody.useOffer(r.Context(), claims, req.OfferID, guestFrame)
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}

	if out.ReplacementRequired {
		writeJSONResponse(w, http.StatusOK, custodyUseHTTPResponse{
			ReplacementRequired: true,
			ExpiresAt:           out.ExpiresAt,
			GrantID:             encodeCanonicalBase64URL(out.GrantID),
			Generation:          out.Generation,
			Blob:                encodeCanonicalBase64URL(out.Blob),
			SignerID:            encodeCanonicalBase64URL(out.Receipt.SignerID),
			Receipt:             encodeCanonicalBase64URL(out.Receipt.Signature),
		})

		return
	}

	writeJSONResponse(w, http.StatusOK, custodyUseHTTPResponse{
		ReplacementRequired: false,
		WorkitGrant:         out.WorkitGrant,
		ExpiresAt:           out.ExpiresAt,
	})
}

func (s *Server) handleCustodyGrantDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "DELETE required")

		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unexpected query parameters")
		return
	}

	claims, ok := s.authenticateDirectCustodyWrite(w, r)
	if !ok {
		return
	}

	rawID := strings.TrimPrefix(r.URL.EscapedPath(), "/custody/v1/grants/")
	if rawID == "" || strings.Contains(rawID, "/") {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant id path segment required")
		return
	}

	grantID, err := decodeCanonicalBase64URL(rawID, grantIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant id must be canonical 16-byte base64url")
		return
	}

	deleted, err := s.custody.deleteClientGrant(r.Context(), claims, grantID)
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}

	if !deleted {
		writeOAuthError(w, http.StatusNotFound, errCodeGrantNotFound, "grant not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func writeCustodyDecodeError(w http.ResponseWriter, err error) {
	if errors.Is(err, errCustodyJSONBodyTooLarge) {
		writeOAuthError(w, http.StatusRequestEntityTooLarge, errCodePayloadTooLarge, "request body exceeds 128 KiB limit")
		return
	}

	writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
}

func writeCustodyEngineError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errClientCustodyDisabled):
		writeOAuthError(w, http.StatusNotFound, errCodeCustodyDisabled, err.Error())
	case errors.Is(err, errDirectTokenRequired):
		writeOAuthError(w, http.StatusForbidden, errCodeDirectTokenRequired, err.Error())
	case errors.Is(err, errInsufficientScope):
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, err.Error())
	case errors.Is(err, errInvalidClaimSecret):
		writeOAuthError(w, http.StatusForbidden, errCodeInvalidClaimSecret, "invalid claim secret")
	case errors.Is(err, errCustodyClaimGone):
		writeOAuthError(w, http.StatusGone, errCodeCustodyClaimGone, "sealed grant claim expired or unavailable")
	case errors.Is(err, errCustodyGrantDeleted):
		writeOAuthError(w, http.StatusGone, errCodeCustodyGrantDeleted, "sealed grant no longer exists")
	case errors.Is(err, errRecoveryOfferRequired):
		writeOAuthError(w, http.StatusConflict, errCodeRecoveryOfferRequired, err.Error())
	case errors.Is(err, errGrantExpired), errors.Is(err, errGrantPendingExpired):
		writeOAuthError(w, http.StatusGone, errCodeGrantExpired, err.Error())
	case errors.Is(err, errGrantVersionConflict), errors.Is(err, errGrantCASConflict), errors.Is(err, errCustodyModeConflict):
		writeOAuthError(w, http.StatusConflict, errCodeGrantConflict, err.Error())
	case errors.Is(err, errCustodyOfferNotFound):
		writeOAuthError(w, http.StatusGone, errCodeOfferNotFound, err.Error())
	case errors.Is(err, errCustodyProposalRejected):
		writeOAuthError(w, http.StatusForbidden, errCodeProposalRejected, err.Error())
	case errors.Is(err, errCustodyOutboxFull), errors.Is(err, errCustodyEngineClosed):
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
	case errors.Is(err, errProviderNotConfigured):
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeInvalidRequest, err.Error())
	case errors.Is(err, errCustodyProviderExchange):
		writeOAuthError(w, http.StatusBadGateway, errCodeProviderExchange, "provider refresh exchange failed; reconnect required")
	default:
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
	}
}

func readStrictCustodyJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return fmt.Errorf("%w: empty request body", errCustodyJSONInvalid)
	}

	r.Body = http.MaxBytesReader(w, r.Body, grantseal.MaxHTTPJSONBodyBytes)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errCustodyJSONBodyTooLarge
		}

		return fmt.Errorf("%w: unreadable request body", errCustodyJSONInvalid)
	}

	if len(body) > grantseal.MaxHTTPJSONBodyBytes {
		return errCustodyJSONBodyTooLarge
	}

	if len(bytes.TrimSpace(body)) == 0 {
		return fmt.Errorf("%w: empty request body", errCustodyJSONInvalid)
	}

	if err := validateNoDuplicateJSONKeys(body); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", errCustodyJSONInvalid, err)
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after JSON object", errCustodyJSONInvalid)
	}

	return nil
}

func validateNoDuplicateJSONKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))

	if err := walkJSONValueNoDuplicates(dec, 0); err != nil {
		return err
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing JSON tokens", errCustodyJSONInvalid)
	}

	return nil
}

const maxCustodyJSONDepth = 16

func walkJSONValueNoDuplicates(dec *json.Decoder, depth int) error {
	if depth > maxCustodyJSONDepth {
		return fmt.Errorf("%w: nesting depth exceeds limit", errCustodyJSONInvalid)
	}

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", errCustodyJSONInvalid, err)
	}

	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}

	switch delim {
	case '{':
		seen := make(map[string]struct{})

		for dec.More() {
			keyTok, keyErr := dec.Token()
			if keyErr != nil {
				return fmt.Errorf("%w: %w", errCustodyJSONInvalid, keyErr)
			}

			key, isStr := keyTok.(string)
			if !isStr {
				return fmt.Errorf("%w: non-string object key", errCustodyJSONInvalid)
			}

			if _, dup := seen[key]; dup {
				return fmt.Errorf("%w: duplicate key %q", errCustodyJSONInvalid, key)
			}

			seen[key] = struct{}{}

			if valErr := walkJSONValueNoDuplicates(dec, depth+1); valErr != nil {
				return valErr
			}
		}

		endTok, endErr := dec.Token()
		if endErr != nil {
			return fmt.Errorf("%w: %w", errCustodyJSONInvalid, endErr)
		}

		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return fmt.Errorf("%w: unterminated JSON object", errCustodyJSONInvalid)
		}

		return nil

	case '[':
		for dec.More() {
			if elemErr := walkJSONValueNoDuplicates(dec, depth+1); elemErr != nil {
				return elemErr
			}
		}

		endTok, endErr := dec.Token()
		if endErr != nil {
			return fmt.Errorf("%w: %w", errCustodyJSONInvalid, endErr)
		}

		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return fmt.Errorf("%w: unterminated JSON array", errCustodyJSONInvalid)
		}

		return nil

	default:
		return fmt.Errorf("%w: unexpected JSON delimiter", errCustodyJSONInvalid)
	}
}

func encodeCanonicalBase64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCanonicalBase64URL(raw string, expectedLen int) ([]byte, error) {
	return decodeCanonicalBase64URLRange(raw, expectedLen, expectedLen)
}

func decodeCanonicalBase64URLRange(raw string, minLen, maxLen int) ([]byte, error) {
	if raw == "" {
		if minLen == 0 {
			return nil, nil
		}

		return nil, fmt.Errorf("%w: empty field", errCustodyBase64Invalid)
	}

	if strings.ContainsAny(raw, "= \t\r\n+/") {
		return nil, fmt.Errorf("%w: non-canonical base64url characters", errCustodyBase64Invalid)
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCustodyBase64Invalid, err)
	}

	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, fmt.Errorf("%w: non-canonical encoding", errCustodyBase64Invalid)
	}

	if len(decoded) < minLen || len(decoded) > maxLen {
		return nil, fmt.Errorf("%w: decoded length %d out of range [%d,%d]", errCustodyBase64Invalid, len(decoded), minLen, maxLen)
	}

	return decoded, nil
}
