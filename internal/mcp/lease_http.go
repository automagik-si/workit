package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/googleapi"
	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	errCodeLeaseProposalInvalid  = "invalid_lease_proposal"
	errCodeLeaseConflict         = "lease_conflict"
	errCodeLeaseProposalNotFound = "lease_proposal_not_found"
	errCodeLeaseOfferNotFound    = "lease_offer_not_found"
	errCodeLeaseNotFound         = "lease_not_found"
	errCodeLeaseFamilyInactive   = "family_inactive"
	errCodeLeaseLifetimeExpired  = "lease_lifetime_expired"
	errCodeLeaseAuditUnavailable = "audit_unavailable"
	errCodeLeaseBrokerRequired   = "broker_token_required"
	errCodeLeasePolicyDenied     = "lease_policy_denied"
	errCodeLeaseUnlockRequired   = "unlock_required"
	errCodeLeaseWritesDisabled   = "lease_writes_disabled"
	errCodeLeaseReadOnly         = "server_read_only"
	maxLeaseWriteProposalBodyCap = leaseMaxWriteBodyBytes + 32*1024
)

type leaseWriteRequestInput struct {
	Op   string         `json:"op"`
	Args map[string]any `json:"args,omitempty"`
	Body map[string]any `json:"body"`
}

type leaseWritePreviewHTTP struct {
	Op             string            `json:"op"`
	HTTPMethod     string            `json:"http_method"`
	URLTemplate    string            `json:"url_template"`
	Target         string            `json:"target"`
	Params         map[string]string `json:"params"`
	RequiredScopes []string          `json:"required_scopes"`
	BodyBytes      int               `json:"body_bytes"`
	TargetSHA256   string            `json:"target_sha256"`
	BodySHA256     string            `json:"body_sha256"`
	PreviewSHA256  string            `json:"preview_sha256"`
	CanonicalBody  string            `json:"canonical_body"`
}

type leaseProposalCreateHTTPRequest struct {
	Provider            Provider                `json:"provider"`
	Account             string                  `json:"account"`
	AllowedOps          []string                `json:"allowed_ops"`
	ResourceConstraints map[string]string       `json:"resource_constraints,omitempty"`
	DurationS           optionalInt64           `json:"duration_s,omitempty"`
	MaxCalls            optionalInt64           `json:"max_calls,omitempty"`
	WriteRequest        *leaseWriteRequestInput `json:"write_request,omitempty"`
}

type leaseProposalCreateHTTPResponse struct {
	PairingRef          string                 `json:"pairing_ref"`
	ProposalDigest      string                 `json:"proposal_digest"`
	UnlockURL           string                 `json:"unlock_url"`
	ExpiresAt           time.Time              `json:"expires_at"`
	ClientID            string                 `json:"client_id"`
	Provider            Provider               `json:"provider"`
	Account             string                 `json:"account"`
	AllowedOps          []string               `json:"allowed_ops"`
	ResourceConstraints map[string]string      `json:"resource_constraints"`
	RequestedDurationS  int64                  `json:"requested_duration_s"`
	MaxCalls            int64                  `json:"max_calls"`
	DisclosureSummary   string                 `json:"disclosure_summary"`
	WritePreview        *leaseWritePreviewHTTP `json:"write_preview,omitempty"`
}

type leaseProposalLookupHTTPRequest struct {
	PairingRef string `json:"pairing_ref"`
}

type leaseProposalLookupHTTPResponse struct {
	PairingRef          string                         `json:"pairing_ref"`
	ProposalDigest      string                         `json:"proposal_digest"`
	ClientID            string                         `json:"client_id"`
	SID                 string                         `json:"sid"`
	Provider            Provider                       `json:"provider"`
	Account             string                         `json:"account"`
	AllowedOps          []string                       `json:"allowed_ops"`
	ResourceConstraints map[string]string              `json:"resource_constraints"`
	RequestedDurationS  int64                          `json:"requested_duration_s"`
	MaxCalls            int64                          `json:"max_calls"`
	DataCategories      []string                       `json:"data_categories"`
	DisclosureSummary   string                         `json:"disclosure_summary"`
	ExpiresAt           time.Time                      `json:"expires_at"`
	MaxExpiresAt        time.Time                      `json:"max_expires_at"`
	Grant               *vaultManifestGrantSummaryHTTP `json:"grant,omitempty"`
	WritePreview        *leaseWritePreviewHTTP         `json:"write_preview,omitempty"`
}

type leaseProposalOfferHTTPRequest struct {
	PermitID         string `json:"permit_id"`
	PairingRef       string `json:"pairing_ref"`
	GrantID          string `json:"grant_id"`
	ExpectedEpoch    int64  `json:"expected_epoch"`
	ExpectedRevision int64  `json:"expected_revision"`
}

type leaseOfferHTTPResponse struct {
	OfferID        string              `json:"offer_id"`
	GrantID        string              `json:"grant_id"`
	Generation     int64               `json:"generation"`
	BootID         string              `json:"boot_id"`
	Challenge      string              `json:"challenge"`
	GuestPublicKey string              `json:"guest_public_key"`
	OfferExpiry    uint64              `json:"offer_expiry"`
	SignerID       string              `json:"signer_id"`
	OfferSignature string              `json:"offer_signature"`
	Proposal       custodyProposalHTTP `json:"proposal"`
}

type leaseApproveHTTPRequest struct {
	PermitID         string `json:"permit_id"`
	PairingRef       string `json:"pairing_ref"`
	ExpectedEpoch    int64  `json:"expected_epoch"`
	ExpectedRevision int64  `json:"expected_revision"`
	OfferID          string `json:"offer_id"`
	GuestFrame       string `json:"guest_frame"`
}

type leaseListHTTPResponse struct {
	Leases []leaseSummary `json:"leases"`
}

func (s *Server) registerLeaseRoutes() {
	if !s.cfg.EnableDelegatedLeases || s.leases == nil {
		return
	}

	s.mux.HandleFunc("/leases/v1/proposals", vaultSecureHeaders(s.handleLeaseProposalCreate))
	s.mux.HandleFunc("/leases/v1/proposals/lookup", vaultSecureHeaders(s.handleLeaseProposalLookup))
	s.mux.HandleFunc("/leases/v1/proposals/offer", vaultSecureHeaders(s.handleLeaseProposalOffer))
	s.mux.HandleFunc("/leases/v1/approve", vaultSecureHeaders(s.handleLeaseApprove))
	s.mux.HandleFunc("/leases/v1", vaultSecureHeaders(s.handleLeaseRoot))
	s.mux.HandleFunc("/leases/v1/", vaultSecureHeaders(s.handleLeaseSubpath))
}

func (s *Server) handleLeaseProposalCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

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

	if !claims.IsBrokerIssued() || !isCanonicalBrokerSessionID(claims.SessionID) || strings.TrimSpace(claims.ClientID) == "" {
		writeOAuthError(w, http.StatusForbidden, errCodeLeaseBrokerRequired, "broker-issued MCP token with active session family required")
		return
	}

	maxBodyBytes := int64(grantseal.MaxHTTPJSONBodyBytes)
	if s.leases != nil && s.leases.writesEnabled() {
		maxBodyBytes = maxLeaseWriteProposalBodyCap
	}

	req, err := readStrictLeaseProposalJSON(w, r, maxBodyBytes)
	if err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	prop, pairingRef, err := s.leases.CreateProposal(r.Context(), claims, leaseProposalInput{
		Provider:            req.Provider,
		Account:             req.Account,
		AllowedOps:          req.AllowedOps,
		ResourceConstraints: req.ResourceConstraints,
		DurationSec:         req.DurationS,
		MaxCalls:            req.MaxCalls,
		WriteRequest:        req.WriteRequest,
	})
	if err != nil {
		writeLeaseHTTPError(w, err)
		return
	}

	writeJSONResponse(w, http.StatusCreated, leaseProposalCreateHTTPResponse{
		PairingRef:          pairingRef,
		ProposalDigest:      encodeCanonicalBase64URL(prop.proposalDigest[:]),
		UnlockURL:           s.cfg.BaseURL + vaultUnlockReturnPath,
		ExpiresAt:           prop.expiresAt,
		ClientID:            prop.clientID,
		Provider:            prop.provider,
		Account:             prop.account,
		AllowedOps:          cloneStringSlice(prop.allowedOps),
		ResourceConstraints: cloneStringMap(prop.resourceConstraints),
		RequestedDurationS:  int64(prop.requestedDuration / time.Second),
		MaxCalls:            prop.maxCalls,
		DisclosureSummary:   prop.disclosureSummary,
		WritePreview:        prop.writePreviewHTTP(),
	})
}

func (s *Server) handleLeaseProposalLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if s.vaultAuth == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultSignerUnavail, "browser vault authentication is required")
		return
	}

	sess, ok := s.vaultAuth.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	if !sess.hasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")
		return
	}

	var req leaseProposalLookupHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	refBytes, err := decodeCanonicalBase64URL(req.PairingRef, leasePairingRefBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "pairing_ref must be canonical 32-byte base64url")
		return
	}
	defer clear(refBytes)

	lookupRes, err := s.leases.LookupProposal(r.Context(), sess, refBytes)
	if err != nil {
		writeLeaseHTTPError(w, err)
		return
	}

	prop := lookupRes.proposal

	writeJSONResponse(w, http.StatusOK, leaseProposalLookupHTTPResponse{
		PairingRef:          req.PairingRef,
		ProposalDigest:      encodeCanonicalBase64URL(prop.proposalDigest[:]),
		ClientID:            prop.clientID,
		SID:                 prop.sid,
		Provider:            prop.provider,
		Account:             prop.account,
		AllowedOps:          cloneStringSlice(prop.allowedOps),
		ResourceConstraints: cloneStringMap(prop.resourceConstraints),
		RequestedDurationS:  int64(prop.requestedDuration / time.Second),
		MaxCalls:            prop.maxCalls,
		DataCategories:      cloneStringSlice(prop.dataCategories),
		DisclosureSummary:   prop.disclosureSummary,
		ExpiresAt:           prop.expiresAt,
		MaxExpiresAt:        lookupRes.maxExpiresAt,
		Grant:               lookupRes.grant,
		WritePreview:        prop.writePreviewHTTP(),
	})
}

func (s *Server) handleLeaseProposalOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if s.vaultAuth == nil || s.custody == nil || s.vaultGrants == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultSignerUnavail, "browser vault and guest signer identity are required")
		return
	}

	sess, ok := s.vaultAuth.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	if !sess.hasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")
		return
	}

	var req leaseProposalOfferHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	refBytes, err := decodeCanonicalBase64URL(req.PairingRef, leasePairingRefBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "pairing_ref must be canonical 32-byte base64url")
		return
	}
	defer clear(refBytes)

	grantID, err := decodeCanonicalBase64URL(req.GrantID, grantIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant_id must be canonical 16-byte base64url")
		return
	}

	if req.ExpectedEpoch <= 0 || req.ExpectedRevision <= 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "expected_epoch and expected_revision must be positive")
		return
	}

	// Look up the immutable proposal digest first so the one-use lease_approve permit is cryptographically bound to it.
	lookupRes, lookupErr := s.leases.LookupProposal(r.Context(), sess, refBytes)
	if lookupErr != nil {
		writeLeaseHTTPError(w, lookupErr)
		return
	}

	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		leaseActionApprove,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		lookupRes.proposal.proposalDigest[:],
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	out, err := s.leases.CreateProposalOffer(r.Context(), sess, refBytes, grantID, req.ExpectedEpoch, req.ExpectedRevision)
	if err != nil {
		writeLeaseHTTPError(w, err)
		return
	}

	writeJSONResponse(w, http.StatusOK, out)
}

func (s *Server) handleLeaseApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	if s.vaultAuth == nil || s.custody == nil || s.vaultGrants == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultSignerUnavail, "browser vault and guest signer identity are required")
		return
	}

	sess, ok := s.vaultAuth.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	if !sess.hasScope(scopeWrite) {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")
		return
	}

	var req leaseApproveHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	refBytes, err := decodeCanonicalBase64URL(req.PairingRef, leasePairingRefBytes)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "pairing_ref must be canonical 32-byte base64url")
		return
	}
	defer clear(refBytes)

	if req.ExpectedEpoch <= 0 || req.ExpectedRevision <= 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "expected_epoch and expected_revision must be positive")
		return
	}

	if _, offErr := decodeCanonicalBase64URL(req.OfferID, offerIDBytes); offErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "offer_id must be canonical 32-byte base64url")
		return
	}

	guestFrame, err := decodeCanonicalBase64URL(req.GuestFrame, grantseal.Frame32Size)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "guest_frame must be canonical 1191-byte base64url")
		return
	}

	lookupRes, lookupErr := s.leases.LookupProposal(r.Context(), sess, refBytes)
	if lookupErr != nil {
		writeLeaseHTTPError(w, lookupErr)
		return
	}

	// Verify the one-use lease_approve permit is bound to the exact immutable proposal_digest.
	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		leaseActionApprove,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		lookupRes.proposal.proposalDigest[:],
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	summary, approveErr := s.leases.ApproveLease(r.Context(), sess, refBytes, req.OfferID, req.ExpectedEpoch, guestFrame)
	if approveErr != nil {
		writeLeaseHTTPError(w, approveErr)
		return
	}

	writeJSONResponse(w, http.StatusCreated, summary)
}

func (s *Server) handleLeaseRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "GET required")

		return
	}

	tenant, ok := s.authenticateDirectLeaseOwner(w, r, false)
	if !ok {
		return
	}

	leases := s.leases.ListOwnerLeases(tenant)
	writeJSONResponse(w, http.StatusOK, leaseListHTTPResponse{Leases: leases})
}

func (s *Server) handleLeaseSubpath(w http.ResponseWriter, r *http.Request) {
	rawLeaseID := strings.TrimPrefix(r.URL.EscapedPath(), "/leases/v1/")
	if rawLeaseID == "" || strings.Contains(rawLeaseID, "/") {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "DELETE required")

		return
	}

	tenant, ok := s.authenticateDirectLeaseOwner(w, r, true)
	if !ok {
		return
	}

	if _, decErr := decodeCanonicalBase64URL(rawLeaseID, leaseIDBytes); decErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "lease_id must be canonical 16-byte base64url")
		return
	}

	if !s.leases.RevokeByID(tenant, rawLeaseID, "owner_revoke") {
		writeOAuthError(w, http.StatusNotFound, errCodeLeaseNotFound, "delegated lease not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) authenticateDirectLeaseOwner(
	w http.ResponseWriter,
	r *http.Request,
	requireWrite bool,
) (TenantKey, bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader != "" {
		if !s.validateOrigin(w, r) {
			return TenantKey{}, false
		}

		requiredScope := scopeRead
		if requireWrite {
			requiredScope = scopeWrite
		}

		claims, ok := s.authenticateBearerWithScope(w, r, requiredScope)
		if !ok {
			return TenantKey{}, false
		}

		if claims.IsBrokerIssued() {
			writeOAuthError(
				w,
				http.StatusForbidden,
				errCodeDirectTokenRequired,
				"direct Automagik ID token or browser vault session required to manage delegated leases",
			)

			return TenantKey{}, false
		}

		if requireWrite {
			if !claims.HasScope(scopeWrite) {
				writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")
				return TenantKey{}, false
			}
		} else if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
			writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:read or workit:write scope required")
			return TenantKey{}, false
		}

		return claims.TenantKey().normalized(), true
	}

	if s.vaultAuth != nil {
		if requireWrite {
			sess, ok := s.vaultAuth.authenticateVaultMutation(w, r)
			if !ok {
				return TenantKey{}, false
			}

			if !sess.hasScope(scopeWrite) {
				writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")
				return TenantKey{}, false
			}

			return sess.Tenant.normalized(), true
		}

		sess, ok := s.vaultAuth.authenticateVaultRead(w, r)
		if !ok {
			return TenantKey{}, false
		}

		if !sess.hasScope(scopeRead) && !sess.hasScope(scopeWrite) {
			writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:read or workit:write scope required")
			return TenantKey{}, false
		}

		return sess.Tenant.normalized(), true
	}

	requiredScope := scopeRead
	if requireWrite {
		requiredScope = scopeWrite
	}

	s.writeUnauthorizedWithScope(w, requiredScope)

	return TenantKey{}, false
}

func readStrictLeaseProposalJSON(
	w http.ResponseWriter,
	r *http.Request,
	maxBytes int64,
) (leaseProposalCreateHTTPRequest, error) {
	if r.Body == nil {
		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: empty request body", errCustodyJSONInvalid)
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return leaseProposalCreateHTTPRequest{}, errCustodyJSONBodyTooLarge
		}

		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: unreadable request body", errCustodyJSONInvalid)
	}

	if int64(len(body)) > maxBytes {
		return leaseProposalCreateHTTPRequest{}, errCustodyJSONBodyTooLarge
	}

	if len(bytes.TrimSpace(body)) == 0 {
		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: empty request body", errCustodyJSONInvalid)
	}

	req, decErr := decodeStrictLeaseProposalCreateRequest(body)
	if decErr != nil {
		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: %w", errCustodyJSONInvalid, decErr)
	}

	return req, nil
}

func writeLeaseHTTPError(w http.ResponseWriter, err error) {
	var scopeErr *leaseWriteScopeError
	if errors.As(err, &scopeErr) {
		payload := map[string]string{
			leaseFieldError:            scopeErr.code,
			leaseFieldErrorDescription: scopeErr.msg,
		}
		if scopeErr.hint != "" {
			payload["hint"] = scopeErr.hint
		}

		writeJSONResponse(w, http.StatusForbidden, payload)

		return
	}

	switch {
	case errors.Is(err, errDelegatedLeasesDisabled):
		writeOAuthError(w, http.StatusNotFound, "not_found", "delegated leases are disabled")
	case errors.Is(err, errLeaseReadOnly):
		writeOAuthError(w, http.StatusForbidden, errCodeLeaseReadOnly, err.Error())
	case errors.Is(err, errLeaseWriteDisabled):
		writeOAuthError(w, http.StatusForbidden, errCodeLeaseWritesDisabled, err.Error())
	case errors.Is(err, errInsufficientScope):
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:write scope required")
	case errors.Is(err, errLeaseBrokerRequired):
		writeOAuthError(w, http.StatusForbidden, errCodeLeaseBrokerRequired, err.Error())
	case errors.Is(err, errLeaseProposalInvalid):
		writeOAuthError(w, http.StatusBadRequest, errCodeLeaseProposalInvalid, err.Error())
	case errors.Is(err, errLeaseProposalConflict):
		writeOAuthError(w, http.StatusConflict, errCodeLeaseConflict, err.Error())
	case errors.Is(err, errLeaseProposalNotFound):
		writeOAuthError(w, http.StatusNotFound, errCodeLeaseProposalNotFound, err.Error())
	case errors.Is(err, errLeaseOfferNotFound):
		writeOAuthError(w, http.StatusGone, errCodeLeaseOfferNotFound, err.Error())
	case errors.Is(err, errLeaseFamilyInactive):
		writeOAuthError(w, http.StatusConflict, errCodeLeaseFamilyInactive, err.Error())
	case errors.Is(err, errLeaseLifetimeExpired), errors.Is(err, errGrantExpired):
		writeOAuthError(w, http.StatusConflict, errCodeLeaseLifetimeExpired, err.Error())
	case errors.Is(err, errLeaseNotFound):
		writeOAuthError(w, http.StatusNotFound, errCodeLeaseNotFound, err.Error())
	case errors.Is(err, errLeaseAuditRequired):
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeLeaseAuditUnavailable, "required lease audit persistence failed")
	case errors.Is(err, errLeaseCapacityExceeded):
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
	case errors.Is(err, errLeaseEngineClosed):
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "delegated lease engine unavailable")
	case errors.Is(err, errBrokerSessionUnavailable):
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "session verification temporarily unavailable")
	case errors.Is(err, errGrantNotFound), errors.Is(err, errCustodyGrantDeleted), errors.Is(err, errVaultNotFound):
		writeOAuthError(w, http.StatusNotFound, errCodeGrantNotFound, "matching vault grant not found")
	case errors.Is(err, errVaultCASConflict), errors.Is(err, errGrantCASConflict), errors.Is(err, errGrantVersionConflict):
		writeOAuthError(w, http.StatusConflict, errCodeVaultConflict, err.Error())
	case errors.Is(err, errCustodyOfferInvalid), errors.Is(err, errInvalidVaultRecord):
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
	case errors.Is(err, errGoogleRefreshInvalidScope):
		writeOAuthError(w, http.StatusForbidden, applyErrGrantChanged, "provider refresh returned an invalid scope claim")
	case errors.Is(err, googleapi.ErrRedirectNotAllowed):
		writeOAuthError(w, http.StatusBadGateway, applyErrRedirectBlocked, "provider refresh attempted a disallowed redirect")
	case errors.Is(err, errCustodyProviderExchange):
		writeOAuthError(w, http.StatusBadGateway, "provider_exchange_failed", "provider refresh exchange failed")
	default:
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "delegated lease operation failed")
	}
}
