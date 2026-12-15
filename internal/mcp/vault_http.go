package mcp

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	vaultActionCreate     = "vault_create"
	vaultActionAddSlot    = "vault_add_slot"
	vaultActionRemoveSlot = "vault_remove_slot"
	vaultActionRecover    = "vault_recover"
	vaultActionReset      = "vault_reset"
	vaultActionConnect    = "vault_connect"
	vaultActionUnlock     = "vault_unlock"
	vaultActionExecute    = "vault_execute"

	errCodeVaultNotFound      = "vault_not_found"
	errCodeVaultAlreadyExists = "vault_already_exists"
	errCodeVaultConflict      = "vault_conflict"
	errCodeVaultSlotExists    = "slot_already_exists"
	errCodeVaultSlotNotFound  = "slot_not_found"
	errCodeVaultLastSlot      = "last_slot"
	errCodeVaultPermitInvalid = "permit_invalid"
	errCodeVaultSignerUnavail = "guest_signer_unavailable"
)

type vaultSlotHTTP struct {
	Kind       string `json:"kind"`
	SlotID     string `json:"slot_id"`
	Epoch      int64  `json:"epoch,omitempty"`
	PRFInput   string `json:"prf_input,omitempty"`
	Salt       string `json:"salt"`
	WrappedVMK string `json:"wrapped_vmk"`
}

type vaultCreateSlotInput struct {
	SlotID     string `json:"slot_id"`
	PRFInput   string `json:"prf_input,omitempty"`
	Salt       string `json:"salt"`
	WrappedVMK string `json:"wrapped_vmk"`
}

type vaultManifestVaultHTTP struct {
	VaultID     string          `json:"vault_id"`
	Epoch       int64           `json:"epoch"`
	Revision    int64           `json:"revision"`
	RecipientPK string          `json:"recipient_pk"`
	SeedSalt    string          `json:"seed_salt"`
	WrappedSeed string          `json:"wrapped_seed"`
	Slots       []vaultSlotHTTP `json:"slots"`
}

type vaultManifestCredentialHTTP struct {
	CredentialID string   `json:"credential_id"`
	Active       bool     `json:"active"`
	DeviceType   string   `json:"device_type,omitempty"`
	BackedUp     bool     `json:"backed_up"`
	Transports   []string `json:"transports,omitempty"`
	PRFEnabled   *bool    `json:"prf_enabled"`
}

type vaultManifestGrantHTTP struct {
	GrantID         string     `json:"grant_id"`
	Provider        Provider   `json:"provider"`
	Account         string     `json:"account"`
	Generation      int64      `json:"generation"`
	State           GrantState `json:"state"`
	Revision        int64      `json:"revision"`
	Epoch           int64      `json:"epoch"`
	ExpiresAt       time.Time  `json:"expires_at"`
	PendingUntil    *time.Time `json:"pending_until,omitempty"`
	RequestedScopes []string   `json:"requested_scopes,omitempty"`
	ConfirmedScopes []string   `json:"confirmed_scopes,omitempty"`
	Blob            string     `json:"blob"`
	BlobHash        string     `json:"blob_hash"`
	BindingHash     string     `json:"binding_hash"`
	SignerID        string     `json:"signer_id"`
	Receipt         string     `json:"receipt"`
}

type vaultManifestSignerHTTP struct {
	SignerID  string `json:"signer_id"`
	PublicKey string `json:"public_key"`
}

type vaultManifestHTTPResponse struct {
	Environment  string                        `json:"environment"`
	ResourceURL  string                        `json:"resource_url"`
	Issuer       string                        `json:"issuer"`
	Subject      string                        `json:"subject"`
	RPID         string                        `json:"rp_id"`
	HasVault     bool                          `json:"has_vault"`
	Vault        *vaultManifestVaultHTTP       `json:"vault,omitempty"`
	Credentials  []vaultManifestCredentialHTTP `json:"credentials"`
	Grants       []vaultManifestGrantHTTP      `json:"grants"`
	GuestSigners []vaultManifestSignerHTTP     `json:"guest_signers"`
}

type vaultCreateHTTPRequest struct {
	PermitID     string               `json:"permit_id"`
	VaultID      string               `json:"vault_id"`
	RecipientPK  string               `json:"recipient_pk"`
	SeedSalt     string               `json:"seed_salt"`
	WrappedSeed  string               `json:"wrapped_seed"`
	PasskeySlot  vaultCreateSlotInput `json:"passkey_slot"`
	RecoverySlot vaultCreateSlotInput `json:"recovery_slot"`
}

type vaultStateHTTPResponse struct {
	VaultID     string `json:"vault_id"`
	Epoch       int64  `json:"epoch"`
	Revision    int64  `json:"revision"`
	RecipientPK string `json:"recipient_pk,omitempty"`
	SlotID      string `json:"slot_id,omitempty"`
}

type vaultSlotAddHTTPRequest struct {
	PermitID         string        `json:"permit_id"`
	VaultID          string        `json:"vault_id"`
	ExpectedEpoch    int64         `json:"expected_epoch"`
	ExpectedRevision int64         `json:"expected_revision"`
	Slot             vaultSlotHTTP `json:"slot"`
}

type vaultSlotDeleteHTTPRequest struct {
	PermitID         string `json:"permit_id"`
	VaultID          string `json:"vault_id"`
	ExpectedEpoch    int64  `json:"expected_epoch"`
	ExpectedRevision int64  `json:"expected_revision"`
	Kind             string `json:"kind,omitempty"`
}

type vaultResetHTTPRequest struct {
	PermitID           string               `json:"permit_id"`
	Action             string               `json:"action"`
	ConfirmDestructive bool                 `json:"confirm_destructive,omitempty"`
	VaultID            string               `json:"vault_id"`
	ExpectedEpoch      int64                `json:"expected_epoch"`
	ExpectedRevision   int64                `json:"expected_revision"`
	RecipientPK        string               `json:"recipient_pk"`
	SeedSalt           string               `json:"seed_salt"`
	WrappedSeed        string               `json:"wrapped_seed"`
	PasskeySlot        vaultCreateSlotInput `json:"passkey_slot"`
	RecoverySlot       vaultCreateSlotInput `json:"recovery_slot"`
}

func (s *Server) handleVaultManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "GET required")

		return
	}

	sess, ok := s.vaultAuth.authenticateVaultRead(w, r)
	if !ok {
		return
	}

	envLabel := strings.TrimSpace(s.cfg.Environment)
	if envLabel == "" {
		envLabel = defaultCustodyEnvironment
	}

	resp := vaultManifestHTTPResponse{
		Environment:  envLabel,
		ResourceURL:  s.vaultAuth.resourceURL,
		Issuer:       sess.Tenant.Issuer,
		Subject:      sess.Subject,
		RPID:         s.vaultAuth.rpID,
		Credentials:  []vaultManifestCredentialHTTP{},
		Grants:       []vaultManifestGrantHTTP{},
		GuestSigners: s.manifestGuestSigners(),
	}

	if s.vaultAuth.upstreamClientID != "" && s.vaultAuth.upstreamClientKey != "" {
		creds, credErr := s.vaultAuth.lookupActivePasskeys(r.Context(), sess.Subject, s.vaultAuth.rpID)
		switch {
		case credErr == nil:
			for _, c := range creds {
				resp.Credentials = append(resp.Credentials, vaultManifestCredentialHTTP{
					CredentialID: c.CredentialID,
					Active:       c.Active,
					DeviceType:   c.DeviceType,
					BackedUp:     c.BackedUp,
					Transports:   cloneStringSlice(c.Transports),
					PRFEnabled:   cloneBoolPtr(c.PRFEnabled),
				})
			}
		case errors.Is(credErr, errVaultPasskeyNotFound):
			// User has no active passkeys yet; return empty credentials slice.
		default:
			writeVaultVerifyError(w, credErr)
			return
		}
	}

	vaultRec, err := s.vaultAuth.vaultStore.GetVaultByOwner(r.Context(), sess.Tenant)
	if err != nil {
		if !errors.Is(err, errVaultNotFound) {
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to load vault manifest")
			return
		}

		writeJSONResponse(w, http.StatusOK, resp)

		return
	}

	slots, err := s.vaultAuth.vaultStore.GetVaultSlots(r.Context(), sess.Tenant, vaultRec.VaultID)
	if err != nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to load vault slots")
		return
	}

	slotList := make([]vaultSlotHTTP, 0, len(slots))
	for _, sl := range slots {
		item := vaultSlotHTTP{
			Kind:       string(sl.Kind),
			SlotID:     encodeCanonicalBase64URL(sl.SlotID),
			Epoch:      sl.Epoch,
			Salt:       encodeCanonicalBase64URL(sl.Salt),
			WrappedVMK: encodeCanonicalBase64URL(sl.WrappedVMK),
		}
		if len(sl.PRFInput) > 0 {
			item.PRFInput = encodeCanonicalBase64URL(sl.PRFInput)
		}

		slotList = append(slotList, item)
	}

	resp.HasVault = true
	resp.Vault = &vaultManifestVaultHTTP{
		VaultID:     encodeCanonicalBase64URL(vaultRec.VaultID),
		Epoch:       vaultRec.Epoch,
		Revision:    vaultRec.Revision,
		RecipientPK: encodeCanonicalBase64URL(vaultRec.RecipientPK),
		SeedSalt:    encodeCanonicalBase64URL(vaultRec.SeedSalt),
		WrappedSeed: encodeCanonicalBase64URL(vaultRec.WrappedSeed),
		Slots:       slotList,
	}

	if s.vaultGrants != nil {
		grants, grantErr := s.vaultGrants.listManifestGrants(r.Context(), sess.Tenant, vaultRec)
		if grantErr != nil {
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to load vault grants")
			return
		}

		resp.Grants = grants
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func (s *Server) manifestGuestSigners() []vaultManifestSignerHTTP {
	if s.custody == nil || len(s.custody.trustSet) == 0 {
		return []vaultManifestSignerHTTP{}
	}

	ids := make([]string, 0, len(s.custody.trustSet))
	for id := range s.custody.trustSet {
		ids = append(ids, id)
	}

	sort.Strings(ids)

	out := make([]vaultManifestSignerHTTP, 0, len(ids))
	for _, id := range ids {
		pub := s.custody.trustSet[id]
		if len(pub) != ed25519.PublicKeySize {
			continue
		}

		out = append(out, vaultManifestSignerHTTP{
			SignerID:  encodeCanonicalBase64URL([]byte(id)),
			PublicKey: encodeCanonicalBase64URL(pub),
		})
	}

	return out
}

func (s *Server) handleVaultCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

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

	var req vaultCreateHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	vaultID, recipientPK, seedSalt, wrappedSeed, pkSlot, recSlot, valErr := parseVaultInitPayload(
		req.VaultID,
		req.RecipientPK,
		req.SeedSalt,
		req.WrappedSeed,
		req.PasskeySlot,
		req.RecoverySlot,
		1,
	)
	if valErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, valErr.Error())
		return
	}

	verifiedCredID, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionCreate,
		0,
		0,
		nil,
	)
	if permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	if subtle.ConstantTimeCompare(verifiedCredID, pkSlot.SlotID) != 1 {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultPermitInvalid, "passkey slot_id must match verified permit credential")
		return
	}

	unlockTenant := s.vaultGrants.lockTenantVault(sess.Tenant)
	defer unlockTenant()

	created, err := s.vaultAuth.vaultStore.CreateVault(
		r.Context(),
		sess.Tenant,
		VaultRecord{
			VaultID:     vaultID,
			Epoch:       1,
			Revision:    1,
			RecipientPK: recipientPK,
			SeedSalt:    seedSalt,
			WrappedSeed: wrappedSeed,
		},
		pkSlot,
		recSlot,
	)
	if err != nil {
		writeVaultStoreError(w, err)
		return
	}

	writeJSONResponse(w, http.StatusCreated, vaultStateHTTPResponse{
		VaultID:     encodeCanonicalBase64URL(created.VaultID),
		Epoch:       created.Epoch,
		Revision:    created.Revision,
		RecipientPK: encodeCanonicalBase64URL(created.RecipientPK),
	})
}

func (s *Server) handleVaultSlotAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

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

	var req vaultSlotAddHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	if req.ExpectedEpoch <= 0 || req.ExpectedRevision <= 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "expected_epoch and expected_revision must be positive")
		return
	}

	vaultID, err := decodeCanonicalBase64URL(req.VaultID, vaultIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "vault_id must be canonical 16-byte base64url")
		return
	}

	if VaultSlotKind(strings.TrimSpace(req.Slot.Kind)) != VaultSlotPasskey {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "slots/add only supports kind=passkey")
		return
	}

	slot, slotErr := parsePasskeySlotInput(vaultID, req.ExpectedEpoch, vaultCreateSlotInput{
		SlotID:     req.Slot.SlotID,
		PRFInput:   req.Slot.PRFInput,
		Salt:       req.Slot.Salt,
		WrappedVMK: req.Slot.WrappedVMK,
	})
	if slotErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, slotErr.Error())
		return
	}

	if req.Slot.Epoch != 0 && req.Slot.Epoch != req.ExpectedEpoch {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "slot epoch must match expected_epoch")
		return
	}

	verifiedCredID, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionAddSlot,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		nil,
	)
	if permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	if subtle.ConstantTimeCompare(verifiedCredID, slot.SlotID) != 1 {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultPermitInvalid, "new slot_id must match verified permit credential")
		return
	}

	// Re-confirm the new credential is still active in Plane A when ID-2(b) client credentials are configured.
	if s.vaultAuth.upstreamClientID != "" && s.vaultAuth.upstreamClientKey != "" {
		if _, _, lookupErr := s.vaultAuth.lookupVerifiedPasskey(r.Context(), sess.Subject, req.Slot.SlotID, s.vaultAuth.rpID); lookupErr != nil {
			writeVaultVerifyError(w, lookupErr)
			return
		}
	}

	unlockTenant := s.vaultGrants.lockTenantVault(sess.Tenant)
	defer unlockTenant()

	updated, err := s.vaultAuth.vaultStore.AddVaultSlot(
		r.Context(),
		VaultExpected{
			VaultID:  vaultID,
			Tenant:   sess.Tenant,
			Epoch:    req.ExpectedEpoch,
			Revision: req.ExpectedRevision,
		},
		slot,
	)
	if err != nil {
		writeVaultStoreError(w, err)
		return
	}

	writeJSONResponse(w, http.StatusOK, vaultStateHTTPResponse{
		VaultID:  encodeCanonicalBase64URL(updated.VaultID),
		Epoch:    updated.Epoch,
		Revision: updated.Revision,
		SlotID:   encodeCanonicalBase64URL(slot.SlotID),
	})
}

func (s *Server) handleVaultSlotDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "DELETE required")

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

	rawSlotID := strings.TrimPrefix(r.URL.EscapedPath(), "/vault/v1/slots/")
	if rawSlotID == "" || strings.Contains(rawSlotID, "/") {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "slot_id path segment required")
		return
	}

	slotID, err := decodeCanonicalBase64URLRange(rawSlotID, 1, vaultMaxSlotIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "slot_id must be canonical base64url")
		return
	}

	var req vaultSlotDeleteHTTPRequest
	if decErr := readStrictCustodyJSON(w, r, &req); decErr != nil {
		writeCustodyDecodeError(w, decErr)
		return
	}

	if _, decErr := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); decErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	if req.ExpectedEpoch <= 0 || req.ExpectedRevision <= 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "expected_epoch and expected_revision must be positive")
		return
	}

	vaultID, err := decodeCanonicalBase64URL(req.VaultID, vaultIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "vault_id must be canonical 16-byte base64url")
		return
	}

	kind := VaultSlotPasskey
	if trimmedKind := strings.TrimSpace(req.Kind); trimmedKind != "" {
		kind = VaultSlotKind(trimmedKind)
		if valErr := kind.Validate(); valErr != nil {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid slot kind")
			return
		}
	}

	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionRemoveSlot,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		nil,
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	unlockTenant := s.vaultGrants.lockTenantVault(sess.Tenant)
	defer unlockTenant()

	updated, err := s.vaultAuth.vaultStore.RemoveVaultSlot(
		r.Context(),
		VaultExpected{
			VaultID:  vaultID,
			Tenant:   sess.Tenant,
			Epoch:    req.ExpectedEpoch,
			Revision: req.ExpectedRevision,
		},
		kind,
		slotID,
	)
	if err != nil {
		writeVaultStoreError(w, err)
		return
	}

	if s.vaultGrants != nil {
		s.vaultGrants.cancelVaultActivity(sess.Tenant, vaultID)
	}

	writeJSONResponse(w, http.StatusOK, vaultStateHTTPResponse{
		VaultID:  encodeCanonicalBase64URL(updated.VaultID),
		Epoch:    updated.Epoch,
		Revision: updated.Revision,
		SlotID:   rawSlotID,
	})
}

func (s *Server) handleVaultReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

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

	var req vaultResetHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, err := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	action := strings.TrimSpace(req.Action)
	if action != vaultActionRecover && action != vaultActionReset {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "action must be vault_recover or vault_reset")
		return
	}

	if action == vaultActionReset && !req.ConfirmDestructive {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "destructive vault reset requires confirm_destructive=true")
		return
	}

	if req.ExpectedEpoch <= 0 || req.ExpectedRevision <= 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "expected_epoch and expected_revision must be positive")
		return
	}

	nextEpoch := req.ExpectedEpoch + 1

	vaultID, recipientPK, seedSalt, wrappedSeed, pkSlot, recSlot, valErr := parseVaultInitPayload(
		req.VaultID,
		req.RecipientPK,
		req.SeedSalt,
		req.WrappedSeed,
		req.PasskeySlot,
		req.RecoverySlot,
		nextEpoch,
	)
	if valErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, valErr.Error())
		return
	}

	verifiedCredID, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		action,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		nil,
	)
	if permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	if subtle.ConstantTimeCompare(verifiedCredID, pkSlot.SlotID) != 1 {
		writeOAuthError(w, http.StatusForbidden, errCodeVaultPermitInvalid, "replacement passkey slot_id must match verified permit credential")
		return
	}

	unlockTenant := s.vaultGrants.lockTenantVault(sess.Tenant)
	defer unlockTenant()

	// Freeze in-flight use and collect known vault grant accounts for artifact purge before epoch reset.
	var retiredAccounts []grantAccountMeta
	if s.vaultGrants != nil {
		retiredAccounts = s.vaultGrants.freezeVaultForReset(r.Context(), sess.Tenant, vaultID)
	}

	updated, err := s.vaultAuth.vaultStore.ResetVaultEpoch(r.Context(), VaultResetInput{
		Expected: VaultExpected{
			VaultID:  vaultID,
			Tenant:   sess.Tenant,
			Epoch:    req.ExpectedEpoch,
			Revision: req.ExpectedRevision,
		},
		RecipientPK:  recipientPK,
		SeedSalt:     seedSalt,
		WrappedSeed:  wrappedSeed,
		PasskeySlot:  pkSlot,
		RecoverySlot: recSlot,
	})
	if err != nil {
		writeVaultStoreError(w, err)
		return
	}

	if s.artifacts != nil {
		for _, meta := range retiredAccounts {
			if meta.account != "" {
				s.artifacts.PurgeAccount(meta.tenant, meta.provider, meta.account)
			}
		}
	}

	writeJSONResponse(w, http.StatusOK, vaultStateHTTPResponse{
		VaultID:     encodeCanonicalBase64URL(updated.VaultID),
		Epoch:       updated.Epoch,
		Revision:    updated.Revision,
		RecipientPK: encodeCanonicalBase64URL(updated.RecipientPK),
	})
}

func parseVaultInitPayload(
	rawVaultID string,
	rawRecipientPK string,
	rawSeedSalt string,
	rawWrappedSeed string,
	pkIn vaultCreateSlotInput,
	recIn vaultCreateSlotInput,
	slotEpoch int64,
) ([]byte, []byte, []byte, []byte, VaultSlot, VaultSlot, error) {
	vaultID, err := decodeCanonicalBase64URL(rawVaultID, vaultIDLen)
	if err != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: vault_id must be canonical 16-byte base64url", errInvalidVaultRecord)
	}

	recipientPK, err := decodeCanonicalBase64URL(rawRecipientPK, vaultRecipientPKLen)
	if err != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: recipient_pk must be canonical 1216-byte base64url", errInvalidVaultRecord)
	}

	if _, parseErr := grantseal.ParsePublicKey(recipientPK); parseErr != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: invalid X-Wing recipient_pk", errInvalidVaultRecord)
	}

	seedSalt, err := decodeCanonicalBase64URL(rawSeedSalt, vaultSaltLen)
	if err != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: seed_salt must be canonical 32-byte base64url", errInvalidVaultRecord)
	}

	wrappedSeed, err := decodeCanonicalBase64URL(rawWrappedSeed, vaultWrappedKeyLen)
	if err != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: wrapped_seed must be canonical 60-byte base64url", errInvalidVaultRecord)
	}

	pkSlot, err := parsePasskeySlotInput(vaultID, slotEpoch, pkIn)
	if err != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, err
	}

	recSlot, err := parseRecoverySlotInput(vaultID, slotEpoch, recIn)
	if err != nil {
		return nil, nil, nil, nil, VaultSlot{}, VaultSlot{}, err
	}

	return vaultID, recipientPK, seedSalt, wrappedSeed, pkSlot, recSlot, nil
}

func parsePasskeySlotInput(vaultID []byte, epoch int64, in vaultCreateSlotInput) (VaultSlot, error) {
	slotID, err := decodeCanonicalBase64URLRange(in.SlotID, 1, vaultMaxSlotIDLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: passkey slot_id must be canonical base64url", errInvalidVaultSlot)
	}

	prfInput, err := decodeCanonicalBase64URL(in.PRFInput, vaultPRFInputLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: passkey prf_input must be canonical 32-byte base64url", errInvalidVaultSlot)
	}

	salt, err := decodeCanonicalBase64URL(in.Salt, vaultSaltLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: passkey salt must be canonical 32-byte base64url", errInvalidVaultSlot)
	}

	wrappedVMK, err := decodeCanonicalBase64URL(in.WrappedVMK, vaultWrappedKeyLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: passkey wrapped_vmk must be canonical 60-byte base64url", errInvalidVaultSlot)
	}

	return VaultSlot{
		VaultID:    cloneBytes(vaultID),
		Kind:       VaultSlotPasskey,
		SlotID:     slotID,
		Epoch:      epoch,
		PRFInput:   prfInput,
		Salt:       salt,
		WrappedVMK: wrappedVMK,
	}, nil
}

func parseRecoverySlotInput(vaultID []byte, epoch int64, in vaultCreateSlotInput) (VaultSlot, error) {
	if in.PRFInput != "" {
		return VaultSlot{}, fmt.Errorf("%w: recovery slot must not specify prf_input", errInvalidVaultSlot)
	}

	slotID, err := decodeCanonicalBase64URLRange(in.SlotID, 1, vaultMaxSlotIDLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: recovery slot_id must be canonical base64url", errInvalidVaultSlot)
	}

	salt, err := decodeCanonicalBase64URL(in.Salt, vaultSaltLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: recovery salt must be canonical 32-byte base64url", errInvalidVaultSlot)
	}

	wrappedVMK, err := decodeCanonicalBase64URL(in.WrappedVMK, vaultWrappedKeyLen)
	if err != nil {
		return VaultSlot{}, fmt.Errorf("%w: recovery wrapped_vmk must be canonical 60-byte base64url", errInvalidVaultSlot)
	}

	return VaultSlot{
		VaultID:    cloneBytes(vaultID),
		Kind:       VaultSlotRecovery,
		SlotID:     slotID,
		Epoch:      epoch,
		PRFInput:   nil,
		Salt:       salt,
		WrappedVMK: wrappedVMK,
	}, nil
}

func writeVaultPermitError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errVaultAuthClosed):
		writeOAuthError(w, http.StatusUnauthorized, errCodeVaultUnauthorized, "browser vault session unavailable")
	case errors.Is(err, errVaultPermitNotFound), errors.Is(err, errVaultPermitMismatch):
		writeOAuthError(w, http.StatusForbidden, errCodeVaultPermitInvalid, "valid one-use action-bound verification permit required")
	default:
		writeOAuthError(w, http.StatusForbidden, errCodeVaultPermitInvalid, "verification permit rejected")
	}
}

func writeVaultStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errVaultNotFound):
		writeOAuthError(w, http.StatusNotFound, errCodeVaultNotFound, "vault not found")
	case errors.Is(err, errVaultAlreadyExists):
		writeOAuthError(w, http.StatusConflict, errCodeVaultAlreadyExists, "vault already exists")
	case errors.Is(err, errVaultCASConflict):
		writeOAuthError(w, http.StatusConflict, errCodeVaultConflict, "vault epoch or revision conflict")
	case errors.Is(err, errVaultSlotAlreadyExists), errors.Is(err, errVaultRecoverySlotConflict):
		writeOAuthError(w, http.StatusConflict, errCodeVaultSlotExists, "vault slot already exists")
	case errors.Is(err, errVaultSlotNotFound):
		writeOAuthError(w, http.StatusNotFound, errCodeVaultSlotNotFound, "vault slot not found")
	case errors.Is(err, errVaultLastSlot):
		writeOAuthError(w, http.StatusConflict, errCodeVaultLastSlot, "cannot remove last remaining vault slot")
	case errors.Is(err, errInvalidVaultRecord), errors.Is(err, errInvalidVaultSlot), errors.Is(err, errInvalidVaultGrantBody):
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, err.Error())
	default:
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "vault storage error")
	}
}

func vaultGrantKeyHex(grantID []byte) string {
	return hex.EncodeToString(grantID)
}
