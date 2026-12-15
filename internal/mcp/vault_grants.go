package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	vaultExecuteClientID     = "workit-vault-ui"
	vaultMaxPendingStartsRAM = 4096
)

type vaultGrantEngineConfig struct {
	Environment string
	ResourceURL string
	VaultStore  VaultStore
	GrantStore  GrantStore
	Custody     *guestCustodyEngine
	Connections *connectionManager
	Providers   *providerFactory
	Artifacts   *artifactStore
	Tools       *toolRegistry
	Now         func() time.Time
}

type vaultPendingStartMeta struct {
	grantID   []byte
	vaultID   []byte
	epoch     int64
	tenant    TenantKey
	provider  Provider
	expiresAt time.Time
}

type ephemeralVaultOffer struct {
	offerID         string
	tenant          TenantKey
	sessionID       string
	vaultID         []byte
	epoch           int64
	grantID         []byte
	generation      int64
	provider        Provider
	account         string
	ownerPub        grantseal.PublicKey
	blob            []byte
	blobDigest      [sha256.Size]byte
	binding         grantseal.GrantBinding
	bindingDigest   [sha256.Size]byte
	proposal        grantseal.OperationProposal
	transcriptBytes []byte
	guestPriv       grantseal.PrivateKey
	guestPub        grantseal.PublicKey
	challenge       []byte
	offerExpiry     time.Time
}

func (o *ephemeralVaultOffer) wipe() {
	if o == nil {
		return
	}

	o.guestPriv = grantseal.PrivateKey{}
	clear(o.blob)
	clear(o.transcriptBytes)
	clear(o.challenge)
	o.blob = nil
	o.transcriptBytes = nil
	o.challenge = nil
}

type vaultInFlightOp struct {
	id       uint64
	kind     string
	tenant   TenantKey
	vaultID  []byte
	grantID  []byte
	epoch    int64
	provider Provider
	cancel   context.CancelFunc
	done     chan struct{}
}

type vaultGrantEngine struct {
	environment string
	resourceURL string
	vaultStore  VaultStore
	grantStore  GrantStore
	custody     *guestCustodyEngine
	connections *connectionManager
	providers   *providerFactory
	artifacts   *artifactStore
	tools       *toolRegistry
	nowFn       func() time.Time

	tenantLocksMu sync.Mutex
	tenantLocks   map[TenantKey]*sync.Mutex

	mu              sync.Mutex
	closed          bool
	sweepTimer      *time.Timer
	offers          map[string]*ephemeralVaultOffer
	pendingStarts   map[string]vaultPendingStartMeta
	grantAccounts   map[string]grantAccountMeta
	pausedTenants   map[TenantKey]int
	pausedGrants    map[string]int
	retiringTenants map[TenantKey]int
	retiringGrants  map[string]int
	nextOpID        uint64
	inFlight        map[uint64]*vaultInFlightOp
	onVaultCancel   func(tenant TenantKey, vaultID []byte)
	onGrantDeleted  func(tenant TenantKey, grantID []byte)
	onGrantReplaced func(tenant TenantKey, grantID []byte, newGen int64, ownerOpSeq uint64)

	testHookBeforeCallbackCommit       func(ctx context.Context)
	testHookAfterRefreshBeforeDispatch func(ctx context.Context)
	testHookBeforeToolDispatch         func(ctx context.Context)
	testHookAfterProvisionalPause      func(ctx context.Context)
}

func newVaultGrantEngine(cfg vaultGrantEngineConfig) *vaultGrantEngine {
	env := strings.TrimSpace(cfg.Environment)
	if env == "" {
		env = defaultCustodyEnvironment
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &vaultGrantEngine{
		environment:     env,
		resourceURL:     strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/"),
		vaultStore:      cfg.VaultStore,
		grantStore:      cfg.GrantStore,
		custody:         cfg.Custody,
		connections:     cfg.Connections,
		providers:       cfg.Providers,
		artifacts:       cfg.Artifacts,
		tools:           cfg.Tools,
		nowFn:           nowFn,
		tenantLocks:     make(map[TenantKey]*sync.Mutex),
		offers:          make(map[string]*ephemeralVaultOffer),
		pendingStarts:   make(map[string]vaultPendingStartMeta),
		grantAccounts:   make(map[string]grantAccountMeta),
		pausedTenants:   make(map[TenantKey]int),
		pausedGrants:    make(map[string]int),
		retiringTenants: make(map[TenantKey]int),
		retiringGrants:  make(map[string]int),
		inFlight:        make(map[uint64]*vaultInFlightOp),
	}
}

func (e *vaultGrantEngine) lockTenantVault(tenant TenantKey) func() {
	if e == nil {
		return func() {}
	}

	norm := tenant.normalized()

	e.tenantLocksMu.Lock()

	mu, ok := e.tenantLocks[norm]
	if !ok {
		mu = &sync.Mutex{}
		e.tenantLocks[norm] = mu
	}

	e.tenantLocksMu.Unlock()

	mu.Lock()

	return mu.Unlock
}

func (e *vaultGrantEngine) Close() {
	if e == nil {
		return
	}

	e.mu.Lock()
	e.closed = true

	if e.sweepTimer != nil {
		e.sweepTimer.Stop()
		e.sweepTimer = nil
	}

	for k, offer := range e.offers {
		offer.wipe()
		delete(e.offers, k)
	}

	clear(e.pendingStarts)
	clear(e.grantAccounts)

	waitChans := make([]chan struct{}, 0, len(e.inFlight))
	for _, op := range e.inFlight {
		op.cancel()
		waitChans = append(waitChans, op.done)
	}
	e.mu.Unlock()

	for _, ch := range waitChans {
		<-ch
	}
}

func (e *vaultGrantEngine) isAdmissionBlockedLocked(tenant TenantKey, grantID []byte) bool {
	if e.closed {
		return true
	}

	norm := tenant.normalized()
	if e.pausedTenants[norm] > 0 || e.retiringTenants[norm] > 0 {
		return true
	}

	if len(grantID) > 0 {
		grantHex := vaultGrantKeyHex(grantID)
		if e.pausedGrants[grantHex] > 0 || e.retiringGrants[grantHex] > 0 {
			return true
		}
	}

	return false
}

func (e *vaultGrantEngine) isAdmissionBlocked(tenant TenantKey, grantID []byte) bool {
	if e == nil {
		return true
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	return e.isAdmissionBlockedLocked(tenant, grantID)
}

func (e *vaultGrantEngine) isRetiringOrClosedLocked(tenant TenantKey, grantID []byte) bool {
	if e.closed {
		return true
	}

	norm := tenant.normalized()
	if e.retiringTenants[norm] > 0 {
		return true
	}

	if len(grantID) > 0 && e.retiringGrants[vaultGrantKeyHex(grantID)] > 0 {
		return true
	}

	return false
}

func (e *vaultGrantEngine) isRetiringOrClosed(tenant TenantKey, grantID []byte) bool {
	if e == nil {
		return true
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	return e.isRetiringOrClosedLocked(tenant, grantID)
}

func (e *vaultGrantEngine) runProvisionalPauseHook(ctx context.Context) {
	if e == nil {
		return
	}

	e.mu.Lock()
	hook := e.testHookAfterProvisionalPause
	e.mu.Unlock()

	if hook != nil {
		hook(ctx)
	}
}

func (e *vaultGrantEngine) pauseTenant(tenant TenantKey) func() {
	if e == nil {
		return func() {}
	}

	norm := tenant.normalized()

	e.mu.Lock()
	e.pausedTenants[norm]++
	e.mu.Unlock()

	var once sync.Once

	return func() {
		once.Do(func() {
			e.mu.Lock()
			if cur := e.pausedTenants[norm]; cur <= 1 {
				delete(e.pausedTenants, norm)
			} else {
				e.pausedTenants[norm] = cur - 1
			}
			e.mu.Unlock()
		})
	}
}

func (e *vaultGrantEngine) retireTenant(tenant TenantKey) func() {
	if e == nil {
		return func() {}
	}

	norm := tenant.normalized()

	e.mu.Lock()
	e.retiringTenants[norm]++
	e.mu.Unlock()

	var once sync.Once

	return func() {
		once.Do(func() {
			e.mu.Lock()
			if cur := e.retiringTenants[norm]; cur <= 1 {
				delete(e.retiringTenants, norm)
			} else {
				e.retiringTenants[norm] = cur - 1
			}
			e.mu.Unlock()
		})
	}
}

func (e *vaultGrantEngine) pauseGrant(grantID []byte) func() {
	if e == nil || len(grantID) == 0 {
		return func() {}
	}

	grantHex := vaultGrantKeyHex(grantID)

	e.mu.Lock()
	e.pausedGrants[grantHex]++
	e.mu.Unlock()

	var once sync.Once

	return func() {
		once.Do(func() {
			e.mu.Lock()
			if cur := e.pausedGrants[grantHex]; cur <= 1 {
				delete(e.pausedGrants, grantHex)
			} else {
				e.pausedGrants[grantHex] = cur - 1
			}
			e.mu.Unlock()
		})
	}
}

func (e *vaultGrantEngine) retireGrant(grantID []byte) func() {
	if e == nil || len(grantID) == 0 {
		return func() {}
	}

	grantHex := vaultGrantKeyHex(grantID)

	e.mu.Lock()
	e.retiringGrants[grantHex]++
	e.mu.Unlock()

	var once sync.Once

	return func() {
		once.Do(func() {
			e.mu.Lock()
			if cur := e.retiringGrants[grantHex]; cur <= 1 {
				delete(e.retiringGrants, grantHex)
			} else {
				e.retiringGrants[grantHex] = cur - 1
			}
			e.mu.Unlock()
		})
	}
}

func (e *vaultGrantEngine) admitOpLocked(
	ctx context.Context,
	kind string,
	tenant TenantKey,
	vaultID []byte,
	grantID []byte,
	epoch int64,
	provider Provider,
) (context.Context, func(), error) {
	if e.closed {
		return nil, nil, errCustodyEngineClosed
	}

	norm := tenant.normalized()
	if e.isAdmissionBlockedLocked(norm, grantID) {
		if kind == "callback" {
			return nil, nil, errSealedTxCanceled
		}

		return nil, nil, errGrantCASConflict
	}

	e.nextOpID++
	id := e.nextOpID
	opCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	e.inFlight[id] = &vaultInFlightOp{
		id:       id,
		kind:     kind,
		tenant:   norm,
		vaultID:  cloneBytes(vaultID),
		grantID:  cloneBytes(grantID),
		epoch:    epoch,
		provider: provider,
		cancel:   cancel,
		done:     done,
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			e.mu.Lock()
			delete(e.inFlight, id)
			e.mu.Unlock()
			cancel()
			close(done)
		})
	}

	return opCtx, release, nil
}

func (e *vaultGrantEngine) cancelAndDrainTenant(tenant TenantKey, vaultID []byte) {
	if e == nil {
		return
	}

	norm := tenant.normalized()

	e.mu.Lock()

	waitChans := make([]chan struct{}, 0, len(e.inFlight))
	for _, op := range e.inFlight {
		if op.tenant != norm {
			continue
		}

		if len(vaultID) > 0 && len(op.vaultID) > 0 && !bytes.Equal(op.vaultID, vaultID) {
			continue
		}

		op.cancel()
		waitChans = append(waitChans, op.done)
	}
	cancelHook := e.onVaultCancel
	e.mu.Unlock()

	if cancelHook != nil && len(vaultID) > 0 {
		cancelHook(norm, cloneBytes(vaultID))
	}

	for _, ch := range waitChans {
		<-ch
	}
}

func (e *vaultGrantEngine) cancelAndDrainGrant(tenant TenantKey, grantID []byte) {
	if e == nil || len(grantID) == 0 {
		return
	}

	norm := tenant.normalized()

	e.mu.Lock()

	waitChans := make([]chan struct{}, 0, len(e.inFlight))
	for _, op := range e.inFlight {
		if op.tenant == norm && bytes.Equal(op.grantID, grantID) {
			op.cancel()
			waitChans = append(waitChans, op.done)
		}
	}
	grantDeletedHook := e.onGrantDeleted
	e.mu.Unlock()

	if grantDeletedHook != nil {
		grantDeletedHook(norm, cloneBytes(grantID))
	}

	for _, ch := range waitChans {
		<-ch
	}
}

func (e *vaultGrantEngine) pruneLocked(now time.Time) {
	for k, offer := range e.offers {
		if now.After(offer.offerExpiry) {
			offer.wipe()
			delete(e.offers, k)
		}
	}

	for k, st := range e.pendingStarts {
		if now.After(st.expiresAt) {
			delete(e.pendingStarts, k)
		}
	}
}

func (e *vaultGrantEngine) scheduleSweepLocked(now time.Time) {
	if e.closed {
		return
	}

	var earliest time.Time

	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}

		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}

	for _, offer := range e.offers {
		consider(offer.offerExpiry)
	}

	for _, st := range e.pendingStarts {
		consider(st.expiresAt)
	}

	if e.sweepTimer != nil {
		e.sweepTimer.Stop()
		e.sweepTimer = nil
	}

	if earliest.IsZero() {
		return
	}

	delay := earliest.Sub(now) + time.Millisecond
	if delay <= 0 {
		delay = time.Millisecond
	}

	e.sweepTimer = time.AfterFunc(delay, func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		if e.closed {
			return
		}

		curNow := e.nowFn().UTC()
		e.pruneLocked(curNow)
		e.scheduleSweepLocked(curNow)
	})
}

func (e *vaultGrantEngine) cancelVaultActivity(tenant TenantKey, vaultID []byte) {
	if e == nil {
		return
	}

	norm := tenant.normalized()

	var cancelHook func(TenantKey, []byte)

	e.mu.Lock()
	for k, offer := range e.offers {
		if offer.tenant == norm && bytes.Equal(offer.vaultID, vaultID) {
			offer.wipe()
			delete(e.offers, k)
		}
	}

	cancelHook = e.onVaultCancel
	e.scheduleSweepLocked(e.nowFn().UTC())
	e.mu.Unlock()

	if cancelHook != nil {
		cancelHook(norm, cloneBytes(vaultID))
	}
}

func (e *vaultGrantEngine) collectVaultResetTargets(
	ctx context.Context,
	tenant TenantKey,
	vaultID []byte,
) ([]grantAccountMeta, [][]byte, error) {
	if e == nil {
		return nil, nil, nil
	}

	norm := tenant.normalized()

	var (
		retired  []grantAccountMeta
		grantIDs [][]byte
	)

	seenAccounts := make(map[string]struct{})
	addAccount := func(meta grantAccountMeta) {
		if meta.account == "" {
			return
		}

		key := string(meta.provider) + "\x00" + meta.account
		if _, exists := seenAccounts[key]; exists {
			return
		}

		seenAccounts[key] = struct{}{}

		retired = append(retired, meta)
	}

	if e.grantStore == nil || e.vaultStore == nil {
		return nil, nil, errMissingVaultStore
	}

	heads, err := e.grantStore.ListGrantsByOwner(ctx, norm)
	if err != nil {
		return nil, nil, fmt.Errorf("enumerate vault grants for reset: %w", err)
	}

	e.mu.Lock()

	accountSnapshot := make(map[string]grantAccountMeta, len(e.grantAccounts))
	for k, v := range e.grantAccounts {
		if v.tenant == norm {
			accountSnapshot[k] = v
		}
	}

	for _, offer := range e.offers {
		if offer.tenant == norm && bytes.Equal(offer.vaultID, vaultID) && offer.account != "" {
			addAccount(grantAccountMeta{tenant: norm, provider: offer.provider, account: offer.account})
		}
	}
	e.mu.Unlock()

	for _, h := range heads {
		if h.Mode != CustodyVault || !bytes.Equal(h.VaultID, vaultID) {
			continue
		}

		grantIDs = append(grantIDs, cloneBytes(h.GrantID))
		grantHex := vaultGrantKeyHex(h.GrantID)

		if meta, ok := accountSnapshot[grantHex]; ok && meta.account != "" {
			addAccount(meta)
			continue
		}

		body, bodyErr := e.vaultStore.GetVaultGrant(ctx, norm, h.GrantID)
		if bodyErr != nil {
			return nil, nil, fmt.Errorf("load vault grant body for reset cleanup: %w", bodyErr)
		}

		binding, _, inspErr := grantseal.InspectGrant(body.Blob)
		if inspErr != nil || binding.Account == "" {
			return nil, nil, fmt.Errorf("inspect vault grant account for reset cleanup: %w", inspErr)
		}

		addAccount(grantAccountMeta{
			tenant:   norm,
			provider: h.Provider,
			account:  binding.Account,
		})
	}

	return retired, grantIDs, nil
}

func (e *vaultGrantEngine) commitVaultResetCleanup(
	tenant TenantKey,
	vaultID []byte,
	retiredAccounts []grantAccountMeta,
	retiredGrantIDs [][]byte,
) {
	if e == nil {
		return
	}

	norm := tenant.normalized()

	var (
		pendingGrantIDs [][]byte
		cancelHook      func(TenantKey, []byte)
	)

	e.mu.Lock()
	for k, offer := range e.offers {
		if offer.tenant == norm && bytes.Equal(offer.vaultID, vaultID) {
			offer.wipe()
			delete(e.offers, k)
		}
	}

	for k, st := range e.pendingStarts {
		if st.tenant == norm && bytes.Equal(st.vaultID, vaultID) {
			pendingGrantIDs = append(pendingGrantIDs, cloneBytes(st.grantID))

			delete(e.pendingStarts, k)
		}
	}

	for _, gid := range retiredGrantIDs {
		delete(e.grantAccounts, vaultGrantKeyHex(gid))
	}

	cancelHook = e.onVaultCancel
	e.scheduleSweepLocked(e.nowFn().UTC())
	e.mu.Unlock()

	if cancelHook != nil {
		cancelHook(norm, cloneBytes(vaultID))
	}

	for _, gid := range pendingGrantIDs {
		e.connections.cancelSealedGrant(norm, gid)
	}

	for _, gid := range retiredGrantIDs {
		e.connections.cancelSealedGrant(norm, gid)
	}

	for _, meta := range retiredAccounts {
		if meta.account != "" {
			e.connections.recordDisconnect(meta.tenant, meta.provider, meta.account)
		}
	}
}

func (e *vaultGrantEngine) listManifestGrantSummaries(
	ctx context.Context,
	tenant TenantKey,
	vault VaultRecord,
) ([]vaultManifestGrantSummaryHTTP, error) {
	unlocked, err := e.listUnlockedVaultGrants(ctx, tenant, vault)
	if err != nil {
		return nil, err
	}

	out := make([]vaultManifestGrantSummaryHTTP, 0, len(unlocked))
	for _, g := range unlocked {
		out = append(out, vaultManifestGrantSummaryHTTP{
			GrantID:         g.GrantID,
			Provider:        g.Provider,
			Account:         g.Account,
			Generation:      g.Generation,
			State:           g.State,
			Revision:        g.Revision,
			Epoch:           g.Epoch,
			ExpiresAt:       g.ExpiresAt,
			PendingUntil:    g.PendingUntil,
			RequestedScopes: g.RequestedScopes,
			ConfirmedScopes: g.ConfirmedScopes,
			BlobHash:        g.BlobHash,
			BindingHash:     g.BindingHash,
		})
	}

	return out, nil
}

func (e *vaultGrantEngine) listUnlockedVaultGrants(
	ctx context.Context,
	tenant TenantKey,
	vault VaultRecord,
) ([]vaultManifestGrantHTTP, error) {
	if e == nil || e.grantStore == nil || e.vaultStore == nil {
		return []vaultManifestGrantHTTP{}, nil
	}

	heads, err := e.grantStore.ListGrantsByOwner(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("list owner grant heads for vault manifest: %w", err)
	}

	nowSec := e.nowFn().UTC().Unix()
	out := make([]vaultManifestGrantHTTP, 0, len(heads))

	for _, head := range heads {
		if head.Mode != CustodyVault || !bytes.Equal(head.VaultID, vault.VaultID) || head.Epoch != vault.Epoch {
			continue
		}

		if head.ExpiresAt <= nowSec {
			continue
		}

		if head.State == GrantStatePending && (head.PendingUntil == nil || *head.PendingUntil < nowSec) {
			continue
		}

		body, bodyErr := e.vaultStore.GetVaultGrant(ctx, tenant, head.GrantID)
		if bodyErr != nil {
			if errors.Is(bodyErr, errVaultGrantNotFound) {
				continue
			}

			return nil, fmt.Errorf("load vault grant body for manifest: %w", bodyErr)
		}

		binding, _, inspErr := grantseal.InspectGrant(body.Blob)
		if inspErr != nil {
			continue
		}

		item := vaultManifestGrantHTTP{
			GrantID:         encodeCanonicalBase64URL(head.GrantID),
			Provider:        head.Provider,
			Account:         binding.Account,
			Generation:      head.Generation,
			State:           head.State,
			Revision:        head.Revision,
			Epoch:           head.Epoch,
			ExpiresAt:       time.Unix(head.ExpiresAt, 0).UTC(),
			RequestedScopes: cloneStringSlice(binding.RequestedScopes),
			ConfirmedScopes: cloneStringSlice(binding.ConfirmedScopes),
			Blob:            encodeCanonicalBase64URL(body.Blob),
			BlobHash:        encodeCanonicalBase64URL(head.BlobHash),
			BindingHash:     encodeCanonicalBase64URL(head.BindingHash),
			SignerID:        encodeCanonicalBase64URL(body.SignerID),
			Receipt:         encodeCanonicalBase64URL(body.Receipt),
		}
		if head.PendingUntil != nil {
			t := time.Unix(*head.PendingUntil, 0).UTC()
			item.PendingUntil = &t
		}

		out = append(out, item)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}

		if out[i].Account != out[j].Account {
			return out[i].Account < out[j].Account
		}

		return out[i].GrantID < out[j].GrantID
	})

	return out, nil
}

type vaultGrantStartHTTPRequest struct {
	PermitID         string   `json:"permit_id"`
	Provider         string   `json:"provider"`
	Services         []string `json:"services,omitempty"`
	Readonly         *bool    `json:"readonly,omitempty"`
	ExpectedEpoch    int64    `json:"expected_epoch"`
	ExpectedRevision int64    `json:"expected_revision"`
}

type vaultGrantStartHTTPResponse struct {
	GrantID      string    `json:"grant_id"`
	VaultID      string    `json:"vault_id"`
	Epoch        int64     `json:"epoch"`
	AuthorizeURL string    `json:"authorize_url"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scopes       []string  `json:"scopes,omitempty"`
}

type vaultGrantAckHTTPRequest struct {
	PermitID         string `json:"permit_id"`
	GrantID          string `json:"grant_id"`
	Epoch            int64  `json:"epoch"`
	ExpectedRevision int64  `json:"expected_revision,omitempty"`
	Generation       int64  `json:"generation"`
	BlobHash         string `json:"blob_hash"`
	BindingHash      string `json:"binding_hash"`
}

type vaultGrantAckHTTPResponse struct {
	GrantID    string     `json:"grant_id"`
	Generation int64      `json:"generation"`
	State      GrantState `json:"state"`
	Revision   int64      `json:"revision"`
	ExpiresAt  time.Time  `json:"expires_at"`
}

type vaultGrantOfferHTTPRequest struct {
	PermitID         string              `json:"permit_id"`
	ExpectedEpoch    int64               `json:"expected_epoch"`
	ExpectedRevision int64               `json:"expected_revision"`
	Proposal         custodyProposalHTTP `json:"proposal"`
}

type vaultGrantOfferHTTPResponse struct {
	OfferID        string `json:"offer_id"`
	GrantID        string `json:"grant_id"`
	Generation     int64  `json:"generation"`
	BootID         string `json:"boot_id"`
	Challenge      string `json:"challenge"`
	GuestPublicKey string `json:"guest_public_key"`
	OfferExpiry    uint64 `json:"offer_expiry"`
	SignerID       string `json:"signer_id"`
	OfferSignature string `json:"offer_signature"`
}

type vaultExecuteToolRequest struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type vaultExecuteHTTPRequest struct {
	PermitID         string          `json:"permit_id"`
	ExpectedEpoch    int64           `json:"expected_epoch"`
	ExpectedRevision int64           `json:"expected_revision"`
	OfferID          string          `json:"offer_id"`
	GuestFrame       string          `json:"guest_frame"`
	Request          json.RawMessage `json:"request"`
}

type vaultExecuteHTTPResponse struct {
	GrantID           string           `json:"grant_id"`
	Generation        int64            `json:"generation"`
	Rotated           bool             `json:"rotated"`
	Tool              string           `json:"tool"`
	IsError           bool             `json:"is_error"`
	Content           []mcpToolContent `json:"content"`
	StructuredContent any              `json:"structured_content,omitempty"`
}

type vaultGrantDeleteHTTPRequest struct {
	PermitID           string `json:"permit_id"`
	Action             string `json:"action"`
	ExpectedEpoch      int64  `json:"expected_epoch"`
	ExpectedGeneration int64  `json:"expected_generation"`
	ExpectedRevision   int64  `json:"expected_revision"`
}

func (s *Server) handleVaultGrantStart(w http.ResponseWriter, r *http.Request) {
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

	if s.custody == nil || s.vaultGrants == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultSignerUnavail, "guest signer identity is required for vault grant enrollment")
		return
	}

	var req vaultGrantStartHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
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

	provider := Provider(strings.ToLower(strings.TrimSpace(req.Provider)))
	if err := provider.Validate(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unsupported provider")
		return
	}

	if provider == ProviderM365 && req.Readonly != nil && !*req.Readonly {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, errM365ReadOnlyRequired.Error())
		return
	}

	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionConnect,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		nil,
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	unlockTenant := s.vaultGrants.lockTenantVault(sess.Tenant)
	defer unlockTenant()

	vaultRec, err := s.vaultAuth.vaultStore.GetVaultByOwner(r.Context(), sess.Tenant)
	if err != nil {
		writeVaultStoreError(w, err)
		return
	}

	if vaultRec.Epoch != req.ExpectedEpoch || vaultRec.Revision != req.ExpectedRevision {
		writeOAuthError(w, http.StatusConflict, errCodeVaultConflict, "vault epoch or revision conflict")
		return
	}

	ownerPub, err := grantseal.ParsePublicKey(vaultRec.RecipientPK)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "stored vault recipient key invalid")
		return
	}

	ownerDigest := ownerPub.Digest()
	sink := &vaultGrantSink{
		engine:   s.vaultGrants,
		vaultID:  cloneBytes(vaultRec.VaultID),
		epoch:    vaultRec.Epoch,
		ownerPub: ownerPub,
	}

	started, err := s.connections.startSealedConnection(SealedStartRequest{
		Mode:          CustodyVault,
		VaultID:       cloneBytes(vaultRec.VaultID),
		Epoch:         vaultRec.Epoch,
		Tenant:        sess.Tenant,
		Provider:      provider,
		RecipientHash: ownerDigest[:],
		Services:      cloneStringSlice(req.Services),
		Readonly:      cloneBoolPtr(req.Readonly),
		Sink:          sink,
	})
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}

	now := s.vaultGrants.nowFn().UTC()
	grantHex := vaultGrantKeyHex(started.GrantID)

	s.vaultGrants.mu.Lock()
	if s.vaultGrants.closed {
		s.vaultGrants.mu.Unlock()
		s.connections.cancelSealedGrant(sess.Tenant, started.GrantID)
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "vault grant engine closed")

		return
	}

	if s.vaultGrants.isAdmissionBlockedLocked(sess.Tenant, started.GrantID) {
		s.vaultGrants.mu.Unlock()
		s.connections.cancelSealedGrant(sess.Tenant, started.GrantID)
		writeOAuthError(w, http.StatusConflict, errCodeVaultConflict, "vault is undergoing reset")

		return
	}

	s.vaultGrants.pruneLocked(now)

	if len(s.vaultGrants.pendingStarts) >= vaultMaxPendingStartsRAM {
		s.vaultGrants.mu.Unlock()
		s.connections.cancelSealedGrant(sess.Tenant, started.GrantID)
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "pending vault start capacity reached")

		return
	}

	s.vaultGrants.pendingStarts[grantHex] = vaultPendingStartMeta{
		grantID:   cloneBytes(started.GrantID),
		vaultID:   cloneBytes(vaultRec.VaultID),
		epoch:     vaultRec.Epoch,
		tenant:    sess.Tenant,
		provider:  provider,
		expiresAt: started.ExpiresAt,
	}
	s.vaultGrants.scheduleSweepLocked(now)
	s.vaultGrants.mu.Unlock()

	writeJSONResponse(w, http.StatusOK, vaultGrantStartHTTPResponse{
		GrantID:      encodeCanonicalBase64URL(started.GrantID),
		VaultID:      encodeCanonicalBase64URL(vaultRec.VaultID),
		Epoch:        vaultRec.Epoch,
		AuthorizeURL: started.AuthURL,
		ExpiresAt:    started.ExpiresAt,
		Scopes:       started.Scopes,
	})
}

type vaultGrantSink struct {
	engine   *vaultGrantEngine
	vaultID  []byte
	epoch    int64
	ownerPub grantseal.PublicKey
}

func (s *vaultGrantSink) HandleSealedCallback(ctx context.Context, result SealedCallbackResult) error {
	e := s.engine
	if e == nil || e.custody == nil || e.vaultStore == nil || e.grantStore == nil {
		return errCustodyEngineClosed
	}

	now := result.CompletedAt.UTC()
	if now.IsZero() {
		now = e.nowFn().UTC()
	}

	normTenant := result.Transaction.Tenant.normalized()
	normAccount := normalizeAccount(result.Account)
	grantHex := vaultGrantKeyHex(result.Transaction.GrantID)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return errCustodyEngineClosed
	}

	e.pruneLocked(now)

	meta, ok := e.pendingStarts[grantHex]
	if !ok ||
		meta.tenant != normTenant ||
		meta.provider != result.Provider ||
		!bytes.Equal(meta.vaultID, s.vaultID) ||
		meta.epoch != s.epoch ||
		now.After(meta.expiresAt) {
		e.mu.Unlock()
		return errSealedTxCanceled
	}

	opCtx, releaseOp, admitErr := e.admitOpLocked(ctx, "callback", normTenant, s.vaultID, result.Transaction.GrantID, s.epoch, result.Provider)
	if admitErr != nil {
		e.mu.Unlock()
		return admitErr
	}

	delete(e.pendingStarts, grantHex)
	e.scheduleSweepLocked(now)
	beforeCommitHook := e.testHookBeforeCallbackCommit
	e.mu.Unlock()

	defer releaseOp()

	// Re-verify active vault epoch and recipient public key before sealing and staging.
	vaultRec, err := e.vaultStore.GetVaultByOwner(opCtx, normTenant)
	if err != nil {
		return fmt.Errorf("verify active vault for callback: %w", err)
	}

	if !bytes.Equal(vaultRec.VaultID, s.vaultID) ||
		vaultRec.Epoch != s.epoch ||
		!bytes.Equal(vaultRec.RecipientPK, s.ownerPub.Bytes()) {
		return errSealedTxCanceled
	}

	requestedScopes := canonicalSortedUniqueScopes(result.RequestedScopes)
	confirmedScopes := canonicalSortedUniqueScopes(result.ConfirmedScopes)

	if result.Provider == ProviderM365 && len(confirmedScopes) > 0 {
		guarded, guardErr := m365GrantScopes(confirmedScopes)
		if guardErr != nil {
			return guardErr
		}

		confirmedScopes = canonicalSortedUniqueScopes(guarded)
	}

	expiresAt := now.Add(defaultGrantMaxLifetime)

	if !result.RefreshTokenExpiresAt.IsZero() {
		providerExpiry := result.RefreshTokenExpiresAt.UTC()
		if !providerExpiry.After(now) {
			return errGrantExpired
		}

		if providerExpiry.Before(expiresAt) {
			expiresAt = providerExpiry
		}
	}

	binding := grantseal.GrantBinding{
		Environment:        e.environment,
		ResourceURL:        e.resourceURL,
		Issuer:             normTenant.Issuer,
		Subject:            normTenant.Subject,
		Mode:               grantseal.ModeVault,
		VaultID:            cloneBytes(s.vaultID),
		Epoch:              uint64(s.epoch), //nolint:gosec // Validated positive epoch.
		GrantID:            cloneBytes(result.Transaction.GrantID),
		Generation:         1,
		Provider:           string(result.Provider),
		Account:            normAccount,
		RequestedScopes:    requestedScopes,
		ConfirmedScopes:    confirmedScopes,
		OwnerPublicKeyHash: s.ownerPub.Digest(),
		IssuedAt:           uint64(now.Unix()),       //nolint:gosec // Positive UTC timestamp.
		ExpiresAt:          uint64(expiresAt.Unix()), //nolint:gosec // Positive UTC timestamp.
	}

	refreshBytes := []byte(result.RefreshToken)
	defer clear(refreshBytes)

	blob, dek, err := grantseal.SealGrant(s.ownerPub, binding, refreshBytes)
	if err != nil {
		return fmt.Errorf("seal initial vault grant: %w", err)
	}

	clear(dek)

	receipt, err := grantseal.SignReceipt(e.custody.signerKey, e.custody.signerID, blob)
	if err != nil {
		clear(blob)
		return fmt.Errorf("sign initial vault grant receipt: %w", err)
	}

	blobDigest := sha256.Sum256(blob)

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		clear(blob)
		return fmt.Errorf("compute vault binding digest: %w", err)
	}

	pendingUntil := now.Add(defaultSealedPendingTTL)
	if expiresAt.Before(pendingUntil) {
		pendingUntil = expiresAt
	}

	pendingUntilSec := pendingUntil.Unix()
	ownerDigest := s.ownerPub.Digest()

	head := GrantHead{
		GrantID:       cloneBytes(result.Transaction.GrantID),
		Provider:      result.Provider,
		Mode:          CustodyVault,
		VaultID:       cloneBytes(s.vaultID),
		Epoch:         s.epoch,
		RecipientHash: ownerDigest[:],
		Generation:    1,
		BlobHash:      blobDigest[:],
		BindingHash:   bindingDigest[:],
		ExpiresAt:     expiresAt.Unix(),
		State:         GrantStatePending,
		PendingUntil:  &pendingUntilSec,
		Revision:      1,
	}

	if beforeCommitHook != nil {
		beforeCommitHook(opCtx)
	}

	if opCtx.Err() != nil || e.isRetiringOrClosed(normTenant, result.Transaction.GrantID) {
		clear(blob)
		return errSealedTxCanceled
	}

	_, err = e.vaultStore.CreatePendingVaultGrant(
		opCtx,
		normTenant,
		normAccount,
		head,
		VaultGrantBody{
			GrantID:    cloneBytes(head.GrantID),
			VaultID:    cloneBytes(s.vaultID),
			Generation: head.Generation,
			Blob:       blob,
			SignerID:   receipt.SignerID,
			Receipt:    receipt.Signature,
		},
	)
	if err != nil {
		clear(blob)
		return fmt.Errorf("create pending vault grant atomically: %w", err)
	}

	e.mu.Lock()
	if opCtx.Err() == nil && !e.isRetiringOrClosedLocked(normTenant, result.Transaction.GrantID) && len(e.grantAccounts) < maxRAMGrantAccounts {
		e.grantAccounts[grantHex] = grantAccountMeta{
			tenant:   normTenant,
			provider: result.Provider,
			account:  normAccount,
		}
	}
	e.mu.Unlock()

	return nil
}

func (s *Server) handleVaultGrantAck(w http.ResponseWriter, r *http.Request) {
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

	var req vaultGrantAckHTTPRequest
	if err := readStrictCustodyJSON(w, r, &req); err != nil {
		writeCustodyDecodeError(w, err)
		return
	}

	if _, decErr := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); decErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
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

	if req.Epoch <= 0 || req.Generation <= 0 || req.ExpectedRevision < 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "epoch and generation must be positive")
		return
	}

	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionConnect,
		req.Epoch,
		req.ExpectedRevision,
		blobHash,
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	if s.vaultGrants.isAdmissionBlocked(sess.Tenant, grantID) {
		writeOAuthError(w, http.StatusConflict, errCodeGrantConflict, "grant or vault is undergoing retirement")
		return
	}

	unlockGrant := s.connections.lockSealedGrant(grantID)
	defer unlockGrant()

	vaultRec, err := s.vaultAuth.vaultStore.GetVaultByOwner(r.Context(), sess.Tenant)
	if err != nil {
		writeVaultStoreError(w, err)
		return
	}

	if vaultRec.Epoch != req.Epoch {
		writeOAuthError(w, http.StatusConflict, errCodeVaultConflict, "stale vault epoch rejected on grant ack")
		return
	}

	head, err := s.vaultGrants.grantStore.GetGrant(r.Context(), sess.Tenant, grantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			writeOAuthError(w, http.StatusNotFound, errCodeGrantNotFound, "grant not found or already deleted")
			return
		}

		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "failed to load grant head")

		return
	}

	if head.Mode != CustodyVault || !bytes.Equal(head.VaultID, vaultRec.VaultID) || head.Epoch != vaultRec.Epoch {
		writeOAuthError(w, http.StatusConflict, errCodeVaultConflict, "grant does not belong to active vault epoch")
		return
	}

	// Idempotent ACK for already-committed matching generation & digests.
	if head.State == GrantStateCurrent {
		if head.Generation == req.Generation &&
			bytes.Equal(head.BlobHash, blobHash) &&
			bytes.Equal(head.BindingHash, bindingHash) {
			writeJSONResponse(w, http.StatusOK, vaultGrantAckHTTPResponse{
				GrantID:    encodeCanonicalBase64URL(head.GrantID),
				Generation: head.Generation,
				State:      head.State,
				Revision:   head.Revision,
				ExpiresAt:  time.Unix(head.ExpiresAt, 0).UTC(),
			})

			return
		}

		writeOAuthError(w, http.StatusConflict, errCodeGrantConflict, "grant version or digest mismatch")

		return
	}

	if head.State != GrantStatePending {
		writeOAuthError(w, http.StatusConflict, errCodeGrantConflict, "grant is not in pending state")
		return
	}

	if head.Generation != req.Generation ||
		!bytes.Equal(head.BlobHash, blobHash) ||
		!bytes.Equal(head.BindingHash, bindingHash) {
		writeOAuthError(w, http.StatusConflict, errCodeGrantConflict, "grant generation or digest mismatch")
		return
	}

	// Verify the sealed body exists and matches the head/vault before committing.
	if _, bodyErr := s.vaultAuth.vaultStore.GetVaultGrant(r.Context(), sess.Tenant, grantID); bodyErr != nil {
		writeVaultStoreError(w, bodyErr)
		return
	}

	committed, err := s.vaultGrants.grantStore.CommitGrant(r.Context(), grantExpectedFromHead(sess.Tenant, head), blobHash, bindingHash)
	if err != nil {
		writeCustodyEngineError(w, err)
		return
	}

	writeJSONResponse(w, http.StatusOK, vaultGrantAckHTTPResponse{
		GrantID:    encodeCanonicalBase64URL(committed.GrantID),
		Generation: committed.Generation,
		State:      committed.State,
		Revision:   committed.Revision,
		ExpiresAt:  time.Unix(committed.ExpiresAt, 0).UTC(),
	})
}

func (s *Server) handleVaultGrantSubpath(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/vault/v1/grants/")
	if rest == "" {
		writeOAuthError(w, http.StatusNotFound, errCodeGrantNotFound, "grant id required")
		return
	}

	if strings.HasSuffix(rest, "/offer") {
		rawID := strings.TrimSuffix(rest, "/offer")
		if rawID == "" || strings.Contains(rawID, "/") {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid grant offer path")
			return
		}

		s.handleVaultGrantOffer(w, r, rawID)

		return
	}

	if strings.Contains(rest, "/") {
		http.NotFound(w, r)
		return
	}

	s.handleVaultGrantDelete(w, r, rest)
}

func (s *Server) handleVaultGrantOffer(w http.ResponseWriter, r *http.Request, rawGrantID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	sess, ok := s.vaultAuth.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	if _, allowed := vaultActionAuthorized(sess, vaultActionExecute); !allowed {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:read or workit:write scope required")
		return
	}

	if s.custody == nil || s.vaultGrants == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultSignerUnavail, "guest signer identity is required for vault offers")
		return
	}

	grantID, err := decodeCanonicalBase64URL(rawGrantID, grantIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant_id must be canonical 16-byte base64url")
		return
	}

	var req vaultGrantOfferHTTPRequest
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

	reqHashBytes, err := decodeCanonicalBase64URL(req.Proposal.RequestHash, grantseal.DigestSize)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "proposal.request_hash must be canonical 32-byte base64url")
		return
	}

	var reqHash [grantseal.DigestSize]byte
	copy(reqHash[:], reqHashBytes)

	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionExecute,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		reqHash[:],
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	proposal := grantseal.OperationProposal{
		Action:              req.Proposal.Action,
		ClientID:            req.Proposal.ClientID,
		SID:                 req.Proposal.SID,
		AllowedOps:          req.Proposal.AllowedOps,
		ResourceConstraints: req.Proposal.ResourceConstraints,
		MaxCalls:            req.Proposal.MaxCalls,
		Deadline:            req.Proposal.Deadline,
		RequestHash:         reqHash,
	}

	out, err := s.vaultGrants.createVaultOffer(r.Context(), sess, grantID, req.ExpectedEpoch, req.ExpectedRevision, proposal)
	if err != nil {
		writeVaultGrantError(w, err)
		return
	}

	writeJSONResponse(w, http.StatusOK, out)
}

func (e *vaultGrantEngine) createVaultOffer(
	ctx context.Context,
	sess vaultSession,
	grantID []byte,
	expectedEpoch int64,
	expectedRevision int64,
	proposal grantseal.OperationProposal,
) (vaultGrantOfferHTTPResponse, error) {
	if e == nil || e.custody == nil || e.custody.isClosed() {
		return vaultGrantOfferHTTPResponse{}, errCustodyEngineClosed
	}

	vaultRec, err := e.vaultStore.GetVaultByOwner(ctx, sess.Tenant)
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("load vault for offer: %w", err)
	}

	if vaultRec.Epoch != expectedEpoch || vaultRec.Revision != expectedRevision {
		return vaultGrantOfferHTTPResponse{}, errVaultCASConflict
	}

	ownerPub, err := grantseal.ParsePublicKey(vaultRec.RecipientPK)
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, errInvalidVaultRecord
	}

	head, err := e.grantStore.GetGrant(ctx, sess.Tenant, grantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			return vaultGrantOfferHTTPResponse{}, errCustodyGrantDeleted
		}

		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("load vault grant head: %w", err)
	}

	now := e.nowFn().UTC()
	ownerDigest := ownerPub.Digest()

	if head.Mode != CustodyVault ||
		!bytes.Equal(head.VaultID, vaultRec.VaultID) ||
		head.Epoch != vaultRec.Epoch ||
		!bytes.Equal(head.RecipientHash, ownerDigest[:]) {
		return vaultGrantOfferHTTPResponse{}, errGrantVersionConflict
	}

	if head.State != GrantStateCurrent {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("%w: grant state %q cannot execute", errGrantCASConflict, head.State)
	}

	if head.ExpiresAt <= now.Unix() {
		return vaultGrantOfferHTTPResponse{}, errGrantExpired
	}

	body, err := e.vaultStore.GetVaultGrant(ctx, sess.Tenant, grantID)
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("load vault grant body for offer: %w", err)
	}

	receipt := grantseal.Receipt{
		SignerID:  body.SignerID,
		Signature: body.Receipt,
	}
	if verifyErr := grantseal.VerifyReceipt(e.custody.trustSet, receipt, body.Blob); verifyErr != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("%w: stored receipt invalid: %w", errCustodyOfferInvalid, verifyErr)
	}

	binding, blobDigest, err := grantseal.InspectGrant(body.Blob)
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("%w: inspect vault grant: %w", errCustodyOfferInvalid, err)
	}

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("%w: %w", errCustodyOfferInvalid, err)
	}

	if binding.Mode != grantseal.ModeVault ||
		!bytes.Equal(binding.VaultID, vaultRec.VaultID) ||
		binding.Epoch != uint64(vaultRec.Epoch) || //nolint:gosec // Validated positive epoch.
		binding.Environment != e.environment ||
		binding.ResourceURL != e.resourceURL ||
		binding.Issuer != sess.Tenant.Issuer ||
		binding.Subject != sess.Tenant.Subject ||
		!bytes.Equal(binding.GrantID, head.GrantID) ||
		int64(binding.Generation) != head.Generation || //nolint:gosec // Validated positive generation.
		binding.Provider != string(head.Provider) ||
		subtle.ConstantTimeCompare(binding.OwnerPublicKeyHash[:], ownerDigest[:]) != 1 ||
		!bytes.Equal(head.BlobHash, blobDigest[:]) ||
		!bytes.Equal(head.BindingHash, bindingDigest[:]) {
		return vaultGrantOfferHTTPResponse{}, errGrantVersionConflict
	}

	if int64(binding.ExpiresAt) <= now.Unix() { //nolint:gosec // Validated positive timestamp.
		return vaultGrantOfferHTTPResponse{}, errGrantExpired
	}

	acctHead, err := e.grantStore.GetGrantByAccount(ctx, sess.Tenant, head.Provider, binding.Account)
	if err != nil || !bytes.Equal(acctHead.GrantID, head.GrantID) {
		return vaultGrantOfferHTTPResponse{}, errGrantVersionConflict
	}

	if propErr := e.validateVaultProposal(head, binding, proposal, now); propErr != nil {
		return vaultGrantOfferHTTPResponse{}, propErr
	}

	guestPriv, guestPub, err := grantseal.GenerateKeyPair()
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("generate ephemeral vault guest keypair: %w", err)
	}

	challenge, err := randomBytes32()
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, err
	}

	offerIDBytesBuf, err := randomBytes32()
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, err
	}

	offerID := base64.RawURLEncoding.EncodeToString(offerIDBytesBuf)

	offerExpiry := now.Add(defaultGuestOfferTTL)

	proposalDeadline := time.Unix(int64(proposal.Deadline), 0).UTC() //nolint:gosec // Validated positive deadline.
	if proposalDeadline.Before(offerExpiry) {
		offerExpiry = proposalDeadline
	}

	grantExpiry := time.Unix(head.ExpiresAt, 0).UTC()
	if grantExpiry.Before(offerExpiry) {
		offerExpiry = grantExpiry
	}

	bindingExpiry := time.Unix(int64(binding.ExpiresAt), 0).UTC() //nolint:gosec // Validated positive timestamp.
	if bindingExpiry.Before(offerExpiry) {
		offerExpiry = bindingExpiry
	}

	if sess.ExpiresAt.Before(offerExpiry) {
		offerExpiry = sess.ExpiresAt
	}

	if !offerExpiry.After(now) {
		return vaultGrantOfferHTTPResponse{}, errGrantExpired
	}

	offerExpirySec := uint64(offerExpiry.Unix()) //nolint:gosec // Validated > now > 0.
	transcript := grantseal.GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigest,
		Proposal:       proposal,
		BootID:         cloneBytes(e.custody.bootID),
		Challenge:      challenge,
		GuestPublicKey: guestPub,
		OfferExpiry:    offerExpirySec,
	}

	transcriptBytes, err := transcript.MarshalBinary()
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("%w: marshal offer transcript: %w", errCustodyOfferInvalid, err)
	}

	offerSig, err := grantseal.SignOffer(e.custody.signerKey, e.custody.signerID, transcriptBytes)
	if err != nil {
		return vaultGrantOfferHTTPResponse{}, fmt.Errorf("sign vault guest offer: %w", err)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)

		return vaultGrantOfferHTTPResponse{}, errCustodyEngineClosed
	}

	if e.isAdmissionBlockedLocked(sess.Tenant, head.GrantID) {
		e.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)

		return vaultGrantOfferHTTPResponse{}, errGrantCASConflict
	}

	e.pruneLocked(now)

	if len(e.offers) >= maxRAMOffers {
		e.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)

		return vaultGrantOfferHTTPResponse{}, errCustodyOutboxFull
	}

	e.offers[offerID] = &ephemeralVaultOffer{
		offerID:         offerID,
		tenant:          sess.Tenant,
		sessionID:       sess.SessionID,
		vaultID:         cloneBytes(vaultRec.VaultID),
		epoch:           vaultRec.Epoch,
		grantID:         cloneBytes(head.GrantID),
		generation:      head.Generation,
		provider:        head.Provider,
		account:         binding.Account,
		ownerPub:        ownerPub,
		blob:            cloneBytes(body.Blob),
		blobDigest:      blobDigest,
		binding:         binding,
		bindingDigest:   bindingDigest,
		proposal:        cloneOperationProposal(proposal),
		transcriptBytes: transcriptBytes,
		guestPriv:       guestPriv,
		guestPub:        guestPub,
		challenge:       cloneBytes(challenge),
		offerExpiry:     offerExpiry,
	}
	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	return vaultGrantOfferHTTPResponse{
		OfferID:        offerID,
		GrantID:        encodeCanonicalBase64URL(head.GrantID),
		Generation:     head.Generation,
		BootID:         encodeCanonicalBase64URL(e.custody.bootID),
		Challenge:      encodeCanonicalBase64URL(challenge),
		GuestPublicKey: encodeCanonicalBase64URL(guestPub.Bytes()),
		OfferExpiry:    offerExpirySec,
		SignerID:       encodeCanonicalBase64URL(offerSig.SignerID),
		OfferSignature: encodeCanonicalBase64URL(offerSig.Signature),
	}, nil
}

func (e *vaultGrantEngine) validateVaultProposal(
	head GrantHead,
	binding grantseal.GrantBinding,
	q grantseal.OperationProposal,
	now time.Time,
) error {
	if err := q.Validate(); err != nil {
		return fmt.Errorf("%w: %w", errCustodyProposalRejected, err)
	}

	if q.Action != custodyActionMCPRead {
		return fmt.Errorf("%w: interactive vault execute only allows action=%q", errCustodyProposalRejected, custodyActionMCPRead)
	}

	if q.ClientID != vaultExecuteClientID {
		return fmt.Errorf("%w: proposal client_id must be %q", errCustodyProposalRejected, vaultExecuteClientID)
	}

	if q.SID != "" {
		return fmt.Errorf("%w: direct interactive vault proposal must have empty sid", errCustodyProposalRejected)
	}

	if q.MaxCalls != 1 {
		return fmt.Errorf("%w: interactive vault execute requires max_calls=1", errCustodyProposalRejected)
	}

	nowSec := now.Unix()
	maxDeadlineSec := now.Add(defaultGuestOfferTTL).Unix()

	if int64(q.Deadline) <= nowSec || int64(q.Deadline) > maxDeadlineSec { //nolint:gosec // Validated positive deadline.
		return fmt.Errorf("%w: deadline must be within %s of now", errCustodyProposalRejected, defaultGuestOfferTTL)
	}

	if len(q.AllowedOps) == 0 || len(q.AllowedOps) > maxProposalAllowedOps {
		return fmt.Errorf("%w: allowed_ops must have 1..%d read operations", errCustodyProposalRejected, maxProposalAllowedOps)
	}

	return e.custody.validateReadOpsAndConstraints(head.Provider, binding.Account, q.AllowedOps, q.ResourceConstraints)
}

func (e *vaultGrantEngine) popVaultOfferAndAdmit(
	ctx context.Context,
	offerID string,
	tenant TenantKey,
) (*ephemeralVaultOffer, context.Context, func(), error) {
	trimmed := strings.TrimSpace(offerID)
	if trimmed == "" {
		return nil, nil, nil, errCustodyOfferNotFound
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return nil, nil, nil, errCustodyEngineClosed
	}

	offer, ok := e.offers[trimmed]
	if !ok {
		return nil, nil, nil, errCustodyOfferNotFound
	}

	if e.isAdmissionBlockedLocked(tenant, offer.grantID) {
		return nil, nil, nil, errGrantCASConflict
	}

	opCtx, releaseOp, admitErr := e.admitOpLocked(ctx, "execute", tenant, offer.vaultID, offer.grantID, offer.epoch, offer.provider)
	if admitErr != nil {
		return nil, nil, nil, admitErr
	}

	delete(e.offers, trimmed)
	e.scheduleSweepLocked(e.nowFn().UTC())

	return offer, opCtx, releaseOp, nil
}

func (s *Server) handleVaultExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllowed, "POST required")

		return
	}

	sess, ok := s.vaultAuth.authenticateVaultMutation(w, r)
	if !ok {
		return
	}

	if _, allowed := vaultActionAuthorized(sess, vaultActionExecute); !allowed {
		writeOAuthError(w, http.StatusForbidden, errCodeInsufficientScope, "workit:read or workit:write scope required")
		return
	}

	if s.custody == nil || s.vaultGrants == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, errCodeVaultSignerUnavail, "guest signer identity is required for vault execute")
		return
	}

	var req vaultExecuteHTTPRequest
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

	if _, err := decodeCanonicalBase64URL(req.OfferID, offerIDBytes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "offer_id must be canonical 32-byte base64url")
		return
	}

	guestFrame, err := decodeCanonicalBase64URL(req.GuestFrame, grantseal.Frame32Size)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "guest_frame must be canonical 1191-byte base64url")
		return
	}

	trimmedReq := bytes.TrimSpace(req.Request)
	if len(trimmedReq) == 0 || trimmedReq[0] != '{' {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "request must be a JSON object")
		return
	}

	var toolReq vaultExecuteToolRequest
	if err := decodeStrictJSONBytes(trimmedReq, &toolReq); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid execute request object")
		return
	}

	toolReq.Tool = strings.TrimSpace(toolReq.Tool)
	if toolReq.Tool == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "request.tool is required")
		return
	}

	reqHash := sha256.Sum256(trimmedReq)

	// Consume both the one-use action-bound permit AND the one-use RAM offer atomically ONCE.
	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		vaultActionExecute,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		reqHash[:],
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	out, execErr := s.vaultGrants.executeVaultOffer(r.Context(), sess, req.ExpectedEpoch, req.OfferID, guestFrame, reqHash, toolReq)
	if execErr != nil {
		writeVaultGrantError(w, execErr)
		return
	}

	writeJSONResponse(w, http.StatusOK, out)
}

func (e *vaultGrantEngine) executeVaultOffer(
	ctx context.Context,
	sess vaultSession,
	expectedEpoch int64,
	offerID string,
	guestFrame []byte,
	reqHash [sha256.Size]byte,
	toolReq vaultExecuteToolRequest,
) (vaultExecuteHTTPResponse, error) {
	if e == nil || e.custody == nil || e.custody.isClosed() {
		return vaultExecuteHTTPResponse{}, errCustodyEngineClosed
	}

	offer, opCtx, releaseOp, popErr := e.popVaultOfferAndAdmit(ctx, offerID, sess.Tenant)
	if popErr != nil {
		return vaultExecuteHTTPResponse{}, popErr
	}
	defer releaseOp()
	defer offer.wipe()

	now := e.nowFn().UTC()
	if now.After(offer.offerExpiry) ||
		offer.tenant != sess.Tenant ||
		offer.sessionID != sess.SessionID ||
		offer.epoch != expectedEpoch ||
		subtle.ConstantTimeCompare(offer.proposal.RequestHash[:], reqHash[:]) != 1 {
		return vaultExecuteHTTPResponse{}, errCustodyOfferNotFound
	}

	// Verify requested tool is allowed by the approved read-only proposal BEFORE opening/exchanging tokens.
	probeExec := &resolvedGrantExecution{
		provider:            offer.provider,
		allowedOps:          offer.proposal.AllowedOps,
		resourceConstraints: offer.proposal.ResourceConstraints,
	}
	if !probeExec.allowsToolName(toolReq.Tool) {
		return vaultExecuteHTTPResponse{}, fmt.Errorf("%w: tool %q not permitted by proposal", errCustodyOperationDenied, toolReq.Tool)
	}

	dek, err := grantseal.OpenGuestUse(offer.guestPriv, guestFrame, offer.transcriptBytes)
	if err != nil {
		return vaultExecuteHTTPResponse{}, fmt.Errorf("%w: open guest frame: %w", errCustodyOfferInvalid, err)
	}
	defer clear(dek)

	// Destroy ephemeral private key immediately after decapsulation.
	offer.guestPriv = grantseal.PrivateKey{}

	refreshBytes, innerBinding, err := grantseal.OpenGrantWithDEK(dek, offer.blob)
	if err != nil {
		return vaultExecuteHTTPResponse{}, fmt.Errorf("%w: open sealed grant: %w", errCustodyOfferInvalid, err)
	}
	defer clear(refreshBytes)

	ownerDigest := offer.ownerPub.Digest()
	if innerBinding.Environment != e.environment ||
		innerBinding.ResourceURL != e.resourceURL ||
		innerBinding.Issuer != offer.tenant.Issuer ||
		innerBinding.Subject != offer.tenant.Subject ||
		innerBinding.Mode != grantseal.ModeVault ||
		!bytes.Equal(innerBinding.VaultID, offer.vaultID) ||
		innerBinding.Epoch != uint64(offer.epoch) || //nolint:gosec // Validated positive epoch.
		!bytes.Equal(innerBinding.GrantID, offer.grantID) ||
		int64(innerBinding.Generation) != offer.generation || //nolint:gosec // Validated positive generation.
		innerBinding.Provider != string(offer.provider) ||
		innerBinding.Account != offer.account ||
		subtle.ConstantTimeCompare(innerBinding.OwnerPublicKeyHash[:], ownerDigest[:]) != 1 {
		return vaultExecuteHTTPResponse{}, errGrantVersionConflict
	}

	accessToken, accessExpiry, finalBinding, finalGen, rotated, err := e.exchangeAndPersistVaultGrant(opCtx, offer, innerBinding, string(refreshBytes), 0)
	if err != nil {
		return vaultExecuteHTTPResponse{}, err
	}

	e.mu.Lock()
	afterRefreshHook := e.testHookAfterRefreshBeforeDispatch
	beforeDispatchHook := e.testHookBeforeToolDispatch
	e.mu.Unlock()

	if afterRefreshHook != nil {
		afterRefreshHook(opCtx)
	}

	// Re-verify non-retired lifecycle, vault epoch, and grant state immediately before tool dispatch.
	if opCtx.Err() != nil || e.isRetiringOrClosed(offer.tenant, offer.grantID) {
		return vaultExecuteHTTPResponse{}, errGrantCASConflict
	}

	curVault, vErr := e.vaultStore.GetVaultByOwner(opCtx, offer.tenant)
	if vErr != nil || !bytes.Equal(curVault.VaultID, offer.vaultID) || curVault.Epoch != offer.epoch {
		return vaultExecuteHTTPResponse{}, errVaultCASConflict
	}

	curHead, hErr := e.grantStore.GetGrant(opCtx, offer.tenant, offer.grantID)
	if hErr != nil {
		if errors.Is(hErr, errGrantNotFound) {
			return vaultExecuteHTTPResponse{}, errCustodyGrantDeleted
		}

		return vaultExecuteHTTPResponse{}, fmt.Errorf("re-verify vault grant before dispatch: %w", hErr)
	}

	if curHead.Mode != CustodyVault ||
		curHead.State != GrantStateCurrent ||
		!bytes.Equal(curHead.VaultID, offer.vaultID) ||
		curHead.Epoch != offer.epoch ||
		curHead.Generation != finalGen {
		return vaultExecuteHTTPResponse{}, errGrantCASConflict
	}

	if beforeDispatchHook != nil {
		beforeDispatchHook(opCtx)
	}

	if opCtx.Err() != nil || e.isRetiringOrClosed(offer.tenant, offer.grantID) {
		return vaultExecuteHTTPResponse{}, errGrantCASConflict
	}

	effectiveScopes := cloneStringSlice(finalBinding.RequestedScopes)
	if len(finalBinding.ConfirmedScopes) > 0 {
		effectiveScopes = cloneStringSlice(finalBinding.ConfirmedScopes)
	}

	execExpiry := now.Add(defaultExecHandleTTL)
	if !accessExpiry.IsZero() && accessExpiry.Before(execExpiry) {
		execExpiry = accessExpiry
	}

	exec := &resolvedGrantExecution{
		tenant:              offer.tenant,
		grantID:             cloneBytes(offer.grantID),
		generation:          finalGen,
		provider:            offer.provider,
		account:             offer.account,
		scopes:              effectiveScopes,
		confirmedScopes:     cloneStringSlice(finalBinding.ConfirmedScopes),
		allowedOps:          cloneStringSlice(offer.proposal.AllowedOps),
		resourceConstraints: cloneStringMap(offer.proposal.ResourceConstraints),
		accessToken:         accessToken,
		expiresAt:           execExpiry,
	}
	defer func() {
		exec.accessToken = ""
	}()

	directClaims := TokenClaims{
		Issuer:    sess.Tenant.Issuer,
		Subject:   sess.Subject,
		Scopes:    cloneStringSlice(sess.Scopes),
		ExpiresAt: sess.ExpiresAt,
	}

	dispatchCtx := withResolvedGrantExecution(opCtx, exec)

	toolResult, rpcCode, callErr := e.tools.call(dispatchCtx, directClaims, mcpProfileFull, toolReq.Tool, toolReq.Arguments)
	if callErr != nil {
		if rpcCode == -32003 {
			return vaultExecuteHTTPResponse{}, fmt.Errorf("%w: %w", errCustodyOperationDenied, callErr)
		}

		return vaultExecuteHTTPResponse{}, callErr
	}

	return vaultExecuteHTTPResponse{
		GrantID:           encodeCanonicalBase64URL(offer.grantID),
		Generation:        finalGen,
		Rotated:           rotated,
		Tool:              toolReq.Tool,
		IsError:           toolResult.IsError,
		Content:           toolResult.Content,
		StructuredContent: toolResult.StructuredContent,
	}, nil
}

func (e *vaultGrantEngine) exchangeAndPersistVaultGrant(
	ctx context.Context,
	offer *ephemeralVaultOffer,
	innerBinding grantseal.GrantBinding,
	refreshToken string,
	ownerOpSeq uint64,
) (string, time.Time, grantseal.GrantBinding, int64, bool, error) {
	// Canonical lock ordering: credentialLock -> lockSealedGrant (never held across tool read I/O!).
	acctLock := e.providers.credentialLock(offer.tenant, offer.provider, offer.account)
	acctLock.Lock()
	defer acctLock.Unlock()

	unlockGrant := e.connections.lockSealedGrant(offer.grantID)
	defer unlockGrant()

	vaultRec, err := e.vaultStore.GetVaultByOwner(ctx, offer.tenant)
	if err != nil {
		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, fmt.Errorf("load vault for execute: %w", err)
	}

	if !bytes.Equal(vaultRec.VaultID, offer.vaultID) ||
		vaultRec.Epoch != offer.epoch ||
		!bytes.Equal(vaultRec.RecipientPK, offer.ownerPub.Bytes()) {
		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, errVaultCASConflict
	}

	head, err := e.grantStore.GetGrant(ctx, offer.tenant, offer.grantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			return "", time.Time{}, grantseal.GrantBinding{}, 0, false, errCustodyGrantDeleted
		}

		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, fmt.Errorf("load vault grant head for execute: %w", err)
	}

	ownerDigest := offer.ownerPub.Digest()
	if head.Mode != CustodyVault ||
		head.State != GrantStateCurrent ||
		!bytes.Equal(head.VaultID, offer.vaultID) ||
		head.Epoch != offer.epoch ||
		head.Generation != offer.generation ||
		!bytes.Equal(head.BlobHash, offer.blobDigest[:]) ||
		!bytes.Equal(head.BindingHash, offer.bindingDigest[:]) ||
		!bytes.Equal(head.RecipientHash, ownerDigest[:]) {
		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, errGrantCASConflict
	}

	exchangingHead, err := e.grantStore.BeginGrantExchange(ctx, grantExpectedFromHead(offer.tenant, head))
	if err != nil {
		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, fmt.Errorf("begin vault grant exchange: %w", err)
	}

	exchangingExpected := grantExpectedFromHead(offer.tenant, exchangingHead)

	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.custody.exchangeTimeout)
	defer cancel()

	exchangeRes, exErr := e.custody.exchangeProviderRefresh(refreshCtx, offer.provider, innerBinding, refreshToken)
	if exErr != nil {
		if lockErr := e.custody.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return "", time.Time{}, grantseal.GrantBinding{}, 0, false, fmt.Errorf("%w: %w (%w)", errCustodyProviderExchange, exErr, lockErr)
		}

		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, fmt.Errorf("%w: %w", errCustodyProviderExchange, exErr)
	}

	now := e.nowFn().UTC()
	nowSec := now.Unix()

	effectiveExpirySec := exchangingHead.ExpiresAt
	if innerExpSec := int64(innerBinding.ExpiresAt); innerExpSec < effectiveExpirySec { //nolint:gosec // Validated positive UTC timestamp.
		effectiveExpirySec = innerExpSec
	}

	if !exchangeRes.RefreshExpiry.IsZero() {
		refreshExpSec := exchangeRes.RefreshExpiry.UTC().Unix()
		if refreshExpSec <= nowSec {
			_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)
			return "", time.Time{}, grantseal.GrantBinding{}, 0, false, errGrantExpired
		}

		if refreshExpSec < effectiveExpirySec {
			effectiveExpirySec = refreshExpSec
		}
	}

	if effectiveExpirySec <= nowSec {
		_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)
		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, errGrantExpired
	}

	effectiveExpiry := time.Unix(effectiveExpirySec, 0).UTC()
	lifetimeShortened := effectiveExpirySec < exchangingHead.ExpiresAt || effectiveExpirySec < int64(innerBinding.ExpiresAt) //nolint:gosec // Validated positive UTC timestamp.

	rotatedRefresh := exchangeRes.RefreshToken != "" && exchangeRes.RefreshToken != refreshToken
	nextConfirmed := innerBinding.ConfirmedScopes
	scopesChanged := false

	if exchangeRes.HasReturnedScopes && !slices.Equal(exchangeRes.ConfirmedScopes, innerBinding.ConfirmedScopes) {
		nextConfirmed = exchangeRes.ConfirmedScopes
		scopesChanged = true
	}

	if rotatedRefresh || scopesChanged || lifetimeShortened {
		nextBinding, committedGen, rotErr := e.persistVaultRotation(
			ctx,
			offer,
			exchangingExpected,
			innerBinding,
			refreshToken,
			exchangeRes,
			nextConfirmed,
			now,
			effectiveExpiry,
		)
		if rotErr != nil {
			return "", time.Time{}, grantseal.GrantBinding{}, 0, false, rotErr
		}

		// Notify lease manager WHILE still holding lockSealedGrant(offer.grantID) so no concurrent
		// lease publication can observe a gap between CommitVaultGrantReplacement and latestGrantGen.
		// Preserves canonical lock ordering: credentialLock -> lockSealedGrant -> leaseManager.mu.
		e.mu.Lock()
		onReplaced := e.onGrantReplaced
		e.mu.Unlock()

		if onReplaced != nil {
			onReplaced(offer.tenant, cloneBytes(offer.grantID), committedGen, ownerOpSeq)
		}

		return exchangeRes.AccessToken, exchangeRes.AccessExpiry, nextBinding, committedGen, true, nil
	}

	storeCtx, storeCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCustodyCleanupTimeout)
	defer storeCancel()

	if _, err := e.grantStore.FinishGrantExchange(storeCtx, exchangingExpected); err != nil {
		_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)
		return "", time.Time{}, grantseal.GrantBinding{}, 0, false, fmt.Errorf("finish vault grant exchange: %w", err)
	}

	return exchangeRes.AccessToken, exchangeRes.AccessExpiry, innerBinding, exchangingHead.Generation, false, nil
}

// persistVaultRotation enforces the Tier 1B rotation rule: atomically replace the exchanging head
// (generation+1, current) AND mcp_vault_grants body inside ONE single store transaction BEFORE
// executing the read operation, so rotated refresh tokens are never lost and head/body never diverge.
func (e *vaultGrantEngine) persistVaultRotation(
	ctx context.Context,
	offer *ephemeralVaultOffer,
	exchangingExpected GrantExpected,
	innerBinding grantseal.GrantBinding,
	oldRefresh string,
	exchangeRes providerRefreshResult,
	nextConfirmed []string,
	now time.Time,
	grantExpiry time.Time,
) (grantseal.GrantBinding, int64, error) {
	effectiveRefresh := oldRefresh
	if exchangeRes.RefreshToken != "" {
		effectiveRefresh = exchangeRes.RefreshToken
	}

	nextGen := innerBinding.Generation + 1
	nextBinding := innerBinding
	nextBinding.Generation = nextGen
	nextBinding.ConfirmedScopes = canonicalSortedUniqueScopes(nextConfirmed)
	nextBinding.IssuedAt = uint64(now.Unix())          //nolint:gosec // Validated positive UTC timestamp.
	nextBinding.ExpiresAt = uint64(grantExpiry.Unix()) //nolint:gosec // Validated positive UTC timestamp.

	refreshBytes := []byte(effectiveRefresh)
	defer clear(refreshBytes)

	nextBlob, nextDEK, err := grantseal.SealGrant(offer.ownerPub, nextBinding, refreshBytes)
	if err != nil {
		_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)
		return grantseal.GrantBinding{}, 0, fmt.Errorf("seal rotated vault grant: %w", err)
	}

	clear(nextDEK)

	nextReceipt, err := grantseal.SignReceipt(e.custody.signerKey, e.custody.signerID, nextBlob)
	if err != nil {
		clear(nextBlob)
		_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)

		return grantseal.GrantBinding{}, 0, fmt.Errorf("sign rotated vault grant receipt: %w", err)
	}

	nextBlobDigest := sha256.Sum256(nextBlob)

	nextBindingDigest, err := nextBinding.BindingDigest()
	if err != nil {
		clear(nextBlob)
		_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)

		return grantseal.GrantBinding{}, 0, fmt.Errorf("compute rotated vault binding digest: %w", err)
	}

	storeCtx, storeCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCustodyCleanupTimeout)
	defer storeCancel()

	committed, err := e.vaultStore.CommitVaultGrantReplacement(
		storeCtx,
		exchangingExpected,
		int64(nextGen), //nolint:gosec // Bounded positive generation.
		nextBlobDigest[:],
		nextBindingDigest[:],
		grantExpiry.Unix(),
		VaultGrantBody{
			GrantID:    cloneBytes(exchangingExpected.GrantID),
			VaultID:    cloneBytes(offer.vaultID),
			Generation: int64(nextGen), //nolint:gosec // Bounded positive generation.
			Blob:       nextBlob,
			SignerID:   nextReceipt.SignerID,
			Receipt:    nextReceipt.Signature,
		},
	)
	if err != nil {
		clear(nextBlob)
		_ = e.custody.lockGrantAfterFailure(ctx, exchangingExpected)

		return grantseal.GrantBinding{}, 0, fmt.Errorf("commit rotated vault grant atomically: %w", err)
	}

	return nextBinding, committed.Generation, nil
}

func (s *Server) handleVaultGrantDelete(w http.ResponseWriter, r *http.Request, rawGrantID string) {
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

	grantID, err := decodeCanonicalBase64URL(rawGrantID, grantIDLen)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "grant_id must be canonical 16-byte base64url")
		return
	}

	var req vaultGrantDeleteHTTPRequest
	if decErr := readStrictCustodyJSON(w, r, &req); decErr != nil {
		writeCustodyDecodeError(w, decErr)
		return
	}

	if _, decErr := decodeCanonicalBase64URL(req.PermitID, vaultChallengeIDBytes); decErr != nil {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "permit_id must be canonical 32-byte base64url")
		return
	}

	action := strings.TrimSpace(req.Action)
	if action != vaultActionConnect && action != vaultActionReset {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "action must be vault_connect or vault_reset")
		return
	}

	if req.ExpectedEpoch <= 0 || req.ExpectedGeneration < 0 || req.ExpectedRevision < 0 {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid expected version fields")
		return
	}

	if _, permitErr := s.vaultAuth.consumePermit(
		sess.Tenant,
		sess.SessionID,
		req.PermitID,
		action,
		req.ExpectedEpoch,
		req.ExpectedRevision,
		nil,
	); permitErr != nil {
		writeVaultPermitError(w, permitErr)
		return
	}

	deleted, delErr := s.vaultGrants.deleteVaultGrant(r.Context(), sess.Tenant, grantID, req.ExpectedEpoch, req.ExpectedGeneration, req.ExpectedRevision)
	if delErr != nil {
		writeVaultGrantError(w, delErr)
		return
	}

	if !deleted {
		writeOAuthError(w, http.StatusNotFound, errCodeGrantNotFound, "vault grant not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

type vaultDeleteTargetSnapshot struct {
	knownMeta             grantAccountMeta
	hasKnownMeta          bool
	pendingEpoch          int64
	hasPendingStart       bool
	hasInFlightCallback   bool
	inFlightCallbackEpoch int64
}

func (e *vaultGrantEngine) snapshotDeleteTarget(norm TenantKey, grantID []byte, grantHex string) vaultDeleteTargetSnapshot {
	var snap vaultDeleteTargetSnapshot

	e.mu.Lock()
	defer e.mu.Unlock()

	if m, ok := e.grantAccounts[grantHex]; ok && m.tenant == norm {
		snap.knownMeta = m
		snap.hasKnownMeta = true
	}

	if !snap.hasKnownMeta {
		for _, offer := range e.offers {
			if offer.tenant == norm && bytes.Equal(offer.grantID, grantID) && offer.account != "" {
				snap.knownMeta = grantAccountMeta{tenant: norm, provider: offer.provider, account: offer.account}
				snap.hasKnownMeta = true

				break
			}
		}
	}

	if pendingMeta, ok := e.pendingStarts[grantHex]; ok && pendingMeta.tenant == norm {
		snap.hasPendingStart = true
		snap.pendingEpoch = pendingMeta.epoch
	}

	for _, op := range e.inFlight {
		if op.kind == "callback" && op.tenant == norm && bytes.Equal(op.grantID, grantID) {
			snap.hasInFlightCallback = true
			snap.inFlightCallbackEpoch = op.epoch

			break
		}
	}

	return snap
}

func (e *vaultGrantEngine) inspectVaultGrantAccountMeta(ctx context.Context, norm TenantKey, grantID []byte) (grantAccountMeta, error) {
	body, bodyErr := e.vaultStore.GetVaultGrant(ctx, norm, grantID)
	if bodyErr != nil {
		return grantAccountMeta{}, fmt.Errorf("load vault grant body for delete cleanup: %w", bodyErr)
	}

	binding, _, inspErr := grantseal.InspectGrant(body.Blob)
	if inspErr != nil || binding.Account == "" {
		return grantAccountMeta{}, fmt.Errorf("inspect vault grant account for delete cleanup: %w", inspErr)
	}

	return grantAccountMeta{
		tenant:   norm,
		provider: Provider(binding.Provider),
		account:  binding.Account,
	}, nil
}

func matchVaultGrantDeleteVersion(
	head GrantHead,
	expectedEpoch int64,
	expectedGeneration int64,
	expectedRevision int64,
	allowPendingCommit bool,
) (bool, bool) {
	exactMatch := head.Epoch == expectedEpoch && head.Generation == expectedGeneration && head.Revision == expectedRevision
	if exactMatch {
		return true, true
	}

	pendingCommittedMatch := allowPendingCommit &&
		expectedGeneration == 0 &&
		expectedRevision == 0 &&
		head.State == GrantStatePending &&
		head.Epoch == expectedEpoch &&
		head.Generation == 1 &&
		head.Revision == 1

	return false, pendingCommittedMatch
}

func (e *vaultGrantEngine) finalizeVaultGrantDeleteCleanup(
	norm TenantKey,
	grantID []byte,
	grantHex string,
	knownMeta grantAccountMeta,
	hasKnownMeta bool,
) {
	e.mu.Lock()
	delete(e.pendingStarts, grantHex)

	for k, offer := range e.offers {
		if offer.tenant == norm && bytes.Equal(offer.grantID, grantID) {
			offer.wipe()
			delete(e.offers, k)
		}
	}

	delete(e.grantAccounts, grantHex)
	onGrantDeleted := e.onGrantDeleted
	e.scheduleSweepLocked(e.nowFn().UTC())
	e.mu.Unlock()

	if onGrantDeleted != nil {
		onGrantDeleted(norm, cloneBytes(grantID))
	}

	e.connections.cancelSealedGrant(norm, grantID)

	if hasKnownMeta && knownMeta.account != "" {
		e.connections.recordDisconnect(norm, knownMeta.provider, knownMeta.account)

		if e.artifacts != nil {
			e.artifacts.PurgeAccount(norm, knownMeta.provider, knownMeta.account)
		}
	}
}

func (e *vaultGrantEngine) deleteVaultGrant(
	ctx context.Context,
	tenant TenantKey,
	grantID []byte,
	expectedEpoch int64,
	expectedGeneration int64,
	expectedRevision int64,
) (bool, error) {
	norm := tenant.normalized()
	grantHex := vaultGrantKeyHex(grantID)

	// Step 1: Acquire provisional admission pause before validating version or canceling anything.
	// Already-admitted in-flight executions/callbacks are NOT aborted by a provisional pause.
	unpause := e.pauseGrant(grantID)
	defer unpause()

	e.runProvisionalPauseHook(ctx)

	// Step 2: Validate expected version and reliably resolve account metadata read-only FIRST.
	// If CAS fails (409) or account enumeration fails, exit cleanly leaving pending work/offers/artifacts untouched.
	snap := e.snapshotDeleteTarget(norm, grantID, grantHex)
	knownMeta := snap.knownMeta
	hasKnownMeta := snap.hasKnownMeta

	var (
		hasPending bool
		hasHead    bool
	)

	head, err := e.grantStore.GetGrant(ctx, norm, grantID)
	switch {
	case err == nil:
		if head.Mode != CustodyVault {
			return false, errCustodyModeConflict
		}

		exactMatch, matched := matchVaultGrantDeleteVersion(head, expectedEpoch, expectedGeneration, expectedRevision, snap.hasInFlightCallback)
		if !matched {
			return false, errGrantCASConflict
		}

		if !hasKnownMeta {
			meta, metaErr := e.inspectVaultGrantAccountMeta(ctx, norm, grantID)
			if metaErr != nil {
				return false, metaErr
			}

			knownMeta = meta
			hasKnownMeta = true
		}

		if exactMatch {
			hasHead = true
		} else {
			hasPending = true
		}
	case errors.Is(err, errGrantNotFound):
		if !snap.hasPendingStart && !snap.hasInFlightCallback {
			return false, nil
		}

		pendingEpoch := snap.inFlightCallbackEpoch
		if snap.hasPendingStart {
			pendingEpoch = snap.pendingEpoch
		}

		if pendingEpoch != expectedEpoch || expectedGeneration != 0 || expectedRevision != 0 {
			return false, errGrantCASConflict
		}

		hasPending = true
	default:
		return false, fmt.Errorf("load vault grant head for delete: %w", err)
	}

	// Step 3: Version validated — transition to confirmed retirement, cancel and drain in-flight work BEFORE acquiring locks.
	unretire := e.retireGrant(grantID)
	defer unretire()

	e.cancelAndDrainGrant(norm, grantID)

	// If a pending callback committed just before cancellation took effect, resolve account metadata before acquiring locks.
	if !hasKnownMeta && hasPending {
		postSnap := e.snapshotDeleteTarget(norm, grantID, grantHex)
		if postSnap.hasKnownMeta {
			knownMeta = postSnap.knownMeta
			hasKnownMeta = true
		} else if meta, metaErr := e.inspectVaultGrantAccountMeta(ctx, norm, grantID); metaErr == nil {
			knownMeta = meta
			hasKnownMeta = true
		}
	}

	// Step 4: Under canonical lock ordering (credentialLock -> lockSealedGrant), re-verify version and commit DB deletion.
	deleted, commitErr := e.commitVaultGrantDeleteLocked(
		ctx,
		norm,
		grantID,
		expectedEpoch,
		expectedGeneration,
		expectedRevision,
		knownMeta,
		hasKnownMeta,
		hasPending,
		hasHead,
	)
	if commitErr != nil || !deleted {
		return deleted, commitErr
	}

	// Step 5: ONLY AFTER committed deletion, apply irreversible cancellation, disconnect markers, and artifact purge.
	e.finalizeVaultGrantDeleteCleanup(norm, grantID, grantHex, knownMeta, hasKnownMeta)

	return true, nil
}

func (e *vaultGrantEngine) commitVaultGrantDeleteLocked(
	ctx context.Context,
	norm TenantKey,
	grantID []byte,
	expectedEpoch int64,
	expectedGeneration int64,
	expectedRevision int64,
	knownMeta grantAccountMeta,
	hasKnownMeta bool,
	hasPending bool,
	hasHead bool,
) (bool, error) {
	if hasKnownMeta && knownMeta.account != "" {
		acctLock := e.providers.credentialLock(norm, knownMeta.provider, knownMeta.account)
		acctLock.Lock()
		defer acctLock.Unlock()
	}

	unlockGrant := e.connections.lockSealedGrant(grantID)
	defer unlockGrant()

	curHead, curErr := e.grantStore.GetGrant(ctx, norm, grantID)
	switch {
	case curErr == nil:
		if curHead.Mode != CustodyVault {
			return false, errCustodyModeConflict
		}

		_, matched := matchVaultGrantDeleteVersion(curHead, expectedEpoch, expectedGeneration, expectedRevision, hasPending && !hasHead)
		if !matched {
			return false, errGrantCASConflict
		}

		if delErr := e.grantStore.DeleteGrant(ctx, grantExpectedFromHead(norm, curHead)); delErr != nil {
			if errors.Is(delErr, errGrantNotFound) {
				return false, nil
			}

			return false, fmt.Errorf("delete vault grant head: %w", delErr)
		}

		return true, nil
	case errors.Is(curErr, errGrantNotFound):
		if !hasPending && hasHead {
			return false, nil
		}

		return hasPending, nil
	default:
		return false, fmt.Errorf("re-verify vault grant head for delete: %w", curErr)
	}
}

func writeVaultGrantError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errVaultNotFound),
		errors.Is(err, errVaultAlreadyExists),
		errors.Is(err, errVaultCASConflict),
		errors.Is(err, errVaultSlotAlreadyExists),
		errors.Is(err, errVaultSlotNotFound),
		errors.Is(err, errVaultLastSlot),
		errors.Is(err, errInvalidVaultRecord),
		errors.Is(err, errInvalidVaultSlot),
		errors.Is(err, errInvalidVaultGrantBody):
		writeVaultStoreError(w, err)
	default:
		writeCustodyEngineError(w, err)
	}
}
