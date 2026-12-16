package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	leaseActionApprove         = "lease_approve"
	leaseMaxDuration           = 1 * time.Hour
	leaseMaxDurationSec        = 3600
	leaseDefaultMaxCalls       = 100
	leaseMaxCallsCap           = 100
	leaseAccessTokenSafetyBuf  = 30 * time.Second
	leaseProposalTTL           = 5 * time.Minute
	leaseOfferTTL              = 60 * time.Second
	leasePairingRefBytes       = 32
	leaseIDBytes               = 16
	leaseMaxAllowedOps         = 16
	leaseMaxRAMProposals       = 4096
	leaseMaxRAMOffers          = 4096
	leaseMaxRAMActive          = 4096
	leaseProposalDigestDomain  = "workit/lease-proposal/v1"
	leaseAuditQueueCap         = 256
	leaseAuditWriteTimeout     = 5 * time.Second
	leaseAuditShutdownTimeout  = 2 * time.Second
	leaseMaxFreeBusySchedules  = 5
	toolNameWorkitLeaseRequest = "workit_lease_request"
	leaseFieldError            = "error"
	leaseFieldErrorDescription = "error_description"
	leaseFieldMessage          = "message"
	leaseFieldWriteOp          = "op"
	leaseFieldWriteArgs        = "args"
	leaseFieldWriteBody        = "body"

	leaseForbiddenConnStatus    = "workit_connection_status"
	leaseForbiddenConnProvider  = "workit_connect_provider"
	leaseForbiddenDoctor        = "workit_doctor"
	leaseForbiddenGmailSend     = "gmail_send"
	leaseForbiddenCalCreate     = "calendar_create_event"
	leaseForbiddenArtifactFetch = "workit_artifact_fetch"
	leaseForbiddenArtifactUp    = "workit_artifact_upload"
	leaseForbiddenDocxInspect   = "workit_docx_inspect"
	leaseForbiddenDocxReplace   = "workit_docx_track_replace"

	leaseConstraintLabel              = "label"
	leaseConstraintFolder             = "folder"
	leaseConstraintQuery              = "query"
	leaseConstraintCalendarID         = "calendar_id"
	leaseConstraintTarget             = "target"
	leaseConstraintMaxLimit           = "max_limit"
	leaseConstraintWriteOp            = "write_op"
	leaseConstraintWriteTargetSHA256  = "write_target_sha256"
	leaseConstraintWriteBodySHA256    = "write_body_sha256"
	leaseConstraintWritePreviewSHA256 = "write_preview_sha256"
	leaseParamSpreadsheetID           = "spreadsheetId"
	leaseWritePreviewDigestDomain     = "workit/lease-write-preview/v1"
	leaseMaxWriteBodyBytes            = 64 * 1024
	leaseMaxRAMWriteBodyBytes         = 16 * 1024 * 1024
	leaseJSONRPCVersion               = "2.0"
)

var (
	errDelegatedLeasesDisabled = errors.New("mcp: delegated leases are disabled")
	errLeaseEngineClosed       = errors.New("mcp: delegated lease manager is closed")
	errLeaseProposalInvalid    = errors.New("mcp: invalid delegated lease proposal")
	errLeaseProposalConflict   = errors.New("mcp: active proposal or lease already exists for this broker family")
	errLeaseProposalNotFound   = errors.New("mcp: lease pairing proposal not found or expired")
	errLeaseOfferNotFound      = errors.New("mcp: lease guest offer not found, expired, or already used")
	errLeaseFamilyInactive     = errors.New("mcp: broker session family is no longer active")
	errLeaseLifetimeExpired    = errors.New("mcp: delegated lease has no positive remaining lifetime")
	errLeaseUnlockRequired     = errors.New("mcp: unlock_required")
	errLeaseOperationDenied    = errors.New("mcp: operation or resource is not authorized by delegated lease")
	errLeaseCallCapExceeded    = errors.New("mcp: delegated lease call limit exceeded")
	errLeaseNotFound           = errors.New("mcp: delegated lease not found")
	errLeaseAuditRequired      = errors.New("mcp: required delegated lease audit write failed")
	errLeaseCapacityExceeded   = errors.New("mcp: delegated lease RAM capacity reached")
	errLeaseBrokerRequired     = errors.New("mcp: broker-issued token with active session family required")
	errLeaseHTTPBudgetExceeded = errors.New("mcp: delegated lease per-dispatch HTTP request budget exceeded")
	errLeaseWriteDisabled      = errors.New("mcp: delegated lease writes are disabled")
	errLeaseReadOnly           = errors.New("mcp: server is running in read-only mode")
	errLeaseWriteMissingScope  = errors.New("mcp: google vault grant lacks confirmed write scope")
)

type leaseWriteScopeError struct {
	code    string
	service string
	msg     string
	hint    string
}

func (e *leaseWriteScopeError) Error() string {
	return e.msg
}

func (e *leaseWriteScopeError) Unwrap() error {
	if e.code == applyErrMissingScope {
		return errLeaseWriteMissingScope
	}

	return nil
}

var leaseAllowedConstraintKeys = map[string]struct{}{
	custodyConstraintProvider: {},
	custodyConstraintAccount:  {},
	leaseConstraintLabel:      {},
	leaseConstraintFolder:     {},
	leaseConstraintQuery:      {},
	leaseConstraintCalendarID: {},
	leaseConstraintTarget:     {},
	leaseConstraintMaxLimit:   {},
}

type optionalInt64 struct {
	Set   bool
	Null  bool
	Value int64
}

func (o *optionalInt64) UnmarshalJSON(data []byte) error {
	o.Set = true

	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		o.Null = true
		return nil
	}

	var v int64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return fmt.Errorf("invalid integer value: %w", err)
	}

	o.Value = v

	return nil
}

type leaseProposalInput struct {
	Provider            Provider
	Account             string
	AllowedOps          []string
	ResourceConstraints map[string]string
	DurationSec         optionalInt64
	MaxCalls            optionalInt64
	WriteRequest        *leaseWriteRequestInput
}

type leaseProposalWriteBinding struct {
	op             string
	service        string
	httpMethod     string
	urlTemplate    string
	finalURL       string
	targetDisplay  string
	params         map[string]string
	requiredScopes []string
	bodyBytes      int
	targetSHA256   [sha256.Size]byte
	bodySHA256     [sha256.Size]byte
	previewSHA256  [sha256.Size]byte
	canonicalBody  []byte
}

func (wb *leaseProposalWriteBinding) clone() *leaseProposalWriteBinding {
	if wb == nil {
		return nil
	}

	cp := *wb
	cp.params = cloneStringMap(wb.params)
	cp.requiredScopes = cloneStringSlice(wb.requiredScopes)
	cp.canonicalBody = bytes.Clone(wb.canonicalBody)

	return &cp
}

func (wb *leaseProposalWriteBinding) wipe() {
	if wb == nil {
		return
	}

	clear(wb.targetSHA256[:])
	clear(wb.bodySHA256[:])
	clear(wb.previewSHA256[:])
	clear(wb.params)
	clear(wb.canonicalBody)
	wb.op = ""
	wb.service = ""
	wb.httpMethod = ""
	wb.urlTemplate = ""
	wb.finalURL = ""
	wb.targetDisplay = ""
	wb.canonicalBody = nil
	wb.params = nil
	wb.requiredScopes = nil
	wb.bodyBytes = 0
}

func (wb *leaseProposalWriteBinding) toActiveBinding() *leaseWriteBinding {
	if wb == nil {
		return nil
	}

	return &leaseWriteBinding{
		op:             wb.op,
		service:        wb.service,
		httpMethod:     wb.httpMethod,
		finalURL:       wb.finalURL,
		targetSHA256:   wb.targetSHA256,
		bodySHA256:     wb.bodySHA256,
		previewSHA256:  wb.previewSHA256,
		requiredScopes: cloneStringSlice(wb.requiredScopes),
	}
}

func (wb *leaseProposalWriteBinding) toHTTPPreview() *leaseWritePreviewHTTP {
	if wb == nil {
		return nil
	}

	params := cloneStringMap(wb.params)
	if params == nil {
		params = map[string]string{}
	}

	return &leaseWritePreviewHTTP{
		Op:             wb.op,
		HTTPMethod:     wb.httpMethod,
		URLTemplate:    wb.urlTemplate,
		Target:         wb.targetDisplay,
		Params:         params,
		RequiredScopes: cloneStringSlice(wb.requiredScopes),
		BodyBytes:      wb.bodyBytes,
		TargetSHA256:   hex.EncodeToString(wb.targetSHA256[:]),
		BodySHA256:     hex.EncodeToString(wb.bodySHA256[:]),
		PreviewSHA256:  hex.EncodeToString(wb.previewSHA256[:]),
		CanonicalBody:  string(wb.canonicalBody),
	}
}

type leaseWriteBinding struct {
	op             string
	service        string
	httpMethod     string
	finalURL       string
	targetSHA256   [sha256.Size]byte
	bodySHA256     [sha256.Size]byte
	previewSHA256  [sha256.Size]byte
	requiredScopes []string
}

func (wb *leaseWriteBinding) clone() *leaseWriteBinding {
	if wb == nil {
		return nil
	}

	cp := *wb
	cp.requiredScopes = cloneStringSlice(wb.requiredScopes)

	return &cp
}

func (wb *leaseWriteBinding) wipe() {
	if wb == nil {
		return
	}

	clear(wb.targetSHA256[:])
	clear(wb.bodySHA256[:])
	clear(wb.previewSHA256[:])
	wb.op = ""
	wb.service = ""
	wb.httpMethod = ""
	wb.finalURL = ""
	wb.requiredScopes = nil
}

type leaseProposalLookupResult struct {
	proposal     *leaseProposal
	grant        *vaultManifestGrantSummaryHTTP
	maxExpiresAt time.Time
}

type leaseProposal struct {
	pairingRef          []byte
	refHashHex          string
	proposalDigest      [sha256.Size]byte
	tenant              TenantKey
	clientID            string
	sid                 string
	callerScopes        []string
	provider            Provider
	account             string
	allowedOps          []string
	resourceConstraints map[string]string
	requestedDuration   time.Duration
	maxCalls            int64
	dataCategories      []string
	disclosureSummary   string
	writeBinding        *leaseProposalWriteBinding
	createdAt           time.Time
	expiresAt           time.Time
	activating          bool
}

func (p *leaseProposal) writePreviewHTTP() *leaseWritePreviewHTTP {
	if p == nil || p.writeBinding == nil {
		return nil
	}

	return p.writeBinding.toHTTPPreview()
}

func (p *leaseProposal) writeBodyBytes() int64 {
	if p == nil || p.writeBinding == nil {
		return 0
	}

	return int64(len(p.writeBinding.canonicalBody))
}

func (p *leaseProposal) wipe() {
	if p == nil {
		return
	}

	clear(p.pairingRef)
	clear(p.proposalDigest[:])
	p.pairingRef = nil
	p.writeBinding.wipe()
	p.writeBinding = nil
}

type ephemeralLeaseOffer struct {
	offerID             string
	pairingRefHash      string
	proposalDigest      [sha256.Size]byte
	tenant              TenantKey
	sessionID           string
	vaultID             []byte
	epoch               int64
	grantID             []byte
	generation          int64
	provider            Provider
	account             string
	clientID            string
	sid                 string
	callerScopes        []string
	requestedDuration   time.Duration
	maxCalls            int64
	allowedOps          []string
	resourceConstraints map[string]string
	writeBinding        *leaseWriteBinding
	ownerPub            grantseal.PublicKey
	blob                []byte
	blobDigest          [sha256.Size]byte
	binding             grantseal.GrantBinding
	bindingDigest       [sha256.Size]byte
	proposal            grantseal.OperationProposal
	transcriptBytes     []byte
	guestPriv           grantseal.PrivateKey
	guestPub            grantseal.PublicKey
	challenge           []byte
	offerExpiry         time.Time
	proposalExpiresAt   time.Time
	proposalLeaseCutoff time.Time
}

func (o *ephemeralLeaseOffer) wipe() {
	if o == nil {
		return
	}

	o.guestPriv = grantseal.PrivateKey{}
	clear(o.blob)
	clear(o.transcriptBytes)
	clear(o.challenge)
	clear(o.proposalDigest[:])
	o.blob = nil
	o.transcriptBytes = nil
	o.challenge = nil
	o.writeBinding.wipe()
	o.writeBinding = nil
}

type inFlightLeaseActivation struct {
	id         uint64
	tenant     TenantKey
	familyID   string
	vaultID    []byte
	grantID    []byte
	generation int64
	provider   Provider
	account    string
	cancel     context.CancelFunc
	aborted    bool
	done       chan struct{}
}

type activeLease struct {
	leaseID             string
	revision            uint64
	tenant              TenantKey
	clientID            string
	sid                 string
	grantID             []byte
	generation          int64
	vaultID             []byte
	epoch               int64
	provider            Provider
	account             string
	scopes              []string
	confirmedScopes     []string
	allowedOps          []string
	resourceConstraints map[string]string
	writeBinding        *leaseWriteBinding
	maxCalls            int64
	usedCalls           int64
	inFlight            int
	issuedAt            time.Time
	expiresAt           time.Time
	createdMono         time.Time
	maxLifetime         time.Duration
	accessToken         string
	revoked             bool
	publishing          bool
	inFlightCancels     map[uint64]context.CancelFunc
	inFlightDone        map[uint64]chan struct{}
}

func (l *activeLease) wipe() {
	if l == nil {
		return
	}

	l.accessToken = ""
	clear(l.grantID)
	clear(l.vaultID)
	l.writeBinding.wipe()
	l.writeBinding = nil
}

func (l *activeLease) cancelAllInFlight() []chan struct{} {
	if l == nil {
		return nil
	}

	waitChans := make([]chan struct{}, 0, len(l.inFlightDone))
	for _, cancelFn := range l.inFlightCancels {
		if cancelFn != nil {
			cancelFn()
		}
	}

	for _, ch := range l.inFlightDone {
		waitChans = append(waitChans, ch)
	}

	return waitChans
}

type leaseSummary struct {
	LeaseID             string            `json:"lease_id"`
	ClientID            string            `json:"client_id"`
	Provider            Provider          `json:"provider"`
	Account             string            `json:"account"`
	AllowedOps          []string          `json:"allowed_ops"`
	ResourceConstraints map[string]string `json:"resource_constraints"`
	MaxCalls            int64             `json:"max_calls"`
	UsedCalls           int64             `json:"used_calls"`
	IssuedAt            time.Time         `json:"issued_at"`
	ExpiresAt           time.Time         `json:"expires_at"`
	GrantID             string            `json:"grant_id"`
	Generation          int64             `json:"generation"`
	Rotated             bool              `json:"rotated,omitempty"`
}

func (l *activeLease) summary(rotated bool) leaseSummary {
	return leaseSummary{
		LeaseID:             l.leaseID,
		ClientID:            l.clientID,
		Provider:            l.provider,
		Account:             l.account,
		AllowedOps:          cloneStringSlice(l.allowedOps),
		ResourceConstraints: cloneStringMap(l.resourceConstraints),
		MaxCalls:            l.maxCalls,
		UsedCalls:           l.usedCalls,
		IssuedAt:            l.issuedAt,
		ExpiresAt:           l.expiresAt,
		GrantID:             encodeCanonicalBase64URL(l.grantID),
		Generation:          l.generation,
		Rotated:             rotated,
	}
}

type leaseGrantGenKey struct {
	tenant     TenantKey
	grantIDHex string
}

func makeLeaseGrantGenKey(tenant TenantKey, grantID []byte) leaseGrantGenKey {
	return leaseGrantGenKey{
		tenant:     tenant.normalized(),
		grantIDHex: hex.EncodeToString(grantID),
	}
}

type leaseManagerConfig struct {
	Environment                string
	ResourceURL                string
	BaseURL                    string
	LeaseStore                 LeaseStore
	VaultStore                 VaultStore
	GrantStore                 GrantStore
	OAuthAS                    *oauthAS
	Custody                    *guestCustodyEngine
	VaultGrants                *vaultGrantEngine
	Providers                  *providerFactory
	Catalog                    *googleReadCatalog
	WriteCatalog               *googleWriteCatalog
	Tools                      *toolRegistry
	EnableDelegatedLeaseWrites bool
	ReadOnly                   bool
	Now                        func() time.Time
	AuditDrainTimeout          time.Duration
}

type leaseManager struct {
	environment  string
	resourceURL  string
	baseURL      string
	leaseStore   LeaseStore
	vaultStore   VaultStore
	grantStore   GrantStore
	oauthAS      *oauthAS
	custody      *guestCustodyEngine
	vaultGrants  *vaultGrantEngine
	providers    *providerFactory
	catalog      *googleReadCatalog
	writeCatalog *googleWriteCatalog
	tools        *toolRegistry
	enableWrites bool
	readOnly     bool
	nowFn        func() time.Time

	mu                    sync.Mutex
	closed                bool
	nextSeq               uint64
	pendingWriteBodyBytes int64
	proposalsByRef        map[string]*leaseProposal
	proposalByFamily      map[string]string // familyID -> refHashHex
	activatingByFamily    map[string]*inFlightLeaseActivation
	offersByID            map[string]*ephemeralLeaseOffer
	leasesByFamily        map[string]*activeLease
	leasesByID            map[string]*activeLease
	inFlightAct           map[uint64]*inFlightLeaseActivation
	latestGrantGen        map[leaseGrantGenKey]int64
	auditCh               chan LeaseEventInput
	auditStop             chan struct{}
	auditDone             chan struct{}
	auditCancel           context.CancelFunc
	auditDrainTimeout     time.Duration
	testHookAfterExch     func(ctx context.Context)
}

func newLeaseManager(cfg leaseManagerConfig) *leaseManager {
	env := strings.TrimSpace(cfg.Environment)
	if env == "" {
		env = defaultCustodyEnvironment
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	drainTimeout := cfg.AuditDrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = leaseAuditShutdownTimeout
	}

	mgr := &leaseManager{
		environment:        env,
		resourceURL:        strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/"),
		baseURL:            strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		leaseStore:         cfg.LeaseStore,
		vaultStore:         cfg.VaultStore,
		grantStore:         cfg.GrantStore,
		oauthAS:            cfg.OAuthAS,
		custody:            cfg.Custody,
		vaultGrants:        cfg.VaultGrants,
		providers:          cfg.Providers,
		catalog:            cfg.Catalog,
		writeCatalog:       cfg.WriteCatalog,
		tools:              cfg.Tools,
		enableWrites:       cfg.EnableDelegatedLeaseWrites && !cfg.ReadOnly,
		readOnly:           cfg.ReadOnly,
		nowFn:              nowFn,
		proposalsByRef:     make(map[string]*leaseProposal),
		proposalByFamily:   make(map[string]string),
		activatingByFamily: make(map[string]*inFlightLeaseActivation),
		offersByID:         make(map[string]*ephemeralLeaseOffer),
		leasesByFamily:     make(map[string]*activeLease),
		leasesByID:         make(map[string]*activeLease),
		inFlightAct:        make(map[uint64]*inFlightLeaseActivation),
		latestGrantGen:     make(map[leaseGrantGenKey]int64),
		auditDrainTimeout:  drainTimeout,
	}

	if cfg.LeaseStore != nil {
		startLeaseAuditWorker(mgr)
	}

	return mgr
}

func (m *leaseManager) writesEnabled() bool {
	return m != nil &&
		m.enableWrites &&
		!m.readOnly &&
		m.writeCatalog != nil &&
		m.providers != nil &&
		m.providers.providerConfigured(ProviderGoogle)
}

func (m *leaseManager) setToolRegistry(tools *toolRegistry) {
	if m == nil {
		return
	}

	m.mu.Lock()
	m.tools = tools
	m.mu.Unlock()
}

// startLeaseAuditWorker launches the server-lifetime bounded async best-effort audit worker.
// It is stopped deterministically by leaseManager.Close rather than bound to a caller context.
var startLeaseAuditWorker = func(m *leaseManager) {
	workerCtx, workerCancel := context.WithCancel(grantPurgeContext{})
	m.auditCh = make(chan LeaseEventInput, leaseAuditQueueCap)
	m.auditStop = make(chan struct{})
	m.auditDone = make(chan struct{})
	m.auditCancel = workerCancel

	go m.runAuditWorker(workerCtx)
}

func (m *leaseManager) currentLeaseStore() LeaseStore {
	if m == nil {
		return nil
	}

	m.mu.Lock()
	store := m.leaseStore
	m.mu.Unlock()

	return store
}

func (m *leaseManager) now() time.Time {
	return m.nowFn().UTC()
}

func (m *leaseManager) isClosed() bool {
	if m == nil {
		return true
	}

	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()

	return closed
}

// Close cancels and wipes all RAM proposals, offers, active leases, and in-flight
// activations/dispatches, draining before returning.
func (m *leaseManager) Close() {
	if m == nil {
		return
	}

	m.mu.Lock()
	alreadyClosed := m.closed
	m.closed = true

	for refHash, prop := range m.proposalsByRef {
		m.deleteProposalLocked(refHash, prop)
	}

	m.pendingWriteBodyBytes = 0

	clear(m.proposalByFamily)
	clear(m.activatingByFamily)
	clear(m.latestGrantGen)

	for offerID, offer := range m.offersByID {
		offer.wipe()
		delete(m.offersByID, offerID)
	}

	var waitChans []chan struct{}

	for _, act := range m.inFlightAct {
		act.aborted = true
		if act.cancel != nil {
			act.cancel()
		}

		waitChans = append(waitChans, act.done)
	}

	for familyID, lease := range m.leasesByFamily {
		lease.revoked = true
		waitChans = append(waitChans, lease.cancelAllInFlight()...)
		lease.wipe()
		delete(m.leasesByFamily, familyID)
		delete(m.leasesByID, lease.leaseID)
	}

	auditStop := m.auditStop
	auditDone := m.auditDone
	auditCancel := m.auditCancel
	drainTimeout := m.auditDrainTimeout
	m.mu.Unlock()

	for _, ch := range waitChans {
		<-ch
	}

	if !alreadyClosed && auditStop != nil {
		close(auditStop)

		if drainTimeout <= 0 {
			drainTimeout = leaseAuditShutdownTimeout
		}

		// Bound the best-effort terminal audit worker join strictly by drainTimeout:
		// cancel the worker context and return immediately at the deadline instead of
		// blocking unconditionally on an uncooperative or lock-contended store write.
		timer := time.NewTimer(drainTimeout)
		defer timer.Stop()

		select {
		case <-auditDone:
		case <-timer.C:
		}

		if auditCancel != nil {
			auditCancel()
		}
	}
}

// Sweep removes and wipes expired RAM proposals, offers, and active leases.
func (m *leaseManager) Sweep(now time.Time) {
	if m == nil {
		return
	}

	nowUTC := now.UTC()

	var expiredEvents []LeaseEventInput

	m.mu.Lock()
	if !m.closed {
		expiredEvents = m.pruneLocked(nowUTC)
	}
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}
}

func (m *leaseManager) deleteProposalLocked(refHash string, prop *leaseProposal) {
	if prop != nil {
		m.pendingWriteBodyBytes -= prop.writeBodyBytes()
		if m.pendingWriteBodyBytes < 0 {
			m.pendingWriteBodyBytes = 0
		}

		if m.proposalByFamily[prop.sid] == refHash {
			delete(m.proposalByFamily, prop.sid)
		}

		prop.wipe()
	}

	delete(m.proposalsByRef, refHash)
}

func (m *leaseManager) pruneLocked(now time.Time) []LeaseEventInput {
	for refHash, prop := range m.proposalsByRef {
		if !prop.activating && !now.Before(prop.expiresAt) {
			m.deleteProposalLocked(refHash, prop)
		}
	}

	for offerID, offer := range m.offersByID {
		if !now.Before(offer.offerExpiry) {
			offer.wipe()
			delete(m.offersByID, offerID)
		}
	}

	var expiredEvents []LeaseEventInput

	for familyID, lease := range m.leasesByFamily {
		if lease.publishing {
			continue
		}

		if !now.Before(lease.expiresAt) || time.Since(lease.createdMono) >= lease.maxLifetime {
			ev := lease.auditEvent(now, LeaseEventExpired, "lease_expired")
			lease.revoked = true
			_ = lease.cancelAllInFlight()
			lease.wipe()
			delete(m.leasesByFamily, familyID)
			delete(m.leasesByID, lease.leaseID)

			expiredEvents = append(expiredEvents, ev)
		}
	}

	return expiredEvents
}

func (l *activeLease) auditEvent(at time.Time, kind LeaseEventKind, reason string) LeaseEventInput {
	return LeaseEventInput{
		At:        at.UTC(),
		LeaseID:   l.leaseID,
		Tenant:    l.tenant,
		FamilyID:  l.sid,
		ClientID:  l.clientID,
		Provider:  l.provider,
		Ops:       cloneStringSlice(l.allowedOps),
		ExpiresAt: l.expiresAt.UTC().Unix(),
		Calls:     l.usedCalls,
		Event:     kind,
		Reason:    reason,
	}
}

func (m *leaseManager) runAuditWorker(workerCtx context.Context) {
	defer close(m.auditDone)

	for {
		select {
		case ev := <-m.auditCh:
			m.writeBestEffortEvent(workerCtx, ev)
		case <-m.auditStop:
			for {
				if workerCtx.Err() != nil {
					return
				}

				select {
				case ev := <-m.auditCh:
					m.writeBestEffortEvent(workerCtx, ev)
				default:
					return
				}
			}
		}
	}
}

func (m *leaseManager) writeBestEffortEvent(workerCtx context.Context, ev LeaseEventInput) {
	if workerCtx.Err() != nil {
		return
	}

	store := m.currentLeaseStore()
	if store == nil {
		return
	}

	ctx, cancel := context.WithTimeout(workerCtx, leaseAuditWriteTimeout)
	defer cancel()

	_ = store.RecordLeaseEvent(ctx, ev)
}

func (m *leaseManager) recordBestEffortAudit(ev LeaseEventInput) {
	if m == nil || m.auditCh == nil || m.auditStop == nil {
		return
	}

	select {
	case <-m.auditStop:
		return
	default:
	}

	select {
	case m.auditCh <- ev:
	default:
		// Bounded queue full: drop best-effort terminal event rather than blocking revocation.
	}
}

// HasActiveLeaseForFamily reports whether familyID currently has a non-expired, non-revoked active lease in RAM.
func (m *leaseManager) HasActiveLeaseForFamily(familyID string) bool {
	if m == nil || !isCanonicalBrokerSessionID(familyID) {
		return false
	}

	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return false
	}

	lease, ok := m.leasesByFamily[familyID]
	if !ok || lease == nil || lease.publishing || lease.revoked {
		return false
	}

	return now.Before(lease.expiresAt) && time.Since(lease.createdMono) < lease.maxLifetime && lease.usedCalls < lease.maxCalls
}

// ActiveLeaseAllowedTools returns the set of MCP tool names authorized by familyID's active RAM lease.
func (m *leaseManager) ActiveLeaseAllowedTools(familyID string) map[string]struct{} {
	if m == nil || !isCanonicalBrokerSessionID(familyID) {
		return nil
	}

	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil
	}

	lease, ok := m.leasesByFamily[familyID]
	if !ok || lease == nil || lease.publishing || lease.revoked {
		return nil
	}

	if !now.Before(lease.expiresAt) || time.Since(lease.createdMono) >= lease.maxLifetime || lease.usedCalls >= lease.maxCalls {
		return nil
	}

	if lease.writeBinding != nil {
		if m.writesEnabled() {
			return map[string]struct{}{toolNameWorkitApply: {}}
		}

		return nil
	}

	allowed := make(map[string]struct{}, len(lease.allowedOps)+1)
	for _, op := range lease.allowedOps {
		if lease.provider == ProviderGoogle && m.catalog != nil {
			if _, isCatalogOp := m.catalog.lookup(op); isCatalogOp {
				allowed[toolNameWorkitRead] = struct{}{}
				continue
			}
		}

		allowed[op] = struct{}{}
	}

	return allowed
}

// CreateProposal validates and stores a short-lived RAM lease pairing proposal for an authenticated live broker family.
func (m *leaseManager) CreateProposal(
	ctx context.Context,
	claims TokenClaims,
	in leaseProposalInput,
) (*leaseProposal, string, error) {
	if m == nil || m.isClosed() {
		return nil, "", errLeaseEngineClosed
	}

	if !claims.IsBrokerIssued() || !isCanonicalBrokerSessionID(claims.SessionID) || strings.TrimSpace(claims.ClientID) == "" {
		return nil, "", errLeaseBrokerRequired
	}

	normTenant := claims.TenantKey().normalized()
	if err := normTenant.Validate(); err != nil {
		return nil, "", err
	}

	if m.oauthAS == nil {
		return nil, "", errLeaseFamilyInactive
	}

	live, liveErr := m.oauthAS.checkBrokerFamily(ctx, claims)
	if liveErr != nil {
		return nil, "", liveErr
	}

	if !live {
		return nil, "", errLeaseFamilyInactive
	}

	normAccount, canonicalOps, canonicalConstraints, duration, maxCalls, writeBinding, err := m.validateProposalInput(claims, in)
	if err != nil {
		return nil, "", err
	}

	refBytes := make([]byte, leasePairingRefBytes)
	if _, randErr := io.ReadFull(rand.Reader, refBytes); randErr != nil {
		return nil, "", fmt.Errorf("generate lease pairing reference: %w", randErr)
	}

	refEncoded := encodeCanonicalBase64URL(refBytes)
	refDigest := sha256.Sum256(refBytes)
	refHashHex := hex.EncodeToString(refDigest[:])

	now := m.now()
	expiresAt := now.Add(leaseProposalTTL)

	proposalDigest, err := computeLeaseProposalDigest(
		normTenant,
		claims.ClientID,
		claims.SessionID,
		in.Provider,
		normAccount,
		canonicalOps,
		canonicalConstraints,
		int64(duration/time.Second),
		maxCalls,
		now.Unix(),
		expiresAt.Unix(),
	)
	if err != nil {
		clear(refBytes)
		writeBinding.wipe()

		return nil, "", err
	}

	var (
		disclosure     string
		dataCategories []string
	)

	if writeBinding != nil {
		disclosure, dataCategories = buildLeaseWriteDisclosureSummary(claims.ClientID, normAccount, writeBinding, duration)
	} else {
		disclosure, dataCategories = buildLeaseDisclosureSummary(
			claims.ClientID,
			in.Provider,
			normAccount,
			canonicalOps,
			canonicalConstraints,
			duration,
			maxCalls,
		)
	}

	prop := &leaseProposal{
		pairingRef:          refBytes,
		refHashHex:          refHashHex,
		proposalDigest:      proposalDigest,
		tenant:              normTenant,
		clientID:            claims.ClientID,
		sid:                 claims.SessionID,
		callerScopes:        cloneStringSlice(claims.Scopes),
		provider:            in.Provider,
		account:             normAccount,
		allowedOps:          canonicalOps,
		resourceConstraints: canonicalConstraints,
		requestedDuration:   duration,
		maxCalls:            maxCalls,
		dataCategories:      dataCategories,
		disclosureSummary:   disclosure,
		writeBinding:        writeBinding,
		createdAt:           now,
		expiresAt:           expiresAt,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		prop.wipe()

		return nil, "", errLeaseEngineClosed
	}

	expiredEvents := m.pruneLocked(m.now())

	if _, hasProposal := m.proposalByFamily[claims.SessionID]; hasProposal {
		m.mu.Unlock()
		prop.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, "", errLeaseProposalConflict
	}

	if _, isActivating := m.activatingByFamily[claims.SessionID]; isActivating {
		m.mu.Unlock()
		prop.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, "", errLeaseProposalConflict
	}

	if _, hasLease := m.leasesByFamily[claims.SessionID]; hasLease {
		m.mu.Unlock()
		prop.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, "", errLeaseProposalConflict
	}

	if len(m.proposalsByRef)+len(m.activatingByFamily) >= leaseMaxRAMProposals {
		m.mu.Unlock()
		prop.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, "", errLeaseCapacityExceeded
	}

	propWriteBodyBytes := prop.writeBodyBytes()
	if propWriteBodyBytes > 0 && m.pendingWriteBodyBytes+propWriteBodyBytes > leaseMaxRAMWriteBodyBytes {
		m.mu.Unlock()
		prop.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, "", errLeaseCapacityExceeded
	}

	m.proposalsByRef[refHashHex] = prop
	m.proposalByFamily[claims.SessionID] = refHashHex
	m.pendingWriteBodyBytes += propWriteBodyBytes
	snapshot := cloneLeaseProposal(prop)
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	return snapshot, refEncoded, nil
}

func cloneLeaseProposal(p *leaseProposal) *leaseProposal {
	if p == nil {
		return nil
	}

	return &leaseProposal{
		refHashHex:          p.refHashHex,
		proposalDigest:      p.proposalDigest,
		tenant:              p.tenant,
		clientID:            p.clientID,
		sid:                 p.sid,
		callerScopes:        cloneStringSlice(p.callerScopes),
		provider:            p.provider,
		account:             p.account,
		allowedOps:          cloneStringSlice(p.allowedOps),
		resourceConstraints: cloneStringMap(p.resourceConstraints),
		requestedDuration:   p.requestedDuration,
		maxCalls:            p.maxCalls,
		dataCategories:      cloneStringSlice(p.dataCategories),
		disclosureSummary:   p.disclosureSummary,
		writeBinding:        p.writeBinding.clone(),
		createdAt:           p.createdAt,
		expiresAt:           p.expiresAt,
	}
}

func decodeStrictLeaseProposalCreateRequest(raw []byte) (leaseProposalCreateHTTPRequest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: empty proposal payload", errLeaseProposalInvalid)
	}

	val, err := parseStrictJSONValue(trimmed)
	if err != nil {
		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: invalid strict json: %w", errLeaseProposalInvalid, err)
	}

	obj, ok := val.(map[string]any)
	if !ok {
		return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: proposal payload must be a JSON object", errLeaseProposalInvalid)
	}

	for key := range obj {
		switch key {
		case custodyConstraintProvider, custodyConstraintAccount, "allowed_ops", "resource_constraints", "duration_s", "max_calls", "write_request":
		default:
			return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: unsupported field %q", errLeaseProposalInvalid, key)
		}
	}

	var req leaseProposalCreateHTTPRequest

	if rawProv, has := obj[custodyConstraintProvider]; has {
		provStr, isStr := rawProv.(string)
		if !isStr {
			return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: provider must be a string", errLeaseProposalInvalid)
		}

		req.Provider = Provider(provStr)
	}

	if rawAcct, has := obj[custodyConstraintAccount]; has {
		acctStr, isStr := rawAcct.(string)
		if !isStr {
			return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: account must be a string", errLeaseProposalInvalid)
		}

		req.Account = acctStr
	}

	if rawOps, has := obj["allowed_ops"]; has && rawOps != nil {
		opsArr, isArr := rawOps.([]any)
		if !isArr {
			return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: allowed_ops must be a string array", errLeaseProposalInvalid)
		}

		ops := make([]string, 0, len(opsArr))
		for _, item := range opsArr {
			opStr, isStr := item.(string)
			if !isStr {
				return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: allowed_ops entries must be strings", errLeaseProposalInvalid)
			}

			ops = append(ops, opStr)
		}

		req.AllowedOps = ops
	}

	if rawConstraints, has := obj["resource_constraints"]; has && rawConstraints != nil {
		cObj, isObj := rawConstraints.(map[string]any)
		if !isObj {
			return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: resource_constraints must be a string map", errLeaseProposalInvalid)
		}

		constraints := make(map[string]string, len(cObj))
		for k, v := range cObj {
			vStr, isStr := v.(string)
			if !isStr {
				return leaseProposalCreateHTTPRequest{}, fmt.Errorf("%w: resource_constraints[%q] must be a string", errLeaseProposalInvalid, k)
			}

			constraints[k] = vStr
		}

		req.ResourceConstraints = constraints
	}

	if rawDur, has := obj["duration_s"]; has {
		parsedDur, durErr := parseStrictOptionalInt64(rawDur, "duration_s")
		if durErr != nil {
			return leaseProposalCreateHTTPRequest{}, durErr
		}

		req.DurationS = parsedDur
	}

	if rawCalls, has := obj["max_calls"]; has {
		parsedCalls, callsErr := parseStrictOptionalInt64(rawCalls, "max_calls")
		if callsErr != nil {
			return leaseProposalCreateHTTPRequest{}, callsErr
		}

		req.MaxCalls = parsedCalls
	}

	if rawWrite, has := obj["write_request"]; has {
		wr, wrErr := parseStrictLeaseWriteRequest(rawWrite)
		if wrErr != nil {
			return leaseProposalCreateHTTPRequest{}, wrErr
		}

		req.WriteRequest = wr
	}

	return req, nil
}

func parseStrictOptionalInt64(raw any, field string) (optionalInt64, error) {
	if raw == nil {
		return optionalInt64{Set: true, Null: true}, nil
	}

	num, ok := raw.(json.Number)
	if !ok {
		return optionalInt64{}, fmt.Errorf("%w: %s must be an integer", errLeaseProposalInvalid, field)
	}

	parsed, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return optionalInt64{}, fmt.Errorf("%w: %s must be an integer", errLeaseProposalInvalid, field)
	}

	return optionalInt64{Set: true, Value: parsed}, nil
}

func parseStrictLeaseWriteRequest(raw any) (*leaseWriteRequestInput, error) {
	wObj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: write_request must be a JSON object", errLeaseProposalInvalid)
	}

	for key := range wObj {
		switch key {
		case leaseFieldWriteOp, leaseFieldWriteArgs, leaseFieldWriteBody:
		default:
			return nil, fmt.Errorf("%w: unsupported field %q in write_request", errLeaseProposalInvalid, key)
		}
	}

	rawOp, hasOp := wObj[leaseFieldWriteOp]
	opStr, isOpStr := rawOp.(string)

	if !hasOp || !isOpStr || strings.TrimSpace(opStr) == "" || opStr != strings.TrimSpace(opStr) {
		return nil, fmt.Errorf("%w: write_request.op must be a canonical non-blank string", errLeaseProposalInvalid)
	}

	rawBody, hasBody := wObj[leaseFieldWriteBody]
	bodyObj, isBodyObj := rawBody.(map[string]any)

	if !hasBody || !isBodyObj {
		return nil, fmt.Errorf("%w: write_request.body must be a JSON object", errLeaseProposalInvalid)
	}

	var argsObj map[string]any

	if rawArgs, hasArgs := wObj[leaseFieldWriteArgs]; hasArgs {
		parsedArgs, isArgsObj := rawArgs.(map[string]any)
		if !isArgsObj {
			return nil, fmt.Errorf("%w: write_request.args must be a JSON object when provided", errLeaseProposalInvalid)
		}

		argsObj = parsedArgs
	}

	return &leaseWriteRequestInput{
		Op:   opStr,
		Args: argsObj,
		Body: bodyObj,
	}, nil
}

func (m *leaseManager) validateProposalInput(
	claims TokenClaims,
	in leaseProposalInput,
) (string, []string, map[string]string, time.Duration, int64, *leaseProposalWriteBinding, error) {
	if in.WriteRequest != nil {
		return m.validateWriteProposalInput(claims, in)
	}

	if err := in.Provider.Validate(); err != nil {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: %w", errLeaseProposalInvalid, err)
	}

	normAccount := normalizeAccount(in.Account)
	if normAccount == "" || strings.Contains(normAccount, "://") {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: single valid account is required", errLeaseProposalInvalid)
	}

	durationSec := int64(leaseMaxDurationSec)

	if in.DurationSec.Set {
		if in.DurationSec.Null {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: duration_s must be between 1 and %d", errLeaseProposalInvalid, leaseMaxDurationSec)
		}

		durationSec = in.DurationSec.Value
	}

	if durationSec < 1 || durationSec > leaseMaxDurationSec {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: duration_s must be between 1 and %d", errLeaseProposalInvalid, leaseMaxDurationSec)
	}

	maxCalls := int64(leaseDefaultMaxCalls)

	if in.MaxCalls.Set {
		if in.MaxCalls.Null {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: max_calls must be between 1 and %d", errLeaseProposalInvalid, leaseMaxCallsCap)
		}

		maxCalls = in.MaxCalls.Value
	}

	if maxCalls < 1 || maxCalls > leaseMaxCallsCap {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: max_calls must be between 1 and %d", errLeaseProposalInvalid, leaseMaxCallsCap)
	}

	if len(in.AllowedOps) == 0 || len(in.AllowedOps) > leaseMaxAllowedOps {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: allowed_ops must contain between 1 and %d read-only ops", errLeaseProposalInvalid, leaseMaxAllowedOps)
	}

	seenOps := make(map[string]struct{}, len(in.AllowedOps))
	canonicalOps := make([]string, 0, len(in.AllowedOps))

	for _, rawOp := range in.AllowedOps {
		op := strings.TrimSpace(rawOp)
		if op == "" || op != rawOp || strings.Contains(op, "://") {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: invalid op identifier %q", errLeaseProposalInvalid, rawOp)
		}

		if !m.isAllowedLeaseOp(in.Provider, op) {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: operation %q is not permitted for delegated read-only leases", errLeaseProposalInvalid, op)
		}

		if _, dup := seenOps[op]; dup {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: duplicate operation %q", errLeaseProposalInvalid, op)
		}

		seenOps[op] = struct{}{}
		canonicalOps = append(canonicalOps, op)
	}

	sort.Strings(canonicalOps)

	constraints := make(map[string]string, len(in.ResourceConstraints)+2)
	constraints[custodyConstraintProvider] = string(in.Provider)
	constraints[custodyConstraintAccount] = normAccount

	for rawKey, rawVal := range in.ResourceConstraints {
		if _, ok := leaseAllowedConstraintKeys[rawKey]; !ok {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: unsupported resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		val := strings.TrimSpace(rawVal)
		if val == "" || val != rawVal || len(val) > maxConstraintValueBytes {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: invalid value for resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		if containsDisallowedConstraintChars(val) || containsGenericURL(val) {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: disallowed characters or URL in resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		switch rawKey {
		case custodyConstraintProvider:
			if val != string(in.Provider) {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: provider constraint mismatch", errLeaseProposalInvalid)
			}
		case custodyConstraintAccount:
			if normalizeAccount(val) != normAccount {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: account constraint mismatch", errLeaseProposalInvalid)
			}
		case leaseConstraintMaxLimit:
			parsed, parseErr := strconv.ParseInt(val, 10, 64)
			if parseErr != nil || parsed < 1 || parsed > leaseMaxCallsCap || strconv.FormatInt(parsed, 10) != val {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: max_limit must be canonical integer 1..%d", errLeaseProposalInvalid, leaseMaxCallsCap)
			}

			constraints[rawKey] = val
		case leaseConstraintFolder:
			if !isCanonicalLeaseIdentifier(val) {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: folder constraint must be a canonical identifier", errLeaseProposalInvalid)
			}

			constraints[rawKey] = val
		case leaseConstraintLabel:
			if !isCanonicalLeaseLabel(val) {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: label constraint must be a canonical label identifier", errLeaseProposalInvalid)
			}

			constraints[rawKey] = val
		default:
			constraints[rawKey] = val
		}
	}

	if err := m.validateProposalConstraintsForOps(in.Provider, canonicalOps, constraints); err != nil {
		return "", nil, nil, 0, 0, nil, err
	}

	return normAccount, canonicalOps, constraints, time.Duration(durationSec) * time.Second, maxCalls, nil, nil
}

func (m *leaseManager) validateWriteProposalInput(
	claims TokenClaims,
	in leaseProposalInput,
) (string, []string, map[string]string, time.Duration, int64, *leaseProposalWriteBinding, error) {
	if m.readOnly {
		return "", nil, nil, 0, 0, nil, errLeaseReadOnly
	}

	if !m.writesEnabled() {
		return "", nil, nil, 0, 0, nil, errLeaseWriteDisabled
	}

	if !claims.HasScope(scopeWrite) {
		return "", nil, nil, 0, 0, nil, errInsufficientScope
	}

	if in.Provider != ProviderGoogle {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: delegated write leases are permitted for google only", errLeaseProposalInvalid)
	}

	normAccount := normalizeAccount(in.Account)
	if normAccount == "" || strings.Contains(normAccount, "://") {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: single valid account is required", errLeaseProposalInvalid)
	}

	durationSec := int64(leaseMaxDurationSec)

	if in.DurationSec.Set {
		if in.DurationSec.Null {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: duration_s must be between 1 and %d", errLeaseProposalInvalid, leaseMaxDurationSec)
		}

		durationSec = in.DurationSec.Value
	}

	if durationSec < 1 || durationSec > leaseMaxDurationSec {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: duration_s must be between 1 and %d", errLeaseProposalInvalid, leaseMaxDurationSec)
	}

	if in.MaxCalls.Set {
		if in.MaxCalls.Null || in.MaxCalls.Value != 1 {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: single-write delegated leases require max_calls=1", errLeaseProposalInvalid)
		}
	}

	prepared, prepErr := prepareCompiledWrite(m.writeCatalog, in.WriteRequest.Op, in.WriteRequest.Args, in.WriteRequest.Body, nil)
	if prepErr != nil {
		msg := "invalid compiled write_request"
		if failResp, ok := prepErr.payload.(applyFailureResponse); ok && strings.TrimSpace(failResp.Error.Message) != "" {
			msg = failResp.Error.Message
		}

		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: %s", errLeaseProposalInvalid, msg)
	}

	if len(prepared.compactedBody) > leaseMaxWriteBodyBytes {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: delegated lease write body exceeds 64 KiB complete-review limit", errLeaseProposalInvalid)
	}

	mcpReqBytes, envErr := estimateCompactApplyMCPRequestBytes(
		prepared.op.ID,
		prepared.validatedArgs,
		prepared.compactedBody,
		normAccount,
	)
	if envErr != nil {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: estimate apply request size: %w", errLeaseProposalInvalid, envErr)
	}

	if mcpReqBytes > maxMCPRequestBodySize {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: matching workit_apply MCP request exceeds 1 MiB request limit", errLeaseProposalInvalid)
	}

	if len(in.AllowedOps) != 1 || in.AllowedOps[0] != prepared.op.ID {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: allowed_ops must contain only the single matching write_request.op %q", errLeaseProposalInvalid, prepared.op.ID)
	}

	for rawKey, rawVal := range in.ResourceConstraints {
		val := strings.TrimSpace(rawVal)
		if val == "" || val != rawVal || len(val) > maxConstraintValueBytes || containsDisallowedConstraintChars(val) || containsGenericURL(val) {
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: invalid value for resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		switch rawKey {
		case custodyConstraintProvider:
			if val != string(ProviderGoogle) {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: provider constraint mismatch", errLeaseProposalInvalid)
			}
		case custodyConstraintAccount:
			if normalizeAccount(val) != normAccount {
				return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: account constraint mismatch", errLeaseProposalInvalid)
			}
		default:
			return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: resource constraint %q is not permitted on single-write proposals", errLeaseProposalInvalid, rawKey)
		}
	}

	targetSHA256, bodySHA256, previewSHA256, hashErr := computeLeaseWriteHashes(normAccount, prepared)
	if hashErr != nil {
		return "", nil, nil, 0, 0, nil, fmt.Errorf("%w: compute write preview binding: %w", errLeaseProposalInvalid, hashErr)
	}

	targetDisplay := strings.TrimPrefix(prepared.finalURL, "https://")
	targetHex := hex.EncodeToString(targetSHA256[:])
	bodyHex := hex.EncodeToString(bodySHA256[:])
	previewHex := hex.EncodeToString(previewSHA256[:])

	constraints := map[string]string{
		custodyConstraintProvider:         string(ProviderGoogle),
		custodyConstraintAccount:          normAccount,
		leaseConstraintWriteOp:            prepared.op.ID,
		leaseConstraintWriteTargetSHA256:  targetHex,
		leaseConstraintWriteBodySHA256:    bodyHex,
		leaseConstraintWritePreviewSHA256: previewHex,
	}

	writeBinding := &leaseProposalWriteBinding{
		op:             prepared.op.ID,
		service:        prepared.op.Service,
		httpMethod:     prepared.op.HTTPMethod,
		urlTemplate:    prepared.op.urlTemplate(),
		finalURL:       prepared.finalURL,
		targetDisplay:  targetDisplay,
		params:         cloneStringMap(prepared.validatedArgs),
		requiredScopes: cloneStringSlice(prepared.op.Scopes),
		bodyBytes:      len(prepared.compactedBody),
		targetSHA256:   targetSHA256,
		bodySHA256:     bodySHA256,
		previewSHA256:  previewSHA256,
		canonicalBody:  bytes.Clone(prepared.compactedBody),
	}

	return normAccount, []string{prepared.op.ID}, constraints, time.Duration(durationSec) * time.Second, 1, writeBinding, nil
}

func estimateCompactApplyMCPRequestBytes(
	opID string,
	validatedParams map[string]string,
	compactedBody []byte,
	normAccount string,
) (int, error) {
	applyArgs := struct {
		Op      string            `json:"op"`
		Args    map[string]string `json:"args,omitempty"`
		Body    json.RawMessage   `json:"body"`
		Account string            `json:"account,omitempty"`
		DryRun  bool              `json:"dry_run"`
	}{
		Op:      opID,
		Args:    validatedParams,
		Body:    json.RawMessage(compactedBody),
		Account: normAccount,
		DryRun:  false,
	}

	req := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  struct {
			Name      string `json:"name"`
			Arguments any    `json:"arguments"`
		} `json:"params"`
	}{
		JSONRPC: leaseJSONRPCVersion,
		ID:      1,
		Method:  "tools/call",
	}
	req.Params.Name = toolNameWorkitApply
	req.Params.Arguments = applyArgs

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(req); err != nil {
		return 0, fmt.Errorf("encode compact apply mcp envelope: %w", err)
	}

	return len(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func computeLeaseWriteHashes(
	normAccount string,
	prepared *preparedCompiledWrite,
) ([sha256.Size]byte, [sha256.Size]byte, [sha256.Size]byte, error) {
	targetSHA := sha256.Sum256([]byte(prepared.op.HTTPMethod + " " + prepared.finalURL))
	bodySHA := sha256.Sum256(prepared.compactedBody)

	framed, err := grantseal.EncodeFields(
		[]byte(leaseWritePreviewDigestDomain),
		[]byte(ProviderGoogle),
		[]byte(normAccount),
		[]byte(prepared.op.ID),
		[]byte(prepared.op.HTTPMethod),
		[]byte(prepared.finalURL),
		bodySHA[:],
	)
	if err != nil {
		return [sha256.Size]byte{}, [sha256.Size]byte{}, [sha256.Size]byte{}, fmt.Errorf("encode write preview digest: %w", err)
	}

	previewSHA := sha256.Sum256(framed)

	return targetSHA, bodySHA, previewSHA, nil
}

func buildLeaseWriteDisclosureSummary(
	clientID string,
	account string,
	wb *leaseProposalWriteBinding,
	duration time.Duration,
) (string, []string) {
	categories := []string{
		fmt.Sprintf("Explicit single Google Workspace write: %s (%s)", wb.op, wb.httpMethod),
	}

	summary := fmt.Sprintf(
		"Explicit one-write approval only (max 1 call) for broker client %s on google account %s: op %s (%s %s), max %ds (<=1h; shortened by token/grant/session expiry; single dispatch only; no automatic retry; no unattended renewal). App op constraints may be narrower than provider OAuth permissions.",
		clientID,
		account,
		wb.op,
		wb.httpMethod,
		wb.targetDisplay,
		int64(duration/time.Second),
	)

	return summary, categories
}

func (m *leaseManager) isAllowedLeaseOp(provider Provider, op string) bool {
	if isForbiddenLeaseTool(op) || op == toolDriveRead {
		return false
	}

	if m.writeCatalog != nil {
		if _, isWrite := m.writeCatalog.lookup(op); isWrite {
			return false
		}
	}

	switch provider {
	case ProviderGoogle:
		if _, ok := allowedGoogleDedicatedReadTools[op]; ok {
			return true
		}

		if m.catalog != nil {
			if _, ok := m.catalog.lookup(op); ok {
				return true
			}
		}

		return false
	case ProviderM365:
		_, ok := allowedM365ReadTools[op]
		return ok
	default:
		return false
	}
}

func isForbiddenLeaseTool(name string) bool {
	switch name {
	case toolNameWorkitApply,
		toolNameWorkitDescribe,
		toolNameWorkitRead,
		toolNameWorkitLeaseRequest,
		leaseForbiddenConnStatus,
		leaseForbiddenConnProvider,
		leaseForbiddenDoctor,
		leaseForbiddenGmailSend,
		leaseForbiddenCalCreate,
		leaseForbiddenArtifactFetch,
		leaseForbiddenArtifactUp,
		leaseForbiddenDocxInspect,
		leaseForbiddenDocxReplace:
		return true
	default:
		return false
	}
}

func containsDisallowedConstraintChars(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}

	return false
}

func containsGenericURL(s string) bool {
	lower := strings.ToLower(s)

	return strings.Contains(lower, "://") ||
		strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(lower, "file:") ||
		strings.HasPrefix(lower, "ftp:")
}

func computeLeaseProposalDigest(
	tenant TenantKey,
	clientID string,
	sid string,
	provider Provider,
	account string,
	allowedOps []string,
	constraints map[string]string,
	durationSec int64,
	maxCalls int64,
	createdAtSec int64,
	expiresAtSec int64,
) ([sha256.Size]byte, error) {
	opsFields := make([][]byte, len(allowedOps))
	for i, op := range allowedOps {
		opsFields[i] = []byte(op)
	}

	encodedOps, err := grantseal.EncodeFields(opsFields...)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("encode proposal ops: %w", err)
	}

	keys := make([]string, 0, len(constraints))
	for k := range constraints {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	pairFields := make([][]byte, 0, len(keys))
	for _, k := range keys {
		pairBytes, pairErr := grantseal.EncodeFields([]byte(k), []byte(constraints[k]))
		if pairErr != nil {
			return [sha256.Size]byte{}, fmt.Errorf("encode proposal constraint: %w", pairErr)
		}

		pairFields = append(pairFields, pairBytes)
	}

	encodedConstraints, err := grantseal.EncodeFields(pairFields...)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("encode proposal constraints: %w", err)
	}

	var durBuf, callsBuf, createdBuf, expBuf [8]byte
	binary.BigEndian.PutUint64(durBuf[:], uint64(durationSec))      //nolint:gosec // Validated positive.
	binary.BigEndian.PutUint64(callsBuf[:], uint64(maxCalls))       //nolint:gosec // Validated positive.
	binary.BigEndian.PutUint64(createdBuf[:], uint64(createdAtSec)) //nolint:gosec // Validated positive.
	binary.BigEndian.PutUint64(expBuf[:], uint64(expiresAtSec))     //nolint:gosec // Validated positive.

	framed, err := grantseal.EncodeFields(
		[]byte(leaseProposalDigestDomain),
		[]byte(tenant.Issuer),
		[]byte(tenant.Subject),
		[]byte(clientID),
		[]byte(sid),
		[]byte(provider),
		[]byte(account),
		encodedOps,
		encodedConstraints,
		durBuf[:],
		callsBuf[:],
		createdBuf[:],
		expBuf[:],
	)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("encode lease proposal digest: %w", err)
	}

	return sha256.Sum256(framed), nil
}

func describeLeaseDataCategories(provider Provider, allowedOps []string) []string {
	seen := make(map[string]struct{}, len(allowedOps))
	out := make([]string, 0, len(allowedOps))

	add := func(cat string) {
		if _, ok := seen[cat]; ok {
			return
		}

		seen[cat] = struct{}{}
		out = append(out, cat)
	}

	for _, op := range allowedOps {
		switch {
		case op == toolGmailSearch:
			add("Gmail message search results (message and thread IDs)")
		case op == toolGmailGet:
			add("Gmail message headers, snippets, and contents")
		case op == toolDriveList || op == toolDriveSearch:
			add("Google Drive file listings and metadata")
		case op == toolDriveGet:
			add("Google Drive file metadata and sharing details")
		case op == toolCalendarListEvents:
			add("Google Calendar events")
		case op == toolM365OutlookSearch:
			add("Microsoft 365 Outlook message search results")
		case op == toolM365OutlookGet:
			add("Microsoft 365 Outlook message contents and headers")
		case op == toolM365CalendarEvents:
			add("Microsoft 365 Calendar events")
		case op == toolM365CalendarFreeBusy:
			add("Microsoft 365 Calendar free/busy availability")
		case strings.HasPrefix(op, "gmail."):
			add("Gmail messages, threads, drafts, and labels")
		case strings.HasPrefix(op, "drive."):
			add("Google Drive files, folders, comments, and permissions")
		case strings.HasPrefix(op, "calendar."):
			add("Google Calendar lists, events, and ACL metadata")
		case strings.HasPrefix(op, "docs."):
			add("Google Docs document contents")
		case strings.HasPrefix(op, "sheets."):
			add("Google Sheets spreadsheet metadata and cell values")
		case strings.HasPrefix(op, "slides."):
			add("Google Slides presentation contents")
		case strings.HasPrefix(op, "tasks."):
			add("Google Tasks lists and task items")
		case strings.HasPrefix(op, "people."):
			add("Google Contacts and directory profiles")
		default:
			add(fmt.Sprintf("%s read-only workspace data (%s)", provider, op))
		}
	}

	sort.Strings(out)

	return out
}

func buildLeaseDisclosureSummary(
	clientID string,
	provider Provider,
	account string,
	allowedOps []string,
	constraints map[string]string,
	duration time.Duration,
	maxCalls int64,
) (string, []string) {
	extraKeys := make([]string, 0, len(constraints))
	for k := range constraints {
		if k == custodyConstraintProvider || k == custodyConstraintAccount {
			continue
		}

		extraKeys = append(extraKeys, k+"="+constraints[k])
	}

	sort.Strings(extraKeys)

	constraintText := "single account only"
	if len(extraKeys) > 0 {
		constraintText = strings.Join(extraKeys, ", ")
	}

	categories := describeLeaseDataCategories(provider, allowedOps)

	summary := fmt.Sprintf(
		"Broker client %s will receive read-only results for [%s] from %s account %s: ops [%s], constraints (%s), up to %d calls, max %ds (<=1h; shortened by token/grant/session expiry; no writes; no unattended renewal).",
		clientID,
		strings.Join(categories, "; "),
		provider,
		account,
		strings.Join(allowedOps, ", "),
		constraintText,
		maxCalls,
		int64(duration/time.Second),
	)

	return summary, categories
}

func (m *leaseManager) lookupProposalLocked(tenant TenantKey, rawRefBytes []byte, now time.Time) (*leaseProposal, bool) {
	if len(rawRefBytes) != leasePairingRefBytes {
		return nil, false
	}

	refDigest := sha256.Sum256(rawRefBytes)
	refHashHex := hex.EncodeToString(refDigest[:])

	prop, ok := m.proposalsByRef[refHashHex]
	if !ok || prop == nil {
		return nil, false
	}

	if subtle.ConstantTimeCompare(prop.pairingRef, rawRefBytes) != 1 {
		return nil, false
	}

	if prop.tenant != tenant.normalized() || !now.Before(prop.expiresAt) || prop.activating {
		return nil, false
	}

	return prop, true
}

// LookupProposal resolves a RAM pairing reference for the authenticated vault browser owner.
func (m *leaseManager) LookupProposal(
	ctx context.Context,
	sess vaultSession,
	rawRefBytes []byte,
) (leaseProposalLookupResult, error) {
	if m == nil || m.isClosed() {
		return leaseProposalLookupResult{}, errLeaseEngineClosed
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return leaseProposalLookupResult{}, errLeaseEngineClosed
	}

	now := m.now()
	expiredEvents := m.pruneLocked(now)
	prop, ok := m.lookupProposalLocked(sess.Tenant, rawRefBytes, now)

	var snapshot *leaseProposal
	if ok {
		snapshot = cloneLeaseProposal(prop)
	}
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	if !ok {
		return leaseProposalLookupResult{}, errLeaseProposalNotFound
	}

	if snapshot.writeBinding != nil {
		if m.readOnly {
			return leaseProposalLookupResult{}, errLeaseReadOnly
		}

		if !m.writesEnabled() {
			return leaseProposalLookupResult{}, errLeaseWriteDisabled
		}

		if !slices.Contains(snapshot.callerScopes, scopeWrite) {
			return leaseProposalLookupResult{}, errInsufficientScope
		}
	}

	familyExpiry, live, famErr := m.checkFamilyExpiry(ctx, snapshot.tenant, snapshot.sid, snapshot.clientID, snapshot.callerScopes)
	if famErr != nil {
		return leaseProposalLookupResult{}, famErr
	}

	if !live {
		m.RevokeByFamily(snapshot.sid, "family_inactive")
		return leaseProposalLookupResult{}, errLeaseFamilyInactive
	}

	grantSummary, err := m.findMatchingVaultGrantSummary(ctx, sess.Tenant, snapshot.provider, snapshot.account)
	if err != nil {
		return leaseProposalLookupResult{proposal: snapshot}, err
	}

	proposalLeaseCutoff := minTime(
		snapshot.createdAt.Add(snapshot.requestedDuration),
		snapshot.createdAt.Add(leaseMaxDuration),
	)
	maxLeaseExpiry := minTime(
		proposalLeaseCutoff,
		familyExpiry,
		grantSummary.ExpiresAt,
	)
	maxExpiresAt := time.Unix(maxLeaseExpiry.Unix(), 0).UTC()
	freshNow := m.now()

	if maxExpiresAt.Unix() <= freshNow.Unix() || !maxExpiresAt.After(freshNow) {
		return leaseProposalLookupResult{}, errLeaseLifetimeExpired
	}

	return leaseProposalLookupResult{
		proposal:     snapshot,
		grant:        grantSummary,
		maxExpiresAt: maxExpiresAt,
	}, nil
}

func (m *leaseManager) findMatchingVaultGrantSummary(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (*vaultManifestGrantSummaryHTTP, error) {
	if m.vaultStore == nil || m.grantStore == nil {
		return nil, errMissingVaultStore
	}

	vaultRec, err := m.vaultStore.GetVaultByOwner(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("load vault for lease lookup: %w", err)
	}

	head, err := m.grantStore.GetGrantByAccount(ctx, tenant, provider, account)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			return nil, errGrantNotFound
		}

		return nil, fmt.Errorf("load matching vault grant: %w", err)
	}

	if head.Mode != CustodyVault || !bytes.Equal(head.VaultID, vaultRec.VaultID) || head.Epoch != vaultRec.Epoch {
		return nil, errGrantVersionConflict
	}

	summary := &vaultManifestGrantSummaryHTTP{
		GrantID:     encodeCanonicalBase64URL(head.GrantID),
		Provider:    head.Provider,
		Account:     account,
		Generation:  head.Generation,
		State:       head.State,
		Revision:    head.Revision,
		Epoch:       head.Epoch,
		ExpiresAt:   time.Unix(head.ExpiresAt, 0).UTC(),
		BlobHash:    encodeCanonicalBase64URL(head.BlobHash),
		BindingHash: encodeCanonicalBase64URL(head.BindingHash),
	}

	if head.PendingUntil != nil {
		t := time.Unix(*head.PendingUntil, 0).UTC()
		summary.PendingUntil = &t
	}

	return summary, nil
}

func (m *leaseManager) checkFamilyExpiry(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
) (time.Time, bool, error) {
	if m.oauthAS == nil || m.oauthAS.stateStore == nil {
		return time.Time{}, false, errLeaseFamilyInactive
	}

	expStore, ok := m.oauthAS.stateStore.(oauthFamilyExpiryStore)
	if !ok {
		return time.Time{}, false, fmt.Errorf("%w: authoritative family expiry unavailable", errBrokerSessionUnavailable)
	}

	expiry, live, err := expStore.liveOAuthFamilyExpiry(ctx, tenant, familyID, clientID, scopes, m.oauthAS.nowFn)
	if err != nil || !live {
		return time.Time{}, false, err
	}

	if expiry.IsZero() {
		return time.Time{}, false, fmt.Errorf("%w: authoritative family expiry is zero", errBrokerSessionUnavailable)
	}

	return expiry.UTC(), true, nil
}

// CreateProposalOffer mints an ephemeral one-shot X-Wing guest offer (<=60s) bound to immutable Q
// for an active lease pairing proposal and verified browser vault session.
func (m *leaseManager) CreateProposalOffer(
	ctx context.Context,
	sess vaultSession,
	rawRefBytes []byte,
	grantID []byte,
	expectedEpoch int64,
	expectedRevision int64,
) (leaseOfferHTTPResponse, error) {
	if m == nil || m.custody == nil || m.custody.isClosed() || m.isClosed() {
		return leaseOfferHTTPResponse{}, errLeaseEngineClosed
	}

	now := m.now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return leaseOfferHTTPResponse{}, errLeaseEngineClosed
	}

	expiredEvents := m.pruneLocked(now)
	prop, ok := m.lookupProposalLocked(sess.Tenant, rawRefBytes, now)

	var snapshot *leaseProposal
	if ok {
		snapshot = cloneLeaseProposal(prop)
	}
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	if !ok {
		return leaseOfferHTTPResponse{}, errLeaseProposalNotFound
	}

	if snapshot.writeBinding != nil {
		if m.readOnly {
			return leaseOfferHTTPResponse{}, errLeaseReadOnly
		}

		if !m.writesEnabled() {
			return leaseOfferHTTPResponse{}, errLeaseWriteDisabled
		}

		if !slices.Contains(snapshot.callerScopes, scopeWrite) {
			return leaseOfferHTTPResponse{}, errInsufficientScope
		}
	}

	familyExpiry, live, famErr := m.checkFamilyExpiry(ctx, snapshot.tenant, snapshot.sid, snapshot.clientID, snapshot.callerScopes)
	if famErr != nil {
		return leaseOfferHTTPResponse{}, famErr
	}

	if !live {
		m.RevokeByFamily(snapshot.sid, "family_inactive")
		return leaseOfferHTTPResponse{}, errLeaseFamilyInactive
	}

	grantData, grantErr := m.loadVerifiedVaultGrantForLeaseOffer(ctx, sess.Tenant, snapshot, grantID, expectedEpoch, expectedRevision, now)
	if grantErr != nil {
		return leaseOfferHTTPResponse{}, grantErr
	}

	if snapshot.writeBinding != nil && !hasConfirmedGoogleScope(grantData.binding.ConfirmedScopes, snapshot.writeBinding.requiredScopes) {
		return leaseOfferHTTPResponse{}, &leaseWriteScopeError{
			code:    applyErrMissingScope,
			service: snapshot.writeBinding.service,
			msg:     "Connected Google vault grant lacks a confirmed write scope for this operation.",
			hint:    writeScopeRemediationHint(snapshot.writeBinding.service),
		}
	}

	vaultRec := grantData.vaultRec
	ownerPub := grantData.ownerPub
	head := grantData.head
	body := grantData.body
	binding := grantData.binding
	blobDigest := grantData.blobDigest
	bindingDigest := grantData.bindingDigest

	// Compute upper-bound lease deadline Q.Deadline clamped by immutable proposal cutoff
	// (provider access token cutoff is additionally enforced at approval).
	proposalLeaseCutoff := minTime(
		snapshot.createdAt.Add(snapshot.requestedDuration),
		snapshot.createdAt.Add(leaseMaxDuration),
	)

	qDeadline := minTime(
		proposalLeaseCutoff,
		now.Add(snapshot.requestedDuration),
		now.Add(leaseMaxDuration),
		time.Unix(head.ExpiresAt, 0).UTC(),
		time.Unix(int64(binding.ExpiresAt), 0).UTC(), //nolint:gosec // Validated positive timestamp.
		familyExpiry,
	)
	if !qDeadline.After(now) || qDeadline.Unix() <= now.Unix() {
		return leaseOfferHTTPResponse{}, errLeaseLifetimeExpired
	}

	offerExpiry := minTime(now.Add(leaseOfferTTL), snapshot.expiresAt, sess.ExpiresAt, qDeadline)
	if !offerExpiry.After(now) || offerExpiry.Unix() <= now.Unix() {
		return leaseOfferHTTPResponse{}, errLeaseProposalNotFound
	}

	qProposal := grantseal.OperationProposal{
		Action:              leaseActionApprove,
		ClientID:            snapshot.clientID,
		SID:                 snapshot.sid,
		AllowedOps:          cloneStringSlice(snapshot.allowedOps),
		ResourceConstraints: cloneStringMap(snapshot.resourceConstraints),
		MaxCalls:            uint64(snapshot.maxCalls), //nolint:gosec // Validated 1..100.
		Deadline:            uint64(qDeadline.Unix()),  //nolint:gosec // Validated > now > 0.
		RequestHash:         snapshot.proposalDigest,
	}

	guestPriv, guestPub, err := grantseal.GenerateKeyPair()
	if err != nil {
		return leaseOfferHTTPResponse{}, fmt.Errorf("generate ephemeral lease guest keypair: %w", err)
	}

	challenge, err := randomBytes32()
	if err != nil {
		return leaseOfferHTTPResponse{}, err
	}

	offerIDBytesBuf, err := randomBytes32()
	if err != nil {
		return leaseOfferHTTPResponse{}, err
	}

	offerID := encodeCanonicalBase64URL(offerIDBytesBuf)
	offerExpirySec := uint64(offerExpiry.Unix()) //nolint:gosec // Validated > now > 0.

	transcript := grantseal.GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigest,
		Proposal:       qProposal,
		BootID:         cloneBytes(m.custody.bootID),
		Challenge:      challenge,
		GuestPublicKey: guestPub,
		OfferExpiry:    offerExpirySec,
	}

	transcriptBytes, err := transcript.MarshalBinary()
	if err != nil {
		return leaseOfferHTTPResponse{}, fmt.Errorf("%w: marshal lease offer transcript: %w", errCustodyOfferInvalid, err)
	}

	offerSig, err := grantseal.SignOffer(m.custody.signerKey, m.custody.signerID, transcriptBytes)
	if err != nil {
		return leaseOfferHTTPResponse{}, fmt.Errorf("sign lease guest offer: %w", err)
	}

	if m.vaultGrants != nil && m.vaultGrants.isAdmissionBlocked(sess.Tenant, head.GrantID) {
		clear(challenge)
		clear(transcriptBytes)

		return leaseOfferHTTPResponse{}, errGrantCASConflict
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)

		return leaseOfferHTTPResponse{}, errLeaseEngineClosed
	}

	// Confirm the pairing proposal is still live and unconsumed.
	if _, stillOK := m.lookupProposalLocked(sess.Tenant, rawRefBytes, now); !stillOK {
		m.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)

		return leaseOfferHTTPResponse{}, errLeaseProposalNotFound
	}

	if len(m.offersByID) >= leaseMaxRAMOffers {
		m.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)

		return leaseOfferHTTPResponse{}, errLeaseCapacityExceeded
	}

	m.offersByID[offerID] = &ephemeralLeaseOffer{
		offerID:             offerID,
		pairingRefHash:      snapshot.refHashHex,
		proposalDigest:      snapshot.proposalDigest,
		tenant:              sess.Tenant,
		sessionID:           sess.SessionID,
		vaultID:             cloneBytes(vaultRec.VaultID),
		epoch:               vaultRec.Epoch,
		grantID:             cloneBytes(head.GrantID),
		generation:          head.Generation,
		provider:            head.Provider,
		account:             snapshot.account,
		clientID:            snapshot.clientID,
		sid:                 snapshot.sid,
		callerScopes:        cloneStringSlice(snapshot.callerScopes),
		requestedDuration:   snapshot.requestedDuration,
		maxCalls:            snapshot.maxCalls,
		allowedOps:          cloneStringSlice(snapshot.allowedOps),
		resourceConstraints: cloneStringMap(snapshot.resourceConstraints),
		writeBinding:        snapshot.writeBinding.toActiveBinding(),
		ownerPub:            ownerPub,
		blob:                cloneBytes(body.Blob),
		blobDigest:          blobDigest,
		binding:             binding,
		bindingDigest:       bindingDigest,
		proposal:            cloneOperationProposal(qProposal),
		transcriptBytes:     transcriptBytes,
		guestPriv:           guestPriv,
		guestPub:            guestPub,
		challenge:           cloneBytes(challenge),
		offerExpiry:         offerExpiry,
		proposalExpiresAt:   snapshot.expiresAt,
		proposalLeaseCutoff: proposalLeaseCutoff,
	}
	m.mu.Unlock()

	return leaseOfferHTTPResponse{
		OfferID:        offerID,
		GrantID:        encodeCanonicalBase64URL(head.GrantID),
		Generation:     head.Generation,
		BootID:         encodeCanonicalBase64URL(m.custody.bootID),
		Challenge:      encodeCanonicalBase64URL(challenge),
		GuestPublicKey: encodeCanonicalBase64URL(guestPub.Bytes()),
		OfferExpiry:    offerExpirySec,
		SignerID:       encodeCanonicalBase64URL(offerSig.SignerID),
		OfferSignature: encodeCanonicalBase64URL(offerSig.Signature),
		Proposal: custodyProposalHTTP{
			Action:              qProposal.Action,
			ClientID:            qProposal.ClientID,
			SID:                 qProposal.SID,
			AllowedOps:          cloneStringSlice(qProposal.AllowedOps),
			ResourceConstraints: cloneStringMap(qProposal.ResourceConstraints),
			MaxCalls:            qProposal.MaxCalls,
			Deadline:            qProposal.Deadline,
			RequestHash:         encodeCanonicalBase64URL(qProposal.RequestHash[:]),
		},
	}, nil
}

// ApproveLease atomically consumes the pairing proposal and one-shot offer, opens DEK & D,
// runs ONE serialized provider refresh exchange (committing any Tier 1B rotation atomically),
// rechecks live family/grant/vault state, durably binds the family + records the issued audit
// event, and publishes the single RAM-only access-token lease for that family.
func (m *leaseManager) ApproveLease(
	ctx context.Context,
	sess vaultSession,
	rawRefBytes []byte,
	offerID string,
	expectedEpoch int64,
	guestFrame []byte,
) (leaseSummary, error) {
	if m == nil || m.custody == nil || m.vaultGrants == nil || m.custody.isClosed() || m.isClosed() {
		return leaseSummary{}, errLeaseEngineClosed
	}

	offer, act, actCtx, releaseAct, popErr := m.consumeProposalAndOffer(ctx, sess, rawRefBytes, offerID, expectedEpoch)
	if popErr != nil {
		return leaseSummary{}, popErr
	}
	defer releaseAct()
	defer offer.wipe()

	dek, err := grantseal.OpenGuestUse(offer.guestPriv, guestFrame, offer.transcriptBytes)
	if err != nil {
		return leaseSummary{}, fmt.Errorf("%w: open lease guest frame: %w", errCustodyOfferInvalid, err)
	}
	defer clear(dek)

	// Destroy ephemeral guest private key immediately after decapsulation.
	offer.guestPriv = grantseal.PrivateKey{}

	refreshBytes, innerBinding, err := grantseal.OpenGrantWithDEK(dek, offer.blob)
	if err != nil {
		return leaseSummary{}, fmt.Errorf("%w: open sealed grant: %w", errCustodyOfferInvalid, err)
	}
	defer clear(refreshBytes)

	// Discard DEK immediately after opening D.
	clear(dek)

	ownerDigest := offer.ownerPub.Digest()
	if innerBinding.Environment != m.environment ||
		innerBinding.ResourceURL != m.resourceURL ||
		innerBinding.Issuer != offer.tenant.Issuer ||
		innerBinding.Subject != offer.tenant.Subject ||
		innerBinding.Mode != grantseal.ModeVault ||
		!bytes.Equal(innerBinding.VaultID, offer.vaultID) ||
		innerBinding.Epoch != uint64(offer.epoch) || //nolint:gosec // Validated positive epoch.
		!bytes.Equal(innerBinding.GrantID, offer.grantID) ||
		int64(innerBinding.Generation) != offer.generation || //nolint:gosec // Validated positive generation.
		innerBinding.Provider != string(offer.provider) ||
		normalizeAccount(innerBinding.Account) != offer.account ||
		subtle.ConstantTimeCompare(innerBinding.OwnerPublicKeyHash[:], ownerDigest[:]) != 1 {
		return leaseSummary{}, errGrantVersionConflict
	}

	if offer.writeBinding != nil {
		if m.readOnly {
			return leaseSummary{}, errLeaseReadOnly
		}

		if !m.writesEnabled() {
			return leaseSummary{}, errLeaseWriteDisabled
		}

		if !slices.Contains(offer.callerScopes, scopeWrite) {
			return leaseSummary{}, errInsufficientScope
		}

		if !hasConfirmedGoogleScope(innerBinding.ConfirmedScopes, offer.writeBinding.requiredScopes) {
			return leaseSummary{}, &leaseWriteScopeError{
				code:    applyErrMissingScope,
				service: offer.writeBinding.service,
				msg:     "Connected Google vault grant lacks a confirmed write scope for this operation.",
				hint:    writeScopeRemediationHint(offer.writeBinding.service),
			}
		}
	}

	vaultOffer := &ephemeralVaultOffer{
		tenant:        offer.tenant,
		vaultID:       offer.vaultID,
		epoch:         offer.epoch,
		grantID:       offer.grantID,
		generation:    offer.generation,
		provider:      offer.provider,
		account:       offer.account,
		ownerPub:      offer.ownerPub,
		blobDigest:    offer.blobDigest,
		bindingDigest: offer.bindingDigest,
	}

	accessToken, accessExpiry, finalBinding, finalGen, rotated, err := m.vaultGrants.exchangeAndPersistVaultGrant(
		actCtx,
		vaultOffer,
		innerBinding,
		string(refreshBytes),
		act.id,
	)

	// Discard refresh token immediately after provider exchange.
	clear(refreshBytes)

	if err != nil {
		if offer.writeBinding != nil && errors.Is(err, errGoogleRefreshInvalidScope) {
			return leaseSummary{}, &leaseWriteScopeError{
				code:    applyErrGrantChanged,
				service: offer.writeBinding.service,
				msg:     "Google OAuth refresh returned an invalid scope claim; write lease was not issued.",
				hint:    writeScopeRemediationHint(offer.writeBinding.service),
			}
		}

		return leaseSummary{}, err
	}

	defer func() {
		accessToken = ""
	}()

	if offer.writeBinding != nil && !hasConfirmedGoogleScope(finalBinding.ConfirmedScopes, offer.writeBinding.requiredScopes) {
		return leaseSummary{}, &leaseWriteScopeError{
			code:    applyErrGrantChanged,
			service: offer.writeBinding.service,
			msg:     "Google OAuth refresh narrowed the granted scopes below what this write requires; write lease was not issued.",
			hint:    writeScopeRemediationHint(offer.writeBinding.service),
		}
	}

	m.mu.Lock()
	afterExchHook := m.testHookAfterExch
	m.mu.Unlock()

	if afterExchHook != nil {
		afterExchHook(actCtx)
	}

	return m.reverifyAndPublishLease(actCtx, offer, act, accessToken, accessExpiry, finalBinding, finalGen, rotated)
}

type verifiedLeaseOfferGrant struct {
	vaultRec      VaultRecord
	ownerPub      grantseal.PublicKey
	head          GrantHead
	body          VaultGrantBody
	binding       grantseal.GrantBinding
	blobDigest    [sha256.Size]byte
	bindingDigest [sha256.Size]byte
}

func (m *leaseManager) loadVerifiedVaultGrantForLeaseOffer(
	ctx context.Context,
	tenant TenantKey,
	snapshot *leaseProposal,
	grantID []byte,
	expectedEpoch int64,
	expectedRevision int64,
	now time.Time,
) (verifiedLeaseOfferGrant, error) {
	vaultRec, err := m.vaultStore.GetVaultByOwner(ctx, tenant)
	if err != nil {
		return verifiedLeaseOfferGrant{}, fmt.Errorf("load vault for lease offer: %w", err)
	}

	if vaultRec.Epoch != expectedEpoch || vaultRec.Revision != expectedRevision {
		return verifiedLeaseOfferGrant{}, errVaultCASConflict
	}

	ownerPub, err := grantseal.ParsePublicKey(vaultRec.RecipientPK)
	if err != nil {
		return verifiedLeaseOfferGrant{}, errInvalidVaultRecord
	}

	head, err := m.grantStore.GetGrant(ctx, tenant, grantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			return verifiedLeaseOfferGrant{}, errCustodyGrantDeleted
		}

		return verifiedLeaseOfferGrant{}, fmt.Errorf("load vault grant head for lease offer: %w", err)
	}

	ownerDigest := ownerPub.Digest()
	if head.Mode != CustodyVault ||
		!bytes.Equal(head.VaultID, vaultRec.VaultID) ||
		head.Epoch != vaultRec.Epoch ||
		head.Provider != snapshot.provider ||
		!bytes.Equal(head.RecipientHash, ownerDigest[:]) {
		return verifiedLeaseOfferGrant{}, errGrantVersionConflict
	}

	if head.State != GrantStateCurrent {
		return verifiedLeaseOfferGrant{}, fmt.Errorf("%w: grant state %q cannot issue lease", errGrantCASConflict, head.State)
	}

	if head.ExpiresAt <= now.Unix() {
		return verifiedLeaseOfferGrant{}, errGrantExpired
	}

	body, err := m.vaultStore.GetVaultGrant(ctx, tenant, grantID)
	if err != nil {
		return verifiedLeaseOfferGrant{}, fmt.Errorf("load vault grant body for lease offer: %w", err)
	}

	receipt := grantseal.Receipt{
		SignerID:  body.SignerID,
		Signature: body.Receipt,
	}
	if verifyErr := grantseal.VerifyReceipt(m.custody.trustSet, receipt, body.Blob); verifyErr != nil {
		return verifiedLeaseOfferGrant{}, fmt.Errorf("%w: stored receipt invalid: %w", errCustodyOfferInvalid, verifyErr)
	}

	binding, blobDigest, err := grantseal.InspectGrant(body.Blob)
	if err != nil {
		return verifiedLeaseOfferGrant{}, fmt.Errorf("%w: inspect vault grant: %w", errCustodyOfferInvalid, err)
	}

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		return verifiedLeaseOfferGrant{}, fmt.Errorf("%w: %w", errCustodyOfferInvalid, err)
	}

	if binding.Mode != grantseal.ModeVault ||
		!bytes.Equal(binding.VaultID, vaultRec.VaultID) ||
		binding.Epoch != uint64(vaultRec.Epoch) || //nolint:gosec // Validated positive epoch.
		binding.Environment != m.environment ||
		binding.ResourceURL != m.resourceURL ||
		binding.Issuer != tenant.Issuer ||
		binding.Subject != tenant.Subject ||
		!bytes.Equal(binding.GrantID, head.GrantID) ||
		int64(binding.Generation) != head.Generation || //nolint:gosec // Validated positive generation.
		binding.Provider != string(head.Provider) ||
		normalizeAccount(binding.Account) != snapshot.account ||
		subtle.ConstantTimeCompare(binding.OwnerPublicKeyHash[:], ownerDigest[:]) != 1 ||
		!bytes.Equal(head.BlobHash, blobDigest[:]) ||
		!bytes.Equal(head.BindingHash, bindingDigest[:]) {
		return verifiedLeaseOfferGrant{}, errGrantVersionConflict
	}

	if int64(binding.ExpiresAt) <= now.Unix() { //nolint:gosec // Validated positive timestamp.
		return verifiedLeaseOfferGrant{}, errGrantExpired
	}

	acctHead, err := m.grantStore.GetGrantByAccount(ctx, tenant, head.Provider, snapshot.account)
	if err != nil || !bytes.Equal(acctHead.GrantID, head.GrantID) {
		return verifiedLeaseOfferGrant{}, errGrantVersionConflict
	}

	return verifiedLeaseOfferGrant{
		vaultRec:      vaultRec,
		ownerPub:      ownerPub,
		head:          head,
		body:          body,
		binding:       binding,
		blobDigest:    blobDigest,
		bindingDigest: bindingDigest,
	}, nil
}

func (m *leaseManager) reverifyAndPublishLease(
	actCtx context.Context,
	offer *ephemeralLeaseOffer,
	act *inFlightLeaseActivation,
	accessToken string,
	accessExpiry time.Time,
	finalBinding grantseal.GrantBinding,
	finalGen int64,
	rotated bool,
) (leaseSummary, error) {
	if actCtx.Err() != nil || m.isActivationAborted(act) || m.vaultGrants.isRetiringOrClosed(offer.tenant, offer.grantID) {
		return leaseSummary{}, errLeaseFamilyInactive
	}

	if offer.writeBinding != nil {
		if m.readOnly {
			return leaseSummary{}, errLeaseReadOnly
		}

		if !m.writesEnabled() {
			return leaseSummary{}, errLeaseWriteDisabled
		}

		if !slices.Contains(offer.callerScopes, scopeWrite) {
			return leaseSummary{}, errInsufficientScope
		}

		if !hasConfirmedGoogleScope(finalBinding.ConfirmedScopes, offer.writeBinding.requiredScopes) {
			return leaseSummary{}, &leaseWriteScopeError{
				code:    applyErrGrantChanged,
				service: offer.writeBinding.service,
				msg:     "Google OAuth refresh narrowed the granted scopes below what this write requires; write lease was not issued.",
				hint:    writeScopeRemediationHint(offer.writeBinding.service),
			}
		}
	}

	// Re-check live broker family + authoritative expiry after provider refresh exchange.
	familyExpiry, live, famErr := m.checkFamilyExpiry(actCtx, offer.tenant, offer.sid, offer.clientID, offer.callerScopes)
	if famErr != nil {
		return leaseSummary{}, famErr
	}

	if !live {
		return leaseSummary{}, errLeaseFamilyInactive
	}

	// Re-verify vault epoch and grant generation/state before publication.
	curVault, vErr := m.vaultStore.GetVaultByOwner(actCtx, offer.tenant)
	if vErr != nil || !bytes.Equal(curVault.VaultID, offer.vaultID) || curVault.Epoch != offer.epoch {
		return leaseSummary{}, errVaultCASConflict
	}

	curHead, hErr := m.grantStore.GetGrant(actCtx, offer.tenant, offer.grantID)
	if hErr != nil {
		if errors.Is(hErr, errGrantNotFound) {
			return leaseSummary{}, errCustodyGrantDeleted
		}

		return leaseSummary{}, fmt.Errorf("re-verify grant head before lease publish: %w", hErr)
	}

	if curHead.Mode != CustodyVault ||
		curHead.State != GrantStateCurrent ||
		!bytes.Equal(curHead.VaultID, offer.vaultID) ||
		curHead.Epoch != offer.epoch ||
		curHead.Generation != finalGen {
		return leaseSummary{}, errGrantCASConflict
	}

	now := m.now()

	if !now.Before(offer.proposalExpiresAt) {
		return leaseSummary{}, errLeaseProposalNotFound
	}

	if !now.Before(offer.offerExpiry) {
		return leaseSummary{}, errLeaseOfferNotFound
	}

	if accessExpiry.IsZero() {
		return leaseSummary{}, errLeaseLifetimeExpired
	}

	providerCutoff := accessExpiry.UTC().Add(-leaseAccessTokenSafetyBuf)
	grantCutoff := minTime(
		time.Unix(curHead.ExpiresAt, 0).UTC(),
		time.Unix(int64(finalBinding.ExpiresAt), 0).UTC(), //nolint:gosec // Validated positive timestamp.
	)
	signedQDeadline := time.Unix(int64(offer.proposal.Deadline), 0).UTC() //nolint:gosec // Validated positive timestamp.

	expiresAt := minTime(
		offer.proposalLeaseCutoff,
		signedQDeadline,
		now.Add(offer.requestedDuration),
		now.Add(leaseMaxDuration),
		providerCutoff,
		grantCutoff,
		familyExpiry,
	)
	if !expiresAt.After(now) || expiresAt.Unix() <= now.Unix() {
		return leaseSummary{}, errLeaseLifetimeExpired
	}

	leaseIDBytesBuf := make([]byte, leaseIDBytes)
	if _, randErr := io.ReadFull(rand.Reader, leaseIDBytesBuf); randErr != nil {
		return leaseSummary{}, fmt.Errorf("generate lease id: %w", randErr)
	}

	leaseID := encodeCanonicalBase64URL(leaseIDBytesBuf)

	effectiveScopes := cloneStringSlice(finalBinding.RequestedScopes)
	if len(finalBinding.ConfirmedScopes) > 0 {
		effectiveScopes = cloneStringSlice(finalBinding.ConfirmedScopes)
	}

	grantKey := makeLeaseGrantGenKey(offer.tenant, offer.grantID)

	placeholder := &activeLease{
		leaseID:             leaseID,
		tenant:              offer.tenant,
		clientID:            offer.clientID,
		sid:                 offer.sid,
		grantID:             cloneBytes(offer.grantID),
		generation:          finalGen,
		vaultID:             cloneBytes(offer.vaultID),
		epoch:               offer.epoch,
		provider:            offer.provider,
		account:             offer.account,
		scopes:              effectiveScopes,
		confirmedScopes:     cloneStringSlice(finalBinding.ConfirmedScopes),
		allowedOps:          cloneStringSlice(offer.allowedOps),
		resourceConstraints: cloneStringMap(offer.resourceConstraints),
		writeBinding:        offer.writeBinding.clone(),
		maxCalls:            offer.maxCalls,
		usedCalls:           0,
		issuedAt:            now,
		expiresAt:           expiresAt,
		createdMono:         time.Now(),
		maxLifetime:         expiresAt.Sub(now),
		publishing:          true,
		inFlightCancels:     make(map[uint64]context.CancelFunc),
		inFlightDone:        make(map[uint64]chan struct{}),
	}

	// Atomically promote activating family reservation to publishing placeholder under authority lock.
	m.mu.Lock()
	lockNow := m.now()

	if m.closed || act.aborted || actCtx.Err() != nil || m.vaultGrants.isRetiringOrClosed(offer.tenant, offer.grantID) {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseFamilyInactive
	}

	if curAct, hasAct := m.activatingByFamily[offer.sid]; !hasAct || curAct != act {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseFamilyInactive
	}

	if latestGen, hasLatest := m.latestGrantGen[grantKey]; hasLatest && latestGen > finalGen {
		m.mu.Unlock()
		return leaseSummary{}, errGrantCASConflict
	}

	if !lockNow.Before(offer.proposalExpiresAt) || !lockNow.Before(expiresAt) || lockNow.Unix() >= expiresAt.Unix() || time.Since(placeholder.createdMono) >= placeholder.maxLifetime {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseLifetimeExpired
	}

	if _, exists := m.leasesByFamily[offer.sid]; exists {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseProposalConflict
	}

	if len(m.leasesByFamily)+len(m.activatingByFamily) > leaseMaxRAMActive {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseCapacityExceeded
	}

	m.nextSeq++
	placeholder.revision = m.nextSeq

	delete(m.activatingByFamily, offer.sid)
	m.leasesByFamily[offer.sid] = placeholder
	m.leasesByID[leaseID] = placeholder
	m.mu.Unlock()

	cleanupPlaceholder := func() {
		m.mu.Lock()
		if cur, ok := m.leasesByFamily[offer.sid]; ok && cur == placeholder {
			delete(m.leasesByFamily, offer.sid)
		}

		if cur, ok := m.leasesByID[leaseID]; ok && cur == placeholder {
			delete(m.leasesByID, leaseID)
		}

		placeholder.wipe()
		m.mu.Unlock()
	}

	// Atomically persist BindLeaseFamily + RecordLeaseEvent(issued). FAIL cleanly if this fails!
	issuedEvent := LeaseEventInput{
		At:        now,
		LeaseID:   leaseID,
		Tenant:    offer.tenant,
		FamilyID:  offer.sid,
		ClientID:  offer.clientID,
		Provider:  offer.provider,
		Ops:       cloneStringSlice(offer.allowedOps),
		ExpiresAt: expiresAt.Unix(),
		Calls:     0,
		Event:     LeaseEventIssued,
		Reason:    "approved",
	}

	store := m.currentLeaseStore()
	if store == nil {
		cleanupPlaceholder()
		return leaseSummary{}, errMissingLeaseStore
	}

	if bindErr := store.BindLeaseFamilyAndRecordEvent(actCtx, offer.sid, now, issuedEvent); bindErr != nil {
		cleanupPlaceholder()
		return leaseSummary{}, fmt.Errorf("%w: %w", errLeaseAuditRequired, bindErr)
	}

	// Publish into RAM under authority lock ONLY if not closed/aborted/revoked/rotated/expired mid-bind.
	return m.finalizeLeasePublication(actCtx, offer, act, placeholder, grantKey, finalGen, expiresAt, accessToken, rotated)
}

func (m *leaseManager) finalizeLeasePublication(
	actCtx context.Context,
	offer *ephemeralLeaseOffer,
	act *inFlightLeaseActivation,
	placeholder *activeLease,
	grantKey leaseGrantGenKey,
	finalGen int64,
	expiresAt time.Time,
	accessToken string,
	rotated bool,
) (leaseSummary, error) {
	leaseID := placeholder.leaseID

	// Canonical lock ordering: lockSealedGrant -> leaseManager.mu (consistent with
	// exchangeAndPersistVaultGrant: credentialLock -> lockSealedGrant -> leaseManager.mu).
	// Holding lockSealedGrant across the authoritative GrantHead re-read and RAM promotion
	// eliminates the commit-to-notification gap with concurrent grant replacements.
	var unlockGrant func()
	if m.vaultGrants != nil && m.vaultGrants.connections != nil {
		unlockGrant = m.vaultGrants.connections.lockSealedGrant(offer.grantID)
	}

	vaultChangedDuringBind := false
	headChangedDuringBind := false

	var headExpiresAt int64

	if actCtx.Err() == nil {
		if m.vaultStore != nil {
			curVault, vErr := m.vaultStore.GetVaultByOwner(actCtx, offer.tenant)
			if vErr != nil || !bytes.Equal(curVault.VaultID, offer.vaultID) || curVault.Epoch != offer.epoch {
				vaultChangedDuringBind = true
			}
		}

		if !vaultChangedDuringBind && m.grantStore != nil {
			curHead, hErr := m.grantStore.GetGrant(actCtx, offer.tenant, offer.grantID)
			if hErr != nil ||
				curHead.Mode != CustodyVault ||
				curHead.State != GrantStateCurrent ||
				!bytes.Equal(curHead.VaultID, offer.vaultID) ||
				curHead.Epoch != offer.epoch ||
				curHead.Generation != finalGen {
				headChangedDuringBind = true
			} else {
				headExpiresAt = curHead.ExpiresAt
			}
		}
	}

	m.mu.Lock()
	pubNow := m.now()
	expiredDuringBind := (headExpiresAt > 0 && headExpiresAt <= pubNow.Unix()) ||
		!pubNow.Before(expiresAt) ||
		pubNow.Unix() >= expiresAt.Unix() ||
		!pubNow.Before(offer.proposalExpiresAt) ||
		time.Since(placeholder.createdMono) >= placeholder.maxLifetime
	rotatedDuringBind := vaultChangedDuringBind || headChangedDuringBind || m.latestGrantGen[grantKey] > finalGen
	revokedDuringBind := m.closed || act.aborted || placeholder.revoked || actCtx.Err() != nil || m.vaultGrants.isRetiringOrClosed(offer.tenant, offer.grantID)

	if expiredDuringBind || rotatedDuringBind || revokedDuringBind {
		if cur, ok := m.leasesByFamily[offer.sid]; ok && cur == placeholder {
			delete(m.leasesByFamily, offer.sid)
		}

		if cur, ok := m.leasesByID[leaseID]; ok && cur == placeholder {
			delete(m.leasesByID, leaseID)
		}

		placeholder.revoked = true
		placeholder.wipe()
		m.mu.Unlock()

		if unlockGrant != nil {
			unlockGrant()
		}

		return leaseSummary{}, m.recordFailedActivationAudit(pubNow, offer, leaseID, expiresAt, expiredDuringBind, rotatedDuringBind)
	}

	placeholder.accessToken = accessToken
	placeholder.publishing = false
	summary := placeholder.summary(rotated)
	m.mu.Unlock()

	if unlockGrant != nil {
		unlockGrant()
	}

	return summary, nil
}

func (m *leaseManager) recordFailedActivationAudit(
	pubNow time.Time,
	offer *ephemeralLeaseOffer,
	leaseID string,
	expiresAt time.Time,
	expiredDuringBind bool,
	rotatedDuringBind bool,
) error {
	ev := LeaseEventInput{
		At:        pubNow,
		LeaseID:   leaseID,
		Tenant:    offer.tenant,
		FamilyID:  offer.sid,
		ClientID:  offer.clientID,
		Provider:  offer.provider,
		Ops:       cloneStringSlice(offer.allowedOps),
		ExpiresAt: expiresAt.Unix(),
		Calls:     0,
	}

	switch {
	case expiredDuringBind:
		ev.Event = LeaseEventExpired
		ev.Reason = "expired_during_activation"
		m.recordBestEffortAudit(ev)

		return errLeaseLifetimeExpired
	case rotatedDuringBind:
		ev.Event = LeaseEventRevoked
		ev.Reason = "grant_rotated"
		m.recordBestEffortAudit(ev)

		return errGrantCASConflict
	default:
		ev.Event = LeaseEventRevoked
		ev.Reason = "revoked_during_activation"
		m.recordBestEffortAudit(ev)

		return errLeaseFamilyInactive
	}
}

func (m *leaseManager) consumeProposalAndOffer(
	ctx context.Context,
	sess vaultSession,
	rawRefBytes []byte,
	offerID string,
	expectedEpoch int64,
) (*ephemeralLeaseOffer, *inFlightLeaseActivation, context.Context, func(), error) {
	if len(rawRefBytes) != leasePairingRefBytes {
		return nil, nil, nil, nil, errLeaseProposalNotFound
	}

	refDigest := sha256.Sum256(rawRefBytes)
	refHashHex := hex.EncodeToString(refDigest[:])

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, nil, nil, errLeaseEngineClosed
	}

	now := m.now()
	expiredEvents := m.pruneLocked(now)

	offer, ok := m.offersByID[offerID]
	if ok {
		delete(m.offersByID, offerID)
	}

	prop, propOK := m.proposalsByRef[refHashHex]
	if !ok || offer == nil || !propOK || prop == nil ||
		subtle.ConstantTimeCompare(prop.pairingRef, rawRefBytes) != 1 ||
		prop.activating ||
		!now.Before(prop.expiresAt) ||
		!now.Before(offer.offerExpiry) ||
		offer.pairingRefHash != refHashHex ||
		offer.tenant != sess.Tenant ||
		prop.tenant != sess.Tenant ||
		offer.sessionID != sess.SessionID ||
		offer.epoch != expectedEpoch ||
		subtle.ConstantTimeCompare(offer.proposalDigest[:], prop.proposalDigest[:]) != 1 {
		m.mu.Unlock()

		if offer != nil {
			offer.wipe()
		}

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, nil, nil, nil, errLeaseOfferNotFound
	}

	if _, hasActive := m.leasesByFamily[prop.sid]; hasActive {
		m.mu.Unlock()
		offer.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, nil, nil, nil, errLeaseProposalConflict
	}

	if _, isActivating := m.activatingByFamily[prop.sid]; isActivating {
		m.mu.Unlock()
		offer.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, nil, nil, nil, errLeaseProposalConflict
	}

	if len(m.leasesByFamily)+len(m.activatingByFamily) >= leaseMaxRAMActive {
		m.mu.Unlock()
		offer.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, nil, nil, nil, errLeaseCapacityExceeded
	}

	grantKey := makeLeaseGrantGenKey(offer.tenant, offer.grantID)
	if latestGen, hasLatest := m.latestGrantGen[grantKey]; hasLatest && latestGen > offer.generation {
		m.mu.Unlock()
		offer.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, nil, nil, nil, errGrantCASConflict
	}

	// Atomically consume the pairing proposal ONCE and retain an activation reservation
	// for prop.sid until publication or error release.
	m.deleteProposalLocked(refHashHex, prop)

	// Wipe any other pending offers referencing the consumed proposal.
	for otherID, otherOffer := range m.offersByID {
		if otherOffer.pairingRefHash == refHashHex {
			otherOffer.wipe()
			delete(m.offersByID, otherID)
		}
	}

	m.nextSeq++
	actID := m.nextSeq
	actCtx, cancel := context.WithCancel(ctx)
	act := &inFlightLeaseActivation{
		id:         actID,
		tenant:     sess.Tenant,
		familyID:   offer.sid,
		vaultID:    cloneBytes(offer.vaultID),
		grantID:    cloneBytes(offer.grantID),
		generation: offer.generation,
		provider:   offer.provider,
		account:    offer.account,
		cancel:     cancel,
		done:       make(chan struct{}),
	}
	m.inFlightAct[actID] = act
	m.activatingByFamily[offer.sid] = act
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	release := func() {
		cancel()

		m.mu.Lock()
		delete(m.inFlightAct, actID)

		if cur, ok := m.activatingByFamily[act.familyID]; ok && cur == act {
			delete(m.activatingByFamily, act.familyID)
		}
		m.mu.Unlock()

		close(act.done)
	}

	return offer, act, actCtx, release, nil
}

func (m *leaseManager) isActivationAborted(act *inFlightLeaseActivation) bool {
	m.mu.Lock()
	aborted := m.closed || act.aborted
	m.mu.Unlock()

	return aborted
}

// ListOwnerLeases returns metadata for all active non-expired leases belonging to tenant.
// Never returns access tokens or raw session IDs.
func (m *leaseManager) ListOwnerLeases(tenant TenantKey) []leaseSummary {
	if m == nil {
		return []leaseSummary{}
	}

	norm := tenant.normalized()
	now := m.now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return []leaseSummary{}
	}

	expiredEvents := m.pruneLocked(now)

	out := make([]leaseSummary, 0)

	for _, lease := range m.leasesByID {
		if lease.publishing || lease.revoked || lease.tenant != norm {
			continue
		}

		out = append(out, lease.summary(false))
	}
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].IssuedAt.Equal(out[j].IssuedAt) {
			return out[i].IssuedAt.Before(out[j].IssuedAt)
		}

		return out[i].LeaseID < out[j].LeaseID
	})

	return out
}

// RevokeByID immediately evicts & wipes an owner's active lease and cancels all in-flight
// requests BEFORE attempting best-effort audit logging (never delays/blocks revocation).
func (m *leaseManager) RevokeByID(tenant TenantKey, leaseID, reason string) bool {
	if m == nil || leaseID == "" {
		return false
	}

	norm := tenant.normalized()
	now := m.now()

	var (
		ev      LeaseEventInput
		evicted bool
	)

	m.mu.Lock()

	lease, ok := m.leasesByID[leaseID]
	if ok && lease != nil && lease.tenant == norm && !lease.revoked {
		ev = lease.auditEvent(now, LeaseEventRevoked, reason)
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByID, leaseID)

		if cur, famOK := m.leasesByFamily[lease.sid]; famOK && cur == lease {
			delete(m.leasesByFamily, lease.sid)
		}

		evicted = true
	}
	m.mu.Unlock()

	if evicted {
		m.recordBestEffortAudit(ev)
	}

	return evicted
}

// RevokeByIDWithEvent evicts a lease by ID (used on upstream 401 invalid_token).
func (m *leaseManager) RevokeByIDWithEvent(leaseID string, kind LeaseEventKind, reason string) {
	if m == nil || leaseID == "" {
		return
	}

	now := m.now()

	var (
		ev      LeaseEventInput
		evicted bool
	)

	m.mu.Lock()

	lease, ok := m.leasesByID[leaseID]
	if ok && lease != nil && !lease.revoked {
		ev = lease.auditEvent(now, kind, reason)
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByID, leaseID)

		if cur, famOK := m.leasesByFamily[lease.sid]; famOK && cur == lease {
			delete(m.leasesByFamily, lease.sid)
		}

		evicted = true
	}
	m.mu.Unlock()

	if evicted {
		m.recordBestEffortAudit(ev)
	}
}

// RevokeByFamily immediately revokes any active lease, pending proposal, offer, or in-flight activation for familyID.
func (m *leaseManager) RevokeByFamily(familyID, reason string) {
	if m == nil || familyID == "" {
		return
	}

	m.revokeMatching(reason, func(tenant TenantKey, fam string, _ []byte, _ []byte, _ Provider, _ string) bool {
		return fam == familyID
	})
}

// RevokeByTenant immediately revokes all leases, proposals, offers, and in-flight activations for tenant.
func (m *leaseManager) RevokeByTenant(tenant TenantKey, reason string) {
	if m == nil {
		return
	}

	norm := tenant.normalized()

	m.revokeMatching(reason, func(t TenantKey, _ string, _ []byte, _ []byte, _ Provider, _ string) bool {
		return t == norm
	})
}

// RevokeByVault immediately revokes all leases, offers, and in-flight activations bound to (tenant, vaultID).
func (m *leaseManager) RevokeByVault(tenant TenantKey, vaultID []byte, reason string) {
	if m == nil || len(vaultID) == 0 {
		return
	}

	norm := tenant.normalized()

	m.revokeMatching(reason, func(t TenantKey, _ string, vid []byte, _ []byte, _ Provider, _ string) bool {
		return t == norm && bytes.Equal(vid, vaultID)
	})
}

// RevokeByGrant immediately revokes all leases, offers, and in-flight activations bound to (tenant, grantID).
func (m *leaseManager) RevokeByGrant(tenant TenantKey, grantID []byte, reason string) {
	if m == nil || len(grantID) == 0 {
		return
	}

	norm := tenant.normalized()
	grantKey := makeLeaseGrantGenKey(norm, grantID)

	m.mu.Lock()
	delete(m.latestGrantGen, grantKey)
	m.mu.Unlock()

	m.revokeMatching(reason, func(t TenantKey, _ string, _ []byte, gid []byte, _ Provider, _ string) bool {
		return t == norm && bytes.Equal(gid, grantID)
	})
}

// NotifyGrantReplaced invalidates all active leases, pending offers, and in-flight activations
// referencing an older generation (< newGen) of (tenant, grantID), while preserving the activating
// operation identified by ownerOpSeq that owns newGen.
func (m *leaseManager) NotifyGrantReplaced(tenant TenantKey, grantID []byte, newGen int64, ownerOpSeq uint64) {
	if m == nil || len(grantID) == 0 || newGen <= 0 {
		return
	}

	norm := tenant.normalized()
	grantKey := makeLeaseGrantGenKey(norm, grantID)

	var events []LeaseEventInput

	m.mu.Lock()
	now := m.now()

	if cur := m.latestGrantGen[grantKey]; newGen > cur {
		m.latestGrantGen[grantKey] = newGen
	}

	if ownerOpSeq != 0 {
		if ownerAct, ok := m.inFlightAct[ownerOpSeq]; ok && ownerAct != nil &&
			ownerAct.tenant == norm && bytes.Equal(ownerAct.grantID, grantID) {
			ownerAct.generation = newGen
		}
	}

	for offerID, offer := range m.offersByID {
		if offer.tenant == norm && bytes.Equal(offer.grantID, grantID) && offer.generation < newGen {
			offer.wipe()
			delete(m.offersByID, offerID)
		}
	}

	for _, act := range m.inFlightAct {
		if act.id == ownerOpSeq {
			continue
		}

		if act.tenant == norm && bytes.Equal(act.grantID, grantID) && act.generation < newGen {
			act.aborted = true
			if act.cancel != nil {
				act.cancel()
			}
		}
	}

	for familyID, lease := range m.leasesByFamily {
		if lease.tenant == norm && bytes.Equal(lease.grantID, grantID) && lease.generation < newGen {
			if !lease.revoked && !lease.publishing {
				events = append(events, lease.auditEvent(now, LeaseEventRevoked, "grant_rotated"))
			}

			lease.revoked = true
			_ = lease.cancelAllInFlight()
			lease.wipe()
			delete(m.leasesByFamily, familyID)
			delete(m.leasesByID, lease.leaseID)
		}
	}
	m.mu.Unlock()

	for _, ev := range events {
		m.recordBestEffortAudit(ev)
	}
}

// RevokeByAccount immediately revokes all leases, proposals, offers, and in-flight activations for (tenant, provider, account).
func (m *leaseManager) RevokeByAccount(tenant TenantKey, provider Provider, account, reason string) {
	if m == nil {
		return
	}

	norm := tenant.normalized()
	normAcct := normalizeAccount(account)

	m.revokeMatching(reason, func(t TenantKey, _ string, _ []byte, _ []byte, p Provider, a string) bool {
		return t == norm && p == provider && normalizeAccount(a) == normAcct
	})
}

func (m *leaseManager) revokeMatching(
	reason string,
	match func(tenant TenantKey, familyID string, vaultID []byte, grantID []byte, provider Provider, account string) bool,
) {
	now := m.now()

	var events []LeaseEventInput

	m.mu.Lock()

	for refHash, prop := range m.proposalsByRef {
		if match(prop.tenant, prop.sid, nil, nil, prop.provider, prop.account) {
			m.deleteProposalLocked(refHash, prop)
		}
	}

	for offerID, offer := range m.offersByID {
		if match(offer.tenant, offer.sid, offer.vaultID, offer.grantID, offer.provider, offer.account) {
			offer.wipe()
			delete(m.offersByID, offerID)
		}
	}

	for _, act := range m.inFlightAct {
		if match(act.tenant, act.familyID, act.vaultID, act.grantID, act.provider, act.account) {
			act.aborted = true
			if act.cancel != nil {
				act.cancel()
			}
		}
	}

	for familyID, lease := range m.leasesByFamily {
		if match(lease.tenant, lease.sid, lease.vaultID, lease.grantID, lease.provider, lease.account) {
			if !lease.revoked && !lease.publishing {
				events = append(events, lease.auditEvent(now, LeaseEventRevoked, reason))
			}

			lease.revoked = true
			_ = lease.cancelAllInFlight()
			lease.wipe()
			delete(m.leasesByFamily, familyID)
			delete(m.leasesByID, lease.leaseID)
		}
	}

	m.mu.Unlock()

	for _, ev := range events {
		m.recordBestEffortAudit(ev)
	}
}

// PrepareDispatch authorizes and atomically reserves call capacity for a broker MCP tool call
// on a lease-bound family, returning a cancellable context and operation-local resolvedGrantExecution.
// It NEVER holds DB or authority locks during upstream provider HTTP I/O.
func (m *leaseManager) PrepareDispatch(
	ctx context.Context,
	claims TokenClaims,
	toolName string,
	rawArgs json.RawMessage,
) (context.Context, *resolvedGrantExecution, func(), error) {
	if m == nil || m.isClosed() {
		return nil, nil, nil, errLeaseUnlockRequired
	}

	if isForbiddenLeaseTool(toolName) && toolName != toolNameWorkitRead {
		return nil, nil, nil, fmt.Errorf("%w: tool %q is not permitted on lease-bound families", errLeaseOperationDenied, toolName)
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		return nil, nil, nil, errInsufficientScope
	}

	normTenant := claims.TenantKey().normalized()
	familyID := claims.SessionID

	// Re-verify live broker family BEFORE provider I/O (never holding authority lock).
	if m.oauthAS == nil {
		return nil, nil, nil, errLeaseFamilyInactive
	}

	live, famErr := m.oauthAS.checkBrokerFamily(ctx, claims)
	if famErr != nil {
		return nil, nil, nil, famErr
	}

	if !live {
		m.RevokeByFamily(familyID, "family_inactive")
		return nil, nil, nil, errLeaseFamilyInactive
	}

	validatedLeaseID, validatedRev, err := m.reverifyLeaseBackingState(ctx, normTenant, claims)
	if err != nil {
		return nil, nil, nil, err
	}

	// Acquire authority lock to verify exact validated lease identity/revision, fresh clock,
	// canonical typed policy/resource constraints, and atomically reserve call count.
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	now := m.now()

	lease, exists := m.leasesByFamily[familyID]
	if !exists || lease == nil || lease.publishing || lease.revoked ||
		lease.leaseID != validatedLeaseID || lease.revision != validatedRev {
		m.mu.Unlock()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	if lease.tenant != normTenant || lease.clientID != claims.ClientID || lease.sid != claims.SessionID {
		m.mu.Unlock()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	grantKey := makeLeaseGrantGenKey(lease.tenant, lease.grantID)
	if latestGen, hasLatest := m.latestGrantGen[grantKey]; hasLatest && latestGen > lease.generation {
		ev := lease.auditEvent(now, LeaseEventRevoked, "grant_rotated")
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByFamily, familyID)
		delete(m.leasesByID, lease.leaseID)
		m.mu.Unlock()

		m.recordBestEffortAudit(ev)

		return nil, nil, nil, errLeaseUnlockRequired
	}

	remainingWall := lease.expiresAt.Sub(now)
	remainingMono := lease.maxLifetime - time.Since(lease.createdMono)

	if !now.Before(lease.expiresAt) || remainingWall <= 0 || remainingMono <= 0 {
		ev := lease.auditEvent(now, LeaseEventExpired, "lease_expired")
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByFamily, familyID)
		delete(m.leasesByID, lease.leaseID)
		m.mu.Unlock()

		m.recordBestEffortAudit(ev)

		return nil, nil, nil, errLeaseUnlockRequired
	}

	if lease.usedCalls >= lease.maxCalls {
		ev := m.maybeEvictExhaustedLocked(lease, now)
		m.mu.Unlock()

		if ev != nil {
			m.recordBestEffortAudit(*ev)
		}

		return nil, nil, nil, errLeaseUnlockRequired
	}

	// Validate op, resource constraints, and (for workit_read) prepare catalog requests BEFORE reserving calls.
	callOps, callCount, preparedRead, policyErr := m.validateLeaseToolCallLocked(lease, toolName, rawArgs, now)
	if policyErr != nil {
		deniedEv := lease.auditEvent(now, LeaseEventDenied, "policy_denied")
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return nil, nil, nil, policyErr
	}

	if callCount == 0 && preparedRead != nil {
		// All items failed local envelope or catalog argument validation: return local errors with
		// zero call reservation, zero dispatch/exhausted audit, and no access token exposed.
		exec := &resolvedGrantExecution{
			tenant:              lease.tenant,
			grantID:             cloneBytes(lease.grantID),
			generation:          lease.generation,
			provider:            lease.provider,
			account:             lease.account,
			scopes:              cloneStringSlice(lease.scopes),
			confirmedScopes:     cloneStringSlice(lease.confirmedScopes),
			allowedOps:          cloneStringSlice(lease.allowedOps),
			resourceConstraints: cloneStringMap(lease.resourceConstraints),
			expiresAt:           lease.expiresAt,
			isDelegatedLease:    true,
			maxHTTPRequests:     0,
		}
		m.mu.Unlock()

		return withPreparedWorkitRead(ctx, preparedRead), exec, func() {}, nil
	}

	if lease.usedCalls+callCount > lease.maxCalls {
		deniedEv := lease.auditEvent(now, LeaseEventDenied, "call_cap_exceeded")
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return nil, nil, nil, errLeaseCallCapExceeded
	}

	// Atomically reserve call count and track live inFlight under authority lock.
	lease.usedCalls += callCount
	lease.inFlight++
	reservedCalls := lease.usedCalls

	remaining := remainingWall
	if remainingMono < remaining {
		remaining = remainingMono
	}

	m.nextSeq++
	dispatchID := m.nextSeq
	callCtx, callCancel := context.WithTimeout(ctx, remaining)
	doneCh := make(chan struct{})
	lease.inFlightCancels[dispatchID] = callCancel
	lease.inFlightDone[dispatchID] = doneCh

	capturedLeaseID := lease.leaseID
	dispatchEvent := LeaseEventInput{
		At:        now,
		LeaseID:   capturedLeaseID,
		Tenant:    lease.tenant,
		FamilyID:  lease.sid,
		ClientID:  lease.clientID,
		Provider:  lease.provider,
		Ops:       callOps,
		ExpiresAt: lease.expiresAt.Unix(),
		Calls:     reservedCalls,
		Event:     LeaseEventDispatch,
		Reason:    "ok",
	}

	exec := &resolvedGrantExecution{
		tenant:              lease.tenant,
		grantID:             cloneBytes(lease.grantID),
		generation:          lease.generation,
		provider:            lease.provider,
		account:             lease.account,
		scopes:              cloneStringSlice(lease.scopes),
		confirmedScopes:     cloneStringSlice(lease.confirmedScopes),
		allowedOps:          cloneStringSlice(lease.allowedOps),
		resourceConstraints: cloneStringMap(lease.resourceConstraints),
		accessToken:         lease.accessToken,
		expiresAt:           lease.expiresAt,
		isDelegatedLease:    true,
		maxHTTPRequests:     callCount,
		onUnauthorized: func() {
			m.RevokeByIDWithEvent(capturedLeaseID, LeaseEventInvalidToken, "upstream_unauthorized")
		},
	}
	m.mu.Unlock()

	var releaseOnce sync.Once
	releaseFn := func() {
		releaseOnce.Do(func() {
			exec.accessToken = ""

			callCancel()

			m.mu.Lock()
			delete(lease.inFlightCancels, dispatchID)
			delete(lease.inFlightDone, dispatchID)

			if lease.inFlight > 0 {
				lease.inFlight--
			}

			exhaustedEv := m.maybeEvictExhaustedLocked(lease, m.now())
			m.mu.Unlock()

			close(doneCh)

			if exhaustedEv != nil {
				m.recordBestEffortAudit(*exhaustedEv)
			}
		})
	}

	// Required dispatch audit write (outside authority lock). Fail dispatch cleanly and roll back reservation on error!
	store := m.currentLeaseStore()
	if store == nil {
		m.rollbackDispatchReservation(lease, dispatchID, callCount, callCancel, doneCh, exec)
		return nil, nil, nil, errMissingLeaseStore
	}

	if auditErr := store.RecordLeaseEvent(callCtx, dispatchEvent); auditErr != nil {
		m.rollbackDispatchReservation(lease, dispatchID, callCount, callCancel, doneCh, exec)
		return nil, nil, nil, fmt.Errorf("%w: %w", errLeaseAuditRequired, auditErr)
	}

	// Recheck fresh clock (strictly exclusive <), monotonic lifetime, lease identity/revision,
	// and cancellation under mutex AFTER synchronous audit completes!
	if !m.verifyPostAuditDispatch(callCtx, familyID, lease, validatedLeaseID, validatedRev) {
		releaseFn()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	if preparedRead != nil {
		callCtx = withPreparedWorkitRead(callCtx, preparedRead)
	}

	return callCtx, exec, releaseFn, nil
}

// AuthorizeLeaseWriteDryRun validates a workit_apply dry_run=true request against an
// active single-write delegated lease without consuming call capacity or dispatching I/O.
func (m *leaseManager) AuthorizeLeaseWriteDryRun(
	ctx context.Context,
	claims TokenClaims,
	account string,
	prepared *preparedCompiledWrite,
) error {
	if m == nil || m.isClosed() {
		return errLeaseUnlockRequired
	}

	if m.readOnly {
		return errLeaseReadOnly
	}

	if !m.writesEnabled() {
		return errLeaseWriteDisabled
	}

	if !claims.HasScope(scopeWrite) {
		return errInsufficientScope
	}

	if prepared == nil || prepared.op == nil {
		return errLeaseOperationDenied
	}

	normTenant := claims.TenantKey().normalized()
	familyID := claims.SessionID

	if m.oauthAS == nil {
		return errLeaseFamilyInactive
	}

	live, famErr := m.oauthAS.checkBrokerFamily(ctx, claims)
	if famErr != nil {
		return famErr
	}

	if !live {
		m.RevokeByFamily(familyID, "family_inactive")
		return errLeaseFamilyInactive
	}

	validatedLeaseID, validatedRev, err := m.reverifyLeaseBackingState(ctx, normTenant, claims)
	if err != nil {
		return err
	}

	m.mu.Lock()

	lease, _, _, evictEv, lockErr := m.verifyActiveLeaseLocked(normTenant, claims, validatedLeaseID, validatedRev, m.now())
	if lockErr != nil {
		m.mu.Unlock()

		if evictEv != nil {
			m.recordBestEffortAudit(*evictEv)
		}

		return lockErr
	}

	denyReason, matchErr := matchLeaseWriteBindingLocked(lease, account, prepared)
	if matchErr != nil {
		deniedEv := lease.auditEvent(m.now(), LeaseEventDenied, denyReason)
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return matchErr
	}

	m.mu.Unlock()

	return nil
}

// AuthorizeLeaseWriteDispatch verifies exact cryptographic write binding, atomically
// reserves the single call (1/1), records synchronous required dispatch audit, and
// returns an ephemeral access-token execution context that evicts and wipes the lease
// immediately upon completion.
func (m *leaseManager) AuthorizeLeaseWriteDispatch(
	ctx context.Context,
	claims TokenClaims,
	account string,
	prepared *preparedCompiledWrite,
) (context.Context, *resolvedGrantExecution, func(), error) {
	if m == nil || m.isClosed() {
		return nil, nil, nil, errLeaseUnlockRequired
	}

	if m.readOnly {
		return nil, nil, nil, errLeaseReadOnly
	}

	if !m.writesEnabled() {
		return nil, nil, nil, errLeaseWriteDisabled
	}

	if !claims.HasScope(scopeWrite) {
		return nil, nil, nil, errInsufficientScope
	}

	if prepared == nil || prepared.op == nil {
		return nil, nil, nil, errLeaseOperationDenied
	}

	normTenant := claims.TenantKey().normalized()
	familyID := claims.SessionID

	if m.oauthAS == nil {
		return nil, nil, nil, errLeaseFamilyInactive
	}

	live, famErr := m.oauthAS.checkBrokerFamily(ctx, claims)
	if famErr != nil {
		return nil, nil, nil, famErr
	}

	if !live {
		m.RevokeByFamily(familyID, "family_inactive")
		return nil, nil, nil, errLeaseFamilyInactive
	}

	validatedLeaseID, validatedRev, err := m.reverifyLeaseBackingState(ctx, normTenant, claims)
	if err != nil {
		return nil, nil, nil, err
	}

	m.mu.Lock()
	now := m.now()

	lease, remainingWall, remainingMono, evictEv, lockErr := m.verifyActiveLeaseLocked(normTenant, claims, validatedLeaseID, validatedRev, now)
	if lockErr != nil {
		m.mu.Unlock()

		if evictEv != nil {
			m.recordBestEffortAudit(*evictEv)
		}

		return nil, nil, nil, lockErr
	}

	denyReason, matchErr := matchLeaseWriteBindingLocked(lease, account, prepared)
	if matchErr != nil {
		deniedEv := lease.auditEvent(now, LeaseEventDenied, denyReason)
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return nil, nil, nil, matchErr
	}

	if lease.usedCalls+1 > lease.maxCalls {
		deniedEv := lease.auditEvent(now, LeaseEventDenied, "call_cap_exceeded")
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return nil, nil, nil, errLeaseCallCapExceeded
	}

	lease.usedCalls++
	lease.inFlight++
	reservedCalls := lease.usedCalls

	remaining := remainingWall
	if remainingMono < remaining {
		remaining = remainingMono
	}

	m.nextSeq++
	dispatchID := m.nextSeq
	callCtx, callCancel := context.WithTimeout(ctx, remaining)
	doneCh := make(chan struct{})
	lease.inFlightCancels[dispatchID] = callCancel
	lease.inFlightDone[dispatchID] = doneCh

	capturedLeaseID := lease.leaseID
	dispatchEvent := LeaseEventInput{
		At:        now,
		LeaseID:   capturedLeaseID,
		Tenant:    lease.tenant,
		FamilyID:  lease.sid,
		ClientID:  lease.clientID,
		Provider:  lease.provider,
		Ops:       []string{prepared.op.ID},
		ExpiresAt: lease.expiresAt.Unix(),
		Calls:     reservedCalls,
		Event:     LeaseEventDispatch,
		Reason:    "ok",
	}

	exec := &resolvedGrantExecution{
		tenant:              lease.tenant,
		grantID:             cloneBytes(lease.grantID),
		generation:          lease.generation,
		provider:            lease.provider,
		account:             lease.account,
		scopes:              cloneStringSlice(lease.scopes),
		confirmedScopes:     cloneStringSlice(lease.confirmedScopes),
		allowedOps:          cloneStringSlice(lease.allowedOps),
		resourceConstraints: cloneStringMap(lease.resourceConstraints),
		accessToken:         lease.accessToken,
		expiresAt:           lease.expiresAt,
		isDelegatedLease:    true,
		maxHTTPRequests:     1,
		onUnauthorized: func() {
			m.RevokeByIDWithEvent(capturedLeaseID, LeaseEventInvalidToken, "upstream_unauthorized")
		},
	}
	m.mu.Unlock()

	var releaseOnce sync.Once
	releaseFn := func() {
		releaseOnce.Do(func() {
			exec.accessToken = ""

			callCancel()

			m.mu.Lock()
			delete(lease.inFlightCancels, dispatchID)
			delete(lease.inFlightDone, dispatchID)

			if lease.inFlight > 0 {
				lease.inFlight--
			}

			exhaustedEv := m.maybeEvictExhaustedLocked(lease, m.now())
			m.mu.Unlock()

			close(doneCh)

			if exhaustedEv != nil {
				m.recordBestEffortAudit(*exhaustedEv)
			}
		})
	}

	store := m.currentLeaseStore()
	if store == nil {
		m.rollbackDispatchReservation(lease, dispatchID, 1, callCancel, doneCh, exec)
		return nil, nil, nil, errMissingLeaseStore
	}

	if auditErr := store.RecordLeaseEvent(callCtx, dispatchEvent); auditErr != nil {
		m.rollbackDispatchReservation(lease, dispatchID, 1, callCancel, doneCh, exec)
		return nil, nil, nil, fmt.Errorf("%w: %w", errLeaseAuditRequired, auditErr)
	}

	if !m.verifyPostAuditDispatch(callCtx, familyID, lease, validatedLeaseID, validatedRev) {
		releaseFn()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	return callCtx, exec, releaseFn, nil
}

func (m *leaseManager) verifyActiveLeaseLocked(
	normTenant TenantKey,
	claims TokenClaims,
	validatedLeaseID string,
	validatedRev uint64,
	now time.Time,
) (*activeLease, time.Duration, time.Duration, *LeaseEventInput, error) {
	if m.closed {
		return nil, 0, 0, nil, errLeaseUnlockRequired
	}

	familyID := claims.SessionID

	lease, exists := m.leasesByFamily[familyID]
	if !exists || lease == nil || lease.publishing || lease.revoked ||
		lease.leaseID != validatedLeaseID || lease.revision != validatedRev {
		return nil, 0, 0, nil, errLeaseUnlockRequired
	}

	if lease.tenant != normTenant || lease.clientID != claims.ClientID || lease.sid != claims.SessionID {
		return nil, 0, 0, nil, errLeaseUnlockRequired
	}

	grantKey := makeLeaseGrantGenKey(lease.tenant, lease.grantID)
	if latestGen, hasLatest := m.latestGrantGen[grantKey]; hasLatest && latestGen > lease.generation {
		ev := lease.auditEvent(now, LeaseEventRevoked, "grant_rotated")
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByFamily, familyID)
		delete(m.leasesByID, lease.leaseID)

		return nil, 0, 0, &ev, errLeaseUnlockRequired
	}

	remainingWall := lease.expiresAt.Sub(now)
	remainingMono := lease.maxLifetime - time.Since(lease.createdMono)

	if !now.Before(lease.expiresAt) || remainingWall <= 0 || remainingMono <= 0 {
		ev := lease.auditEvent(now, LeaseEventExpired, "lease_expired")
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByFamily, familyID)
		delete(m.leasesByID, lease.leaseID)

		return nil, 0, 0, &ev, errLeaseUnlockRequired
	}

	if lease.usedCalls >= lease.maxCalls {
		ev := m.maybeEvictExhaustedLocked(lease, now)
		return nil, 0, 0, ev, errLeaseUnlockRequired
	}

	return lease, remainingWall, remainingMono, nil, nil
}

func matchLeaseWriteBindingLocked(
	lease *activeLease,
	account string,
	prepared *preparedCompiledWrite,
) (string, error) {
	if lease == nil || lease.writeBinding == nil || lease.maxCalls != 1 || lease.provider != ProviderGoogle {
		return applyErrPolicyDenied, errLeaseOperationDenied
	}

	if acct := normalizeAccount(account); acct != "" && acct != lease.account {
		return applyErrPolicyDenied, errLeaseOperationDenied
	}

	wb := lease.writeBinding
	if prepared.op.ID != wb.op || prepared.op.HTTPMethod != wb.httpMethod || prepared.finalURL != wb.finalURL {
		return applyErrPolicyDenied, errLeaseOperationDenied
	}

	targetSHA, bodySHA, previewSHA, err := computeLeaseWriteHashes(lease.account, prepared)
	if err != nil {
		return applyErrPolicyDenied, errLeaseOperationDenied
	}

	if subtle.ConstantTimeCompare(targetSHA[:], wb.targetSHA256[:]) != 1 ||
		subtle.ConstantTimeCompare(bodySHA[:], wb.bodySHA256[:]) != 1 ||
		subtle.ConstantTimeCompare(previewSHA[:], wb.previewSHA256[:]) != 1 {
		return applyErrPolicyDenied, errLeaseOperationDenied
	}

	if !hasConfirmedGoogleScope(lease.confirmedScopes, prepared.op.Scopes) {
		return applyErrMissingScope, errLeaseWriteMissingScope
	}

	return "", nil
}

func (m *leaseManager) verifyPostAuditDispatch(
	callCtx context.Context,
	familyID string,
	lease *activeLease,
	validatedLeaseID string,
	validatedRev uint64,
) bool {
	var expiredPostAuditEv *LeaseEventInput

	m.mu.Lock()
	postNow := m.now()
	cur, stillPresent := m.leasesByFamily[familyID]
	expiredPostAudit := !postNow.Before(lease.expiresAt) || time.Since(lease.createdMono) >= lease.maxLifetime
	invalidPostAudit := m.closed ||
		lease.revoked ||
		callCtx.Err() != nil ||
		!stillPresent ||
		cur != lease ||
		cur.leaseID != validatedLeaseID ||
		cur.revision != validatedRev

	if expiredPostAudit && !lease.revoked {
		ev := lease.auditEvent(postNow, LeaseEventExpired, "lease_expired")
		expiredPostAuditEv = &ev
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()

		if stillPresent && cur == lease {
			delete(m.leasesByFamily, familyID)
		}

		if curByID, idOK := m.leasesByID[validatedLeaseID]; idOK && curByID == lease {
			delete(m.leasesByID, validatedLeaseID)
		}
	}
	m.mu.Unlock()

	if expiredPostAuditEv != nil {
		m.recordBestEffortAudit(*expiredPostAuditEv)
	}

	return !expiredPostAudit && !invalidPostAudit
}

func (m *leaseManager) maybeEvictExhaustedLocked(lease *activeLease, now time.Time) *LeaseEventInput {
	if lease == nil || lease.revoked || lease.publishing {
		return nil
	}

	if lease.usedCalls >= lease.maxCalls && lease.inFlight == 0 {
		ev := lease.auditEvent(now, LeaseEventExhausted, "call_cap_exhausted")
		lease.revoked = true
		lease.wipe()

		if cur, ok := m.leasesByFamily[lease.sid]; ok && cur == lease {
			delete(m.leasesByFamily, lease.sid)
		}

		if cur, ok := m.leasesByID[lease.leaseID]; ok && cur == lease {
			delete(m.leasesByID, lease.leaseID)
		}

		return &ev
	}

	return nil
}

func (m *leaseManager) revokeSpecificLease(normTenant TenantKey, leaseID string, leaseRev uint64, reason string) {
	if m == nil || leaseID == "" {
		return
	}

	var (
		ev      LeaseEventInput
		evicted bool
	)

	m.mu.Lock()
	now := m.now()

	lease, ok := m.leasesByID[leaseID]
	if ok && lease != nil && lease.tenant == normTenant && lease.revision == leaseRev && !lease.revoked {
		ev = lease.auditEvent(now, LeaseEventRevoked, reason)
		lease.revoked = true
		_ = lease.cancelAllInFlight()
		lease.wipe()
		delete(m.leasesByID, leaseID)

		if cur, famOK := m.leasesByFamily[lease.sid]; famOK && cur == lease {
			delete(m.leasesByFamily, lease.sid)
		}

		evicted = true
	}
	m.mu.Unlock()

	if evicted {
		m.recordBestEffortAudit(ev)
	}
}

func (m *leaseManager) reverifyLeaseBackingState(ctx context.Context, normTenant TenantKey, claims TokenClaims) (string, uint64, error) {
	familyID := claims.SessionID

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", 0, errLeaseUnlockRequired
	}

	now := m.now()
	expiredEvents := m.pruneLocked(now)
	leaseSnapshot, ok := m.leasesByFamily[familyID]

	var (
		wantVaultID    []byte
		wantEpoch      int64
		wantGrantID    []byte
		wantGeneration int64
		leaseID        string
		leaseRev       uint64
	)

	if ok && leaseSnapshot != nil && !leaseSnapshot.publishing && !leaseSnapshot.revoked &&
		leaseSnapshot.tenant == normTenant &&
		leaseSnapshot.clientID == claims.ClientID &&
		leaseSnapshot.sid == familyID {
		wantVaultID = cloneBytes(leaseSnapshot.vaultID)
		wantEpoch = leaseSnapshot.epoch
		wantGrantID = cloneBytes(leaseSnapshot.grantID)
		wantGeneration = leaseSnapshot.generation
		leaseID = leaseSnapshot.leaseID
		leaseRev = leaseSnapshot.revision
	} else {
		ok = false
	}
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	if !ok {
		return "", 0, errLeaseUnlockRequired
	}

	if m.vaultStore != nil {
		curVault, vErr := m.vaultStore.GetVaultByOwner(ctx, normTenant)
		if vErr != nil || !bytes.Equal(curVault.VaultID, wantVaultID) || curVault.Epoch != wantEpoch {
			m.revokeSpecificLease(normTenant, leaseID, leaseRev, "vault_epoch_changed")
			return "", 0, errLeaseUnlockRequired
		}
	}

	if m.grantStore != nil {
		curHead, hErr := m.grantStore.GetGrant(ctx, normTenant, wantGrantID)
		freshNow := m.now()

		if hErr != nil || curHead.State != GrantStateCurrent || curHead.Epoch != wantEpoch || curHead.Generation != wantGeneration || curHead.ExpiresAt <= freshNow.Unix() {
			m.revokeSpecificLease(normTenant, leaseID, leaseRev, "grant_changed")
			return "", 0, errLeaseUnlockRequired
		}
	}

	return leaseID, leaseRev, nil
}

func (m *leaseManager) rollbackDispatchReservation(
	lease *activeLease,
	dispatchID uint64,
	callCount int64,
	callCancel context.CancelFunc,
	doneCh chan struct{},
	exec *resolvedGrantExecution,
) {
	exec.accessToken = ""

	callCancel()

	m.mu.Lock()
	delete(lease.inFlightCancels, dispatchID)
	delete(lease.inFlightDone, dispatchID)

	if lease.inFlight > 0 {
		lease.inFlight--
	}

	if !lease.revoked && lease.usedCalls >= callCount {
		lease.usedCalls -= callCount
	}

	exhaustedEv := m.maybeEvictExhaustedLocked(lease, m.now())
	m.mu.Unlock()

	close(doneCh)

	if exhaustedEv != nil {
		m.recordBestEffortAudit(*exhaustedEv)
	}
}

func isCanonicalLeaseIdentifier(val string) bool {
	if val == "" {
		return false
	}

	for i := range len(val) {
		ch := val[i]

		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '_' && ch != '-' && ch != '.' {
			return false
		}
	}

	return true
}

func isCanonicalLeaseLabel(val string) bool {
	if val == "" {
		return false
	}

	for i := range len(val) {
		ch := val[i]

		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '_' && ch != '-' && ch != '.' && ch != '/' {
			return false
		}
	}

	return true
}

func isCanonicalDriveFolderQuery(query, folderID string) bool {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" || !isCanonicalLeaseIdentifier(folderID) {
		return false
	}

	return trimmed == fmt.Sprintf("'%s' in parents and trashed = false", folderID) ||
		trimmed == fmt.Sprintf("'%s' in parents", folderID)
}

func matchesCanonicalGmailLabelQuery(query, wantLabel string) bool {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" || !isCanonicalLeaseLabel(wantLabel) {
		return false
	}

	// Reject boolean alternation or grouped sub-expressions that can bypass a label scope.
	if strings.ContainsAny(trimmed, "{}|()") {
		return false
	}

	wantToken := "label:" + wantLabel
	tokens := strings.Fields(trimmed)
	foundLabel := false

	for _, tok := range tokens {
		upper := strings.ToUpper(tok)
		if upper == "OR" || strings.HasPrefix(strings.ToLower(tok), "-label:") {
			return false
		}

		if tok == wantToken {
			foundLabel = true
		}
	}

	return foundLabel
}

func canonicalCatalogTargetParam(op *catalogOp) string {
	if op == nil {
		return ""
	}

	for _, candidate := range []string{
		"fileId",
		"driveId",
		"documentId",
		leaseParamSpreadsheetID,
		"presentationId",
		"eventId",
		"ruleId",
		"messageId",
		"id",
		"resourceName",
		"task",
		"tasklist",
	} {
		if _, ok := op.paramsByName[candidate]; ok {
			return candidate
		}
	}

	return ""
}

func (m *leaseManager) opSupportsConstraint(provider Provider, op string, key string) bool {
	switch key {
	case custodyConstraintProvider, custodyConstraintAccount:
		return true
	}

	switch provider {
	case ProviderM365:
		switch op {
		case toolM365OutlookSearch:
			return key == leaseConstraintQuery || key == leaseConstraintMaxLimit
		case toolM365OutlookGet:
			return key == leaseConstraintTarget
		case toolM365CalendarEvents:
			return key == leaseConstraintMaxLimit
		case toolM365CalendarFreeBusy:
			return key == leaseConstraintTarget || key == leaseConstraintMaxLimit
		default:
			return false
		}
	case ProviderGoogle:
		switch op {
		case toolDriveList:
			return key == leaseConstraintFolder || key == leaseConstraintQuery || key == leaseConstraintMaxLimit
		case toolDriveSearch:
			return key == leaseConstraintQuery || key == leaseConstraintMaxLimit
		case toolDriveGet:
			return key == leaseConstraintTarget
		case toolGmailSearch:
			return key == leaseConstraintLabel || key == leaseConstraintQuery || key == leaseConstraintMaxLimit
		case toolGmailGet:
			return key == leaseConstraintTarget
		case toolCalendarListEvents:
			return key == leaseConstraintCalendarID || key == leaseConstraintMaxLimit
		}

		if m.catalog == nil {
			return false
		}

		spec, ok := m.catalog.lookup(op)
		if !ok {
			return false
		}

		switch key {
		case leaseConstraintCalendarID:
			_, hasCal := spec.paramsByName["calendarId"]
			return hasCal
		case leaseConstraintQuery:
			_, hasQ := spec.paramsByName["q"]
			_, hasQuery := spec.paramsByName["query"]

			return hasQ || hasQuery
		case leaseConstraintLabel:
			_, hasLabelIDs := spec.paramsByName["labelIds"]
			_, hasLabelID := spec.paramsByName["labelId"]

			return hasLabelIDs || hasLabelID
		case leaseConstraintFolder:
			return spec.ID == "drive.files.list"
		case leaseConstraintTarget:
			return canonicalCatalogTargetParam(spec) != ""
		case leaseConstraintMaxLimit:
			return spec.PageSizeParam != ""
		default:
			return false
		}
	default:
		return false
	}
}

func (m *leaseManager) validateProposalConstraintsForOps(
	provider Provider,
	ops []string,
	constraints map[string]string,
) error {
	for key := range constraints {
		if key == custodyConstraintProvider || key == custodyConstraintAccount {
			continue
		}

		for _, op := range ops {
			if !m.opSupportsConstraint(provider, op, key) {
				return fmt.Errorf("%w: constraint %q is not supported by operation %q", errLeaseProposalInvalid, key, op)
			}
		}
	}

	if wantFolder, hasFolder := constraints[leaseConstraintFolder]; hasFolder {
		if wantQuery, hasQuery := constraints[leaseConstraintQuery]; hasQuery {
			if !isCanonicalDriveFolderQuery(wantQuery, wantFolder) {
				return fmt.Errorf("%w: query constraint must match canonical folder filter for %q", errLeaseProposalInvalid, wantFolder)
			}
		}
	}

	if wantLabel, hasLabel := constraints[leaseConstraintLabel]; hasLabel {
		if wantQuery, hasQuery := constraints[leaseConstraintQuery]; hasQuery {
			if slices.Contains(ops, toolGmailSearch) && !matchesCanonicalGmailLabelQuery(wantQuery, wantLabel) {
				return fmt.Errorf("%w: query constraint must satisfy label %q for gmail_search", errLeaseProposalInvalid, wantLabel)
			}
		}
	}

	if wantLimRaw, hasLim := constraints[leaseConstraintMaxLimit]; hasLim && slices.Contains(ops, toolM365CalendarFreeBusy) {
		parsed, err := strconv.ParseInt(wantLimRaw, 10, 64)
		if err != nil || parsed < 1 || parsed > leaseMaxFreeBusySchedules {
			return fmt.Errorf("%w: max_limit for m365_calendar_freebusy must be between 1 and %d", errLeaseProposalInvalid, leaseMaxFreeBusySchedules)
		}
	}

	return nil
}

func decodeStrictLeaseArgs[T any](raw json.RawMessage) (T, error) {
	var dst T

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return dst, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&dst); err != nil {
		return dst, fmt.Errorf("%w: invalid canonical arguments: %w", errLeaseOperationDenied, err)
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return dst, fmt.Errorf("%w: trailing JSON data in arguments", errLeaseOperationDenied)
	}

	return dst, nil
}

func parseLeaseMaxLimit(constraints map[string]string) (int64, bool, error) {
	raw, ok := constraints[leaseConstraintMaxLimit]
	if !ok {
		return 0, false, nil
	}

	maxLim, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || maxLim < 1 {
		return 0, false, fmt.Errorf("%w: invalid max_limit constraint", errLeaseOperationDenied)
	}

	return maxLim, true, nil
}

func (m *leaseManager) validateLeaseToolCallLocked(
	lease *activeLease,
	toolName string,
	rawArgs json.RawMessage,
	now time.Time,
) ([]string, int64, *preparedWorkitReadPlan, error) {
	if lease.writeBinding != nil {
		return nil, 0, nil, fmt.Errorf("%w: single-write delegated lease permits workit_apply only", errLeaseOperationDenied)
	}

	if isForbiddenLeaseTool(toolName) && toolName != toolNameWorkitRead {
		return nil, 0, nil, fmt.Errorf("%w: tool %q is forbidden", errLeaseOperationDenied, toolName)
	}

	if toolName == toolDriveRead {
		return nil, 0, nil, fmt.Errorf("%w: tool %q requires multiple upstream calls and is not permitted on delegated leases", errLeaseOperationDenied, toolName)
	}

	if rawArgsHasGenericURL(rawArgs) {
		return nil, 0, nil, fmt.Errorf("%w: generic URLs are prohibited on delegated leases", errLeaseOperationDenied)
	}

	if toolName == toolNameWorkitRead {
		return m.validateLeaseWorkitReadLocked(lease, rawArgs, now)
	}

	if !slices.Contains(lease.allowedOps, toolName) {
		return nil, 0, nil, fmt.Errorf("%w: tool %q not authorized by lease", errLeaseOperationDenied, toolName)
	}

	if err := validateLeaseDedicatedToolArgs(lease, toolName, rawArgs); err != nil {
		return nil, 0, nil, err
	}

	return []string{toolName}, 1, nil, nil
}

func (m *leaseManager) validateLeaseWorkitReadLocked(
	lease *activeLease,
	rawArgs json.RawMessage,
	now time.Time,
) ([]string, int64, *preparedWorkitReadPlan, error) {
	if lease.provider != ProviderGoogle {
		return nil, 0, nil, fmt.Errorf("%w: workit_read requires a google lease", errLeaseOperationDenied)
	}

	if len(bytes.TrimSpace(rawArgs)) == 0 {
		return nil, 0, nil, fmt.Errorf("%w: invalid workit_read payload", errLeaseOperationDenied)
	}

	env, err := decodeStrictLeaseArgs[readEnvelopeRequest](rawArgs)
	if err != nil {
		return nil, 0, nil, err
	}

	if len(env.Calls) == 0 || len(env.Calls) > maxWorkitReadCalls {
		return nil, 0, nil, fmt.Errorf("%w: batch size must be between 1 and %d", errLeaseOperationDenied, maxWorkitReadCalls)
	}

	if acct := normalizeAccount(env.Account); acct != "" && acct != lease.account {
		return nil, 0, nil, fmt.Errorf("%w: account mismatch", errLeaseOperationDenied)
	}

	if m.catalog == nil || m.tools == nil || m.tools.cursors == nil {
		return nil, 0, nil, fmt.Errorf("%w: read catalog unavailable", errLeaseOperationDenied)
	}

	for i := range env.Calls {
		env.Calls[i].ID = strings.TrimSpace(env.Calls[i].ID)
		env.Calls[i].Op = strings.TrimSpace(env.Calls[i].Op)

		op := env.Calls[i].Op
		if op == "" {
			continue
		}

		if !slices.Contains(lease.allowedOps, op) {
			return nil, 0, nil, fmt.Errorf("%w: operation %q not authorized by lease", errLeaseOperationDenied, op)
		}

		spec, ok := m.catalog.lookup(op)
		if !ok {
			return nil, 0, nil, fmt.Errorf("%w: unknown catalog operation %q", errLeaseOperationDenied, op)
		}

		if err := validateLeaseCatalogCallArgs(lease.resourceConstraints, spec, env.Calls[i].Args); err != nil {
			return nil, 0, nil, err
		}
	}

	seenIDs := make(map[string]struct{}, len(env.Calls))
	for i := range env.Calls {
		if env.Calls[i].ID == "" {
			return nil, 0, &preparedWorkitReadPlan{
				envelopeErr: fmt.Errorf("%w: call at index %d requires non-empty id", errInvalidReadEnvelope, i),
			}, nil
		}

		if _, dup := seenIDs[env.Calls[i].ID]; dup {
			return nil, 0, &preparedWorkitReadPlan{
				envelopeErr: fmt.Errorf("%w: duplicate call id %q", errInvalidReadEnvelope, env.Calls[i].ID),
			}, nil
		}

		seenIDs[env.Calls[i].ID] = struct{}{}

		if env.Calls[i].Op == "" {
			return nil, 0, &preparedWorkitReadPlan{
				envelopeErr: fmt.Errorf("%w: call %q requires non-empty op", errInvalidReadEnvelope, env.Calls[i].ID),
			}, nil
		}
	}

	cred := StoredCredential{
		Tenant:          lease.tenant,
		Provider:        ProviderGoogle,
		Account:         lease.account,
		Scopes:          cloneStringSlice(lease.scopes),
		ConfirmedScopes: cloneStringSlice(lease.confirmedScopes),
	}
	results, dispatchList := m.tools.prepareReadBatch(env.Calls, lease.tenant, cred, now)

	ops := make([]string, 0, len(dispatchList))
	for _, prep := range dispatchList {
		ops = append(ops, prep.req.Op)
	}

	plan := &preparedWorkitReadPlan{
		account:      lease.account,
		catalogHash:  m.catalog.CatalogHash,
		results:      results,
		dispatchList: dispatchList,
	}

	return ops, int64(len(dispatchList)), plan, nil
}

func validateLeaseAccountArg(lease *activeLease, rawAccount string) error {
	if acct := normalizeAccount(rawAccount); acct != "" && acct != lease.account {
		return fmt.Errorf("%w: account mismatch", errLeaseOperationDenied)
	}

	return nil
}

func validateLeaseDedicatedToolArgs(lease *activeLease, toolName string, rawArgs json.RawMessage) error {
	maxLim, hasMaxLim, limErr := parseLeaseMaxLimit(lease.resourceConstraints)
	if limErr != nil {
		return limErr
	}

	switch toolName {
	case toolDriveList, toolDriveSearch, toolDriveGet:
		return validateLeaseDriveDedicatedToolArgs(lease, toolName, rawArgs, maxLim, hasMaxLim)
	case toolGmailSearch, toolGmailGet, toolCalendarListEvents:
		return validateLeaseGoogleDedicatedToolArgs(lease, toolName, rawArgs, maxLim, hasMaxLim)
	case toolM365OutlookSearch, toolM365OutlookGet, toolM365CalendarEvents, toolM365CalendarFreeBusy:
		return validateLeaseM365DedicatedToolArgs(lease, toolName, rawArgs, maxLim, hasMaxLim)
	default:
		return fmt.Errorf("%w: unsupported delegated tool %q", errLeaseOperationDenied, toolName)
	}
}

func validateLeaseDriveDedicatedToolArgs(
	lease *activeLease,
	toolName string,
	rawArgs json.RawMessage,
	maxLim int64,
	hasMaxLim bool,
) error {
	c := lease.resourceConstraints

	switch toolName {
	case toolDriveList:
		args, err := decodeStrictLeaseArgs[toolDriveListArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		effectiveQuery := strings.TrimSpace(args.Query)
		if effectiveQuery == "" {
			effectiveQuery = "trashed = false"
		}

		if wantFolder, ok := c[leaseConstraintFolder]; ok {
			if !isCanonicalDriveFolderQuery(effectiveQuery, wantFolder) {
				return fmt.Errorf("%w: drive_list query must match canonical folder constraint", errLeaseOperationDenied)
			}
		}

		if wantQuery, ok := c[leaseConstraintQuery]; ok && effectiveQuery != wantQuery {
			return fmt.Errorf("%w: query constraint mismatch", errLeaseOperationDenied)
		}

		if hasMaxLim && (args.PageSize < 1 || args.PageSize > maxLim) {
			return fmt.Errorf("%w: page_size must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}

		return nil

	case toolDriveSearch:
		args, err := decodeStrictLeaseArgs[toolDriveSearchArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		q := strings.TrimSpace(args.Query)
		if q == "" {
			return fmt.Errorf("%w: drive_search query is required", errLeaseOperationDenied)
		}

		if _, hasFolder := c[leaseConstraintFolder]; hasFolder {
			return fmt.Errorf("%w: folder constraint is not supported for drive_search", errLeaseOperationDenied)
		}

		if wantQuery, ok := c[leaseConstraintQuery]; ok {
			if q != wantQuery || canonicalDriveSearchQuery(q) != canonicalDriveSearchQuery(wantQuery) {
				return fmt.Errorf("%w: query constraint mismatch", errLeaseOperationDenied)
			}
		}

		if hasMaxLim && (args.PageSize < 1 || args.PageSize > maxLim) {
			return fmt.Errorf("%w: page_size must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}

		return nil

	case toolDriveGet:
		args, err := decodeStrictLeaseArgs[toolDriveGetArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		fileID := strings.TrimSpace(args.FileID)
		if fileID == "" {
			return fmt.Errorf("%w: file_id is required", errLeaseOperationDenied)
		}

		if wantTarget, ok := c[leaseConstraintTarget]; ok && fileID != wantTarget {
			return fmt.Errorf("%w: target resource constraint mismatch", errLeaseOperationDenied)
		}

		return nil

	default:
		return fmt.Errorf("%w: unsupported delegated tool %q", errLeaseOperationDenied, toolName)
	}
}

func validateLeaseGoogleDedicatedToolArgs(
	lease *activeLease,
	toolName string,
	rawArgs json.RawMessage,
	maxLim int64,
	hasMaxLim bool,
) error {
	c := lease.resourceConstraints

	switch toolName {
	case toolGmailSearch:
		args, err := decodeStrictLeaseArgs[toolGmailSearchArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		if args.IncludeMetadata != nil && *args.IncludeMetadata {
			return fmt.Errorf("%w: include_metadata=true is not permitted on delegated leases", errLeaseOperationDenied)
		}

		q := strings.TrimSpace(args.Query)
		if wantQuery, ok := c[leaseConstraintQuery]; ok && q != wantQuery {
			return fmt.Errorf("%w: query constraint mismatch", errLeaseOperationDenied)
		}

		if wantLabel, ok := c[leaseConstraintLabel]; ok && !matchesCanonicalGmailLabelQuery(q, wantLabel) {
			return fmt.Errorf("%w: label constraint mismatch", errLeaseOperationDenied)
		}

		if hasMaxLim && (args.MaxResults < 1 || args.MaxResults > maxLim) {
			return fmt.Errorf("%w: max_results must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}

		return nil

	case toolGmailGet:
		args, err := decodeStrictLeaseArgs[toolGmailGetArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		msgID := strings.TrimSpace(args.MessageID)
		if msgID == "" {
			return fmt.Errorf("%w: message_id is required", errLeaseOperationDenied)
		}

		if wantTarget, ok := c[leaseConstraintTarget]; ok && msgID != wantTarget {
			return fmt.Errorf("%w: target resource constraint mismatch", errLeaseOperationDenied)
		}

		return nil

	case toolCalendarListEvents:
		args, err := decodeStrictLeaseArgs[toolCalendarListEventsArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		calID := strings.TrimSpace(args.CalendarID)
		if calID == "" {
			calID = "primary"
		}

		if wantCal, ok := c[leaseConstraintCalendarID]; ok && calID != wantCal {
			return fmt.Errorf("%w: calendar_id constraint mismatch", errLeaseOperationDenied)
		}

		if hasMaxLim && (args.MaxResults < 1 || args.MaxResults > maxLim) {
			return fmt.Errorf("%w: max_results must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}

		return nil

	default:
		return fmt.Errorf("%w: unsupported delegated tool %q", errLeaseOperationDenied, toolName)
	}
}

func validateLeaseM365DedicatedToolArgs(
	lease *activeLease,
	toolName string,
	rawArgs json.RawMessage,
	maxLim int64,
	hasMaxLim bool,
) error {
	c := lease.resourceConstraints

	switch toolName {
	case toolM365OutlookSearch:
		args, err := decodeStrictLeaseArgs[toolM365OutlookSearchArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		if wantQuery, ok := c[leaseConstraintQuery]; ok && strings.TrimSpace(args.Query) != wantQuery {
			return fmt.Errorf("%w: query constraint mismatch", errLeaseOperationDenied)
		}

		if hasMaxLim && (args.Top < 1 || int64(args.Top) > maxLim) {
			return fmt.Errorf("%w: top must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}

		return nil

	case toolM365OutlookGet:
		args, err := decodeStrictLeaseArgs[toolM365OutlookGetArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		msgID := strings.TrimSpace(args.MessageID)
		if msgID == "" {
			return fmt.Errorf("%w: message_id is required", errLeaseOperationDenied)
		}

		if wantTarget, ok := c[leaseConstraintTarget]; ok && msgID != wantTarget {
			return fmt.Errorf("%w: target resource constraint mismatch", errLeaseOperationDenied)
		}

		return nil

	case toolM365CalendarEvents:
		args, err := decodeStrictLeaseArgs[toolM365CalendarEventsArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		if hasMaxLim && (args.Top < 1 || int64(args.Top) > maxLim) {
			return fmt.Errorf("%w: top must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}

		return nil

	case toolM365CalendarFreeBusy:
		args, err := decodeStrictLeaseArgs[toolM365CalendarFreeBusyArgs](rawArgs)
		if err != nil {
			return err
		}

		if err := validateLeaseAccountArg(lease, args.Account); err != nil {
			return err
		}

		cleaned := make([]string, 0, len(args.Users))
		seen := make(map[string]struct{}, len(args.Users))

		for _, rawUser := range args.Users {
			trimmed := strings.TrimSpace(rawUser)
			if trimmed == "" || containsDisallowedConstraintChars(trimmed) || containsGenericURL(trimmed) {
				return fmt.Errorf("%w: invalid schedule entry in m365_calendar_freebusy users", errLeaseOperationDenied)
			}

			normUser := normalizeAccount(trimmed)
			if _, dup := seen[normUser]; dup {
				return fmt.Errorf("%w: duplicate schedule entry in m365_calendar_freebusy users", errLeaseOperationDenied)
			}

			seen[normUser] = struct{}{}
			cleaned = append(cleaned, normUser)
		}

		maxSchedules := int64(leaseMaxFreeBusySchedules)
		if hasMaxLim && maxLim < maxSchedules {
			maxSchedules = maxLim
		}

		if len(cleaned) == 0 || int64(len(cleaned)) > maxSchedules {
			return fmt.Errorf("%w: m365_calendar_freebusy users must contain between 1 and %d schedules", errLeaseOperationDenied, maxSchedules)
		}

		if wantTarget, ok := c[leaseConstraintTarget]; ok {
			if len(cleaned) != 1 || cleaned[0] != normalizeAccount(wantTarget) {
				return fmt.Errorf("%w: m365_calendar_freebusy users must match target constraint", errLeaseOperationDenied)
			}
		}

		return nil

	default:
		return fmt.Errorf("%w: unsupported delegated tool %q", errLeaseOperationDenied, toolName)
	}
}

func validateLeaseCatalogCallArgs(constraints map[string]string, spec *catalogOp, args map[string]any) error {
	for argName := range args {
		if _, declared := spec.paramsByName[argName]; !declared {
			return fmt.Errorf("%w: undeclared parameter %q for %s", errLeaseOperationDenied, argName, spec.ID)
		}
	}

	if len(constraints) == 0 {
		return nil
	}

	if wantCal, ok := constraints[leaseConstraintCalendarID]; ok {
		gotCal, hasCal := exactArgString(args, "calendarId")
		if !hasCal || gotCal != wantCal {
			return fmt.Errorf("%w: calendar_id constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantQuery, ok := constraints[leaseConstraintQuery]; ok {
		paramName := "q"
		if _, hasQ := spec.paramsByName["q"]; !hasQ {
			paramName = paramLocQuery
		}

		gotQuery, hasQuery := exactArgString(args, paramName)
		if !hasQuery || gotQuery != wantQuery {
			return fmt.Errorf("%w: query constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantLabel, ok := constraints[leaseConstraintLabel]; ok {
		if _, hasLabelIDs := spec.paramsByName["labelIds"]; hasLabelIDs {
			if !matchesExactCatalogLabelIDs(args["labelIds"], wantLabel) {
				return fmt.Errorf("%w: label constraint mismatch", errLeaseOperationDenied)
			}
		} else if _, hasLabelID := spec.paramsByName["labelId"]; hasLabelID {
			gotLabel, has := exactArgString(args, "labelId")
			if !has || gotLabel != wantLabel {
				return fmt.Errorf("%w: label constraint mismatch", errLeaseOperationDenied)
			}
		} else {
			return fmt.Errorf("%w: label constraint unsupported for %s", errLeaseOperationDenied, spec.ID)
		}
	}

	if wantFolder, ok := constraints[leaseConstraintFolder]; ok {
		if spec.ID != "drive.files.list" {
			return fmt.Errorf("%w: folder constraint unsupported for %s", errLeaseOperationDenied, spec.ID)
		}

		gotQ, hasQ := exactArgString(args, "q")
		if !hasQ || !isCanonicalDriveFolderQuery(gotQ, wantFolder) {
			return fmt.Errorf("%w: folder constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantTarget, ok := constraints[leaseConstraintTarget]; ok {
		targetParam := canonicalCatalogTargetParam(spec)
		if targetParam == "" {
			return fmt.Errorf("%w: target constraint unsupported for %s", errLeaseOperationDenied, spec.ID)
		}

		gotTarget, hasTarget := exactArgString(args, targetParam)
		if !hasTarget || gotTarget != wantTarget {
			return fmt.Errorf("%w: target resource constraint mismatch", errLeaseOperationDenied)
		}
	}

	maxLim, hasMaxLim, limErr := parseLeaseMaxLimit(constraints)
	if limErr != nil {
		return limErr
	}

	if hasMaxLim {
		if spec.PageSizeParam == "" {
			return fmt.Errorf("%w: max_limit constraint unsupported for %s", errLeaseOperationDenied, spec.ID)
		}

		gotLim, hasLim := exactArgInt64(args, spec.PageSizeParam)
		if !hasLim || gotLim < 1 || gotLim > maxLim {
			return fmt.Errorf("%w: %s must be explicitly between 1 and %d", errLeaseOperationDenied, spec.PageSizeParam, maxLim)
		}
	}

	return nil
}

func exactArgString(args map[string]any, key string) (string, bool) {
	if args == nil {
		return "", false
	}

	raw, ok := args[key]
	if !ok {
		return "", false
	}

	s, isStr := raw.(string)
	if !isStr {
		return "", false
	}

	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", false
	}

	return trimmed, true
}

func exactArgInt64(args map[string]any, key string) (int64, bool) {
	if args == nil {
		return 0, false
	}

	raw, ok := args[key]
	if !ok {
		return 0, false
	}

	switch v := raw.(type) {
	case float64:
		if v == math.Trunc(v) && v >= 0 && v <= math.MaxInt64 {
			return int64(v), true
		}
	case int64:
		return v, true
	case int:
		return int64(v), true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, true
		}
	}

	return 0, false
}

func matchesExactCatalogLabelIDs(raw any, wantLabel string) bool {
	switch lv := raw.(type) {
	case string:
		return strings.TrimSpace(lv) == wantLabel
	case []any:
		if len(lv) != 1 {
			return false
		}

		s, okStr := lv[0].(string)

		return okStr && strings.TrimSpace(s) == wantLabel
	case []string:
		return len(lv) == 1 && strings.TrimSpace(lv[0]) == wantLabel
	default:
		return false
	}
}

func rawArgsHasGenericURL(rawArgs json.RawMessage) bool {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		return false
	}

	var parsed any
	if err := json.Unmarshal(rawArgs, &parsed); err != nil {
		return containsGenericURL(string(rawArgs))
	}

	return anyValueHasGenericURL(parsed)
}

func anyValueHasGenericURL(v any) bool {
	switch val := v.(type) {
	case string:
		return containsGenericURL(val)
	case []any:
		for _, item := range val {
			if anyValueHasGenericURL(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range val {
			if anyValueHasGenericURL(item) {
				return true
			}
		}
	}

	return false
}

func minTime(first time.Time, rest ...time.Time) time.Time {
	best := first.UTC()

	for _, t := range rest {
		if t.IsZero() {
			continue
		}

		tu := t.UTC()
		if best.IsZero() || tu.Before(best) {
			best = tu
		}
	}

	return best
}

type leaseUnauthorizedTransport struct {
	base           http.RoundTripper
	onUnauthorized func()
	maxRequests    int64
	usedRequests   atomic.Int64
}

func (t *leaseUnauthorizedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.maxRequests > 0 {
		if t.usedRequests.Add(1) > t.maxRequests {
			return nil, errLeaseHTTPBudgetExceeded
		}
	}

	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}

	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("lease provider round trip: %w", err)
	}

	if resp != nil && resp.StatusCode == http.StatusUnauthorized && t.onUnauthorized != nil {
		t.onUnauthorized()
	}

	return resp, nil
}
