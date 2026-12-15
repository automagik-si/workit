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
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	leaseActionApprove          = "lease_approve"
	leaseMaxDuration            = 1 * time.Hour
	leaseMaxDurationSec         = 3600
	leaseDefaultMaxCalls        = 100
	leaseMaxCallsCap            = 100
	leaseAccessTokenSafetyBuf   = 30 * time.Second
	leaseProposalTTL            = 5 * time.Minute
	leaseOfferTTL               = 60 * time.Second
	leasePairingRefBytes        = 32
	leaseIDBytes                = 16
	leaseMaxAllowedOps          = 16
	leaseMaxRAMProposals        = 4096
	leaseMaxRAMOffers           = 4096
	leaseMaxRAMActive           = 4096
	leaseProposalDigestDomain   = "workit/lease-proposal/v1"
	leaseBestEffortAuditTimeout = 100 * time.Millisecond
	toolNameWorkitLeaseRequest  = "workit_lease_request"
	leaseFieldError             = "error"
	leaseFieldMessage           = "message"

	leaseForbiddenConnStatus    = "workit_connection_status"
	leaseForbiddenConnProvider  = "workit_connect_provider"
	leaseForbiddenDoctor        = "workit_doctor"
	leaseForbiddenGmailSend     = "gmail_send"
	leaseForbiddenCalCreate     = "calendar_create_event"
	leaseForbiddenArtifactFetch = "workit_artifact_fetch"
	leaseForbiddenArtifactUp    = "workit_artifact_upload"
	leaseForbiddenDocxInspect   = "workit_docx_inspect"
	leaseForbiddenDocxReplace   = "workit_docx_track_replace"

	leaseConstraintLabel      = "label"
	leaseConstraintFolder     = "folder"
	leaseConstraintQuery      = "query"
	leaseConstraintCalendarID = "calendar_id"
	leaseConstraintTarget     = "target"
	leaseConstraintMaxLimit   = "max_limit"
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
)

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

type leaseProposalInput struct {
	Provider            Provider
	Account             string
	AllowedOps          []string
	ResourceConstraints map[string]string
	DurationSec         int64
	MaxCalls            int64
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
	disclosureSummary   string
	createdAt           time.Time
	expiresAt           time.Time
	activating          bool
}

func (p *leaseProposal) wipe() {
	if p == nil {
		return
	}

	clear(p.pairingRef)
	clear(p.proposalDigest[:])
	p.pairingRef = nil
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
}

type inFlightLeaseActivation struct {
	id       uint64
	tenant   TenantKey
	familyID string
	vaultID  []byte
	grantID  []byte
	provider Provider
	account  string
	cancel   context.CancelFunc
	aborted  bool
	done     chan struct{}
}

type activeLease struct {
	leaseID             string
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
	maxCalls            int64
	usedCalls           int64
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

type leaseManagerConfig struct {
	Environment    string
	ResourceURL    string
	BaseURL        string
	LeaseStore     LeaseStore
	VaultStore     VaultStore
	GrantStore     GrantStore
	OAuthAS        *oauthAS
	Custody        *guestCustodyEngine
	VaultGrants    *vaultGrantEngine
	Catalog        *googleReadCatalog
	WriteCatalog   *googleWriteCatalog
	Now            func() time.Time
	AuditTimeoutFn func() time.Duration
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
	catalog      *googleReadCatalog
	writeCatalog *googleWriteCatalog
	nowFn        func() time.Time

	mu                 sync.Mutex
	closed             bool
	nextSeq            uint64
	proposalsByRef     map[string]*leaseProposal
	proposalByFamily   map[string]string // familyID -> refHashHex
	offersByID         map[string]*ephemeralLeaseOffer
	leasesByFamily     map[string]*activeLease
	leasesByID         map[string]*activeLease
	inFlightAct        map[uint64]*inFlightLeaseActivation
	bestEffortTimeout  time.Duration
	testHookAfterExch  func(ctx context.Context)
	testHookAuditDelay time.Duration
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

	return &leaseManager{
		environment:       env,
		resourceURL:       strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/"),
		baseURL:           strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		leaseStore:        cfg.LeaseStore,
		vaultStore:        cfg.VaultStore,
		grantStore:        cfg.GrantStore,
		oauthAS:           cfg.OAuthAS,
		custody:           cfg.Custody,
		vaultGrants:       cfg.VaultGrants,
		catalog:           cfg.Catalog,
		writeCatalog:      cfg.WriteCatalog,
		nowFn:             nowFn,
		proposalsByRef:    make(map[string]*leaseProposal),
		proposalByFamily:  make(map[string]string),
		offersByID:        make(map[string]*ephemeralLeaseOffer),
		leasesByFamily:    make(map[string]*activeLease),
		leasesByID:        make(map[string]*activeLease),
		inFlightAct:       make(map[uint64]*inFlightLeaseActivation),
		bestEffortTimeout: leaseBestEffortAuditTimeout,
	}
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
	m.closed = true

	for refHash, prop := range m.proposalsByRef {
		prop.wipe()
		delete(m.proposalsByRef, refHash)
	}

	clear(m.proposalByFamily)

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

	m.mu.Unlock()

	for _, ch := range waitChans {
		<-ch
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

func (m *leaseManager) pruneLocked(now time.Time) []LeaseEventInput {
	for refHash, prop := range m.proposalsByRef {
		if !prop.activating && !now.Before(prop.expiresAt) {
			if m.proposalByFamily[prop.sid] == refHash {
				delete(m.proposalByFamily, prop.sid)
			}

			prop.wipe()
			delete(m.proposalsByRef, refHash)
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

var recordBestEffortLeaseAudit = func(store LeaseStore, timeout, delay time.Duration, ev LeaseEventInput) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		ctx, cancel := context.WithTimeout(grantPurgeContext{}, timeout)
		defer cancel()

		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}

		_ = store.RecordLeaseEvent(ctx, ev)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
	}
}

func (m *leaseManager) recordBestEffortAudit(ev LeaseEventInput) {
	if m == nil || m.leaseStore == nil {
		return
	}

	m.mu.Lock()
	timeout := m.bestEffortTimeout
	delay := m.testHookAuditDelay
	m.mu.Unlock()

	if timeout <= 0 {
		timeout = leaseBestEffortAuditTimeout
	}

	recordBestEffortLeaseAudit(m.leaseStore, timeout, delay, ev)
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

	normAccount, canonicalOps, canonicalConstraints, duration, maxCalls, err := m.validateProposalInput(in)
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
		return nil, "", err
	}

	disclosure := buildLeaseDisclosureSummary(in.Provider, normAccount, canonicalOps, canonicalConstraints, duration, maxCalls)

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
		disclosureSummary:   disclosure,
		createdAt:           now,
		expiresAt:           expiresAt,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		prop.wipe()

		return nil, "", errLeaseEngineClosed
	}

	expiredEvents := m.pruneLocked(now)

	if _, hasProposal := m.proposalByFamily[claims.SessionID]; hasProposal {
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

	if len(m.proposalsByRef) >= leaseMaxRAMProposals {
		m.mu.Unlock()
		prop.wipe()

		for _, ev := range expiredEvents {
			m.recordBestEffortAudit(ev)
		}

		return nil, "", errLeaseCapacityExceeded
	}

	m.proposalsByRef[refHashHex] = prop
	m.proposalByFamily[claims.SessionID] = refHashHex
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	return cloneLeaseProposal(prop), refEncoded, nil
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
		disclosureSummary:   p.disclosureSummary,
		createdAt:           p.createdAt,
		expiresAt:           p.expiresAt,
	}
}

func (m *leaseManager) validateProposalInput(
	in leaseProposalInput,
) (string, []string, map[string]string, time.Duration, int64, error) {
	if err := in.Provider.Validate(); err != nil {
		return "", nil, nil, 0, 0, fmt.Errorf("%w: %w", errLeaseProposalInvalid, err)
	}

	normAccount := normalizeAccount(in.Account)
	if normAccount == "" || strings.Contains(normAccount, "://") {
		return "", nil, nil, 0, 0, fmt.Errorf("%w: single valid account is required", errLeaseProposalInvalid)
	}

	durationSec := in.DurationSec
	if durationSec == 0 {
		durationSec = leaseMaxDurationSec
	}

	if durationSec < 1 || durationSec > leaseMaxDurationSec {
		return "", nil, nil, 0, 0, fmt.Errorf("%w: duration_s must be between 1 and %d", errLeaseProposalInvalid, leaseMaxDurationSec)
	}

	maxCalls := in.MaxCalls
	if maxCalls == 0 {
		maxCalls = leaseDefaultMaxCalls
	}

	if maxCalls < 1 || maxCalls > leaseMaxCallsCap {
		return "", nil, nil, 0, 0, fmt.Errorf("%w: max_calls must be between 1 and %d", errLeaseProposalInvalid, leaseMaxCallsCap)
	}

	if len(in.AllowedOps) == 0 || len(in.AllowedOps) > leaseMaxAllowedOps {
		return "", nil, nil, 0, 0, fmt.Errorf("%w: allowed_ops must contain between 1 and %d read-only ops", errLeaseProposalInvalid, leaseMaxAllowedOps)
	}

	seenOps := make(map[string]struct{}, len(in.AllowedOps))
	canonicalOps := make([]string, 0, len(in.AllowedOps))

	for _, rawOp := range in.AllowedOps {
		op := strings.TrimSpace(rawOp)
		if op == "" || op != rawOp || strings.Contains(op, "://") {
			return "", nil, nil, 0, 0, fmt.Errorf("%w: invalid op identifier %q", errLeaseProposalInvalid, rawOp)
		}

		if !m.isAllowedLeaseOp(in.Provider, op) {
			return "", nil, nil, 0, 0, fmt.Errorf("%w: operation %q is not permitted for delegated read-only leases", errLeaseProposalInvalid, op)
		}

		if _, dup := seenOps[op]; dup {
			return "", nil, nil, 0, 0, fmt.Errorf("%w: duplicate operation %q", errLeaseProposalInvalid, op)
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
			return "", nil, nil, 0, 0, fmt.Errorf("%w: unsupported resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		val := strings.TrimSpace(rawVal)
		if val == "" || val != rawVal || len(val) > maxConstraintValueBytes {
			return "", nil, nil, 0, 0, fmt.Errorf("%w: invalid value for resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		if containsDisallowedConstraintChars(val) || containsGenericURL(val) {
			return "", nil, nil, 0, 0, fmt.Errorf("%w: disallowed characters or URL in resource constraint %q", errLeaseProposalInvalid, rawKey)
		}

		switch rawKey {
		case custodyConstraintProvider:
			if val != string(in.Provider) {
				return "", nil, nil, 0, 0, fmt.Errorf("%w: provider constraint mismatch", errLeaseProposalInvalid)
			}
		case custodyConstraintAccount:
			if normalizeAccount(val) != normAccount {
				return "", nil, nil, 0, 0, fmt.Errorf("%w: account constraint mismatch", errLeaseProposalInvalid)
			}
		case leaseConstraintMaxLimit:
			parsed, parseErr := strconv.ParseInt(val, 10, 64)
			if parseErr != nil || parsed < 1 || parsed > leaseMaxCallsCap || strconv.FormatInt(parsed, 10) != val {
				return "", nil, nil, 0, 0, fmt.Errorf("%w: max_limit must be canonical integer 1..%d", errLeaseProposalInvalid, leaseMaxCallsCap)
			}

			constraints[rawKey] = val
		default:
			constraints[rawKey] = val
		}
	}

	return normAccount, canonicalOps, constraints, time.Duration(durationSec) * time.Second, maxCalls, nil
}

func (m *leaseManager) isAllowedLeaseOp(provider Provider, op string) bool {
	if isForbiddenLeaseTool(op) {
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

func buildLeaseDisclosureSummary(
	provider Provider,
	account string,
	allowedOps []string,
	constraints map[string]string,
	duration time.Duration,
	maxCalls int64,
) string {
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

	return fmt.Sprintf(
		"Read-only RAM access-token lease for %s account %s: ops [%s], constraints (%s), up to %d calls, max %ds (<=1h; shortened by token/grant/session expiry; no writes; no unattended renewal).",
		provider,
		account,
		strings.Join(allowedOps, ", "),
		constraintText,
		maxCalls,
		int64(duration/time.Second),
	)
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
) (*leaseProposal, *vaultManifestGrantSummaryHTTP, error) {
	if m == nil || m.isClosed() {
		return nil, nil, errLeaseEngineClosed
	}

	now := m.now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, errLeaseEngineClosed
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
		return nil, nil, errLeaseProposalNotFound
	}

	_, live, famErr := m.checkFamilyExpiry(ctx, snapshot.tenant, snapshot.sid, snapshot.clientID, snapshot.callerScopes)
	if famErr != nil {
		return nil, nil, famErr
	}

	if !live {
		m.RevokeByFamily(snapshot.sid, "family_inactive")
		return nil, nil, errLeaseFamilyInactive
	}

	grantSummary, err := m.findMatchingVaultGrantSummary(ctx, sess.Tenant, snapshot.provider, snapshot.account)
	if err != nil {
		return snapshot, nil, err
	}

	return snapshot, grantSummary, nil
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

	if expStore, ok := m.oauthAS.stateStore.(oauthFamilyExpiryStore); ok {
		return expStore.liveOAuthFamilyExpiry(ctx, tenant, familyID, clientID, scopes, m.oauthAS.nowFn)
	}

	live, err := m.oauthAS.stateStore.liveOAuthFamily(ctx, tenant, familyID, clientID, scopes, m.now())
	if err != nil || !live {
		return time.Time{}, false, err
	}

	return m.now().Add(defaultRefreshTokenTTL), true, nil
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

	vaultRec := grantData.vaultRec
	ownerPub := grantData.ownerPub
	head := grantData.head
	body := grantData.body
	binding := grantData.binding
	blobDigest := grantData.blobDigest
	bindingDigest := grantData.bindingDigest

	// Compute upper-bound lease deadline Q.Deadline (provider access token cutoff is additionally enforced at approval).
	qDeadline := minTime(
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
	)

	// Discard refresh token immediately after provider exchange.
	clear(refreshBytes)

	if err != nil {
		return leaseSummary{}, err
	}

	defer func() {
		accessToken = ""
	}()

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

	if accessExpiry.IsZero() {
		return leaseSummary{}, errLeaseLifetimeExpired
	}

	providerCutoff := accessExpiry.UTC().Add(-leaseAccessTokenSafetyBuf)
	grantCutoff := minTime(
		time.Unix(curHead.ExpiresAt, 0).UTC(),
		time.Unix(int64(finalBinding.ExpiresAt), 0).UTC(), //nolint:gosec // Validated positive timestamp.
	)

	expiresAt := minTime(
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

	// Reserve family publication slot under authority lock before durable bind+audit write.
	m.mu.Lock()
	if m.closed || act.aborted || actCtx.Err() != nil || m.vaultGrants.isRetiringOrClosed(offer.tenant, offer.grantID) {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseFamilyInactive
	}

	if _, exists := m.leasesByFamily[offer.sid]; exists {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseProposalConflict
	}

	if len(m.leasesByFamily) >= leaseMaxRAMActive {
		m.mu.Unlock()
		return leaseSummary{}, errLeaseCapacityExceeded
	}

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

	if m.leaseStore == nil {
		cleanupPlaceholder()
		return leaseSummary{}, errMissingLeaseStore
	}

	if bindErr := m.leaseStore.BindLeaseFamilyAndRecordEvent(actCtx, offer.sid, now, issuedEvent); bindErr != nil {
		cleanupPlaceholder()
		return leaseSummary{}, fmt.Errorf("%w: %w", errLeaseAuditRequired, bindErr)
	}

	// Publish into RAM under authority lock ONLY if not closed/aborted/revoked mid-exchange or mid-audit.
	m.mu.Lock()
	if m.closed || act.aborted || placeholder.revoked || actCtx.Err() != nil || m.vaultGrants.isRetiringOrClosed(offer.tenant, offer.grantID) {
		if cur, ok := m.leasesByFamily[offer.sid]; ok && cur == placeholder {
			delete(m.leasesByFamily, offer.sid)
		}

		if cur, ok := m.leasesByID[leaseID]; ok && cur == placeholder {
			delete(m.leasesByID, leaseID)
		}

		placeholder.wipe()
		m.mu.Unlock()

		m.recordBestEffortAudit(LeaseEventInput{
			At:        m.now(),
			LeaseID:   leaseID,
			Tenant:    offer.tenant,
			FamilyID:  offer.sid,
			ClientID:  offer.clientID,
			Provider:  offer.provider,
			Ops:       cloneStringSlice(offer.allowedOps),
			ExpiresAt: expiresAt.Unix(),
			Calls:     0,
			Event:     LeaseEventRevoked,
			Reason:    "revoked_during_activation",
		})

		return leaseSummary{}, errLeaseFamilyInactive
	}

	placeholder.accessToken = accessToken
	placeholder.publishing = false
	summary := placeholder.summary(rotated)
	m.mu.Unlock()

	return summary, nil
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
	now := m.now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, nil, nil, errLeaseEngineClosed
	}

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

	// Atomically consume the pairing proposal ONCE so it can never be replayed.
	delete(m.proposalsByRef, refHashHex)

	if m.proposalByFamily[prop.sid] == refHashHex {
		delete(m.proposalByFamily, prop.sid)
	}

	prop.wipe()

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
		id:       actID,
		tenant:   sess.Tenant,
		familyID: offer.sid,
		vaultID:  cloneBytes(offer.vaultID),
		grantID:  cloneBytes(offer.grantID),
		provider: offer.provider,
		account:  offer.account,
		cancel:   cancel,
		done:     make(chan struct{}),
	}
	m.inFlightAct[actID] = act
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	release := func() {
		cancel()

		m.mu.Lock()
		delete(m.inFlightAct, actID)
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

	m.revokeMatching(reason, func(t TenantKey, _ string, _ []byte, gid []byte, _ Provider, _ string) bool {
		return t == norm && bytes.Equal(gid, grantID)
	})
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
			if m.proposalByFamily[prop.sid] == refHash {
				delete(m.proposalByFamily, prop.sid)
			}

			prop.wipe()
			delete(m.proposalsByRef, refHash)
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

	if err := m.reverifyLeaseBackingState(ctx, normTenant, familyID); err != nil {
		return nil, nil, nil, err
	}

	// Acquire authority lock to verify identity, deadline, policy/resource constraints, and atomically reserve call count.
	now := m.now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	lease, exists := m.leasesByFamily[familyID]
	if !exists || lease == nil || lease.publishing || lease.revoked {
		m.mu.Unlock()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	if lease.tenant != normTenant || lease.clientID != claims.ClientID || lease.sid != claims.SessionID {
		m.mu.Unlock()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	if !now.Before(lease.expiresAt) || time.Since(lease.createdMono) >= lease.maxLifetime {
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
		var ev *LeaseEventInput

		if len(lease.inFlightDone) == 0 {
			auditEv := lease.auditEvent(now, LeaseEventExhausted, "call_cap_exhausted")
			ev = &auditEv
			lease.revoked = true
			lease.wipe()
			delete(m.leasesByFamily, familyID)
			delete(m.leasesByID, lease.leaseID)
		}
		m.mu.Unlock()

		if ev != nil {
			m.recordBestEffortAudit(*ev)
		}

		return nil, nil, nil, errLeaseUnlockRequired
	}

	// Validate op & resource constraints against the active lease policy BEFORE reserving calls.
	callOps, callCount, policyErr := m.validateLeaseToolCallLocked(lease, toolName, rawArgs)
	if policyErr != nil {
		deniedEv := lease.auditEvent(now, LeaseEventDenied, "policy_denied")
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return nil, nil, nil, policyErr
	}

	if lease.usedCalls+callCount > lease.maxCalls {
		deniedEv := lease.auditEvent(now, LeaseEventDenied, "call_cap_exceeded")
		m.mu.Unlock()

		m.recordBestEffortAudit(deniedEv)

		return nil, nil, nil, errLeaseCallCapExceeded
	}

	// Atomically reserve call count under authority lock!
	lease.usedCalls += callCount
	reservedCalls := lease.usedCalls
	reachedCap := lease.usedCalls >= lease.maxCalls

	m.nextSeq++
	dispatchID := m.nextSeq
	callCtx, callCancel := context.WithCancel(ctx)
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
		onUnauthorized: func() {
			m.RevokeByIDWithEvent(capturedLeaseID, LeaseEventInvalidToken, "upstream_unauthorized")
		},
	}
	m.mu.Unlock()

	releaseFn := func() {
		exec.accessToken = ""

		callCancel()

		var exhaustedEv *LeaseEventInput

		m.mu.Lock()
		delete(lease.inFlightCancels, dispatchID)
		delete(lease.inFlightDone, dispatchID)

		if reachedCap && !lease.revoked && len(lease.inFlightDone) == 0 {
			ev := lease.auditEvent(m.now(), LeaseEventExhausted, "call_cap_exhausted")
			exhaustedEv = &ev
			lease.revoked = true
			lease.wipe()

			if cur, ok := m.leasesByFamily[familyID]; ok && cur == lease {
				delete(m.leasesByFamily, familyID)
			}

			if cur, ok := m.leasesByID[capturedLeaseID]; ok && cur == lease {
				delete(m.leasesByID, capturedLeaseID)
			}
		}
		m.mu.Unlock()

		close(doneCh)

		if exhaustedEv != nil {
			m.recordBestEffortAudit(*exhaustedEv)
		}
	}

	// Required dispatch audit write (outside authority lock). Fail dispatch cleanly and roll back reservation on error!
	if m.leaseStore == nil {
		m.rollbackDispatchReservation(lease, dispatchID, callCount, callCancel, doneCh, exec)
		return nil, nil, nil, errMissingLeaseStore
	}

	if auditErr := m.leaseStore.RecordLeaseEvent(callCtx, dispatchEvent); auditErr != nil {
		m.rollbackDispatchReservation(lease, dispatchID, callCount, callCancel, doneCh, exec)
		return nil, nil, nil, fmt.Errorf("%w: %w", errLeaseAuditRequired, auditErr)
	}

	// Re-check cancellation in case lease was revoked while recording dispatch audit.
	if callCtx.Err() != nil {
		releaseFn()
		return nil, nil, nil, errLeaseUnlockRequired
	}

	return callCtx, exec, releaseFn, nil
}

func (m *leaseManager) reverifyLeaseBackingState(ctx context.Context, normTenant TenantKey, familyID string) error {
	now := m.now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errLeaseUnlockRequired
	}

	expiredEvents := m.pruneLocked(now)
	leaseSnapshot, ok := m.leasesByFamily[familyID]

	var (
		wantVaultID    []byte
		wantEpoch      int64
		wantGrantID    []byte
		wantGeneration int64
		leaseID        string
	)

	if ok && leaseSnapshot != nil && !leaseSnapshot.publishing && !leaseSnapshot.revoked {
		wantVaultID = cloneBytes(leaseSnapshot.vaultID)
		wantEpoch = leaseSnapshot.epoch
		wantGrantID = cloneBytes(leaseSnapshot.grantID)
		wantGeneration = leaseSnapshot.generation
		leaseID = leaseSnapshot.leaseID
	} else {
		ok = false
	}
	m.mu.Unlock()

	for _, ev := range expiredEvents {
		m.recordBestEffortAudit(ev)
	}

	if !ok {
		return errLeaseUnlockRequired
	}

	if m.vaultStore != nil {
		curVault, vErr := m.vaultStore.GetVaultByOwner(ctx, normTenant)
		if vErr != nil || !bytes.Equal(curVault.VaultID, wantVaultID) || curVault.Epoch != wantEpoch {
			m.RevokeByID(normTenant, leaseID, "vault_epoch_changed")
			return errLeaseUnlockRequired
		}
	}

	if m.grantStore != nil {
		curHead, hErr := m.grantStore.GetGrant(ctx, normTenant, wantGrantID)
		if hErr != nil || curHead.State != GrantStateCurrent || curHead.Epoch != wantEpoch || curHead.Generation != wantGeneration || curHead.ExpiresAt <= now.Unix() {
			m.RevokeByID(normTenant, leaseID, "grant_changed")
			return errLeaseUnlockRequired
		}
	}

	return nil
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

	if !lease.revoked && lease.usedCalls >= callCount {
		lease.usedCalls -= callCount
	}
	m.mu.Unlock()

	close(doneCh)
}

func (m *leaseManager) validateLeaseToolCallLocked(
	lease *activeLease,
	toolName string,
	rawArgs json.RawMessage,
) ([]string, int64, error) {
	if isForbiddenLeaseTool(toolName) && toolName != toolNameWorkitRead {
		return nil, 0, fmt.Errorf("%w: tool %q is forbidden", errLeaseOperationDenied, toolName)
	}

	if rawArgsHasGenericURL(rawArgs) {
		return nil, 0, fmt.Errorf("%w: generic URLs are prohibited on delegated leases", errLeaseOperationDenied)
	}

	if toolName == toolNameWorkitRead {
		if lease.provider != ProviderGoogle {
			return nil, 0, fmt.Errorf("%w: workit_read requires a google lease", errLeaseOperationDenied)
		}

		var env readEnvelopeRequest
		if len(bytes.TrimSpace(rawArgs)) == 0 || json.Unmarshal(rawArgs, &env) != nil {
			return nil, 0, fmt.Errorf("%w: invalid workit_read payload", errLeaseOperationDenied)
		}

		if len(env.Calls) == 0 || len(env.Calls) > maxWorkitReadCalls {
			return nil, 0, fmt.Errorf("%w: batch size must be between 1 and %d", errLeaseOperationDenied, maxWorkitReadCalls)
		}

		if acct := normalizeAccount(env.Account); acct != "" && acct != lease.account {
			return nil, 0, fmt.Errorf("%w: account mismatch", errLeaseOperationDenied)
		}

		ops := make([]string, 0, len(env.Calls))
		for _, call := range env.Calls {
			op := strings.TrimSpace(call.Op)
			if op == "" || !slices.Contains(lease.allowedOps, op) {
				return nil, 0, fmt.Errorf("%w: operation %q not authorized by lease", errLeaseOperationDenied, op)
			}

			if m.catalog == nil {
				return nil, 0, fmt.Errorf("%w: read catalog unavailable", errLeaseOperationDenied)
			}

			if _, ok := m.catalog.lookup(op); !ok {
				return nil, 0, fmt.Errorf("%w: unknown catalog operation %q", errLeaseOperationDenied, op)
			}

			if err := checkLeaseResourceConstraints(lease.resourceConstraints, op, call.Args); err != nil {
				return nil, 0, err
			}

			ops = append(ops, op)
		}

		return ops, int64(len(env.Calls)), nil
	}

	if !slices.Contains(lease.allowedOps, toolName) {
		return nil, 0, fmt.Errorf("%w: tool %q not authorized by lease", errLeaseOperationDenied, toolName)
	}

	var argsMap map[string]any
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &argsMap); err != nil {
			return nil, 0, fmt.Errorf("%w: invalid tool arguments", errLeaseOperationDenied)
		}
	}

	if acct, _ := argsMap["account"].(string); normalizeAccount(acct) != "" && normalizeAccount(acct) != lease.account {
		return nil, 0, fmt.Errorf("%w: account mismatch", errLeaseOperationDenied)
	}

	if err := checkLeaseResourceConstraints(lease.resourceConstraints, toolName, argsMap); err != nil {
		return nil, 0, err
	}

	return []string{toolName}, 1, nil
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

func checkLeaseResourceConstraints(constraints map[string]string, op string, args map[string]any) error {
	if len(constraints) == 0 {
		return nil
	}

	if wantCal, ok := constraints[leaseConstraintCalendarID]; ok {
		gotCal := firstNonEmptyArgString(args, "calendar_id", "calendarId")
		if gotCal == "" {
			gotCal = "primary"
		}

		if gotCal != wantCal {
			return fmt.Errorf("%w: calendar_id constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantQuery, ok := constraints[leaseConstraintQuery]; ok {
		gotQuery := firstNonEmptyArgString(args, "query", "q")
		if gotQuery != wantQuery {
			return fmt.Errorf("%w: query constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantLabel, ok := constraints[leaseConstraintLabel]; ok {
		if !matchesLabelConstraint(op, args, wantLabel) {
			return fmt.Errorf("%w: label constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantFolder, ok := constraints[leaseConstraintFolder]; ok {
		if !matchesFolderConstraint(args, wantFolder) {
			return fmt.Errorf("%w: folder constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantTarget, ok := constraints[leaseConstraintTarget]; ok {
		gotTarget := firstNonEmptyArgString(
			args,
			"file_id",
			"fileId",
			"message_id",
			"id",
			"threadId",
			"eventId",
			"event_id",
			"spreadsheetId",
			"documentId",
			"presentationId",
			"tasklist",
			"task",
			"resourceName",
		)
		if gotTarget != wantTarget {
			return fmt.Errorf("%w: target resource constraint mismatch", errLeaseOperationDenied)
		}
	}

	if wantLimitRaw, ok := constraints[leaseConstraintMaxLimit]; ok {
		maxLim, err := strconv.ParseInt(wantLimitRaw, 10, 64)
		if err != nil || maxLim < 1 {
			return fmt.Errorf("%w: invalid max_limit constraint", errLeaseOperationDenied)
		}

		gotLim, hasLim := firstArgInt64(args, "max_results", "maxResults", "page_size", "pageSize", "top")
		if !hasLim || gotLim < 1 || gotLim > maxLim {
			return fmt.Errorf("%w: limit must be explicitly between 1 and %d", errLeaseOperationDenied, maxLim)
		}
	}

	return nil
}

func firstNonEmptyArgString(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if raw, ok := args[k]; ok {
			if s, isStr := raw.(string); isStr {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}

	return ""
}

func firstArgInt64(args map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		raw, ok := args[k]
		if !ok {
			continue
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
	}

	return 0, false
}

func matchesLabelConstraint(op string, args map[string]any, wantLabel string) bool {
	if rawLabels, ok := args["labelIds"]; ok {
		switch lv := rawLabels.(type) {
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

	if lbl := firstNonEmptyArgString(args, "label"); lbl != "" {
		return lbl == wantLabel
	}

	if op == toolGmailSearch {
		q := firstNonEmptyArgString(args, "query", "q")
		return strings.Contains(q, "label:"+wantLabel)
	}

	return false
}

func matchesFolderConstraint(args map[string]any, wantFolder string) bool {
	if folder := firstNonEmptyArgString(args, "folder", "folder_id", "folderId"); folder != "" {
		return folder == wantFolder
	}

	q := firstNonEmptyArgString(args, "query", "q")
	if q != "" && strings.Contains(q, "'"+wantFolder+"' in parents") {
		return true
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
}

func (t *leaseUnauthorizedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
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
