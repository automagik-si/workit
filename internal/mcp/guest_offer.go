package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/automagik-si/workit/internal/googleapi"
	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	defaultCustodyEnvironment     = "production"
	defaultGuestOfferTTL          = 60 * time.Second
	defaultExecHandleTTL          = 60 * time.Second
	defaultGrantMaxLifetime       = 90 * 24 * time.Hour
	defaultCustodyExchangeTimeout = defaultJWKSHTTPTime
	defaultCustodyCleanupTimeout  = 5 * time.Second
	claimSecretBytes              = 32
	offerIDBytes                  = 32
	execHandleBytes               = 32
	maxRAMClaimEntries            = 4096
	maxRAMOffers                  = 4096
	maxRAMHandles                 = 4096
	maxRAMGrantAccounts           = 4096
	maxProposalAllowedOps         = maxWorkitReadCalls
	maxConstraintValueBytes       = 256
	headerWorkitGrant             = "Workit-Grant"
	custodyActionMCPRead          = "mcp_read"
	custodyActionAckReplace       = "ack_replacement"
	custodyOpAck                  = "custody.ack"
	custodyConstraintProvider     = "provider"
	custodyConstraintAccount      = "account"
	custodyConstraintTool         = "tool"
	oauthGrantTypeRefresh         = "refresh_token"
	oauthFieldClientID            = "client_id"
	toolDriveList                 = "drive_list"
	toolDriveSearch               = "drive_search"
	toolDriveGet                  = "drive_get"
	toolDriveRead                 = "drive_read"
	toolGmailSearch               = "gmail_search"
	toolGmailGet                  = "gmail_get"
	toolCalendarListEvents        = "calendar_list_events"
	toolM365OutlookSearch         = "m365_outlook_search"
	toolM365OutlookGet            = "m365_outlook_get"
	toolM365CalendarEvents        = "m365_calendar_events"
	toolM365CalendarFreeBusy      = "m365_calendar_freebusy"
)

var (
	errClientCustodyDisabled     = errors.New("mcp: client custody is disabled")
	errInvalidGuestIdentity      = errors.New("mcp: dedicated guest signer key and id are required when client custody is enabled")
	errGuestKeySharesBrokerKey   = errors.New("mcp: guest signer key must be separate from broker signing key")
	errGuestKeySharesMasterKey   = errors.New("mcp: guest signer key must be separate from master key")
	errInvalidBootID             = errors.New("mcp: boot_id must be 16 bytes")
	errInvalidEnvironment        = errors.New("mcp: invalid custody environment label")
	errInvalidCallerBinding      = errors.New("mcp: authenticated caller binding (client_id and sid/jti) is required")
	errDirectTokenRequired       = errors.New("mcp: direct Automagik ID token required")
	errCustodyClaimGone          = errors.New("mcp: sealed grant claim expired or unavailable")
	errCustodyGrantDeleted       = errors.New("mcp: sealed grant was deleted")
	errInvalidClaimSecret        = errors.New("mcp: invalid claim secret")
	errRecoveryOfferRequired     = errors.New("mcp: server restart requires a fresh guest offer to acknowledge staged replacement")
	errCustodyOfferNotFound      = errors.New("mcp: guest offer not found, expired, or already used")
	errCustodyOfferInvalid       = errors.New("mcp: invalid guest offer request")
	errCustodyProposalRejected   = errors.New("mcp: operation proposal rejected by policy")
	errCustodyHandleInvalid      = errors.New("mcp: invalid, expired, or mismatched Workit-Grant handle")
	errCustodyOutboxFull         = errors.New("mcp: ephemeral custody RAM capacity reached")
	errCustodyEngineClosed       = errors.New("mcp: client custody engine is closed")
	errCustodyProviderExchange   = errors.New("mcp: provider refresh exchange failed")
	errCustodyOperationDenied    = errors.New("mcp: operation is not authorized by the sealed grant handle")
	errCustodyUnsupportedWriteOp = errors.New("mcp: write operations are not permitted on Tier 1A client custody handles")
	errGoogleRefreshInvalidScope = errors.New("mcp: google refresh returned invalid scope claim")
)

var allowedGoogleDedicatedReadTools = map[string]struct{}{
	toolDriveList:          {},
	toolDriveSearch:        {},
	toolDriveGet:           {},
	toolDriveRead:          {},
	toolGmailSearch:        {},
	toolGmailGet:           {},
	toolCalendarListEvents: {},
}

var allowedM365ReadTools = map[string]struct{}{
	toolM365OutlookSearch:    {},
	toolM365OutlookGet:       {},
	toolM365CalendarEvents:   {},
	toolM365CalendarFreeBusy: {},
}

type guestCustodyConfig struct {
	Environment         string
	ResourceURL         string
	SignerKey           ed25519.PrivateKey
	SignerID            []byte
	TrustSet            map[string]ed25519.PublicKey
	BrokerSigningKey    ed25519.PrivateKey
	ConfiguredBrokerKey ed25519.PrivateKey
	MasterKey           []byte
	BootID              []byte
	Grants              GrantStore
	Connections         *connectionManager
	Providers           *providerFactory
	Artifacts           *artifactStore
	Catalog             *googleReadCatalog
	HTTPClient          *http.Client
	ExchangeTimeout     time.Duration
	Now                 func() time.Time
}

type callerPrincipalBinding struct {
	isBroker bool
	clientID string
	sid      string
	jti      string
}

type pendingClaimEntry struct {
	grantID         []byte
	tenant          TenantKey
	provider        Provider
	ownerPub        grantseal.PublicKey
	claimSecretHash [sha256.Size]byte
	createdAt       time.Time
	expiresAt       time.Time
	isReplacement   bool
	sealed          bool
	generation      int64
	account         string
	blob            []byte
	receipt         grantseal.Receipt
	blobHash        [sha256.Size]byte
	bindingHash     [sha256.Size]byte
	withheld        *executionHandle
}

func (p *pendingClaimEntry) wipe() {
	if p == nil {
		return
	}

	clear(p.blob)
	clear(p.claimSecretHash[:])
	clear(p.receipt.Signature)
	clear(p.receipt.SignerID)
	p.blob = nil

	if p.withheld != nil {
		p.withheld.wipe()
		p.withheld = nil
	}
}

type ephemeralOffer struct {
	offerID              string
	tenant               TenantKey
	callerBinding        callerPrincipalBinding
	grantID              []byte
	generation           int64
	provider             Provider
	account              string
	ownerPub             grantseal.PublicKey
	blob                 []byte
	blobDigest           [sha256.Size]byte
	binding              grantseal.GrantBinding
	bindingDigest        [sha256.Size]byte
	proposal             grantseal.OperationProposal
	transcriptBytes      []byte
	guestPriv            grantseal.PrivateKey
	guestPub             grantseal.PublicKey
	challenge            []byte
	offerExpiry          time.Time
	replacementClaimHash [sha256.Size]byte
	recoveryACK          bool
}

func (o *ephemeralOffer) wipe() {
	if o == nil {
		return
	}

	o.guestPriv = grantseal.PrivateKey{}
	clear(o.blob)
	clear(o.transcriptBytes)
	clear(o.challenge)
	clear(o.replacementClaimHash[:])
	o.blob = nil
	o.transcriptBytes = nil
	o.challenge = nil
}

type executionHandle struct {
	tenant              TenantKey
	callerBinding       callerPrincipalBinding
	requestHash         [sha256.Size]byte
	allowedOps          []string
	resourceConstraints map[string]string
	grantID             []byte
	generation          int64
	provider            Provider
	account             string
	scopes              []string
	confirmedScopes     []string
	accessToken         string
	expiresAt           time.Time
}

func (h *executionHandle) wipe() {
	if h == nil {
		return
	}

	h.accessToken = ""
	clear(h.requestHash[:])
}

type grantAccountMeta struct {
	tenant   TenantKey
	provider Provider
	account  string
}

type resolvedGrantExecution struct {
	tenant              TenantKey
	grantID             []byte
	generation          int64
	provider            Provider
	account             string
	scopes              []string
	confirmedScopes     []string
	allowedOps          []string
	resourceConstraints map[string]string
	accessToken         string
	expiresAt           time.Time
	isDelegatedLease    bool
	maxHTTPRequests     int64
	onUnauthorized      func()
}

type resolvedGrantContextKey struct{}

func withResolvedGrantExecution(ctx context.Context, exec *resolvedGrantExecution) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, resolvedGrantContextKey{}, exec)
}

func resolvedGrantFromContext(ctx context.Context) (*resolvedGrantExecution, bool) {
	if ctx == nil {
		return nil, false
	}

	exec, ok := ctx.Value(resolvedGrantContextKey{}).(*resolvedGrantExecution)

	return exec, ok && exec != nil
}

type guestCustodyEngine struct {
	environment string
	resourceURL string
	bootID      []byte
	signerKey   ed25519.PrivateKey
	signerID    []byte
	trustSet    map[string]ed25519.PublicKey

	grants          GrantStore
	connections     *connectionManager
	providers       *providerFactory
	artifacts       *artifactStore
	catalog         *googleReadCatalog
	httpClient      *http.Client
	exchangeTimeout time.Duration
	nowFn           func() time.Time

	mu             sync.Mutex
	closed         bool
	sweepTimer     *time.Timer
	claims         map[string]*pendingClaimEntry
	offers         map[string]*ephemeralOffer
	handles        map[string]*executionHandle
	grantAccounts  map[string]grantAccountMeta
	onGrantDeleted func(tenant TenantKey, grantID []byte)
}

func newGuestCustodyEngine(cfg guestCustodyConfig) (*guestCustodyEngine, error) {
	if cfg.Grants == nil {
		return nil, errMissingGrantStore
	}

	signerKeyCopy, trustSet, err := validateGuestSignerIdentity(
		cfg.SignerKey,
		cfg.SignerID,
		cfg.TrustSet,
		[]ed25519.PrivateKey{cfg.BrokerSigningKey, cfg.ConfiguredBrokerKey},
		cfg.MasterKey,
		true,
	)
	if err != nil {
		return nil, err
	}

	env := strings.TrimSpace(cfg.Environment)
	if env == "" {
		env = defaultCustodyEnvironment
	}

	if err := validateCustodyEnvLabel(env); err != nil {
		return nil, err
	}

	var bootID []byte
	if len(cfg.BootID) == 0 {
		bootID = make([]byte, grantseal.IDSize)
		if _, err := io.ReadFull(rand.Reader, bootID); err != nil {
			return nil, fmt.Errorf("generate guest boot_id: %w", err)
		}
	} else {
		if len(cfg.BootID) != grantseal.IDSize {
			return nil, errInvalidBootID
		}

		bootID = bytes.Clone(cfg.BootID)
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultJWKSHTTPTime}
	}

	noRedirectClient := *hc
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	exchangeTimeout := cfg.ExchangeTimeout
	if exchangeTimeout <= 0 {
		exchangeTimeout = defaultCustodyExchangeTimeout
	}

	return &guestCustodyEngine{
		environment:     env,
		resourceURL:     strings.TrimRight(strings.TrimSpace(cfg.ResourceURL), "/"),
		bootID:          bootID,
		signerKey:       signerKeyCopy,
		signerID:        bytes.Clone(cfg.SignerID),
		trustSet:        trustSet,
		grants:          cfg.Grants,
		connections:     cfg.Connections,
		providers:       cfg.Providers,
		artifacts:       cfg.Artifacts,
		catalog:         cfg.Catalog,
		httpClient:      &noRedirectClient,
		exchangeTimeout: exchangeTimeout,
		nowFn:           nowFn,
		claims:          make(map[string]*pendingClaimEntry),
		offers:          make(map[string]*ephemeralOffer),
		handles:         make(map[string]*executionHandle),
		grantAccounts:   make(map[string]grantAccountMeta),
	}, nil
}

func validateGuestSignerIdentity(
	signerKey ed25519.PrivateKey,
	signerID []byte,
	cfgTrustSet map[string]ed25519.PublicKey,
	brokerKeys []ed25519.PrivateKey,
	masterKey []byte,
	requireID bool,
) (ed25519.PrivateKey, map[string]ed25519.PublicKey, error) {
	if len(signerKey) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("%w: signer key must be %d bytes", errInvalidGuestIdentity, ed25519.PrivateKeySize)
	}

	seed := signerKey[:ed25519.SeedSize]
	if isAllZeroBytes(seed) {
		return nil, nil, fmt.Errorf("%w: signer key seed must not be all zeros", errInvalidGuestIdentity)
	}

	derived := ed25519.NewKeyFromSeed(seed)
	defer clear(derived)

	if subtle.ConstantTimeCompare(signerKey[ed25519.SeedSize:], derived[ed25519.SeedSize:]) != 1 {
		return nil, nil, fmt.Errorf("%w: signer 64-byte Ed25519 private key is internally inconsistent", errInvalidGuestIdentity)
	}

	if requireID || len(signerID) > 0 {
		if len(signerID) == 0 || len(signerID) > grantseal.MaxSignerIDBytes {
			return nil, nil, fmt.Errorf("%w: signer_id length must be in [1,%d]", errInvalidGuestIdentity, grantseal.MaxSignerIDBytes)
		}
	}

	signerPub := signerKey[ed25519.SeedSize:]

	for _, bk := range brokerKeys {
		if len(bk) == 0 {
			continue
		}

		if guestSignerCollidesWithBrokerKey(signerKey, seed, signerPub, bk) {
			return nil, nil, errGuestKeySharesBrokerKey
		}
	}

	if len(masterKey) > 0 && guestSignerCollidesWithMasterKey(signerKey, seed, signerPub, masterKey) {
		return nil, nil, errGuestKeySharesMasterKey
	}

	signerKeyCopy := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(signerKeyCopy, signerKey)

	pubCopy, ok := signerKeyCopy.Public().(ed25519.PublicKey)
	if !ok || len(pubCopy) != ed25519.PublicKeySize {
		clear(signerKeyCopy)
		return nil, nil, errInvalidGuestIdentity
	}

	trustSet := make(map[string]ed25519.PublicKey, len(cfgTrustSet)+1)
	for id, pub := range cfgTrustSet {
		if len(id) == 0 || len(id) > grantseal.MaxSignerIDBytes || len(pub) != ed25519.PublicKeySize || isAllZeroBytes(pub) {
			clear(signerKeyCopy)
			return nil, nil, fmt.Errorf("%w: invalid trust set entry", errInvalidGuestIdentity)
		}

		trustSet[id] = bytes.Clone(pub)
	}

	if len(signerID) > 0 {
		signerIDKey := string(signerID)
		if existing, exists := trustSet[signerIDKey]; exists && subtle.ConstantTimeCompare(existing, pubCopy) != 1 {
			clear(signerKeyCopy)
			return nil, nil, fmt.Errorf("%w: trust set key mismatch for active signer_id", errInvalidGuestIdentity)
		}

		trustSet[signerIDKey] = bytes.Clone(pubCopy)
	}

	return signerKeyCopy, trustSet, nil
}

func isAllZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}

	return acc == 0
}

func guestSignerCollidesWithBrokerKey(signerKey, seed, pub []byte, brokerKey ed25519.PrivateKey) bool {
	if len(brokerKey) == ed25519.PrivateKeySize {
		if subtle.ConstantTimeCompare(signerKey, brokerKey) == 1 ||
			subtle.ConstantTimeCompare(seed, brokerKey[:ed25519.SeedSize]) == 1 ||
			subtle.ConstantTimeCompare(pub, brokerKey[ed25519.SeedSize:]) == 1 {
			return true
		}

		brokerSeedDigest := sha256.Sum256(brokerKey[:ed25519.SeedSize])
		if subtle.ConstantTimeCompare(seed, brokerSeedDigest[:]) == 1 {
			return true
		}
	}

	if len(brokerKey) == ed25519.SeedSize && subtle.ConstantTimeCompare(seed, brokerKey) == 1 {
		return true
	}

	brokerFullDigest := sha256.Sum256(brokerKey)

	return subtle.ConstantTimeCompare(seed, brokerFullDigest[:]) == 1
}

func guestSignerCollidesWithMasterKey(signerKey, seed, pub, masterKey []byte) bool {
	if len(masterKey) == ed25519.SeedSize && subtle.ConstantTimeCompare(seed, masterKey) == 1 {
		return true
	}

	masterDigest := sha256.Sum256(masterKey)
	if subtle.ConstantTimeCompare(seed, masterDigest[:]) == 1 {
		return true
	}

	for _, label := range serviceMasterSubkeyDomains {
		sub, err := deriveSubkey(masterKey, label)
		if err != nil {
			continue
		}

		subDigest := sha256.Sum256(sub)
		collides := (len(sub) == ed25519.SeedSize && subtle.ConstantTimeCompare(seed, sub) == 1) ||
			subtle.ConstantTimeCompare(seed, subDigest[:]) == 1

		if !collides && len(sub) == ed25519.SeedSize {
			derivedKey := ed25519.NewKeyFromSeed(sub)
			collides = guestSignerCollidesWithBrokerKey(signerKey, seed, pub, derivedKey)
			clear(derivedKey)
		}

		clear(subDigest[:])
		clear(sub)

		if collides {
			return true
		}
	}

	return false
}

func validateCustodyEnvLabel(env string) error {
	if env == "" {
		return errInvalidEnvironment
	}

	for i := range len(env) {
		b := env[i]
		if b <= 0x20 || b >= 0x7f {
			return fmt.Errorf("%w: non-printable or whitespace character", errInvalidEnvironment)
		}
	}

	return nil
}

func (e *guestCustodyEngine) isClosed() bool {
	if e == nil {
		return true
	}

	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()

	return closed
}

func (e *guestCustodyEngine) Close() {
	if e == nil {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.closed = true
	if e.sweepTimer != nil {
		e.sweepTimer.Stop()
		e.sweepTimer = nil
	}

	for k, entry := range e.claims {
		entry.wipe()
		delete(e.claims, k)
	}

	for k, offer := range e.offers {
		offer.wipe()
		delete(e.offers, k)
	}

	for k, handle := range e.handles {
		handle.wipe()
		delete(e.handles, k)
	}

	clear(e.grantAccounts)
}

func (e *guestCustodyEngine) Sweep(now time.Time) {
	if e == nil {
		return
	}

	if now.IsZero() {
		now = e.nowFn()
	}

	nowUTC := now.UTC()

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return
	}

	e.pruneLocked(nowUTC)
	e.scheduleSweepLocked(nowUTC)
}

func (e *guestCustodyEngine) onSweepTimer() {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return
	}

	now := e.nowFn().UTC()
	e.pruneLocked(now)
	e.scheduleSweepLocked(now)
}

func (e *guestCustodyEngine) scheduleSweepLocked(now time.Time) {
	if e.closed {
		return
	}

	var (
		earliest time.Time
		hasEntry bool
	)

	consider := func(deadline time.Time) {
		if deadline.IsZero() {
			return
		}

		if !hasEntry || deadline.Before(earliest) {
			earliest = deadline
			hasEntry = true
		}
	}

	for _, entry := range e.claims {
		consider(entry.expiresAt)

		if entry.withheld != nil {
			consider(entry.withheld.expiresAt)
		}
	}

	for _, offer := range e.offers {
		consider(offer.offerExpiry)
	}

	for _, handle := range e.handles {
		consider(handle.expiresAt)
	}

	if e.sweepTimer != nil {
		e.sweepTimer.Stop()
		e.sweepTimer = nil
	}

	if !hasEntry {
		return
	}

	delay := earliest.Sub(now) + time.Millisecond
	if delay <= 0 {
		delay = time.Millisecond
	}

	e.sweepTimer = time.AfterFunc(delay, e.onSweepTimer)
}

func (e *guestCustodyEngine) pruneLocked(now time.Time) {
	for k, entry := range e.claims {
		if now.After(entry.expiresAt) {
			entry.wipe()
			delete(e.claims, k)

			continue
		}

		if entry.withheld != nil && now.After(entry.withheld.expiresAt) {
			entry.withheld.wipe()
			entry.withheld = nil
		}
	}

	for k, offer := range e.offers {
		if now.After(offer.offerExpiry) {
			offer.wipe()
			delete(e.offers, k)
		}
	}

	for k, handle := range e.handles {
		if now.After(handle.expiresAt) {
			handle.wipe()
			delete(e.handles, k)
		}
	}
}

func (e *guestCustodyEngine) evictGrantRAMLocked(tenant TenantKey, grantID []byte) (grantAccountMeta, bool) {
	normTenant := tenant.normalized()
	grantHex := hex.EncodeToString(grantID)

	var (
		meta    grantAccountMeta
		hasMeta bool
	)

	if entry, ok := e.claims[grantHex]; ok && entry.tenant == normTenant {
		if entry.account != "" {
			meta = grantAccountMeta{tenant: normTenant, provider: entry.provider, account: entry.account}
			hasMeta = true
		}

		entry.wipe()
		delete(e.claims, grantHex)
	}

	if m, ok := e.grantAccounts[grantHex]; ok && m.tenant == normTenant {
		meta = m
		hasMeta = true

		delete(e.grantAccounts, grantHex)
	}

	for k, offer := range e.offers {
		if offer.tenant == normTenant && bytes.Equal(offer.grantID, grantID) {
			if !hasMeta && offer.account != "" {
				meta = grantAccountMeta{tenant: normTenant, provider: offer.provider, account: offer.account}
				hasMeta = true
			}

			offer.wipe()
			delete(e.offers, k)
		}
	}

	for k, handle := range e.handles {
		if handle.tenant == normTenant && bytes.Equal(handle.grantID, grantID) {
			if !hasMeta && handle.account != "" {
				meta = grantAccountMeta{tenant: normTenant, provider: handle.provider, account: handle.account}
				hasMeta = true
			}

			handle.wipe()
			delete(e.handles, k)
		}
	}

	return meta, hasMeta
}

func extractCallerPrincipalBinding(claims TokenClaims) (callerPrincipalBinding, error) {
	clientID := strings.TrimSpace(claims.ClientID)
	if clientID == "" {
		return callerPrincipalBinding{}, fmt.Errorf("%w: missing client_id", errInvalidCallerBinding)
	}

	if claims.IsBrokerIssued() {
		sid := strings.TrimSpace(claims.SessionID)
		if !isCanonicalBrokerSessionID(sid) {
			return callerPrincipalBinding{}, fmt.Errorf("%w: invalid broker sid", errInvalidCallerBinding)
		}

		return callerPrincipalBinding{
			isBroker: true,
			clientID: clientID,
			sid:      sid,
		}, nil
	}

	jti := strings.TrimSpace(claims.JTI)
	if jti == "" {
		return callerPrincipalBinding{}, fmt.Errorf("%w: direct token requires jti", errInvalidCallerBinding)
	}

	return callerPrincipalBinding{
		isBroker: false,
		clientID: clientID,
		jti:      jti,
	}, nil
}

func randomBytes32() ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}

	return buf, nil
}

type clientCustodyStartInput struct {
	Mode           CustodyMode
	Provider       Provider
	Services       []string
	Readonly       *bool
	OwnerPublicKey grantseal.PublicKey
}

type clientCustodyStartOutput struct {
	GrantID      []byte
	AuthorizeURL string
	ExpiresAt    time.Time
	ClaimSecret  []byte
	Scopes       []string
}

func (e *guestCustodyEngine) startClientGrant(
	claims TokenClaims,
	in clientCustodyStartInput,
) (clientCustodyStartOutput, error) {
	if claims.IsBrokerIssued() {
		return clientCustodyStartOutput{}, errDirectTokenRequired
	}

	if !claims.HasScope(scopeWrite) {
		return clientCustodyStartOutput{}, errInsufficientScope
	}

	if in.Mode != CustodyClient {
		return clientCustodyStartOutput{}, fmt.Errorf("%w: only mode %q is supported", ErrInvalidCustodyMode, CustodyClient)
	}

	if err := in.Provider.Validate(); err != nil {
		return clientCustodyStartOutput{}, err
	}

	if in.OwnerPublicKey.IsZero() {
		return clientCustodyStartOutput{}, fmt.Errorf("%w: owner_public_key is required", grantseal.ErrInvalidKey)
	}

	if in.Provider == ProviderM365 && in.Readonly != nil && !*in.Readonly {
		return clientCustodyStartOutput{}, errM365ReadOnlyRequired
	}

	if e.isClosed() {
		return clientCustodyStartOutput{}, errCustodyEngineClosed
	}

	claimSecret, err := randomBytes32()
	if err != nil {
		return clientCustodyStartOutput{}, err
	}

	claimHash := sha256.Sum256(claimSecret)
	ownerDigest := in.OwnerPublicKey.Digest()

	sink := &clientCustodyGrantSink{
		engine:   e,
		ownerPub: in.OwnerPublicKey,
	}

	started, err := e.connections.startSealedConnection(SealedStartRequest{
		Mode:          CustodyClient,
		Tenant:        claims.TenantKey().normalized(),
		Provider:      in.Provider,
		RecipientHash: ownerDigest[:],
		Services:      cloneStringSlice(in.Services),
		Readonly:      cloneBoolPtr(in.Readonly),
		Sink:          sink,
	})
	if err != nil {
		clear(claimSecret)
		return clientCustodyStartOutput{}, err
	}

	now := e.nowFn().UTC()
	grantHex := hex.EncodeToString(started.GrantID)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		e.connections.cancelSealedGrant(claims.TenantKey(), started.GrantID)
		clear(claimSecret)

		return clientCustodyStartOutput{}, errCustodyEngineClosed
	}

	e.pruneLocked(now)

	if len(e.claims) >= maxRAMClaimEntries {
		e.mu.Unlock()
		e.connections.cancelSealedGrant(claims.TenantKey(), started.GrantID)
		clear(claimSecret)

		return clientCustodyStartOutput{}, errCustodyOutboxFull
	}

	e.claims[grantHex] = &pendingClaimEntry{
		grantID:         cloneBytes(started.GrantID),
		tenant:          claims.TenantKey().normalized(),
		provider:        in.Provider,
		ownerPub:        in.OwnerPublicKey,
		claimSecretHash: claimHash,
		createdAt:       now,
		expiresAt:       started.ExpiresAt,
		isReplacement:   false,
		sealed:          false,
	}
	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	return clientCustodyStartOutput{
		GrantID:      started.GrantID,
		AuthorizeURL: started.AuthURL,
		ExpiresAt:    started.ExpiresAt,
		ClaimSecret:  claimSecret,
		Scopes:       started.Scopes,
	}, nil
}

type clientCustodyGrantSink struct {
	engine   *guestCustodyEngine
	ownerPub grantseal.PublicKey
}

func (s *clientCustodyGrantSink) HandleSealedCallback(ctx context.Context, result SealedCallbackResult) error {
	e := s.engine

	now := result.CompletedAt.UTC()
	if now.IsZero() {
		now = e.nowFn().UTC()
	}

	normTenant := result.Transaction.Tenant.normalized()
	normAccount := normalizeAccount(result.Account)
	grantHex := hex.EncodeToString(result.Transaction.GrantID)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return errCustodyEngineClosed
	}

	e.pruneLocked(now)
	entry, ok := e.claims[grantHex]

	if !ok || entry.tenant != normTenant || entry.provider != result.Provider || entry.sealed || now.After(entry.expiresAt) {
		e.mu.Unlock()
		return errSealedTxNotFound
	}

	ownerPub := entry.ownerPub
	e.mu.Unlock()

	if !ownerPub.Equal(s.ownerPub) {
		return errSealedTxInvalid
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
		Mode:               grantseal.ModeClient,
		VaultID:            nil,
		Epoch:              0,
		GrantID:            cloneBytes(result.Transaction.GrantID),
		Generation:         1,
		Provider:           string(result.Provider),
		Account:            normAccount,
		RequestedScopes:    requestedScopes,
		ConfirmedScopes:    confirmedScopes,
		OwnerPublicKeyHash: ownerPub.Digest(),
		IssuedAt:           uint64(now.Unix()),       //nolint:gosec // UTC timestamp > 0.
		ExpiresAt:          uint64(expiresAt.Unix()), //nolint:gosec // UTC timestamp > 0.
	}

	refreshBytes := []byte(result.RefreshToken)
	defer clear(refreshBytes)

	blob, dek, err := grantseal.SealGrant(ownerPub, binding, refreshBytes)
	if err != nil {
		return fmt.Errorf("seal initial client grant: %w", err)
	}

	clear(dek)

	receipt, err := grantseal.SignReceipt(e.signerKey, e.signerID, blob)
	if err != nil {
		clear(blob)
		return fmt.Errorf("sign initial client grant receipt: %w", err)
	}

	blobDigest := sha256.Sum256(blob)

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		clear(blob)
		return fmt.Errorf("compute binding digest: %w", err)
	}

	pendingUntil := now.Add(defaultSealedPendingTTL)
	if expiresAt.Before(pendingUntil) {
		pendingUntil = expiresAt
	}

	pendingUntilSec := pendingUntil.Unix()

	ownerDigest := ownerPub.Digest()
	head := GrantHead{
		GrantID:       cloneBytes(result.Transaction.GrantID),
		Provider:      result.Provider,
		Mode:          CustodyClient,
		VaultID:       nil,
		Epoch:         0,
		RecipientHash: ownerDigest[:],
		Generation:    1,
		BlobHash:      blobDigest[:],
		BindingHash:   bindingDigest[:],
		ExpiresAt:     expiresAt.Unix(),
		State:         GrantStatePending,
		PendingUntil:  &pendingUntilSec,
		Revision:      1,
	}

	if _, err := e.grants.CreatePendingGrant(ctx, normTenant, normAccount, head); err != nil {
		clear(blob)
		return fmt.Errorf("create pending grant head: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		clear(blob)
		clear(receipt.Signature)
		clear(receipt.SignerID)

		return errCustodyEngineClosed
	}

	liveEntry, stillExists := e.claims[grantHex]
	if !stillExists || liveEntry.tenant != normTenant {
		clear(blob)
		return errSealedTxCanceled
	}

	liveEntry.sealed = true
	liveEntry.generation = 1
	liveEntry.account = normAccount
	liveEntry.blob = blob
	liveEntry.receipt = receipt
	liveEntry.blobHash = blobDigest
	liveEntry.bindingHash = bindingDigest
	liveEntry.expiresAt = pendingUntil

	if len(e.grantAccounts) < maxRAMGrantAccounts {
		e.grantAccounts[grantHex] = grantAccountMeta{
			tenant:   normTenant,
			provider: result.Provider,
			account:  normAccount,
		}
	}

	e.scheduleSweepLocked(now)

	return nil
}

type clientCustodyClaimOutput struct {
	Pending    bool
	GrantID    []byte
	Generation int64
	Blob       []byte
	Receipt    grantseal.Receipt
	ExpiresAt  time.Time
}

func (e *guestCustodyEngine) claimClientGrant(
	ctx context.Context,
	claims TokenClaims,
	grantID []byte,
	claimSecret []byte,
) (clientCustodyClaimOutput, error) {
	if claims.IsBrokerIssued() {
		return clientCustodyClaimOutput{}, errDirectTokenRequired
	}

	if !claims.HasScope(scopeWrite) {
		return clientCustodyClaimOutput{}, errInsufficientScope
	}

	if len(grantID) != grantIDLen || len(claimSecret) != claimSecretBytes {
		return clientCustodyClaimOutput{}, errInvalidClaimSecret
	}

	normTenant := claims.TenantKey().normalized()
	grantHex := hex.EncodeToString(grantID)
	gotHash := sha256.Sum256(claimSecret)
	now := e.nowFn().UTC()

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return clientCustodyClaimOutput{}, errCustodyEngineClosed
	}

	e.pruneLocked(now)

	entry, ok := e.claims[grantHex]
	if !ok || entry.tenant != normTenant {
		e.mu.Unlock()
		return clientCustodyClaimOutput{}, errCustodyClaimGone
	}

	if subtle.ConstantTimeCompare(entry.claimSecretHash[:], gotHash[:]) != 1 {
		e.mu.Unlock()
		return clientCustodyClaimOutput{}, errInvalidClaimSecret
	}

	if now.After(entry.expiresAt) {
		entry.wipe()
		delete(e.claims, grantHex)
		e.mu.Unlock()

		return clientCustodyClaimOutput{}, errCustodyClaimGone
	}

	if !entry.sealed {
		out := clientCustodyClaimOutput{
			Pending:   true,
			GrantID:   cloneBytes(entry.grantID),
			ExpiresAt: entry.expiresAt,
		}
		e.mu.Unlock()

		return out, nil
	}

	out := clientCustodyClaimOutput{
		Pending:    false,
		GrantID:    cloneBytes(entry.grantID),
		Generation: entry.generation,
		Blob:       cloneBytes(entry.blob),
		Receipt: grantseal.Receipt{
			SignerID:  cloneBytes(entry.receipt.SignerID),
			Signature: cloneBytes(entry.receipt.Signature),
		},
		ExpiresAt: entry.expiresAt,
	}
	expectedBlobHash := entry.blobHash
	e.mu.Unlock()

	head, err := e.grants.GetGrant(ctx, normTenant, grantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			e.mu.Lock()
			if stale, exists := e.claims[grantHex]; exists && stale.tenant == normTenant {
				stale.wipe()
				delete(e.claims, grantHex)
			}
			e.mu.Unlock()

			return clientCustodyClaimOutput{}, errCustodyClaimGone
		}

		return clientCustodyClaimOutput{}, fmt.Errorf("verify claim head: %w", err)
	}

	if head.State != GrantStatePending || head.Generation != out.Generation || !bytes.Equal(head.BlobHash, expectedBlobHash[:]) {
		return clientCustodyClaimOutput{}, errCustodyClaimGone
	}

	return out, nil
}

type clientCustodyAckInput struct {
	GrantID     []byte
	Generation  int64
	BlobHash    []byte
	BindingHash []byte
	ClaimSecret []byte
	OfferID     string
	GuestFrame  []byte
}

type clientCustodyAckOutput struct {
	GrantID              []byte
	Generation           int64
	State                GrantState
	Revision             int64
	ExpiresAt            time.Time
	WorkitGrant          string
	WorkitGrantExpiresAt time.Time
}

func (e *guestCustodyEngine) ackClientGrant(
	ctx context.Context,
	claims TokenClaims,
	in clientCustodyAckInput,
) (clientCustodyAckOutput, error) {
	if claims.IsBrokerIssued() {
		return clientCustodyAckOutput{}, errDirectTokenRequired
	}

	if !claims.HasScope(scopeWrite) {
		return clientCustodyAckOutput{}, errInsufficientScope
	}

	if len(in.GrantID) != grantIDLen || len(in.BlobHash) != grantHashLen || len(in.BindingHash) != grantHashLen || in.Generation <= 0 {
		return clientCustodyAckOutput{}, errInvalidGrantHead
	}

	hasSecret := len(in.ClaimSecret) > 0
	hasRecovery := strings.TrimSpace(in.OfferID) != "" || len(in.GuestFrame) > 0

	if hasSecret == hasRecovery {
		return clientCustodyAckOutput{}, fmt.Errorf("%w: provide either claim_secret or recovery offer_id+guest_frame", errCustodyOfferInvalid)
	}

	if hasSecret && len(in.ClaimSecret) != claimSecretBytes {
		return clientCustodyAckOutput{}, errInvalidClaimSecret
	}

	if hasRecovery && (strings.TrimSpace(in.OfferID) == "" || len(in.GuestFrame) != grantseal.Frame32Size) {
		return clientCustodyAckOutput{}, fmt.Errorf("%w: recovery ack requires offer_id and 1191-byte guest_frame", errCustodyOfferInvalid)
	}

	normTenant := claims.TenantKey().normalized()
	grantHex := hex.EncodeToString(in.GrantID)

	unlockGrant := e.connections.lockSealedGrant(in.GrantID)
	defer unlockGrant()

	head, err := e.grants.GetGrant(ctx, normTenant, in.GrantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			e.mu.Lock()
			e.evictGrantRAMLocked(normTenant, in.GrantID)
			e.mu.Unlock()

			return clientCustodyAckOutput{}, errCustodyGrantDeleted
		}

		return clientCustodyAckOutput{}, fmt.Errorf("load grant head for ack: %w", err)
	}

	if head.Mode != CustodyClient {
		return clientCustodyAckOutput{}, errCustodyModeConflict
	}

	// Idempotent ACK for the exact already-committed generation and digests.
	if head.State == GrantStateCurrent {
		if head.Generation == in.Generation &&
			bytes.Equal(head.BlobHash, in.BlobHash) &&
			bytes.Equal(head.BindingHash, in.BindingHash) {
			if hasRecovery {
				if recErr := e.verifyAndConsumeRecoveryOffer(claims, in); recErr != nil {
					return clientCustodyAckOutput{}, recErr
				}
			}

			e.mu.Lock()
			if stale, ok := e.claims[grantHex]; ok && stale.tenant == normTenant {
				stale.wipe()
				delete(e.claims, grantHex)
			}
			e.mu.Unlock()

			return clientCustodyAckOutput{
				GrantID:    cloneBytes(head.GrantID),
				Generation: head.Generation,
				State:      head.State,
				Revision:   head.Revision,
				ExpiresAt:  time.Unix(head.ExpiresAt, 0).UTC(),
			}, nil
		}

		return clientCustodyAckOutput{}, errGrantVersionConflict
	}

	if head.State != GrantStatePending {
		return clientCustodyAckOutput{}, errGrantCASConflict
	}

	if head.Generation != in.Generation ||
		!bytes.Equal(head.BlobHash, in.BlobHash) ||
		!bytes.Equal(head.BindingHash, in.BindingHash) {
		return clientCustodyAckOutput{}, errGrantVersionConflict
	}

	if hasSecret {
		if verifyErr := e.verifyClaimSecretForAck(normTenant, grantHex, in, head); verifyErr != nil {
			return clientCustodyAckOutput{}, verifyErr
		}
	} else {
		if recErr := e.verifyAndConsumeRecoveryOffer(claims, in); recErr != nil {
			return clientCustodyAckOutput{}, recErr
		}
	}

	committed, err := e.grants.CommitGrant(ctx, grantExpectedFromHead(normTenant, head), in.BlobHash, in.BindingHash)
	if err != nil {
		return clientCustodyAckOutput{}, fmt.Errorf("commit grant head: %w", err)
	}

	var withheld *executionHandle

	e.mu.Lock()
	if entry, ok := e.claims[grantHex]; ok && entry.tenant == normTenant {
		withheld = entry.withheld
		entry.withheld = nil
		entry.wipe()
		delete(e.claims, grantHex)
	}

	e.scheduleSweepLocked(e.nowFn().UTC())
	e.mu.Unlock()

	out := clientCustodyAckOutput{
		GrantID:    cloneBytes(committed.GrantID),
		Generation: committed.Generation,
		State:      committed.State,
		Revision:   committed.Revision,
		ExpiresAt:  time.Unix(committed.ExpiresAt, 0).UTC(),
	}

	if withheld != nil {
		rawHandle, handleExpiry, released := e.releaseWithheldExecutionHandle(normTenant, committed.GrantID, committed.Generation, withheld)
		if released {
			out.WorkitGrant = rawHandle
			out.WorkitGrantExpiresAt = handleExpiry
		}
	}

	return out, nil
}

func (e *guestCustodyEngine) verifyClaimSecretForAck(
	tenant TenantKey,
	grantHex string,
	in clientCustodyAckInput,
	head GrantHead,
) error {
	gotHash := sha256.Sum256(in.ClaimSecret)
	now := e.nowFn().UTC()

	e.mu.Lock()
	defer e.mu.Unlock()

	e.pruneLocked(now)

	entry, ok := e.claims[grantHex]
	if !ok || entry.tenant != tenant {
		nowSec := now.Unix()
		if head.ExpiresAt < nowSec {
			return errGrantExpired
		}

		if head.PendingUntil == nil || *head.PendingUntil < nowSec {
			return errGrantPendingExpired
		}

		if head.Generation >= 1 {
			return errRecoveryOfferRequired
		}

		return errCustodyClaimGone
	}

	if subtle.ConstantTimeCompare(entry.claimSecretHash[:], gotHash[:]) != 1 {
		return errInvalidClaimSecret
	}

	if !entry.sealed ||
		entry.generation != in.Generation ||
		!bytes.Equal(entry.blobHash[:], in.BlobHash) ||
		!bytes.Equal(entry.bindingHash[:], in.BindingHash) {
		return errGrantVersionConflict
	}

	return nil
}

func (e *guestCustodyEngine) verifyAndConsumeRecoveryOffer(claims TokenClaims, in clientCustodyAckInput) error {
	callerBinding, err := extractCallerPrincipalBinding(claims)
	if err != nil {
		return err
	}

	offer, ok := e.popOffer(in.OfferID)
	if !ok {
		return errCustodyOfferNotFound
	}
	defer offer.wipe()

	now := e.nowFn().UTC()
	if now.After(offer.offerExpiry) ||
		!offer.recoveryACK ||
		offer.tenant != claims.TenantKey().normalized() ||
		offer.callerBinding != callerBinding ||
		!bytes.Equal(offer.grantID, in.GrantID) ||
		offer.generation != in.Generation ||
		!bytes.Equal(offer.blobDigest[:], in.BlobHash) ||
		!bytes.Equal(offer.bindingDigest[:], in.BindingHash) {
		return errCustodyOfferNotFound
	}

	dek, err := grantseal.OpenGuestUse(offer.guestPriv, in.GuestFrame, offer.transcriptBytes)
	if err != nil {
		return fmt.Errorf("%w: %w", errCustodyOfferInvalid, err)
	}
	defer clear(dek)

	refreshBytes, innerBinding, err := grantseal.OpenGrantWithDEK(dek, offer.blob)
	if err != nil {
		return fmt.Errorf("%w: %w", errCustodyOfferInvalid, err)
	}
	defer clear(refreshBytes)

	if innerBinding.Environment != e.environment ||
		innerBinding.ResourceURL != e.resourceURL ||
		innerBinding.Issuer != offer.tenant.Issuer ||
		innerBinding.Subject != offer.tenant.Subject ||
		innerBinding.Mode != grantseal.ModeClient ||
		!bytes.Equal(innerBinding.GrantID, offer.grantID) ||
		int64(innerBinding.Generation) != offer.generation || //nolint:gosec // Validated positive generation.
		innerBinding.Provider != string(offer.provider) ||
		innerBinding.Account != offer.account {
		return errGrantVersionConflict
	}

	return nil
}

type clientCustodyOfferInput struct {
	Blob           []byte
	Receipt        grantseal.Receipt
	OwnerPublicKey grantseal.PublicKey
	Proposal       grantseal.OperationProposal
}

type clientCustodyOfferOutput struct {
	OfferID                string
	BootID                 []byte
	Challenge              []byte
	GuestPublicKey         grantseal.PublicKey
	OfferExpiry            uint64
	OfferSignature         grantseal.OfferSignature
	ReplacementClaimSecret []byte
}

func (e *guestCustodyEngine) createOffer(
	ctx context.Context,
	claims TokenClaims,
	in clientCustodyOfferInput,
) (clientCustodyOfferOutput, error) {
	if e.isClosed() {
		return clientCustodyOfferOutput{}, errCustodyEngineClosed
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		return clientCustodyOfferOutput{}, errInsufficientScope
	}

	callerBinding, err := extractCallerPrincipalBinding(claims)
	if err != nil {
		return clientCustodyOfferOutput{}, err
	}

	if in.OwnerPublicKey.IsZero() {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: owner_public_key is required", errCustodyOfferInvalid)
	}

	if verifyErr := grantseal.VerifyReceipt(e.trustSet, in.Receipt, in.Blob); verifyErr != nil {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: receipt verification failed: %w", errCustodyOfferInvalid, verifyErr)
	}

	binding, blobDigest, err := grantseal.InspectGrant(in.Blob)
	if err != nil {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: inspect grant: %w", errCustodyOfferInvalid, err)
	}

	normTenant := claims.TenantKey().normalized()
	now := e.nowFn().UTC()

	if binding.Mode != grantseal.ModeClient || len(binding.VaultID) != 0 || binding.Epoch != 0 {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: grant is not client mode", errCustodyOfferInvalid)
	}

	if binding.Environment != e.environment || binding.ResourceURL != e.resourceURL ||
		binding.Issuer != normTenant.Issuer || binding.Subject != normTenant.Subject {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: grant binding context mismatch", errCustodyOfferInvalid)
	}

	ownerDigest := in.OwnerPublicKey.Digest()
	if subtle.ConstantTimeCompare(ownerDigest[:], binding.OwnerPublicKeyHash[:]) != 1 {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: owner_public_key does not match grant binding", errCustodyOfferInvalid)
	}

	if int64(binding.ExpiresAt) <= now.Unix() { //nolint:gosec // Validated positive timestamp.
		return clientCustodyOfferOutput{}, errGrantExpired
	}

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: %w", errCustodyOfferInvalid, err)
	}

	head, err := e.grants.GetGrant(ctx, normTenant, binding.GrantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			return clientCustodyOfferOutput{}, errCustodyGrantDeleted
		}

		return clientCustodyOfferOutput{}, fmt.Errorf("load grant head for offer: %w", err)
	}

	if head.Mode != CustodyClient ||
		string(head.Provider) != binding.Provider ||
		head.Generation != int64(binding.Generation) || //nolint:gosec // Generation bounded by positive int64.
		!bytes.Equal(head.RecipientHash, ownerDigest[:]) ||
		!bytes.Equal(head.BlobHash, blobDigest[:]) ||
		!bytes.Equal(head.BindingHash, bindingDigest[:]) {
		return clientCustodyOfferOutput{}, errGrantVersionConflict
	}

	if head.ExpiresAt <= now.Unix() {
		return clientCustodyOfferOutput{}, errGrantExpired
	}

	// Verify account tag matches the authoritative head rather than trusting caller claims.
	acctHead, err := e.grants.GetGrantByAccount(ctx, normTenant, head.Provider, binding.Account)
	if err != nil || !bytes.Equal(acctHead.GrantID, head.GrantID) {
		return clientCustodyOfferOutput{}, errGrantVersionConflict
	}

	isRecovery, err := e.validateClosedProposal(claims, callerBinding, head, binding, blobDigest, in.Proposal, now)
	if err != nil {
		return clientCustodyOfferOutput{}, err
	}

	guestPriv, guestPub, err := grantseal.GenerateKeyPair()
	if err != nil {
		return clientCustodyOfferOutput{}, fmt.Errorf("generate ephemeral guest keypair: %w", err)
	}

	challenge, err := randomBytes32()
	if err != nil {
		return clientCustodyOfferOutput{}, err
	}

	offerIDBytesBuf, err := randomBytes32()
	if err != nil {
		return clientCustodyOfferOutput{}, err
	}

	offerID := base64.RawURLEncoding.EncodeToString(offerIDBytesBuf)

	offerExpiry := now.Add(defaultGuestOfferTTL)

	proposalDeadline := time.Unix(int64(in.Proposal.Deadline), 0).UTC() //nolint:gosec // Validated positive deadline.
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

	if isRecovery && head.PendingUntil != nil {
		pendingDeadline := time.Unix(*head.PendingUntil, 0).UTC()
		if pendingDeadline.Before(offerExpiry) {
			offerExpiry = pendingDeadline
		}
	}

	if !offerExpiry.After(now) {
		return clientCustodyOfferOutput{}, errGrantExpired
	}

	offerExpirySec := uint64(offerExpiry.Unix()) //nolint:gosec // Validated > now > 0.
	transcript := grantseal.GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigest,
		Proposal:       in.Proposal,
		BootID:         cloneBytes(e.bootID),
		Challenge:      challenge,
		GuestPublicKey: guestPub,
		OfferExpiry:    offerExpirySec,
	}

	transcriptBytes, err := transcript.MarshalBinary()
	if err != nil {
		return clientCustodyOfferOutput{}, fmt.Errorf("%w: marshal offer transcript: %w", errCustodyOfferInvalid, err)
	}

	offerSig, err := grantseal.SignOffer(e.signerKey, e.signerID, transcriptBytes)
	if err != nil {
		return clientCustodyOfferOutput{}, fmt.Errorf("sign guest offer: %w", err)
	}

	var (
		replacementSecret []byte
		replacementHash   [sha256.Size]byte
	)

	if !isRecovery {
		replacementSecret, err = randomBytes32()
		if err != nil {
			return clientCustodyOfferOutput{}, err
		}

		replacementHash = sha256.Sum256(replacementSecret)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		clear(challenge)
		clear(transcriptBytes)
		clear(replacementSecret)

		return clientCustodyOfferOutput{}, errCustodyEngineClosed
	}

	e.pruneLocked(now)

	if len(e.offers) >= maxRAMOffers {
		e.mu.Unlock()
		clear(replacementSecret)

		return clientCustodyOfferOutput{}, errCustodyOutboxFull
	}

	e.offers[offerID] = &ephemeralOffer{
		offerID:              offerID,
		tenant:               normTenant,
		callerBinding:        callerBinding,
		grantID:              cloneBytes(head.GrantID),
		generation:           head.Generation,
		provider:             head.Provider,
		account:              binding.Account,
		ownerPub:             in.OwnerPublicKey,
		blob:                 cloneBytes(in.Blob),
		blobDigest:           blobDigest,
		binding:              binding,
		bindingDigest:        bindingDigest,
		proposal:             cloneOperationProposal(in.Proposal),
		transcriptBytes:      transcriptBytes,
		guestPriv:            guestPriv,
		guestPub:             guestPub,
		challenge:            cloneBytes(challenge),
		offerExpiry:          offerExpiry,
		replacementClaimHash: replacementHash,
		recoveryACK:          isRecovery,
	}

	grantHex := hex.EncodeToString(head.GrantID)
	if len(e.grantAccounts) < maxRAMGrantAccounts {
		e.grantAccounts[grantHex] = grantAccountMeta{
			tenant:   normTenant,
			provider: head.Provider,
			account:  binding.Account,
		}
	}

	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	return clientCustodyOfferOutput{
		OfferID:                offerID,
		BootID:                 cloneBytes(e.bootID),
		Challenge:              challenge,
		GuestPublicKey:         guestPub,
		OfferExpiry:            offerExpirySec,
		OfferSignature:         offerSig,
		ReplacementClaimSecret: replacementSecret,
	}, nil
}

func (e *guestCustodyEngine) validateClosedProposal(
	claims TokenClaims,
	callerBinding callerPrincipalBinding,
	head GrantHead,
	binding grantseal.GrantBinding,
	blobDigest [sha256.Size]byte,
	q grantseal.OperationProposal,
	now time.Time,
) (bool, error) {
	if err := q.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", errCustodyProposalRejected, err)
	}

	if q.ClientID != callerBinding.clientID {
		return false, fmt.Errorf("%w: proposal client_id does not match authenticated caller", errCustodyProposalRejected)
	}

	if callerBinding.isBroker {
		if q.SID != callerBinding.sid {
			return false, fmt.Errorf("%w: proposal sid does not match broker session family", errCustodyProposalRejected)
		}
	} else if q.SID != "" {
		return false, fmt.Errorf("%w: direct caller proposal must have empty sid", errCustodyProposalRejected)
	}

	if q.MaxCalls != 1 {
		return false, fmt.Errorf("%w: Tier 1A one-shot offers require max_calls=1", errCustodyProposalRejected)
	}

	nowSec := now.Unix()
	maxDeadlineSec := now.Add(defaultGuestOfferTTL).Unix()

	if int64(q.Deadline) <= nowSec || int64(q.Deadline) > maxDeadlineSec { //nolint:gosec // Validated bounded timestamp.
		return false, fmt.Errorf("%w: deadline must be within %s of now", errCustodyProposalRejected, defaultGuestOfferTTL)
	}

	switch q.Action {
	case custodyActionAckReplace:
		if claims.IsBrokerIssued() {
			return false, errDirectTokenRequired
		}

		if !claims.HasScope(scopeWrite) {
			return false, errInsufficientScope
		}

		switch head.State {
		case GrantStatePending:
			if head.Generation < 1 || head.PendingUntil == nil || *head.PendingUntil < nowSec {
				return false, fmt.Errorf("%w: recovery ack offer requires an unexpired pending head or matching current head", errGrantCASConflict)
			}
		case GrantStateCurrent:
			if head.Generation < 1 {
				return false, fmt.Errorf("%w: recovery ack offer requires a valid committed head", errGrantCASConflict)
			}
		default:
			return false, fmt.Errorf("%w: recovery ack offer requires an unexpired pending head or matching current head", errGrantCASConflict)
		}

		if len(q.AllowedOps) != 1 || q.AllowedOps[0] != custodyOpAck {
			return false, fmt.Errorf("%w: recovery ack requires allowed_ops=[%q]", errCustodyProposalRejected, custodyOpAck)
		}

		if subtle.ConstantTimeCompare(q.RequestHash[:], blobDigest[:]) != 1 {
			return false, fmt.Errorf("%w: recovery ack request_hash must equal SHA-256(blob)", errCustodyProposalRejected)
		}

		for k, v := range q.ResourceConstraints {
			if err := validateCommonConstraint(k, v, head.Provider, binding.Account, false); err != nil {
				return false, err
			}
		}

		return true, nil

	case custodyActionMCPRead:
		if head.State != GrantStateCurrent {
			return false, fmt.Errorf("%w: grant head state %q does not allow execution", errGrantCASConflict, head.State)
		}

		if len(q.AllowedOps) == 0 || len(q.AllowedOps) > maxProposalAllowedOps {
			return false, fmt.Errorf("%w: allowed_ops must have 1..%d read operations", errCustodyProposalRejected, maxProposalAllowedOps)
		}

		if err := e.validateReadOpsAndConstraints(head.Provider, binding.Account, q.AllowedOps, q.ResourceConstraints); err != nil {
			return false, err
		}

		return false, nil

	default:
		return false, fmt.Errorf("%w: unsupported proposal action %q", errCustodyProposalRejected, q.Action)
	}
}

func validateCommonConstraint(k, v string, provider Provider, account string, allowTool bool) error {
	if len(v) > maxConstraintValueBytes || strings.Contains(v, "://") {
		return fmt.Errorf("%w: disallowed constraint value for %q", errCustodyProposalRejected, k)
	}

	switch k {
	case custodyConstraintProvider:
		if v != string(provider) {
			return fmt.Errorf("%w: provider constraint mismatch", errCustodyProposalRejected)
		}

		return nil
	case custodyConstraintAccount:
		if normalizeAccount(v) != normalizeAccount(account) {
			return fmt.Errorf("%w: account constraint mismatch", errCustodyProposalRejected)
		}

		return nil
	case custodyConstraintTool:
		if !allowTool {
			return fmt.Errorf("%w: unknown constraint key %q", errCustodyProposalRejected, k)
		}

		return nil
	default:
		return fmt.Errorf("%w: unknown constraint key %q", errCustodyProposalRejected, k)
	}
}

func (e *guestCustodyEngine) validateReadOpsAndConstraints(
	provider Provider,
	account string,
	allowedOps []string,
	constraints map[string]string,
) error {
	var toolConstraint string

	for k, v := range constraints {
		if err := validateCommonConstraint(k, v, provider, account, true); err != nil {
			return err
		}

		if k == custodyConstraintTool {
			toolConstraint = v
		}
	}

	switch provider {
	case ProviderGoogle:
		allCatalog := true
		allDedicated := true

		for _, op := range allowedOps {
			if strings.Contains(op, "://") || strings.ContainsAny(op, "/*? \t\r\n") {
				return fmt.Errorf("%w: generic URL or wildcard op %q rejected", errCustodyProposalRejected, op)
			}

			_, isCatalog := e.catalog.lookup(op)
			_, isDedicated := allowedGoogleDedicatedReadTools[op]

			if !isCatalog {
				allCatalog = false
			}

			if !isDedicated {
				allDedicated = false
			}

			if !isCatalog && !isDedicated {
				return fmt.Errorf("%w: operation %q is not an allowed compiled Google read op", errCustodyProposalRejected, op)
			}
		}

		if !allCatalog && !allDedicated {
			return fmt.Errorf("%w: cannot mix workit_read catalog ops and dedicated tools in one proposal", errCustodyProposalRejected)
		}

		if allDedicated && len(allowedOps) != 1 {
			return fmt.Errorf("%w: dedicated Google read tool proposals must name exactly one tool", errCustodyProposalRejected)
		}

		if toolConstraint != "" {
			if allCatalog && toolConstraint != toolNameWorkitRead {
				return fmt.Errorf("%w: catalog read ops require tool=%q", errCustodyProposalRejected, toolNameWorkitRead)
			}

			if allDedicated && toolConstraint != allowedOps[0] {
				return fmt.Errorf("%w: tool constraint must match dedicated allowed op", errCustodyProposalRejected)
			}
		}

		return nil

	case ProviderM365:
		if len(allowedOps) != 1 {
			return fmt.Errorf("%w: M365 read proposals must name exactly one read tool", errCustodyProposalRejected)
		}

		op := allowedOps[0]
		if _, ok := allowedM365ReadTools[op]; !ok {
			return fmt.Errorf("%w: operation %q is not an allowed M365 read tool", errCustodyProposalRejected, op)
		}

		if toolConstraint != "" && toolConstraint != op {
			return fmt.Errorf("%w: tool constraint must match M365 allowed op", errCustodyProposalRejected)
		}

		return nil

	default:
		return fmt.Errorf("%w: unsupported provider %q", errCustodyProposalRejected, provider)
	}
}

func (e *guestCustodyEngine) popOffer(offerID string) (*ephemeralOffer, bool) {
	trimmed := strings.TrimSpace(offerID)
	if trimmed == "" {
		return nil, false
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	offer, ok := e.offers[trimmed]
	if !ok {
		return nil, false
	}

	delete(e.offers, trimmed)
	e.scheduleSweepLocked(e.nowFn().UTC())

	return offer, true
}

type clientCustodyUseOutput struct {
	ReplacementRequired bool
	WorkitGrant         string
	ExpiresAt           time.Time
	GrantID             []byte
	Generation          int64
	Blob                []byte
	Receipt             grantseal.Receipt
}

func (e *guestCustodyEngine) useOffer(
	ctx context.Context,
	claims TokenClaims,
	offerID string,
	guestFrame []byte,
) (clientCustodyUseOutput, error) {
	if e.isClosed() {
		return clientCustodyUseOutput{}, errCustodyEngineClosed
	}

	if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		return clientCustodyUseOutput{}, errInsufficientScope
	}

	callerBinding, err := extractCallerPrincipalBinding(claims)
	if err != nil {
		return clientCustodyUseOutput{}, err
	}

	// Atomically consume offer ONCE regardless of subsequent success or failure.
	offer, ok := e.popOffer(offerID)
	if !ok {
		if e.isClosed() {
			return clientCustodyUseOutput{}, errCustodyEngineClosed
		}

		return clientCustodyUseOutput{}, errCustodyOfferNotFound
	}
	defer offer.wipe()

	if e.isClosed() {
		return clientCustodyUseOutput{}, errCustodyEngineClosed
	}

	now := e.nowFn().UTC()
	if now.After(offer.offerExpiry) ||
		offer.recoveryACK ||
		offer.tenant != claims.TenantKey().normalized() ||
		offer.callerBinding != callerBinding {
		return clientCustodyUseOutput{}, errCustodyOfferNotFound
	}

	dek, err := grantseal.OpenGuestUse(offer.guestPriv, guestFrame, offer.transcriptBytes)
	if err != nil {
		return clientCustodyUseOutput{}, fmt.Errorf("%w: open guest frame: %w", errCustodyOfferInvalid, err)
	}
	defer clear(dek)

	// Destroy ephemeral private key immediately after decapsulation.
	offer.guestPriv = grantseal.PrivateKey{}

	refreshBytes, innerBinding, err := grantseal.OpenGrantWithDEK(dek, offer.blob)
	if err != nil {
		return clientCustodyUseOutput{}, fmt.Errorf("%w: open sealed grant: %w", errCustodyOfferInvalid, err)
	}
	defer clear(refreshBytes)

	if innerBinding.Environment != e.environment ||
		innerBinding.ResourceURL != e.resourceURL ||
		innerBinding.Issuer != offer.tenant.Issuer ||
		innerBinding.Subject != offer.tenant.Subject ||
		innerBinding.Mode != grantseal.ModeClient ||
		!bytes.Equal(innerBinding.GrantID, offer.grantID) ||
		int64(innerBinding.Generation) != offer.generation || //nolint:gosec // Validated positive generation.
		innerBinding.Provider != string(offer.provider) ||
		innerBinding.Account != offer.account {
		return clientCustodyUseOutput{}, errGrantVersionConflict
	}

	// Serialize per account & grant under the same lock ordering used by connections.go.
	acctLock := e.providers.credentialLock(offer.tenant, offer.provider, offer.account)
	acctLock.Lock()
	defer acctLock.Unlock()

	unlockGrant := e.connections.lockSealedGrant(offer.grantID)
	defer unlockGrant()

	head, err := e.grants.GetGrant(ctx, offer.tenant, offer.grantID)
	if err != nil {
		if errors.Is(err, errGrantNotFound) {
			return clientCustodyUseOutput{}, errCustodyGrantDeleted
		}

		return clientCustodyUseOutput{}, fmt.Errorf("load grant head for use: %w", err)
	}

	ownerDigest := offer.ownerPub.Digest()
	if head.Mode != CustodyClient ||
		head.State != GrantStateCurrent ||
		head.Generation != offer.generation ||
		!bytes.Equal(head.BlobHash, offer.blobDigest[:]) ||
		!bytes.Equal(head.BindingHash, offer.bindingDigest[:]) ||
		!bytes.Equal(head.RecipientHash, ownerDigest[:]) {
		return clientCustodyUseOutput{}, errGrantCASConflict
	}

	// CAS current -> exchanging BEFORE any renewable provider exchange.
	exchangingHead, err := e.grants.BeginGrantExchange(ctx, grantExpectedFromHead(offer.tenant, head))
	if err != nil {
		return clientCustodyUseOutput{}, fmt.Errorf("begin grant exchange: %w", err)
	}

	exchangingExpected := grantExpectedFromHead(offer.tenant, exchangingHead)

	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.exchangeTimeout)
	defer cancel()

	exchangeRes, exErr := e.exchangeProviderRefresh(refreshCtx, offer.provider, innerBinding, string(refreshBytes))
	if exErr != nil {
		// Fail closed: lock grant with a fresh bounded cleanup context so a potentially spent
		// refresh token is never retried blindly and the grant is never stranded in exchanging.
		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("%w: %w (%w)", errCustodyProviderExchange, exErr, lockErr)
		}

		return clientCustodyUseOutput{}, fmt.Errorf("%w: %w", errCustodyProviderExchange, exErr)
	}

	now = e.nowFn().UTC()
	nowSec := now.Unix()

	// Compute effective refresh deadline before choosing between FinishGrantExchange and replacement staging:
	// never extend, reject expired/non-positive deadlines, and trigger replacement staging whenever
	// the provider reports a strictly earlier refresh deadline even if token and scopes are unchanged.
	effectiveExpirySec := exchangingHead.ExpiresAt
	if innerExpSec := int64(innerBinding.ExpiresAt); innerExpSec < effectiveExpirySec { //nolint:gosec // Validated positive UTC timestamp.
		effectiveExpirySec = innerExpSec
	}

	if !exchangeRes.RefreshExpiry.IsZero() {
		refreshExpSec := exchangeRes.RefreshExpiry.UTC().Unix()
		if refreshExpSec <= nowSec {
			if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
				return clientCustodyUseOutput{}, fmt.Errorf("%w (%w)", errGrantExpired, lockErr)
			}

			return clientCustodyUseOutput{}, errGrantExpired
		}

		if refreshExpSec < effectiveExpirySec {
			effectiveExpirySec = refreshExpSec
		}
	}

	if effectiveExpirySec <= nowSec {
		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("%w (%w)", errGrantExpired, lockErr)
		}

		return clientCustodyUseOutput{}, errGrantExpired
	}

	effectiveExpiry := time.Unix(effectiveExpirySec, 0).UTC()
	lifetimeShortened := effectiveExpirySec < exchangingHead.ExpiresAt || effectiveExpirySec < int64(innerBinding.ExpiresAt) //nolint:gosec // Validated positive UTC timestamp.

	rotatedRefresh := exchangeRes.RefreshToken != "" && exchangeRes.RefreshToken != string(refreshBytes)
	nextConfirmed := innerBinding.ConfirmedScopes
	scopesChanged := false

	if exchangeRes.HasReturnedScopes && !slices.Equal(exchangeRes.ConfirmedScopes, innerBinding.ConfirmedScopes) {
		nextConfirmed = exchangeRes.ConfirmedScopes
		scopesChanged = true
	}

	if rotatedRefresh || scopesChanged || lifetimeShortened {
		return e.stageReplacementAfterExchange(
			ctx,
			offer,
			exchangingExpected,
			innerBinding,
			string(refreshBytes),
			exchangeRes,
			nextConfirmed,
			now,
			effectiveExpiry,
		)
	}

	storeCtx, storeCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCustodyCleanupTimeout)
	defer storeCancel()

	if _, err := e.grants.FinishGrantExchange(storeCtx, exchangingExpected); err != nil {
		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("finish grant exchange: %w (%w)", err, lockErr)
		}

		return clientCustodyUseOutput{}, fmt.Errorf("finish grant exchange: %w", err)
	}

	return e.mintExecutionHandle(offer, innerBinding, exchangeRes.AccessToken, exchangeRes.AccessExpiry)
}

func (e *guestCustodyEngine) lockGrantAfterFailure(ctx context.Context, expected GrantExpected) error {
	lockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCustodyCleanupTimeout)
	defer cancel()

	if _, err := e.grants.LockGrant(lockCtx, expected); err != nil {
		return fmt.Errorf("lock grant after failed exchange: %w", err)
	}

	return nil
}

func (e *guestCustodyEngine) stageReplacementAfterExchange(
	ctx context.Context,
	offer *ephemeralOffer,
	exchangingExpected GrantExpected,
	innerBinding grantseal.GrantBinding,
	oldRefresh string,
	exchangeRes providerRefreshResult,
	nextConfirmed []string,
	now time.Time,
	grantExpiry time.Time,
) (clientCustodyUseOutput, error) {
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
		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("seal rotated replacement grant: %w (%w)", err, lockErr)
		}

		return clientCustodyUseOutput{}, fmt.Errorf("seal rotated replacement grant: %w", err)
	}

	clear(nextDEK)

	nextReceipt, err := grantseal.SignReceipt(e.signerKey, e.signerID, nextBlob)
	if err != nil {
		clear(nextBlob)

		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("sign replacement receipt: %w (%w)", err, lockErr)
		}

		return clientCustodyUseOutput{}, fmt.Errorf("sign replacement receipt: %w", err)
	}

	nextBlobDigest := sha256.Sum256(nextBlob)

	nextBindingDigest, err := nextBinding.BindingDigest()
	if err != nil {
		clear(nextBlob)
		clear(nextReceipt.Signature)
		clear(nextReceipt.SignerID)

		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("compute replacement binding digest: %w (%w)", err, lockErr)
		}

		return clientCustodyUseOutput{}, fmt.Errorf("compute replacement binding digest: %w", err)
	}

	if e.isClosed() {
		clear(nextBlob)
		clear(nextReceipt.Signature)
		clear(nextReceipt.SignerID)

		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("%w (%w)", errCustodyEngineClosed, lockErr)
		}

		return clientCustodyUseOutput{}, errCustodyEngineClosed
	}

	pendingUntil := now.Add(defaultSealedPendingTTL)
	if grantExpiry.Before(pendingUntil) {
		pendingUntil = grantExpiry
	}

	storeCtx, storeCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCustodyCleanupTimeout)
	defer storeCancel()

	stagedHead, err := e.grants.StageGrantReplacement(
		storeCtx,
		exchangingExpected,
		int64(nextGen), //nolint:gosec // Bounded positive generation.
		nextBlobDigest[:],
		nextBindingDigest[:],
		grantExpiry.Unix(),
		pendingUntil.Unix(),
	)
	if err != nil {
		clear(nextBlob)
		clear(nextReceipt.Signature)
		clear(nextReceipt.SignerID)

		if lockErr := e.lockGrantAfterFailure(ctx, exchangingExpected); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("stage grant replacement: %w (%w)", err, lockErr)
		}

		return clientCustodyUseOutput{}, fmt.Errorf("stage grant replacement: %w", err)
	}

	withheld := e.buildWithheldExecutionHandle(offer, nextBinding, stagedHead.Generation, exchangeRes.AccessToken, exchangeRes.AccessExpiry, now)
	grantHex := hex.EncodeToString(stagedHead.GrantID)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		clear(nextBlob)
		clear(nextReceipt.Signature)
		clear(nextReceipt.SignerID)
		withheld.wipe()

		if lockErr := e.lockGrantAfterFailure(ctx, grantExpectedFromHead(offer.tenant, stagedHead)); lockErr != nil {
			return clientCustodyUseOutput{}, fmt.Errorf("%w (%w)", errCustodyEngineClosed, lockErr)
		}

		return clientCustodyUseOutput{}, errCustodyEngineClosed
	}

	e.pruneLocked(now)

	if prev, exists := e.claims[grantHex]; exists {
		prev.wipe()
		delete(e.claims, grantHex)
	}

	if len(e.claims) >= maxRAMClaimEntries {
		e.mu.Unlock()
		clear(nextBlob)
		withheld.wipe()

		return clientCustodyUseOutput{}, errCustodyOutboxFull
	}

	e.claims[grantHex] = &pendingClaimEntry{
		grantID:         cloneBytes(stagedHead.GrantID),
		tenant:          offer.tenant,
		provider:        offer.provider,
		ownerPub:        offer.ownerPub,
		claimSecretHash: offer.replacementClaimHash,
		createdAt:       now,
		expiresAt:       pendingUntil,
		isReplacement:   true,
		sealed:          true,
		generation:      stagedHead.Generation,
		account:         offer.account,
		blob:            cloneBytes(nextBlob),
		receipt: grantseal.Receipt{
			SignerID:  cloneBytes(nextReceipt.SignerID),
			Signature: cloneBytes(nextReceipt.Signature),
		},
		blobHash:    nextBlobDigest,
		bindingHash: nextBindingDigest,
		withheld:    withheld,
	}
	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	// Withhold Workit-Grant until the client persists generation+1 durably and ACKs.
	return clientCustodyUseOutput{
		ReplacementRequired: true,
		GrantID:             cloneBytes(stagedHead.GrantID),
		Generation:          stagedHead.Generation,
		Blob:                nextBlob,
		Receipt:             nextReceipt,
		ExpiresAt:           pendingUntil,
	}, nil
}

func (e *guestCustodyEngine) buildWithheldExecutionHandle(
	offer *ephemeralOffer,
	nextBinding grantseal.GrantBinding,
	nextGeneration int64,
	accessToken string,
	accessExpiry time.Time,
	now time.Time,
) *executionHandle {
	if strings.TrimSpace(accessToken) == "" {
		return nil
	}

	handleExpiry := now.Add(defaultExecHandleTTL)

	proposalDeadline := time.Unix(int64(offer.proposal.Deadline), 0).UTC() //nolint:gosec // Validated positive timestamp.
	if proposalDeadline.Before(handleExpiry) {
		handleExpiry = proposalDeadline
	}

	if !accessExpiry.IsZero() && accessExpiry.Before(handleExpiry) {
		handleExpiry = accessExpiry
	}

	if !handleExpiry.After(now) {
		return nil
	}

	effectiveScopes := cloneStringSlice(nextBinding.RequestedScopes)
	if len(nextBinding.ConfirmedScopes) > 0 {
		effectiveScopes = cloneStringSlice(nextBinding.ConfirmedScopes)
	}

	return &executionHandle{
		tenant:              offer.tenant,
		callerBinding:       offer.callerBinding,
		requestHash:         offer.proposal.RequestHash,
		allowedOps:          cloneStringSlice(offer.proposal.AllowedOps),
		resourceConstraints: cloneStringMap(offer.proposal.ResourceConstraints),
		grantID:             cloneBytes(offer.grantID),
		generation:          nextGeneration,
		provider:            offer.provider,
		account:             offer.account,
		scopes:              effectiveScopes,
		confirmedScopes:     cloneStringSlice(nextBinding.ConfirmedScopes),
		accessToken:         accessToken,
		expiresAt:           handleExpiry,
	}
}

func (e *guestCustodyEngine) releaseWithheldExecutionHandle(
	tenant TenantKey,
	grantID []byte,
	generation int64,
	withheld *executionHandle,
) (string, time.Time, bool) {
	if withheld == nil {
		return "", time.Time{}, false
	}

	now := e.nowFn().UTC()

	maxExpiry := now.Add(defaultExecHandleTTL)
	if withheld.expiresAt.After(maxExpiry) {
		withheld.expiresAt = maxExpiry
	}

	if withheld.tenant != tenant ||
		!bytes.Equal(withheld.grantID, grantID) ||
		withheld.generation != generation ||
		withheld.accessToken == "" ||
		!withheld.expiresAt.After(now) {
		withheld.wipe()
		return "", time.Time{}, false
	}

	rawHandleBytes, err := randomBytes32()
	if err != nil {
		withheld.wipe()
		return "", time.Time{}, false
	}
	defer clear(rawHandleBytes)

	rawHandle := base64.RawURLEncoding.EncodeToString(rawHandleBytes)
	handleDigest := sha256.Sum256([]byte(rawHandle))
	handleKey := hex.EncodeToString(handleDigest[:])
	handleExpiry := withheld.expiresAt

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		withheld.wipe()

		return "", time.Time{}, false
	}

	e.pruneLocked(now)

	if len(e.handles) >= maxRAMHandles {
		e.mu.Unlock()
		withheld.wipe()

		return "", time.Time{}, false
	}

	e.handles[handleKey] = withheld
	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	return rawHandle, handleExpiry, true
}

func (e *guestCustodyEngine) mintExecutionHandle(
	offer *ephemeralOffer,
	innerBinding grantseal.GrantBinding,
	accessToken string,
	accessExpiry time.Time,
) (clientCustodyUseOutput, error) {
	now := e.nowFn().UTC()
	handleExpiry := now.Add(defaultExecHandleTTL)

	proposalDeadline := time.Unix(int64(offer.proposal.Deadline), 0).UTC() //nolint:gosec // Validated positive timestamp.
	if proposalDeadline.Before(handleExpiry) {
		handleExpiry = proposalDeadline
	}

	if !accessExpiry.IsZero() && accessExpiry.Before(handleExpiry) {
		handleExpiry = accessExpiry
	}

	if !handleExpiry.After(now) {
		return clientCustodyUseOutput{}, errGrantExpired
	}

	rawHandleBytes, err := randomBytes32()
	if err != nil {
		return clientCustodyUseOutput{}, err
	}
	defer clear(rawHandleBytes)

	rawHandle := base64.RawURLEncoding.EncodeToString(rawHandleBytes)
	handleDigest := sha256.Sum256([]byte(rawHandle))
	handleKey := hex.EncodeToString(handleDigest[:])

	effectiveScopes := cloneStringSlice(innerBinding.RequestedScopes)
	if len(innerBinding.ConfirmedScopes) > 0 {
		effectiveScopes = cloneStringSlice(innerBinding.ConfirmedScopes)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return clientCustodyUseOutput{}, errCustodyEngineClosed
	}

	e.pruneLocked(now)

	if len(e.handles) >= maxRAMHandles {
		e.mu.Unlock()
		return clientCustodyUseOutput{}, errCustodyOutboxFull
	}

	e.handles[handleKey] = &executionHandle{
		tenant:              offer.tenant,
		callerBinding:       offer.callerBinding,
		requestHash:         offer.proposal.RequestHash,
		allowedOps:          cloneStringSlice(offer.proposal.AllowedOps),
		resourceConstraints: cloneStringMap(offer.proposal.ResourceConstraints),
		grantID:             cloneBytes(offer.grantID),
		generation:          offer.generation,
		provider:            offer.provider,
		account:             offer.account,
		scopes:              effectiveScopes,
		confirmedScopes:     cloneStringSlice(innerBinding.ConfirmedScopes),
		accessToken:         accessToken,
		expiresAt:           handleExpiry,
	}
	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	return clientCustodyUseOutput{
		ReplacementRequired: false,
		WorkitGrant:         rawHandle,
		ExpiresAt:           handleExpiry,
	}, nil
}

type providerRefreshResult struct {
	AccessToken       string
	RefreshToken      string
	AccessExpiry      time.Time
	RefreshExpiry     time.Time
	HasReturnedScopes bool
	ConfirmedScopes   []string
}

func (e *guestCustodyEngine) exchangeProviderRefresh(
	ctx context.Context,
	provider Provider,
	binding grantseal.GrantBinding,
	refreshToken string,
) (providerRefreshResult, error) {
	switch provider {
	case ProviderGoogle:
		return e.exchangeGoogleRefresh(ctx, binding, refreshToken)
	case ProviderM365:
		return e.exchangeM365Refresh(ctx, binding, refreshToken)
	default:
		return providerRefreshResult{}, fmt.Errorf("%w: %q", ErrInvalidProvider, provider)
	}
}

func (e *guestCustodyEngine) exchangeGoogleRefresh(
	ctx context.Context,
	binding grantseal.GrantBinding,
	refreshToken string,
) (providerRefreshResult, error) {
	if !e.providers.providerConfigured(ProviderGoogle) {
		return providerRefreshResult{}, providerNotConfiguredErr(ProviderGoogle)
	}

	tokenURL := e.providers.googleTokenURL
	if tokenURL == "" {
		tokenURL = defaultGoogleTokenURL
	}

	form := url.Values{
		"grant_type":          {oauthGrantTypeRefresh},
		oauthFieldClientID:    {e.providers.googleClientID},
		"client_secret":       {e.providers.googleClientSecret},
		oauthGrantTypeRefresh: {refreshToken},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return providerRefreshResult{}, fmt.Errorf("build google refresh request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return providerRefreshResult{}, fmt.Errorf("google refresh http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return providerRefreshResult{}, fmt.Errorf(
			"%w: google refresh attempted disallowed redirect (HTTP %d): %w",
			errConnExchangeFailed,
			resp.StatusCode,
			googleapi.ErrRedirectNotAllowed,
		)
	}

	if resp.StatusCode != http.StatusOK {
		return providerRefreshResult{}, fmt.Errorf("%w: google returned HTTP %d", errConnExchangeFailed, resp.StatusCode)
	}

	body, err := readLimitedBody(resp.Body)
	if err != nil {
		return providerRefreshResult{}, fmt.Errorf("read google refresh body: %w", err)
	}

	var raw struct {
		AccessToken           string          `json:"access_token"`
		RefreshToken          string          `json:"refresh_token"`
		TokenType             string          `json:"token_type"`
		ExpiresIn             int             `json:"expires_in"`
		RefreshTokenExpiresIn *int64          `json:"refresh_token_expires_in"`
		Scope                 json.RawMessage `json:"scope"`
	}

	if err := json.Unmarshal(body, &raw); err != nil {
		return providerRefreshResult{}, fmt.Errorf("decode google refresh response: %w", err)
	}

	accessToken := strings.TrimSpace(raw.AccessToken)
	if accessToken == "" {
		return providerRefreshResult{}, errInvalidAccessToken
	}

	now := e.nowFn().UTC()

	var accessExpiry time.Time
	if raw.ExpiresIn > 0 {
		accessExpiry = now.Add(time.Duration(raw.ExpiresIn) * time.Second)
	}

	refreshExpiry, expErr := parseProviderRefreshExpiry(now, raw.RefreshTokenExpiresIn)
	if expErr != nil {
		return providerRefreshResult{}, expErr
	}

	res := providerRefreshResult{
		AccessToken:   accessToken,
		RefreshToken:  strings.TrimSpace(raw.RefreshToken),
		AccessExpiry:  accessExpiry,
		RefreshExpiry: refreshExpiry,
	}

	if len(raw.Scope) > 0 {
		trimmedScope := bytes.TrimSpace(raw.Scope)
		if len(trimmedScope) < 2 || trimmedScope[0] != '"' {
			return providerRefreshResult{}, errGoogleRefreshInvalidScope
		}

		var scopeStr string
		if err := json.Unmarshal(trimmedScope, &scopeStr); err != nil {
			return providerRefreshResult{}, fmt.Errorf("%w: %w", errGoogleRefreshInvalidScope, err)
		}

		res.HasReturnedScopes = true

		// Enforce strictly monotonic scope narrowing against ConfirmedScopes (never widen
		// from RequestedScopes or populate ConfirmedScopes when previously empty).
		returnedFields := strings.Fields(scopeStr)
		if len(binding.ConfirmedScopes) > 0 && len(returnedFields) > 0 {
			res.ConfirmedScopes = canonicalSortedUniqueScopes(intersectExactScopes(binding.ConfirmedScopes, returnedFields))
		}
	}

	return res, nil
}

func (e *guestCustodyEngine) exchangeM365Refresh(
	ctx context.Context,
	binding grantseal.GrantBinding,
	refreshToken string,
) (providerRefreshResult, error) {
	if !e.providers.providerConfigured(ProviderM365) {
		return providerRefreshResult{}, providerNotConfiguredErr(ProviderM365)
	}

	scopes, err := m365GrantScopes(binding.RequestedScopes)
	if err != nil {
		return providerRefreshResult{}, err
	}

	refreshed, err := e.providers.requestM365Refresh(ctx, refreshToken, scopes)
	if err != nil {
		return providerRefreshResult{}, err
	}

	accessToken := strings.TrimSpace(refreshed.Token.AccessToken)
	if accessToken == "" {
		return providerRefreshResult{}, errInvalidAccessToken
	}

	refreshExpiry, expErr := parseProviderRefreshExpiry(e.nowFn().UTC(), refreshed.RefreshTokenExpiresIn)
	if expErr != nil {
		return providerRefreshResult{}, expErr
	}

	res := providerRefreshResult{
		AccessToken:   accessToken,
		RefreshToken:  strings.TrimSpace(refreshed.Token.RefreshToken),
		AccessExpiry:  refreshed.Token.Expiry.UTC(),
		RefreshExpiry: refreshExpiry,
	}

	if strings.TrimSpace(refreshed.Scope) != "" {
		guarded, guardErr := m365GrantScopes(strings.Fields(refreshed.Scope))
		if guardErr != nil {
			return providerRefreshResult{}, guardErr
		}

		res.HasReturnedScopes = true
		res.ConfirmedScopes = canonicalSortedUniqueScopes(guarded)
	}

	return res, nil
}

func (e *guestCustodyEngine) deleteClientGrant(
	ctx context.Context,
	claims TokenClaims,
	grantID []byte,
) (bool, error) {
	if claims.IsBrokerIssued() {
		return false, errDirectTokenRequired
	}

	if !claims.HasScope(scopeWrite) {
		return false, errInsufficientScope
	}

	if len(grantID) != grantIDLen {
		return false, errInvalidGrantHead
	}

	normTenant := claims.TenantKey().normalized()
	grantHex := hex.EncodeToString(grantID)

	// Peek known account metadata before locking so we maintain credentialLock -> sealedGrantLock ordering.
	e.mu.Lock()
	var knownMeta grantAccountMeta
	var hasKnownMeta bool

	if m, ok := e.grantAccounts[grantHex]; ok && m.tenant == normTenant {
		knownMeta = m
		hasKnownMeta = true
	} else if entry, ok := e.claims[grantHex]; ok && entry.tenant == normTenant && entry.account != "" {
		knownMeta = grantAccountMeta{tenant: normTenant, provider: entry.provider, account: entry.account}
		hasKnownMeta = true
	}
	e.mu.Unlock()

	if hasKnownMeta && knownMeta.account != "" {
		acctLock := e.providers.credentialLock(normTenant, knownMeta.provider, knownMeta.account)
		acctLock.Lock()
		defer acctLock.Unlock()
	}

	// Cancel pending browser OAuth begin/callback transactions (acquires per-grant lock internally).
	e.connections.cancelSealedGrant(normTenant, grantID)

	unlockGrant := e.connections.lockSealedGrant(grantID)
	defer unlockGrant()

	e.mu.Lock()
	ramMeta, hadRAM := e.evictGrantRAMLocked(normTenant, grantID)
	e.scheduleSweepLocked(e.nowFn().UTC())
	e.mu.Unlock()

	if hadRAM && !hasKnownMeta {
		knownMeta = ramMeta
		hasKnownMeta = true
	}

	if hasKnownMeta && knownMeta.account != "" {
		e.connections.recordDisconnect(normTenant, knownMeta.provider, knownMeta.account)
	}

	deleted := hadRAM

	head, err := e.grants.GetGrant(ctx, normTenant, grantID)
	switch {
	case err == nil:
		if delErr := e.grants.DeleteGrant(ctx, grantExpectedFromHead(normTenant, head)); delErr != nil && !errors.Is(delErr, errGrantNotFound) {
			return false, fmt.Errorf("delete grant head: %w", delErr)
		}

		deleted = true
	case errors.Is(err, errGrantNotFound):
		// Pending pre-callback claim may not yet have a grant head row.
	default:
		return false, fmt.Errorf("lookup grant head for delete: %w", err)
	}

	if hasKnownMeta && knownMeta.account != "" && e.artifacts != nil {
		e.artifacts.PurgeAccount(normTenant, knownMeta.provider, knownMeta.account)
	}

	e.mu.Lock()
	onGrantDeleted := e.onGrantDeleted
	e.mu.Unlock()

	if onGrantDeleted != nil {
		onGrantDeleted(normTenant, cloneBytes(grantID))
	}

	return deleted, nil
}

// consumeExecutionHandle atomically consumes a single-use Workit-Grant handle ONCE
// before MCP tool dispatch, verifying owner, caller principal binding, expiry, and
// exact SHA-256 of the serialized MCP POST body.
func (e *guestCustodyEngine) consumeExecutionHandle(
	claims TokenClaims,
	rawHandle string,
	postBodySHA256 [sha256.Size]byte,
) (*resolvedGrantExecution, error) {
	trimmed := strings.TrimSpace(rawHandle)
	if trimmed == "" {
		return nil, errCustodyHandleInvalid
	}

	callerBinding, err := extractCallerPrincipalBinding(claims)
	if err != nil {
		return nil, errCustodyHandleInvalid
	}

	digest := sha256.Sum256([]byte(trimmed))
	key := hex.EncodeToString(digest[:])
	now := e.nowFn().UTC()

	e.mu.Lock()
	e.pruneLocked(now)

	handle, ok := e.handles[key]
	if ok {
		delete(e.handles, key)
	}

	e.scheduleSweepLocked(now)
	e.mu.Unlock()

	if !ok {
		return nil, errCustodyHandleInvalid
	}

	defer handle.wipe()

	if now.After(handle.expiresAt) ||
		handle.tenant != claims.TenantKey().normalized() ||
		handle.callerBinding != callerBinding ||
		subtle.ConstantTimeCompare(handle.requestHash[:], postBodySHA256[:]) != 1 {
		return nil, errCustodyHandleInvalid
	}

	return &resolvedGrantExecution{
		tenant:              handle.tenant,
		grantID:             cloneBytes(handle.grantID),
		generation:          handle.generation,
		provider:            handle.provider,
		account:             handle.account,
		scopes:              cloneStringSlice(handle.scopes),
		confirmedScopes:     cloneStringSlice(handle.confirmedScopes),
		allowedOps:          cloneStringSlice(handle.allowedOps),
		resourceConstraints: cloneStringMap(handle.resourceConstraints),
		accessToken:         handle.accessToken,
		expiresAt:           handle.expiresAt,
	}, nil
}

// UseGrant implements GrantUseResolver using the request-scoped consumed Workit-Grant
// execution handle, producing an operation-local access-token-only *http.Client.
func (e *guestCustodyEngine) UseGrant(ctx context.Context, req GrantUseRequest) (GrantUseResult, error) {
	if !req.ReadOnly {
		return GrantUseResult{}, errCustodyUnsupportedWriteOp
	}

	exec, ok := resolvedGrantFromContext(ctx)
	if !ok {
		return GrantUseResult{}, errSealedGrantUnlockRequired
	}

	if !e.nowFn().UTC().Before(exec.expiresAt) {
		return GrantUseResult{}, errCustodyHandleInvalid
	}

	if exec.tenant != req.Tenant.normalized() || exec.provider != req.Provider {
		return GrantUseResult{}, errCustodyOperationDenied
	}

	if trimmedAcct := normalizeAccount(req.Account); trimmedAcct != "" && trimmedAcct != exec.account {
		return GrantUseResult{}, errCustodyOperationDenied
	}

	if !exec.allowsOperation(req.OperationID) {
		return GrantUseResult{}, fmt.Errorf("%w: %q", errCustodyOperationDenied, req.OperationID)
	}

	var (
		hc  *http.Client
		err error
	)

	switch req.Provider {
	case ProviderGoogle:
		hc, err = e.providers.googleAccessTokenHTTPClient(ctx, exec.accessToken, req.CheckRedirect)
	case ProviderM365:
		hc = &http.Client{
			Transport: &staticBearerTransport{
				accessToken: exec.accessToken,
				base: &http.Transport{
					Proxy:                 http.ProxyFromEnvironment,
					ResponseHeaderTimeout: defaultJWKSHTTPTime,
				},
			},
			CheckRedirect: req.CheckRedirect,
		}
	default:
		return GrantUseResult{}, fmt.Errorf("%w: %q", ErrInvalidProvider, req.Provider)
	}

	if err != nil {
		return GrantUseResult{}, err
	}

	if (exec.onUnauthorized != nil || exec.maxHTTPRequests > 0) && hc != nil {
		hc.Transport = &leaseUnauthorizedTransport{
			base:           hc.Transport,
			onUnauthorized: exec.onUnauthorized,
			maxRequests:    exec.maxHTTPRequests,
		}
	}

	return GrantUseResult{
		GrantID:    cloneBytes(exec.grantID),
		Generation: exec.generation,
		Provider:   exec.provider,
		Account:    exec.account,
		ExpiresAt:  exec.expiresAt,
		Scopes:     cloneStringSlice(exec.scopes),
		HTTPClient: hc,
	}, nil
}

func (exec *resolvedGrantExecution) allowsOperation(opID string) bool {
	trimmed := strings.TrimSpace(opID)
	if trimmed == "" {
		return false
	}

	if toolConstraint, hasTool := exec.resourceConstraints[custodyConstraintTool]; hasTool {
		if toolConstraint == toolNameWorkitRead {
			return slices.Contains(exec.allowedOps, trimmed)
		}

		if toolConstraint != trimmed {
			return false
		}
	}

	return slices.Contains(exec.allowedOps, trimmed)
}

func (exec *resolvedGrantExecution) allowsToolName(toolName string) bool {
	if toolConstraint, hasTool := exec.resourceConstraints[custodyConstraintTool]; hasTool && toolConstraint != toolName {
		return false
	}

	if toolName == toolNameWorkitRead {
		return exec.provider == ProviderGoogle && len(exec.allowedOps) > 0
	}

	return slices.Contains(exec.allowedOps, toolName)
}

func grantExpectedFromHead(tenant TenantKey, head GrantHead) GrantExpected {
	return GrantExpected{
		GrantID:       cloneBytes(head.GrantID),
		Tenant:        tenant.normalized(),
		Provider:      head.Provider,
		Mode:          head.Mode,
		VaultID:       cloneBytes(head.VaultID),
		Epoch:         head.Epoch,
		RecipientHash: cloneBytes(head.RecipientHash),
		Generation:    head.Generation,
		State:         head.State,
		Revision:      head.Revision,
	}
}

func canonicalSortedUniqueScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))

	for _, raw := range scopes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		if _, exists := seen[trimmed]; exists {
			continue
		}

		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}

	if len(out) == 0 {
		return nil
	}

	sort.Strings(out)

	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}

	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}

	return out
}

func cloneOperationProposal(q grantseal.OperationProposal) grantseal.OperationProposal {
	return grantseal.OperationProposal{
		Action:              q.Action,
		ClientID:            q.ClientID,
		SID:                 q.SID,
		AllowedOps:          cloneStringSlice(q.AllowedOps),
		ResourceConstraints: cloneStringMap(q.ResourceConstraints),
		MaxCalls:            q.MaxCalls,
		Deadline:            q.Deadline,
		RequestHash:         q.RequestHash,
	}
}
