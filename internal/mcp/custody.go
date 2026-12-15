package mcp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

// CustodyMode selects how a workspace provider credential is stored and unlocked.
type CustodyMode string

const (
	// CustodyShared stores encrypted refresh tokens in ProviderTokenStore (legacy default).
	CustodyShared CustodyMode = "shared"
	// CustodyClient stores only grant head metadata on the server; the client holds the sealed grant.
	CustodyClient CustodyMode = "client"
	// CustodyVault stores grant head metadata on the server paired with a browser-wrapped vault epoch.
	CustodyVault CustodyMode = "vault"
)

// GrantState represents the lifecycle state of a sealed grant head in mcp_grant_heads.
type GrantState string

const (
	// GrantStatePending indicates an initial claim or rotated replacement awaiting ACK.
	GrantStatePending GrantState = "pending"
	// GrantStateCurrent indicates the active committed grant head.
	GrantStateCurrent GrantState = "current"
	// GrantStateExchanging indicates an in-flight provider refresh exchange.
	GrantStateExchanging GrantState = "exchanging"
	// GrantStateLocked indicates a locked head requiring explicit reauthorization or recovery.
	GrantStateLocked GrantState = "locked"
)

const (
	grantIDLen                = 16
	grantVaultIDLen           = 16
	grantTagLen               = 32
	grantHashLen              = 32
	sealedPendingHandleBytes  = 32
	defaultSealedPendingTTL   = 5 * time.Minute
	maxGrantPendingTTL        = 5 * time.Minute
	defaultGrantPurgeInterval = 30 * time.Second
	sealedBeginPrefix         = "stx1."
	sealedCallbackPrefix      = "scb1."
	grantOwnerTagDomain       = "workit-mcp:grant-owner-tag:v1"
	grantAccountTagDomain     = "workit-mcp:grant-account-tag:v1"
	grantOwnerTagLabel        = "workit/grant-owner-tag/v1"
	grantAccountTagLabel      = "workit/grant-account-tag/v1"
)

var (
	// ErrInvalidCustodyMode indicates an unknown or empty CustodyMode value.
	ErrInvalidCustodyMode = errors.New("mcp: invalid custody mode")

	errInvalidCustodyPolicy      = errors.New("mcp: invalid custody policy")
	errSharedCustodyDisabled     = errors.New("mcp: shared custody is disabled on this server")
	errCustodyModeConflict       = errors.New("mcp: custody mode conflict for account")
	errSealedGrantUnlockRequired = errors.New("mcp: sealed grant requires unlock before use")
	errGrantNotFound             = errors.New("mcp: grant head not found")
	errGrantAlreadyExists        = errors.New("mcp: grant head already exists")
	errGrantCASConflict          = errors.New("mcp: grant head compare-and-swap conflict")
	errGrantVersionConflict      = errors.New("mcp: grant head version conflict")
	errGrantExpired              = errors.New("mcp: grant head has expired")
	errGrantPendingExpired       = errors.New("mcp: pending grant head window has expired")
	errInvalidGrantHead          = errors.New("mcp: invalid grant head")
	errInvalidGrantTransition    = errors.New("mcp: invalid grant state transition")
	errSealedTxNotFound          = errors.New("mcp: sealed transaction not found or expired")
	errSealedTxInvalid           = errors.New("mcp: invalid sealed transaction")
	errSealedTxCanceled          = errors.New("mcp: sealed transaction was canceled")
	errMissingGrantStore         = errors.New("mcp: grant store is required")
	errInvalidAccessToken        = errors.New("mcp: access token is required")
	errForeignKeysDisabled       = errors.New("mcp: sqlite foreign_keys pragma is not enabled")
	errForeignKeyCheckFailed     = errors.New("mcp: sqlite foreign_key_check detected violations")
	errInvalidGrantHeadsSchema   = errors.New("mcp: invalid or tampered mcp_grant_heads schema")
)

// Validate checks that m is a recognized custody mode.
func (m CustodyMode) Validate() error {
	switch m {
	case CustodyShared, CustodyClient, CustodyVault:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidCustodyMode, string(m))
	}
}

// IsSealed reports whether m is a sealed custody mode (client or vault).
func (m CustodyMode) IsSealed() bool {
	return m == CustodyClient || m == CustodyVault
}

// Validate checks that s is a recognized grant head lifecycle state.
func (s GrantState) Validate() error {
	switch s {
	case GrantStatePending, GrantStateCurrent, GrantStateExchanging, GrantStateLocked:
		return nil
	default:
		return fmt.Errorf("%w: invalid state %q", errInvalidGrantHead, string(s))
	}
}

// CustodyPolicy configures server-wide credential custody defaults and restrictions.
type CustodyPolicy struct {
	// DefaultMode selects the default custody mode when unspecified.
	// Empty defaults to CustodyShared when SealedOnly is false, or CustodyClient when SealedOnly is true.
	DefaultMode CustodyMode
	// SealedOnly disables all shared-mode credential writes and reads.
	SealedOnly bool
}

// Validate checks that the custody policy is internally consistent.
func (p CustodyPolicy) Validate() error {
	if p.DefaultMode == "" {
		return nil
	}

	if err := p.DefaultMode.Validate(); err != nil {
		return fmt.Errorf("%w: %w", errInvalidCustodyPolicy, err)
	}

	if p.SealedOnly && p.DefaultMode == CustodyShared {
		return fmt.Errorf("%w: sealed_only cannot use shared default mode", errInvalidCustodyPolicy)
	}

	return nil
}

// EffectiveDefaultMode returns the resolved default CustodyMode for p.
func (p CustodyPolicy) EffectiveDefaultMode() CustodyMode {
	if p.DefaultMode != "" {
		return p.DefaultMode
	}

	if p.SealedOnly {
		return CustodyClient
	}

	return CustodyShared
}

// GrantHead holds authoritative metadata for a sealed grant in mcp_grant_heads.
// No credential, grant ciphertext, or client secret is ever stored in this record.
type GrantHead struct {
	GrantID       []byte
	OwnerTag      []byte
	AccountTag    []byte
	Provider      Provider
	Mode          CustodyMode
	VaultID       []byte
	Epoch         int64
	RecipientHash []byte
	Generation    int64
	BlobHash      []byte
	BindingHash   []byte
	ExpiresAt     int64
	State         GrantState
	PendingUntil  *int64
	Revision      int64
}

// GrantExpected specifies the exact expected grant head state for strict CAS transitions.
type GrantExpected struct {
	GrantID       []byte
	Tenant        TenantKey
	Provider      Provider
	Mode          CustodyMode
	VaultID       []byte
	Epoch         int64
	RecipientHash []byte
	Generation    int64
	State         GrantState
	Revision      int64
}

// GrantStore persists and enforces strict CAS transitions on mcp_grant_heads.
type GrantStore interface {
	CreatePendingGrant(ctx context.Context, tenant TenantKey, account string, head GrantHead) (GrantHead, error)
	CommitGrant(ctx context.Context, expected GrantExpected, blobHash, bindingHash []byte) (GrantHead, error)
	BeginGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error)
	FinishGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error)
	StageGrantReplacement(
		ctx context.Context,
		expected GrantExpected,
		nextGeneration int64,
		nextBlobHash []byte,
		nextBindingHash []byte,
		nextExpiresAt int64,
		pendingUntil int64,
	) (GrantHead, error)
	ReplaceGrantCurrent(
		ctx context.Context,
		expected GrantExpected,
		nextGeneration int64,
		nextBlobHash []byte,
		nextBindingHash []byte,
	) (GrantHead, error)
	LockGrant(ctx context.Context, expected GrantExpected) (GrantHead, error)
	DeleteGrant(ctx context.Context, expected GrantExpected) error
	DeleteGrantByAccount(ctx context.Context, tenant TenantKey, provider Provider, account string) error
	GetGrant(ctx context.Context, tenant TenantKey, grantID []byte) (GrantHead, error)
	GetGrantByAccount(ctx context.Context, tenant TenantKey, provider Provider, account string) (GrantHead, error)
	ListGrantsByOwner(ctx context.Context, tenant TenantKey) ([]GrantHead, error)
	LockUnresolvedExchangingGrants(ctx context.Context) (int64, error)
	PurgeExpiredPendingGrants(ctx context.Context, now time.Time) (int64, error)
	PurgeExpiredGrants(ctx context.Context, now time.Time) (int64, error)
}

// SealedPendingTx is an immutable server-side RAM pending transaction binding
// for sealed (client or vault) OAuth connection flows.
type SealedPendingTx struct {
	GrantID         []byte
	Mode            CustodyMode
	VaultID         []byte
	Epoch           int64
	Tenant          TenantKey
	Provider        Provider
	RecipientHash   []byte
	Services        []string
	RequestedScopes []string
	Readonly        *bool
	PKCEVerifier    string
	BrowserBindHash string
	Nonce           string
	CreatedAt       time.Time
	StartSeq        uint64
	ExpiresAt       time.Time
	Sink            GrantSink
}

// SealedCallbackResult delivers a provider OAuth exchange output to a GrantSink.
// Implementations must never write RefreshToken to ProviderTokenStore.
type SealedCallbackResult struct {
	Transaction           SealedPendingTx
	Provider              Provider
	Account               string
	RefreshToken          string
	RefreshTokenExpiresAt time.Time
	RequestedScopes       []string
	ConfirmedScopes       []string
	CompletedAt           time.Time
}

// GrantSink receives provider callback exchange results for sealed custody flows.
type GrantSink interface {
	HandleSealedCallback(ctx context.Context, result SealedCallbackResult) error
}

// GrantUseRequest describes a constrained single-operation sealed grant use.
type GrantUseRequest struct {
	Tenant        TenantKey
	Provider      Provider
	Account       string
	OperationID   string
	GrantHandle   string
	ReadOnly      bool
	CheckRedirect func(*http.Request, []*http.Request) error
}

// GrantUseResult carries an operation-local, access-token-only HTTP client for
// a single constrained sealed grant execution without exposing raw tokens.
type GrantUseResult struct {
	GrantID    []byte
	Generation int64
	Provider   Provider
	Account    string
	ExpiresAt  time.Time
	Scopes     []string
	HTTPClient *http.Client
}

// GrantUseResolver resolves a constrained operation-local access-token-only HTTP
// client for sealed grant execution.
type GrantUseResolver interface {
	UseGrant(ctx context.Context, req GrantUseRequest) (GrantUseResult, error)
}

type sealedOnlyProviderStore struct {
	inner ProviderTokenStore
}

func (s sealedOnlyProviderStore) Put(context.Context, StoredCredential) error {
	return errSharedCustodyDisabled
}

func (s sealedOnlyProviderStore) Get(context.Context, TenantKey, Provider, string) (StoredCredential, error) {
	return StoredCredential{}, errSharedCustodyDisabled
}

func (s sealedOnlyProviderStore) List(context.Context, TenantKey) ([]StoredCredential, error) {
	return nil, errSharedCustodyDisabled
}

func (s sealedOnlyProviderStore) Delete(ctx context.Context, tenant TenantKey, provider Provider, account string) error {
	if s.inner == nil {
		return ErrCredentialNotFound
	}

	if err := s.inner.Delete(ctx, tenant, provider, account); err != nil {
		return fmt.Errorf("delete legacy shared credential: %w", err)
	}

	return nil
}

func (s sealedOnlyProviderStore) hasSharedCredential(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (bool, error) {
	checker, ok := s.inner.(sharedCredentialExistenceChecker)
	if !ok {
		return false, fmt.Errorf("%w: metadata existence check unsupported", errSharedCustodyDisabled)
	}

	return checker.hasSharedCredential(ctx, tenant, provider, account)
}

type sharedCredentialExistenceChecker interface {
	hasSharedCredential(ctx context.Context, tenant TenantKey, provider Provider, account string) (bool, error)
}

type conditionalSharedUpdater interface {
	updateSharedIfExists(ctx context.Context, cred StoredCredential) error
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}

	out := make([]byte, len(in))
	copy(out, in)

	return out
}

func cloneInt64Ptr(in *int64) *int64 {
	if in == nil {
		return nil
	}

	v := *in

	return &v
}

func cloneBoolPtr(in *bool) *bool {
	if in == nil {
		return nil
	}

	v := *in

	return &v
}

func cloneGrantHead(h GrantHead) GrantHead {
	return GrantHead{
		GrantID:       cloneBytes(h.GrantID),
		OwnerTag:      cloneBytes(h.OwnerTag),
		AccountTag:    cloneBytes(h.AccountTag),
		Provider:      h.Provider,
		Mode:          h.Mode,
		VaultID:       cloneBytes(h.VaultID),
		Epoch:         h.Epoch,
		RecipientHash: cloneBytes(h.RecipientHash),
		Generation:    h.Generation,
		BlobHash:      cloneBytes(h.BlobHash),
		BindingHash:   cloneBytes(h.BindingHash),
		ExpiresAt:     h.ExpiresAt,
		State:         h.State,
		PendingUntil:  cloneInt64Ptr(h.PendingUntil),
		Revision:      h.Revision,
	}
}

func cloneSealedPendingTx(tx SealedPendingTx) SealedPendingTx {
	return SealedPendingTx{
		GrantID:         cloneBytes(tx.GrantID),
		Mode:            tx.Mode,
		VaultID:         cloneBytes(tx.VaultID),
		Epoch:           tx.Epoch,
		Tenant:          tx.Tenant.normalized(),
		Provider:        tx.Provider,
		RecipientHash:   cloneBytes(tx.RecipientHash),
		Services:        cloneStringSlice(tx.Services),
		RequestedScopes: cloneStringSlice(tx.RequestedScopes),
		Readonly:        cloneBoolPtr(tx.Readonly),
		PKCEVerifier:    tx.PKCEVerifier,
		BrowserBindHash: tx.BrowserBindHash,
		Nonce:           tx.Nonce,
		CreatedAt:       tx.CreatedAt,
		StartSeq:        tx.StartSeq,
		ExpiresAt:       tx.ExpiresAt,
		Sink:            tx.Sink,
	}
}

func randomGrantID() ([]byte, error) {
	id := make([]byte, grantIDLen)
	if _, err := io.ReadFull(rand.Reader, id); err != nil {
		return nil, fmt.Errorf("generate grant id: %w", err)
	}

	return id, nil
}

func writeFramedHMACField(w io.Writer, field string) error {
	if len(field) > math.MaxUint32 {
		return errOwnerFieldTooLarge
	}

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(field))) //nolint:gosec // Bounded by MaxUint32 check above.

	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write([]byte(field))

	return nil
}

func computeGrantOwnerTag(key []byte, tenant TenantKey) ([]byte, error) {
	if len(key) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	norm := tenant.normalized()
	if err := norm.Validate(); err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key)
	if err := writeFramedHMACField(mac, grantOwnerTagLabel); err != nil {
		return nil, err
	}

	if err := writeFramedHMACField(mac, norm.Issuer); err != nil {
		return nil, err
	}

	if err := writeFramedHMACField(mac, norm.Subject); err != nil {
		return nil, err
	}

	return mac.Sum(nil), nil
}

func computeGrantAccountTag(key []byte, account string) ([]byte, error) {
	if len(key) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	norm := normalizeAccount(account)
	if norm == "" {
		return nil, ErrMissingAccount
	}

	mac := hmac.New(sha256.New, key)
	if err := writeFramedHMACField(mac, grantAccountTagLabel); err != nil {
		return nil, err
	}

	if err := writeFramedHMACField(mac, norm); err != nil {
		return nil, err
	}

	return mac.Sum(nil), nil
}

func validateSealedModeVaultEpoch(mode CustodyMode, vaultID []byte, epoch int64) error {
	if !mode.IsSealed() {
		return fmt.Errorf("%w: %q is not a sealed custody mode", ErrInvalidCustodyMode, string(mode))
	}

	switch mode {
	case CustodyClient:
		if len(vaultID) != 0 || epoch != 0 {
			return fmt.Errorf("%w: client mode requires nil vault_id and epoch 0", errInvalidGrantHead)
		}
	case CustodyVault:
		if len(vaultID) != grantVaultIDLen || epoch <= 0 {
			return fmt.Errorf("%w: vault mode requires 16-byte vault_id and positive epoch", errInvalidGrantHead)
		}
	default:
		return fmt.Errorf("%w: %q", ErrInvalidCustodyMode, string(mode))
	}

	return nil
}

func validateGrantHead(head GrantHead) error {
	if len(head.GrantID) != grantIDLen {
		return fmt.Errorf("%w: grant_id must be %d bytes", errInvalidGrantHead, grantIDLen)
	}

	if len(head.OwnerTag) != grantTagLen {
		return fmt.Errorf("%w: owner_tag must be %d bytes", errInvalidGrantHead, grantTagLen)
	}

	if len(head.AccountTag) != grantTagLen {
		return fmt.Errorf("%w: account_tag must be %d bytes", errInvalidGrantHead, grantTagLen)
	}

	if err := head.Provider.Validate(); err != nil {
		return fmt.Errorf("%w: %w", errInvalidGrantHead, err)
	}

	if err := validateSealedModeVaultEpoch(head.Mode, head.VaultID, head.Epoch); err != nil {
		return err
	}

	if len(head.RecipientHash) != grantHashLen {
		return fmt.Errorf("%w: recipient_hash must be %d bytes", errInvalidGrantHead, grantHashLen)
	}

	if head.Generation <= 0 {
		return fmt.Errorf("%w: generation must be positive", errInvalidGrantHead)
	}

	if len(head.BlobHash) != grantHashLen {
		return fmt.Errorf("%w: blob_hash must be %d bytes", errInvalidGrantHead, grantHashLen)
	}

	if len(head.BindingHash) != grantHashLen {
		return fmt.Errorf("%w: binding_hash must be %d bytes", errInvalidGrantHead, grantHashLen)
	}

	if head.ExpiresAt <= 0 {
		return fmt.Errorf("%w: expires_at must be positive", errInvalidGrantHead)
	}

	if err := head.State.Validate(); err != nil {
		return err
	}

	if head.State == GrantStatePending {
		if head.PendingUntil == nil || *head.PendingUntil <= 0 {
			return fmt.Errorf("%w: pending state requires positive pending_until", errInvalidGrantHead)
		}
	} else if head.PendingUntil != nil {
		return fmt.Errorf("%w: non-pending state must not carry pending_until", errInvalidGrantHead)
	}

	if head.Revision <= 0 {
		return fmt.Errorf("%w: revision must be positive", errInvalidGrantHead)
	}

	return nil
}

func validateGrantPendingWindow(now time.Time, pendingUntil int64) error {
	nowSec := now.UTC().Unix()
	maxSec := now.UTC().Add(maxGrantPendingTTL).Unix()

	if pendingUntil <= nowSec || pendingUntil > maxSec {
		return fmt.Errorf("%w: pending_until must be within %s of now", errInvalidGrantHead, maxGrantPendingTTL)
	}

	return nil
}

func validateGrantCreationDeadlines(now time.Time, expiresAt int64, pendingUntil *int64) error {
	nowSec := now.UTC().Unix()
	if expiresAt <= nowSec {
		return fmt.Errorf("%w: expires_at must be in the future", errInvalidGrantHead)
	}

	if pendingUntil == nil {
		return fmt.Errorf("%w: pending state requires pending_until", errInvalidGrantHead)
	}

	return validateGrantPendingWindow(now, *pendingUntil)
}

func validateGrantExpected(expected GrantExpected) error {
	if len(expected.GrantID) != grantIDLen {
		return fmt.Errorf("%w: grant_id must be %d bytes", errInvalidGrantHead, grantIDLen)
	}

	if err := expected.Tenant.normalized().Validate(); err != nil {
		return err
	}

	if err := expected.Provider.Validate(); err != nil {
		return err
	}

	if err := validateSealedModeVaultEpoch(expected.Mode, expected.VaultID, expected.Epoch); err != nil {
		return err
	}

	if len(expected.RecipientHash) != grantHashLen {
		return fmt.Errorf("%w: recipient_hash must be %d bytes", errInvalidGrantHead, grantHashLen)
	}

	if expected.Generation <= 0 {
		return fmt.Errorf("%w: generation must be positive", errInvalidGrantHead)
	}

	if err := expected.State.Validate(); err != nil {
		return err
	}

	if expected.Revision <= 0 {
		return fmt.Errorf("%w: revision must be positive", errInvalidGrantHead)
	}

	return nil
}

func grantHeadMatchesExpected(head GrantHead, ownerTag []byte, expected GrantExpected) bool {
	if !bytes.Equal(head.GrantID, expected.GrantID) ||
		!bytes.Equal(head.OwnerTag, ownerTag) ||
		head.Provider != expected.Provider ||
		head.Mode != expected.Mode ||
		head.Epoch != expected.Epoch ||
		!bytes.Equal(head.RecipientHash, expected.RecipientHash) ||
		head.Generation != expected.Generation ||
		head.State != expected.State ||
		head.Revision != expected.Revision {
		return false
	}

	if expected.Mode == CustodyClient {
		return len(head.VaultID) == 0
	}

	return bytes.Equal(head.VaultID, expected.VaultID)
}

func isSealedBeginHandle(raw string) bool {
	return strings.HasPrefix(raw, sealedBeginPrefix)
}

func isSealedCallbackHandle(raw string) bool {
	return strings.HasPrefix(raw, sealedCallbackPrefix)
}

// staticBearerTransport attaches a single operation-local access token to
// outgoing HTTP requests without any refreshing oauth2.TokenSource or cache.
type staticBearerTransport struct {
	accessToken string
	base        http.RoundTripper
}

func (t *staticBearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.TrimSpace(t.accessToken) == "" {
		return nil, errInvalidAccessToken
	}

	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}

	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+t.accessToken)

	resp, err := base.RoundTrip(cloned)
	if err != nil {
		return nil, fmt.Errorf("access token round trip: %w", err)
	}

	return resp, nil
}
