// Package grantseal implements the Workit RFC v3 Phase 2B-2 post-quantum hybrid
// HPKE v1 sealed grant primitive, canonical binary framing, binding contexts,
// guest offer transcripts, and dedicated Ed25519 receipt/offer signatures.
package grantseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// FrameVersionV1 is the fixed v1 wire format version byte for HPKE frames.
	FrameVersionV1 byte = 0x01

	// KEMIDMLKEM768X25519 is the RFC 9180 / draft-ietf-hpke-pq KEM ID for MLKEM768-X25519 (X-Wing).
	KEMIDMLKEM768X25519 uint16 = 0x647a
	// KDFIDHKDFSHA384 is the RFC 9180 KDF ID for HKDF-SHA384.
	KDFIDHKDFSHA384 uint16 = 0x0002
	// AEADIDAES256GCM is the RFC 9180 AEAD ID for AES-256-GCM.
	AEADIDAES256GCM uint16 = 0x0002

	// SeedSize is the exact byte length of an X-Wing private key seed.
	SeedSize = 32
	// PublicKeySize is the exact byte length of a serialized MLKEM768-X25519 public key (1184 + 32).
	PublicKeySize = 1216
	// EncSize is the exact byte length of an MLKEM768-X25519 HPKE encapsulated key (1088 + 32).
	EncSize = 1120
	// KeyIDSize is the exact byte length of the truncated SHA-256 recipient key ID in frame headers.
	KeyIDSize = 16
	// HeaderSize is the exact byte length of the v1 HPKE frame header H (1 + 2 + 2 + 2 + 16).
	HeaderSize = 23
	// DEKSize is the exact byte length of an AES-256 data encryption key.
	DEKSize = 32
	// GCMNonceSize is the exact byte length of a standard AES-256-GCM nonce.
	GCMNonceSize = 12
	// GCMTagSize is the exact byte length of an AES-256-GCM authentication tag.
	GCMTagSize = 16
	// Ciphertext32Size is the exact byte length of an AES-256-GCM ciphertext encrypting a 32-byte key.
	Ciphertext32Size = DEKSize + GCMTagSize
	// Frame32Size is the exact byte length of a v1 HPKE frame wrapping a 32-byte key (23 + 1120 + 48).
	Frame32Size = HeaderSize + EncSize + Ciphertext32Size

	// DigestSize is the exact byte length of a SHA-256 digest.
	DigestSize = sha256.Size
	// IDSize is the exact byte length of random protocol IDs (grantID, vaultID in vault mode, bootID).
	IDSize = 16
	// ChallengeSize is the exact byte length of a guest offer challenge.
	ChallengeSize = 32
	// SignatureSize is the exact byte length of an Ed25519 signature.
	SignatureSize = 64

	// MaxGrantPlaintextBytes is the strict upper bound (32 KiB) on inner grant plaintext P.
	MaxGrantPlaintextBytes = 32 * 1024
	// MaxSealedGrantBlobBytes is the strict upper bound (48 KiB) on outer sealed grant blobs.
	MaxSealedGrantBlobBytes = 48 * 1024
	// MaxHTTPJSONBodyBytes is the strict upper bound (128 KiB) for custody/vault JSON payloads.
	MaxHTTPJSONBodyBytes = 128 * 1024
	// MaxSignerIDBytes is the upper bound on Ed25519 signer key identifiers.
	MaxSignerIDBytes = 128

	// ModeClient identifies Tier 1A client-held sealed grant custody.
	ModeClient = "client"
	// ModeVault identifies Tier 1B browser-vault sealed grant custody.
	ModeVault = "vault"

	// PurposeOwnerDEK is the HPKE frame purpose label for owner-wrapped grant DEKs.
	PurposeOwnerDEK = "owner-dek"
	// PurposeGuestUse is the HPKE frame purpose label for one-shot guest return frames.
	PurposeGuestUse = "guest-use"

	domainHPKEInfoV1 = "workit/hpke/v1"
	domainHPKEAADV1  = "workit/hpke-aad/v1"
	domainProviderV1 = "workit/provider/v1"
	domainGrantV1    = "workit/grant/v1"
	domainSealedV1   = "workit/sealed/v1"
	domainReceiptV1  = "workit/receipt/v1"
	domainOfferV1    = "workit/offer/v1"

	uint32LenSize     = 4
	uint64EncodedSize = 8

	grantBindingFieldCount      = 16
	operationProposalFieldCount = 8
	guestOfferFieldCount        = 7
	sealedBlobFieldCount        = 4
	providerPlaintextFieldCount = 3
	constraintPairFieldCount    = 2
)

var (
	// ErrInvalidEncoding indicates malformed canonical length-prefixed binary framing.
	ErrInvalidEncoding = errors.New("grantseal: invalid canonical encoding")
	// ErrTruncatedData indicates unexpected end of input while decoding canonical fields.
	ErrTruncatedData = errors.New("grantseal: truncated data")
	// ErrTrailingData indicates unexpected extra bytes after a decoded canonical object.
	ErrTrailingData = errors.New("grantseal: trailing data")
	// ErrInvalidUTF8 indicates a text field contains invalid UTF-8 bytes.
	ErrInvalidUTF8 = errors.New("grantseal: invalid UTF-8 text")
	// ErrInvalidASCII indicates a label field contains invalid ASCII bytes.
	ErrInvalidASCII = errors.New("grantseal: invalid ASCII label")
	// ErrInvalidBinding indicates a GrantBinding fails structural or semantic validation.
	ErrInvalidBinding = errors.New("grantseal: invalid grant binding")
	// ErrInvalidProposal indicates an OperationProposal fails validation.
	ErrInvalidProposal = errors.New("grantseal: invalid operation proposal")
	// ErrInvalidTranscript indicates a GuestOfferTranscript fails validation.
	ErrInvalidTranscript = errors.New("grantseal: invalid guest offer transcript")
	// ErrInvalidKey indicates a malformed or uninitialized cryptographic key or seed.
	ErrInvalidKey = errors.New("grantseal: invalid key")
	// ErrUnsupportedVersion indicates an unsupported HPKE frame version byte.
	ErrUnsupportedVersion = errors.New("grantseal: unsupported frame version")
	// ErrUnsupportedSuite indicates an unsupported HPKE KEM, KDF, or AEAD identifier.
	ErrUnsupportedSuite = errors.New("grantseal: unsupported HPKE ciphersuite")
	// ErrInvalidFrameLength indicates an HPKE frame does not match the exact v1 byte length.
	ErrInvalidFrameLength = errors.New("grantseal: invalid frame length")
	// ErrRecipientMismatch indicates a recipient key ID or full public key digest mismatch.
	ErrRecipientMismatch = errors.New("grantseal: recipient key mismatch")
	// ErrDecryptFailed indicates authenticated decryption or KEM decapsulation failed.
	ErrDecryptFailed = errors.New("grantseal: decryption failed")
	// ErrPlaintextTooLarge indicates an encoded grant plaintext exceeds MaxGrantPlaintextBytes.
	ErrPlaintextTooLarge = errors.New("grantseal: grant plaintext exceeds limit")
	// ErrBlobTooLarge indicates a sealed grant blob exceeds MaxSealedGrantBlobBytes.
	ErrBlobTooLarge = errors.New("grantseal: sealed grant blob exceeds limit")
	// ErrBindingMismatch indicates the decrypted inner GrantBinding does not match the outer binding.
	ErrBindingMismatch = errors.New("grantseal: inner and outer binding mismatch")
	// ErrInvalidDomain indicates an unexpected domain separation tag.
	ErrInvalidDomain = errors.New("grantseal: invalid domain separation tag")
	// ErrUnknownSigner indicates the signer ID is not present in the verification trust set.
	ErrUnknownSigner = errors.New("grantseal: unknown signer")
	// ErrInvalidSignerKey indicates an invalid Ed25519 signing or verification key.
	ErrInvalidSignerKey = errors.New("grantseal: invalid Ed25519 key")
	// ErrInvalidSignature indicates a malformed or unverified Ed25519 signature.
	ErrInvalidSignature = errors.New("grantseal: invalid signature")
)

// GrantBinding represents the canonical authenticated context B bound to every
// sealed provider grant.
type GrantBinding struct {
	Environment        string
	ResourceURL        string
	Issuer             string
	Subject            string
	Mode               string
	VaultID            []byte
	Epoch              uint64
	GrantID            []byte
	Generation         uint64
	Provider           string
	Account            string
	RequestedScopes    []string
	ConfirmedScopes    []string
	OwnerPublicKeyHash [DigestSize]byte
	IssuedAt           uint64
	ExpiresAt          uint64
}

// OperationProposal represents the canonical immutable operation or lease
// proposal Q bound inside a guest offer transcript.
type OperationProposal struct {
	Action     string
	ClientID   string
	SID        string
	AllowedOps []string
	// ResourceConstraints carries optional canonical key/value constraints for Q.
	// Package grantseal enforces only wire-format invariants (printable ASCII
	// keys, valid non-empty UTF-8 values, strict lexicographical key sorting,
	// and uniqueness). Callers MUST validate constraint names and values against
	// their closed per-operation policy schema before constructing or accepting
	// an actionable OperationProposal Q.
	ResourceConstraints map[string]string
	MaxCalls            uint64
	Deadline            uint64
	RequestHash         [DigestSize]byte
}

// GuestOfferTranscript represents the canonical offer transcript T signed by
// the guest identity and bound to the one-shot guest return frame.
type GuestOfferTranscript struct {
	Binding        GrantBinding
	BlobDigest     [DigestSize]byte
	Proposal       OperationProposal
	BootID         []byte
	Challenge      []byte
	GuestPublicKey PublicKey
	OfferExpiry    uint64
}

// EncodeFields implements the canonical framing function F(x...), concatenating
// each field prefixed by its unsigned 32-bit big-endian byte length.
func EncodeFields(fields ...[]byte) ([]byte, error) {
	total := 0

	for _, field := range fields {
		if uint64(len(field)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: field length exceeds uint32", ErrInvalidEncoding)
		}

		if total > math.MaxInt-uint32LenSize-len(field) {
			return nil, fmt.Errorf("%w: total frame length overflow", ErrInvalidEncoding)
		}

		total += uint32LenSize + len(field)
	}

	out := make([]byte, 0, total)
	var lenBuf [uint32LenSize]byte

	for _, field := range fields {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(field))) // #nosec G115 -- bounded by math.MaxUint32 check above
		out = append(out, lenBuf[:]...)
		out = append(out, field...)
	}

	return out, nil
}

// DecodeExactFields decodes exactly count canonical u32be length-prefixed
// fields from data, rejecting truncated inputs and trailing bytes.
func DecodeExactFields(data []byte, count int) ([][]byte, error) {
	if count < 0 {
		return nil, fmt.Errorf("%w: negative field count", ErrInvalidEncoding)
	}

	fields := make([][]byte, count)
	offset := 0

	for i := range count {
		if len(data)-offset < uint32LenSize {
			return nil, fmt.Errorf("%w: missing length prefix for field %d", ErrTruncatedData, i)
		}

		fieldLen := binary.BigEndian.Uint32(data[offset : offset+uint32LenSize])
		offset += uint32LenSize

		if int64(fieldLen) > int64(len(data)-offset) {
			return nil, fmt.Errorf("%w: field %d length %d exceeds remaining %d bytes", ErrTruncatedData, i, fieldLen, len(data)-offset)
		}

		end := offset + int(fieldLen)
		fields[i] = data[offset:end]
		offset = end
	}

	if offset != len(data) {
		return nil, fmt.Errorf("%w: %d unexpected trailing bytes", ErrTrailingData, len(data)-offset)
	}

	return fields, nil
}

// decodeVariableFields decodes zero or more canonical length-prefixed fields
// from data up to maxBytes, rejecting truncation and malformed lengths.
func decodeVariableFields(data []byte, maxBytes int) ([][]byte, error) {
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: variable field list exceeds %d bytes", ErrInvalidEncoding, maxBytes)
	}

	if len(data) == 0 {
		return nil, nil
	}

	var fields [][]byte
	offset := 0

	for offset < len(data) {
		if len(data)-offset < uint32LenSize {
			return nil, fmt.Errorf("%w: missing variable field length prefix", ErrTruncatedData)
		}

		fieldLen := binary.BigEndian.Uint32(data[offset : offset+uint32LenSize])
		offset += uint32LenSize

		if int64(fieldLen) > int64(len(data)-offset) {
			return nil, fmt.Errorf("%w: variable field length %d exceeds remaining %d bytes", ErrTruncatedData, fieldLen, len(data)-offset)
		}

		end := offset + int(fieldLen)
		fields = append(fields, data[offset:end])
		offset = end
	}

	return fields, nil
}

// Validate checks all structural, canonicalization, and mode-specific
// invariants on a GrantBinding.
func (b GrantBinding) Validate() error {
	if err := validateASCIILabel(b.Environment, true); err != nil {
		return fmt.Errorf("%w: environment: %w", ErrInvalidBinding, err)
	}

	if err := validateNoWhitespaceUTF8(b.ResourceURL); err != nil {
		return fmt.Errorf("%w: resource_url: %w", ErrInvalidBinding, err)
	}

	if err := validateStrictUTF8(b.Issuer, false); err != nil {
		return fmt.Errorf("%w: issuer: %w", ErrInvalidBinding, err)
	}

	if err := validateStrictUTF8(b.Subject, false); err != nil {
		return fmt.Errorf("%w: subject: %w", ErrInvalidBinding, err)
	}

	switch b.Mode {
	case ModeClient:
		if len(b.VaultID) != 0 {
			return fmt.Errorf("%w: client mode must have empty vault_id", ErrInvalidBinding)
		}

		if b.Epoch != 0 {
			return fmt.Errorf("%w: client mode must have epoch 0", ErrInvalidBinding)
		}
	case ModeVault:
		if len(b.VaultID) != IDSize {
			return fmt.Errorf("%w: vault mode requires %d-byte vault_id, got %d", ErrInvalidBinding, IDSize, len(b.VaultID))
		}

		if b.Epoch == 0 {
			return fmt.Errorf("%w: vault mode requires epoch > 0", ErrInvalidBinding)
		}
	default:
		return fmt.Errorf("%w: unsupported mode", ErrInvalidBinding)
	}

	if len(b.GrantID) != IDSize {
		return fmt.Errorf("%w: grant_id must be %d bytes, got %d", ErrInvalidBinding, IDSize, len(b.GrantID))
	}

	if b.Generation == 0 {
		return fmt.Errorf("%w: generation must be > 0", ErrInvalidBinding)
	}

	if err := validateASCIILabel(b.Provider, true); err != nil {
		return fmt.Errorf("%w: provider: %w", ErrInvalidBinding, err)
	}

	if err := validateCanonicalLowerUTF8(b.Account); err != nil {
		return fmt.Errorf("%w: account: %w", ErrInvalidBinding, err)
	}

	if err := validateSortedUniqueStringList(b.RequestedScopes, false); err != nil {
		return fmt.Errorf("%w: requested_scopes: %w", ErrInvalidBinding, err)
	}

	if err := validateSortedUniqueStringList(b.ConfirmedScopes, true); err != nil {
		return fmt.Errorf("%w: confirmed_scopes: %w", ErrInvalidBinding, err)
	}

	if isAllZero(b.OwnerPublicKeyHash[:]) {
		return fmt.Errorf("%w: owner_public_key_hash must be non-zero", ErrInvalidBinding)
	}

	if b.IssuedAt == 0 {
		return fmt.Errorf("%w: issued_at must be > 0", ErrInvalidBinding)
	}

	if b.ExpiresAt <= b.IssuedAt {
		return fmt.Errorf("%w: expires_at (%d) must be greater than issued_at (%d)", ErrInvalidBinding, b.ExpiresAt, b.IssuedAt)
	}

	return nil
}

// HasConfirmedScope reports whether scope is explicitly present in ConfirmedScopes.
// An empty ConfirmedScopes list always returns false and confers zero write authority.
func (b GrantBinding) HasConfirmedScope(scope string) bool {
	if len(b.ConfirmedScopes) == 0 {
		return false
	}

	_, found := slices.BinarySearch(b.ConfirmedScopes, scope)

	return found
}

// encodedGrantBindingSize validates binding and computes the exact canonical
// byte length of B without allocating any intermediate buffers. It enforces
// MaxGrantPlaintextBytes using checked remaining-capacity arithmetic safe on
// both 32-bit and 64-bit platforms.
func encodedGrantBindingSize(binding GrantBinding) (int, error) {
	if err := binding.Validate(); err != nil {
		return 0, err
	}

	fixedAndScalarLens := [14]int{
		len(binding.Environment),
		len(binding.ResourceURL),
		len(binding.Issuer),
		len(binding.Subject),
		len(binding.Mode),
		len(binding.VaultID),
		uint64EncodedSize,
		len(binding.GrantID),
		uint64EncodedSize,
		len(binding.Provider),
		len(binding.Account),
		DigestSize,
		uint64EncodedSize,
		uint64EncodedSize,
	}

	total := 0

	for _, fieldLen := range fixedAndScalarLens {
		next, ok := checkedAddFramedSize(total, fieldLen, MaxGrantPlaintextBytes)
		if !ok {
			return 0, fmt.Errorf("%w: binding exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
		}

		total = next
	}

	if MaxGrantPlaintextBytes-total < uint32LenSize {
		return 0, fmt.Errorf("%w: binding exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
	}

	reqLen, ok := encodedStringListSize(binding.RequestedScopes, MaxGrantPlaintextBytes-total-uint32LenSize)
	if !ok {
		return 0, fmt.Errorf("%w: binding exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
	}

	total += uint32LenSize + reqLen

	if MaxGrantPlaintextBytes-total < uint32LenSize {
		return 0, fmt.Errorf("%w: binding exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
	}

	confLen, ok := encodedStringListSize(binding.ConfirmedScopes, MaxGrantPlaintextBytes-total-uint32LenSize)
	if !ok {
		return 0, fmt.Errorf("%w: binding exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
	}

	total += uint32LenSize + confLen

	return total, nil
}

func checkedAddFramedSize(total, fieldLen, limit int) (int, bool) {
	if fieldLen < 0 || total < 0 || limit < total {
		return 0, false
	}

	if limit-total < uint32LenSize {
		return 0, false
	}

	remaining := limit - total - uint32LenSize
	if fieldLen > remaining {
		return 0, false
	}

	return total + uint32LenSize + fieldLen, true
}

func encodedStringListSize(items []string, limit int) (int, bool) {
	total := 0

	for _, item := range items {
		next, ok := checkedAddFramedSize(total, len(item), limit)
		if !ok {
			return 0, false
		}

		total = next
	}

	return total, true
}

// MarshalBinary encodes GrantBinding into its canonical v1 binary form B.
func (b GrantBinding) MarshalBinary() ([]byte, error) {
	if _, err := encodedGrantBindingSize(b); err != nil {
		return nil, err
	}

	requestedBytes, err := encodeStringList(b.RequestedScopes)
	if err != nil {
		return nil, err
	}

	confirmedBytes, err := encodeStringList(b.ConfirmedScopes)
	if err != nil {
		return nil, err
	}

	encoded, err := EncodeFields(
		[]byte(b.Environment),
		[]byte(b.ResourceURL),
		[]byte(b.Issuer),
		[]byte(b.Subject),
		[]byte(b.Mode),
		b.VaultID,
		encodeUint64(b.Epoch),
		b.GrantID,
		encodeUint64(b.Generation),
		[]byte(b.Provider),
		[]byte(b.Account),
		requestedBytes,
		confirmedBytes,
		b.OwnerPublicKeyHash[:],
		encodeUint64(b.IssuedAt),
		encodeUint64(b.ExpiresAt),
	)
	if err != nil {
		return nil, err
	}

	if len(encoded) > MaxGrantPlaintextBytes {
		return nil, fmt.Errorf("%w: binding length %d exceeds %d", ErrPlaintextTooLarge, len(encoded), MaxGrantPlaintextBytes)
	}

	return encoded, nil
}

// BindingDigest returns SHA-256(B) over the canonical encoding of GrantBinding.
func (b GrantBinding) BindingDigest() ([DigestSize]byte, error) {
	encoded, err := b.MarshalBinary()
	if err != nil {
		return [DigestSize]byte{}, err
	}

	return sha256.Sum256(encoded), nil
}

// ParseGrantBinding strictly decodes and validates a canonical binary GrantBinding B.
func ParseGrantBinding(data []byte) (GrantBinding, error) {
	if len(data) == 0 {
		return GrantBinding{}, fmt.Errorf("%w: empty grant binding", ErrInvalidBinding)
	}

	if len(data) > MaxGrantPlaintextBytes {
		return GrantBinding{}, fmt.Errorf("%w: binding length %d exceeds %d", ErrPlaintextTooLarge, len(data), MaxGrantPlaintextBytes)
	}

	fields, err := DecodeExactFields(data, grantBindingFieldCount)
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: %w", ErrInvalidBinding, err)
	}

	epoch, err := decodeUint64(fields[6])
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: epoch: %w", ErrInvalidBinding, err)
	}

	generation, err := decodeUint64(fields[8])
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: generation: %w", ErrInvalidBinding, err)
	}

	requestedScopes, err := decodeStringList(fields[11], false)
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: requested_scopes: %w", ErrInvalidBinding, err)
	}

	confirmedScopes, err := decodeStringList(fields[12], true)
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: confirmed_scopes: %w", ErrInvalidBinding, err)
	}

	if len(fields[13]) != DigestSize {
		return GrantBinding{}, fmt.Errorf("%w: owner_public_key_hash must be %d bytes, got %d", ErrInvalidBinding, DigestSize, len(fields[13]))
	}

	var ownerPKHash [DigestSize]byte
	copy(ownerPKHash[:], fields[13])

	issuedAt, err := decodeUint64(fields[14])
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: issued_at: %w", ErrInvalidBinding, err)
	}

	expiresAt, err := decodeUint64(fields[15])
	if err != nil {
		return GrantBinding{}, fmt.Errorf("%w: expires_at: %w", ErrInvalidBinding, err)
	}

	var vaultID []byte
	if len(fields[5]) > 0 {
		vaultID = bytes.Clone(fields[5])
	}

	binding := GrantBinding{
		Environment:        string(fields[0]),
		ResourceURL:        string(fields[1]),
		Issuer:             string(fields[2]),
		Subject:            string(fields[3]),
		Mode:               string(fields[4]),
		VaultID:            vaultID,
		Epoch:              epoch,
		GrantID:            bytes.Clone(fields[7]),
		Generation:         generation,
		Provider:           string(fields[9]),
		Account:            string(fields[10]),
		RequestedScopes:    requestedScopes,
		ConfirmedScopes:    confirmedScopes,
		OwnerPublicKeyHash: ownerPKHash,
		IssuedAt:           issuedAt,
		ExpiresAt:          expiresAt,
	}

	if err := binding.Validate(); err != nil {
		return GrantBinding{}, err
	}

	return binding, nil
}

// Validate checks all structural and canonicalization invariants on an OperationProposal.
func (q OperationProposal) Validate() error {
	if err := validateASCIILabel(q.Action, true); err != nil {
		return fmt.Errorf("%w: action: %w", ErrInvalidProposal, err)
	}

	if err := validateStrictUTF8(q.ClientID, false); err != nil {
		return fmt.Errorf("%w: client_id: %w", ErrInvalidProposal, err)
	}

	if err := validateStrictUTF8(q.SID, true); err != nil {
		return fmt.Errorf("%w: sid: %w", ErrInvalidProposal, err)
	}

	if err := validateSortedUniqueStringList(q.AllowedOps, false); err != nil {
		return fmt.Errorf("%w: allowed_ops: %w", ErrInvalidProposal, err)
	}

	for k, v := range q.ResourceConstraints {
		if err := validateASCIILabel(k, false); err != nil {
			return fmt.Errorf("%w: resource_constraints key: %w", ErrInvalidProposal, err)
		}

		if err := validateStrictUTF8(v, false); err != nil {
			return fmt.Errorf("%w: resource_constraints value: %w", ErrInvalidProposal, err)
		}
	}

	if q.MaxCalls == 0 {
		return fmt.Errorf("%w: max_calls must be > 0", ErrInvalidProposal)
	}

	if q.Deadline == 0 {
		return fmt.Errorf("%w: deadline must be > 0", ErrInvalidProposal)
	}

	if isAllZero(q.RequestHash[:]) {
		return fmt.Errorf("%w: request_hash must be non-zero", ErrInvalidProposal)
	}

	return nil
}

// MarshalBinary encodes OperationProposal into its canonical v1 binary form Q.
func (q OperationProposal) MarshalBinary() ([]byte, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}

	opsBytes, err := encodeStringList(q.AllowedOps)
	if err != nil {
		return nil, err
	}

	constraintsBytes, err := encodeResourceConstraints(q.ResourceConstraints)
	if err != nil {
		return nil, err
	}

	encoded, err := EncodeFields(
		[]byte(q.Action),
		[]byte(q.ClientID),
		[]byte(q.SID),
		opsBytes,
		constraintsBytes,
		encodeUint64(q.MaxCalls),
		encodeUint64(q.Deadline),
		q.RequestHash[:],
	)
	if err != nil {
		return nil, err
	}

	if len(encoded) > MaxGrantPlaintextBytes {
		return nil, fmt.Errorf("%w: proposal length %d exceeds %d", ErrInvalidProposal, len(encoded), MaxGrantPlaintextBytes)
	}

	return encoded, nil
}

// ParseOperationProposal strictly decodes and validates a canonical binary OperationProposal Q.
func ParseOperationProposal(data []byte) (OperationProposal, error) {
	if len(data) == 0 {
		return OperationProposal{}, fmt.Errorf("%w: empty operation proposal", ErrInvalidProposal)
	}

	if len(data) > MaxGrantPlaintextBytes {
		return OperationProposal{}, fmt.Errorf("%w: proposal length %d exceeds %d", ErrInvalidProposal, len(data), MaxGrantPlaintextBytes)
	}

	fields, err := DecodeExactFields(data, operationProposalFieldCount)
	if err != nil {
		return OperationProposal{}, fmt.Errorf("%w: %w", ErrInvalidProposal, err)
	}

	allowedOps, err := decodeStringList(fields[3], false)
	if err != nil {
		return OperationProposal{}, fmt.Errorf("%w: allowed_ops: %w", ErrInvalidProposal, err)
	}

	constraints, err := decodeResourceConstraints(fields[4])
	if err != nil {
		return OperationProposal{}, fmt.Errorf("%w: resource_constraints: %w", ErrInvalidProposal, err)
	}

	maxCalls, err := decodeUint64(fields[5])
	if err != nil {
		return OperationProposal{}, fmt.Errorf("%w: max_calls: %w", ErrInvalidProposal, err)
	}

	deadline, err := decodeUint64(fields[6])
	if err != nil {
		return OperationProposal{}, fmt.Errorf("%w: deadline: %w", ErrInvalidProposal, err)
	}

	if len(fields[7]) != DigestSize {
		return OperationProposal{}, fmt.Errorf("%w: request_hash must be %d bytes, got %d", ErrInvalidProposal, DigestSize, len(fields[7]))
	}

	var reqHash [DigestSize]byte
	copy(reqHash[:], fields[7])

	proposal := OperationProposal{
		Action:              string(fields[0]),
		ClientID:            string(fields[1]),
		SID:                 string(fields[2]),
		AllowedOps:          allowedOps,
		ResourceConstraints: constraints,
		MaxCalls:            maxCalls,
		Deadline:            deadline,
		RequestHash:         reqHash,
	}

	if err := proposal.Validate(); err != nil {
		return OperationProposal{}, err
	}

	return proposal, nil
}

// Validate checks all structural and cryptographic invariants on a GuestOfferTranscript.
func (t GuestOfferTranscript) Validate() error {
	if err := t.Binding.Validate(); err != nil {
		return fmt.Errorf("%w: binding: %w", ErrInvalidTranscript, err)
	}

	if isAllZero(t.BlobDigest[:]) {
		return fmt.Errorf("%w: blob_digest must be non-zero", ErrInvalidTranscript)
	}

	if err := t.Proposal.Validate(); err != nil {
		return fmt.Errorf("%w: proposal: %w", ErrInvalidTranscript, err)
	}

	if len(t.BootID) != IDSize {
		return fmt.Errorf("%w: boot_id must be %d bytes, got %d", ErrInvalidTranscript, IDSize, len(t.BootID))
	}

	if len(t.Challenge) != ChallengeSize {
		return fmt.Errorf("%w: challenge must be %d bytes, got %d", ErrInvalidTranscript, ChallengeSize, len(t.Challenge))
	}

	if t.GuestPublicKey.IsZero() {
		return fmt.Errorf("%w: guest_public_key is empty", ErrInvalidTranscript)
	}

	if t.OfferExpiry == 0 {
		return fmt.Errorf("%w: offer_expiry must be > 0", ErrInvalidTranscript)
	}

	return nil
}

// MarshalBinary encodes GuestOfferTranscript into its canonical v1 binary form T.
func (t GuestOfferTranscript) MarshalBinary() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}

	bindingBytes, err := t.Binding.MarshalBinary()
	if err != nil {
		return nil, err
	}

	proposalBytes, err := t.Proposal.MarshalBinary()
	if err != nil {
		return nil, err
	}

	encoded, err := EncodeFields(
		bindingBytes,
		t.BlobDigest[:],
		proposalBytes,
		t.BootID,
		t.Challenge,
		t.GuestPublicKey.Bytes(),
		encodeUint64(t.OfferExpiry),
	)
	if err != nil {
		return nil, err
	}

	if len(encoded) > MaxSealedGrantBlobBytes {
		return nil, fmt.Errorf("%w: transcript length %d exceeds %d", ErrInvalidTranscript, len(encoded), MaxSealedGrantBlobBytes)
	}

	return encoded, nil
}

// ParseGuestOfferTranscript strictly decodes and validates a canonical binary
// GuestOfferTranscript T.
func ParseGuestOfferTranscript(data []byte) (GuestOfferTranscript, error) {
	if len(data) == 0 {
		return GuestOfferTranscript{}, fmt.Errorf("%w: empty transcript", ErrInvalidTranscript)
	}

	if len(data) > MaxSealedGrantBlobBytes {
		return GuestOfferTranscript{}, fmt.Errorf("%w: transcript length %d exceeds %d", ErrInvalidTranscript, len(data), MaxSealedGrantBlobBytes)
	}

	fields, err := DecodeExactFields(data, guestOfferFieldCount)
	if err != nil {
		return GuestOfferTranscript{}, fmt.Errorf("%w: %w", ErrInvalidTranscript, err)
	}

	binding, err := ParseGrantBinding(fields[0])
	if err != nil {
		return GuestOfferTranscript{}, fmt.Errorf("%w: binding: %w", ErrInvalidTranscript, err)
	}

	if len(fields[1]) != DigestSize {
		return GuestOfferTranscript{}, fmt.Errorf("%w: blob_digest must be %d bytes, got %d", ErrInvalidTranscript, DigestSize, len(fields[1]))
	}

	var blobDigest [DigestSize]byte
	copy(blobDigest[:], fields[1])

	proposal, err := ParseOperationProposal(fields[2])
	if err != nil {
		return GuestOfferTranscript{}, fmt.Errorf("%w: proposal: %w", ErrInvalidTranscript, err)
	}

	guestPub, err := ParsePublicKey(fields[5])
	if err != nil {
		return GuestOfferTranscript{}, fmt.Errorf("%w: guest_public_key: %w", ErrInvalidTranscript, err)
	}

	offerExpiry, err := decodeUint64(fields[6])
	if err != nil {
		return GuestOfferTranscript{}, fmt.Errorf("%w: offer_expiry: %w", ErrInvalidTranscript, err)
	}

	transcript := GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigest,
		Proposal:       proposal,
		BootID:         bytes.Clone(fields[3]),
		Challenge:      bytes.Clone(fields[4]),
		GuestPublicKey: guestPub,
		OfferExpiry:    offerExpiry,
	}

	if err := transcript.Validate(); err != nil {
		return GuestOfferTranscript{}, err
	}

	return transcript, nil
}

func encodeUint64(v uint64) []byte {
	var buf [uint64EncodedSize]byte
	binary.BigEndian.PutUint64(buf[:], v)

	return buf[:]
}

func decodeUint64(b []byte) (uint64, error) {
	if len(b) != uint64EncodedSize {
		return 0, fmt.Errorf("%w: expected %d-byte uint64, got %d", ErrInvalidEncoding, uint64EncodedSize, len(b))
	}

	return binary.BigEndian.Uint64(b), nil
}

func encodeStringList(items []string) ([]byte, error) {
	if len(items) == 0 {
		return []byte{}, nil
	}

	fields := make([][]byte, len(items))
	for i, item := range items {
		fields[i] = []byte(item)
	}

	return EncodeFields(fields...)
}

func decodeStringList(data []byte, allowEmpty bool) ([]string, error) {
	rawFields, err := decodeVariableFields(data, MaxGrantPlaintextBytes)
	if err != nil {
		return nil, err
	}

	if len(rawFields) == 0 {
		if !allowEmpty {
			return nil, fmt.Errorf("%w: list must not be empty", ErrInvalidEncoding)
		}

		return nil, nil
	}

	out := make([]string, len(rawFields))
	for i, raw := range rawFields {
		s := string(raw)
		if err := validateNoWhitespaceUTF8(s); err != nil {
			return nil, err
		}

		if i > 0 && out[i-1] >= s {
			return nil, fmt.Errorf("%w: list must be strictly sorted and unique", ErrInvalidEncoding)
		}

		out[i] = s
	}

	return out, nil
}

func validateSortedUniqueStringList(items []string, allowEmpty bool) error {
	if len(items) == 0 {
		if !allowEmpty {
			return fmt.Errorf("%w: list must not be empty", ErrInvalidEncoding)
		}

		return nil
	}

	for i, item := range items {
		if err := validateNoWhitespaceUTF8(item); err != nil {
			return err
		}

		if i > 0 && items[i-1] >= item {
			return fmt.Errorf("%w: list must be strictly sorted and unique", ErrInvalidEncoding)
		}
	}

	return nil
}

// encodeResourceConstraints encodes sorted unique key/value pairs as F(F(k_1, v_1), F(k_2, v_2), ...).
func encodeResourceConstraints(constraints map[string]string) ([]byte, error) {
	if len(constraints) == 0 {
		return []byte{}, nil
	}

	keys := make([]string, 0, len(constraints))
	for k := range constraints {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	pairs := make([][]byte, len(keys))
	for i, k := range keys {
		pair, err := EncodeFields([]byte(k), []byte(constraints[k]))
		if err != nil {
			return nil, err
		}

		pairs[i] = pair
	}

	return EncodeFields(pairs...)
}

func decodeResourceConstraints(data []byte) (map[string]string, error) {
	rawPairs, err := decodeVariableFields(data, MaxGrantPlaintextBytes)
	if err != nil {
		return nil, err
	}

	if len(rawPairs) == 0 {
		return map[string]string{}, nil
	}

	out := make(map[string]string, len(rawPairs))
	prevKey := ""

	for i, rawPair := range rawPairs {
		kv, err := DecodeExactFields(rawPair, constraintPairFieldCount)
		if err != nil {
			return nil, err
		}

		k := string(kv[0])
		v := string(kv[1])

		if err := validateASCIILabel(k, false); err != nil {
			return nil, err
		}

		if err := validateStrictUTF8(v, false); err != nil {
			return nil, err
		}

		if i > 0 && prevKey >= k {
			return nil, fmt.Errorf("%w: constraint keys must be strictly sorted and unique", ErrInvalidEncoding)
		}

		prevKey = k
		out[k] = v
	}

	return out, nil
}

func validateASCIILabel(s string, requireLower bool) error {
	if s == "" {
		return fmt.Errorf("%w: label must not be empty", ErrInvalidASCII)
	}

	for i := range len(s) {
		b := s[i]
		if b < 0x21 || b > 0x7e {
			return fmt.Errorf("%w: byte 0x%02x is not printable non-whitespace ASCII", ErrInvalidASCII, b)
		}

		if requireLower && b >= 'A' && b <= 'Z' {
			return fmt.Errorf("%w: label must be lowercase ASCII", ErrInvalidASCII)
		}
	}

	return nil
}

func validateStrictUTF8(s string, allowEmpty bool) error {
	if s == "" {
		if allowEmpty {
			return nil
		}

		return fmt.Errorf("%w: value must not be empty", ErrInvalidUTF8)
	}

	if !utf8.ValidString(s) {
		return ErrInvalidUTF8
	}

	if strings.TrimSpace(s) != s {
		return fmt.Errorf("%w: leading or trailing whitespace not allowed", ErrInvalidUTF8)
	}

	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: control character U+%04X not allowed", ErrInvalidUTF8, r)
		}
	}

	return nil
}

func validateNoWhitespaceUTF8(s string) error {
	if err := validateStrictUTF8(s, false); err != nil {
		return err
	}

	if strings.ContainsAny(s, " \t\r\n") {
		return fmt.Errorf("%w: internal whitespace not allowed", ErrInvalidUTF8)
	}

	return nil
}

func validateCanonicalLowerUTF8(s string) error {
	if err := validateStrictUTF8(s, false); err != nil {
		return err
	}

	for _, r := range s {
		if unicode.ToLower(r) != r {
			return fmt.Errorf("%w: value must be canonical lowercase", ErrInvalidUTF8)
		}
	}

	return nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}

	return acc == 0
}
