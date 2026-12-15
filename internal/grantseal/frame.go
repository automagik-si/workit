package grantseal

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
)

// PublicKey wraps a validated MLKEM768-X25519 (X-Wing) HPKE public key.
type PublicKey struct {
	inner  hpke.PublicKey
	raw    []byte
	digest [DigestSize]byte
	kid    [KeyIDSize]byte
}

// PrivateKey wraps a validated MLKEM768-X25519 (X-Wing) HPKE private key.
type PrivateKey struct {
	inner hpke.PrivateKey
	pub   PublicKey
}

// FrameHeader represents the parsed 23-byte v1 HPKE frame header H.
type FrameHeader struct {
	Version byte
	KEMID   uint16
	KDFID   uint16
	AEADID  uint16
	KeyID   [KeyIDSize]byte
}

// IsZero reports whether the PublicKey is uninitialized.
func (k PublicKey) IsZero() bool {
	return k.inner == nil || len(k.raw) != PublicKeySize
}

// Bytes returns a fresh copy of the 1216-byte serialized public key, or nil if uninitialized.
func (k PublicKey) Bytes() []byte {
	if k.IsZero() {
		return nil
	}

	return bytes.Clone(k.raw)
}

// Digest returns the full SHA-256 digest of the serialized 1216-byte public key.
func (k PublicKey) Digest() [DigestSize]byte {
	return k.digest
}

// KeyID returns the first 16 bytes of SHA-256(publicKey) used in frame headers.
func (k PublicKey) KeyID() [KeyIDSize]byte {
	return k.kid
}

// Equal reports whether k and other represent the same initialized public key.
func (k PublicKey) Equal(other PublicKey) bool {
	if k.IsZero() || other.IsZero() {
		return false
	}

	return subtle.ConstantTimeCompare(k.raw, other.raw) == 1
}

// IsZero reports whether the PrivateKey is uninitialized.
func (k PrivateKey) IsZero() bool {
	return k.inner == nil || k.pub.IsZero()
}

// SeedBytes returns a fresh copy of the 32-byte X-Wing private key seed.
func (k PrivateKey) SeedBytes() ([]byte, error) {
	if k.IsZero() {
		return nil, fmt.Errorf("%w: uninitialized private key", ErrInvalidKey)
	}

	seed, err := k.inner.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: serialize private seed: %w", ErrInvalidKey, err)
	}

	if len(seed) != SeedSize {
		clear(seed)

		return nil, fmt.Errorf("%w: unexpected seed length %d", ErrInvalidKey, len(seed))
	}

	return bytes.Clone(seed), nil
}

// PublicKey returns the corresponding validated PublicKey.
func (k PrivateKey) PublicKey() PublicKey {
	return k.pub
}

// PublicKeyBytes returns a fresh copy of the 1216-byte serialized public key.
func (k PrivateKey) PublicKeyBytes() []byte {
	return k.pub.Bytes()
}

// PublicKeyDigest returns the full SHA-256 digest of the corresponding public key.
func (k PrivateKey) PublicKeyDigest() [DigestSize]byte {
	return k.pub.Digest()
}

// KeyID returns the 16-byte key identifier of the corresponding public key.
func (k PrivateKey) KeyID() [KeyIDSize]byte {
	return k.pub.KeyID()
}

// GenerateKeyPair generates a fresh MLKEM768-X25519 (X-Wing) key pair.
func GenerateKeyPair() (PrivateKey, PublicKey, error) {
	kem := hpke.MLKEM768X25519()

	sk, err := kem.GenerateKey()
	if err != nil {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: generate key pair: %w", ErrInvalidKey, err)
	}

	return wrapPrivateKey(sk)
}

// DeriveKeyPair deterministically reconstructs an MLKEM768-X25519 key pair from
// its exact 32-byte X-Wing private seed via KEM.NewPrivateKey.
func DeriveKeyPair(seed32 []byte) (PrivateKey, PublicKey, error) {
	if len(seed32) != SeedSize {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: seed must be %d bytes, got %d", ErrInvalidKey, SeedSize, len(seed32))
	}

	kem := hpke.MLKEM768X25519()

	sk, err := kem.NewPrivateKey(seed32)
	if err != nil {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: derive key pair: %w", ErrInvalidKey, err)
	}

	return wrapPrivateKey(sk)
}

// ParsePublicKey validates and parses an exact 1216-byte MLKEM768-X25519 public key.
func ParsePublicKey(pub1216 []byte) (PublicKey, error) {
	if len(pub1216) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: public key must be %d bytes, got %d", ErrInvalidKey, PublicKeySize, len(pub1216))
	}

	kem := hpke.MLKEM768X25519()

	pk, err := kem.NewPublicKey(pub1216)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: parse public key: %w", ErrInvalidKey, err)
	}

	serialized := pk.Bytes()
	if len(serialized) != PublicKeySize || subtle.ConstantTimeCompare(serialized, pub1216) != 1 {
		return PublicKey{}, fmt.Errorf("%w: non-canonical public key encoding", ErrInvalidKey)
	}

	return newPublicKey(pk, serialized), nil
}

func wrapPrivateKey(sk hpke.PrivateKey) (PrivateKey, PublicKey, error) {
	if sk == nil {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: nil private key", ErrInvalidKey)
	}

	pk := sk.PublicKey()
	if pk == nil {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: nil public key", ErrInvalidKey)
	}

	rawPub := pk.Bytes()
	if len(rawPub) != PublicKeySize {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: public key must be %d bytes, got %d", ErrInvalidKey, PublicKeySize, len(rawPub))
	}

	pub := newPublicKey(pk, rawPub)
	priv := PrivateKey{
		inner: sk,
		pub:   pub,
	}

	return priv, pub, nil
}

func newPublicKey(pk hpke.PublicKey, rawPub []byte) PublicKey {
	cloned := bytes.Clone(rawPub)
	digest := sha256.Sum256(cloned)

	var kid [KeyIDSize]byte
	copy(kid[:], digest[:KeyIDSize])

	return PublicKey{
		inner:  pk,
		raw:    cloned,
		digest: digest,
		kid:    kid,
	}
}

func buildFrameHeader(kid [KeyIDSize]byte) [HeaderSize]byte {
	var header [HeaderSize]byte
	header[0] = FrameVersionV1
	binary.BigEndian.PutUint16(header[1:3], KEMIDMLKEM768X25519)
	binary.BigEndian.PutUint16(header[3:5], KDFIDHKDFSHA384)
	binary.BigEndian.PutUint16(header[5:7], AEADIDAES256GCM)
	copy(header[7:HeaderSize], kid[:])

	return header
}

// InspectFrameHeader validates the 23-byte v1 HPKE frame header H and exact
// frame length without decrypting the payload.
func InspectFrameHeader(frame []byte) (FrameHeader, error) {
	if len(frame) < HeaderSize {
		return FrameHeader{}, fmt.Errorf("%w: frame length %d is shorter than %d-byte header", ErrInvalidFrameLength, len(frame), HeaderSize)
	}

	version := frame[0]
	if version != FrameVersionV1 {
		return FrameHeader{}, fmt.Errorf("%w: version 0x%02x", ErrUnsupportedVersion, version)
	}

	kemID := binary.BigEndian.Uint16(frame[1:3])
	if kemID != KEMIDMLKEM768X25519 {
		return FrameHeader{}, fmt.Errorf("%w: kem id 0x%04x", ErrUnsupportedSuite, kemID)
	}

	kdfID := binary.BigEndian.Uint16(frame[3:5])
	if kdfID != KDFIDHKDFSHA384 {
		return FrameHeader{}, fmt.Errorf("%w: kdf id 0x%04x", ErrUnsupportedSuite, kdfID)
	}

	aeadID := binary.BigEndian.Uint16(frame[5:7])
	if aeadID != AEADIDAES256GCM {
		return FrameHeader{}, fmt.Errorf("%w: aead id 0x%04x", ErrUnsupportedSuite, aeadID)
	}

	if len(frame) != Frame32Size {
		return FrameHeader{}, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidFrameLength, Frame32Size, len(frame))
	}

	var kid [KeyIDSize]byte
	copy(kid[:], frame[7:HeaderSize])

	return FrameHeader{
		Version: version,
		KEMID:   kemID,
		KDFID:   kdfID,
		AEADID:  aeadID,
		KeyID:   kid,
	}, nil
}

// SealKey32 seals an exact 32-byte key into the fixed 1191-byte v1 hybrid PQ
// HPKE frame bound to purpose and contextBytes.
func SealKey32(recipient PublicKey, key32 []byte, purpose string, contextBytes []byte) ([]byte, error) {
	if recipient.IsZero() {
		return nil, fmt.Errorf("%w: recipient public key is empty", ErrInvalidKey)
	}

	if len(key32) != DEKSize {
		return nil, fmt.Errorf("%w: plaintext key must be %d bytes, got %d", ErrInvalidKey, DEKSize, len(key32))
	}

	if err := validateASCIILabel(purpose, true); err != nil {
		return nil, fmt.Errorf("%w: purpose: %w", ErrInvalidEncoding, err)
	}

	if len(contextBytes) == 0 {
		return nil, fmt.Errorf("%w: context must not be empty", ErrInvalidEncoding)
	}

	header := buildFrameHeader(recipient.KeyID())

	info, err := EncodeFields([]byte(domainHPKEInfoV1), []byte(purpose), header[:], contextBytes)
	if err != nil {
		return nil, err
	}

	enc, sender, err := hpke.NewSender(recipient.inner, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, fmt.Errorf("%w: hpke sender setup: %w", ErrInvalidKey, err)
	}

	if len(enc) != EncSize {
		return nil, fmt.Errorf("%w: unexpected enc length %d", ErrInvalidFrameLength, len(enc))
	}

	aad, err := EncodeFields([]byte(domainHPKEAADV1), []byte(purpose), header[:], enc, contextBytes)
	if err != nil {
		return nil, err
	}

	ct, err := sender.Seal(aad, key32)
	if err != nil {
		return nil, fmt.Errorf("%w: hpke seal: %w", ErrInvalidEncoding, err)
	}

	if len(ct) != Ciphertext32Size {
		return nil, fmt.Errorf("%w: unexpected ciphertext length %d", ErrInvalidFrameLength, len(ct))
	}

	frame := make([]byte, 0, Frame32Size)
	frame = append(frame, header[:]...)
	frame = append(frame, enc...)
	frame = append(frame, ct...)

	return frame, nil
}

// OpenKey32 authenticates and decrypts a fixed 1191-byte v1 hybrid PQ HPKE
// frame, returning nil plaintext on any error.
func OpenKey32(recipient PrivateKey, frame []byte, purpose string, contextBytes []byte) ([]byte, error) {
	if recipient.IsZero() {
		return nil, fmt.Errorf("%w: recipient private key is empty", ErrInvalidKey)
	}

	if err := validateASCIILabel(purpose, true); err != nil {
		return nil, fmt.Errorf("%w: purpose: %w", ErrInvalidEncoding, err)
	}

	if len(contextBytes) == 0 {
		return nil, fmt.Errorf("%w: context must not be empty", ErrInvalidEncoding)
	}

	header, err := InspectFrameHeader(frame)
	if err != nil {
		return nil, err
	}

	expectedKID := recipient.KeyID()
	if subtle.ConstantTimeCompare(header.KeyID[:], expectedKID[:]) != 1 {
		return nil, ErrRecipientMismatch
	}

	rawHeader := frame[:HeaderSize]
	enc := frame[HeaderSize : HeaderSize+EncSize]
	ct := frame[HeaderSize+EncSize:]

	info, err := EncodeFields([]byte(domainHPKEInfoV1), []byte(purpose), rawHeader, contextBytes)
	if err != nil {
		return nil, err
	}

	aad, err := EncodeFields([]byte(domainHPKEAADV1), []byte(purpose), rawHeader, enc, contextBytes)
	if err != nil {
		return nil, err
	}

	receiver, err := hpke.NewRecipient(enc, recipient.inner, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, fmt.Errorf("%w: hpke recipient setup: %w", ErrDecryptFailed, err)
	}

	plaintext, err := receiver.Open(aad, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecryptFailed, err)
	}

	if len(plaintext) != DEKSize {
		clear(plaintext)

		return nil, fmt.Errorf("%w: unexpected plaintext length %d", ErrDecryptFailed, len(plaintext))
	}

	return plaintext, nil
}

// SealGuestUse seals a 32-byte grant DEK for a one-shot guest return frame
// bound to the canonical GuestOfferTranscript T with purpose "guest-use".
func SealGuestUse(guestPub PublicKey, dek32 []byte, transcriptT []byte) ([]byte, error) {
	transcript, err := ParseGuestOfferTranscript(transcriptT)
	if err != nil {
		return nil, err
	}

	if !transcript.GuestPublicKey.Equal(guestPub) {
		return nil, fmt.Errorf("%w: guest public key does not match transcript", ErrRecipientMismatch)
	}

	return SealKey32(guestPub, dek32, PurposeGuestUse, transcriptT)
}

// OpenGuestUse authenticates and decrypts a one-shot guest return frame bound
// to the canonical GuestOfferTranscript T, returning nil plaintext on any error.
func OpenGuestUse(guestPriv PrivateKey, frame []byte, transcriptT []byte) ([]byte, error) {
	if guestPriv.IsZero() {
		return nil, fmt.Errorf("%w: guest private key is empty", ErrInvalidKey)
	}

	transcript, err := ParseGuestOfferTranscript(transcriptT)
	if err != nil {
		return nil, err
	}

	if !transcript.GuestPublicKey.Equal(guestPriv.PublicKey()) {
		return nil, fmt.Errorf("%w: guest private key does not match transcript", ErrRecipientMismatch)
	}

	return OpenKey32(guestPriv, frame, PurposeGuestUse, transcriptT)
}
