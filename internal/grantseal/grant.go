package grantseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
)

const (
	minSealedDataBytes             = GCMNonceSize + GCMTagSize
	maxSealedDataBytes             = GCMNonceSize + MaxGrantPlaintextBytes + GCMTagSize
	providerPlaintextFixedOverhead = (uint32LenSize + len(domainProviderV1)) + uint32LenSize + uint32LenSize
	sealedBlobFixedOverhead        = (uint32LenSize + len(domainSealedV1)) + uint32LenSize + (uint32LenSize + GCMNonceSize + GCMTagSize) + (uint32LenSize + Frame32Size)
)

// SealGrant seals refreshToken into a v1 hybrid PQ HPKE sealed grant blob
// bound to binding and ownerPub, returning the blob and the fresh 32-byte DEK.
func SealGrant(ownerPub PublicKey, binding GrantBinding, refreshToken []byte) ([]byte, []byte, error) {
	if ownerPub.IsZero() {
		return nil, nil, fmt.Errorf("%w: owner public key is empty", ErrInvalidKey)
	}

	if len(refreshToken) == 0 || len(bytes.TrimSpace(refreshToken)) == 0 {
		return nil, nil, fmt.Errorf("%w: refresh token must not be empty", ErrInvalidEncoding)
	}

	bLen, err := encodedGrantBindingSize(binding)
	if err != nil {
		return nil, nil, err
	}

	ownerDigest := ownerPub.Digest()
	if subtle.ConstantTimeCompare(ownerDigest[:], binding.OwnerPublicKeyHash[:]) != 1 {
		return nil, nil, fmt.Errorf("%w: owner public key digest does not match binding", ErrRecipientMismatch)
	}

	// Preflight exact encoded plaintext size: P = F("workit/provider/v1", B, refreshToken)
	// => len(P) = 30 + len(B) + len(refreshToken) <= MaxGrantPlaintextBytes (32 KiB).
	remainingPlaintext := MaxGrantPlaintextBytes - providerPlaintextFixedOverhead
	if bLen < 0 || bLen > remainingPlaintext {
		return nil, nil, fmt.Errorf("%w: plaintext exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
	}

	remainingPlaintext -= bLen
	if len(refreshToken) > remainingPlaintext {
		return nil, nil, fmt.Errorf("%w: plaintext exceeds %d bytes", ErrPlaintextTooLarge, MaxGrantPlaintextBytes)
	}

	pLen := providerPlaintextFixedOverhead + bLen + len(refreshToken)

	// Preflight exact sealed blob size: blob = F("workit/sealed/v1", B, D, W)
	// => len(blob) = 1251 + len(B) + len(P) <= MaxSealedGrantBlobBytes (48 KiB).
	remainingBlob := MaxSealedGrantBlobBytes - sealedBlobFixedOverhead
	if bLen > remainingBlob {
		return nil, nil, fmt.Errorf("%w: blob exceeds %d bytes", ErrBlobTooLarge, MaxSealedGrantBlobBytes)
	}

	remainingBlob -= bLen
	if pLen > remainingBlob {
		return nil, nil, fmt.Errorf("%w: blob exceeds %d bytes", ErrBlobTooLarge, MaxSealedGrantBlobBytes)
	}

	bindingBytes, err := binding.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}

	plaintext, err := EncodeFields([]byte(domainProviderV1), bindingBytes, refreshToken)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plaintext)

	if len(plaintext) > MaxGrantPlaintextBytes {
		return nil, nil, fmt.Errorf("%w: plaintext length %d exceeds %d", ErrPlaintextTooLarge, len(plaintext), MaxGrantPlaintextBytes)
	}

	dek := make([]byte, DEKSize)

	keepDEK := false
	defer func() {
		if !keepDEK {
			clear(dek)
		}
	}()

	if _, err = io.ReadFull(rand.Reader, dek); err != nil {
		return nil, nil, fmt.Errorf("%w: generate DEK: %w", ErrInvalidEncoding, err)
	}

	nonce := make([]byte, GCMNonceSize)
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("%w: generate GCM nonce: %w", ErrInvalidEncoding, err)
	}

	blob, err := sealGrantDeterministicParts(ownerPub, bindingBytes, plaintext, dek, nonce)
	if err != nil {
		return nil, nil, err
	}

	keepDEK = true

	return blob, dek, nil
}

func sealGrantDeterministicParts(ownerPub PublicKey, bindingBytes, plaintext, dek, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("%w: aes cipher: %w", ErrInvalidKey, err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: aes-gcm: %w", ErrInvalidKey, err)
	}

	grantAAD, err := EncodeFields([]byte(domainGrantV1), bindingBytes)
	if err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, grantAAD)

	sealedData := make([]byte, 0, len(nonce)+len(ciphertext))
	sealedData = append(sealedData, nonce...)
	sealedData = append(sealedData, ciphertext...)

	dataDigest := sha256.Sum256(sealedData)

	wrapContext, err := EncodeFields(bindingBytes, dataDigest[:])
	if err != nil {
		return nil, err
	}

	wrappedDEK, err := SealKey32(ownerPub, dek, PurposeOwnerDEK, wrapContext)
	if err != nil {
		return nil, err
	}

	blob, err := EncodeFields([]byte(domainSealedV1), bindingBytes, sealedData, wrappedDEK)
	if err != nil {
		return nil, err
	}

	if len(blob) > MaxSealedGrantBlobBytes {
		return nil, fmt.Errorf("%w: blob length %d exceeds %d", ErrBlobTooLarge, len(blob), MaxSealedGrantBlobBytes)
	}

	return blob, nil
}

type parsedBlobEnvelope struct {
	outerB     []byte
	sealedData []byte
	wrappedDEK []byte
	binding    GrantBinding
	blobDigest [DigestSize]byte
}

func parseBlobEnvelope(blob []byte) (parsedBlobEnvelope, error) {
	if len(blob) == 0 {
		return parsedBlobEnvelope{}, fmt.Errorf("%w: empty sealed grant blob", ErrInvalidEncoding)
	}

	if len(blob) > MaxSealedGrantBlobBytes {
		return parsedBlobEnvelope{}, fmt.Errorf("%w: blob length %d exceeds %d", ErrBlobTooLarge, len(blob), MaxSealedGrantBlobBytes)
	}

	fields, err := DecodeExactFields(blob, sealedBlobFieldCount)
	if err != nil {
		return parsedBlobEnvelope{}, err
	}

	if string(fields[0]) != domainSealedV1 {
		return parsedBlobEnvelope{}, fmt.Errorf("%w: expected %q", ErrInvalidDomain, domainSealedV1)
	}

	binding, err := ParseGrantBinding(fields[1])
	if err != nil {
		return parsedBlobEnvelope{}, err
	}

	sealedData := fields[2]
	if len(sealedData) < minSealedDataBytes {
		return parsedBlobEnvelope{}, fmt.Errorf("%w: sealed data length %d is below minimum %d", ErrTruncatedData, len(sealedData), minSealedDataBytes)
	}

	if len(sealedData) > maxSealedDataBytes {
		return parsedBlobEnvelope{}, fmt.Errorf("%w: sealed data length %d exceeds maximum %d", ErrPlaintextTooLarge, len(sealedData), maxSealedDataBytes)
	}

	wrappedDEK := fields[3]
	if _, err := InspectFrameHeader(wrappedDEK); err != nil {
		return parsedBlobEnvelope{}, err
	}

	return parsedBlobEnvelope{
		outerB:     fields[1],
		sealedData: sealedData,
		wrappedDEK: wrappedDEK,
		binding:    binding,
		blobDigest: sha256.Sum256(blob),
	}, nil
}

// InspectGrant strictly parses and validates the outer v1 sealed grant blob
// structure without decrypting D or W, returning the parsed GrantBinding and
// SHA-256(blob).
func InspectGrant(blob []byte) (GrantBinding, [DigestSize]byte, error) {
	env, err := parseBlobEnvelope(blob)
	if err != nil {
		return GrantBinding{}, [DigestSize]byte{}, err
	}

	return env.binding, env.blobDigest, nil
}

// OpenGrantDEK verifies the owner's full 32-byte public key SHA-256 digest
// against the grant binding and unwraps the 32-byte grant DEK from W.
// On any error, it returns a nil DEK.
func OpenGrantDEK(ownerPriv PrivateKey, blob []byte) ([]byte, GrantBinding, error) {
	if ownerPriv.IsZero() {
		return nil, GrantBinding{}, fmt.Errorf("%w: owner private key is empty", ErrInvalidKey)
	}

	env, err := parseBlobEnvelope(blob)
	if err != nil {
		return nil, GrantBinding{}, err
	}

	ownerDigest := ownerPriv.PublicKeyDigest()
	if subtle.ConstantTimeCompare(ownerDigest[:], env.binding.OwnerPublicKeyHash[:]) != 1 {
		return nil, GrantBinding{}, fmt.Errorf("%w: owner public key digest does not match binding", ErrRecipientMismatch)
	}

	dataDigest := sha256.Sum256(env.sealedData)

	wrapContext, err := EncodeFields(env.outerB, dataDigest[:])
	if err != nil {
		return nil, GrantBinding{}, err
	}

	dek, err := OpenKey32(ownerPriv, env.wrappedDEK, PurposeOwnerDEK, wrapContext)
	if err != nil {
		return nil, GrantBinding{}, err
	}

	return dek, env.binding, nil
}

// OpenGrantWithDEK authenticates and decrypts D using dek32, verifies exact
// byte-for-byte equality of inner and outer GrantBinding B, and returns the
// provider refresh token bytes. On any error, it returns a nil slice.
func OpenGrantWithDEK(dek32, blob []byte) ([]byte, GrantBinding, error) {
	if len(dek32) != DEKSize {
		return nil, GrantBinding{}, fmt.Errorf("%w: DEK must be %d bytes, got %d", ErrInvalidKey, DEKSize, len(dek32))
	}

	env, err := parseBlobEnvelope(blob)
	if err != nil {
		return nil, GrantBinding{}, err
	}

	block, err := aes.NewCipher(dek32)
	if err != nil {
		return nil, GrantBinding{}, fmt.Errorf("%w: aes cipher: %w", ErrInvalidKey, err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, GrantBinding{}, fmt.Errorf("%w: aes-gcm: %w", ErrInvalidKey, err)
	}

	grantAAD, err := EncodeFields([]byte(domainGrantV1), env.outerB)
	if err != nil {
		return nil, GrantBinding{}, err
	}

	nonce := env.sealedData[:GCMNonceSize]
	ciphertext := env.sealedData[GCMNonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, grantAAD)
	if err != nil {
		return nil, GrantBinding{}, fmt.Errorf("%w: %w", ErrDecryptFailed, err)
	}
	defer clear(plaintext)

	if len(plaintext) > MaxGrantPlaintextBytes {
		return nil, GrantBinding{}, fmt.Errorf("%w: decrypted plaintext length %d exceeds %d", ErrPlaintextTooLarge, len(plaintext), MaxGrantPlaintextBytes)
	}

	fields, err := DecodeExactFields(plaintext, providerPlaintextFieldCount)
	if err != nil {
		return nil, GrantBinding{}, err
	}

	if string(fields[0]) != domainProviderV1 {
		return nil, GrantBinding{}, fmt.Errorf("%w: expected %q", ErrInvalidDomain, domainProviderV1)
	}

	if subtle.ConstantTimeCompare(fields[1], env.outerB) != 1 {
		return nil, GrantBinding{}, ErrBindingMismatch
	}

	if len(fields[2]) == 0 || len(bytes.TrimSpace(fields[2])) == 0 {
		return nil, GrantBinding{}, fmt.Errorf("%w: decrypted refresh token is empty", ErrInvalidEncoding)
	}

	return bytes.Clone(fields[2]), env.binding, nil
}

// OpenGrant unwraps the DEK with ownerPriv, decrypts and authenticates the
// sealed grant blob, wipes the intermediate DEK before returning, and returns
// the refresh token bytes and validated GrantBinding. On any error, it returns
// a nil slice.
func OpenGrant(ownerPriv PrivateKey, blob []byte) ([]byte, GrantBinding, error) {
	dek, _, err := OpenGrantDEK(ownerPriv, blob)
	if err != nil {
		return nil, GrantBinding{}, err
	}
	defer clear(dek)

	return OpenGrantWithDEK(dek, blob)
}
