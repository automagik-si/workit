package grantseal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
)

// Receipt holds a dedicated Ed25519 guest receipt signature over a sealed
// grant blob digest together with the signing key identifier.
type Receipt struct {
	SignerID  []byte `json:"signer_id"`
	Signature []byte `json:"signature"`
}

// OfferSignature holds a dedicated Ed25519 guest offer signature over a
// canonical GuestOfferTranscript T together with the signing key identifier.
type OfferSignature struct {
	SignerID  []byte `json:"signer_id"`
	Signature []byte `json:"signature"`
}

// SignReceipt signs F("workit/receipt/v1", SHA-256(blob)) using a dedicated
// Ed25519 signing key.
func SignReceipt(signer ed25519.PrivateKey, signerID, blob []byte) (Receipt, error) {
	if err := validateEd25519Signer(signer, signerID); err != nil {
		return Receipt{}, err
	}

	msg, err := receiptSigningInput(blob)
	if err != nil {
		return Receipt{}, err
	}

	sig := ed25519.Sign(signer, msg)

	return Receipt{
		SignerID:  bytes.Clone(signerID),
		Signature: sig,
	}, nil
}

// VerifyReceipt verifies receipt against trustSet over F("workit/receipt/v1", SHA-256(blob)).
func VerifyReceipt(trustSet map[string]ed25519.PublicKey, receipt Receipt, blob []byte) error {
	pub, err := lookupTrustedSigner(trustSet, receipt.SignerID, receipt.Signature)
	if err != nil {
		return err
	}

	msg, err := receiptSigningInput(blob)
	if err != nil {
		return err
	}

	if !ed25519.Verify(pub, msg, receipt.Signature) {
		return ErrInvalidSignature
	}

	return nil
}

// SignOffer signs F("workit/offer/v1", T) using a dedicated Ed25519 signing key.
func SignOffer(signer ed25519.PrivateKey, signerID, transcriptT []byte) (OfferSignature, error) {
	if err := validateEd25519Signer(signer, signerID); err != nil {
		return OfferSignature{}, err
	}

	msg, err := offerSigningInput(transcriptT)
	if err != nil {
		return OfferSignature{}, err
	}

	sig := ed25519.Sign(signer, msg)

	return OfferSignature{
		SignerID:  bytes.Clone(signerID),
		Signature: sig,
	}, nil
}

// VerifyOffer verifies offerSig against trustSet over F("workit/offer/v1", T).
func VerifyOffer(trustSet map[string]ed25519.PublicKey, offerSig OfferSignature, transcriptT []byte) error {
	pub, err := lookupTrustedSigner(trustSet, offerSig.SignerID, offerSig.Signature)
	if err != nil {
		return err
	}

	msg, err := offerSigningInput(transcriptT)
	if err != nil {
		return err
	}

	if !ed25519.Verify(pub, msg, offerSig.Signature) {
		return ErrInvalidSignature
	}

	return nil
}

func receiptSigningInput(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, fmt.Errorf("%w: empty blob for receipt", ErrInvalidEncoding)
	}

	if len(blob) > MaxSealedGrantBlobBytes {
		return nil, fmt.Errorf("%w: blob length %d exceeds %d", ErrBlobTooLarge, len(blob), MaxSealedGrantBlobBytes)
	}

	digest := sha256.Sum256(blob)

	return EncodeFields([]byte(domainReceiptV1), digest[:])
}

func offerSigningInput(transcriptT []byte) ([]byte, error) {
	if len(transcriptT) == 0 {
		return nil, fmt.Errorf("%w: empty transcript for offer", ErrInvalidTranscript)
	}

	if len(transcriptT) > MaxSealedGrantBlobBytes {
		return nil, fmt.Errorf("%w: transcript length %d exceeds %d", ErrInvalidTranscript, len(transcriptT), MaxSealedGrantBlobBytes)
	}

	return EncodeFields([]byte(domainOfferV1), transcriptT)
}

func validateEd25519Signer(signer ed25519.PrivateKey, signerID []byte) error {
	if len(signer) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: private key must be %d bytes, got %d", ErrInvalidSignerKey, ed25519.PrivateKeySize, len(signer))
	}

	if len(signerID) == 0 || len(signerID) > MaxSignerIDBytes {
		return fmt.Errorf("%w: signer_id length %d out of range [1,%d]", ErrInvalidEncoding, len(signerID), MaxSignerIDBytes)
	}

	return nil
}

func lookupTrustedSigner(trustSet map[string]ed25519.PublicKey, signerID, sig []byte) (ed25519.PublicKey, error) {
	if len(signerID) == 0 || len(signerID) > MaxSignerIDBytes {
		return nil, fmt.Errorf("%w: signer_id length %d out of range [1,%d]", ErrUnknownSigner, len(signerID), MaxSignerIDBytes)
	}

	if len(sig) != SignatureSize {
		return nil, fmt.Errorf("%w: expected %d-byte signature, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}

	pub, ok := trustSet[string(signerID)]
	if !ok {
		return nil, fmt.Errorf("%w: signer %x", ErrUnknownSigner, signerID)
	}

	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key must be %d bytes, got %d", ErrInvalidSignerKey, ed25519.PublicKeySize, len(pub))
	}

	return pub, nil
}
