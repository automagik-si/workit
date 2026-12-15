package grantseal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestReceiptAndOfferSignaturesAndCrossDomainSeparation(t *testing.T) {
	signerPriv1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
	signerPub1 := signerPriv1.Public().(ed25519.PublicKey)
	signerID1 := []byte("guest-v1-key-01")

	signerPriv2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
	signerPub2 := signerPriv2.Public().(ed25519.PublicKey)
	signerID2 := []byte("guest-v1-key-02")

	trustSet := map[string]ed25519.PublicKey{
		string(signerID1): signerPub1,
		string(signerID2): signerPub2,
	}

	_, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x73}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(owner): %v", err)
	}

	_, guestPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x74}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(guest): %v", err)
	}

	binding := sampleGrantBinding(t, ownerPub, ModeClient)

	blob, dek, err := SealGrant(ownerPub, binding, []byte("sample-provider-payload"))
	if err != nil {
		t.Fatalf("SealGrant: %v", err)
	}

	clear(dek)

	tr := sampleTranscript(t, binding, blob, guestPub)

	rawT, err := tr.MarshalBinary()
	if err != nil {
		t.Fatalf("transcript MarshalBinary: %v", err)
	}

	// Sign and verify receipt with key 1.
	receipt, err := SignReceipt(signerPriv1, signerID1, blob)
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	if err = VerifyReceipt(trustSet, receipt, blob); err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}

	// Sign and verify offer with key 2 (versioned trust set supports both).
	offerSig, err := SignOffer(signerPriv2, signerID2, rawT)
	if err != nil {
		t.Fatalf("SignOffer: %v", err)
	}

	if err = VerifyOffer(trustSet, offerSig, rawT); err != nil {
		t.Fatalf("VerifyOffer: %v", err)
	}

	// Cross-domain separation: receipt signature MUST NEVER verify as offer signature.
	asOffer := OfferSignature(receipt)
	if err = VerifyOffer(trustSet, asOffer, blob); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("receipt verified as offer over blob: %v", err)
	}

	blobDigest := sha256.Sum256(blob)
	if err = VerifyOffer(trustSet, asOffer, blobDigest[:]); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("receipt verified as offer over SHA-256(blob): %v", err)
	}

	// Cross-domain separation: offer signature MUST NEVER verify as receipt signature.
	asReceipt := Receipt(offerSig)
	if err = VerifyReceipt(trustSet, asReceipt, rawT); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("offer verified as receipt over T: %v", err)
	}

	// Even when signing identical payload bytes, receipt and offer signatures cannot cross-verify.
	sharedPayload := []byte("identical-payload-for-cross-domain-check")

	rSame, err := SignReceipt(signerPriv1, signerID1, sharedPayload)
	if err != nil {
		t.Fatalf("SignReceipt(shared): %v", err)
	}

	if err = VerifyOffer(trustSet, OfferSignature(rSame), sharedPayload); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("cross-domain receipt->offer on shared bytes: %v", err)
	}

	oSame, err := SignOffer(signerPriv1, signerID1, sharedPayload)
	if err != nil {
		t.Fatalf("SignOffer(shared): %v", err)
	}

	if err = VerifyReceipt(trustSet, Receipt(oSame), sharedPayload); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("cross-domain offer->receipt on shared bytes: %v", err)
	}

	// Revoking signerID1 from trust set rejects previously valid receipt.
	revokedSet := map[string]ed25519.PublicKey{string(signerID2): signerPub2}
	if err = VerifyReceipt(revokedSet, receipt, blob); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("revoked signer err = %v, want ErrUnknownSigner", err)
	}

	// Tampered blob or transcript fails signature check.
	tamperedBlob := bytes.Clone(blob)
	tamperedBlob[len(tamperedBlob)-1] ^= 0x01

	if err = VerifyReceipt(trustSet, receipt, tamperedBlob); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered blob err = %v, want ErrInvalidSignature", err)
	}

	tamperedT := bytes.Clone(rawT)
	tamperedT[len(tamperedT)-1] ^= 0x01

	if err = VerifyOffer(trustSet, offerSig, tamperedT); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered T err = %v, want ErrInvalidSignature", err)
	}

	// Tampered signature byte fails.
	badReceipt := Receipt{SignerID: receipt.SignerID, Signature: bytes.Clone(receipt.Signature)}
	badReceipt.Signature[0] ^= 0x01

	if err = VerifyReceipt(trustSet, badReceipt, blob); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered receipt sig err = %v, want ErrInvalidSignature", err)
	}

	// Wrong signature length fails.
	shortReceipt := Receipt{SignerID: receipt.SignerID, Signature: receipt.Signature[:SignatureSize-1]}
	if err = VerifyReceipt(trustSet, shortReceipt, blob); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("short sig err = %v, want ErrInvalidSignature", err)
	}

	// Malformed public key in trustSet rejected without panic.
	badTrustSet := map[string]ed25519.PublicKey{string(signerID1): []byte("too-short")}
	if err = VerifyReceipt(badTrustSet, receipt, blob); !errors.Is(err, ErrInvalidSignerKey) {
		t.Fatalf("malformed pub in trustSet err = %v, want ErrInvalidSignerKey", err)
	}

	// Malformed private key / empty signerID / empty & oversized inputs rejected without panic.
	if _, err = SignReceipt([]byte("bad"), signerID1, blob); !errors.Is(err, ErrInvalidSignerKey) {
		t.Fatalf("bad private key err = %v, want ErrInvalidSignerKey", err)
	}

	if _, err = SignReceipt(signerPriv1, nil, blob); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("empty signerID err = %v, want ErrInvalidEncoding", err)
	}

	if _, err = SignReceipt(signerPriv1, signerID1, nil); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("empty blob err = %v, want ErrInvalidEncoding", err)
	}

	if _, err = SignReceipt(signerPriv1, signerID1, make([]byte, MaxSealedGrantBlobBytes+1)); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("oversized blob err = %v, want ErrBlobTooLarge", err)
	}

	if _, err = SignOffer(signerPriv1, signerID1, nil); !errors.Is(err, ErrInvalidTranscript) {
		t.Fatalf("empty transcript err = %v, want ErrInvalidTranscript", err)
	}

	if _, err = SignOffer(signerPriv1, signerID1, make([]byte, MaxSealedGrantBlobBytes+1)); !errors.Is(err, ErrInvalidTranscript) {
		t.Fatalf("oversized transcript err = %v, want ErrInvalidTranscript", err)
	}

	if err = VerifyOffer(nil, offerSig, rawT); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("nil trustSet err = %v, want ErrUnknownSigner", err)
	}
}
