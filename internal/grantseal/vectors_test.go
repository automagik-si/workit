package grantseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type frozenVectorFile struct {
	Version int                  `json:"version"`
	KEMID   string               `json:"kem_id"`
	KDFID   string               `json:"kdf_id"`
	AEADID  string               `json:"aead_id"`
	Cases   []frozenVectorRecord `json:"cases"`
}

type frozenVectorRecord struct {
	Name                 string            `json:"name"`
	Mode                 string            `json:"mode"`
	Environment          string            `json:"environment"`
	ResourceURL          string            `json:"resource_url"`
	Issuer               string            `json:"issuer"`
	Subject              string            `json:"subject"`
	VaultIDHex           string            `json:"vault_id_hex"`
	Epoch                uint64            `json:"epoch"`
	GrantIDHex           string            `json:"grant_id_hex"`
	Generation           uint64            `json:"generation"`
	Provider             string            `json:"provider"`
	Account              string            `json:"account"`
	RequestedScopes      []string          `json:"requested_scopes"`
	ConfirmedScopes      []string          `json:"confirmed_scopes"`
	IssuedAt             uint64            `json:"issued_at"`
	ExpiresAt            uint64            `json:"expires_at"`
	Action               string            `json:"action"`
	ClientID             string            `json:"client_id"`
	SID                  string            `json:"sid"`
	AllowedOps           []string          `json:"allowed_ops"`
	ResourceConstraints  map[string]string `json:"resource_constraints,omitempty"`
	MaxCalls             uint64            `json:"max_calls"`
	Deadline             uint64            `json:"deadline"`
	RequestHashHex       string            `json:"request_hash_hex"`
	BootIDHex            string            `json:"boot_id_hex"`
	ChallengeHex         string            `json:"challenge_hex"`
	OfferExpiry          uint64            `json:"offer_expiry"`
	OwnerSeedHex         string            `json:"owner_seed_hex"`
	OwnerPubHex          string            `json:"owner_pub_hex"`
	OwnerPubDigestHex    string            `json:"owner_pub_digest_hex"`
	OwnerKIDHex          string            `json:"owner_kid_hex"`
	GuestSeedHex         string            `json:"guest_seed_hex"`
	GuestPubHex          string            `json:"guest_pub_hex"`
	GuestPubDigestHex    string            `json:"guest_pub_digest_hex"`
	GuestKIDHex          string            `json:"guest_kid_hex"`
	SignerSeedHex        string            `json:"signer_seed_hex"`
	SignerPubHex         string            `json:"signer_pub_hex"`
	SignerIDHex          string            `json:"signer_id_hex"`
	PayloadText          string            `json:"payload_text"`
	DEKHex               string            `json:"dek_hex"`
	NonceHex             string            `json:"nonce_hex"`
	BindingHex           string            `json:"binding_hex"`
	BindingDigestHex     string            `json:"binding_digest_hex"`
	ProviderPlaintextHex string            `json:"provider_plaintext_hex"`
	GrantAADHex          string            `json:"grant_aad_hex"`
	SealedDataHex        string            `json:"sealed_data_hex"`
	WrapContextHex       string            `json:"wrap_context_hex"`
	OwnerHPKEInfoHex     string            `json:"owner_hpke_info_hex"`
	OwnerHPKEAADHex      string            `json:"owner_hpke_aad_hex"`
	OwnerFrameHex        string            `json:"owner_frame_hex"`
	BlobHex              string            `json:"blob_hex"`
	BlobDigestHex        string            `json:"blob_digest_hex"`
	ReceiptMsgHex        string            `json:"receipt_msg_hex"`
	ReceiptSigHex        string            `json:"receipt_sig_hex"`
	ProposalHex          string            `json:"proposal_hex"`
	TranscriptHex        string            `json:"transcript_hex"`
	OfferMsgHex          string            `json:"offer_msg_hex"`
	OfferSigHex          string            `json:"offer_sig_hex"`
	GuestHPKEInfoHex     string            `json:"guest_hpke_info_hex"`
	GuestHPKEAADHex      string            `json:"guest_hpke_aad_hex"`
	GuestFrameHex        string            `json:"guest_frame_hex"`
}

func TestSuiteConstantsMatchStdlib(t *testing.T) {
	if got := hpke.MLKEM768X25519().ID(); got != KEMIDMLKEM768X25519 {
		t.Fatalf("MLKEM768X25519 ID = 0x%04x, want 0x%04x", got, KEMIDMLKEM768X25519)
	}

	if got := hpke.HKDFSHA384().ID(); got != KDFIDHKDFSHA384 {
		t.Fatalf("HKDFSHA384 ID = 0x%04x, want 0x%04x", got, KDFIDHKDFSHA384)
	}

	if got := hpke.AES256GCM().ID(); got != AEADIDAES256GCM {
		t.Fatalf("AES256GCM ID = 0x%04x, want 0x%04x", got, AEADIDAES256GCM)
	}

	if HeaderSize != 23 || EncSize != 1120 || Ciphertext32Size != 48 || Frame32Size != 1191 || PublicKeySize != 1216 || SeedSize != 32 {
		t.Fatalf("unexpected v1 wire size constants: H=%d enc=%d ct=%d frame=%d pub=%d seed=%d",
			HeaderSize, EncSize, Ciphertext32Size, Frame32Size, PublicKeySize, SeedSize)
	}
}

func TestFrozenV1Vectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v1", "vectors.json"))
	if err != nil {
		t.Fatalf("read frozen v1 vectors: %v", err)
	}

	var vf frozenVectorFile
	if err = json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal frozen v1 vectors: %v", err)
	}

	if vf.Version != int(FrameVersionV1) || vf.KEMID != "0x647a" || vf.KDFID != "0x0002" || vf.AEADID != "0x0002" {
		t.Fatalf("unexpected frozen suite metadata: %+v", vf)
	}

	if len(vf.Cases) < 2 {
		t.Fatalf("expected at least 2 frozen vector cases, got %d", len(vf.Cases))
	}

	for _, tc := range vf.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			verifyFrozenVectorCase(t, tc)
		})
	}
}

func verifyFrozenVectorCase(t *testing.T, tc frozenVectorRecord) {
	t.Helper()

	ownerSeed := mustDecodeHex(t, tc.OwnerSeedHex)
	ownerPubWant := mustDecodeHex(t, tc.OwnerPubHex)
	ownerDigestWant := mustDecodeHex(t, tc.OwnerPubDigestHex)
	ownerKIDWant := mustDecodeHex(t, tc.OwnerKIDHex)

	ownerPriv, ownerPub, err := DeriveKeyPair(ownerSeed)
	if err != nil {
		t.Fatalf("DeriveKeyPair(owner): %v", err)
	}

	if !bytes.Equal(ownerPub.Bytes(), ownerPubWant) {
		t.Fatalf("owner public key mismatch")
	}

	ownerDigest := ownerPub.Digest()
	if !bytes.Equal(ownerDigest[:], ownerDigestWant) {
		t.Fatalf("owner public key digest mismatch")
	}

	ownerKID := ownerPub.KeyID()
	if !bytes.Equal(ownerKID[:], ownerKIDWant) {
		t.Fatalf("owner kid mismatch")
	}

	// Cross-check X-Wing key derivation with independent SHAKE256 + ML-KEM-768 + X25519 implementation.
	indOwnerPub, err := independentXWingPublicKey(ownerSeed)
	if err != nil {
		t.Fatalf("independentXWingPublicKey(owner): %v", err)
	}

	if !bytes.Equal(indOwnerPub, ownerPubWant) {
		t.Fatalf("independent X-Wing owner public key disagrees with frozen vector")
	}

	guestSeed := mustDecodeHex(t, tc.GuestSeedHex)
	guestPubWant := mustDecodeHex(t, tc.GuestPubHex)
	guestDigestWant := mustDecodeHex(t, tc.GuestPubDigestHex)
	guestKIDWant := mustDecodeHex(t, tc.GuestKIDHex)

	guestPriv, guestPub, err := DeriveKeyPair(guestSeed)
	if err != nil {
		t.Fatalf("DeriveKeyPair(guest): %v", err)
	}

	if !bytes.Equal(guestPub.Bytes(), guestPubWant) {
		t.Fatalf("guest public key mismatch")
	}

	guestDigest := guestPub.Digest()
	if !bytes.Equal(guestDigest[:], guestDigestWant) {
		t.Fatalf("guest public key digest mismatch")
	}

	guestKID := guestPub.KeyID()
	if !bytes.Equal(guestKID[:], guestKIDWant) {
		t.Fatalf("guest kid mismatch")
	}

	indGuestPub, err := independentXWingPublicKey(guestSeed)
	if err != nil {
		t.Fatalf("independentXWingPublicKey(guest): %v", err)
	}

	if !bytes.Equal(indGuestPub, guestPubWant) {
		t.Fatalf("independent X-Wing guest public key disagrees with frozen vector")
	}

	// Verify exact GrantBinding B serialization and digest.
	bindingWant := mustDecodeHex(t, tc.BindingHex)
	bindingDigestWant := mustDecodeHex(t, tc.BindingDigestHex)

	binding := GrantBinding{
		Environment:        tc.Environment,
		ResourceURL:        tc.ResourceURL,
		Issuer:             tc.Issuer,
		Subject:            tc.Subject,
		Mode:               tc.Mode,
		VaultID:            mustDecodeHex(t, tc.VaultIDHex),
		Epoch:              tc.Epoch,
		GrantID:            mustDecodeHex(t, tc.GrantIDHex),
		Generation:         tc.Generation,
		Provider:           tc.Provider,
		Account:            tc.Account,
		RequestedScopes:    tc.RequestedScopes,
		ConfirmedScopes:    tc.ConfirmedScopes,
		OwnerPublicKeyHash: ownerDigest,
		IssuedAt:           tc.IssuedAt,
		ExpiresAt:          tc.ExpiresAt,
	}

	gotBindingBytes, err := binding.MarshalBinary()
	if err != nil {
		t.Fatalf("binding.MarshalBinary: %v", err)
	}

	if !bytes.Equal(gotBindingBytes, bindingWant) {
		t.Fatalf("binding bytes mismatch:\ngot:  %x\nwant: %x", gotBindingBytes, bindingWant)
	}

	gotBindingDigest, err := binding.BindingDigest()
	if err != nil {
		t.Fatalf("binding.BindingDigest: %v", err)
	}

	if !bytes.Equal(gotBindingDigest[:], bindingDigestWant) {
		t.Fatalf("binding digest mismatch")
	}

	parsedBinding, err := ParseGrantBinding(bindingWant)
	if err != nil {
		t.Fatalf("ParseGrantBinding: %v", err)
	}

	reencodedBinding, err := parsedBinding.MarshalBinary()
	if err != nil {
		t.Fatalf("reencoded binding: %v", err)
	}

	if !bytes.Equal(reencodedBinding, bindingWant) {
		t.Fatalf("binding round-trip mismatch")
	}

	// Verify deterministic P, grant AAD, D, wrap context, HPKE info/aad, and frozen blob opening.
	dekWant := mustDecodeHex(t, tc.DEKHex)
	nonceWant := mustDecodeHex(t, tc.NonceHex)
	providerPlainWant := mustDecodeHex(t, tc.ProviderPlaintextHex)
	grantAADWant := mustDecodeHex(t, tc.GrantAADHex)
	sealedDataWant := mustDecodeHex(t, tc.SealedDataHex)
	wrapCtxWant := mustDecodeHex(t, tc.WrapContextHex)
	ownerFrameWant := mustDecodeHex(t, tc.OwnerFrameHex)
	blobWant := mustDecodeHex(t, tc.BlobHex)
	blobDigestWant := mustDecodeHex(t, tc.BlobDigestHex)

	gotP, err := EncodeFields([]byte(domainProviderV1), bindingWant, []byte(tc.PayloadText))
	if err != nil {
		t.Fatalf("encode P: %v", err)
	}

	if !bytes.Equal(gotP, providerPlainWant) {
		t.Fatalf("provider plaintext P mismatch")
	}

	gotGrantAAD, err := EncodeFields([]byte(domainGrantV1), bindingWant)
	if err != nil {
		t.Fatalf("encode grant AAD: %v", err)
	}

	if !bytes.Equal(gotGrantAAD, grantAADWant) {
		t.Fatalf("grant AAD mismatch")
	}

	block, err := aes.NewCipher(dekWant)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}

	recomputedD := append(bytes.Clone(nonceWant), gcm.Seal(nil, nonceWant, gotP, gotGrantAAD)...)
	if !bytes.Equal(recomputedD, sealedDataWant) {
		t.Fatalf("sealed data D mismatch")
	}

	dDigest := sha256.Sum256(sealedDataWant)

	gotWrapCtx, err := EncodeFields(bindingWant, dDigest[:])
	if err != nil {
		t.Fatalf("encode wrap context: %v", err)
	}

	if !bytes.Equal(gotWrapCtx, wrapCtxWant) {
		t.Fatalf("wrap context mismatch")
	}

	if len(ownerFrameWant) != Frame32Size {
		t.Fatalf("owner frame len = %d, want %d", len(ownerFrameWant), Frame32Size)
	}

	gotOwnerInfo, err := EncodeFields([]byte(domainHPKEInfoV1), []byte(PurposeOwnerDEK), ownerFrameWant[:HeaderSize], wrapCtxWant)
	if err != nil {
		t.Fatalf("encode owner HPKE info: %v", err)
	}

	if !bytes.Equal(gotOwnerInfo, mustDecodeHex(t, tc.OwnerHPKEInfoHex)) {
		t.Fatalf("owner HPKE info mismatch")
	}

	gotOwnerAAD, err := EncodeFields(
		[]byte(domainHPKEAADV1),
		[]byte(PurposeOwnerDEK),
		ownerFrameWant[:HeaderSize],
		ownerFrameWant[HeaderSize:HeaderSize+EncSize],
		wrapCtxWant,
	)
	if err != nil {
		t.Fatalf("encode owner HPKE aad: %v", err)
	}

	if !bytes.Equal(gotOwnerAAD, mustDecodeHex(t, tc.OwnerHPKEAADHex)) {
		t.Fatalf("owner HPKE aad mismatch")
	}

	// Open frozen owner frame with Go stdlib crypto/hpke production code.
	openedOwnerDEK, err := OpenKey32(ownerPriv, ownerFrameWant, PurposeOwnerDEK, wrapCtxWant)
	if err != nil {
		t.Fatalf("OpenKey32(frozen owner frame): %v", err)
	}

	if !bytes.Equal(openedOwnerDEK, dekWant) {
		t.Fatalf("OpenKey32 recovered wrong DEK")
	}

	// Open frozen owner frame with independent RFC 9180 + X-Wing implementation!
	indOwnerDEK, err := independentOpenFrame32(ownerSeed, ownerFrameWant, PurposeOwnerDEK, wrapCtxWant)
	if err != nil {
		t.Fatalf("independentOpenFrame32(frozen owner frame): %v", err)
	}

	if !bytes.Equal(indOwnerDEK, dekWant) {
		t.Fatalf("independent RFC 9180 + X-Wing recovered wrong owner DEK")
	}

	// Verify InspectGrant, OpenGrantDEK, OpenGrantWithDEK, and OpenGrant on frozen blob.
	inspectedBinding, inspectedDigest, err := InspectGrant(blobWant)
	if err != nil {
		t.Fatalf("InspectGrant(frozen blob): %v", err)
	}

	if !bytes.Equal(inspectedDigest[:], blobDigestWant) {
		t.Fatalf("InspectGrant blob digest mismatch")
	}

	if inspectedBinding.Mode != tc.Mode || inspectedBinding.Account != tc.Account {
		t.Fatalf("InspectGrant binding mismatch: %+v", inspectedBinding)
	}

	openedDEKFromBlob, _, err := OpenGrantDEK(ownerPriv, blobWant)
	if err != nil {
		t.Fatalf("OpenGrantDEK(frozen blob): %v", err)
	}

	if !bytes.Equal(openedDEKFromBlob, dekWant) {
		t.Fatalf("OpenGrantDEK recovered wrong DEK")
	}

	openedPayloadWithDEK, _, err := OpenGrantWithDEK(dekWant, blobWant)
	if err != nil {
		t.Fatalf("OpenGrantWithDEK(frozen blob): %v", err)
	}

	if string(openedPayloadWithDEK) != tc.PayloadText {
		t.Fatalf("OpenGrantWithDEK payload = %q, want %q", string(openedPayloadWithDEK), tc.PayloadText)
	}

	openedPayload, _, err := OpenGrant(ownerPriv, blobWant)
	if err != nil {
		t.Fatalf("OpenGrant(frozen blob): %v", err)
	}

	if string(openedPayload) != tc.PayloadText {
		t.Fatalf("OpenGrant payload = %q, want %q", string(openedPayload), tc.PayloadText)
	}

	// Verify frozen Ed25519 receipt signature.
	signerSeed := mustDecodeHex(t, tc.SignerSeedHex)
	signerPriv := ed25519.NewKeyFromSeed(signerSeed)
	signerPub := signerPriv.Public().(ed25519.PublicKey)

	if !bytes.Equal(signerPub, mustDecodeHex(t, tc.SignerPubHex)) {
		t.Fatalf("signer public key mismatch")
	}

	signerID := mustDecodeHex(t, tc.SignerIDHex)
	trustSet := map[string]ed25519.PublicKey{string(signerID): signerPub}

	gotReceiptMsg, err := receiptSigningInput(blobWant)
	if err != nil {
		t.Fatalf("receiptSigningInput: %v", err)
	}

	if !bytes.Equal(gotReceiptMsg, mustDecodeHex(t, tc.ReceiptMsgHex)) {
		t.Fatalf("receipt signing input mismatch")
	}

	gotReceipt, err := SignReceipt(signerPriv, signerID, blobWant)
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	receiptSigWant := mustDecodeHex(t, tc.ReceiptSigHex)
	if !bytes.Equal(gotReceipt.Signature, receiptSigWant) {
		t.Fatalf("Ed25519 receipt signature mismatch")
	}

	if err = VerifyReceipt(trustSet, Receipt{SignerID: signerID, Signature: receiptSigWant}, blobWant); err != nil {
		t.Fatalf("VerifyReceipt(frozen): %v", err)
	}

	// Verify OperationProposal Q and GuestOfferTranscript T.
	var reqHash [DigestSize]byte
	copy(reqHash[:], mustDecodeHex(t, tc.RequestHashHex))

	proposal := OperationProposal{
		Action:              tc.Action,
		ClientID:            tc.ClientID,
		SID:                 tc.SID,
		AllowedOps:          tc.AllowedOps,
		ResourceConstraints: tc.ResourceConstraints,
		MaxCalls:            tc.MaxCalls,
		Deadline:            tc.Deadline,
		RequestHash:         reqHash,
	}

	proposalWant := mustDecodeHex(t, tc.ProposalHex)

	gotProposal, err := proposal.MarshalBinary()
	if err != nil {
		t.Fatalf("proposal.MarshalBinary: %v", err)
	}

	if !bytes.Equal(gotProposal, proposalWant) {
		t.Fatalf("proposal bytes mismatch")
	}

	if _, err = ParseOperationProposal(proposalWant); err != nil {
		t.Fatalf("ParseOperationProposal: %v", err)
	}

	var blobDigestArr [DigestSize]byte
	copy(blobDigestArr[:], blobDigestWant)

	transcript := GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     blobDigestArr,
		Proposal:       proposal,
		BootID:         mustDecodeHex(t, tc.BootIDHex),
		Challenge:      mustDecodeHex(t, tc.ChallengeHex),
		GuestPublicKey: guestPub,
		OfferExpiry:    tc.OfferExpiry,
	}

	transcriptWant := mustDecodeHex(t, tc.TranscriptHex)

	gotTranscript, err := transcript.MarshalBinary()
	if err != nil {
		t.Fatalf("transcript.MarshalBinary: %v", err)
	}

	if !bytes.Equal(gotTranscript, transcriptWant) {
		t.Fatalf("transcript bytes mismatch")
	}

	if _, err = ParseGuestOfferTranscript(transcriptWant); err != nil {
		t.Fatalf("ParseGuestOfferTranscript: %v", err)
	}

	// Verify frozen Ed25519 offer signature.
	gotOfferMsg, err := offerSigningInput(transcriptWant)
	if err != nil {
		t.Fatalf("offerSigningInput: %v", err)
	}

	if !bytes.Equal(gotOfferMsg, mustDecodeHex(t, tc.OfferMsgHex)) {
		t.Fatalf("offer signing input mismatch")
	}

	gotOfferSig, err := SignOffer(signerPriv, signerID, transcriptWant)
	if err != nil {
		t.Fatalf("SignOffer: %v", err)
	}

	offerSigWant := mustDecodeHex(t, tc.OfferSigHex)
	if !bytes.Equal(gotOfferSig.Signature, offerSigWant) {
		t.Fatalf("Ed25519 offer signature mismatch")
	}

	if err = VerifyOffer(trustSet, OfferSignature{SignerID: signerID, Signature: offerSigWant}, transcriptWant); err != nil {
		t.Fatalf("VerifyOffer(frozen): %v", err)
	}

	// Verify frozen guest-use HPKE frame via both Go stdlib crypto/hpke and independent RFC 9180 + X-Wing.
	guestFrameWant := mustDecodeHex(t, tc.GuestFrameHex)
	if len(guestFrameWant) != Frame32Size {
		t.Fatalf("guest frame len = %d, want %d", len(guestFrameWant), Frame32Size)
	}

	gotGuestInfo, err := EncodeFields([]byte(domainHPKEInfoV1), []byte(PurposeGuestUse), guestFrameWant[:HeaderSize], transcriptWant)
	if err != nil {
		t.Fatalf("encode guest HPKE info: %v", err)
	}

	if !bytes.Equal(gotGuestInfo, mustDecodeHex(t, tc.GuestHPKEInfoHex)) {
		t.Fatalf("guest HPKE info mismatch")
	}

	gotGuestAAD, err := EncodeFields(
		[]byte(domainHPKEAADV1),
		[]byte(PurposeGuestUse),
		guestFrameWant[:HeaderSize],
		guestFrameWant[HeaderSize:HeaderSize+EncSize],
		transcriptWant,
	)
	if err != nil {
		t.Fatalf("encode guest HPKE aad: %v", err)
	}

	if !bytes.Equal(gotGuestAAD, mustDecodeHex(t, tc.GuestHPKEAADHex)) {
		t.Fatalf("guest HPKE aad mismatch")
	}

	openedGuestDEK, err := OpenGuestUse(guestPriv, guestFrameWant, transcriptWant)
	if err != nil {
		t.Fatalf("OpenGuestUse(frozen guest frame): %v", err)
	}

	if !bytes.Equal(openedGuestDEK, dekWant) {
		t.Fatalf("OpenGuestUse recovered wrong DEK")
	}

	indGuestDEK, err := independentOpenFrame32(guestSeed, guestFrameWant, PurposeGuestUse, transcriptWant)
	if err != nil {
		t.Fatalf("independentOpenFrame32(frozen guest frame): %v", err)
	}

	if !bytes.Equal(indGuestDEK, dekWant) {
		t.Fatalf("independent RFC 9180 + X-Wing recovered wrong guest DEK")
	}

	// Bidirectional fresh interoperability matrix: exercise BOTH directions
	// (Go stdlib crypto/hpke sender -> independent RFC 9180 + X-Wing reader, and
	// independent RFC 9180 + X-Wing sender -> Go stdlib crypto/hpke reader) for
	// BOTH "owner-dek" and "guest-use" on every fixture (client & vault).
	interopCases := []struct {
		name         string
		purpose      string
		contextBytes []byte
		pubBytes     []byte
		seed         []byte
		goSeal       func() ([]byte, error)
		goOpen       func([]byte) ([]byte, error)
	}{
		{
			name:         PurposeOwnerDEK,
			purpose:      PurposeOwnerDEK,
			contextBytes: wrapCtxWant,
			pubBytes:     ownerPubWant,
			seed:         ownerSeed,
			goSeal: func() ([]byte, error) {
				return SealKey32(ownerPub, dekWant, PurposeOwnerDEK, wrapCtxWant)
			},
			goOpen: func(frame []byte) ([]byte, error) {
				return OpenKey32(ownerPriv, frame, PurposeOwnerDEK, wrapCtxWant)
			},
		},
		{
			name:         PurposeGuestUse,
			purpose:      PurposeGuestUse,
			contextBytes: transcriptWant,
			pubBytes:     guestPubWant,
			seed:         guestSeed,
			goSeal: func() ([]byte, error) {
				return SealGuestUse(guestPub, dekWant, transcriptWant)
			},
			goOpen: func(frame []byte) ([]byte, error) {
				return OpenGuestUse(guestPriv, frame, transcriptWant)
			},
		},
	}

	for _, ic := range interopCases {
		t.Run("fresh_interop_"+ic.name, func(t *testing.T) {
			// Direction 1: fresh Go sender -> independent RFC 9180 + X-Wing reader.
			goFrame, sealErr := ic.goSeal()
			if sealErr != nil {
				t.Fatalf("Go seal (%s): %v", ic.name, sealErr)
			}

			indOpenedDEK, openErr := independentOpenFrame32(ic.seed, goFrame, ic.purpose, ic.contextBytes)
			if openErr != nil {
				t.Fatalf("independentOpenFrame32(Go-sealed %s frame): %v", ic.name, openErr)
			}

			if !bytes.Equal(indOpenedDEK, dekWant) {
				t.Fatalf("independent reader recovered wrong DEK from Go-sealed %s frame", ic.name)
			}

			// Direction 2: fresh independent RFC 9180 + X-Wing sender -> Go stdlib crypto/hpke reader.
			indFrame, sealErr := independentSealFrame32(ic.pubBytes, dekWant, ic.purpose, ic.contextBytes)
			if sealErr != nil {
				t.Fatalf("independentSealFrame32(%s): %v", ic.name, sealErr)
			}

			goOpenedDEK, openErr := ic.goOpen(indFrame)
			if openErr != nil {
				t.Fatalf("Go open(independent-sealed %s frame): %v", ic.name, openErr)
			}

			if !bytes.Equal(goOpenedDEK, dekWant) {
				t.Fatalf("Go reader recovered wrong DEK from independent-sealed %s frame", ic.name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Test-only independent RFC 9180 Base mode + X-Wing (draft-ietf-hpke-pq)
// implementation used strictly to cross-verify crypto/hpke interoperability.
// ---------------------------------------------------------------------------

const xwingLabel = `\./` + `/^\`

func independentXWingExpandSeed(seed32 []byte) (*mlkem.DecapsulationKey768, *ecdh.PrivateKey, error) {
	if len(seed32) != SeedSize {
		return nil, nil, fmt.Errorf("%w: seed length %d", ErrInvalidKey, len(seed32))
	}

	shake := sha3.NewSHAKE256()
	_, _ = shake.Write(seed32)

	pqSeed := make([]byte, mlkem.SeedSize)
	_, _ = shake.Read(pqSeed)

	dkPQ, err := mlkem.NewDecapsulationKey768(pqSeed)
	if err != nil {
		return nil, nil, fmt.Errorf("mlkem decapsulation key: %w", err)
	}

	tSeed := make([]byte, 32)
	_, _ = shake.Read(tSeed)

	skT, err := ecdh.X25519().NewPrivateKey(tSeed)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 private key: %w", err)
	}

	return dkPQ, skT, nil
}

func independentXWingPublicKey(seed32 []byte) ([]byte, error) {
	dkPQ, skT, err := independentXWingExpandSeed(seed32)
	if err != nil {
		return nil, err
	}

	return append(dkPQ.EncapsulationKey().Bytes(), skT.PublicKey().Bytes()...), nil
}

func independentXWingCombiner(ssPQ, ssT, ctT, ekT []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssPQ)
	_, _ = h.Write(ssT)
	_, _ = h.Write(ctT)
	_, _ = h.Write(ekT)
	_, _ = h.Write([]byte(xwingLabel))

	return h.Sum(nil)
}

func independentHPKESuiteID() []byte {
	out := make([]byte, 10)
	copy(out[:4], "HPKE")
	binary.BigEndian.PutUint16(out[4:6], KEMIDMLKEM768X25519)
	binary.BigEndian.PutUint16(out[6:8], KDFIDHKDFSHA384)
	binary.BigEndian.PutUint16(out[8:10], AEADIDAES256GCM)

	return out
}

func independentLabeledExtract(suiteID, salt []byte, label string, ikm []byte) ([]byte, error) {
	labeledIKM := make([]byte, 0, len("HPKE-v1")+len(suiteID)+len(label)+len(ikm))
	labeledIKM = append(labeledIKM, "HPKE-v1"...)
	labeledIKM = append(labeledIKM, suiteID...)
	labeledIKM = append(labeledIKM, label...)
	labeledIKM = append(labeledIKM, ikm...)

	out, err := hkdf.Extract(sha512.New384, labeledIKM, salt)
	if err != nil {
		return nil, fmt.Errorf("hkdf extract: %w", err)
	}

	return out, nil
}

func independentLabeledExpand(suiteID, prk []byte, label string, info []byte, length int) ([]byte, error) {
	labeledInfo := make([]byte, 0, 2+len("HPKE-v1")+len(suiteID)+len(label)+len(info))
	labeledInfo = binary.BigEndian.AppendUint16(labeledInfo, uint16(length))
	labeledInfo = append(labeledInfo, "HPKE-v1"...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, label...)
	labeledInfo = append(labeledInfo, info...)

	out, err := hkdf.Expand(sha512.New384, prk, string(labeledInfo), length)
	if err != nil {
		return nil, fmt.Errorf("hkdf expand: %w", err)
	}

	return out, nil
}

func independentKeyScheduleBase(sharedSecret, info []byte) ([]byte, []byte, error) {
	suiteID := independentHPKESuiteID()

	pskIDHash, err := independentLabeledExtract(suiteID, nil, "psk_id_hash", nil)
	if err != nil {
		return nil, nil, err
	}

	infoHash, err := independentLabeledExtract(suiteID, nil, "info_hash", info)
	if err != nil {
		return nil, nil, err
	}

	ksContext := make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
	ksContext = append(ksContext, 0x00) // mode_base
	ksContext = append(ksContext, pskIDHash...)
	ksContext = append(ksContext, infoHash...)

	derivedSecret, err := independentLabeledExtract(suiteID, sharedSecret, "secret", nil)
	if err != nil {
		return nil, nil, err
	}

	aeadKey, err := independentLabeledExpand(suiteID, derivedSecret, "key", ksContext, DEKSize)
	if err != nil {
		return nil, nil, err
	}

	baseNonce, err := independentLabeledExpand(suiteID, derivedSecret, "base_nonce", ksContext, GCMNonceSize)
	if err != nil {
		return nil, nil, err
	}

	return aeadKey, baseNonce, nil
}

func independentOpenFrame32(seed32, frame []byte, purpose string, contextBytes []byte) ([]byte, error) {
	if len(frame) != Frame32Size {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidFrameLength, len(frame))
	}

	dkPQ, skT, err := independentXWingExpandSeed(seed32)
	if err != nil {
		return nil, err
	}

	header := frame[:HeaderSize]
	enc := frame[HeaderSize : HeaderSize+EncSize]
	ct := frame[HeaderSize+EncSize:]

	ctPQ := enc[:mlkem.CiphertextSize768]
	ctT := enc[mlkem.CiphertextSize768:]

	ssPQ, err := dkPQ.Decapsulate(ctPQ)
	if err != nil {
		return nil, fmt.Errorf("mlkem decapsulate: %w", err)
	}

	ephPub, err := ecdh.X25519().NewPublicKey(ctT)
	if err != nil {
		return nil, fmt.Errorf("x25519 ephemeral pub: %w", err)
	}

	ssT, err := skT.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	sharedSecret := independentXWingCombiner(ssPQ, ssT, ctT, skT.PublicKey().Bytes())

	info, err := EncodeFields([]byte(domainHPKEInfoV1), []byte(purpose), header, contextBytes)
	if err != nil {
		return nil, err
	}

	aad, err := EncodeFields([]byte(domainHPKEAADV1), []byte(purpose), header, enc, contextBytes)
	if err != nil {
		return nil, err
	}

	aeadKey, baseNonce, err := independentKeyScheduleBase(sharedSecret, info)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}

	pt, err := gcm.Open(nil, baseNonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("gcm open: %w", err)
	}

	return pt, nil
}

func independentSealFrame32(recipientPub1216, key32 []byte, purpose string, contextBytes []byte) ([]byte, error) {
	if len(recipientPub1216) != PublicKeySize {
		return nil, fmt.Errorf("%w: public key size %d", ErrInvalidKey, len(recipientPub1216))
	}

	ekPQ, err := mlkem.NewEncapsulationKey768(recipientPub1216[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, fmt.Errorf("mlkem encap key: %w", err)
	}

	ekTBytes := recipientPub1216[mlkem.EncapsulationKeySize768:]

	ekT, err := ecdh.X25519().NewPublicKey(ekTBytes)
	if err != nil {
		return nil, fmt.Errorf("x25519 pub: %w", err)
	}

	skE, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("x25519 generate: %w", err)
	}

	ssT, err := skE.ECDH(ekT)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	ctT := skE.PublicKey().Bytes()
	ssPQ, ctPQ := ekPQ.Encapsulate()

	sharedSecret := independentXWingCombiner(ssPQ, ssT, ctT, ekTBytes)

	enc := make([]byte, 0, EncSize)
	enc = append(enc, ctPQ...)
	enc = append(enc, ctT...)

	digest := sha256.Sum256(recipientPub1216)

	var kid [KeyIDSize]byte
	copy(kid[:], digest[:KeyIDSize])
	header := buildFrameHeader(kid)

	info, err := EncodeFields([]byte(domainHPKEInfoV1), []byte(purpose), header[:], contextBytes)
	if err != nil {
		return nil, err
	}

	aad, err := EncodeFields([]byte(domainHPKEAADV1), []byte(purpose), header[:], enc, contextBytes)
	if err != nil {
		return nil, err
	}

	aeadKey, baseNonce, err := independentKeyScheduleBase(sharedSecret, info)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}

	ct := gcm.Seal(nil, baseNonce, key32, aad)

	frame := make([]byte, 0, Frame32Size)
	frame = append(frame, header[:]...)
	frame = append(frame, enc...)
	frame = append(frame, ct...)

	return frame, nil
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	if s == "" {
		return nil
	}

	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}

	return out
}
