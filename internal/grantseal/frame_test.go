package grantseal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestKeyPairLifecycle(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	if priv.IsZero() || pub.IsZero() {
		t.Fatalf("generated key pair must not be zero")
	}

	seed, err := priv.SeedBytes()
	if err != nil {
		t.Fatalf("SeedBytes: %v", err)
	}

	if len(seed) != SeedSize {
		t.Fatalf("seed length = %d, want %d", len(seed), SeedSize)
	}

	pubBytes := pub.Bytes()
	if len(pubBytes) != PublicKeySize {
		t.Fatalf("public key length = %d, want %d", len(pubBytes), PublicKeySize)
	}

	// Mutating returned slice must not mutate PublicKey internal bytes.
	pubBytes[0] ^= 0xff
	if bytes.Equal(pubBytes, pub.Bytes()) {
		t.Fatalf("PublicKey.Bytes() did not return a defensive copy")
	}

	restoredPriv, restoredPub, err := DeriveKeyPair(seed)
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	if !restoredPub.Equal(pub) {
		t.Fatalf("restored public key does not match generated public key")
	}

	if restoredPriv.PublicKeyDigest() != priv.PublicKeyDigest() || restoredPriv.KeyID() != priv.KeyID() {
		t.Fatalf("restored digest/kid mismatch")
	}

	parsedPub, err := ParsePublicKey(pub.Bytes())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}

	if !parsedPub.Equal(pub) {
		t.Fatalf("parsed public key does not match")
	}

	// Invalid key inputs rejected.
	if _, _, err = DeriveKeyPair(seed[:SeedSize-1]); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short seed err = %v, want ErrInvalidKey", err)
	}

	if _, _, err = DeriveKeyPair(append(bytes.Clone(seed), 0x00)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("long seed err = %v, want ErrInvalidKey", err)
	}

	if _, err = ParsePublicKey(pub.Bytes()[:PublicKeySize-1]); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short pub err = %v, want ErrInvalidKey", err)
	}

	if _, err = (PrivateKey{}).SeedBytes(); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero private key SeedBytes err = %v, want ErrInvalidKey", err)
	}

	if (PublicKey{}).Bytes() != nil || (PublicKey{}).Equal(pub) {
		t.Fatalf("zero public key must return nil bytes and Equal == false")
	}
}

func TestFrameSealOpenAndNegativeSecurityCases(t *testing.T) {
	privA, pubA, err := DeriveKeyPair(bytes.Repeat([]byte{0x12}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair A: %v", err)
	}

	privB, _, err := DeriveKeyPair(bytes.Repeat([]byte{0x34}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair B: %v", err)
	}

	dek := bytes.Repeat([]byte{0x5a}, DEKSize)
	ctx := []byte("canonical-context-binding-v1")

	frame, err := SealKey32(pubA, dek, PurposeOwnerDEK, ctx)
	if err != nil {
		t.Fatalf("SealKey32: %v", err)
	}

	if len(frame) != Frame32Size {
		t.Fatalf("frame length = %d, want %d", len(frame), Frame32Size)
	}

	hdr, err := InspectFrameHeader(frame)
	if err != nil {
		t.Fatalf("InspectFrameHeader: %v", err)
	}

	if hdr.Version != FrameVersionV1 || hdr.KEMID != KEMIDMLKEM768X25519 || hdr.KDFID != KDFIDHKDFSHA384 || hdr.AEADID != AEADIDAES256GCM {
		t.Fatalf("unexpected header: %+v", hdr)
	}

	if hdr.KeyID != pubA.KeyID() {
		t.Fatalf("header kid mismatch")
	}

	opened, err := OpenKey32(privA, frame, PurposeOwnerDEK, ctx)
	if err != nil {
		t.Fatalf("OpenKey32: %v", err)
	}

	if !bytes.Equal(opened, dek) {
		t.Fatalf("recovered DEK mismatch")
	}

	// Negative security tests — assert plaintext == nil on EVERY failure!
	negCases := []struct {
		name    string
		priv    PrivateKey
		frame   func() []byte
		purpose string
		ctx     []byte
		wantErr error
	}{
		{
			name: "wrong_version_0x02",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				f[0] = 0x02

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrUnsupportedVersion,
		},
		{
			name: "downgrade_kem_classical_x25519_0x0020",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				binary.BigEndian.PutUint16(f[1:3], 0x0020)

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrUnsupportedSuite,
		},
		{
			name: "downgrade_kem_mlkem768_only_0x0041",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				binary.BigEndian.PutUint16(f[1:3], 0x0041)

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrUnsupportedSuite,
		},
		{
			name: "wrong_kdf_0x0001",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				binary.BigEndian.PutUint16(f[3:5], 0x0001)

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrUnsupportedSuite,
		},
		{
			name: "wrong_aead_0x0001",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				binary.BigEndian.PutUint16(f[5:7], 0x0001)

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrUnsupportedSuite,
		},
		{
			name: "wrong_kid_bitflip",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				f[7] ^= 0x01

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrRecipientMismatch,
		},
		{
			name: "wrong_recipient_private_key",
			priv: privB,
			frame: func() []byte {
				return bytes.Clone(frame)
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrRecipientMismatch,
		},
		{
			name: "forged_kid_to_match_wrong_recipient",
			priv: privB,
			frame: func() []byte {
				f := bytes.Clone(frame)
				kidB := privB.KeyID()
				copy(f[7:HeaderSize], kidB[:])

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrDecryptFailed,
		},
		{
			name: "wrong_purpose_owner_as_guest",
			priv: privA,
			frame: func() []byte {
				return bytes.Clone(frame)
			},
			purpose: PurposeGuestUse,
			ctx:     ctx,
			wantErr: ErrDecryptFailed,
		},
		{
			name: "wrong_context_bitflip",
			priv: privA,
			frame: func() []byte {
				return bytes.Clone(frame)
			},
			purpose: PurposeOwnerDEK,
			ctx:     []byte("canonical-context-binding-v2"),
			wantErr: ErrDecryptFailed,
		},
		{
			name: "tampered_enc_mlkem_part",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				f[HeaderSize+10] ^= 0x80

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrDecryptFailed,
		},
		{
			name: "tampered_enc_x25519_part",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				f[HeaderSize+EncSize-1] ^= 0x01

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrDecryptFailed,
		},
		{
			name: "tampered_ciphertext_body",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				f[HeaderSize+EncSize] ^= 0x01

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrDecryptFailed,
		},
		{
			name: "tampered_gcm_tag",
			priv: privA,
			frame: func() []byte {
				f := bytes.Clone(frame)
				f[len(f)-1] ^= 0x01

				return f
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrDecryptFailed,
		},
		{
			name: "truncated_short_header",
			priv: privA,
			frame: func() []byte {
				return bytes.Clone(frame[:HeaderSize-1])
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrInvalidFrameLength,
		},
		{
			name: "truncated_one_byte",
			priv: privA,
			frame: func() []byte {
				return bytes.Clone(frame[:len(frame)-1])
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrInvalidFrameLength,
		},
		{
			name: "trailing_byte",
			priv: privA,
			frame: func() []byte {
				return append(bytes.Clone(frame), 0x00)
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrInvalidFrameLength,
		},
		{
			name: "zero_private_key",
			priv: PrivateKey{},
			frame: func() []byte {
				return bytes.Clone(frame)
			},
			purpose: PurposeOwnerDEK,
			ctx:     ctx,
			wantErr: ErrInvalidKey,
		},
		{
			name: "empty_context",
			priv: privA,
			frame: func() []byte {
				return bytes.Clone(frame)
			},
			purpose: PurposeOwnerDEK,
			ctx:     nil,
			wantErr: ErrInvalidEncoding,
		},
		{
			name: "invalid_purpose",
			priv: privA,
			frame: func() []byte {
				return bytes.Clone(frame)
			},
			purpose: "UPPER",
			ctx:     ctx,
			wantErr: ErrInvalidEncoding,
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			pt, openErr := OpenKey32(tc.priv, tc.frame(), tc.purpose, tc.ctx)
			if openErr == nil || !errors.Is(openErr, tc.wantErr) {
				t.Fatalf("OpenKey32(%s) err = %v, want %v", tc.name, openErr, tc.wantErr)
			}

			if pt != nil {
				t.Fatalf("OpenKey32(%s) returned non-nil plaintext on failure", tc.name)
			}
		})
	}

	// SealKey32 invalid inputs.
	if _, err = SealKey32(PublicKey{}, dek, PurposeOwnerDEK, ctx); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero pub err = %v, want ErrInvalidKey", err)
	}

	if _, err = SealKey32(pubA, dek[:31], PurposeOwnerDEK, ctx); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short dek err = %v, want ErrInvalidKey", err)
	}

	if _, err = SealKey32(pubA, dek, PurposeOwnerDEK, nil); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("empty context err = %v, want ErrInvalidEncoding", err)
	}
}

func TestGuestUseRoundTripAndBinding(t *testing.T) {
	_, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x21}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(owner): %v", err)
	}

	guestPriv, guestPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x22}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(guest): %v", err)
	}

	otherPriv, otherPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x23}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(other): %v", err)
	}

	binding := sampleGrantBinding(t, ownerPub, ModeClient)
	tr := sampleTranscript(t, binding, []byte("sealed-blob-placeholder"), guestPub)

	rawT, err := tr.MarshalBinary()
	if err != nil {
		t.Fatalf("transcript MarshalBinary: %v", err)
	}

	dek := bytes.Repeat([]byte{0x77}, DEKSize)

	// Mismatched guestPub vs transcript rejected on SealGuestUse.
	if _, err = SealGuestUse(otherPub, dek, rawT); !errors.Is(err, ErrRecipientMismatch) {
		t.Fatalf("SealGuestUse wrong pub err = %v, want ErrRecipientMismatch", err)
	}

	frame, err := SealGuestUse(guestPub, dek, rawT)
	if err != nil {
		t.Fatalf("SealGuestUse: %v", err)
	}

	gotDEK, err := OpenGuestUse(guestPriv, frame, rawT)
	if err != nil {
		t.Fatalf("OpenGuestUse: %v", err)
	}

	if !bytes.Equal(gotDEK, dek) {
		t.Fatalf("OpenGuestUse DEK mismatch")
	}

	// Wrong guest private key rejected before HPKE open.
	if pt, openErr := OpenGuestUse(otherPriv, frame, rawT); !errors.Is(openErr, ErrRecipientMismatch) || pt != nil {
		t.Fatalf("OpenGuestUse wrong priv: pt=%v err=%v, want nil + ErrRecipientMismatch", pt, openErr)
	}

	// Modified transcript (changed challenge) rejected with nil plaintext.
	tr2 := tr
	tr2.Challenge = bytes.Repeat([]byte{0x45}, ChallengeSize)
	rawT2, _ := tr2.MarshalBinary()

	if pt, openErr := OpenGuestUse(guestPriv, frame, rawT2); !errors.Is(openErr, ErrDecryptFailed) || pt != nil {
		t.Fatalf("OpenGuestUse altered transcript: pt=%v err=%v, want nil + ErrDecryptFailed", pt, openErr)
	}

	// Guest frame cannot be opened with purpose "owner-dek".
	if pt, openErr := OpenKey32(guestPriv, frame, PurposeOwnerDEK, rawT); !errors.Is(openErr, ErrDecryptFailed) || pt != nil {
		t.Fatalf("guest frame as owner-dek: pt=%v err=%v, want nil + ErrDecryptFailed", pt, openErr)
	}
}
