package grantseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func sampleGrantBinding(t *testing.T, ownerPub PublicKey, mode string) GrantBinding {
	t.Helper()

	grantID := bytes.Repeat([]byte{0x11}, IDSize)
	var vaultID []byte
	var epoch uint64

	if mode == ModeVault {
		vaultID = bytes.Repeat([]byte{0x22}, IDSize)
		epoch = 1
	}

	return GrantBinding{
		Environment:        "prod",
		ResourceURL:        "https://workit.automagik.si/mcp",
		Issuer:             "https://id.automagik.si/api/auth",
		Subject:            "usr_TestSubject01",
		Mode:               mode,
		VaultID:            vaultID,
		Epoch:              epoch,
		GrantID:            grantID,
		Generation:         1,
		Provider:           "google",
		Account:            "alice@example.test",
		RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		ConfirmedScopes:    nil,
		OwnerPublicKeyHash: ownerPub.Digest(),
		IssuedAt:           1797331200,
		ExpiresAt:          1805107200,
	}
}

func sampleOperationProposal(t *testing.T) OperationProposal {
	t.Helper()

	return OperationProposal{
		Action:              "execute",
		ClientID:            "wk-cli",
		SID:                 "",
		AllowedOps:          []string{"gmail.messages.get", "gmail.messages.list"},
		ResourceConstraints: map[string]string{"account": "alice@example.test", "label": "INBOX"},
		MaxCalls:            5,
		Deadline:            1797331260,
		RequestHash:         sha256.Sum256([]byte(`{"method":"tools/call"}`)),
	}
}

func sampleTranscript(t *testing.T, binding GrantBinding, blob []byte, guestPub PublicKey) GuestOfferTranscript {
	t.Helper()

	return GuestOfferTranscript{
		Binding:        binding,
		BlobDigest:     sha256.Sum256(blob),
		Proposal:       sampleOperationProposal(t),
		BootID:         bytes.Repeat([]byte{0x33}, IDSize),
		Challenge:      bytes.Repeat([]byte{0x44}, ChallengeSize),
		GuestPublicKey: guestPub,
		OfferExpiry:    1797331260,
	}
}

func TestEncodeDecodeFieldsCanonical(t *testing.T) {
	enc1, err := EncodeFields([]byte("ab"), []byte("c"))
	if err != nil {
		t.Fatalf("EncodeFields 1: %v", err)
	}

	enc2, err := EncodeFields([]byte("a"), []byte("bc"))
	if err != nil {
		t.Fatalf("EncodeFields 2: %v", err)
	}

	if bytes.Equal(enc1, enc2) {
		t.Fatalf("length-prefixed framing failed domain boundary separation")
	}

	decoded, err := DecodeExactFields(enc1, 2)
	if err != nil {
		t.Fatalf("DecodeExactFields: %v", err)
	}

	if string(decoded[0]) != "ab" || string(decoded[1]) != "c" {
		t.Fatalf("unexpected decoded fields: %q, %q", decoded[0], decoded[1])
	}

	// Empty fields encode as 4-byte zero lengths.
	emptyEnc, err := EncodeFields(nil, []byte{})
	if err != nil {
		t.Fatalf("EncodeFields empty: %v", err)
	}

	if len(emptyEnc) != 8 {
		t.Fatalf("empty 2-field length = %d, want 8", len(emptyEnc))
	}

	// Negative count rejected.
	if _, err = DecodeExactFields(enc1, -1); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("negative count err = %v, want ErrInvalidEncoding", err)
	}

	// Truncated length prefix.
	if _, err = DecodeExactFields(enc1[:2], 1); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("truncated prefix err = %v, want ErrTruncatedData", err)
	}

	// Truncated field body.
	if _, err = DecodeExactFields(enc1[:len(enc1)-1], 2); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("truncated body err = %v, want ErrTruncatedData", err)
	}

	// Claimed huge length (0xffffffff) must fail immediately without OOM.
	huge := make([]byte, 8)
	binary.BigEndian.PutUint32(huge[:4], 0xffffffff)

	if _, err = DecodeExactFields(huge, 1); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("huge claimed length err = %v, want ErrTruncatedData", err)
	}

	// Trailing byte rejected.
	trailing := append(bytes.Clone(enc1), 0x00)
	if _, err = DecodeExactFields(trailing, 2); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing byte err = %v, want ErrTrailingData", err)
	}

	// Wrong count rejected.
	if _, err = DecodeExactFields(enc1, 1); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("short count err = %v, want ErrTrailingData", err)
	}

	if _, err = DecodeExactFields(enc1, 3); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("extra count err = %v, want ErrTruncatedData", err)
	}
}

func TestGrantBindingValidationAndParsing(t *testing.T) {
	_, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x05}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	// Valid client mode with missing confirmedScopes -> zero write authority.
	clientBinding := sampleGrantBinding(t, ownerPub, ModeClient)
	if clientBinding.HasConfirmedScope("https://www.googleapis.com/auth/gmail.send") {
		t.Fatalf("empty confirmed scopes must confer zero write authority")
	}

	rawClient, err := clientBinding.MarshalBinary()
	if err != nil {
		t.Fatalf("client MarshalBinary: %v", err)
	}

	parsedClient, err := ParseGrantBinding(rawClient)
	if err != nil {
		t.Fatalf("ParseGrantBinding(client): %v", err)
	}

	if len(parsedClient.ConfirmedScopes) != 0 || parsedClient.HasConfirmedScope("https://www.googleapis.com/auth/gmail.readonly") {
		t.Fatalf("expected empty confirmed scopes after round-trip, got %v", parsedClient.ConfirmedScopes)
	}

	// Valid vault mode with confirmed scopes.
	vaultBinding := sampleGrantBinding(t, ownerPub, ModeVault)
	vaultBinding.ConfirmedScopes = []string{"https://www.googleapis.com/auth/gmail.readonly"}

	rawVault, err := vaultBinding.MarshalBinary()
	if err != nil {
		t.Fatalf("vault MarshalBinary: %v", err)
	}

	parsedVault, err := ParseGrantBinding(rawVault)
	if err != nil {
		t.Fatalf("ParseGrantBinding(vault): %v", err)
	}

	if !parsedVault.HasConfirmedScope("https://www.googleapis.com/auth/gmail.readonly") {
		t.Fatalf("expected confirmed scope to be present")
	}

	if parsedVault.HasConfirmedScope("https://www.googleapis.com/auth/gmail.send") {
		t.Fatalf("unexpected unconfirmed write scope")
	}

	// Negative semantic cases.
	cases := []struct {
		name   string
		mutate func(*GrantBinding)
	}{
		{"empty_env", func(b *GrantBinding) { b.Environment = "" }},
		{"uppercase_env", func(b *GrantBinding) { b.Environment = "Prod" }},
		{"non_ascii_env", func(b *GrantBinding) { b.Environment = "pröd" }},
		{"space_in_resource", func(b *GrantBinding) { b.ResourceURL = "https://workit.automagik.si /mcp" }},
		{"invalid_utf8_issuer", func(b *GrantBinding) { b.Issuer = string([]byte{0xff, 0xfe}) }},
		{"untrimmed_issuer", func(b *GrantBinding) { b.Issuer = " https://id.automagik.si/api/auth" }},
		{"control_char_subject", func(b *GrantBinding) { b.Subject = "usr\x00evil" }},
		{"untrimmed_subject", func(b *GrantBinding) { b.Subject = "usr_1 " }},
		{"invalid_mode", func(b *GrantBinding) { b.Mode = "shared" }},
		{"client_with_vault_id", func(b *GrantBinding) { b.VaultID = bytes.Repeat([]byte{0x01}, IDSize) }},
		{"client_with_nonzero_epoch", func(b *GrantBinding) { b.Epoch = 1 }},
		{"vault_with_empty_vault_id", func(b *GrantBinding) { b.Mode = ModeVault; b.VaultID = nil; b.Epoch = 1 }},
		{"vault_with_short_vault_id", func(b *GrantBinding) { b.Mode = ModeVault; b.VaultID = []byte{1, 2, 3}; b.Epoch = 1 }},
		{"vault_with_zero_epoch", func(b *GrantBinding) { b.Mode = ModeVault; b.VaultID = bytes.Repeat([]byte{0x01}, IDSize); b.Epoch = 0 }},
		{"short_grant_id", func(b *GrantBinding) { b.GrantID = bytes.Repeat([]byte{0x01}, IDSize-1) }},
		{"long_grant_id", func(b *GrantBinding) { b.GrantID = bytes.Repeat([]byte{0x01}, IDSize+1) }},
		{"zero_generation", func(b *GrantBinding) { b.Generation = 0 }},
		{"uppercase_provider", func(b *GrantBinding) { b.Provider = "Google" }},
		{"uppercase_account", func(b *GrantBinding) { b.Account = "Alice@Example.test" }},
		{"untrimmed_account", func(b *GrantBinding) { b.Account = " alice@example.test " }},
		{"empty_requested_scopes", func(b *GrantBinding) { b.RequestedScopes = nil }},
		{"unsorted_requested_scopes", func(b *GrantBinding) { b.RequestedScopes = []string{"scope.b", "scope.a"} }},
		{"duplicate_requested_scopes", func(b *GrantBinding) { b.RequestedScopes = []string{"scope.a", "scope.a"} }},
		{"unsorted_confirmed_scopes", func(b *GrantBinding) { b.ConfirmedScopes = []string{"scope.b", "scope.a"} }},
		{"duplicate_confirmed_scopes", func(b *GrantBinding) { b.ConfirmedScopes = []string{"scope.a", "scope.a"} }},
		{"zero_owner_pk_hash", func(b *GrantBinding) { b.OwnerPublicKeyHash = [DigestSize]byte{} }},
		{"zero_issued_at", func(b *GrantBinding) { b.IssuedAt = 0 }},
		{"equal_expiry", func(b *GrantBinding) { b.ExpiresAt = b.IssuedAt }},
		{"past_expiry", func(b *GrantBinding) { b.ExpiresAt = b.IssuedAt - 1 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := sampleGrantBinding(t, ownerPub, ModeClient)
			tc.mutate(&b)

			if vErr := b.Validate(); !errors.Is(vErr, ErrInvalidBinding) {
				t.Fatalf("Validate(%s) = %v, want ErrInvalidBinding", tc.name, vErr)
			}

			if _, mErr := b.MarshalBinary(); !errors.Is(mErr, ErrInvalidBinding) {
				t.Fatalf("MarshalBinary(%s) = %v, want ErrInvalidBinding", tc.name, mErr)
			}
		})
	}
}

func TestParseGrantBindingWireTampering(t *testing.T) {
	_, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x06}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	b := sampleGrantBinding(t, ownerPub, ModeClient)

	raw, err := b.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	// Empty input.
	if _, err = ParseGrantBinding(nil); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("empty ParseGrantBinding err = %v", err)
	}

	// Oversized input (> 32 KiB) rejected before decode.
	if _, err = ParseGrantBinding(make([]byte, MaxGrantPlaintextBytes+1)); !errors.Is(err, ErrPlaintextTooLarge) {
		t.Fatalf("oversized ParseGrantBinding err = %v, want ErrPlaintextTooLarge", err)
	}

	// Truncated and trailing bytes.
	if _, err = ParseGrantBinding(raw[:len(raw)-1]); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("truncated ParseGrantBinding err = %v, want ErrTruncatedData", err)
	}

	if _, err = ParseGrantBinding(append(bytes.Clone(raw), 0xff)); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing ParseGrantBinding err = %v, want ErrTrailingData", err)
	}

	// Wire-level unsorted scopes, duplicate scopes, invalid uint64 length, wrong hash length, invalid UTF-8.
	fields, err := DecodeExactFields(raw, grantBindingFieldCount)
	if err != nil {
		t.Fatalf("DecodeExactFields: %v", err)
	}

	// Unsorted requested scopes on wire.
	badFields := cloneFields(fields)
	badFields[11], _ = EncodeFields([]byte("z.scope"), []byte("a.scope"))
	badRaw, _ := EncodeFields(badFields...)

	if _, err = ParseGrantBinding(badRaw); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("wire unsorted scopes err = %v, want ErrInvalidBinding", err)
	}

	// Duplicate confirmed scopes on wire.
	badFields = cloneFields(fields)
	badFields[12], _ = EncodeFields([]byte("a.scope"), []byte("a.scope"))
	badRaw, _ = EncodeFields(badFields...)

	if _, err = ParseGrantBinding(badRaw); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("wire duplicate confirmed scopes err = %v, want ErrInvalidBinding", err)
	}

	// Wrong uint64 width (4 bytes instead of 8).
	badFields = cloneFields(fields)
	badFields[8] = []byte{0, 0, 0, 1}
	badRaw, _ = EncodeFields(badFields...)

	if _, err = ParseGrantBinding(badRaw); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("wire 4-byte uint64 err = %v, want ErrInvalidBinding", err)
	}

	// Wrong OwnerPublicKeyHash length (31 bytes).
	badFields = cloneFields(fields)
	badFields[13] = badFields[13][:31]
	badRaw, _ = EncodeFields(badFields...)

	if _, err = ParseGrantBinding(badRaw); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("wire 31-byte owner pk hash err = %v, want ErrInvalidBinding", err)
	}

	// Invalid UTF-8 in wire issuer.
	badFields = cloneFields(fields)
	badFields[2] = []byte{0xff, 0xfe}
	badRaw, _ = EncodeFields(badFields...)

	if _, err = ParseGrantBinding(badRaw); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("wire invalid UTF-8 issuer err = %v, want ErrInvalidUTF8", err)
	}
}

func TestOperationProposalAndTranscriptValidation(t *testing.T) {
	_, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x07}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(owner): %v", err)
	}

	_, guestPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x08}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(guest): %v", err)
	}

	// Proposal with empty SID (direct interactive) and empty constraints.
	prop := sampleOperationProposal(t)
	prop.SID = ""
	prop.ResourceConstraints = nil

	rawProp, err := prop.MarshalBinary()
	if err != nil {
		t.Fatalf("proposal MarshalBinary: %v", err)
	}

	parsedProp, err := ParseOperationProposal(rawProp)
	if err != nil {
		t.Fatalf("ParseOperationProposal: %v", err)
	}

	if parsedProp.SID != "" || len(parsedProp.ResourceConstraints) != 0 {
		t.Fatalf("unexpected parsed proposal: %+v", parsedProp)
	}

	// Wire unsorted constraint keys rejected.
	pairB, _ := EncodeFields([]byte("z_key"), []byte("val1"))
	pairA, _ := EncodeFields([]byte("a_key"), []byte("val2"))
	unsortedConstraints, _ := EncodeFields(pairB, pairA)

	propFields, err := DecodeExactFields(rawProp, operationProposalFieldCount)
	if err != nil {
		t.Fatalf("DecodeExactFields(prop): %v", err)
	}

	badPropFields := cloneFields(propFields)
	badPropFields[4] = unsortedConstraints
	badRawProp, _ := EncodeFields(badPropFields...)

	if _, err = ParseOperationProposal(badRawProp); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("wire unsorted constraint keys err = %v, want ErrInvalidProposal", err)
	}

	// Wire duplicate constraint keys rejected.
	dupConstraints, _ := EncodeFields(pairA, pairA)
	badPropFields = cloneFields(propFields)
	badPropFields[4] = dupConstraints
	badRawProp, _ = EncodeFields(badPropFields...)

	if _, err = ParseOperationProposal(badRawProp); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("wire duplicate constraint keys err = %v, want ErrInvalidProposal", err)
	}

	// Invalid proposal fields.
	propCases := []struct {
		name   string
		mutate func(*OperationProposal)
	}{
		{"empty_action", func(q *OperationProposal) { q.Action = "" }},
		{"empty_client_id", func(q *OperationProposal) { q.ClientID = "" }},
		{"empty_allowed_ops", func(q *OperationProposal) { q.AllowedOps = nil }},
		{"unsorted_allowed_ops", func(q *OperationProposal) { q.AllowedOps = []string{"b", "a"} }},
		{"duplicate_allowed_ops", func(q *OperationProposal) { q.AllowedOps = []string{"a", "a"} }},
		{"bad_constraint_key", func(q *OperationProposal) { q.ResourceConstraints = map[string]string{"bad key": "v"} }},
		{"empty_constraint_val", func(q *OperationProposal) { q.ResourceConstraints = map[string]string{"k": ""} }},
		{"zero_max_calls", func(q *OperationProposal) { q.MaxCalls = 0 }},
		{"zero_deadline", func(q *OperationProposal) { q.Deadline = 0 }},
		{"zero_request_hash", func(q *OperationProposal) { q.RequestHash = [DigestSize]byte{} }},
	}

	for _, tc := range propCases {
		t.Run("proposal_"+tc.name, func(t *testing.T) {
			q := sampleOperationProposal(t)
			tc.mutate(&q)

			if _, mErr := q.MarshalBinary(); !errors.Is(mErr, ErrInvalidProposal) {
				t.Fatalf("MarshalBinary(%s) = %v, want ErrInvalidProposal", tc.name, mErr)
			}
		})
	}

	// Transcript validation & wire tampering.
	binding := sampleGrantBinding(t, ownerPub, ModeClient)
	tr := sampleTranscript(t, binding, []byte("dummy-blob-bytes"), guestPub)

	rawTr, err := tr.MarshalBinary()
	if err != nil {
		t.Fatalf("transcript MarshalBinary: %v", err)
	}

	if _, err = ParseGuestOfferTranscript(rawTr); err != nil {
		t.Fatalf("ParseGuestOfferTranscript: %v", err)
	}

	if _, err = ParseGuestOfferTranscript(append(bytes.Clone(rawTr), 0x01)); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing transcript err = %v, want ErrTrailingData", err)
	}

	if _, err = ParseGuestOfferTranscript(rawTr[:len(rawTr)-1]); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("truncated transcript err = %v, want ErrTruncatedData", err)
	}

	if _, err = ParseGuestOfferTranscript(make([]byte, MaxSealedGrantBlobBytes+1)); !errors.Is(err, ErrInvalidTranscript) {
		t.Fatalf("oversized transcript err = %v, want ErrInvalidTranscript", err)
	}

	trCases := []struct {
		name   string
		mutate func(*GuestOfferTranscript)
	}{
		{"zero_blob_digest", func(x *GuestOfferTranscript) { x.BlobDigest = [DigestSize]byte{} }},
		{"short_boot_id", func(x *GuestOfferTranscript) { x.BootID = []byte{1, 2, 3} }},
		{"short_challenge", func(x *GuestOfferTranscript) { x.Challenge = []byte{1, 2, 3} }},
		{"zero_guest_pub", func(x *GuestOfferTranscript) { x.GuestPublicKey = PublicKey{} }},
		{"zero_offer_expiry", func(x *GuestOfferTranscript) { x.OfferExpiry = 0 }},
	}

	for _, tc := range trCases {
		t.Run("transcript_"+tc.name, func(t *testing.T) {
			x := sampleTranscript(t, binding, []byte("dummy-blob-bytes"), guestPub)
			tc.mutate(&x)

			if _, mErr := x.MarshalBinary(); !errors.Is(mErr, ErrInvalidTranscript) {
				t.Fatalf("MarshalBinary(%s) = %v, want ErrInvalidTranscript", tc.name, mErr)
			}
		})
	}

	// Oversized binding rejected on MarshalBinary.
	hugeBinding := sampleGrantBinding(t, ownerPub, ModeClient)
	hugeBinding.RequestedScopes = []string{strings.Repeat("a", MaxGrantPlaintextBytes)}

	if _, err = hugeBinding.MarshalBinary(); !errors.Is(err, ErrPlaintextTooLarge) {
		t.Fatalf("oversized binding MarshalBinary err = %v, want ErrPlaintextTooLarge", err)
	}
}

func cloneFields(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i, f := range in {
		out[i] = bytes.Clone(f)
	}

	return out
}
