package grantseal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestSealAndOpenGrantRoundTrip(t *testing.T) {
	ownerPriv, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x61}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	binding := sampleGrantBinding(t, ownerPub, ModeClient)
	payload := []byte("sample-provider-credential-v1")

	blob1, dek1, err := SealGrant(ownerPub, binding, payload)
	if err != nil {
		t.Fatalf("SealGrant 1: %v", err)
	}

	blob2, dek2, err := SealGrant(ownerPub, binding, payload)
	if err != nil {
		t.Fatalf("SealGrant 2: %v", err)
	}

	// Fresh random DEK, nonce, and HPKE encapsulation on every seal.
	if bytes.Equal(dek1, dek2) || bytes.Equal(blob1, blob2) {
		t.Fatalf("expected fresh randomness per SealGrant invocation")
	}

	inspected, digest, err := InspectGrant(blob1)
	if err != nil {
		t.Fatalf("InspectGrant: %v", err)
	}

	if digest != sha256.Sum256(blob1) {
		t.Fatalf("InspectGrant digest mismatch")
	}

	if inspected.Account != binding.Account || inspected.Mode != binding.Mode {
		t.Fatalf("InspectGrant binding mismatch: %+v", inspected)
	}

	openedDEK, _, err := OpenGrantDEK(ownerPriv, blob1)
	if err != nil {
		t.Fatalf("OpenGrantDEK: %v", err)
	}

	if !bytes.Equal(openedDEK, dek1) {
		t.Fatalf("OpenGrantDEK mismatch")
	}

	openedPayload, _, err := OpenGrantWithDEK(openedDEK, blob1)
	if err != nil {
		t.Fatalf("OpenGrantWithDEK: %v", err)
	}

	if !bytes.Equal(openedPayload, payload) {
		t.Fatalf("OpenGrantWithDEK payload mismatch")
	}

	directPayload, directBinding, err := OpenGrant(ownerPriv, blob1)
	if err != nil {
		t.Fatalf("OpenGrant: %v", err)
	}

	if !bytes.Equal(directPayload, payload) || directBinding.Generation != binding.Generation {
		t.Fatalf("OpenGrant mismatch")
	}
}

func TestGrantPlaintextAndBlobCaps(t *testing.T) {
	ownerPriv, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x62}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	binding := sampleGrantBinding(t, ownerPub, ModeClient)

	if providerPlaintextFixedOverhead != 30 || sealedBlobFixedOverhead != 1251 {
		t.Fatalf("unexpected v1 overhead constants: P=%d blob=%d, want 30 and 1251",
			providerPlaintextFixedOverhead, sealedBlobFixedOverhead)
	}

	rawB, err := binding.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	gotBSize, err := encodedGrantBindingSize(binding)
	if err != nil {
		t.Fatalf("encodedGrantBindingSize: %v", err)
	}

	if gotBSize != len(rawB) {
		t.Fatalf("encodedGrantBindingSize = %d, want %d", gotBSize, len(rawB))
	}

	// Compute exact overhead of P = F("workit/provider/v1", B, refreshToken).
	overhead := providerPlaintextFixedOverhead + len(rawB)
	maxPayloadLen := MaxGrantPlaintextBytes - overhead

	// Exact 32 KiB plaintext boundary MUST succeed.
	exactPayload := bytes.Repeat([]byte("a"), maxPayloadLen)

	blob, dek, err := SealGrant(ownerPub, binding, exactPayload)
	if err != nil {
		t.Fatalf("exact 32 KiB plaintext failed: %v", err)
	}

	clear(dek)

	wantBlobLen := sealedBlobFixedOverhead + len(rawB) + MaxGrantPlaintextBytes
	if len(blob) != wantBlobLen {
		t.Fatalf("exact 32 KiB blob len = %d, want %d", len(blob), wantBlobLen)
	}

	got, _, err := OpenGrant(ownerPriv, blob)
	if err != nil {
		t.Fatalf("OpenGrant on exact 32 KiB plaintext failed: %v", err)
	}

	if !bytes.Equal(got, exactPayload) {
		t.Fatalf("exact 32 KiB payload mismatch")
	}

	// 32 KiB + 1 byte plaintext MUST fail with ErrPlaintextTooLarge and nil DEK.
	overPayload := bytes.Repeat([]byte("a"), maxPayloadLen+1)
	if badBlob, badDEK, capErr := SealGrant(ownerPub, binding, overPayload); !errors.Is(capErr, ErrPlaintextTooLarge) || badBlob != nil || badDEK != nil {
		t.Fatalf("32KiB+1 plaintext: blob=%v dek=%v err=%v, want nil/nil/ErrPlaintextTooLarge", badBlob, badDEK, capErr)
	}

	// Exact 48 KiB blob boundary with a large valid GrantBinding where len(P) <= 32 KiB
	// yet 1251 + len(B) + len(P) reaches 49152 and 49153.
	largeBinding := sampleGrantBinding(t, ownerPub, ModeVault)
	largeBinding.RequestedScopes = makeSortedTestScopes(200, 96)

	largeRawB, err := largeBinding.MarshalBinary()
	if err != nil {
		t.Fatalf("largeBinding.MarshalBinary: %v", err)
	}

	largeBSize, err := encodedGrantBindingSize(largeBinding)
	if err != nil {
		t.Fatalf("encodedGrantBindingSize(largeBinding): %v", err)
	}

	if largeBSize != len(largeRawB) {
		t.Fatalf("encodedGrantBindingSize(largeBinding) = %d, want %d", largeBSize, len(largeRawB))
	}

	targetPLen := MaxSealedGrantBlobBytes - sealedBlobFixedOverhead - len(largeRawB)
	if targetPLen+1 > MaxGrantPlaintextBytes {
		t.Fatalf("test setup invalid: targetPLen+1 (%d) exceeds MaxGrantPlaintextBytes (%d)", targetPLen+1, MaxGrantPlaintextBytes)
	}

	maxBlobPayloadLen := targetPLen - providerPlaintextFixedOverhead - len(largeRawB)
	if maxBlobPayloadLen <= 0 {
		t.Fatalf("test setup invalid: maxBlobPayloadLen = %d", maxBlobPayloadLen)
	}

	exactBlobPayload := bytes.Repeat([]byte("b"), maxBlobPayloadLen)

	exactBlob, exactBlobDEK, err := SealGrant(ownerPub, largeBinding, exactBlobPayload)
	if err != nil {
		t.Fatalf("exact 48 KiB blob failed: %v", err)
	}

	clear(exactBlobDEK)

	if len(exactBlob) != MaxSealedGrantBlobBytes {
		t.Fatalf("exact 48 KiB blob len = %d, want %d", len(exactBlob), MaxSealedGrantBlobBytes)
	}

	openedExactBlob, _, err := OpenGrant(ownerPriv, exactBlob)
	if err != nil {
		t.Fatalf("OpenGrant on exact 48 KiB blob failed: %v", err)
	}

	if !bytes.Equal(openedExactBlob, exactBlobPayload) {
		t.Fatalf("exact 48 KiB blob payload mismatch")
	}

	// 48 KiB + 1 byte blob (with len(P) == targetPLen+1 <= 32768!) MUST fail with ErrBlobTooLarge.
	overBlobPayload := bytes.Repeat([]byte("b"), maxBlobPayloadLen+1)
	if badBlob, badDEK, capErr := SealGrant(ownerPub, largeBinding, overBlobPayload); !errors.Is(capErr, ErrBlobTooLarge) || badBlob != nil || badDEK != nil {
		t.Fatalf("48KiB+1 blob: blob=%v dek=%v err=%v, want nil/nil/ErrBlobTooLarge", badBlob, badDEK, capErr)
	}

	// Blob > 48 KiB rejected before parsing on every read entry point.
	hugeBlob := make([]byte, MaxSealedGrantBlobBytes+1)
	if _, _, err = InspectGrant(hugeBlob); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("InspectGrant(>48KiB) err = %v, want ErrBlobTooLarge", err)
	}

	if badDEK, _, capErr := OpenGrantDEK(ownerPriv, hugeBlob); !errors.Is(capErr, ErrBlobTooLarge) || badDEK != nil {
		t.Fatalf("OpenGrantDEK(>48KiB): dek=%v err=%v", badDEK, capErr)
	}

	if badPT, _, capErr := OpenGrantWithDEK(bytes.Repeat([]byte{0x11}, DEKSize), hugeBlob); !errors.Is(capErr, ErrBlobTooLarge) || badPT != nil {
		t.Fatalf("OpenGrantWithDEK(>48KiB): pt=%v err=%v", badPT, capErr)
	}

	if badPT, _, capErr := OpenGrant(ownerPriv, hugeBlob); !errors.Is(capErr, ErrBlobTooLarge) || badPT != nil {
		t.Fatalf("OpenGrant(>48KiB): pt=%v err=%v", badPT, capErr)
	}
}

func TestGrantNegativeSecurityCases(t *testing.T) {
	ownerPriv, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x63}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(owner): %v", err)
	}

	otherPriv, otherPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x64}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair(other): %v", err)
	}

	binding := sampleGrantBinding(t, ownerPub, ModeClient)
	payload := []byte("sample-provider-credential-v2")

	// SealGrant rejects mismatched ownerPub vs binding.OwnerPublicKeyHash.
	if b, d, sealErr := SealGrant(otherPub, binding, payload); !errors.Is(sealErr, ErrRecipientMismatch) || b != nil || d != nil {
		t.Fatalf("SealGrant wrong pub: blob=%v dek=%v err=%v", b, d, sealErr)
	}

	// SealGrant rejects empty / whitespace payload.
	if b, d, sealErr := SealGrant(ownerPub, binding, nil); !errors.Is(sealErr, ErrInvalidEncoding) || b != nil || d != nil {
		t.Fatalf("SealGrant nil payload: blob=%v dek=%v err=%v", b, d, sealErr)
	}

	if b, d, sealErr := SealGrant(ownerPub, binding, []byte("   ")); !errors.Is(sealErr, ErrInvalidEncoding) || b != nil || d != nil {
		t.Fatalf("SealGrant whitespace payload: blob=%v dek=%v err=%v", b, d, sealErr)
	}

	blob, dek, err := SealGrant(ownerPub, binding, payload)
	if err != nil {
		t.Fatalf("SealGrant: %v", err)
	}

	fields, err := DecodeExactFields(blob, sealedBlobFieldCount)
	if err != nil {
		t.Fatalf("DecodeExactFields(blob): %v", err)
	}

	// 1. Wrong recipient private key.
	if pt, _, openErr := OpenGrant(otherPriv, blob); !errors.Is(openErr, ErrRecipientMismatch) || pt != nil {
		t.Fatalf("OpenGrant wrong recipient: pt=%v err=%v", pt, openErr)
	}

	// 2. Full 32-byte owner public key SHA-256 check (same 16-byte kid, altered last 16 bytes!).
	sameKIDBinding := binding
	sameKIDBinding.OwnerPublicKeyHash[KeyIDSize] ^= 0x01
	sameKIDB, _ := sameKIDBinding.MarshalBinary()

	fSameKID := cloneFields(fields)
	fSameKID[1] = sameKIDB
	blobSameKID, _ := EncodeFields(fSameKID...)

	if gotDEK, _, openErr := OpenGrantDEK(ownerPriv, blobSameKID); !errors.Is(openErr, ErrRecipientMismatch) || gotDEK != nil {
		t.Fatalf("same-kid different full hash: dek=%v err=%v, want nil + ErrRecipientMismatch", gotDEK, openErr)
	}

	// 3. Tampered outer B (e.g. bumped generation) must fail BOTH OpenGrantDEK and OpenGrantWithDEK.
	tamperedBinding := binding
	tamperedBinding.Generation = 99
	tamperedB, _ := tamperedBinding.MarshalBinary()

	fTamperedB := cloneFields(fields)
	fTamperedB[1] = tamperedB
	blobTamperedB, _ := EncodeFields(fTamperedB...)

	if gotDEK, _, openErr := OpenGrantDEK(ownerPriv, blobTamperedB); !errors.Is(openErr, ErrDecryptFailed) || gotDEK != nil {
		t.Fatalf("tampered B OpenGrantDEK: dek=%v err=%v, want nil + ErrDecryptFailed", gotDEK, openErr)
	}

	if pt, _, openErr := OpenGrantWithDEK(dek, blobTamperedB); !errors.Is(openErr, ErrDecryptFailed) || pt != nil {
		t.Fatalf("tampered B OpenGrantWithDEK: pt=%v err=%v, want nil + ErrDecryptFailed", pt, openErr)
	}

	// 4. Tampered D must fail BOTH OpenGrantDEK (W binds SHA-256(D)) AND OpenGrantWithDEK.
	fTamperedD := cloneFields(fields)
	fTamperedD[2][len(fTamperedD[2])-1] ^= 0x01
	blobTamperedD, _ := EncodeFields(fTamperedD...)

	if gotDEK, _, openErr := OpenGrantDEK(ownerPriv, blobTamperedD); !errors.Is(openErr, ErrDecryptFailed) || gotDEK != nil {
		t.Fatalf("tampered D OpenGrantDEK: dek=%v err=%v, want nil + ErrDecryptFailed", gotDEK, openErr)
	}

	if pt, _, openErr := OpenGrantWithDEK(dek, blobTamperedD); !errors.Is(openErr, ErrDecryptFailed) || pt != nil {
		t.Fatalf("tampered D OpenGrantWithDEK: pt=%v err=%v, want nil + ErrDecryptFailed", pt, openErr)
	}

	// 5. Tampered W must fail OpenGrantDEK.
	fTamperedW := cloneFields(fields)
	fTamperedW[3][len(fTamperedW[3])-1] ^= 0x01
	blobTamperedW, _ := EncodeFields(fTamperedW...)

	if gotDEK, _, openErr := OpenGrantDEK(ownerPriv, blobTamperedW); !errors.Is(openErr, ErrDecryptFailed) || gotDEK != nil {
		t.Fatalf("tampered W OpenGrantDEK: dek=%v err=%v, want nil + ErrDecryptFailed", gotDEK, openErr)
	}

	// 6. Inner B != outer B substitution attack (valid GCM tag with outerB AAD, mismatched innerB).
	innerDiffBinding := binding
	innerDiffBinding.Account = "mallory@example.test"
	innerDiffB, _ := innerDiffBinding.MarshalBinary()

	evilP, _ := EncodeFields([]byte(domainProviderV1), innerDiffB, payload)
	grantAAD, _ := EncodeFields([]byte(domainGrantV1), fields[1])

	block, _ := aes.NewCipher(dek)
	gcm, _ := cipher.NewGCM(block)
	nonce := bytes.Repeat([]byte{0x99}, GCMNonceSize)
	evilD := append(bytes.Clone(nonce), gcm.Seal(nil, nonce, evilP, grantAAD)...)

	dDigest := sha256.Sum256(evilD)
	wrapCtx, _ := EncodeFields(fields[1], dDigest[:])

	evilW, err := SealKey32(ownerPub, dek, PurposeOwnerDEK, wrapCtx)
	if err != nil {
		t.Fatalf("SealKey32(evil): %v", err)
	}

	evilBlob, _ := EncodeFields([]byte(domainSealedV1), fields[1], evilD, evilW)

	if pt, _, openErr := OpenGrant(ownerPriv, evilBlob); !errors.Is(openErr, ErrBindingMismatch) || pt != nil {
		t.Fatalf("inner B != outer B: pt=%v err=%v, want nil + ErrBindingMismatch", pt, openErr)
	}

	// 7. Wrong inner provider domain tag.
	badDomainP, _ := EncodeFields([]byte("workit/provider/v2"), fields[1], payload)
	badDomainD := append(bytes.Clone(nonce), gcm.Seal(nil, nonce, badDomainP, grantAAD)...)
	badDomainBlob, _ := EncodeFields([]byte(domainSealedV1), fields[1], badDomainD, fields[3])

	if pt, _, openErr := OpenGrantWithDEK(dek, badDomainBlob); !errors.Is(openErr, ErrInvalidDomain) || pt != nil {
		t.Fatalf("wrong inner domain: pt=%v err=%v, want nil + ErrInvalidDomain", pt, openErr)
	}

	// 8. Wrong outer sealed domain tag.
	fBadOuterDomain := cloneFields(fields)
	fBadOuterDomain[0] = []byte("workit/sealed/v2")
	badOuterBlob, _ := EncodeFields(fBadOuterDomain...)

	if _, _, err = InspectGrant(badOuterBlob); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("wrong outer domain err = %v, want ErrInvalidDomain", err)
	}

	// 9. Trailing bytes and truncation on blob.
	if _, _, err = InspectGrant(append(bytes.Clone(blob), 0x00)); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing blob err = %v, want ErrTrailingData", err)
	}

	if _, _, err = InspectGrant(blob[:len(blob)-1]); !errors.Is(err, ErrTruncatedData) {
		t.Fatalf("truncated blob err = %v, want ErrTruncatedData", err)
	}

	// 10. Short DEK passed to OpenGrantWithDEK.
	if pt, _, openErr := OpenGrantWithDEK(dek[:DEKSize-1], blob); !errors.Is(openErr, ErrInvalidKey) || pt != nil {
		t.Fatalf("short DEK OpenGrantWithDEK: pt=%v err=%v", pt, openErr)
	}
}

func makeSortedTestScopes(count, itemLen int) []string {
	scopes := make([]string, count)
	const prefix = "https://www.googleapis.com/auth/workit.scope."

	padLen := max(itemLen-len(prefix)-5, 1)
	pad := strings.Repeat("x", padLen)

	for i := range count {
		scopes[i] = fmt.Sprintf("%s%04d.%s", prefix, i, pad)
	}

	return scopes
}

func TestSealGrantPreflightAllocationOrder(t *testing.T) {
	_, ownerPub, err := DeriveKeyPair(bytes.Repeat([]byte{0x65}, SeedSize))
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	clientBinding := sampleGrantBinding(t, ownerPub, ModeClient)
	vaultBinding := sampleGrantBinding(t, ownerPub, ModeVault)
	vaultBinding.ConfirmedScopes = []string{"https://www.googleapis.com/auth/gmail.readonly"}

	for _, b := range []GrantBinding{clientBinding, vaultBinding} {
		raw, mErr := b.MarshalBinary()
		if mErr != nil {
			t.Fatalf("MarshalBinary(%s): %v", b.Mode, mErr)
		}

		sz, sErr := encodedGrantBindingSize(b)
		if sErr != nil {
			t.Fatalf("encodedGrantBindingSize(%s): %v", b.Mode, sErr)
		}

		if sz != len(raw) {
			t.Fatalf("encodedGrantBindingSize(%s) = %d, want %d", b.Mode, sz, len(raw))
		}
	}

	// Pre-allocate rejected inputs once outside the measured calls.
	hugeToken := bytes.Repeat([]byte("a"), 1<<20)
	smallToken := []byte("sample-provider-credential-preflight")

	hugeScopeBinding := clientBinding
	hugeScopeBinding.RequestedScopes = makeSortedTestScopes(600, 96) // > 50 KiB

	hugeUppercaseAccountBinding := clientBinding
	hugeUppercaseAccountBinding.Account = strings.Repeat("a", 131071) + "A"

	hugeUnsupportedModeBinding := clientBinding
	hugeUnsupportedModeBinding.Mode = strings.Repeat("x", 131072)

	largeBlobBinding := sampleGrantBinding(t, ownerPub, ModeVault)
	largeBlobBinding.RequestedScopes = makeSortedTestScopes(200, 96)

	largeBSize, err := encodedGrantBindingSize(largeBlobBinding)
	if err != nil {
		t.Fatalf("encodedGrantBindingSize(largeBlobBinding): %v", err)
	}

	targetPLen := MaxSealedGrantBlobBytes - sealedBlobFixedOverhead - largeBSize
	overBlobPayload := bytes.Repeat([]byte("b"), targetPLen-providerPlaintextFixedOverhead-largeBSize+1)

	const (
		maxRejectBytes = 8 * 1024
		measureRuns    = 10
	)

	cases := []struct {
		name    string
		wantErr error
		call    func() error
	}{
		{
			name:    "1MiB_refresh_token",
			wantErr: ErrPlaintextTooLarge,
			call: func() error {
				badBlob, badDEK, sealErr := SealGrant(ownerPub, clientBinding, hugeToken)
				if badBlob != nil || badDEK != nil {
					t.Fatalf("expected nil blob and nil DEK on rejection")
				}

				return sealErr
			},
		},
		{
			name:    "over_50KiB_scope_list_seal",
			wantErr: ErrPlaintextTooLarge,
			call: func() error {
				badBlob, badDEK, sealErr := SealGrant(ownerPub, hugeScopeBinding, smallToken)
				if badBlob != nil || badDEK != nil {
					t.Fatalf("expected nil blob and nil DEK on rejection")
				}

				return sealErr
			},
		},
		{
			name:    "over_50KiB_scope_list_marshal",
			wantErr: ErrPlaintextTooLarge,
			call: func() error {
				raw, marshalErr := hugeScopeBinding.MarshalBinary()
				if raw != nil {
					t.Fatalf("expected nil binding bytes on rejection")
				}

				return marshalErr
			},
		},
		{
			name:    "over_48KiB_blob_with_valid_plaintext",
			wantErr: ErrBlobTooLarge,
			call: func() error {
				badBlob, badDEK, sealErr := SealGrant(ownerPub, largeBlobBinding, overBlobPayload)
				if badBlob != nil || badDEK != nil {
					t.Fatalf("expected nil blob and nil DEK on rejection")
				}

				return sealErr
			},
		},
		{
			name:    "128KiB_uppercase_account",
			wantErr: ErrInvalidBinding,
			call: func() error {
				badBlob, badDEK, sealErr := SealGrant(ownerPub, hugeUppercaseAccountBinding, smallToken)
				if badBlob != nil || badDEK != nil {
					t.Fatalf("expected nil blob and nil DEK on rejection")
				}

				return sealErr
			},
		},
		{
			name:    "128KiB_unsupported_mode",
			wantErr: ErrInvalidBinding,
			call: func() error {
				badBlob, badDEK, sealErr := SealGrant(ownerPub, hugeUnsupportedModeBinding, smallToken)
				if badBlob != nil || badDEK != nil {
					t.Fatalf("expected nil blob and nil DEK on rejection")
				}

				return sealErr
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if gotErr := tc.call(); !errors.Is(gotErr, tc.wantErr) {
				t.Fatalf("err = %v, want %v", gotErr, tc.wantErr)
			}

			allocs := testing.AllocsPerRun(measureRuns, func() {
				if gotErr := tc.call(); !errors.Is(gotErr, tc.wantErr) {
					t.Fatalf("err = %v, want %v", gotErr, tc.wantErr)
				}
			})
			if allocs > 32 {
				t.Fatalf("rejection allocated %.1f objects/call, want <= 32", allocs)
			}

			runtime.GC()

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)

			for range measureRuns {
				if gotErr := tc.call(); !errors.Is(gotErr, tc.wantErr) {
					t.Fatalf("err = %v, want %v", gotErr, tc.wantErr)
				}
			}

			runtime.ReadMemStats(&after)

			bytesPerCall := (after.TotalAlloc - before.TotalAlloc) / measureRuns
			if bytesPerCall >= maxRejectBytes {
				t.Fatalf("rejection allocated %d bytes/call, want < %d bytes", bytesPerCall, maxRejectBytes)
			}
		})
	}
}
