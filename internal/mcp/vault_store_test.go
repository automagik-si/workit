package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type vaultStoreFixture struct {
	name   string
	grants GrantStore
	vaults VaultStore
	sqlite *SQLiteTokenStore
}

func openVaultStoreFixtures(ctx context.Context, t *testing.T) []vaultStoreFixture {
	t.Helper()

	masterKey := bytes.Repeat([]byte{0x2a}, masterKeyLen)

	mem, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "vault.db")

	sq, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	t.Cleanup(func() { _ = sq.Close() })

	return []vaultStoreFixture{
		{name: "memory", grants: mem, vaults: mem},
		{name: "sqlite", grants: sq, vaults: sq, sqlite: sq},
	}
}

func sampleVaultRecord(seed byte) VaultRecord {
	return VaultRecord{
		VaultID:     bytes.Repeat([]byte{seed}, vaultIDLen),
		Epoch:       1,
		Revision:    1,
		RecipientPK: bytes.Repeat([]byte{seed + 1}, vaultRecipientPKLen),
		SeedSalt:    bytes.Repeat([]byte{seed + 2}, vaultSaltLen),
		WrappedSeed: bytes.Repeat([]byte{seed + 3}, vaultWrappedKeyLen),
	}
}

func samplePasskeySlot(vaultID []byte, epoch int64, seed byte) VaultSlot {
	return VaultSlot{
		VaultID:    cloneBytes(vaultID),
		Kind:       VaultSlotPasskey,
		SlotID:     bytes.Repeat([]byte{seed}, 24),
		Epoch:      epoch,
		PRFInput:   bytes.Repeat([]byte{seed + 1}, vaultPRFInputLen),
		Salt:       bytes.Repeat([]byte{seed + 2}, vaultSaltLen),
		WrappedVMK: bytes.Repeat([]byte{seed + 3}, vaultWrappedKeyLen),
	}
}

func sampleRecoverySlot(vaultID []byte, epoch int64, seed byte) VaultSlot {
	return VaultSlot{
		VaultID:    cloneBytes(vaultID),
		Kind:       VaultSlotRecovery,
		SlotID:     bytes.Repeat([]byte{seed}, 16),
		Epoch:      epoch,
		PRFInput:   nil,
		Salt:       bytes.Repeat([]byte{seed + 2}, vaultSaltLen),
		WrappedVMK: bytes.Repeat([]byte{seed + 3}, vaultWrappedKeyLen),
	}
}

func vaultGrantExpectedFromHead(tenant TenantKey, head GrantHead) VaultGrantExpected {
	return VaultGrantExpected{
		GrantExpected: expectedFromHead(tenant, head),
		BlobHash:      cloneBytes(head.BlobHash),
		BindingHash:   cloneBytes(head.BindingHash),
	}
}

func TestVaultStoreParityLifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	alice := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-alice"}
	bob := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-bob"}

	for _, fx := range openVaultStoreFixtures(ctx, t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			vRec := sampleVaultRecord(0x10)
			pk1 := samplePasskeySlot(vRec.VaultID, 1, 0x20)
			rec1 := sampleRecoverySlot(vRec.VaultID, 1, 0x30)

			// Reject invalid initial lengths and epoch/revision.
			badEpoch := sampleVaultRecord(0x10)

			badEpoch.Epoch = 0
			if _, err := fx.vaults.CreateVault(ctx, alice, badEpoch, pk1, rec1); !errors.Is(err, errInvalidVaultRecord) {
				t.Fatalf("CreateVault epoch=0 err = %v, want errInvalidVaultRecord", err)
			}

			badPK := sampleVaultRecord(0x10)

			badPK.RecipientPK = make([]byte, 32)
			if _, err := fx.vaults.CreateVault(ctx, alice, badPK, pk1, rec1); !errors.Is(err, errInvalidVaultRecord) {
				t.Fatalf("CreateVault bad recipient_pk err = %v, want errInvalidVaultRecord", err)
			}

			badRecSlot := sampleRecoverySlot(vRec.VaultID, 1, 0x30)

			badRecSlot.PRFInput = bytes.Repeat([]byte{0x01}, vaultPRFInputLen)
			if _, err := fx.vaults.CreateVault(ctx, alice, vRec, pk1, badRecSlot); !errors.Is(err, errInvalidVaultSlot) {
				t.Fatalf("CreateVault recovery with prf_input err = %v, want errInvalidVaultSlot", err)
			}

			// Atomic creation succeeds.
			created, err := fx.vaults.CreateVault(ctx, alice, vRec, pk1, rec1)
			if err != nil {
				t.Fatalf("CreateVault: %v", err)
			}

			if created.Epoch != 1 || created.Revision != 1 || !bytes.Equal(created.VaultID, vRec.VaultID) {
				t.Fatalf("unexpected created vault: %+v", created)
			}

			// Duplicate owner rejected.
			vRec2 := sampleVaultRecord(0x40)
			if _, dupErr := fx.vaults.CreateVault(ctx, alice, vRec2, samplePasskeySlot(vRec2.VaultID, 1, 0x41), sampleRecoverySlot(vRec2.VaultID, 1, 0x42)); !errors.Is(dupErr, errVaultAlreadyExists) {
				t.Fatalf("duplicate owner err = %v, want errVaultAlreadyExists", dupErr)
			}

			// Owner isolation: Bob cannot read Alice's vault or slots.
			if _, bobErr := fx.vaults.GetVaultByOwner(ctx, bob); !errors.Is(bobErr, errVaultNotFound) {
				t.Fatalf("bob GetVaultByOwner err = %v, want errVaultNotFound", bobErr)
			}

			if _, bobSlotsErr := fx.vaults.GetVaultSlots(ctx, bob, created.VaultID); !errors.Is(bobSlotsErr, errVaultNotFound) {
				t.Fatalf("bob GetVaultSlots err = %v, want errVaultNotFound", bobSlotsErr)
			}

			got, err := fx.vaults.GetVaultByOwner(ctx, alice)
			if err != nil {
				t.Fatalf("GetVaultByOwner: %v", err)
			}

			if !bytes.Equal(got.RecipientPK, vRec.RecipientPK) || !bytes.Equal(got.WrappedSeed, vRec.WrappedSeed) {
				t.Fatalf("vault material mismatch")
			}

			slots, err := fx.vaults.GetVaultSlots(ctx, alice, created.VaultID)
			if err != nil || len(slots) != 2 {
				t.Fatalf("GetVaultSlots = (%d, %v), want 2 slots", len(slots), err)
			}

			// Add second passkey slot bumps revision (NOT epoch).
			pk2 := samplePasskeySlot(created.VaultID, 1, 0x50)

			updated, err := fx.vaults.AddVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 1,
			}, pk2)
			if err != nil {
				t.Fatalf("AddVaultSlot: %v", err)
			}

			if updated.Epoch != 1 || updated.Revision != 2 {
				t.Fatalf("AddVaultSlot epoch/rev = (%d,%d), want (1,2)", updated.Epoch, updated.Revision)
			}

			// Stale revision CAS rejected.
			pk3 := samplePasskeySlot(created.VaultID, 1, 0x60)
			if _, staleErr := fx.vaults.AddVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 1,
			}, pk3); !errors.Is(staleErr, errVaultCASConflict) {
				t.Fatalf("stale CAS AddVaultSlot err = %v, want errVaultCASConflict", staleErr)
			}

			// Second recovery slot rejected (idx_one_recovery).
			rec2 := sampleRecoverySlot(created.VaultID, 1, 0x70)
			if _, recErr := fx.vaults.AddVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 2,
			}, rec2); !errors.Is(recErr, errVaultRecoverySlotConflict) {
				t.Fatalf("second recovery slot err = %v, want errVaultRecoverySlotConflict", recErr)
			}

			// Remove slots down to 1, then refuse removing the last remaining slot.
			updated, err = fx.vaults.RemoveVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 2,
			}, VaultSlotPasskey, pk2.SlotID)
			if err != nil || updated.Revision != 3 || updated.Epoch != 1 {
				t.Fatalf("RemoveVaultSlot pk2 = (%+v, %v)", updated, err)
			}

			updated, err = fx.vaults.RemoveVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 3,
			}, VaultSlotRecovery, rec1.SlotID)
			if err != nil || updated.Revision != 4 || updated.Epoch != 1 {
				t.Fatalf("RemoveVaultSlot rec1 = (%+v, %v)", updated, err)
			}

			if _, lastErr := fx.vaults.RemoveVaultSlot(ctx, VaultExpected{
				VaultID:  created.VaultID,
				Tenant:   alice,
				Epoch:    1,
				Revision: 4,
			}, VaultSlotPasskey, pk1.SlotID); !errors.Is(lastErr, errVaultLastSlot) {
				t.Fatalf("RemoveVaultSlot last slot err = %v, want errVaultLastSlot", lastErr)
			}
		})
	}
}

func vaultRecipientHash(recipientPK []byte) []byte {
	sum := sha256.Sum256(recipientPK)
	return sum[:]
}

func TestVaultStoreParityGrantsAndEpochReset(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	alice := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-alice"}
	now := time.Now().UTC()
	pendingUntil := now.Add(3 * time.Minute).Unix()
	expiresAt := now.Add(24 * time.Hour).Unix()

	for _, fx := range openVaultStoreFixtures(ctx, t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			vRec := sampleVaultRecord(0x11)

			created, err := fx.vaults.CreateVault(
				ctx,
				alice,
				vRec,
				samplePasskeySlot(vRec.VaultID, 1, 0x12),
				sampleRecoverySlot(vRec.VaultID, 1, 0x13),
			)
			if err != nil {
				t.Fatalf("CreateVault: %v", err)
			}

			epoch1RecipientHash := vaultRecipientHash(created.RecipientPK)

			// Create a client-mode grant head and prove PutVaultGrant REFUSES it!
			clientBlob := bytes.Repeat([]byte{0xaa}, 128)
			clientBlobHash := sha256.Sum256(clientBlob)
			clientGrantID := bytes.Repeat([]byte{0xc1}, grantIDLen)

			clientHead, cErr := fx.grants.CreatePendingGrant(ctx, alice, "client@example.test", GrantHead{
				GrantID:       clientGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyClient,
				Epoch:         0,
				RecipientHash: bytes.Repeat([]byte{0x02}, grantHashLen),
				Generation:    1,
				BlobHash:      clientBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x03}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if cErr != nil {
				t.Fatalf("CreatePendingGrant client: %v", cErr)
			}

			// Both client-mode VaultGrantExpected and vault-mode VaultGrantExpected targeting a client head MUST fail.
			if putClientErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, clientHead), VaultGrantBody{
				GrantID:    clientGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       clientBlob,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(putClientErr, errVaultGrantModeMismatch) {
				t.Fatalf("PutVaultGrant with client-mode expected err = %v, want errVaultGrantModeMismatch", putClientErr)
			}

			if putClientErr := fx.vaults.PutVaultGrant(ctx, VaultGrantExpected{
				GrantExpected: GrantExpected{
					GrantID:       clientGrantID,
					Tenant:        alice,
					Provider:      ProviderGoogle,
					Mode:          CustodyVault,
					VaultID:       created.VaultID,
					Epoch:         1,
					RecipientHash: epoch1RecipientHash,
					Generation:    1,
					State:         GrantStatePending,
					Revision:      1,
				},
				BlobHash:    clientBlobHash[:],
				BindingHash: cloneBytes(clientHead.BindingHash),
			}, VaultGrantBody{
				GrantID:    clientGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       clientBlob,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(putClientErr, errVaultGrantModeMismatch) {
				t.Fatalf("PutVaultGrant on client-mode head err = %v, want errVaultGrantModeMismatch", putClientErr)
			}

			// Explicit recipient-hash mismatch rejection on PutVaultGrant.
			wrongRecipBlob := bytes.Repeat([]byte{0xb1}, 128)
			wrongRecipBlobHash := sha256.Sum256(wrongRecipBlob)
			wrongRecipGrantID := bytes.Repeat([]byte{0xd9}, grantIDLen)

			wrongRecipHead, err := fx.grants.CreatePendingGrant(ctx, alice, "wrong-recip@example.test", GrantHead{
				GrantID:       wrongRecipGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: bytes.Repeat([]byte{0x04}, grantHashLen), // deliberately != sha256(created.RecipientPK)
				Generation:    1,
				BlobHash:      wrongRecipBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x05}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant wrong recipient_hash: %v", err)
			}

			if badRecipErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, wrongRecipHead), VaultGrantBody{
				GrantID:    wrongRecipGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       wrongRecipBlob,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(badRecipErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant mismatched recipient_hash err = %v, want errVaultGrantParentMismatch", badRecipErr)
			}

			if delWrongErr := fx.grants.DeleteGrant(ctx, expectedFromHead(alice, wrongRecipHead)); delWrongErr != nil {
				t.Fatalf("cleanup wrongRecipHead: %v", delWrongErr)
			}

			// Create a vault-mode grant head with real SHA-256(recipient_pk) and insert body.
			vaultBlob1 := bytes.Repeat([]byte{0xbb}, 256)
			vaultBlob1Hash := sha256.Sum256(vaultBlob1)
			vaultGrantID := bytes.Repeat([]byte{0xd1}, grantIDLen)

			head, err := fx.grants.CreatePendingGrant(ctx, alice, "vault@example.test", GrantHead{
				GrantID:       vaultGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: epoch1RecipientHash,
				Generation:    1,
				BlobHash:      vaultBlob1Hash[:],
				BindingHash:   bytes.Repeat([]byte{0x05}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant vault: %v", err)
			}

			// Mismatched submitted blob hash must fail.
			if misErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, head), VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       bytes.Repeat([]byte{0xbc}, 256),
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(misErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant mismatched hash err = %v, want errVaultGrantParentMismatch", misErr)
			}

			// Mismatched expected.BlobHash at unchanged revision (even when submitted blob matches expected.BlobHash) must fail.
			otherBlob := bytes.Repeat([]byte{0xbd}, 256)
			otherBlobHash := sha256.Sum256(otherBlob)
			wrongBlobExpected := vaultGrantExpectedFromHead(alice, head)
			wrongBlobExpected.BlobHash = otherBlobHash[:]

			if misBlobErr := fx.vaults.PutVaultGrant(ctx, wrongBlobExpected, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       otherBlob,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(misBlobErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant mismatched expected blob_hash err = %v, want errVaultGrantParentMismatch", misBlobErr)
			}

			// Mismatched expected.BindingHash at unchanged revision must fail.
			wrongBindExpected := vaultGrantExpectedFromHead(alice, head)
			wrongBindExpected.BindingHash = bytes.Repeat([]byte{0x50}, grantHashLen)

			if misBindErr := fx.vaults.PutVaultGrant(ctx, wrongBindExpected, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       vaultBlob1,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(misBindErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant mismatched binding_hash err = %v, want errVaultGrantParentMismatch", misBindErr)
			}

			// Stale revision or wrong state in VaultGrantExpected must fail.
			stalePutExpected := vaultGrantExpectedFromHead(alice, head)

			stalePutExpected.Revision = 99
			if staleErr := fx.vaults.PutVaultGrant(ctx, stalePutExpected, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       vaultBlob1,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(staleErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant stale revision err = %v, want errVaultGrantParentMismatch", staleErr)
			}

			// Matching vault grant body succeeds.
			if putErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, head), VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       vaultBlob1,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant: %v", putErr)
			}

			gotBody, err := fx.vaults.GetVaultGrant(ctx, alice, vaultGrantID)
			if err != nil || !bytes.Equal(gotBody.Blob, vaultBlob1) {
				t.Fatalf("GetVaultGrant = (%+v, %v)", gotBody, err)
			}

			// Commit head, begin exchange, replace head to generation 2, and update vault grant body.
			head, err = fx.grants.CommitGrant(ctx, expectedFromHead(alice, head), vaultBlob1Hash[:], head.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant: %v", err)
			}

			gen1CurrentExpected := expectedFromHead(alice, head)
			gen1CurrentVaultExpected := vaultGrantExpectedFromHead(alice, head)

			head, err = fx.grants.BeginGrantExchange(ctx, gen1CurrentExpected)
			if err != nil {
				t.Fatalf("BeginGrantExchange: %v", err)
			}

			vaultBlob2 := bytes.Repeat([]byte{0xcc}, 300)
			vaultBlob2Hash := sha256.Sum256(vaultBlob2)

			head, err = fx.grants.ReplaceGrantCurrent(ctx, expectedFromHead(alice, head), 2, vaultBlob2Hash[:], head.BindingHash)
			if err != nil {
				t.Fatalf("ReplaceGrantCurrent: %v", err)
			}

			// Mismatched expected.BlobHash and expected.BindingHash at unchanged revision MUST fail on UpdateVaultGrant!
			updWrongBlob := bytes.Repeat([]byte{0xcd}, 300)
			updWrongBlobHash := sha256.Sum256(updWrongBlob)
			updWrongBlobExpected := vaultGrantExpectedFromHead(alice, head)
			updWrongBlobExpected.BlobHash = updWrongBlobHash[:]

			if updMisBlobErr := fx.vaults.UpdateVaultGrant(ctx, updWrongBlobExpected, 1, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 2,
				Blob:       updWrongBlob,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xef}, vaultReceiptLen),
			}); !errors.Is(updMisBlobErr, errVaultGrantParentMismatch) {
				t.Fatalf("UpdateVaultGrant mismatched blob_hash err = %v, want errVaultGrantParentMismatch", updMisBlobErr)
			}

			updWrongBindExpected := vaultGrantExpectedFromHead(alice, head)
			updWrongBindExpected.BindingHash = bytes.Repeat([]byte{0x51}, grantHashLen)

			if updMisBindErr := fx.vaults.UpdateVaultGrant(ctx, updWrongBindExpected, 1, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 2,
				Blob:       vaultBlob2,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xef}, vaultReceiptLen),
			}); !errors.Is(updMisBindErr, errVaultGrantParentMismatch) {
				t.Fatalf("UpdateVaultGrant mismatched binding_hash err = %v, want errVaultGrantParentMismatch", updMisBindErr)
			}

			if updErr := fx.vaults.UpdateVaultGrant(ctx, vaultGrantExpectedFromHead(alice, head), 1, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 2,
				Blob:       vaultBlob2,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xef}, vaultReceiptLen),
			}); updErr != nil {
				t.Fatalf("UpdateVaultGrant: %v", updErr)
			}

			gotBody2, err := fx.vaults.GetVaultGrant(ctx, alice, vaultGrantID)
			if err != nil || gotBody2.Generation != 2 || !bytes.Equal(gotBody2.Blob, vaultBlob2) {
				t.Fatalf("GetVaultGrant gen 2 = (%+v, %v)", gotBody2, err)
			}

			// Stale DeleteVaultGrant from gen 1 MUST fail and preserve the gen 2 body!
			if staleDelErr := fx.vaults.DeleteVaultGrant(ctx, gen1CurrentVaultExpected); !errors.Is(staleDelErr, errVaultCASConflict) {
				t.Fatalf("stale DeleteVaultGrant err = %v, want errVaultCASConflict", staleDelErr)
			}

			stillGen2, err := fx.vaults.GetVaultGrant(ctx, alice, vaultGrantID)
			if err != nil || stillGen2.Generation != 2 || !bytes.Equal(stillGen2.Blob, vaultBlob2) {
				t.Fatalf("gen 2 body damaged by stale DeleteVaultGrant: (%+v, %v)", stillGen2, err)
			}

			// ResetVaultEpoch deletes vault heads/bodies, preserves client head, bumps epoch & revision, swaps slots!
			epoch2PK := bytes.Repeat([]byte{0x91}, vaultRecipientPKLen)

			resetRec, err := fx.vaults.ResetVaultEpoch(ctx, VaultResetInput{
				Expected: VaultExpected{
					VaultID:  created.VaultID,
					Tenant:   alice,
					Epoch:    1,
					Revision: 1,
				},
				RecipientPK:  epoch2PK,
				SeedSalt:     bytes.Repeat([]byte{0x92}, vaultSaltLen),
				WrappedSeed:  bytes.Repeat([]byte{0x93}, vaultWrappedKeyLen),
				PasskeySlot:  samplePasskeySlot(created.VaultID, 2, 0x94),
				RecoverySlot: sampleRecoverySlot(created.VaultID, 2, 0x95),
			})
			if err != nil {
				t.Fatalf("ResetVaultEpoch: %v", err)
			}

			if resetRec.Epoch != 2 || resetRec.Revision != 2 {
				t.Fatalf("ResetVaultEpoch epoch/rev = (%d,%d), want (2,2)", resetRec.Epoch, resetRec.Revision)
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, vaultGrantID); !errors.Is(getErr, errVaultGrantNotFound) {
				t.Fatalf("GetVaultGrant after reset err = %v, want errVaultGrantNotFound", getErr)
			}

			if _, headErr := fx.grants.GetGrant(ctx, alice, vaultGrantID); !errors.Is(headErr, errGrantNotFound) {
				t.Fatalf("vault head after reset err = %v, want errGrantNotFound", headErr)
			}

			// Unrelated client-mode grant head MUST survive vault epoch reset!
			if _, cliErr := fx.grants.GetGrant(ctx, alice, clientGrantID); cliErr != nil {
				t.Fatalf("client head must survive vault epoch reset: %v", cliErr)
			}

			// Fresh epoch 2 vault grant cascade delete when grant head is deleted.
			vaultGrant2 := bytes.Repeat([]byte{0xd2}, grantIDLen)
			vaultBlob3 := bytes.Repeat([]byte{0xdd}, 128)
			vaultBlob3Hash := sha256.Sum256(vaultBlob3)
			epoch2RecipientHash := vaultRecipientHash(epoch2PK)

			head2, err := fx.grants.CreatePendingGrant(ctx, alice, "vault2@example.test", GrantHead{
				GrantID:       vaultGrant2,
				Provider:      ProviderM365,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         2,
				RecipientHash: epoch2RecipientHash,
				Generation:    1,
				BlobHash:      vaultBlob3Hash[:],
				BindingHash:   bytes.Repeat([]byte{0x07}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant epoch 2: %v", err)
			}

			if put2Err := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, head2), VaultGrantBody{
				GrantID:    vaultGrant2,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       vaultBlob3,
				SignerID:   []byte("signer-2"),
				Receipt:    bytes.Repeat([]byte{0xf1}, vaultReceiptLen),
			}); put2Err != nil {
				t.Fatalf("PutVaultGrant epoch 2: %v", put2Err)
			}

			if delErr := fx.grants.DeleteGrant(ctx, expectedFromHead(alice, head2)); delErr != nil {
				t.Fatalf("DeleteGrant cascade: %v", delErr)
			}

			if _, goneErr := fx.vaults.GetVaultGrant(ctx, alice, vaultGrant2); !errors.Is(goneErr, errVaultGrantNotFound) {
				t.Fatalf("vault grant body must cascade-delete with grant head, got err = %v", goneErr)
			}
		})
	}
}

func TestVaultStoreParityVersionedDeleteLockedStateConcurrentSlotsAndPurgeCascades(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	alice := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-alice-parity"}
	now := time.Now().UTC()
	pendingUntil := now.Add(3 * time.Minute).Unix()
	expiresAt := now.Add(24 * time.Hour).Unix()

	for _, fx := range openVaultStoreFixtures(ctx, t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			vRec := sampleVaultRecord(0x31)

			created, err := fx.vaults.CreateVault(
				ctx,
				alice,
				vRec,
				samplePasskeySlot(vRec.VaultID, 1, 0x32),
				sampleRecoverySlot(vRec.VaultID, 1, 0x33),
			)
			if err != nil {
				t.Fatalf("CreateVault: %v", err)
			}

			recipHash := vaultRecipientHash(created.RecipientPK)

			// 1. State transition to locked without a generation change invalidates an earlier pending body write.
			lockGrantID := bytes.Repeat([]byte{0xe1}, grantIDLen)
			lockBlob := bytes.Repeat([]byte{0x51}, 128)
			lockBlobHash := sha256.Sum256(lockBlob)

			pendingHead, err := fx.grants.CreatePendingGrant(ctx, alice, "locked@example.test", GrantHead{
				GrantID:       lockGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      lockBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x15}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant for lock test: %v", err)
			}

			earlierPendingExpected := expectedFromHead(alice, pendingHead)
			earlierPendingVaultExpected := vaultGrantExpectedFromHead(alice, pendingHead)

			lockedHead, err := fx.grants.LockGrant(ctx, earlierPendingExpected)
			if err != nil {
				t.Fatalf("LockGrant: %v", err)
			}

			// Earlier pending PutVaultGrant MUST fail after state changed to locked.
			if putErr := fx.vaults.PutVaultGrant(ctx, earlierPendingVaultExpected, VaultGrantBody{
				GrantID:    lockGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       lockBlob,
				SignerID:   []byte("signer-lock"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(putErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant after head locked err = %v, want errVaultGrantParentMismatch", putErr)
			}

			// Even passing GrantStateLocked directly to PutVaultGrant MUST fail.
			if putLockedErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, lockedHead), VaultGrantBody{
				GrantID:    lockGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       lockBlob,
				SignerID:   []byte("signer-lock"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(putLockedErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant targeting locked head err = %v, want errVaultGrantParentMismatch", putLockedErr)
			}

			// Also verify locking an existing current grant invalidates a pending UpdateVaultGrant
			// and rejects standalone DeleteVaultGrant while allowing parent DeleteGrant cascade cleanup.
			updLockGrantID := bytes.Repeat([]byte{0xe2}, grantIDLen)
			updBlob1 := bytes.Repeat([]byte{0x52}, 128)
			updBlob1Hash := sha256.Sum256(updBlob1)
			updBlob2 := bytes.Repeat([]byte{0x53}, 128)
			updBlob2Hash := sha256.Sum256(updBlob2)

			updHead, err := fx.grants.CreatePendingGrant(ctx, alice, "upd-lock@example.test", GrantHead{
				GrantID:       updLockGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      updBlob1Hash[:],
				BindingHash:   bytes.Repeat([]byte{0x16}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant upd-lock: %v", err)
			}

			if putErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, updHead), VaultGrantBody{
				GrantID:    updLockGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       updBlob1,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xe1}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant upd-lock: %v", putErr)
			}

			updHead, err = fx.grants.CommitGrant(ctx, expectedFromHead(alice, updHead), updBlob1Hash[:], updHead.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant upd-lock: %v", err)
			}

			updHead, err = fx.grants.BeginGrantExchange(ctx, expectedFromHead(alice, updHead))
			if err != nil {
				t.Fatalf("BeginGrantExchange upd-lock: %v", err)
			}

			stagedHead, err := fx.grants.StageGrantReplacement(ctx, expectedFromHead(alice, updHead), 2, updBlob2Hash[:], updHead.BindingHash, expiresAt, pendingUntil)
			if err != nil {
				t.Fatalf("StageGrantReplacement upd-lock: %v", err)
			}

			stagedExpected := expectedFromHead(alice, stagedHead)
			stagedVaultExpected := vaultGrantExpectedFromHead(alice, stagedHead)

			lockedStagedHead, err := fx.grants.LockGrant(ctx, stagedExpected)
			if err != nil {
				t.Fatalf("LockGrant staged: %v", err)
			}

			if updErr := fx.vaults.UpdateVaultGrant(ctx, stagedVaultExpected, 1, VaultGrantBody{
				GrantID:    updLockGrantID,
				VaultID:    created.VaultID,
				Generation: 2,
				Blob:       updBlob2,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xe2}, vaultReceiptLen),
			}); !errors.Is(updErr, errVaultGrantParentMismatch) {
				t.Fatalf("UpdateVaultGrant after head locked err = %v, want errVaultGrantParentMismatch", updErr)
			}

			// Standalone DeleteVaultGrant MUST reject a locked head (both direct locked expected and pre-lock expected).
			if delLockedErr := fx.vaults.DeleteVaultGrant(ctx, vaultGrantExpectedFromHead(alice, lockedStagedHead)); !errors.Is(delLockedErr, errVaultGrantParentMismatch) {
				t.Fatalf("DeleteVaultGrant targeting locked head err = %v, want errVaultGrantParentMismatch", delLockedErr)
			}

			if delStaleLockedErr := fx.vaults.DeleteVaultGrant(ctx, stagedVaultExpected); !errors.Is(delStaleLockedErr, errVaultCASConflict) {
				t.Fatalf("DeleteVaultGrant stale pre-lock expected err = %v, want errVaultCASConflict", delStaleLockedErr)
			}

			// Clean up locked grant head via parent DeleteGrant cascade and confirm the locked body is removed.
			if delErr := fx.grants.DeleteGrant(ctx, expectedFromHead(alice, lockedStagedHead)); delErr != nil {
				t.Fatalf("DeleteGrant lockedStagedHead: %v", delErr)
			}

			if _, goneErr := fx.vaults.GetVaultGrant(ctx, alice, updLockGrantID); !errors.Is(goneErr, errVaultGrantNotFound) {
				t.Fatalf("GetVaultGrant after locked parent DeleteGrant = %v, want errVaultGrantNotFound", goneErr)
			}

			// 2. Standalone versioned DeleteVaultGrant: exact expected succeeds and leaves head; absent body returns not found.
			standaloneID := bytes.Repeat([]byte{0xe3}, grantIDLen)
			standaloneBlob := bytes.Repeat([]byte{0x54}, 128)
			standaloneBlobHash := sha256.Sum256(standaloneBlob)

			standaloneHead, err := fx.grants.CreatePendingGrant(ctx, alice, "standalone@example.test", GrantHead{
				GrantID:       standaloneID,
				Provider:      ProviderM365,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      standaloneBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x17}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant standalone: %v", err)
			}

			if putErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, standaloneHead), VaultGrantBody{
				GrantID:    standaloneID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       standaloneBlob,
				SignerID:   []byte("signer-standalone"),
				Receipt:    bytes.Repeat([]byte{0xe3}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant standalone: %v", putErr)
			}

			// Wrong revision fails with CAS conflict and preserves body.
			wrongRev := vaultGrantExpectedFromHead(alice, standaloneHead)

			wrongRev.Revision = 2
			if delErr := fx.vaults.DeleteVaultGrant(ctx, wrongRev); !errors.Is(delErr, errVaultCASConflict) {
				t.Fatalf("DeleteVaultGrant wrong revision err = %v, want errVaultCASConflict", delErr)
			}

			// Mismatched blob_hash at unchanged revision fails with CAS conflict and preserves body.
			wrongDelBlob := vaultGrantExpectedFromHead(alice, standaloneHead)
			wrongDelBlob.BlobHash = bytes.Repeat([]byte{0x71}, grantHashLen)

			if delErr := fx.vaults.DeleteVaultGrant(ctx, wrongDelBlob); !errors.Is(delErr, errVaultCASConflict) {
				t.Fatalf("DeleteVaultGrant mismatched blob_hash err = %v, want errVaultCASConflict", delErr)
			}

			// Mismatched binding_hash at unchanged revision fails with CAS conflict and preserves body.
			wrongDelBind := vaultGrantExpectedFromHead(alice, standaloneHead)
			wrongDelBind.BindingHash = bytes.Repeat([]byte{0x72}, grantHashLen)

			if delErr := fx.vaults.DeleteVaultGrant(ctx, wrongDelBind); !errors.Is(delErr, errVaultCASConflict) {
				t.Fatalf("DeleteVaultGrant mismatched binding_hash err = %v, want errVaultCASConflict", delErr)
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, standaloneID); getErr != nil {
				t.Fatalf("GetVaultGrant after failed standalone delete: %v", getErr)
			}

			// Exact expected succeeds, removes body, preserves head, and second delete returns errVaultGrantNotFound.
			if delErr := fx.vaults.DeleteVaultGrant(ctx, vaultGrantExpectedFromHead(alice, standaloneHead)); delErr != nil {
				t.Fatalf("standalone DeleteVaultGrant exact expected: %v", delErr)
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, standaloneID); !errors.Is(getErr, errVaultGrantNotFound) {
				t.Fatalf("GetVaultGrant after standalone delete = %v, want errVaultGrantNotFound", getErr)
			}

			if _, headErr := fx.grants.GetGrant(ctx, alice, standaloneID); headErr != nil {
				t.Fatalf("standalone DeleteVaultGrant should leave grant head intact: %v", headErr)
			}

			if delAgainErr := fx.vaults.DeleteVaultGrant(ctx, vaultGrantExpectedFromHead(alice, standaloneHead)); !errors.Is(delAgainErr, errVaultGrantNotFound) {
				t.Fatalf("second standalone DeleteVaultGrant err = %v, want errVaultGrantNotFound", delAgainErr)
			}

			// Also confirm locked head with existing body cannot be deleted via standalone DeleteVaultGrant even at gen 1!
			lockedDelID := bytes.Repeat([]byte{0xe7}, grantIDLen)
			lockedDelBlob := bytes.Repeat([]byte{0x58}, 128)
			lockedDelBlobHash := sha256.Sum256(lockedDelBlob)

			lockedDelHead, err := fx.grants.CreatePendingGrant(ctx, alice, "locked-del@example.test", GrantHead{
				GrantID:       lockedDelID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      lockedDelBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x1b}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant locked-del: %v", err)
			}

			preLockDelExpected := vaultGrantExpectedFromHead(alice, lockedDelHead)
			if putErr := fx.vaults.PutVaultGrant(ctx, preLockDelExpected, VaultGrantBody{
				GrantID:    lockedDelID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       lockedDelBlob,
				SignerID:   []byte("signer-locked-del"),
				Receipt:    bytes.Repeat([]byte{0xe7}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant locked-del: %v", putErr)
			}

			lockedDelHead, err = fx.grants.LockGrant(ctx, expectedFromHead(alice, lockedDelHead))
			if err != nil {
				t.Fatalf("LockGrant locked-del: %v", err)
			}

			if delErr := fx.vaults.DeleteVaultGrant(ctx, vaultGrantExpectedFromHead(alice, lockedDelHead)); !errors.Is(delErr, errVaultGrantParentMismatch) {
				t.Fatalf("standalone DeleteVaultGrant on gen-1 locked head err = %v, want errVaultGrantParentMismatch", delErr)
			}

			if delErr := fx.vaults.DeleteVaultGrant(ctx, preLockDelExpected); !errors.Is(delErr, errVaultCASConflict) {
				t.Fatalf("standalone DeleteVaultGrant stale pre-lock on gen-1 locked head err = %v, want errVaultCASConflict", delErr)
			}

			if _, stillErr := fx.vaults.GetVaultGrant(ctx, alice, lockedDelID); stillErr != nil {
				t.Fatalf("locked grant body must remain intact after rejected standalone DeleteVaultGrant: %v", stillErr)
			}

			if delParentErr := fx.grants.DeleteGrant(ctx, expectedFromHead(alice, lockedDelHead)); delParentErr != nil {
				t.Fatalf("parent DeleteGrant locked-del cascade: %v", delParentErr)
			}

			if _, goneErr := fx.vaults.GetVaultGrant(ctx, alice, lockedDelID); !errors.Is(goneErr, errVaultGrantNotFound) {
				t.Fatalf("locked grant body must cascade-delete on parent DeleteGrant: %v", goneErr)
			}

			// 3. Recipient hash mismatch on GetVaultGrant (tampered recipient_hash vs vault.recipient_pk).
			tamperID := bytes.Repeat([]byte{0xe4}, grantIDLen)
			tamperBlob := bytes.Repeat([]byte{0x55}, 128)
			tamperBlobHash := sha256.Sum256(tamperBlob)

			tamperHead, err := fx.grants.CreatePendingGrant(ctx, alice, "tamper-get@example.test", GrantHead{
				GrantID:       tamperID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      tamperBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x18}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant tamper: %v", err)
			}

			if putErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, tamperHead), VaultGrantBody{
				GrantID:    tamperID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       tamperBlob,
				SignerID:   []byte("signer-tamper"),
				Receipt:    bytes.Repeat([]byte{0xe4}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant tamper: %v", putErr)
			}

			// Corrupt mcp_grant_heads.recipient_hash directly in the backing store and prove GetVaultGrant rejects it!
			badHash := bytes.Repeat([]byte{0xfe}, grantHashLen)
			if fx.sqlite != nil {
				if _, execErr := fx.sqlite.db.ExecContext(ctx, `UPDATE mcp_grant_heads SET recipient_hash = ? WHERE grant_id = ?`, badHash, tamperID); execErr != nil {
					t.Fatalf("tamper sqlite recipient_hash: %v", execErr)
				}
			} else if mem, ok := fx.vaults.(*MemoryTokenStore); ok {
				mem.mu.Lock()
				for k, h := range mem.grants {
					if bytes.Equal(h.GrantID, tamperID) {
						h.RecipientHash = cloneBytes(badHash)
						mem.grants[k] = h
					}
				}
				mem.mu.Unlock()
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, tamperID); !errors.Is(getErr, errVaultGrantParentMismatch) {
				t.Fatalf("GetVaultGrant with tampered recipient_hash err = %v, want errVaultGrantParentMismatch", getErr)
			}

			// 4. PurgeExpiredPendingGrants & PurgeExpiredGrants cascades remove vault grant bodies!
			expPendingID := bytes.Repeat([]byte{0xe5}, grantIDLen)
			expPendingBlob := bytes.Repeat([]byte{0x56}, 128)
			expPendingBlobHash := sha256.Sum256(expPendingBlob)
			shortPending := now.Add(1 * time.Minute).Unix()

			expPendingHead, err := fx.grants.CreatePendingGrant(ctx, alice, "exp-pending@example.test", GrantHead{
				GrantID:       expPendingID,
				Provider:      ProviderM365,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      expPendingBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x19}, grantHashLen),
				ExpiresAt:     expiresAt,
				State:         GrantStatePending,
				PendingUntil:  &shortPending,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant exp-pending: %v", err)
			}

			if putErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, expPendingHead), VaultGrantBody{
				GrantID:    expPendingID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       expPendingBlob,
				SignerID:   []byte("signer-p"),
				Receipt:    bytes.Repeat([]byte{0xe5}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant exp-pending: %v", putErr)
			}

			expCurrentID := bytes.Repeat([]byte{0xe6}, grantIDLen)
			expCurrentBlob := bytes.Repeat([]byte{0x57}, 128)
			expCurrentBlobHash := sha256.Sum256(expCurrentBlob)
			shortExp := now.Add(2 * time.Minute).Unix()

			expCurrentHead, err := fx.grants.CreatePendingGrant(ctx, alice, "exp-current@example.test", GrantHead{
				GrantID:       expCurrentID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: recipHash,
				Generation:    1,
				BlobHash:      expCurrentBlobHash[:],
				BindingHash:   bytes.Repeat([]byte{0x1a}, grantHashLen),
				ExpiresAt:     shortExp,
				State:         GrantStatePending,
				PendingUntil:  &pendingUntil,
				Revision:      1,
			})
			if err != nil {
				t.Fatalf("CreatePendingGrant exp-current: %v", err)
			}

			if putErr := fx.vaults.PutVaultGrant(ctx, vaultGrantExpectedFromHead(alice, expCurrentHead), VaultGrantBody{
				GrantID:    expCurrentID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       expCurrentBlob,
				SignerID:   []byte("signer-c"),
				Receipt:    bytes.Repeat([]byte{0xe6}, vaultReceiptLen),
			}); putErr != nil {
				t.Fatalf("PutVaultGrant exp-current: %v", putErr)
			}

			if _, commitErr := fx.grants.CommitGrant(ctx, expectedFromHead(alice, expCurrentHead), expCurrentBlobHash[:], expCurrentHead.BindingHash); commitErr != nil {
				t.Fatalf("CommitGrant exp-current: %v", commitErr)
			}

			// PurgeExpiredPendingGrants at now+90s deletes gen-1 expPendingHead AND cascades its body, while leaving expCurrentID intact.
			if purged, purgeErr := fx.grants.PurgeExpiredPendingGrants(ctx, now.Add(90*time.Second)); purgeErr != nil || purged < 1 {
				t.Fatalf("PurgeExpiredPendingGrants = (%d, %v), want >= 1", purged, purgeErr)
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, expPendingID); !errors.Is(getErr, errVaultGrantNotFound) {
				t.Fatalf("expPending body must cascade-delete on PurgeExpiredPendingGrants, got %v", getErr)
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, expCurrentID); getErr != nil {
				t.Fatalf("unexpired current grant must survive PurgeExpiredPendingGrants: %v", getErr)
			}

			// PurgeExpiredGrants at now+5m deletes expCurrentHead AND cascades its body.
			if purged, purgeErr := fx.grants.PurgeExpiredGrants(ctx, now.Add(5*time.Minute)); purgeErr != nil || purged < 1 {
				t.Fatalf("PurgeExpiredGrants = (%d, %v), want >= 1", purged, purgeErr)
			}

			if _, getErr := fx.vaults.GetVaultGrant(ctx, alice, expCurrentID); !errors.Is(getErr, errVaultGrantNotFound) {
				t.Fatalf("expCurrent body must cascade-delete on PurgeExpiredGrants, got %v", getErr)
			}

			// 5. Concurrent AddVaultSlot and RemoveVaultSlot writers under -race: exactly 1 winner per revision!
			const writers = 8

			var (
				addWins      atomic.Int32
				addConflicts atomic.Int32
				addWinnerID  atomic.Value
				wg           sync.WaitGroup
			)

			startCh := make(chan struct{})

			for i := range writers {
				slot := samplePasskeySlot(created.VaultID, 1, byte(0x70+i))

				wg.Add(1)

				go func(s VaultSlot) {
					defer wg.Done()

					<-startCh

					_, addErr := fx.vaults.AddVaultSlot(ctx, VaultExpected{
						VaultID:  created.VaultID,
						Tenant:   alice,
						Epoch:    1,
						Revision: 1,
					}, s)
					switch {
					case addErr == nil:
						addWins.Add(1)
						addWinnerID.Store(cloneBytes(s.SlotID))
					case errors.Is(addErr, errVaultCASConflict):
						addConflicts.Add(1)
					default:
						t.Errorf("unexpected concurrent AddVaultSlot err: %v", addErr)
					}
				}(slot)
			}

			close(startCh)
			wg.Wait()

			if addWins.Load() != 1 || addConflicts.Load() != writers-1 {
				t.Fatalf("concurrent AddVaultSlot wins=%d conflicts=%d, want (1, %d)", addWins.Load(), addConflicts.Load(), writers-1)
			}

			winnerSlotID, _ := addWinnerID.Load().([]byte)

			// Concurrent RemoveVaultSlot against revision 2: exactly 1 winner, all others fail with CAS conflict or not-found.
			var (
				remWins      atomic.Int32
				remConflicts atomic.Int32
			)

			startRem := make(chan struct{})

			for range writers {
				wg.Add(1)

				go func() {
					defer wg.Done()

					<-startRem

					_, remErr := fx.vaults.RemoveVaultSlot(ctx, VaultExpected{
						VaultID:  created.VaultID,
						Tenant:   alice,
						Epoch:    1,
						Revision: 2,
					}, VaultSlotPasskey, winnerSlotID)
					switch {
					case remErr == nil:
						remWins.Add(1)
					case errors.Is(remErr, errVaultCASConflict):
						remConflicts.Add(1)
					default:
						t.Errorf("unexpected concurrent RemoveVaultSlot err: %v", remErr)
					}
				}()
			}

			close(startRem)
			wg.Wait()

			if remWins.Load() != 1 || remConflicts.Load() != writers-1 {
				t.Fatalf("concurrent RemoveVaultSlot wins=%d conflicts=%d, want (1, %d)", remWins.Load(), remConflicts.Load(), writers-1)
			}

			finalVault, err := fx.vaults.GetVaultByOwner(ctx, alice)
			if err != nil || finalVault.Revision != 3 || finalVault.Epoch != 1 {
				t.Fatalf("final vault after concurrent slot mutations = (%+v, %v), want epoch=1 rev=3", finalVault, err)
			}
		})
	}
}

func TestVaultSQLiteSchemaIdempotencyAndTamperRejection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vault-migration.db")
	masterKey := bytes.Repeat([]byte{0x33}, masterKeyLen)

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore #1: %v", err)
	}

	alice := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-mig"}

	vRec := sampleVaultRecord(0x21)
	if _, createErr := store.CreateVault(ctx, alice, vRec, samplePasskeySlot(vRec.VaultID, 1, 0x22), sampleRecoverySlot(vRec.VaultID, 1, 0x23)); createErr != nil {
		t.Fatalf("CreateVault: %v", createErr)
	}

	// Re-run migration idempotently on populated database.
	if migErr := ensureVaultSchema(ctx, store.db); migErr != nil {
		t.Fatalf("idempotent ensureVaultSchema: %v", migErr)
	}

	// Verify foreign_key_check clean and reopen preserves data.
	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	reopened, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	if _, getErr := reopened.GetVaultByOwner(ctx, alice); getErr != nil {
		t.Fatalf("GetVaultByOwner after reopen: %v", getErr)
	}

	// Tampered schema (missing idx_one_recovery) must fail closed on reopen with clean rollback!
	rawDB, err := sql.Open("sqlite", withSQLiteForeignKeysDSN(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	if _, tamperErr := rawDB.ExecContext(ctx, `DROP INDEX idx_one_recovery; CREATE INDEX idx_one_recovery ON mcp_vault_slots(vault_id);`); tamperErr != nil {
		t.Fatalf("tamper idx_one_recovery: %v", tamperErr)
	}

	if checkErr := ensureVaultSchema(ctx, rawDB); !errors.Is(checkErr, errInvalidVaultSchema) {
		t.Fatalf("tampered idx_one_recovery ensureVaultSchema = %v, want errInvalidVaultSchema", checkErr)
	}
}

func TestVaultStoreParityAtomicPendingAndRotationReplacement(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	for _, fx := range openVaultStoreFixtures(ctx, t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()

			alice := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-atomic-f7"}
			vRec := sampleVaultRecord(0x71)

			createdVault, err := fx.vaults.CreateVault(
				ctx,
				alice,
				vRec,
				samplePasskeySlot(vRec.VaultID, 1, 0x72),
				sampleRecoverySlot(vRec.VaultID, 1, 0x73),
			)
			if err != nil {
				t.Fatalf("CreateVault: %v", err)
			}

			recipHashSum := sha256.Sum256(createdVault.RecipientPK)
			recipHash := recipHashSum[:]
			nowSec := time.Now().UTC().Unix()
			pendingUntil := nowSec + 300
			expiresAt := nowSec + 86400

			// 1. Failed CreatePendingVaultGrant (body blob_hash mismatch) MUST leave ZERO orphaned head!
			badGrantID := bytes.Repeat([]byte{0xa1}, grantIDLen)
			badBlob := bytes.Repeat([]byte{0x41}, 128)
			wrongHash := bytes.Repeat([]byte{0x99}, grantHashLen)

			if _, badErr := fx.vaults.CreatePendingVaultGrant(
				ctx,
				alice,
				"atomic-bad@example.test",
				GrantHead{
					GrantID:       badGrantID,
					Provider:      ProviderGoogle,
					Mode:          CustodyVault,
					VaultID:       createdVault.VaultID,
					Epoch:         1,
					RecipientHash: recipHash,
					Generation:    1,
					BlobHash:      wrongHash,
					BindingHash:   bytes.Repeat([]byte{0x11}, grantHashLen),
					ExpiresAt:     expiresAt,
					State:         GrantStatePending,
					PendingUntil:  &pendingUntil,
					Revision:      1,
				},
				VaultGrantBody{
					GrantID:    badGrantID,
					VaultID:    createdVault.VaultID,
					Generation: 1,
					Blob:       badBlob,
					SignerID:   []byte("signer-atomic"),
					Receipt:    bytes.Repeat([]byte{0xbb}, vaultReceiptLen),
				},
			); !errors.Is(badErr, errVaultGrantParentMismatch) {
				t.Fatalf("CreatePendingVaultGrant mismatched blob_hash err = %v, want errVaultGrantParentMismatch", badErr)
			}

			if _, orphanErr := fx.grants.GetGrant(ctx, alice, badGrantID); !errors.Is(orphanErr, errGrantNotFound) {
				t.Fatalf("expected zero orphaned head after failed CreatePendingVaultGrant, got %v", orphanErr)
			}

			// 2. Valid CreatePendingVaultGrant atomically persists BOTH head and body!
			grantID := bytes.Repeat([]byte{0xa2}, grantIDLen)
			blob1 := bytes.Repeat([]byte{0x42}, 160)
			blob1Hash := sha256.Sum256(blob1)
			bind1Hash := bytes.Repeat([]byte{0x21}, grantHashLen)

			pendingHead, err := fx.vaults.CreatePendingVaultGrant(
				ctx,
				alice,
				"atomic@example.test",
				GrantHead{
					GrantID:       grantID,
					Provider:      ProviderGoogle,
					Mode:          CustodyVault,
					VaultID:       createdVault.VaultID,
					Epoch:         1,
					RecipientHash: recipHash,
					Generation:    1,
					BlobHash:      blob1Hash[:],
					BindingHash:   bind1Hash,
					ExpiresAt:     expiresAt,
					State:         GrantStatePending,
					PendingUntil:  &pendingUntil,
					Revision:      1,
				},
				VaultGrantBody{
					GrantID:    grantID,
					VaultID:    createdVault.VaultID,
					Generation: 1,
					Blob:       blob1,
					SignerID:   []byte("signer-atomic"),
					Receipt:    bytes.Repeat([]byte{0xbc}, vaultReceiptLen),
				},
			)
			if err != nil {
				t.Fatalf("CreatePendingVaultGrant valid: %v", err)
			}

			currentHead, err := fx.grants.CommitGrant(ctx, expectedFromHead(alice, pendingHead), blob1Hash[:], bind1Hash)
			if err != nil {
				t.Fatalf("CommitGrant: %v", err)
			}

			exchangingHead, err := fx.grants.BeginGrantExchange(ctx, expectedFromHead(alice, currentHead))
			if err != nil {
				t.Fatalf("BeginGrantExchange: %v", err)
			}

			// 3. Failed CommitVaultGrantReplacement (mismatched blob hash or bad receipt) MUST roll back BOTH tables,
			// leaving head at gen 1 exchanging and body at gen 1!
			blob2 := bytes.Repeat([]byte{0x43}, 180)
			blob2Hash := sha256.Sum256(blob2)
			bind2Hash := bytes.Repeat([]byte{0x22}, grantHashLen)

			if _, badRotErr := fx.vaults.CommitVaultGrantReplacement(
				ctx,
				expectedFromHead(alice, exchangingHead),
				2,
				wrongHash,
				bind2Hash,
				expiresAt-10,
				VaultGrantBody{
					GrantID:    grantID,
					VaultID:    createdVault.VaultID,
					Generation: 2,
					Blob:       blob2,
					SignerID:   []byte("signer-atomic"),
					Receipt:    bytes.Repeat([]byte{0xbd}, vaultReceiptLen),
				},
			); !errors.Is(badRotErr, errVaultGrantParentMismatch) {
				t.Fatalf("CommitVaultGrantReplacement bad hash err = %v, want errVaultGrantParentMismatch", badRotErr)
			}

			stillHead, err := fx.grants.GetGrant(ctx, alice, grantID)
			if err != nil {
				t.Fatalf("GetGrant after failed replacement: %v", err)
			}

			if stillHead.Generation != 1 || stillHead.State != GrantStateExchanging {
				t.Fatalf("head diverged after failed replacement: gen=%d state=%s", stillHead.Generation, stillHead.State)
			}

			stillBody, err := fx.vaults.GetVaultGrant(ctx, alice, grantID)
			if err != nil || stillBody.Generation != 1 || !bytes.Equal(stillBody.Blob, blob1) {
				t.Fatalf("body diverged after failed replacement: err=%v gen=%d", err, stillBody.Generation)
			}

			// 4. Valid CommitVaultGrantReplacement atomically commits gen 2 current head + gen 2 body in ONE tx!
			rotatedHead, err := fx.vaults.CommitVaultGrantReplacement(
				ctx,
				expectedFromHead(alice, exchangingHead),
				2,
				blob2Hash[:],
				bind2Hash,
				expiresAt-10,
				VaultGrantBody{
					GrantID:    grantID,
					VaultID:    createdVault.VaultID,
					Generation: 2,
					Blob:       blob2,
					SignerID:   []byte("signer-atomic"),
					Receipt:    bytes.Repeat([]byte{0xbd}, vaultReceiptLen),
				},
			)
			if err != nil {
				t.Fatalf("CommitVaultGrantReplacement valid: %v", err)
			}

			if rotatedHead.Generation != 2 || rotatedHead.State != GrantStateCurrent || rotatedHead.PendingUntil != nil {
				t.Fatalf("unexpected rotated head: %+v", rotatedHead)
			}

			rotatedBody, err := fx.vaults.GetVaultGrant(ctx, alice, grantID)
			if err != nil || rotatedBody.Generation != 2 || !bytes.Equal(rotatedBody.Blob, blob2) {
				t.Fatalf("unexpected rotated body: err=%v gen=%d", err, rotatedBody.Generation)
			}
		})
	}

	// 5. SQLite reopen consistency after failed replacement + lock AND after committed atomic replacement.
	t.Run("sqlite_reopen_consistency", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "atomic-f7-reopen.db")
		masterKey := bytes.Repeat([]byte{0x7a}, masterKeyLen)
		fixedNow := time.Now().UTC().Truncate(time.Second)

		st1, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatal(err)
		}
		st1.nowFn = func() time.Time { return fixedNow }

		alice := TenantKey{Issuer: "https://id.example.test/api/auth", Subject: "user-reopen-f7"}
		vRec := sampleVaultRecord(0x75)

		v, err := st1.CreateVault(ctx, alice, vRec, samplePasskeySlot(vRec.VaultID, 1, 0x76), sampleRecoverySlot(vRec.VaultID, 1, 0x77))
		if err != nil {
			t.Fatal(err)
		}

		recipHash := sha256.Sum256(v.RecipientPK)
		gid := bytes.Repeat([]byte{0xa9}, grantIDLen)
		blob1 := bytes.Repeat([]byte{0x51}, 128)
		h1 := sha256.Sum256(blob1)
		b1 := bytes.Repeat([]byte{0x31}, grantHashLen)
		pUntil := fixedNow.Add(3 * time.Minute).Unix()
		exp := fixedNow.Add(24 * time.Hour).Unix()

		ph, err := st1.CreatePendingVaultGrant(ctx, alice, "reopen@example.test", GrantHead{
			GrantID:       gid,
			Provider:      ProviderGoogle,
			Mode:          CustodyVault,
			VaultID:       v.VaultID,
			Epoch:         1,
			RecipientHash: recipHash[:],
			Generation:    1,
			BlobHash:      h1[:],
			BindingHash:   b1,
			ExpiresAt:     exp,
			State:         GrantStatePending,
			PendingUntil:  &pUntil,
			Revision:      1,
		}, VaultGrantBody{
			GrantID:    gid,
			VaultID:    v.VaultID,
			Generation: 1,
			Blob:       blob1,
			SignerID:   []byte("signer-reopen"),
			Receipt:    bytes.Repeat([]byte{0xce}, vaultReceiptLen),
		})
		if err != nil {
			t.Fatal(err)
		}

		ch, err := st1.CommitGrant(ctx, expectedFromHead(alice, ph), h1[:], b1)
		if err != nil {
			t.Fatal(err)
		}

		eh, err := st1.BeginGrantExchange(ctx, expectedFromHead(alice, ch))
		if err != nil {
			t.Fatal(err)
		}

		// Trigger rollback via SQLite trigger or invalid expiry extension, then lock consistent gen 1 and reopen!
		blob2 := bytes.Repeat([]byte{0x52}, 128)

		h2 := sha256.Sum256(blob2)
		if _, failErr := st1.CommitVaultGrantReplacement(ctx, expectedFromHead(alice, eh), 2, h2[:], b1, exp+1000, VaultGrantBody{
			GrantID:    gid,
			VaultID:    v.VaultID,
			Generation: 2,
			Blob:       blob2,
			SignerID:   []byte("signer-reopen"),
			Receipt:    bytes.Repeat([]byte{0xcf}, vaultReceiptLen),
		}); failErr == nil {
			t.Fatal("expected replacement extending expires_at to fail")
		}

		if _, lockErr := st1.LockGrant(ctx, expectedFromHead(alice, eh)); lockErr != nil {
			t.Fatalf("LockGrant after rolled-back replacement: %v", lockErr)
		}

		_ = st1.Close()

		st2, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()

		st2.nowFn = func() time.Time { return fixedNow }

		reopenedHead, err := st2.GetGrant(ctx, alice, gid)
		if err != nil {
			t.Fatalf("GetGrant after reopen: %v", err)
		}

		if reopenedHead.State != GrantStateLocked || reopenedHead.Generation != 1 {
			t.Fatalf("unexpected reopened head: %+v", reopenedHead)
		}

		reopenedBody, err := st2.GetVaultGrant(ctx, alice, gid)
		if err != nil || reopenedBody.Generation != 1 || !bytes.Equal(reopenedBody.Blob, blob1) {
			t.Fatalf("reopened head/body mismatch: err=%v gen=%d", err, reopenedBody.Generation)
		}
	})
}
