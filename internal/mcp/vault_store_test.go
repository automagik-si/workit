package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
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

			// Create a client-mode grant head and prove PutVaultGrant REFUSES it!
			clientBlob := bytes.Repeat([]byte{0xaa}, 128)
			clientBlobHash := sha256.Sum256(clientBlob)
			clientGrantID := bytes.Repeat([]byte{0xc1}, grantIDLen)

			if _, cErr := fx.grants.CreatePendingGrant(ctx, alice, "client@example.test", GrantHead{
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
			}); cErr != nil {
				t.Fatalf("CreatePendingGrant client: %v", cErr)
			}

			if putClientErr := fx.vaults.PutVaultGrant(ctx, alice, 1, VaultGrantBody{
				GrantID:    clientGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       clientBlob,
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(putClientErr, errVaultGrantModeMismatch) {
				t.Fatalf("PutVaultGrant on client-mode head err = %v, want errVaultGrantModeMismatch", putClientErr)
			}

			// Create a vault-mode grant head and insert body.
			vaultBlob1 := bytes.Repeat([]byte{0xbb}, 256)
			vaultBlob1Hash := sha256.Sum256(vaultBlob1)
			vaultGrantID := bytes.Repeat([]byte{0xd1}, grantIDLen)

			head, err := fx.grants.CreatePendingGrant(ctx, alice, "vault@example.test", GrantHead{
				GrantID:       vaultGrantID,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: bytes.Repeat([]byte{0x04}, grantHashLen),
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

			// Mismatched blob hash must fail.
			if misErr := fx.vaults.PutVaultGrant(ctx, alice, 1, VaultGrantBody{
				GrantID:    vaultGrantID,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       bytes.Repeat([]byte{0xbc}, 256),
				SignerID:   []byte("signer-1"),
				Receipt:    bytes.Repeat([]byte{0xee}, vaultReceiptLen),
			}); !errors.Is(misErr, errVaultGrantParentMismatch) {
				t.Fatalf("PutVaultGrant mismatched hash err = %v, want errVaultGrantParentMismatch", misErr)
			}

			// Matching vault grant body succeeds.
			if putErr := fx.vaults.PutVaultGrant(ctx, alice, 1, VaultGrantBody{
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
			head, err = fx.grants.CommitGrant(ctx, GrantExpected{
				GrantID:       head.GrantID,
				Tenant:        alice,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: head.RecipientHash,
				Generation:    1,
				State:         GrantStatePending,
				Revision:      1,
			}, vaultBlob1Hash[:], head.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant: %v", err)
			}

			head, err = fx.grants.BeginGrantExchange(ctx, GrantExpected{
				GrantID:       head.GrantID,
				Tenant:        alice,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: head.RecipientHash,
				Generation:    1,
				State:         GrantStateCurrent,
				Revision:      head.Revision,
			})
			if err != nil {
				t.Fatalf("BeginGrantExchange: %v", err)
			}

			vaultBlob2 := bytes.Repeat([]byte{0xcc}, 300)
			vaultBlob2Hash := sha256.Sum256(vaultBlob2)

			if _, err = fx.grants.ReplaceGrantCurrent(ctx, GrantExpected{
				GrantID:       head.GrantID,
				Tenant:        alice,
				Provider:      ProviderGoogle,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         1,
				RecipientHash: head.RecipientHash,
				Generation:    1,
				State:         GrantStateExchanging,
				Revision:      head.Revision,
			}, 2, vaultBlob2Hash[:], head.BindingHash); err != nil {
				t.Fatalf("ReplaceGrantCurrent: %v", err)
			}

			if updErr := fx.vaults.UpdateVaultGrant(ctx, alice, 1, 1, VaultGrantBody{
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

			// ResetVaultEpoch deletes vault heads/bodies, preserves client head, bumps epoch & revision, swaps slots!
			resetRec, err := fx.vaults.ResetVaultEpoch(ctx, VaultResetInput{
				Expected: VaultExpected{
					VaultID:  created.VaultID,
					Tenant:   alice,
					Epoch:    1,
					Revision: 1,
				},
				RecipientPK:  bytes.Repeat([]byte{0x91}, vaultRecipientPKLen),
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

			head2, err := fx.grants.CreatePendingGrant(ctx, alice, "vault2@example.test", GrantHead{
				GrantID:       vaultGrant2,
				Provider:      ProviderM365,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         2,
				RecipientHash: bytes.Repeat([]byte{0x06}, grantHashLen),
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

			if put2Err := fx.vaults.PutVaultGrant(ctx, alice, 2, VaultGrantBody{
				GrantID:    vaultGrant2,
				VaultID:    created.VaultID,
				Generation: 1,
				Blob:       vaultBlob3,
				SignerID:   []byte("signer-2"),
				Receipt:    bytes.Repeat([]byte{0xf1}, vaultReceiptLen),
			}); put2Err != nil {
				t.Fatalf("PutVaultGrant epoch 2: %v", put2Err)
			}

			if delErr := fx.grants.DeleteGrant(ctx, GrantExpected{
				GrantID:       head2.GrantID,
				Tenant:        alice,
				Provider:      ProviderM365,
				Mode:          CustodyVault,
				VaultID:       created.VaultID,
				Epoch:         2,
				RecipientHash: head2.RecipientHash,
				Generation:    1,
				State:         GrantStatePending,
				Revision:      1,
			}); delErr != nil {
				t.Fatalf("DeleteGrant cascade: %v", delErr)
			}

			if _, goneErr := fx.vaults.GetVaultGrant(ctx, alice, vaultGrant2); !errors.Is(goneErr, errVaultGrantNotFound) {
				t.Fatalf("vault grant body must cascade-delete with grant head, got err = %v", goneErr)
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
