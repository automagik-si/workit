package grantclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

type fakeSeedStore struct {
	mu       sync.Mutex
	osBacked bool
	name     string
	items    map[string][]byte
}

func newFakeOSSeedStore() *fakeSeedStore {
	return &fakeSeedStore{
		osBacked: true,
		name:     "test-os-keychain",
		items:    make(map[string][]byte),
	}
}

func (f *fakeSeedStore) IsOSBacked() bool    { return f.osBacked }
func (f *fakeSeedStore) BackendName() string { return f.name }

func (f *fakeSeedStore) PutSeed(key string, seed32 []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.osBacked {
		return ErrUnsupportedSecretStore
	}

	f.items[key] = bytes.Clone(seed32)

	return nil
}

func (f *fakeSeedStore) GetSeed(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.osBacked {
		return nil, ErrUnsupportedSecretStore
	}

	v, ok := f.items[key]
	if !ok {
		return nil, ErrRecordNotFound
	}

	return bytes.Clone(v), nil
}

func (f *fakeSeedStore) DeleteSeed(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.items, key)

	return nil
}

func testFixedBytes(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}

	return out
}

func TestStoreRefusesNonOSBackedSeedStore(t *testing.T) {
	t.Parallel()

	plaintextStore := &fakeSeedStore{osBacked: false, name: "file", items: make(map[string][]byte)}
	if _, err := NewStore(t.TempDir(), plaintextStore); !errors.Is(err, ErrUnsupportedSecretStore) {
		t.Fatalf("NewStore(file) = %v, want ErrUnsupportedSecretStore", err)
	}

	if _, err := NewStore(t.TempDir(), nil); !errors.Is(err, ErrUnsupportedSecretStore) {
		t.Fatalf("NewStore(nil) = %v, want ErrUnsupportedSecretStore", err)
	}
}

func TestStoreAtomicSaveLockAndNoSeedOnDisk(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	seeds := newFakeOSSeedStore()

	st, err := NewStore(dir, seeds)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	priv, pub, err := grantseal.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	seed, err := priv.SeedBytes()
	if err != nil {
		t.Fatalf("SeedBytes: %v", err)
	}

	grantID := testFixedBytes(0x11, grantseal.IDSize)
	const (
		resURL = "https://workit.example.test"
		issuer = "https://id.example.test"
		subj   = "alice-store"
	)

	if saveErr := st.SaveSeed(resURL, issuer, subj, grantID, seed); saveErr != nil {
		t.Fatalf("SaveSeed: %v", saveErr)
	}

	loadedPriv, err := st.LoadPrivateKey(resURL, issuer, subj, grantID)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}

	if !loadedPriv.PublicKey().Equal(pub) {
		t.Fatal("derived public key mismatch after SaveSeed/LoadPrivateKey")
	}

	signerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0x22, ed25519.SeedSize))
	binding := grantseal.GrantBinding{
		Environment:        "test",
		ResourceURL:        resURL,
		Issuer:             issuer,
		Subject:            subj,
		Mode:               grantseal.ModeClient,
		GrantID:            grantID,
		Generation:         1,
		Provider:           "google",
		Account:            "alice@example.test",
		RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		ConfirmedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		OwnerPublicKeyHash: pub.Digest(),
		IssuedAt:           uint64(time.Now().Unix()),
		ExpiresAt:          uint64(time.Now().Add(time.Hour).Unix()),
	}

	blob, dek, err := grantseal.SealGrant(pub, binding, []byte("tok-aaa-1"))
	if err != nil {
		t.Fatalf("SealGrant: %v", err)
	}
	defer clear(dek)

	receipt, err := grantseal.SignReceipt(signerPriv, []byte("guest-k1"), blob)
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	blobDigest := sha256.Sum256(blob)

	bindingDigest, err := binding.BindingDigest()
	if err != nil {
		t.Fatalf("BindingDigest: %v", err)
	}

	rec := GrantRecord{
		Version:     grantRecordSchemaVersion,
		Environment: binding.Environment,
		ResourceURL: resURL,
		Issuer:      issuer,
		Subject:     subj,
		GrantID:     grantID,
		Generation:  1,
		Provider:    "google",
		Account:     "alice@example.test",
		Blob:        blob,
		SignerID:    receipt.SignerID,
		Receipt:     receipt.Signature,
		BlobHash:    blobDigest[:],
		BindingHash: bindingDigest[:],
		ExpiresAt:   binding.ExpiresAt,
		PendingAck:  true,
	}

	// Saving without holding lock must fail.
	if lockErr := st.SaveRecordLocked(nil, rec); !errors.Is(lockErr, ErrLockRequired) {
		t.Fatalf("SaveRecordLocked(nil) = %v, want ErrLockRequired", lockErr)
	}

	lock, err := st.LockGrant(ctx, resURL, issuer, subj, grantID)
	if err != nil {
		t.Fatalf("LockGrant: %v", err)
	}

	// Concurrent second lock with short timeout must block/fail while first lock is held.
	shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()

	if _, secondErr := st.LockGrant(shortCtx, resURL, issuer, subj, grantID); secondErr == nil {
		t.Fatal("expected second exclusive flock to block until deadline")
	}

	if saveErr := st.SaveRecordLocked(lock, rec); saveErr != nil {
		t.Fatalf("SaveRecordLocked gen 1: %v", saveErr)
	}

	// Verify file permissions are 0600 and neither raw seed nor DEK nor refresh token appears on disk.
	info, err := os.Stat(lock.recordPath)
	if err != nil {
		t.Fatalf("stat record: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("record permissions = %o, want 0600", info.Mode().Perm())
	}

	rawOnDisk, err := os.ReadFile(lock.recordPath)
	if err != nil {
		t.Fatalf("read record file: %v", err)
	}

	if bytes.Contains(rawOnDisk, seed) || bytes.Contains(rawOnDisk, dek) || bytes.Contains(rawOnDisk, []byte("tok-aaa-1")) {
		t.Fatal("raw seed, DEK, or refresh token leaked onto local grant disk file")
	}

	// Advance to generation 2, then verify generation 1 rollback is refused.
	rec2 := rec
	rec2.Generation = 2

	rec2.PendingAck = false
	if save2Err := st.SaveRecordLocked(lock, rec2); save2Err != nil {
		t.Fatalf("SaveRecordLocked gen 2: %v", save2Err)
	}

	if rbErr := st.SaveRecordLocked(lock, rec); !errors.Is(rbErr, ErrGenerationRollback) {
		t.Fatalf("rollback gen 2 -> 1 = %v, want ErrGenerationRollback", rbErr)
	}

	loaded, err := st.LoadRecord(resURL, issuer, subj, grantID)
	if err != nil {
		t.Fatalf("LoadRecord: %v", err)
	}

	if loaded.Generation != 2 || loaded.PendingAck {
		t.Fatalf("loaded record = gen %d pending=%v, want gen 2 pending=false", loaded.Generation, loaded.PendingAck)
	}

	list, err := st.ListRecords(resURL, issuer, subj)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListRecords = (%d, %v), want (1, nil)", len(list), err)
	}

	if delErr := st.DeleteRecordLocked(lock); delErr != nil {
		t.Fatalf("DeleteRecordLocked: %v", delErr)
	}

	_ = lock.Unlock()

	if _, loadErr := st.LoadRecord(resURL, issuer, subj, grantID); !errors.Is(loadErr, ErrRecordNotFound) {
		t.Fatalf("LoadRecord after delete = %v, want ErrRecordNotFound", loadErr)
	}

	if _, keyErr := st.LoadPrivateKey(resURL, issuer, subj, grantID); keyErr == nil {
		t.Fatal("expected LoadPrivateKey to fail after DeleteRecordLocked")
	}

	// Verify directory permissions are 0700.
	dirInfo, err := os.Stat(filepath.Dir(lock.recordPath))
	if err != nil {
		t.Fatalf("stat owner dir: %v", err)
	}

	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("owner dir permissions = %o, want 0700", dirInfo.Mode().Perm())
	}
}
