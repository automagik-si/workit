package mcp

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestArtifactStore_PermissionsLifecycleAndTenantIsolation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	store, err := newArtifactStore(artifactStoreConfig{
		TTL:          30 * time.Minute,
		ReapInterval: time.Hour,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	dirInfo, err := os.Stat(store.workDir())
	if err != nil {
		t.Fatalf("stat artifact dir: %v", err)
	}

	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("expected artifact dir mode 0700, got %04o", got)
	}

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "bob"}
	payload := []byte("confidential contract bytes")
	wantSum := sha256.Sum256(payload)

	meta, err := store.Put(tenantA, artifactPutParams{
		Account:        "alice@example.com",
		Provider:       ProviderGoogle,
		SourceOp:       "workit_artifact_fetch:drive",
		SourceID:       "file-123",
		SourceRevision: "rev-7",
		Filename:       "../../evil/contract.docx",
		MimeType:       docxMimeType,
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	if !isValidArtifactID(meta.ID) {
		t.Fatalf("unexpected artifact ID format: %q", meta.ID)
	}

	if !meta.Immutable {
		t.Fatalf("expected immutable=true")
	}

	if meta.Filename != "contract.docx" {
		t.Fatalf("expected sanitized filename contract.docx, got %q", meta.Filename)
	}

	if meta.SHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("sha256 mismatch: got %q", meta.SHA256)
	}

	if meta.SizeBytes != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", meta.SizeBytes, len(payload))
	}

	gotMeta, filePath, release, err := store.OpenVerified(tenantA, meta.ID)
	if err != nil {
		t.Fatalf("OpenVerified tenantA: %v", err)
	}

	if gotMeta.ID != meta.ID || gotMeta.SourceRevision != "rev-7" {
		release()
		t.Fatalf("unexpected meta: %+v", gotMeta)
	}

	fileInfo, err := os.Stat(filePath)
	if err != nil {
		release()
		t.Fatalf("stat artifact file: %v", err)
	}

	if got := fileInfo.Mode().Perm(); got != 0o600 {
		release()
		t.Fatalf("expected artifact file mode 0600, got %04o", got)
	}

	release()

	// Cross-tenant access MUST fail with not found (never leaking existence).
	if _, _, _, crossErr := store.OpenVerified(tenantB, meta.ID); !errors.Is(crossErr, errArtifactNotFound) {
		t.Fatalf("expected errArtifactNotFound for tenantB, got %v", crossErr)
	}

	// Tampering with on-disk bytes MUST be caught by SHA-256 verification.
	if err := os.WriteFile(filePath, []byte("tampered bytes!!!!!!!!!!!!!"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}

	if _, _, _, intErr := store.OpenVerified(tenantA, meta.ID); !errors.Is(intErr, errArtifactIntegrity) {
		t.Fatalf("expected errArtifactIntegrity after tamper, got %v", intErr)
	}

	// Close cleans up ephemeral owned temp directory.
	ephemeralDir := store.workDir()
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, statErr := os.Stat(ephemeralDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected ephemeral dir %s to be removed on Close, statErr=%v", ephemeralDir, statErr)
	}

	// Idempotent Close.
	if err := store.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestArtifactStore_OversizeAndPerTenantQuotasAndExpiry(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	clock := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return clock
	}

	// 1. Default 16 MiB + 1 oversize check.
	defaultStore, err := newArtifactStore(artifactStoreConfig{
		Dir:          t.TempDir(),
		ReapInterval: time.Hour,
		Now:          nowFn,
	})
	if err != nil {
		t.Fatalf("newArtifactStore default: %v", err)
	}

	defer func() { _ = defaultStore.Close() }()

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "bob"}

	oversize := bytes.Repeat([]byte("a"), maxArtifactBytes+1)
	if _, putErr := defaultStore.Put(tenantA, artifactPutParams{Filename: "huge.bin"}, bytes.NewReader(oversize)); !errors.Is(putErr, errArtifactTooLarge) {
		t.Fatalf("expected errArtifactTooLarge for 16 MiB + 1, got %v", putErr)
	}

	// Verify no leftover temp files in artifact dir after oversize rejection.
	entries, err := os.ReadDir(defaultStore.workDir())
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	if len(entries) != 0 {
		t.Fatalf("expected 0 leftover files after oversize rejection, got %d", len(entries))
	}

	// 2. Count quota (32 per tenant) + independent tenant B quota.
	for i := 0; i < maxArtifactsPerTenant; i++ {
		if _, putErr := defaultStore.Put(tenantA, artifactPutParams{
			Filename: fmt.Sprintf("doc-%d.bin", i),
		}, strings.NewReader("ok")); putErr != nil {
			t.Fatalf("Put %d: %v", i, putErr)
		}
	}

	if _, putErr := defaultStore.Put(tenantA, artifactPutParams{Filename: "overflow.bin"}, strings.NewReader("ok")); !errors.Is(putErr, errArtifactQuotaExceeded) {
		t.Fatalf("expected errArtifactQuotaExceeded on 33rd artifact, got %v", putErr)
	}

	// Tenant B is unaffected by Tenant A's quota.
	if _, putErr := defaultStore.Put(tenantB, artifactPutParams{Filename: "bob.bin"}, strings.NewReader("ok")); putErr != nil {
		t.Fatalf("tenantB Put should succeed independently: %v", putErr)
	}

	// Advance clock past TTL (30m) -> expired artifacts evicted lazily on next Put!
	clockMu.Lock()
	clock = clock.Add(31 * time.Minute)

	clockMu.Unlock()

	freshMeta, err := defaultStore.Put(tenantA, artifactPutParams{Filename: "after-ttl.bin"}, strings.NewReader("fresh"))
	if err != nil {
		t.Fatalf("Put after TTL expiry should evict expired and succeed, got %v", err)
	}

	// 3. Per-tenant byte quota enforcement.
	byteStore, err := newArtifactStore(artifactStoreConfig{
		Dir:                t.TempDir(),
		TTL:                5 * time.Minute,
		ReapInterval:       time.Hour,
		MaxArtifactBytes:   100,
		MaxTenantArtifacts: 10,
		MaxTenantBytes:     150,
		Now:                nowFn,
	})
	if err != nil {
		t.Fatalf("newArtifactStore byteStore: %v", err)
	}

	defer func() { _ = byteStore.Close() }()

	if _, putErr := byteStore.Put(tenantA, artifactPutParams{Filename: "one.bin"}, bytes.NewReader(bytes.Repeat([]byte("x"), 100))); putErr != nil {
		t.Fatalf("byteStore Put 1: %v", putErr)
	}

	if _, putErr := byteStore.Put(tenantA, artifactPutParams{Filename: "two.bin"}, bytes.NewReader(bytes.Repeat([]byte("y"), 51))); !errors.Is(putErr, errArtifactQuotaExceeded) {
		t.Fatalf("expected errArtifactQuotaExceeded on byte quota, got %v", putErr)
	}

	// Verify freshMeta is still readable before expiry, then expires lazily.
	_, _, rel, err := defaultStore.OpenVerified(tenantA, freshMeta.ID)
	if err != nil {
		t.Fatalf("OpenVerified freshMeta: %v", err)
	}

	rel()

	clockMu.Lock()
	clock = clock.Add(31 * time.Minute)

	clockMu.Unlock()

	if _, _, _, err := defaultStore.OpenVerified(tenantA, freshMeta.ID); !errors.Is(err, errArtifactNotFound) {
		t.Fatalf("expected errArtifactNotFound after TTL expiry, got %v", err)
	}
}

func TestArtifactStore_BackgroundReaperAndPurgeAccount(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	clock := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return clock
	}

	dir := t.TempDir()

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		TTL:          5 * time.Minute,
		ReapInterval: 10 * time.Millisecond,
		Now:          nowFn,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}

	meta1, err := store.Put(tenantA, artifactPutParams{
		Account:  "Alice@Example.com",
		Provider: ProviderGoogle,
		Filename: "one.docx",
	}, strings.NewReader("payload-1"))
	if err != nil {
		t.Fatalf("Put 1: %v", err)
	}

	meta2, err := store.Put(tenantA, artifactPutParams{
		Account:       "alice@example.com",
		Provider:      ProviderGoogle,
		Filename:      "one-redlined.docx",
		DerivedFromID: meta1.ID,
	}, strings.NewReader("payload-2"))
	if err != nil {
		t.Fatalf("Put 2: %v", err)
	}

	metaOtherAcct, err := store.Put(tenantA, artifactPutParams{
		Account:  "work@example.com",
		Provider: ProviderGoogle,
		Filename: "other.docx",
	}, strings.NewReader("payload-3"))
	if err != nil {
		t.Fatalf("Put 3: %v", err)
	}

	// Hold an open reference on meta1 while purging account to verify deferred unlink.
	_, path1, rel1, err := store.OpenVerified(tenantA, meta1.ID)
	if err != nil {
		t.Fatalf("OpenVerified meta1: %v", err)
	}

	purged := store.PurgeAccount(tenantA, ProviderGoogle, "alice@example.com")
	if purged != 2 {
		t.Fatalf("expected 2 purged artifacts, got %d", purged)
	}

	// File stays readable until active reader calls release().
	if _, statErr := os.Stat(path1); statErr != nil {
		rel1()
		t.Fatalf("expected file to remain until release(), got %v", statErr)
	}

	rel1()

	if _, statErr := os.Stat(path1); !os.IsNotExist(statErr) {
		t.Fatalf("expected deferred unlink after release(), got %v", statErr)
	}

	if _, _, _, openErr := store.OpenVerified(tenantA, meta2.ID); !errors.Is(openErr, errArtifactNotFound) {
		t.Fatalf("expected derived artifact to be purged, got %v", openErr)
	}

	// Other account's artifact remains intact until TTL reaper runs.
	_, otherPath, relOther, err := store.OpenVerified(tenantA, metaOtherAcct.ID)
	if err != nil {
		t.Fatalf("expected other account artifact to survive purge, got %v", err)
	}

	relOther()

	// Advance clock and wait for background reaper to delete otherPath from disk.
	clockMu.Lock()
	clock = clock.Add(10 * time.Minute)

	clockMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(otherPath); os.IsNotExist(statErr) {
			return
		}

		time.Sleep(15 * time.Millisecond)
	}

	t.Fatalf("background reaper did not remove expired artifact file %s", otherPath)
}

func TestValidateDOCXZipSafety_RejectsZipSlipBombAndEntryOverflow(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	// 1. Zip-slip traversal path.
	slipPath := filepath.Join(tmpDir, "slip.docx")
	writeCustomZip(t, slipPath, func(zw *zip.Writer) {
		w, err := zw.Create("word/../../etc/passwd")
		if err != nil {
			t.Fatalf("create slip entry: %v", err)
		}

		_, _ = w.Write([]byte("root:x:0:0"))
	})

	if err := validateDOCXZipSafety(slipPath); !errors.Is(err, errDOCXUnsafeArchive) {
		t.Fatalf("expected errDOCXUnsafeArchive for zip-slip, got %v", err)
	}

	// 2. Absolute path entry.
	absPath := filepath.Join(tmpDir, "abs.docx")
	writeCustomZip(t, absPath, func(zw *zip.Writer) {
		w, err := zw.Create("/etc/shadow")
		if err != nil {
			t.Fatalf("create abs entry: %v", err)
		}

		_, _ = w.Write([]byte("nope"))
	})

	if err := validateDOCXZipSafety(absPath); !errors.Is(err, errDOCXUnsafeArchive) {
		t.Fatalf("expected errDOCXUnsafeArchive for absolute path, got %v", err)
	}

	// 3. Too many ZIP entries (> 1000).
	manyPath := filepath.Join(tmpDir, "many.docx")
	writeCustomZip(t, manyPath, func(zw *zip.Writer) {
		for i := 0; i <= maxDOCXZipEntries; i++ {
			w, err := zw.Create(fmt.Sprintf("word/p%d.xml", i))
			if err != nil {
				t.Fatalf("create entry %d: %v", i, err)
			}

			_, _ = w.Write([]byte("x"))
		}
	})

	if err := validateDOCXZipSafety(manyPath); !errors.Is(err, errDOCXUnsafeArchive) {
		t.Fatalf("expected errDOCXUnsafeArchive for >%d entries, got %v", maxDOCXZipEntries, err)
	}

	// 4. ZIP bomb (small compressed size, > 64 MiB uncompressed size).
	bombPath := filepath.Join(tmpDir, "bomb.docx")
	writeCustomZip(t, bombPath, func(zw *zip.Writer) {
		w, err := zw.Create("word/document.xml")
		if err != nil {
			t.Fatalf("create bomb entry: %v", err)
		}

		chunk := make([]byte, 1<<20) // 1 MiB of zeros compresses to ~1 KiB
		for i := 0; i < 65; i++ {
			if _, err := w.Write(chunk); err != nil {
				t.Fatalf("write bomb chunk %d: %v", i, err)
			}
		}
	})

	if err := validateDOCXZipSafety(bombPath); !errors.Is(err, errDOCXUnsafeArchive) {
		t.Fatalf("expected errDOCXUnsafeArchive for zip bomb, got %v", err)
	}
}

func writeCustomZip(t *testing.T, dst string, fn func(zw *zip.Writer)) {
	t.Helper()

	f, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create zip %s: %v", dst, err)
	}

	zw := zip.NewWriter(f)
	fn(zw)

	if err := zw.Close(); err != nil {
		_ = f.Close()

		t.Fatalf("close zip writer: %v", err)
	}

	if err := f.Close(); err != nil {
		t.Fatalf("close zip file: %v", err)
	}
}
