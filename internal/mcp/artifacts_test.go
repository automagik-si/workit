package mcp

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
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

	dirInfo, err := os.Stat(store.dir)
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
	}, 0, bytes.NewReader(payload))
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
	ephemeralDir := store.dir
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
	if _, putErr := defaultStore.Put(tenantA, artifactPutParams{Filename: "huge.bin"}, 0, bytes.NewReader(oversize)); !errors.Is(putErr, errArtifactTooLarge) {
		t.Fatalf("expected errArtifactTooLarge for 16 MiB + 1, got %v", putErr)
	}

	// Verify no leftover temp or artifact files in artifact dir after oversize rejection.
	entries, err := os.ReadDir(defaultStore.dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	for _, entry := range entries {
		if isOwnedArtifactEntry(entry) {
			t.Fatalf("expected 0 leftover artifact/temp files after oversize rejection, found %q", entry.Name())
		}
	}

	// 2. Count quota (32 per tenant) + independent tenant B quota.
	for i := 0; i < maxArtifactsPerTenant; i++ {
		if _, putErr := defaultStore.Put(tenantA, artifactPutParams{
			Filename: fmt.Sprintf("doc-%d.bin", i),
		}, 0, strings.NewReader("ok")); putErr != nil {
			t.Fatalf("Put %d: %v", i, putErr)
		}
	}

	if _, putErr := defaultStore.Put(tenantA, artifactPutParams{Filename: "overflow.bin"}, 0, strings.NewReader("ok")); !errors.Is(putErr, errArtifactQuotaExceeded) {
		t.Fatalf("expected errArtifactQuotaExceeded on 33rd artifact, got %v", putErr)
	}

	// Tenant B is unaffected by Tenant A's quota.
	if _, putErr := defaultStore.Put(tenantB, artifactPutParams{Filename: "bob.bin"}, 0, strings.NewReader("ok")); putErr != nil {
		t.Fatalf("tenantB Put should succeed independently: %v", putErr)
	}

	// Advance clock past TTL (30m) -> expired artifacts evicted lazily on next Put!
	clockMu.Lock()
	clock = clock.Add(31 * time.Minute)

	clockMu.Unlock()

	freshMeta, err := defaultStore.Put(tenantA, artifactPutParams{Filename: "after-ttl.bin"}, 0, strings.NewReader("fresh"))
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

	if _, putErr := byteStore.Put(tenantA, artifactPutParams{Filename: "one.bin"}, 0, bytes.NewReader(bytes.Repeat([]byte("x"), 100))); putErr != nil {
		t.Fatalf("byteStore Put 1: %v", putErr)
	}

	if _, putErr := byteStore.Put(tenantA, artifactPutParams{Filename: "two.bin"}, 0, bytes.NewReader(bytes.Repeat([]byte("y"), 51))); !errors.Is(putErr, errArtifactQuotaExceeded) {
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
	}, 0, strings.NewReader("payload-1"))
	if err != nil {
		t.Fatalf("Put 1: %v", err)
	}

	meta2, err := store.Put(tenantA, artifactPutParams{
		Account:       "alice@example.com",
		Provider:      ProviderGoogle,
		Filename:      "one-redlined.docx",
		DerivedFromID: meta1.ID,
	}, 0, strings.NewReader("payload-2"))
	if err != nil {
		t.Fatalf("Put 2: %v", err)
	}

	metaOtherAcct, err := store.Put(tenantA, artifactPutParams{
		Account:  "work@example.com",
		Provider: ProviderGoogle,
		Filename: "other.docx",
	}, 0, strings.NewReader("payload-3"))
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

	// 5. Non-traversing interior backslash (word\document.xml) MUST be rejected.
	backslashPath := filepath.Join(tmpDir, "backslash.docx")
	writeCustomZip(t, backslashPath, func(zw *zip.Writer) {
		w, err := zw.Create(`word\document.xml`)
		if err != nil {
			t.Fatalf("create backslash entry: %v", err)
		}

		_, _ = w.Write([]byte("<w:document/>"))
	})

	if err := validateDOCXZipSafety(backslashPath); !errors.Is(err, errDOCXUnsafeArchive) {
		t.Fatalf("expected errDOCXUnsafeArchive for interior backslash path, got %v", err)
	}
}

type blockingReader struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	data    *bytes.Reader
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})

	n, err := b.data.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}

		return n, fmt.Errorf("blocking reader read: %w", err)
	}

	return n, nil
}

func TestArtifactStore_DelayedPutRacingWithPurgeAccountIsRejected(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	gen := store.CaptureGeneration(tenantA, ProviderGoogle, "alice@example.com")

	reader := &blockingReader{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		data:    bytes.NewReader([]byte("secret-document-bytes")),
	}

	type putResult struct {
		meta artifactMeta
		err  error
	}

	resCh := make(chan putResult, 1)

	go func() {
		m, putErr := store.Put(tenantA, artifactPutParams{
			Account:  "alice@example.com",
			Provider: ProviderGoogle,
			Filename: "contract.docx",
			MimeType: docxMimeType,
		}, gen, reader)
		resCh <- putResult{meta: m, err: putErr}
	}()

	<-reader.entered

	// Purge account while Put is in-flight.
	store.PurgeAccount(tenantA, ProviderGoogle, "alice@example.com")

	// Let Put resume and attempt to publish.
	close(reader.release)

	res := <-resCh
	if !errors.Is(res.err, errArtifactAccountRevoked) {
		t.Fatalf("expected errArtifactAccountRevoked for late Put after purge, got meta=%+v err=%v", res.meta, res.err)
	}

	// Verify no owned artifact or temp files leaked on disk.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	for _, entry := range entries {
		if isOwnedArtifactEntry(entry) {
			t.Fatalf("unexpected leftover artifact/temp entry %q after revoked Put", entry.Name())
		}
	}

	// Subsequent Put capturing the new generation after reconnect succeeds.
	newGen := store.CaptureGeneration(tenantA, ProviderGoogle, "alice@example.com")
	if newGen <= gen {
		t.Fatalf("expected generation to advance after purge: before=%d after=%d", gen, newGen)
	}

	fresh, err := store.Put(tenantA, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "fresh.docx",
		MimeType: docxMimeType,
	}, newGen, strings.NewReader("fresh-bytes"))
	if err != nil {
		t.Fatalf("Put with fresh generation failed: %v", err)
	}

	_, _, rel, err := store.OpenVerified(tenantA, fresh.ID)
	if err != nil {
		t.Fatalf("OpenVerified fresh artifact failed: %v", err)
	}

	rel()
}

func TestArtifactStore_StartupReclaimAndExclusiveDirectoryLock(t *testing.T) {
	t.Parallel()

	parentDir := t.TempDir()

	siblingDB := filepath.Join(parentDir, "mcp_tokens.db")
	if err := os.WriteFile(siblingDB, []byte("sqlite-db-placeholder"), 0o600); err != nil {
		t.Fatalf("write sibling db: %v", err)
	}

	artDir := filepath.Join(parentDir, "artifacts")
	if err := os.MkdirAll(artDir, 0o700); err != nil {
		t.Fatalf("mkdir artDir: %v", err)
	}

	// Seed pre-existing marker + abandoned files from a simulated crashed process plus an unrelated user file.
	if err := os.WriteFile(filepath.Join(artDir, artifactMarkerFilename), []byte("workit-artifact-store-v1\n"), 0o600); err != nil {
		t.Fatalf("seed marker: %v", err)
	}

	staleArt := filepath.Join(artDir, "art_0123456789abcdef0123456789abcdef.bin")
	staleTmp := filepath.Join(artDir, ".art-tmp-1234567890")
	staleWork := filepath.Join(artDir, ".docx-work-1234567890")
	unrelatedFile := filepath.Join(artDir, "keep-user-notes.txt")

	for _, p := range []string{staleArt, staleTmp, unrelatedFile} {
		if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}

	if err := os.MkdirAll(staleWork, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", staleWork, err)
	}

	if err := os.WriteFile(filepath.Join(staleWork, "work.docx"), []byte("stale"), 0o600); err != nil {
		t.Fatalf("seed nested %s: %v", staleWork, err)
	}

	// (a) Starting store reclaims abandoned store files while preserving unrelated files & sibling DB.
	store1, err := newArtifactStore(artifactStoreConfig{
		Dir:          artDir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore store1: %v", err)
	}

	for _, gone := range []string{staleArt, staleTmp, staleWork} {
		if _, statErr := os.Stat(gone); !os.IsNotExist(statErr) {
			t.Fatalf("expected abandoned entry %s to be reclaimed on startup, statErr=%v", gone, statErr)
		}
	}

	if _, statErr := os.Stat(filepath.Join(artDir, artifactMarkerFilename)); statErr != nil {
		t.Fatalf("expected marker file %s to exist, got %v", artifactMarkerFilename, statErr)
	}

	if _, statErr := os.Stat(unrelatedFile); statErr != nil {
		t.Fatalf("expected unrelated user file to be preserved, got %v", statErr)
	}

	if _, statErr := os.Stat(siblingDB); statErr != nil {
		t.Fatalf("expected sibling SQLite DB to be preserved, got %v", statErr)
	}

	// Put a live artifact in store1.
	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}

	liveMeta, err := store1.Put(tenantA, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "live.docx",
	}, 0, strings.NewReader("live-bytes"))
	if err != nil {
		t.Fatalf("store1 Put: %v", err)
	}

	// (b) A second store opening the same locked dir fails and MUST NOT wipe store1's live files!
	store2, err := newArtifactStore(artifactStoreConfig{
		Dir:          artDir,
		ReapInterval: time.Hour,
	})
	if !errors.Is(err, errArtifactDirLocked) {
		if store2 != nil {
			_ = store2.Close()
		}

		t.Fatalf("expected errArtifactDirLocked for second store on locked dir, got %v", err)
	}

	// Verify store1's live artifact is untouched and readable, AND hold a ref across Close().
	_, livePath, relLive, err := store1.OpenVerified(tenantA, liveMeta.ID)
	if err != nil {
		t.Fatalf("store1 OpenVerified after second store attempt: %v", err)
	}

	if closeErr := store1.Close(); closeErr != nil {
		relLive()
		t.Fatalf("store1 Close: %v", closeErr)
	}

	// Live reader's file stays intact until release() is called.
	if _, statErr := os.Stat(livePath); statErr != nil {
		relLive()
		t.Fatalf("expected referenced file to survive Close() until release(), got %v", statErr)
	}

	relLive()

	if _, statErr := os.Stat(livePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected referenced file to be removed after release(), got %v", statErr)
	}

	// After Close() + release(), the lock is released and a restarted store opens cleanly.
	store3, err := newArtifactStore(artifactStoreConfig{
		Dir:          artDir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore store3 after close: %v", err)
	}

	if err := store3.Close(); err != nil {
		t.Fatalf("store3 Close: %v", err)
	}
}

func TestArtifactStore_OwnershipAndCollisionSafetyOnStartupAndClose(t *testing.T) {
	t.Parallel()

	seedCollisionFixtures := func(t *testing.T, dir string) []string {
		t.Helper()

		workInProgress := filepath.Join(dir, "work-in-progress")
		if err := os.MkdirAll(workInProgress, 0o700); err != nil {
			t.Fatalf("mkdir work-in-progress: %v", err)
		}

		outline := filepath.Join(workInProgress, "outline.md")
		tmpNotes := filepath.Join(dir, "tmp-notes.txt")
		artCover := filepath.Join(dir, "art_cover.bin")
		workNotes := filepath.Join(dir, "work-notes.txt")
		fakeWorkFile := filepath.Join(dir, ".docx-work-99999")
		fakeArtDir := filepath.Join(dir, "art_fedcba9876543210fedcba9876543210.bin")
		fakeTmpDir := filepath.Join(dir, ".art-tmp-99999")

		for _, f := range []string{outline, tmpNotes, artCover, workNotes, fakeWorkFile} {
			if err := os.WriteFile(f, []byte("precious user content"), 0o600); err != nil {
				t.Fatalf("write %s: %v", f, err)
			}
		}

		for _, d := range []string{fakeArtDir, fakeTmpDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}

			if err := os.WriteFile(filepath.Join(d, "keep.txt"), []byte("keep"), 0o600); err != nil {
				t.Fatalf("write %s/keep.txt: %v", d, err)
			}
		}

		return []string{
			outline,
			tmpNotes,
			artCover,
			workNotes,
			fakeWorkFile,
			filepath.Join(fakeArtDir, "keep.txt"),
			filepath.Join(fakeTmpDir, "keep.txt"),
		}
	}

	assertAllExist := func(t *testing.T, phase string, paths []string) {
		t.Helper()

		for _, p := range paths {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("%s: expected %s to survive untouched, got %v", phase, p, err)
			}
		}
	}

	assertExactContent := func(t *testing.T, phase string, want map[string]string) {
		t.Helper()

		for p, expected := range want {
			got, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("%s: expected %s to survive untouched, got %v", phase, p, err)
			}

			if string(got) != expected {
				t.Fatalf("%s: content mismatch for %s: got %q want %q", phase, p, string(got), expected)
			}
		}
	}

	// 1. Unmarked dir with pre-existing colliding names MUST fail with errArtifactDirConflict,
	// write no marker, and preserve all files byte-for-byte across repeated open attempts.
	conflictDir := t.TempDir()
	conflictTmp := filepath.Join(conflictDir, ".art-tmp-123")
	conflictWorkDir := filepath.Join(conflictDir, ".docx-work-123")
	conflictWorkFile := filepath.Join(conflictWorkDir, "outline.md")
	conflictArt := filepath.Join(conflictDir, "art_0123456789abcdef0123456789abcdef.bin")

	if err := os.MkdirAll(conflictWorkDir, 0o700); err != nil {
		t.Fatalf("mkdir conflictWorkDir: %v", err)
	}

	conflictWant := map[string]string{
		conflictTmp:      "pre-existing tmp content",
		conflictWorkFile: "# pre-existing outline\n",
		conflictArt:      "pre-existing art bytes",
	}
	for p, content := range conflictWant {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	for attempt := 1; attempt <= 2; attempt++ {
		s, err := newArtifactStore(artifactStoreConfig{Dir: conflictDir, ReapInterval: time.Hour})
		if !errors.Is(err, errArtifactDirConflict) {
			if s != nil {
				_ = s.Close()
			}

			t.Fatalf("attempt %d: expected errArtifactDirConflict, got %v", attempt, err)
		}

		if _, statErr := os.Lstat(filepath.Join(conflictDir, artifactMarkerFilename)); !os.IsNotExist(statErr) {
			t.Fatalf("attempt %d: expected no marker written on conflict, statErr=%v", attempt, statErr)
		}

		assertExactContent(t, fmt.Sprintf("conflict attempt %d", attempt), conflictWant)
	}

	// Invalid marker (wrong content, directory, or symlink) MUST also be rejected untouched.
	for _, tc := range []struct {
		name  string
		setup func(dir string)
	}{
		{
			name: "wrong-content",
			setup: func(dir string) {
				if err := os.WriteFile(filepath.Join(dir, artifactMarkerFilename), []byte("wrong\n"), 0o600); err != nil {
					t.Fatalf("write wrong marker: %v", err)
				}
			},
		},
		{
			name: "directory-marker",
			setup: func(dir string) {
				if err := os.MkdirAll(filepath.Join(dir, artifactMarkerFilename), 0o700); err != nil {
					t.Fatalf("mkdir marker: %v", err)
				}
			},
		},
		{
			name: "symlink-marker",
			setup: func(dir string) {
				target := filepath.Join(dir, "real-marker.txt")
				if err := os.WriteFile(target, []byte(artifactMarkerContent), 0o600); err != nil {
					t.Fatalf("write target: %v", err)
				}

				if err := os.Symlink(target, filepath.Join(dir, artifactMarkerFilename)); err != nil {
					t.Fatalf("symlink marker: %v", err)
				}
			},
		},
	} {
		badDir := t.TempDir()
		tc.setup(badDir)

		s, err := newArtifactStore(artifactStoreConfig{Dir: badDir, ReapInterval: time.Hour})
		if !errors.Is(err, errArtifactDirConflict) {
			if s != nil {
				_ = s.Close()
			}

			t.Fatalf("%s: expected errArtifactDirConflict, got %v", tc.name, err)
		}
	}

	// 2. Clean unmarked dir with unrelated user files claims cleanly, writes valid marker,
	// survives two open/close cycles byte-for-byte intact, and reclaims genuine abandoned entries on reopen.
	cleanDir := t.TempDir()

	cleanWorkInProgress := filepath.Join(cleanDir, "work-in-progress")
	if err := os.MkdirAll(cleanWorkInProgress, 0o700); err != nil {
		t.Fatalf("mkdir work-in-progress: %v", err)
	}

	cleanWant := map[string]string{
		filepath.Join(cleanWorkInProgress, "outline.md"): "outline-v1",
		filepath.Join(cleanDir, "tmp-notes.txt"):         "tmp-notes-v1",
		filepath.Join(cleanDir, "art_cover.bin"):         "cover-bytes",
		filepath.Join(cleanDir, "work-notes.txt"):        "work-notes-v1",
	}
	for p, content := range cleanWant {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	storeA, err := newArtifactStore(artifactStoreConfig{Dir: cleanDir, ReapInterval: time.Hour})
	if err != nil {
		t.Fatalf("newArtifactStore cleanDir cycle 1: %v", err)
	}

	markerBytes, err := os.ReadFile(filepath.Join(cleanDir, artifactMarkerFilename))
	if err != nil || string(markerBytes) != artifactMarkerContent {
		t.Fatalf("expected valid marker content, got %q err=%v", string(markerBytes), err)
	}

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}

	trackedMeta, err := storeA.Put(tenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "tracked.docx",
	}, 0, strings.NewReader("tracked-bytes"))
	if err != nil {
		t.Fatalf("storeA Put: %v", err)
	}

	trackedPath := filepath.Join(cleanDir, trackedMeta.ID+".bin")

	leakedWorkDir, _, err := storeA.createWorkDir()
	if err != nil {
		t.Fatalf("storeA createWorkDir: %v", err)
	}

	if closeErr := storeA.Close(); closeErr != nil {
		t.Fatalf("storeA Close: %v", closeErr)
	}

	for _, gone := range []string{trackedPath, leakedWorkDir} {
		if _, statErr := os.Stat(gone); !os.IsNotExist(statErr) {
			t.Fatalf("expected tracked entry %s removed on Close, statErr=%v", gone, statErr)
		}
	}

	assertExactContent(t, "clean cycle 1 close", cleanWant)

	// Simulate genuine abandoned store files left after a crash before cycle 2 reopen.
	abandonedArt := filepath.Join(cleanDir, "art_0123456789abcdef0123456789abcdef.bin")
	abandonedTmp := filepath.Join(cleanDir, ".art-tmp-12345")
	abandonedWork := filepath.Join(cleanDir, ".docx-work-12345")

	if writeErr := os.WriteFile(abandonedArt, []byte("stale"), 0o600); writeErr != nil {
		t.Fatalf("write abandonedArt: %v", writeErr)
	}

	if writeErr := os.WriteFile(abandonedTmp, []byte("stale"), 0o600); writeErr != nil {
		t.Fatalf("write abandonedTmp: %v", writeErr)
	}

	if mkdirErr := os.MkdirAll(abandonedWork, 0o700); mkdirErr != nil {
		t.Fatalf("mkdir abandonedWork: %v", mkdirErr)
	}

	storeB, err := newArtifactStore(artifactStoreConfig{Dir: cleanDir, ReapInterval: time.Hour})
	if err != nil {
		t.Fatalf("newArtifactStore cleanDir cycle 2: %v", err)
	}

	for _, gone := range []string{abandonedArt, abandonedTmp, abandonedWork} {
		if _, statErr := os.Stat(gone); !os.IsNotExist(statErr) {
			t.Fatalf("expected abandoned entry %s reclaimed on cycle 2 reopen, statErr=%v", gone, statErr)
		}
	}

	if closeErr := storeB.Close(); closeErr != nil {
		t.Fatalf("storeB Close: %v", closeErr)
	}

	assertExactContent(t, "clean cycle 2 close", cleanWant)

	// 3. Pre-MARKED dir: startup reclaims ONLY strict generated entries while preserving all collisions.
	markedDir := t.TempDir()
	if writeErr := os.WriteFile(filepath.Join(markedDir, artifactMarkerFilename), []byte("workit-artifact-store-v1\n"), 0o600); writeErr != nil {
		t.Fatalf("write marker: %v", writeErr)
	}

	keepMarked := seedCollisionFixtures(t, markedDir)
	staleArt := filepath.Join(markedDir, "art_0123456789abcdef0123456789abcdef.bin")
	staleTmp := filepath.Join(markedDir, ".art-tmp-987654321")
	staleWork := filepath.Join(markedDir, ".docx-work-987654321")

	if writeErr := os.WriteFile(staleArt, []byte("abandoned"), 0o600); writeErr != nil {
		t.Fatalf("write staleArt: %v", writeErr)
	}

	if writeErr := os.WriteFile(staleTmp, []byte("abandoned"), 0o600); writeErr != nil {
		t.Fatalf("write staleTmp: %v", writeErr)
	}

	if mkdirErr := os.MkdirAll(staleWork, 0o700); mkdirErr != nil {
		t.Fatalf("mkdir staleWork: %v", mkdirErr)
	}

	if writeErr := os.WriteFile(filepath.Join(staleWork, "work.docx"), []byte("abandoned"), 0o600); writeErr != nil {
		t.Fatalf("write staleWork/work.docx: %v", writeErr)
	}

	markedStore, err := newArtifactStore(artifactStoreConfig{
		Dir:          markedDir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore markedDir: %v", err)
	}

	for _, gone := range []string{staleArt, staleTmp, staleWork} {
		if _, statErr := os.Stat(gone); !os.IsNotExist(statErr) {
			t.Fatalf("expected abandoned owned entry %s to be reclaimed on pre-marked startup, statErr=%v", gone, statErr)
		}
	}

	assertAllExist(t, "pre-marked startup", keepMarked)

	if closeErr := markedStore.Close(); closeErr != nil {
		t.Fatalf("markedStore Close: %v", closeErr)
	}

	assertAllExist(t, "pre-marked close", keepMarked)
}

func TestArtifactStore_ZeroByteMarkerSelfHeal(t *testing.T) {
	t.Parallel()

	for _, withLock := range []bool{false, true} {
		dir := t.TempDir()

		markerPath := filepath.Join(dir, artifactMarkerFilename)
		if err := os.WriteFile(markerPath, nil, 0o600); err != nil {
			t.Fatalf("seed 0-byte marker: %v", err)
		}

		if withLock {
			if err := os.WriteFile(filepath.Join(dir, artifactLockFilename), nil, 0o600); err != nil {
				t.Fatalf("seed lock file: %v", err)
			}
		}

		notesPath := filepath.Join(dir, "notes.txt")
		notesContent := "keep user notes intact"

		if err := os.WriteFile(notesPath, []byte(notesContent), 0o600); err != nil {
			t.Fatalf("seed notes.txt: %v", err)
		}

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:          dir,
			ReapInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("withLock=%v: newArtifactStore failed to self-heal 0-byte marker: %v", withLock, err)
		}

		markerInfo, err := os.Lstat(markerPath)
		if err != nil {
			_ = store.Close()

			t.Fatalf("withLock=%v: lstat healed marker: %v", withLock, err)
		}

		if !markerInfo.Mode().IsRegular() {
			_ = store.Close()

			t.Fatalf("withLock=%v: unexpected healed marker mode: %v", withLock, markerInfo.Mode())
		}

		if runtime.GOOS != "windows" && markerInfo.Mode().Perm() != 0o600 {
			_ = store.Close()

			t.Fatalf("withLock=%v: unexpected healed marker mode: %v", withLock, markerInfo.Mode())
		}

		gotMarker, err := os.ReadFile(markerPath)
		if err != nil || string(gotMarker) != artifactMarkerContent {
			_ = store.Close()

			t.Fatalf("withLock=%v: healed marker mismatch: got %q err=%v", withLock, string(gotMarker), err)
		}

		gotNotes, err := os.ReadFile(notesPath)
		if err != nil || string(gotNotes) != notesContent {
			_ = store.Close()

			t.Fatalf("withLock=%v: notes.txt corrupted: got %q err=%v", withLock, string(gotNotes), err)
		}

		assertNoMarkerTempFiles(t, dir)

		tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
		payload := []byte("healed-store-artifact-payload")

		meta, err := store.Put(tenant, artifactPutParams{
			Account:  "alice@example.com",
			Provider: ProviderGoogle,
			Filename: "contract.docx",
			MimeType: docxMimeType,
		}, 0, bytes.NewReader(payload))
		if err != nil {
			_ = store.Close()

			t.Fatalf("withLock=%v: Put on healed store: %v", withLock, err)
		}

		gotMeta, filePath, release, err := store.OpenVerified(tenant, meta.ID)
		if err != nil {
			_ = store.Close()

			t.Fatalf("withLock=%v: OpenVerified on healed store: %v", withLock, err)
		}

		gotBytes, readErr := os.ReadFile(filePath)

		release()

		if readErr != nil || !bytes.Equal(gotBytes, payload) || gotMeta.ID != meta.ID {
			_ = store.Close()

			t.Fatalf("withLock=%v: OpenVerified data mismatch: id=%q bytes=%q err=%v", withLock, gotMeta.ID, string(gotBytes), readErr)
		}

		if closeErr := store.Close(); closeErr != nil {
			t.Fatalf("withLock=%v: Close healed store: %v", withLock, closeErr)
		}

		// Reopening after Close succeeds cleanly on the now-validly-marked store.
		reopened, err := newArtifactStore(artifactStoreConfig{
			Dir:          dir,
			ReapInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("withLock=%v: reopen healed store: %v", withLock, err)
		}

		if closeErr := reopened.Close(); closeErr != nil {
			t.Fatalf("withLock=%v: close reopened store: %v", withLock, closeErr)
		}
	}
}

func TestArtifactStore_ZeroByteMarkerWithConflictFailsClosed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		conflictRel    string
		isDir          bool
		conflictNested string
		content        string
	}{
		{
			name:        "artifact-bin",
			conflictRel: "art_0123456789abcdef0123456789abcdef.bin",
			content:     "pre-existing artifact bytes",
		},
		{
			name:        "art-tmp-file",
			conflictRel: ".art-tmp-123",
			content:     "pre-existing art temp bytes",
		},
		{
			name:           "docx-work-dir",
			conflictRel:    ".docx-work-123",
			isDir:          true,
			conflictNested: "draft.docx",
			content:        "pre-existing docx work bytes",
		},
		{
			name:        "marker-tmp-file",
			conflictRel: ".workit-marker-tmp-123",
			content:     "pre-existing marker temp bytes",
		},
	} {
		dir := t.TempDir()

		markerPath := filepath.Join(dir, artifactMarkerFilename)
		if err := os.WriteFile(markerPath, nil, 0o600); err != nil {
			t.Fatalf("%s: seed 0-byte marker: %v", tc.name, err)
		}

		verifyPath := filepath.Join(dir, tc.conflictRel)
		if tc.isDir {
			if err := os.MkdirAll(verifyPath, 0o700); err != nil {
				t.Fatalf("%s: mkdir conflict dir: %v", tc.name, err)
			}

			verifyPath = filepath.Join(verifyPath, tc.conflictNested)
		}

		if err := os.WriteFile(verifyPath, []byte(tc.content), 0o600); err != nil {
			t.Fatalf("%s: seed conflict file: %v", tc.name, err)
		}

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:          dir,
			ReapInterval: time.Hour,
		})
		if !errors.Is(err, errArtifactDirConflict) {
			if store != nil {
				_ = store.Close()
			}

			t.Fatalf("%s: expected errArtifactDirConflict, got %v", tc.name, err)
		}

		// Both the 0-byte marker and conflicting entry MUST remain completely untouched.
		markerInfo, statErr := os.Lstat(markerPath)
		if statErr != nil || !markerInfo.Mode().IsRegular() || markerInfo.Size() != 0 {
			t.Fatalf("%s: expected 0-byte marker untouched, info=%+v err=%v", tc.name, markerInfo, statErr)
		}

		gotConflict, readErr := os.ReadFile(verifyPath)
		if readErr != nil || string(gotConflict) != tc.content {
			t.Fatalf("%s: expected conflict entry untouched, got %q err=%v", tc.name, string(gotConflict), readErr)
		}
	}

	// Pre-existing .workit-marker-tmp-123 in an unmarked directory MUST also fail closed.
	unmarkedDir := t.TempDir()
	preExistingTmp := filepath.Join(unmarkedDir, ".workit-marker-tmp-123")

	if err := os.WriteFile(preExistingTmp, []byte("precious"), 0o600); err != nil {
		t.Fatalf("seed unmarked marker tmp: %v", err)
	}

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:          unmarkedDir,
		ReapInterval: time.Hour,
	})
	if !errors.Is(err, errArtifactDirConflict) {
		if store != nil {
			_ = store.Close()
		}

		t.Fatalf("unmarked marker tmp: expected errArtifactDirConflict, got %v", err)
	}

	if _, statErr := os.Lstat(filepath.Join(unmarkedDir, artifactMarkerFilename)); !os.IsNotExist(statErr) {
		t.Fatalf("unmarked marker tmp: expected no marker written, statErr=%v", statErr)
	}

	gotTmp, readErr := os.ReadFile(preExistingTmp)
	if readErr != nil || string(gotTmp) != "precious" {
		t.Fatalf("unmarked marker tmp: expected file untouched, got %q err=%v", string(gotTmp), readErr)
	}
}

func TestArtifactStore_InvalidMarkerFailsClosed(t *testing.T) {
	t.Parallel()

	equalLenInvalid := "workit-artifact-store-v2\n"
	if len(equalLenInvalid) != len(artifactMarkerContent) {
		t.Fatalf("test setup bug: expected equal length %d, got %d", len(artifactMarkerContent), len(equalLenInvalid))
	}

	for _, tc := range []struct {
		name   string
		setup  func(dir, markerPath string)
		verify func(dir, markerPath string)
	}{
		{
			name: "wrong-content",
			setup: func(_, markerPath string) {
				if err := os.WriteFile(markerPath, []byte("wrong\n"), 0o600); err != nil {
					t.Fatalf("write wrong marker: %v", err)
				}
			},
			verify: func(_, markerPath string) {
				got, err := os.ReadFile(markerPath)
				if err != nil || string(got) != "wrong\n" {
					t.Fatalf("expected wrong marker untouched, got %q err=%v", string(got), err)
				}
			},
		},
		{
			name: "equal-length-wrong-content",
			setup: func(_, markerPath string) {
				if err := os.WriteFile(markerPath, []byte(equalLenInvalid), 0o600); err != nil {
					t.Fatalf("write equal-length invalid marker: %v", err)
				}
			},
			verify: func(_, markerPath string) {
				got, err := os.ReadFile(markerPath)
				if err != nil || string(got) != equalLenInvalid {
					t.Fatalf("expected equal-length invalid marker untouched, got %q err=%v", string(got), err)
				}
			},
		},
		{
			name: "symlink-to-valid-marker",
			setup: func(dir, markerPath string) {
				target := filepath.Join(dir, "real-marker.txt")
				if err := os.WriteFile(target, []byte(artifactMarkerContent), 0o600); err != nil {
					t.Fatalf("write symlink target: %v", err)
				}

				if err := os.Symlink(target, markerPath); err != nil {
					t.Fatalf("symlink marker: %v", err)
				}
			},
			verify: func(_, markerPath string) {
				info, err := os.Lstat(markerPath)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("expected symlink marker untouched, info=%+v err=%v", info, err)
				}
			},
		},
		{
			name: "symlink-to-zero-byte-file",
			setup: func(dir, markerPath string) {
				target := filepath.Join(dir, "empty-target.txt")
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatalf("write empty symlink target: %v", err)
				}

				if err := os.Symlink(target, markerPath); err != nil {
					t.Fatalf("symlink empty marker: %v", err)
				}
			},
			verify: func(_, markerPath string) {
				info, err := os.Lstat(markerPath)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("expected symlink-to-empty marker untouched, info=%+v err=%v", info, err)
				}
			},
		},
		{
			name: "directory-marker",
			setup: func(_, markerPath string) {
				if err := os.MkdirAll(markerPath, 0o700); err != nil {
					t.Fatalf("mkdir marker: %v", err)
				}
			},
			verify: func(_, markerPath string) {
				info, err := os.Lstat(markerPath)
				if err != nil || !info.IsDir() {
					t.Fatalf("expected directory marker untouched, info=%+v err=%v", info, err)
				}
			},
		},
	} {
		dir := t.TempDir()
		markerPath := filepath.Join(dir, artifactMarkerFilename)
		tc.setup(dir, markerPath)

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:          dir,
			ReapInterval: time.Hour,
		})
		if !errors.Is(err, errArtifactDirConflict) {
			if store != nil {
				_ = store.Close()
			}

			t.Fatalf("%s: expected errArtifactDirConflict, got %v", tc.name, err)
		}

		tc.verify(dir, markerPath)
		assertNoMarkerTempFiles(t, dir)
	}
}

func TestArtifactStore_AtomicMarkerWriteHygieneAndSweep(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	store1, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore store1: %v", err)
	}

	markerPath := filepath.Join(dir, artifactMarkerFilename)

	markerInfo, err := os.Lstat(markerPath)
	if err != nil {
		_ = store1.Close()

		t.Fatalf("lstat marker: %v", err)
	}

	if !markerInfo.Mode().IsRegular() {
		_ = store1.Close()

		t.Fatalf("expected regular marker, got %v", markerInfo.Mode())
	}

	if runtime.GOOS != "windows" && markerInfo.Mode().Perm() != 0o600 {
		_ = store1.Close()

		t.Fatalf("expected 0600 marker, got %v", markerInfo.Mode())
	}

	gotMarker, err := os.ReadFile(markerPath)
	if err != nil || string(gotMarker) != artifactMarkerContent {
		_ = store1.Close()

		t.Fatalf("marker content mismatch: got %q err=%v", string(gotMarker), err)
	}

	assertNoMarkerTempFiles(t, dir)

	if closeErr := store1.Close(); closeErr != nil {
		t.Fatalf("store1 Close: %v", closeErr)
	}

	// Seed an abandoned regular .workit-marker-tmp-123 plus non-matching lookalikes.
	abandonedMarkerTmp := filepath.Join(dir, ".workit-marker-tmp-123")
	if writeErr := os.WriteFile(abandonedMarkerTmp, []byte("partial"), 0o600); writeErr != nil {
		t.Fatalf("write abandoned marker tmp: %v", writeErr)
	}

	nonRegularTmpDir := filepath.Join(dir, ".workit-marker-tmp-999")
	if mkdirErr := os.MkdirAll(nonRegularTmpDir, 0o700); mkdirErr != nil {
		t.Fatalf("mkdir nonRegularTmpDir: %v", mkdirErr)
	}

	nonRegularKeep := filepath.Join(nonRegularTmpDir, "keep.txt")
	if writeErr := os.WriteFile(nonRegularKeep, []byte("keep-dir"), 0o600); writeErr != nil {
		t.Fatalf("write nonRegularKeep: %v", writeErr)
	}

	nonDigitTmp := filepath.Join(dir, ".workit-marker-tmp-abc")
	if writeErr := os.WriteFile(nonDigitTmp, []byte("keep-nondigit"), 0o600); writeErr != nil {
		t.Fatalf("write nonDigitTmp: %v", writeErr)
	}

	emptySuffixTmp := filepath.Join(dir, ".workit-marker-tmp-")
	if writeErr := os.WriteFile(emptySuffixTmp, []byte("keep-empty"), 0o600); writeErr != nil {
		t.Fatalf("write emptySuffixTmp: %v", writeErr)
	}

	store2, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore store2: %v", err)
	}

	if _, statErr := os.Stat(abandonedMarkerTmp); !os.IsNotExist(statErr) {
		_ = store2.Close()

		t.Fatalf("expected abandoned .workit-marker-tmp-123 regular file to be swept, statErr=%v", statErr)
	}

	for path, want := range map[string]string{
		nonRegularKeep: "keep-dir",
		nonDigitTmp:    "keep-nondigit",
		emptySuffixTmp: "keep-empty",
	} {
		got, readErr := os.ReadFile(path)
		if readErr != nil || string(got) != want {
			_ = store2.Close()

			t.Fatalf("expected %s to survive sweep untouched, got %q err=%v", path, string(got), readErr)
		}
	}

	if closeErr := store2.Close(); closeErr != nil {
		t.Fatalf("store2 Close: %v", closeErr)
	}
}

func assertNoMarkerTempFiles(t *testing.T, dir string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}

	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), artifactMarkerTempPrefix) {
			t.Fatalf("expected no leftover marker temp files in %s, found %q", dir, entry.Name())
		}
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
