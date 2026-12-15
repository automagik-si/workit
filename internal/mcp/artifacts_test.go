package mcp

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/docx"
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

	gotMeta, gotFile, release, err := store.OpenVerified(tenantA, meta.ID)
	if err != nil {
		t.Fatalf("OpenVerified tenantA: %v", err)
	}

	if gotMeta.ID != meta.ID || gotMeta.SourceRevision != "rev-7" {
		release()
		t.Fatalf("unexpected meta: %+v", gotMeta)
	}

	fileInfo, err := gotFile.Stat()
	if err != nil {
		release()
		t.Fatalf("stat artifact file: %v", err)
	}

	if got := fileInfo.Mode().Perm(); got != 0o600 {
		release()
		t.Fatalf("expected artifact file mode 0600, got %04o", got)
	}

	gotBytes, err := io.ReadAll(io.LimitReader(gotFile, gotMeta.SizeBytes))
	if err != nil {
		release()
		t.Fatalf("read verified artifact file: %v", err)
	}

	if !bytes.Equal(gotBytes, payload) {
		release()
		t.Fatalf("verified artifact bytes mismatch: got %q want %q", string(gotBytes), string(payload))
	}

	release()

	// Cross-tenant access MUST fail with not found (never leaking existence).
	if _, _, _, crossErr := store.OpenVerified(tenantB, meta.ID); !errors.Is(crossErr, errArtifactNotFound) {
		t.Fatalf("expected errArtifactNotFound for tenantB, got %v", crossErr)
	}

	// Tampering with on-disk bytes MUST be caught by SHA-256 verification.
	filePath := filepath.Join(store.dir, meta.ID+".bin")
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
	_, _, rel1, err := store.OpenVerified(tenantA, meta1.ID)
	if err != nil {
		t.Fatalf("OpenVerified meta1: %v", err)
	}

	path1 := filepath.Join(store.dir, meta1.ID+".bin")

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
	_, _, relOther, err := store.OpenVerified(tenantA, metaOtherAcct.ID)
	if err != nil {
		t.Fatalf("expected other account artifact to survive purge, got %v", err)
	}

	otherPath := filepath.Join(store.dir, metaOtherAcct.ID+".bin")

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

func validateDOCXZipSafetyFile(t *testing.T, filePath string) error {
	t.Helper()

	f, err := os.Open(filePath)
	if err != nil {
		t.Fatalf("open %s: %v", filePath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat %s: %v", filePath, err)
	}

	return validateDOCXZipSafety(f, info.Size())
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

	if err := validateDOCXZipSafetyFile(t, slipPath); !errors.Is(err, errDOCXUnsafeArchive) {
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

	if err := validateDOCXZipSafetyFile(t, absPath); !errors.Is(err, errDOCXUnsafeArchive) {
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

	if err := validateDOCXZipSafetyFile(t, manyPath); !errors.Is(err, errDOCXUnsafeArchive) {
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

	if err := validateDOCXZipSafetyFile(t, bombPath); !errors.Is(err, errDOCXUnsafeArchive) {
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

	if err := validateDOCXZipSafetyFile(t, backslashPath); !errors.Is(err, errDOCXUnsafeArchive) {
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
	_, _, relLive, err := store1.OpenVerified(tenantA, liveMeta.ID)
	if err != nil {
		t.Fatalf("store1 OpenVerified after second store attempt: %v", err)
	}

	livePath := filepath.Join(artDir, liveMeta.ID+".bin")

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

	leakedWorkDirName, _, err := storeA.createWorkDir()
	if err != nil {
		t.Fatalf("storeA createWorkDir: %v", err)
	}

	leakedWorkDir := filepath.Join(cleanDir, leakedWorkDirName)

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

		gotMeta, gotFile, release, err := store.OpenVerified(tenant, meta.ID)
		if err != nil {
			_ = store.Close()

			t.Fatalf("withLock=%v: OpenVerified on healed store: %v", withLock, err)
		}

		gotBytes, readErr := io.ReadAll(io.LimitReader(gotFile, gotMeta.SizeBytes))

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

func artifactStoreAccounting(store *artifactStore) (committed, reserved int64, tenantReservedCount int) {
	store.mu.Lock()
	defer store.mu.Unlock()

	return store.committedBytes, store.reservedBytes, len(store.tenantReserved)
}

func assertNoLeftoverTempOrWorkEntries(t *testing.T, dir string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}

	for _, entry := range entries {
		name := entry.Name()
		if isOwnedArtifactTempFileName(name) || isOwnedDOCXWorkDirName(name) {
			t.Fatalf("expected no leftover temp/work entries in %s, found %q", dir, name)
		}
	}
}

type failingAfterReader struct {
	payload []byte
	offset  int
	failErr error
}

func (r *failingAfterReader) Read(p []byte) (int, error) {
	if r.offset >= len(r.payload) {
		return 0, r.failErr
	}

	n := copy(p, r.payload[r.offset:])
	r.offset += n

	return n, nil
}

func TestArtifactStore_GlobalCapacityMultiTenantEnforcement(t *testing.T) {
	t.Parallel()

	t.Run("negative MaxTotalBytes rejected", func(t *testing.T) {
		t.Parallel()

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:           t.TempDir(),
			MaxTotalBytes: -1,
			ReapInterval:  time.Hour,
		})
		if !errors.Is(err, errArtifactInvalidConfig) {
			if store != nil {
				_ = store.Close()
			}

			t.Fatalf("expected errArtifactInvalidConfig for negative MaxTotalBytes, got %v", err)
		}
	})

	t.Run("RequireEphemeral rejects empty Dir", func(t *testing.T) {
		t.Parallel()

		store, err := newArtifactStore(artifactStoreConfig{
			RequireEphemeral: true,
			ReapInterval:     time.Hour,
		})
		if !errors.Is(err, errArtifactEphemeralRequired) {
			if store != nil {
				_ = store.Close()
			}

			t.Fatalf("expected errArtifactEphemeralRequired for empty Dir, got %v", err)
		}
	})

	t.Run("Tenant A 40 MiB and Tenant B 40 MiB rejected under 64 MiB global cap", func(t *testing.T) {
		t.Parallel()

		const (
			globalCap = 64 << 20
			tenantCap = 64 << 20
			fortyMiB  = 40 << 20
		)

		dir := t.TempDir()

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:              dir,
			MaxArtifactBytes: fortyMiB,
			MaxTenantBytes:   tenantCap,
			MaxTotalBytes:    globalCap,
			ReapInterval:     time.Hour,
		})
		if err != nil {
			t.Fatalf("newArtifactStore: %v", err)
		}

		defer func() { _ = store.Close() }()

		tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-a"}
		tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-b"}

		payloadA := bytes.Repeat([]byte("A"), fortyMiB)

		metaA, err := store.Put(tenantA, artifactPutParams{
			Account:  "a@example.com",
			Provider: ProviderGoogle,
			Filename: "tenant-a.bin",
		}, 0, bytes.NewReader(payloadA))
		if err != nil {
			t.Fatalf("tenantA Put 40 MiB: %v", err)
		}

		// Tenant B attempts 40 MiB -> MUST fail cleanly with errArtifactStoreFull without spilling or corrupting Tenant A.
		payloadB := bytes.Repeat([]byte("B"), fortyMiB)
		if _, putErr := store.Put(tenantB, artifactPutParams{
			Account:  "b@example.com",
			Provider: ProviderGoogle,
			Filename: "tenant-b.bin",
		}, 0, bytes.NewReader(payloadB)); !errors.Is(putErr, errArtifactStoreFull) {
			t.Fatalf("expected errArtifactStoreFull for tenantB 40 MiB under 64 MiB cap, got %v", putErr)
		}

		committed, reserved, tenantResCount := artifactStoreAccounting(store)
		if committed != fortyMiB || reserved != 0 || tenantResCount != 0 {
			t.Fatalf("unexpected accounting after rejection: committed=%d reserved=%d tenantRes=%d", committed, reserved, tenantResCount)
		}

		assertNoLeftoverTempOrWorkEntries(t, dir)

		// Tenant A's artifact MUST remain completely intact and SHA-256 verified.
		_, _, releaseA, err := store.OpenVerified(tenantA, metaA.ID)
		if err != nil {
			t.Fatalf("OpenVerified tenantA after tenantB rejection: %v", err)
		}

		releaseA()

		// Tenant B can still commit up to the remaining 24 MiB.
		const twentyFourMiB = 24 << 20
		if _, err := store.Put(tenantB, artifactPutParams{
			Account:  "b@example.com",
			Provider: ProviderGoogle,
			Filename: "tenant-b-fits.bin",
		}, 0, bytes.NewReader(bytes.Repeat([]byte("b"), twentyFourMiB))); err != nil {
			t.Fatalf("expected tenantB 24 MiB to fit remaining capacity, got %v", err)
		}

		committed, reserved, _ = artifactStoreAccounting(store)
		if committed != globalCap || reserved != 0 {
			t.Fatalf("expected committed=%d reserved=0, got committed=%d reserved=%d", globalCap, committed, reserved)
		}
	})
}

func TestArtifactStore_ConcurrentReservationsAndCapacityRecovery(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	clock := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()

		return clock
	}

	const (
		chunkSize   = 250
		maxWinners  = 4
		globalCap   = chunkSize * maxWinners
		goroutines  = 20
		tenantCount = 4
	)

	dir := t.TempDir()

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:                dir,
		TTL:                5 * time.Minute,
		ReapInterval:       time.Hour,
		MaxArtifactBytes:   500,
		MaxTenantArtifacts: goroutines,
		MaxTenantBytes:     chunkSize * (goroutines/tenantCount + 1),
		MaxTotalBytes:      globalCap,
		Now:                nowFn,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	start := make(chan struct{})

	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		fullErrs  atomic.Int32
		otherErrs atomic.Int32
		winnersMu sync.Mutex
		winners   []struct {
			tenant TenantKey
			meta   artifactMeta
		}
	)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)

		tenant := TenantKey{
			Issuer:  DefaultUpstreamIssuer,
			Subject: fmt.Sprintf("tenant-%d", i%tenantCount),
		}
		account := fmt.Sprintf("user-%d@example.com", i%tenantCount)
		payload := bytes.Repeat([]byte{byte('a' + (i % 26))}, chunkSize)

		go func(idx int, tk TenantKey, acct string, data []byte) {
			defer wg.Done()

			<-start

			meta, putErr := store.Put(tk, artifactPutParams{
				Account:  acct,
				Provider: ProviderGoogle,
				Filename: fmt.Sprintf("race-%d.bin", idx),
			}, 0, bytes.NewReader(data))
			if putErr == nil {
				succeeded.Add(1)
				winnersMu.Lock()

				winners = append(winners, struct {
					tenant TenantKey
					meta   artifactMeta
				}{tenant: tk, meta: meta})

				winnersMu.Unlock()

				return
			}

			if errors.Is(putErr, errArtifactStoreFull) {
				fullErrs.Add(1)
				return
			}

			otherErrs.Add(1)
		}(i, tenant, account, payload)
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != maxWinners {
		t.Fatalf("expected exactly %d winners, got %d (fullErrs=%d otherErrs=%d)", maxWinners, succeeded.Load(), fullErrs.Load(), otherErrs.Load())
	}

	if fullErrs.Load() != goroutines-maxWinners || otherErrs.Load() != 0 {
		t.Fatalf("expected %d errArtifactStoreFull and 0 other errors, got full=%d other=%d", goroutines-maxWinners, fullErrs.Load(), otherErrs.Load())
	}

	committed, reserved, tenantResCount := artifactStoreAccounting(store)
	if committed != globalCap || reserved != 0 || tenantResCount != 0 {
		t.Fatalf("unexpected accounting after race: committed=%d reserved=%d tenantRes=%d", committed, reserved, tenantResCount)
	}

	assertNoLeftoverTempOrWorkEntries(t, dir)

	// Verify deferred-unlink accounting: hold an open ref on one winner, purge its account,
	// confirm global bytes remain occupied until release(), then recover immediately!
	first := winners[0]

	_, _, relFirst, err := store.OpenVerified(first.tenant, first.meta.ID)
	if err != nil {
		t.Fatalf("OpenVerified winner[0]: %v", err)
	}

	purgedCount := store.PurgeAccount(first.tenant, ProviderGoogle, first.meta.Account)
	if purgedCount < 1 {
		relFirst()
		t.Fatalf("expected at least 1 purged artifact, got %d", purgedCount)
	}

	// If only 1 artifact belonged to first.tenant, store is STILL full until relFirst() unlinks the file!
	if purgedCount == 1 {
		if _, putErr := store.Put(
			TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "fresh-tenant"},
			artifactPutParams{Filename: "blocked-by-open-ref.bin"},
			0,
			bytes.NewReader(bytes.Repeat([]byte("z"), chunkSize)),
		); !errors.Is(putErr, errArtifactStoreFull) {
			relFirst()
			t.Fatalf("expected errArtifactStoreFull while purged artifact still referenced, got %v", putErr)
		}
	}

	relFirst()

	// Now capacity has recovered for at least chunkSize bytes.
	freshTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "fresh-tenant"}

	// Also verify a mid-stream reader failure leaks zero reservations.
	if _, failErr := store.Put(
		freshTenant,
		artifactPutParams{Filename: "broken.bin"},
		0,
		&failingAfterReader{
			payload: bytes.Repeat([]byte("x"), 100),
			failErr: io.ErrUnexpectedEOF,
		},
	); !errors.Is(failErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", failErr)
	}

	_, reservedAfterErr, tenantResAfterErr := artifactStoreAccounting(store)
	if reservedAfterErr != 0 || tenantResAfterErr != 0 {
		t.Fatalf("leaked reservation after stream error: reserved=%d tenantRes=%d", reservedAfterErr, tenantResAfterErr)
	}

	if _, putErr := store.Put(
		freshTenant,
		artifactPutParams{Filename: "recovered.bin"},
		0,
		bytes.NewReader(bytes.Repeat([]byte("r"), chunkSize)),
	); putErr != nil {
		t.Fatalf("expected capacity to recover after purge+release, got %v", putErr)
	}

	// Advance clock past TTL -> full capacity recovers on expiry!
	clockMu.Lock()
	clock = clock.Add(10 * time.Minute)

	clockMu.Unlock()

	if _, putErr := store.Put(
		freshTenant,
		artifactPutParams{Filename: "after-expiry.bin"},
		0,
		bytes.NewReader(bytes.Repeat([]byte("e"), 500)),
	); putErr != nil {
		t.Fatalf("expected capacity to recover after TTL expiry, got %v", putErr)
	}

	committed, reserved, tenantResCount = artifactStoreAccounting(store)
	if committed != 500 || reserved != 0 || tenantResCount != 0 {
		t.Fatalf("unexpected accounting after expiry recovery: committed=%d reserved=%d tenantRes=%d", committed, reserved, tenantResCount)
	}

	assertNoLeftoverTempOrWorkEntries(t, dir)
}

func TestDOCXTrackReplace_RespectsGlobalCapacityReservation(t *testing.T) {
	t.Parallel()

	contractBytes := buildTestContractDOCXBytes(t)
	contractSize := int64(len(contractBytes))
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "docx-tenant"}
	claims := TokenClaims{Issuer: tenant.Issuer, Subject: tenant.Subject, Scopes: []string{scopeRead}}

	// 1. Tight global capacity: fits input DOCX, but NOT scratch working copy + derived output.
	tightDir := t.TempDir()

	tightStore, err := newArtifactStore(artifactStoreConfig{
		Dir:           tightDir,
		MaxTotalBytes: contractSize + contractSize/2,
		ReapInterval:  time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore tight: %v", err)
	}

	defer func() { _ = tightStore.Close() }()

	metaTight, err := tightStore.Put(tenant, artifactPutParams{
		Account:  "legal@example.com",
		Provider: ProviderGoogle,
		Filename: "msa.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(contractBytes))
	if err != nil {
		t.Fatalf("tightStore Put: %v", err)
	}

	tightRegistry := &toolRegistry{
		artifacts: tightStore,
	}

	editArgs, err := json.Marshal(map[string]any{
		"artifact_id": metaTight.ID,
		"author":      "Counsel",
		"edits": []map[string]any{
			{
				"old":            "Net 30 days",
				"new":            "Net 45 days",
				"expected_count": 1,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}

	if _, trackErr := tightRegistry.toolDOCXTrackReplace(context.Background(), claims, editArgs); !errors.Is(trackErr, errArtifactStoreFull) {
		t.Fatalf("expected errArtifactStoreFull under tight global capacity, got %v", trackErr)
	}

	committed, reserved, tenantResCount := artifactStoreAccounting(tightStore)
	if committed != contractSize || reserved != 0 || tenantResCount != 0 {
		t.Fatalf("unexpected accounting after tight track_replace rejection: committed=%d reserved=%d tenantRes=%d", committed, reserved, tenantResCount)
	}

	assertNoLeftoverTempOrWorkEntries(t, tightDir)

	// Input artifact remains untouched and verified.
	_, _, relOrig, err := tightStore.OpenVerified(tenant, metaTight.ID)
	if err != nil {
		t.Fatalf("OpenVerified original after rejection: %v", err)
	}

	relOrig()

	// 2. Sufficient global capacity: edit succeeds cleanly, releases all scratch reservations,
	// and a subsequent edit exceeding remaining capacity fails cleanly with errArtifactStoreFull.
	roomyDir := t.TempDir()

	roomyStore, err := newArtifactStore(artifactStoreConfig{
		Dir:           roomyDir,
		MaxTotalBytes: contractSize * 6,
		ReapInterval:  time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore roomy: %v", err)
	}

	defer func() { _ = roomyStore.Close() }()

	metaRoomy, err := roomyStore.Put(tenant, artifactPutParams{
		Account:  "legal@example.com",
		Provider: ProviderGoogle,
		Filename: "msa.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(contractBytes))
	if err != nil {
		t.Fatalf("roomyStore Put: %v", err)
	}

	roomyRegistry := &toolRegistry{
		artifacts: roomyStore,
	}

	roomyEditArgs, err := json.Marshal(map[string]any{
		"artifact_id": metaRoomy.ID,
		"author":      "Counsel",
		"edits": []map[string]any{
			{
				"old":            "Net 30 days",
				"new":            "Net 45 days",
				"expected_count": 1,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal roomy args: %v", err)
	}

	resAny, err := roomyRegistry.toolDOCXTrackReplace(context.Background(), claims, roomyEditArgs)
	if err != nil {
		t.Fatalf("roomy toolDOCXTrackReplace: %v", err)
	}

	resMap, ok := resAny.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result type %T", resAny)
	}

	outSize, ok := resMap["output_size_bytes"].(int64)
	if !ok || outSize <= 0 {
		t.Fatalf("unexpected output_size_bytes: %+v", resMap["output_size_bytes"])
	}

	committed, reserved, tenantResCount = artifactStoreAccounting(roomyStore)
	if committed != contractSize+outSize || reserved != 0 || tenantResCount != 0 {
		t.Fatalf("unexpected accounting after successful track_replace: committed=%d want=%d reserved=%d tenantRes=%d", committed, contractSize+outSize, reserved, tenantResCount)
	}

	assertNoLeftoverTempOrWorkEntries(t, roomyDir)
}

func measureArtifactPayloadDiskBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}

	var total int64

	for _, entry := range entries {
		name := entry.Name()
		fullPath := filepath.Join(dir, name)

		if entry.IsDir() {
			total += measureArtifactPayloadDiskBytes(fullPath)
			continue
		}

		if name == artifactLockFilename || name == artifactMarkerFilename {
			continue
		}

		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}

		total += info.Size()
	}

	return total
}

func TestDOCXTrackReplace_GrowingEditNeverExceedsGlobalCapOnDisk(t *testing.T) {
	t.Parallel()

	contractBytes := buildTestContractDOCXBytes(t)
	contractSize := int64(len(contractBytes))
	globalCap := contractSize * 3
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "docx-grow-tenant"}
	claims := TokenClaims{Issuer: tenant.Issuer, Subject: tenant.Subject, Scopes: []string{scopeRead}}

	dir := t.TempDir()

	var peakBytes atomic.Int64
	recordDiskUsage := func() {
		used := measureArtifactPayloadDiskBytes(dir)

		for {
			prev := peakBytes.Load()
			if used <= prev || peakBytes.CompareAndSwap(prev, used) {
				break
			}
		}
	}

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:           dir,
		MaxTotalBytes: globalCap,
		ReapInterval:  time.Hour,
		Now: func() time.Time {
			recordDiskUsage()
			return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		},
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	inputMeta, err := store.Put(tenant, artifactPutParams{
		Account:  "legal@example.com",
		Provider: ProviderGoogle,
		Filename: "msa.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(contractBytes))
	if err != nil {
		t.Fatalf("store.Put: %v", err)
	}

	var growthText strings.Builder
	for i := range 2500 {
		fmt.Fprintf(&growthText, "clause-expansion-%04d ", i)
	}

	editArgs, err := json.Marshal(map[string]any{
		"artifact_id": inputMeta.ID,
		"author":      "Counsel",
		"edits": []map[string]any{
			{
				"old":            "Net 30 days",
				"new":            growthText.String(),
				"expected_count": 1,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal edit args: %v", err)
	}

	stopSampling := make(chan struct{})
	samplerDone := make(chan struct{})

	go func() {
		defer close(samplerDone)

		for {
			recordDiskUsage()

			select {
			case <-stopSampling:
				return
			default:
				runtime.Gosched()
			}
		}
	}()

	registry := &toolRegistry{artifacts: store}
	_, trackErr := registry.toolDOCXTrackReplace(context.Background(), claims, editArgs)

	close(stopSampling)
	<-samplerDone

	if !errors.Is(trackErr, errArtifactStoreFull) {
		t.Fatalf("expected errArtifactStoreFull for growing DOCX edit past tight cap, got %v", trackErr)
	}

	if strings.Contains(trackErr.Error(), "capture baseline text") {
		t.Fatalf("expected baseline snapshot to pass and growing edited save to hit cap, got %v", trackErr)
	}

	if peak := peakBytes.Load(); peak > globalCap {
		t.Fatalf("peak on-disk bytes %d exceeded global cap %d", peak, globalCap)
	}

	committed, reserved, tenantResCount := artifactStoreAccounting(store)
	if committed != contractSize || reserved != 0 || tenantResCount != 0 {
		t.Fatalf("unexpected accounting after growing edit rejection: committed=%d want=%d reserved=%d tenantRes=%d", committed, contractSize, reserved, tenantResCount)
	}

	assertNoLeftoverTempOrWorkEntries(t, dir)

	// Input artifact remains untouched and verified.
	_, _, relOrig, err := store.OpenVerified(tenant, inputMeta.ID)
	if err != nil {
		t.Fatalf("OpenVerified original after growing edit rejection: %v", err)
	}

	relOrig()
}

type chmodAndFailReader struct {
	payload []byte
	offset  int
	dir     string
	failErr error
}

func (r *chmodAndFailReader) Read(p []byte) (int, error) {
	if r.offset < len(r.payload) {
		n := copy(p, r.payload[r.offset:])
		r.offset += n

		return n, nil
	}

	_ = os.Chmod(r.dir, 0o500)

	return 0, r.failErr
}

func TestArtifactStore_FailedRemovalKeepsCapacityChargedUntilConfirmed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0500 unlink denial test requires non-root POSIX environment")
	}

	t.Run("immediate purge failure keeps space charged until restored and retried", func(t *testing.T) {
		dir := t.TempDir()
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:                dir,
			MaxArtifactBytes:   16,
			MaxTenantArtifacts: 1,
			MaxTenantBytes:     4,
			MaxTotalBytes:      4,
			ReapInterval:       time.Hour,
		})
		if err != nil {
			t.Fatalf("newArtifactStore: %v", err)
		}

		defer func() {
			_ = os.Chmod(dir, 0o700)
			_ = store.Close()
		}()

		tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-a"}
		tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-b"}

		meta, err := store.Put(tenantA, artifactPutParams{
			Account:  "a@example.com",
			Provider: ProviderGoogle,
			Filename: "a.bin",
		}, 0, bytes.NewReader([]byte("1234")))
		if err != nil {
			t.Fatalf("Put tenantA: %v", err)
		}

		artifactPath := filepath.Join(dir, meta.ID+".bin")

		if chmodErr := os.Chmod(dir, 0o500); chmodErr != nil {
			t.Fatalf("chmod 0500: %v", chmodErr)
		}

		if purged := store.PurgeAccount(tenantA, ProviderGoogle, "a@example.com"); purged != 1 {
			t.Fatalf("PurgeAccount = %d, want 1", purged)
		}

		// File could not be unlinked; it MUST remain charged globally and for tenantA.
		if _, statErr := os.Stat(artifactPath); statErr != nil {
			t.Fatalf("expected file to remain on disk while dir is 0500, statErr=%v", statErr)
		}

		committed, reserved, _ := artifactStoreAccounting(store)
		if committed != 4 || reserved != 0 {
			t.Fatalf("expected committed=4 reserved=0 while unlink blocked, got committed=%d reserved=%d", committed, reserved)
		}

		if _, putErr := store.Put(tenantB, artifactPutParams{Filename: "b.bin"}, 0, bytes.NewReader([]byte("5678"))); !errors.Is(putErr, errArtifactStoreFull) {
			t.Fatalf("expected errArtifactStoreFull while blocked removal stays charged, got %v", putErr)
		}

		if chmodErr := os.Chmod(dir, 0o700); chmodErr != nil {
			t.Fatalf("restore chmod 0700: %v", chmodErr)
		}

		// Subsequent Put opportunistically retries pending removals and succeeds cleanly.
		if _, putErr := store.Put(tenantB, artifactPutParams{Filename: "b.bin"}, 0, bytes.NewReader([]byte("5678"))); putErr != nil {
			t.Fatalf("expected Put to succeed after restoring dir permissions, got %v", putErr)
		}

		if _, statErr := os.Stat(artifactPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected old artifact file unlinked on retry, statErr=%v", statErr)
		}

		committed, reserved, _ = artifactStoreAccounting(store)
		if committed != 4 || reserved != 0 {
			t.Fatalf("expected committed=4 reserved=0 after retry + new Put, got committed=%d reserved=%d", committed, reserved)
		}
	})

	t.Run("final-reader release failure stays charged and repeated release is idempotent", func(t *testing.T) {
		dir := t.TempDir()
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:                dir,
			MaxArtifactBytes:   16,
			MaxTenantArtifacts: 2,
			MaxTenantBytes:     4,
			MaxTotalBytes:      4,
			ReapInterval:       time.Hour,
		})
		if err != nil {
			t.Fatalf("newArtifactStore: %v", err)
		}

		defer func() {
			_ = os.Chmod(dir, 0o700)
			_ = store.Close()
		}()

		tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-reader"}
		other := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-other"}

		meta, err := store.Put(tenant, artifactPutParams{
			Account:  "reader@example.com",
			Provider: ProviderGoogle,
			Filename: "held.bin",
		}, 0, bytes.NewReader([]byte("abcd")))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}

		_, _, release, err := store.OpenVerified(tenant, meta.ID)
		if err != nil {
			t.Fatalf("OpenVerified: %v", err)
		}

		filePath := filepath.Join(dir, meta.ID+".bin")

		store.PurgeAccount(tenant, ProviderGoogle, "reader@example.com")

		if chmodErr := os.Chmod(dir, 0o500); chmodErr != nil {
			t.Fatalf("chmod 0500: %v", chmodErr)
		}

		// Final release attempts unlink, fails due to 0500, and keeps bytes charged.
		release()
		// Repeated release calls must be strictly idempotent.
		release()
		release()

		if _, statErr := os.Stat(filePath); statErr != nil {
			t.Fatalf("expected held file still on disk after failed unlink, statErr=%v", statErr)
		}

		committed, reserved, _ := artifactStoreAccounting(store)
		if committed != 4 || reserved != 0 {
			t.Fatalf("expected committed=4 reserved=0 after failed final release, got committed=%d reserved=%d", committed, reserved)
		}

		if _, putErr := store.Put(other, artifactPutParams{Filename: "blocked.bin"}, 0, bytes.NewReader([]byte("wxyz"))); !errors.Is(putErr, errArtifactStoreFull) {
			t.Fatalf("expected errArtifactStoreFull while failed final release stays charged, got %v", putErr)
		}

		if chmodErr := os.Chmod(dir, 0o700); chmodErr != nil {
			t.Fatalf("restore chmod 0700: %v", chmodErr)
		}

		if _, putErr := store.Put(other, artifactPutParams{Filename: "ok.bin"}, 0, bytes.NewReader([]byte("wxyz"))); putErr != nil {
			t.Fatalf("expected Put to succeed after retry frees blocked file, got %v", putErr)
		}

		// Calling release again after recovery must never underflow counters.
		release()

		if _, statErr := os.Stat(filePath); !os.IsNotExist(statErr) {
			t.Fatalf("expected old held file removed after retry, statErr=%v", statErr)
		}

		committed, reserved, _ = artifactStoreAccounting(store)
		if committed != 4 || reserved != 0 {
			t.Fatalf("expected committed=4 reserved=0 after recovery and extra release, got committed=%d reserved=%d", committed, reserved)
		}
	})

	t.Run("staging temp failed unlink stays reserved and Close surfaces persistent failure", func(t *testing.T) {
		dir := t.TempDir()
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:              dir,
			MaxArtifactBytes: 16,
			MaxTenantBytes:   8,
			MaxTotalBytes:    8,
			ReapInterval:     time.Hour,
		})
		if err != nil {
			t.Fatalf("newArtifactStore: %v", err)
		}

		tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-stage"}
		other := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-other"}

		_, putErr := store.Put(tenant, artifactPutParams{Filename: "broken.bin"}, 0, &chmodAndFailReader{
			payload: []byte("1234"),
			dir:     dir,
			failErr: io.ErrUnexpectedEOF,
		})
		if !errors.Is(putErr, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", putErr)
		}

		committed, reserved, _ := artifactStoreAccounting(store)
		if committed != 0 || reserved != 4 {
			t.Fatalf("expected committed=0 reserved=4 while staging temp file cannot be unlinked, got committed=%d reserved=%d", committed, reserved)
		}

		if _, err := store.Put(other, artifactPutParams{Filename: "too-big.bin"}, 0, bytes.NewReader([]byte("12345"))); !errors.Is(err, errArtifactStoreFull) {
			t.Fatalf("expected errArtifactStoreFull while leaked temp file holds 4 of 8 bytes, got %v", err)
		}

		// Persistent removal failure must be surfaced cleanly by Close().
		closeErr := store.Close()
		if closeErr == nil {
			t.Fatal("expected Close() to return error when pending staging file cannot be unlinked")
		}
	})
}

func TestArtifactStore_HeldReaderCountsAgainstTenantQuotaAcrossPurgeAndExpiry(t *testing.T) {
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
		Dir:                dir,
		TTL:                5 * time.Minute,
		ReapInterval:       time.Hour,
		MaxArtifactBytes:   8,
		MaxTenantArtifacts: 1,
		MaxTenantBytes:     4,
		MaxTotalBytes:      8,
		Now:                nowFn,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-a"}
	tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "tenant-b"}

	// 1. Held reader across PurgeAccount stays counted against tenant bytes & file count.
	meta1, err := store.Put(tenantA, artifactPutParams{
		Account:  "a@example.com",
		Provider: ProviderGoogle,
		Filename: "one.bin",
	}, 0, bytes.NewReader([]byte("1234")))
	if err != nil {
		t.Fatalf("Put meta1: %v", err)
	}

	_, _, rel1, err := store.OpenVerified(tenantA, meta1.ID)
	if err != nil {
		t.Fatalf("OpenVerified meta1: %v", err)
	}

	path1 := filepath.Join(dir, meta1.ID+".bin")

	if purged := store.PurgeAccount(tenantA, ProviderGoogle, "a@example.com"); purged != 1 {
		rel1()
		t.Fatalf("PurgeAccount = %d, want 1", purged)
	}

	genAfterPurge := store.CaptureGeneration(tenantA, ProviderGoogle, "a@example.com")

	if _, putErr := store.Put(tenantA, artifactPutParams{
		Account:  "a@example.com",
		Provider: ProviderGoogle,
		Filename: "two.bin",
	}, genAfterPurge, bytes.NewReader([]byte("5678"))); !errors.Is(putErr, errArtifactQuotaExceeded) {
		rel1()
		t.Fatalf("expected errArtifactQuotaExceeded for same-tenant Put while purged file is still held, got %v", putErr)
	}

	// Another tenant can still use the remaining 4 bytes of global capacity.
	metaB, err := store.Put(tenantB, artifactPutParams{
		Account:  "b@example.com",
		Provider: ProviderGoogle,
		Filename: "b.bin",
	}, 0, bytes.NewReader([]byte("bbbb")))
	if err != nil {
		rel1()
		t.Fatalf("Put tenantB: %v", err)
	}

	// Release twice -> file unlinks and tenantA quota decrements exactly once.
	rel1()
	rel1()

	if _, statErr := os.Stat(path1); !os.IsNotExist(statErr) {
		t.Fatalf("expected path1 unlinked after release, statErr=%v", statErr)
	}

	meta2, err := store.Put(tenantA, artifactPutParams{
		Account:  "a@example.com",
		Provider: ProviderGoogle,
		Filename: "two.bin",
	}, genAfterPurge, bytes.NewReader([]byte("5678")))
	if err != nil {
		t.Fatalf("expected tenantA Put to succeed after release+unlink, got %v", err)
	}

	// 2. Held reader across TTL expiry stays counted against tenant count (even for a 0-byte Put) and bytes.
	_, _, rel2, err := store.OpenVerified(tenantA, meta2.ID)
	if err != nil {
		t.Fatalf("OpenVerified meta2: %v", err)
	}

	path2 := filepath.Join(dir, meta2.ID+".bin")

	// Purge tenantB so global capacity is free, isolating tenantA quota.
	store.PurgeAccount(tenantB, ProviderGoogle, metaB.Account)

	clockMu.Lock()
	clock = clock.Add(10 * time.Minute)

	clockMu.Unlock()

	if _, putErr := store.Put(tenantA, artifactPutParams{
		Account:  "a@example.com",
		Provider: ProviderGoogle,
		Filename: "zero.bin",
	}, genAfterPurge, bytes.NewReader(nil)); !errors.Is(putErr, errArtifactQuotaExceeded) {
		rel2()
		t.Fatalf("expected errArtifactQuotaExceeded (tenant file count) while expired file is still held, got %v", putErr)
	}

	rel2()
	rel2()

	if _, statErr := os.Stat(path2); !os.IsNotExist(statErr) {
		t.Fatalf("expected path2 unlinked after release, statErr=%v", statErr)
	}

	if _, putErr := store.Put(tenantA, artifactPutParams{
		Account:  "a@example.com",
		Provider: ProviderGoogle,
		Filename: "three.bin",
	}, genAfterPurge, bytes.NewReader([]byte("9012"))); putErr != nil {
		t.Fatalf("expected tenantA Put to succeed after expired held file released, got %v", putErr)
	}
}

func TestArtifactStore_RetainsVerifiedRootHandleLifecycle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	assertRootMatches := func(stage string) {
		t.Helper()

		store.rootMu.RLock()
		root := store.root
		store.rootMu.RUnlock()

		if root == nil {
			t.Fatalf("%s: expected store.root != nil", stage)
		}

		rootInfo, statErr := root.Stat(".")
		if statErr != nil {
			t.Fatalf("%s: root.Stat(.): %v", stage, statErr)
		}

		if !os.SameFile(dirInfo, rootInfo) {
			t.Fatalf("%s: root handle does not match verified artifact dir", stage)
		}
	}

	assertRootMatches("after init")

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "root-lifecycle"}

	meta, err := store.Put(tenant, artifactPutParams{
		Account:  "user@example.com",
		Provider: ProviderGoogle,
		Filename: "pinned.bin",
	}, 0, bytes.NewReader([]byte("pinned-root-data")))
	if err != nil {
		_ = store.Close()

		t.Fatalf("Put: %v", err)
	}

	assertRootMatches("after Put")

	_, _, release, err := store.OpenVerified(tenant, meta.ID)
	if err != nil {
		_ = store.Close()

		t.Fatalf("OpenVerified: %v", err)
	}

	assertRootMatches("during OpenVerified")

	release()

	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	store.rootMu.RLock()
	rootAfterClose := store.root
	store.rootMu.RUnlock()

	if rootAfterClose != nil {
		t.Fatal("expected store.root == nil after Close")
	}
}

func TestArtifactStore_MissingPayloadReturnsNotFound(t *testing.T) {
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

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "missing-payload-tenant"}

	meta, err := store.Put(tenant, artifactPutParams{
		Account:  "user@example.com",
		Provider: ProviderGoogle,
		Filename: "vanished.bin",
	}, 0, strings.NewReader("payload-bytes"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Remove committed payload directly on disk before OpenVerified.
	if err := os.Remove(filepath.Join(dir, meta.ID+".bin")); err != nil {
		t.Fatalf("remove committed payload: %v", err)
	}

	_, _, _, openErr := store.OpenVerified(tenant, meta.ID)
	if !errors.Is(openErr, errArtifactNotFound) {
		t.Fatalf("expected errArtifactNotFound for missing payload, got %v", openErr)
	}

	if errors.Is(openErr, errArtifactIntegrity) {
		t.Fatalf("expected NOT errArtifactIntegrity for missing payload, got %v", openErr)
	}
}

type twoStageBlockingReader struct {
	firstChunk        []byte
	reads             int
	secondReadEntered chan struct{}
	unblock           chan struct{}
}

func (r *twoStageBlockingReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 1 {
		n := copy(p, r.firstChunk)
		return n, nil
	}

	if r.reads == 2 {
		close(r.secondReadEntered)
		<-r.unblock
	}

	return 0, io.EOF
}

func TestArtifactStore_CloseDuringInFlightPutCleansStagingAndFinalizes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "inflight-put-tenant"}
	reader := &twoStageBlockingReader{
		firstChunk:        []byte("1234"),
		secondReadEntered: make(chan struct{}),
		unblock:           make(chan struct{}),
	}

	putErrCh := make(chan error, 1)

	go func() {
		_, putErr := store.Put(tenant, artifactPutParams{
			Account:  "user@example.com",
			Provider: ProviderGoogle,
			Filename: "inflight.bin",
		}, 0, reader)
		putErrCh <- putErr
	}()

	// Wait until Put has staged 4 bytes and blocked on its second Read.
	<-reader.secondReadEntered

	committed, reserved, _ := artifactStoreAccounting(store)
	if committed != 0 || reserved != 4 {
		close(reader.unblock)
		_ = store.Close()

		t.Fatalf("expected committed=0 reserved=4 while Put blocked, got committed=%d reserved=%d", committed, reserved)
	}

	// Close concurrently while Put is in flight.
	if closeErr := store.Close(); closeErr != nil {
		close(reader.unblock)
		t.Fatalf("concurrent Close: %v", closeErr)
	}

	// Unblock reader to EOF so Put rolls back and cleans up its staging file.
	close(reader.unblock)

	putErr := <-putErrCh
	if !errors.Is(putErr, errArtifactStoreClosed) {
		t.Fatalf("expected errArtifactStoreClosed from in-flight Put, got %v", putErr)
	}

	// Verify 0 staging files, 0 artifact files, 0 reserved bytes, 0 pending removals.
	assertNoLeftoverTempOrWorkEntries(t, dir)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}

	for _, entry := range entries {
		if isOwnedArtifactFileName(entry.Name()) {
			t.Fatalf("unexpected committed artifact file left behind: %s", entry.Name())
		}
	}

	committed, reserved, tenantRes := artifactStoreAccounting(store)
	if committed != 0 || reserved != 0 || tenantRes != 0 {
		t.Fatalf("expected clean accounting after Put rollback, got committed=%d reserved=%d tenantRes=%d", committed, reserved, tenantRes)
	}

	store.mu.Lock()
	pendingCount := len(store.pendingRemovals)
	activeRefs := store.activeRefs
	store.mu.Unlock()

	if pendingCount != 0 || activeRefs != 0 {
		t.Fatalf("expected 0 pending removals and 0 activeRefs, got pending=%d activeRefs=%d", pendingCount, activeRefs)
	}

	store.rootMu.RLock()
	rootClosed := store.root == nil
	store.rootMu.RUnlock()

	if !rootClosed {
		t.Fatal("expected store.root == nil after in-flight Put completed cleanup")
	}

	// Verify lock was released cleanly by reopening a new store on the same explicit dir.
	reopened, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("reopen explicit artifact dir after Close+Put rollback: %v", err)
	}

	if closeErr := reopened.Close(); closeErr != nil {
		t.Fatalf("close reopened store: %v", closeErr)
	}
}

func TestDOCXSaveInRoot_PartialSaveFailedCleanupRetainsQuotas(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0500 unlink denial test requires non-root POSIX environment")
	}

	contractBytes := buildTestContractDOCXBytes(t)
	contractSize := int64(len(contractBytes))
	// Add >8 KiB of deterministic incompressible data so zip.Writer flushes
	// real partial bytes past its 4 KiB internal bufio.Writer buffer before
	// hitting partialLimit.
	incompressible := make([]byte, 0, 12*1024)

	digest := sha256.Sum256([]byte("partial-docx-save-seed"))
	for len(incompressible) < 12*1024 {
		incompressible = append(incompressible, digest[:]...)
		digest = sha256.Sum256(digest[:])
	}

	const (
		partialLimit = 6 * 1024
		quotaCap     = 16 * 1024
	)

	tenantA := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "partial-docx-tenant-a"}
	tenantB := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "partial-docx-tenant-b"}

	setupPartialBlockedSave := func(t *testing.T) (*artifactStore, string, string, int64) {
		t.Helper()

		dir := t.TempDir()

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:              dir,
			MaxArtifactBytes: quotaCap * 2,
			MaxTenantBytes:   quotaCap,
			MaxTotalBytes:    quotaCap,
			ReapInterval:     time.Hour,
		})
		if err != nil {
			t.Fatalf("newArtifactStore: %v", err)
		}

		workDirName, cleanupWorkDir, err := store.createWorkDir()
		if err != nil {
			_ = store.Close()

			t.Fatalf("createWorkDir: %v", err)
		}

		workDirPath := filepath.Join(dir, workDirName)

		t.Cleanup(func() {
			_ = os.Chmod(workDirPath, 0o700)
			_ = store.Close()
		})

		session, err := docx.OpenReaderAt(bytes.NewReader(contractBytes), contractSize)
		if err != nil {
			t.Fatalf("docx.OpenReaderAt: %v", err)
		}
		defer session.Close()

		session.AddRawPart("word/media/blob.bin", incompressible)

		res, err := store.reserveUpTo(tenantA, partialLimit)
		if err != nil {
			t.Fatalf("reserveUpTo: %v", err)
		}

		partialRel := filepath.Join(workDirName, "partial.docx")

		written, saveErr := saveDOCXSessionInRoot(store, session, partialRel, res)
		if !errors.Is(saveErr, docx.ErrOutputTooLarge) {
			t.Fatalf("expected docx.ErrOutputTooLarge, got %v", saveErr)
		}

		if written <= 0 || written > partialLimit {
			t.Fatalf("expected 0 < written <= %d, got %d", partialLimit, written)
		}

		// Block removal of partial.docx by making the work directory read-only.
		if chmodErr := os.Chmod(workDirPath, 0o500); chmodErr != nil {
			t.Fatalf("chmod workDir 0500: %v", chmodErr)
		}

		if rmErr := store.removeScratchFile(partialRel, res); rmErr == nil {
			t.Fatal("expected removeScratchFile to fail on 0500 work dir")
		}

		cleanupWorkDir()

		// Verify BOTH global and tenant quotas stay charged for the partial bytes.
		committed, reserved, tenantResCount := artifactStoreAccounting(store)
		if committed != 0 || reserved != written || tenantResCount != 1 {
			t.Fatalf("expected committed=0 reserved=%d tenantResCount=1, got committed=%d reserved=%d tenantResCount=%d",
				written, committed, reserved, tenantResCount)
		}

		store.mu.Lock()
		gotTenantRes := store.tenantReserved[tenantA]
		store.mu.Unlock()

		if gotTenantRes != written {
			t.Fatalf("tenantReserved[tenantA] = %d, want %d", gotTenantRes, written)
		}

		// Exceeding remaining capacity fails for BOTH same tenant (tenant quota) and other tenant (global quota).
		overPayload := bytes.Repeat([]byte("x"), int(quotaCap-written)+1)

		if _, putErr := store.Put(tenantA, artifactPutParams{Filename: "tenant-blocked.bin"}, 0, bytes.NewReader(overPayload)); !errors.Is(putErr, errArtifactQuotaExceeded) {
			t.Fatalf("expected errArtifactQuotaExceeded for tenantA while partial DOCX remains on disk, got %v", putErr)
		}

		if _, putErr := store.Put(tenantB, artifactPutParams{Filename: "global-blocked.bin"}, 0, bytes.NewReader(overPayload)); !errors.Is(putErr, errArtifactStoreFull) {
			t.Fatalf("expected errArtifactStoreFull for tenantB while partial DOCX remains on disk, got %v", putErr)
		}

		return store, dir, workDirPath, written
	}

	t.Run("quotas recover when permissions restored and drain retries", func(t *testing.T) {
		store, dir, workDirPath, _ := setupPartialBlockedSave(t)

		if chmodErr := os.Chmod(workDirPath, 0o700); chmodErr != nil {
			t.Fatalf("restore workDir 0700: %v", chmodErr)
		}

		if drainErr := store.drainPendingRemovals(); drainErr != nil {
			t.Fatalf("drainPendingRemovals after chmod 0700: %v", drainErr)
		}

		committed, reserved, tenantResCount := artifactStoreAccounting(store)
		if committed != 0 || reserved != 0 || tenantResCount != 0 {
			t.Fatalf("expected zeroed accounting after drain recovery, got committed=%d reserved=%d tenantResCount=%d",
				committed, reserved, tenantResCount)
		}

		assertNoLeftoverTempOrWorkEntries(t, dir)

		fullPayload := bytes.Repeat([]byte("y"), quotaCap)
		if _, putErr := store.Put(tenantA, artifactPutParams{Filename: "fits-now.bin"}, 0, bytes.NewReader(fullPayload)); putErr != nil {
			t.Fatalf("expected full-capacity Put to succeed after drain recovery, got %v", putErr)
		}
	})

	t.Run("persistent removal failure surfaces on Close", func(t *testing.T) {
		store, _, _, _ := setupPartialBlockedSave(t)

		if closeErr := store.Close(); closeErr == nil {
			t.Fatal("expected Close() to report persistent partial DOCX scratch removal failure")
		}
	})

	t.Run("deferred finalization failure after Close with live reader surfaces on follow-up Close", func(t *testing.T) {
		dir := t.TempDir()

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:              dir,
			MaxArtifactBytes: quotaCap * 2,
			MaxTenantBytes:   quotaCap,
			MaxTotalBytes:    quotaCap,
			ReapInterval:     time.Hour,
		})
		if err != nil {
			t.Fatalf("newArtifactStore: %v", err)
		}

		meta, err := store.Put(tenantA, artifactPutParams{Filename: "live.bin"}, 0, bytes.NewReader([]byte("held-payload")))
		if err != nil {
			_ = store.Close()

			t.Fatalf("Put: %v", err)
		}

		_, _, releaseReader, err := store.OpenVerified(tenantA, meta.ID)
		if err != nil {
			_ = store.Close()

			t.Fatalf("OpenVerified: %v", err)
		}

		workDirName, cleanupWorkDir, err := store.createWorkDir()
		if err != nil {
			releaseReader()

			_ = store.Close()

			t.Fatalf("createWorkDir: %v", err)
		}

		workDirPath := filepath.Join(dir, workDirName)

		t.Cleanup(func() {
			_ = os.Chmod(workDirPath, 0o700)

			releaseReader()
			cleanupWorkDir()
			_ = store.Close()
		})

		res, err := store.reserveUpTo(tenantA, partialLimit)
		if err != nil {
			t.Fatalf("reserveUpTo: %v", err)
		}

		// First Close() while verified reader is live must not deadlock.
		if firstCloseErr := store.Close(); firstCloseErr != nil {
			t.Fatalf("first Close() while reader held: %v", firstCloseErr)
		}

		session, err := docx.OpenReaderAt(bytes.NewReader(contractBytes), contractSize)
		if err != nil {
			t.Fatalf("docx.OpenReaderAt: %v", err)
		}
		defer session.Close()

		session.AddRawPart("word/media/blob.bin", incompressible)

		partialRel := filepath.Join(workDirName, "partial.docx")

		written, saveErr := saveDOCXSessionInRoot(store, session, partialRel, res)
		if !errors.Is(saveErr, docx.ErrOutputTooLarge) {
			t.Fatalf("expected docx.ErrOutputTooLarge, got %v", saveErr)
		}

		if written <= 0 || written > partialLimit {
			t.Fatalf("expected 0 < written <= %d, got %d", partialLimit, written)
		}

		if chmodErr := os.Chmod(workDirPath, 0o500); chmodErr != nil {
			t.Fatalf("chmod workDir 0500: %v", chmodErr)
		}

		if rmErr := store.removeScratchFile(partialRel, res); rmErr == nil {
			t.Fatal("expected removeScratchFile to fail on 0500 work dir")
		}

		cleanupWorkDir()

		// Releasing the last reader triggers deferred finalizeDirAndLock().
		releaseReader()

		// A follow-up Close() must observe the deferred finalization error.
		if secondCloseErr := store.Close(); secondCloseErr == nil {
			t.Fatal("expected second Close() to surface deferred finalization error")
		}

		store.rootMu.RLock()
		rootClosed := store.root == nil
		store.rootMu.RUnlock()

		if !rootClosed {
			t.Fatal("expected store.root == nil after deferred finalization")
		}
	})
}

func TestArtifactStore_OwnedTempDirRelocationPreservesReplacementSentinel(t *testing.T) {
	parentDir := t.TempDir()
	t.Setenv("TMPDIR", parentDir)

	store, err := newArtifactStore(artifactStoreConfig{
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore (auto temp dir): %v", err)
	}

	if !store.ownedDir {
		_ = store.Close()

		t.Fatal("expected ownedDir=true for auto-created temp dir")
	}

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "temp-dir-sentinel-tenant"}
	if _, putErr := store.Put(tenant, artifactPutParams{Filename: "owned.bin"}, 0, bytes.NewReader([]byte("ephemeral-bytes"))); putErr != nil {
		_ = store.Close()

		t.Fatalf("Put: %v", putErr)
	}

	origDir := store.dir
	relocatedDir := filepath.Join(parentDir, "relocated-auto-temp")

	if renameErr := os.Rename(origDir, relocatedDir); renameErr != nil {
		_ = store.Close()

		t.Fatalf("rename auto temp dir: %v", renameErr)
	}

	if mkdirErr := os.Mkdir(origDir, 0o700); mkdirErr != nil {
		_ = store.Close()

		t.Fatalf("create replacement dir at old path: %v", mkdirErr)
	}

	const sentinelContent = "do-not-delete-replacement-sentinel"

	sentinelPath := filepath.Join(origDir, "sentinel.txt")
	if writeErr := os.WriteFile(sentinelPath, []byte(sentinelContent), 0o600); writeErr != nil {
		_ = store.Close()

		t.Fatalf("write sentinel file: %v", writeErr)
	}

	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close(): %v", closeErr)
	}

	gotSentinel, readErr := os.ReadFile(sentinelPath)
	if readErr != nil {
		t.Fatalf("expected replacement sentinel file to remain intact: %v", readErr)
	}

	if string(gotSentinel) != sentinelContent {
		t.Fatalf("sentinel content = %q, want %q", string(gotSentinel), sentinelContent)
	}

	relocatedEntries, err := os.ReadDir(relocatedDir)
	if err != nil {
		t.Fatalf("ReadDir(relocatedDir): %v", err)
	}

	if len(relocatedEntries) != 0 {
		names := make([]string, 0, len(relocatedEntries))
		for _, e := range relocatedEntries {
			names = append(names, e.Name())
		}

		t.Fatalf("expected all owned files inside relocated temp dir to be removed through root, found %v", names)
	}
}

func TestCleanupOwnedArtifactRoot_PreOpenNilRootVerifiesIdentity(t *testing.T) {
	t.Parallel()

	t.Run("preserves replacement regular file", func(t *testing.T) {
		t.Parallel()

		parent := t.TempDir()

		origDir, err := os.MkdirTemp(parent, "workit-artifacts-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}

		createdInfo, err := os.Lstat(origDir)
		if err != nil {
			t.Fatalf("Lstat origDir: %v", err)
		}

		relocated := filepath.Join(parent, "relocated-for-file")
		if renameErr := os.Rename(origDir, relocated); renameErr != nil {
			t.Fatalf("Rename origDir: %v", renameErr)
		}

		const payload = "replacement-file-must-survive"
		if writeErr := os.WriteFile(origDir, []byte(payload), 0o600); writeErr != nil {
			t.Fatalf("WriteFile replacement: %v", writeErr)
		}

		if cleanErr := cleanupOwnedArtifactRoot(origDir, nil, createdInfo); cleanErr != nil {
			t.Fatalf("cleanupOwnedArtifactRoot(nil root, replacement file): %v", cleanErr)
		}

		got, readErr := os.ReadFile(origDir)
		if readErr != nil {
			t.Fatalf("expected replacement regular file to remain intact: %v", readErr)
		}

		if string(got) != payload {
			t.Fatalf("replacement file content = %q, want %q", string(got), payload)
		}
	})

	t.Run("preserves different empty replacement directory", func(t *testing.T) {
		t.Parallel()

		parent := t.TempDir()

		origDir, err := os.MkdirTemp(parent, "workit-artifacts-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}

		createdInfo, err := os.Lstat(origDir)
		if err != nil {
			t.Fatalf("Lstat origDir: %v", err)
		}

		// Keep the original directory relocated so the filesystem cannot reuse its inode
		// immediately for the replacement empty directory.
		relocated := filepath.Join(parent, "relocated-original")
		if renameErr := os.Rename(origDir, relocated); renameErr != nil {
			t.Fatalf("Rename origDir: %v", renameErr)
		}

		if mkErr := os.Mkdir(origDir, 0o700); mkErr != nil {
			t.Fatalf("Mkdir replacement dir: %v", mkErr)
		}

		replacementInfo, err := os.Lstat(origDir)
		if err != nil {
			t.Fatalf("Lstat replacement dir: %v", err)
		}

		if os.SameFile(createdInfo, replacementInfo) {
			t.Fatal("test setup failed: replacement dir shares identity with original dir")
		}

		if cleanErr := cleanupOwnedArtifactRoot(origDir, nil, createdInfo); cleanErr != nil {
			t.Fatalf("cleanupOwnedArtifactRoot(nil root, replacement dir): %v", cleanErr)
		}

		afterInfo, statErr := os.Lstat(origDir)
		if statErr != nil {
			t.Fatalf("expected replacement empty directory to remain intact: %v", statErr)
		}

		if !afterInfo.IsDir() || !os.SameFile(replacementInfo, afterInfo) {
			t.Fatal("expected replacement empty directory identity to remain unchanged")
		}
	})

	t.Run("skips removal when createdInfo is nil and removes verified original dir", func(t *testing.T) {
		t.Parallel()

		parent := t.TempDir()

		origDir, err := os.MkdirTemp(parent, "workit-artifacts-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}

		createdInfo, err := os.Lstat(origDir)
		if err != nil {
			t.Fatalf("Lstat origDir: %v", err)
		}

		if cleanErr := cleanupOwnedArtifactRoot(origDir, nil, nil); cleanErr != nil {
			t.Fatalf("cleanupOwnedArtifactRoot(nil root, nil info): %v", cleanErr)
		}

		if _, statErr := os.Lstat(origDir); statErr != nil {
			t.Fatalf("expected dir to remain when createdInfo is nil: %v", statErr)
		}

		if cleanErr := cleanupOwnedArtifactRoot(origDir, nil, createdInfo); cleanErr != nil {
			t.Fatalf("cleanupOwnedArtifactRoot(nil root, matching info): %v", cleanErr)
		}

		if _, statErr := os.Lstat(origDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected verified original dir to be removed, statErr=%v", statErr)
		}
	})
}
