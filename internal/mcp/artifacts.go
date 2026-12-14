package mcp

import (
	"archive/zip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/gofrs/flock"
)

const (
	maxArtifactBytes            = 16 << 20 // 16 MiB per artifact
	maxArtifactsPerTenant       = 32
	maxTenantArtifactBytes      = 64 << 20 // 64 MiB total per tenant
	defaultArtifactTTL          = 30 * time.Minute
	defaultArtifactReapInterval = 1 * time.Minute
	artifactIDPrefix            = "art_"
	artifactIDRandomBytes       = 16 // 128-bit random ID -> 32 hex chars
	maxArtifactFilenameRunes    = 200
	maxDOCXZipEntries           = 1000
	maxDOCXUncompressedBytes    = 64 << 20 // 64 MiB total decompressed limit
	artifactLockFilename        = ".workit-artifacts.lock"
	artifactMarkerFilename      = ".workit-artifact-store-v1"
	artifactMarkerTempPrefix    = ".workit-marker-tmp-"
	artifactMarkerContent       = "workit-artifact-store-v1\n"
)

type artifactMarkerState uint8

const (
	artifactMarkerMissing artifactMarkerState = iota
	artifactMarkerValid
	artifactMarkerEmpty
)

var (
	errArtifactNotFound       = errors.New("mcp: artifact not found")
	errArtifactTooLarge       = errors.New("mcp: artifact_too_large")
	errArtifactQuotaExceeded  = errors.New("mcp: artifact_quota_exceeded")
	errArtifactIntegrity      = errors.New("mcp: artifact integrity verification failed")
	errArtifactStoreClosed    = errors.New("mcp: artifact store is closed")
	errArtifactAccountRevoked = errors.New("mcp: artifact account revoked")
	errArtifactDirLocked      = errors.New("mcp: artifact directory is locked by another instance")
	errArtifactDirConflict    = errors.New("mcp: artifact directory contains pre-existing conflicting files")
	errDOCXUnsafeArchive      = errors.New("mcp: unsafe docx archive")
)

type artifactStoreConfig struct {
	Dir                string
	TTL                time.Duration
	ReapInterval       time.Duration
	MaxArtifactBytes   int64
	MaxTenantArtifacts int
	MaxTenantBytes     int64
	Now                func() time.Time
}

type artifactMeta struct {
	ID                 string    `json:"artifact_id"`
	Tenant             TenantKey `json:"-"`
	Account            string    `json:"account,omitempty"`
	Provider           Provider  `json:"provider,omitempty"`
	SourceOp           string    `json:"source_op"`
	SourceID           string    `json:"source_id,omitempty"`
	SourceRevision     string    `json:"source_revision,omitempty"`
	Filename           string    `json:"filename"`
	MimeType           string    `json:"mime_type"`
	SizeBytes          int64     `json:"size_bytes"`
	SHA256             string    `json:"sha256"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	DerivedFromID      string    `json:"derived_from_id,omitempty"`
	Immutable          bool      `json:"immutable"`
	IsDerivativeExport bool      `json:"is_derivative_export,omitempty"`
	accountGen         uint64
}

type artifactAccountKey struct {
	tenant   TenantKey
	provider Provider
	account  string
}

func makeArtifactAccountKey(tenant TenantKey, provider Provider, account string) artifactAccountKey {
	return artifactAccountKey{
		tenant:   tenant.normalized(),
		provider: Provider(strings.ToLower(strings.TrimSpace(string(provider)))),
		account:  normalizeAccount(account),
	}
}

type artifactPutParams struct {
	Account            string
	Provider           Provider
	SourceOp           string
	SourceID           string
	SourceRevision     string
	Filename           string
	MimeType           string
	DerivedFromID      string
	IsDerivativeExport bool
}

type artifactEntry struct {
	meta    artifactMeta
	path    string
	refs    int
	removed bool
}

type artifactStore struct {
	dir                string
	ownedDir           bool
	dirLock            *flock.Flock
	ttl                time.Duration
	reapInterval       time.Duration
	maxArtifactBytes   int64
	maxTenantArtifacts int
	maxTenantBytes     int64
	nowFn              func() time.Time

	mu              sync.Mutex
	closed          bool
	activeRefs      int
	items           map[string]*artifactEntry
	accountGen      map[artifactAccountKey]uint64
	trackedWorkDirs map[string]struct{}

	stopCh       chan struct{}
	doneCh       chan struct{}
	closeOnce    sync.Once
	finalizeOnce sync.Once
}

func newArtifactStore(cfg artifactStoreConfig) (*artifactStore, error) {
	dir := strings.TrimSpace(cfg.Dir)
	ownedDir := false

	if dir == "" {
		tmpDir, err := os.MkdirTemp("", "workit-artifacts-*")
		if err != nil {
			return nil, fmt.Errorf("create artifact temp dir: %w", err)
		}

		dir = tmpDir
		ownedDir = true
	} else {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create artifact dir: %w", err)
		}
	}

	cleanupDir := func() {
		if ownedDir {
			_ = os.RemoveAll(dir)
		}
	}

	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // private directory requires 0700 traverse bit.
		cleanupDir()

		return nil, fmt.Errorf("chmod artifact dir: %w", err)
	}

	lockPath := filepath.Join(dir, artifactLockFilename)
	dirLock := flock.New(lockPath)

	locked, err := dirLock.TryLock()
	if err != nil {
		cleanupDir()

		return nil, fmt.Errorf("lock artifact dir: %w", err)
	}

	if !locked {
		cleanupDir()

		return nil, errArtifactDirLocked
	}

	_ = os.Chmod(lockPath, 0o600)

	markerPath := filepath.Join(dir, artifactMarkerFilename)

	markerState, markerErr := validateArtifactMarker(markerPath)
	if markerErr != nil {
		_ = dirLock.Unlock()

		cleanupDir()

		return nil, markerErr
	}

	switch markerState {
	case artifactMarkerMissing, artifactMarkerEmpty:
		if conflictErr := checkUnmarkedArtifactDirConflicts(dir); conflictErr != nil {
			_ = dirLock.Unlock()

			cleanupDir()

			return nil, conflictErr
		}

		if writeErr := writeArtifactMarker(dir); writeErr != nil {
			_ = dirLock.Unlock()

			cleanupDir()

			return nil, writeErr
		}
	case artifactMarkerValid:
		if sweepErr := sweepOwnedArtifactEntries(dir); sweepErr != nil {
			_ = dirLock.Unlock()

			cleanupDir()

			return nil, fmt.Errorf("sweep abandoned artifacts: %w", sweepErr)
		}
	}

	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultArtifactTTL
	}

	reapInterval := cfg.ReapInterval
	if reapInterval <= 0 {
		reapInterval = defaultArtifactReapInterval
	}

	maxBytes := cfg.MaxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = maxArtifactBytes
	}

	maxCount := cfg.MaxTenantArtifacts
	if maxCount <= 0 {
		maxCount = maxArtifactsPerTenant
	}

	maxTenantBytes := cfg.MaxTenantBytes
	if maxTenantBytes <= 0 {
		maxTenantBytes = maxTenantArtifactBytes
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	store := &artifactStore{
		dir:                dir,
		ownedDir:           ownedDir,
		dirLock:            dirLock,
		ttl:                ttl,
		reapInterval:       reapInterval,
		maxArtifactBytes:   maxBytes,
		maxTenantArtifacts: maxCount,
		maxTenantBytes:     maxTenantBytes,
		nowFn:              nowFn,
		items:              make(map[string]*artifactEntry),
		accountGen:         make(map[artifactAccountKey]uint64),
		trackedWorkDirs:    make(map[string]struct{}),
		stopCh:             make(chan struct{}),
		doneCh:             make(chan struct{}),
	}

	go store.reaperLoop()

	return store, nil
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}

	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

func isOwnedArtifactFileName(name string) bool {
	if !strings.HasSuffix(name, ".bin") {
		return false
	}

	return isValidArtifactID(strings.TrimSuffix(name, ".bin"))
}

func isOwnedArtifactTempFileName(name string) bool {
	if !strings.HasPrefix(name, ".art-tmp-") {
		return false
	}

	return isASCIIDigits(strings.TrimPrefix(name, ".art-tmp-"))
}

func isOwnedMarkerTempFileName(name string) bool {
	if !strings.HasPrefix(name, artifactMarkerTempPrefix) {
		return false
	}

	return isASCIIDigits(strings.TrimPrefix(name, artifactMarkerTempPrefix))
}

func isOwnedDOCXWorkDirName(name string) bool {
	if !strings.HasPrefix(name, ".docx-work-") {
		return false
	}

	return isASCIIDigits(strings.TrimPrefix(name, ".docx-work-"))
}

func validateArtifactMarker(markerPath string) (artifactMarkerState, error) {
	info, err := os.Lstat(markerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return artifactMarkerMissing, nil
		}

		return artifactMarkerMissing, fmt.Errorf("stat artifact store marker: %w", err)
	}

	if !info.Mode().IsRegular() {
		return artifactMarkerMissing, fmt.Errorf("%w: marker %s is not a regular file", errArtifactDirConflict, artifactMarkerFilename)
	}

	if info.Size() == 0 {
		return artifactMarkerEmpty, nil
	}

	if info.Size() != int64(len(artifactMarkerContent)) {
		return artifactMarkerMissing, fmt.Errorf("%w: marker %s has invalid content", errArtifactDirConflict, artifactMarkerFilename)
	}

	data, err := os.ReadFile(markerPath) //nolint:gosec // markerPath is inside validated artifact dir.
	if err != nil {
		return artifactMarkerMissing, fmt.Errorf("read artifact store marker: %w", err)
	}

	if string(data) != artifactMarkerContent {
		return artifactMarkerMissing, fmt.Errorf("%w: marker %s has invalid content", errArtifactDirConflict, artifactMarkerFilename)
	}

	return artifactMarkerValid, nil
}

func writeArtifactMarker(dir string) error {
	f, err := os.CreateTemp(dir, artifactMarkerTempPrefix+"*")
	if err != nil {
		return fmt.Errorf("create artifact store marker temp file: %w", err)
	}

	tmpPath := f.Name()
	cleanup := true

	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()

		return fmt.Errorf("chmod artifact store marker temp file: %w", err)
	}

	if _, err := io.WriteString(f, artifactMarkerContent); err != nil {
		_ = f.Close()

		return fmt.Errorf("write artifact store marker: %w", err)
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()

		return fmt.Errorf("sync artifact store marker: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close artifact store marker: %w", err)
	}

	markerPath := filepath.Join(dir, artifactMarkerFilename)
	if err := os.Rename(tmpPath, markerPath); err != nil {
		return fmt.Errorf("rename artifact store marker: %w", err)
	}

	cleanup = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync artifact store dir: %w", err)
	}

	return nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		// Windows FlushFileBuffers rejects read-only directory handles with ACCESS_DENIED.
		return nil
	}

	dirFile, err := os.Open(dir) //nolint:gosec // dir is the validated artifact store directory.
	if err != nil {
		return fmt.Errorf("open artifact dir for sync: %w", err)
	}
	defer dirFile.Close()

	if err := dirFile.Sync(); err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EROFS) {
			return nil
		}

		return fmt.Errorf("sync artifact dir: %w", err)
	}

	return nil
}

func isOwnedGeneratedName(name string) bool {
	return isOwnedArtifactFileName(name) ||
		isOwnedArtifactTempFileName(name) ||
		isOwnedMarkerTempFileName(name) ||
		isOwnedDOCXWorkDirName(name)
}

func checkUnmarkedArtifactDirConflicts(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read artifact dir: %w", err)
	}

	for _, entry := range entries {
		if isOwnedGeneratedName(entry.Name()) {
			return fmt.Errorf("%w: pre-existing entry %q in unmarked directory", errArtifactDirConflict, entry.Name())
		}
	}

	return nil
}

func isOwnedArtifactEntry(entry os.DirEntry) bool {
	name := entry.Name()
	mode := entry.Type()

	if mode.IsRegular() {
		return isOwnedArtifactFileName(name) ||
			isOwnedArtifactTempFileName(name) ||
			isOwnedMarkerTempFileName(name)
	}

	if mode.IsDir() {
		return isOwnedDOCXWorkDirName(name)
	}

	return false
}

func sweepOwnedArtifactEntries(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read artifact dir: %w", err)
	}

	for _, entry := range entries {
		if !isOwnedArtifactEntry(entry) {
			continue
		}

		fullPath := filepath.Join(dir, entry.Name())

		var rmErr error
		if entry.Type().IsDir() {
			rmErr = os.RemoveAll(fullPath)
		} else {
			rmErr = os.Remove(fullPath)
		}

		if rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("remove abandoned artifact entry %s: %w", entry.Name(), rmErr)
		}
	}

	return nil
}

func (s *artifactStore) reaperLoop() {
	defer close(s.doneCh)

	ticker := time.NewTicker(s.reapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.reapExpired()
		}
	}
}

func (s *artifactStore) reapExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || len(s.items) == 0 {
		return
	}

	s.pruneExpiredLocked(s.nowFn().UTC())
}

func (s *artifactStore) Close() error {
	var closeErr error

	s.closeOnce.Do(func() {
		close(s.stopCh)
		<-s.doneCh

		s.mu.Lock()
		s.closed = true

		for id, entry := range s.items {
			s.deleteEntryLocked(id, entry)
		}

		canFinalize := s.activeRefs == 0
		s.mu.Unlock()

		if canFinalize {
			closeErr = s.finalizeDirAndLock()
		}
	})

	return closeErr
}

func (s *artifactStore) finalizeDirAndLock() error {
	var retErr error

	s.finalizeOnce.Do(func() {
		if s.ownedDir {
			if s.dirLock != nil {
				_ = s.dirLock.Unlock()
			}

			if err := os.RemoveAll(s.dir); err != nil {
				retErr = fmt.Errorf("remove ephemeral artifact dir: %w", err)
			}

			return
		}

		s.mu.Lock()

		workDirs := make([]string, 0, len(s.trackedWorkDirs))
		for p := range s.trackedWorkDirs {
			workDirs = append(workDirs, p)
		}

		clear(s.trackedWorkDirs)
		s.mu.Unlock()

		for _, p := range workDirs {
			if err := os.RemoveAll(p); err != nil && !os.IsNotExist(err) && retErr == nil {
				retErr = fmt.Errorf("remove tracked work dir: %w", err)
			}
		}

		if s.dirLock != nil {
			if err := s.dirLock.Unlock(); err != nil && retErr == nil {
				retErr = fmt.Errorf("unlock artifact dir: %w", err)
			}
		}
	})

	return retErr
}

func (s *artifactStore) createWorkDir() (string, func(), error) {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return "", nil, errArtifactStoreClosed
	}

	s.mu.Unlock()

	tmpDir, err := os.MkdirTemp(s.dir, ".docx-work-*")
	if err != nil {
		return "", nil, fmt.Errorf("create docx work dir: %w", err)
	}

	if chmodErr := os.Chmod(tmpDir, 0o700); chmodErr != nil { //nolint:gosec // private directory requires 0700 traverse bit.
		_ = os.RemoveAll(tmpDir)

		return "", nil, fmt.Errorf("chmod docx work dir: %w", chmodErr)
	}

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		_ = os.RemoveAll(tmpDir)

		return "", nil, errArtifactStoreClosed
	}

	s.trackedWorkDirs[tmpDir] = struct{}{}
	s.mu.Unlock()

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.trackedWorkDirs, tmpDir)
			s.mu.Unlock()

			_ = os.RemoveAll(tmpDir)
		})
	}

	return tmpDir, cleanup, nil
}

func (s *artifactStore) CaptureGeneration(tenant TenantKey, provider Provider, account string) uint64 {
	key := makeArtifactAccountKey(tenant, provider, account)

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.accountGen[key]
}

func (s *artifactStore) Put(tenant TenantKey, params artifactPutParams, expectedGen uint64, r io.Reader) (artifactMeta, error) {
	if err := tenant.Validate(); err != nil {
		return artifactMeta{}, err
	}

	if r == nil {
		return artifactMeta{}, fmt.Errorf("%w: artifact reader is required", errInvalidToolArgs)
	}

	normTenant := tenant.normalized()

	id, err := newArtifactID()
	if err != nil {
		return artifactMeta{}, err
	}

	tmpPath, sizeBytes, sumHex, err := s.writeBoundedTempFile(r)
	if err != nil {
		return artifactMeta{}, err
	}

	cleanupTmp := true

	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	finalPath := filepath.Join(s.dir, id+".bin")
	acctKey := makeArtifactAccountKey(normTenant, params.Provider, params.Account)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return artifactMeta{}, errArtifactStoreClosed
	}

	if acctKey.provider != "" && acctKey.account != "" {
		if s.accountGen[acctKey] != expectedGen {
			return artifactMeta{}, errArtifactAccountRevoked
		}
	}

	now := s.nowFn().UTC()
	s.pruneExpiredLocked(now)

	var (
		tenantCount int
		tenantBytes int64
	)

	for _, entry := range s.items {
		if entry.meta.Tenant == normTenant {
			tenantCount++
			tenantBytes += entry.meta.SizeBytes
		}
	}

	if tenantCount >= s.maxTenantArtifacts || tenantBytes+sizeBytes > s.maxTenantBytes {
		return artifactMeta{}, fmt.Errorf(
			"%w: max %d artifacts and %d bytes per tenant",
			errArtifactQuotaExceeded,
			s.maxTenantArtifacts,
			s.maxTenantBytes,
		)
	}

	if err := os.Rename(tmpPath, finalPath); err != nil {
		return artifactMeta{}, fmt.Errorf("commit artifact file: %w", err)
	}

	cleanupTmp = false

	mimeType := strings.TrimSpace(params.MimeType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	meta := artifactMeta{
		ID:                 id,
		Tenant:             normTenant,
		Account:            strings.TrimSpace(params.Account),
		Provider:           params.Provider,
		SourceOp:           strings.TrimSpace(params.SourceOp),
		SourceID:           strings.TrimSpace(params.SourceID),
		SourceRevision:     strings.TrimSpace(params.SourceRevision),
		Filename:           sanitizeArtifactFilename(params.Filename, "artifact.bin"),
		MimeType:           mimeType,
		SizeBytes:          sizeBytes,
		SHA256:             sumHex,
		CreatedAt:          now,
		ExpiresAt:          now.Add(s.ttl),
		DerivedFromID:      strings.TrimSpace(params.DerivedFromID),
		Immutable:          true,
		IsDerivativeExport: params.IsDerivativeExport,
	}

	s.items[id] = &artifactEntry{
		meta: meta,
		path: finalPath,
	}

	return meta, nil
}

func (s *artifactStore) writeBoundedTempFile(r io.Reader) (string, int64, string, error) {
	tmpFile, err := os.CreateTemp(s.dir, ".art-tmp-*")
	if err != nil {
		return "", 0, "", fmt.Errorf("create artifact temp file: %w", err)
	}

	tmpPath := tmpFile.Name()
	cleanup := true

	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", 0, "", fmt.Errorf("chmod artifact temp file: %w", err)
	}

	hasher := sha256.New()
	limited := io.LimitReader(r, s.maxArtifactBytes+1)

	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	closeErr := tmpFile.Close()

	if copyErr != nil {
		return "", 0, "", fmt.Errorf("write artifact bytes: %w", copyErr)
	}

	if closeErr != nil {
		return "", 0, "", fmt.Errorf("close artifact temp file: %w", closeErr)
	}

	if written > s.maxArtifactBytes {
		return "", 0, "", fmt.Errorf(
			"%w: artifact exceeds %d byte limit",
			errArtifactTooLarge,
			s.maxArtifactBytes,
		)
	}

	cleanup = false

	return tmpPath, written, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (s *artifactStore) OpenVerified(tenant TenantKey, id string) (artifactMeta, string, func(), error) {
	if err := tenant.Validate(); err != nil {
		return artifactMeta{}, "", nil, err
	}

	trimmedID := strings.TrimSpace(id)
	if !isValidArtifactID(trimmedID) {
		return artifactMeta{}, "", nil, errArtifactNotFound
	}

	normTenant := tenant.normalized()

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return artifactMeta{}, "", nil, errArtifactStoreClosed
	}

	now := s.nowFn().UTC()

	entry, ok := s.items[trimmedID]
	if !ok {
		s.mu.Unlock()
		return artifactMeta{}, "", nil, errArtifactNotFound
	}

	if !now.Before(entry.meta.ExpiresAt) {
		s.deleteEntryLocked(trimmedID, entry)
		s.mu.Unlock()

		return artifactMeta{}, "", nil, errArtifactNotFound
	}

	// Strictly hide existence across tenants.
	if entry.meta.Tenant != normTenant {
		s.mu.Unlock()
		return artifactMeta{}, "", nil, errArtifactNotFound
	}

	entry.refs++
	s.activeRefs++
	meta := entry.meta
	meta.accountGen = s.accountGen[makeArtifactAccountKey(entry.meta.Tenant, entry.meta.Provider, entry.meta.Account)]
	filePath := entry.path

	s.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			s.mu.Lock()

			entry.refs--
			s.activeRefs--
			shouldRemove := entry.removed && entry.refs == 0
			shouldFinalize := s.closed && s.activeRefs == 0
			p := entry.path

			s.mu.Unlock()

			if shouldRemove {
				_ = os.Remove(p)
			}

			if shouldFinalize {
				_ = s.finalizeDirAndLock()
			}
		})
	}

	if err := verifyArtifactFile(filePath, meta.SHA256, meta.SizeBytes); err != nil {
		release()
		return artifactMeta{}, "", nil, err
	}

	return meta, filePath, release, nil
}

func (s *artifactStore) PurgeAccount(tenant TenantKey, provider Provider, account string) int {
	key := makeArtifactAccountKey(tenant, provider, account)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.accountGen[key]++

	purgedIDs := make(map[string]struct{})
	purged := 0

	for id, entry := range s.items {
		entryKey := makeArtifactAccountKey(entry.meta.Tenant, entry.meta.Provider, entry.meta.Account)
		if entryKey == key {
			s.deleteEntryLocked(id, entry)
			purgedIDs[id] = struct{}{}

			purged++
		}
	}

	// Transitively invalidate any derived artifact referencing a purged source.
	for len(purgedIDs) > 0 {
		added := false

		for id, entry := range s.items {
			if entry.meta.Tenant != key.tenant {
				continue
			}

			if _, parentPurged := purgedIDs[entry.meta.DerivedFromID]; parentPurged {
				s.deleteEntryLocked(id, entry)
				purgedIDs[id] = struct{}{}

				purged++
				added = true
			}
		}

		if !added {
			break
		}
	}

	return purged
}

func (s *artifactStore) pruneExpiredLocked(now time.Time) {
	for id, entry := range s.items {
		if !now.Before(entry.meta.ExpiresAt) {
			s.deleteEntryLocked(id, entry)
		}
	}
}

func (s *artifactStore) deleteEntryLocked(id string, entry *artifactEntry) {
	delete(s.items, id)
	entry.removed = true

	if entry.refs == 0 {
		_ = os.Remove(entry.path)
	}
}

func newArtifactID() (string, error) {
	buf := make([]byte, artifactIDRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate artifact id: %w", err)
	}

	return artifactIDPrefix + hex.EncodeToString(buf), nil
}

func isValidArtifactID(id string) bool {
	if !strings.HasPrefix(id, artifactIDPrefix) {
		return false
	}

	hexPart := strings.TrimPrefix(id, artifactIDPrefix)
	if len(hexPart) != hex.EncodedLen(artifactIDRandomBytes) {
		return false
	}

	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func verifyArtifactFile(filePath, expectedSHA256 string, expectedSize int64) error {
	f, err := os.Open(filePath) //nolint:gosec // filePath is generated from validated artifact ID inside store dir.
	if err != nil {
		if os.IsNotExist(err) {
			return errArtifactNotFound
		}

		return fmt.Errorf("%w: open file: %w", errArtifactIntegrity, err)
	}
	defer f.Close()

	hasher := sha256.New()

	n, err := io.Copy(hasher, f)
	if err != nil {
		return fmt.Errorf("%w: read file: %w", errArtifactIntegrity, err)
	}

	if n != expectedSize {
		return fmt.Errorf("%w: size mismatch", errArtifactIntegrity)
	}

	actualHex := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedSHA256)) != 1 {
		return fmt.Errorf("%w: sha256 mismatch", errArtifactIntegrity)
	}

	return nil
}

func validateDOCXZipSafety(filePath string) error {
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		return fmt.Errorf("%w: invalid zip archive: %w", errDOCXUnsafeArchive, err)
	}
	defer zr.Close()

	if len(zr.File) == 0 {
		return fmt.Errorf("%w: empty zip archive", errDOCXUnsafeArchive)
	}

	if len(zr.File) > maxDOCXZipEntries {
		return fmt.Errorf("%w: entry count %d exceeds limit %d", errDOCXUnsafeArchive, len(zr.File), maxDOCXZipEntries)
	}

	var totalUncompressed int64

	for _, entry := range zr.File {
		if err := validateZipEntryPath(entry.Name); err != nil {
			return err
		}

		if entry.UncompressedSize64 > uint64(maxDOCXUncompressedBytes) {
			return fmt.Errorf(
				"%w: entry %q declared uncompressed size exceeds %d byte limit",
				errDOCXUnsafeArchive,
				entry.Name,
				maxDOCXUncompressedBytes,
			)
		}

		remaining := maxDOCXUncompressedBytes - totalUncompressed
		if remaining < 0 {
			return fmt.Errorf("%w: total uncompressed size exceeds %d byte limit", errDOCXUnsafeArchive, maxDOCXUncompressedBytes)
		}

		rc, err := entry.Open()
		if err != nil {
			return fmt.Errorf("%w: open zip entry %q: %w", errDOCXUnsafeArchive, entry.Name, err)
		}

		n, copyErr := io.Copy(io.Discard, io.LimitReader(rc, remaining+1))
		closeErr := rc.Close()

		if copyErr != nil {
			return fmt.Errorf("%w: decompress entry %q: %w", errDOCXUnsafeArchive, entry.Name, copyErr)
		}

		if closeErr != nil {
			return fmt.Errorf("%w: close entry %q: %w", errDOCXUnsafeArchive, entry.Name, closeErr)
		}

		totalUncompressed += n
		if totalUncompressed > maxDOCXUncompressedBytes {
			return fmt.Errorf(
				"%w: total uncompressed size exceeds %d byte limit",
				errDOCXUnsafeArchive,
				maxDOCXUncompressedBytes,
			)
		}
	}

	return nil
}

func validateZipEntryPath(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty zip entry path", errDOCXUnsafeArchive)
	}

	if strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("%w: zip entry contains NUL byte", errDOCXUnsafeArchive)
	}

	if strings.Contains(name, `\`) {
		return fmt.Errorf("%w: backslash in zip entry path %q rejected", errDOCXUnsafeArchive, name)
	}

	if strings.HasPrefix(name, "/") || filepath.IsAbs(name) {
		return fmt.Errorf("%w: absolute zip entry path %q rejected", errDOCXUnsafeArchive, name)
	}

	// Reject Windows drive-prefixed paths like C:foo.
	if len(name) >= 2 && name[1] == ':' && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) {
		return fmt.Errorf("%w: drive-prefixed zip entry path %q rejected", errDOCXUnsafeArchive, name)
	}

	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal zip entry %q rejected", errDOCXUnsafeArchive, name)
		}
	}

	cleaned := path.Clean(name)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("%w: path traversal zip entry %q rejected", errDOCXUnsafeArchive, name)
	}

	return nil
}

func sanitizeArtifactFilename(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}

	// Strip any directory prefix on either Unix or Windows separators.
	trimmed = strings.ReplaceAll(trimmed, `\`, "/")
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 {
		trimmed = trimmed[idx+1:]
	}

	var sb strings.Builder

	for _, r := range trimmed {
		switch {
		case r == 0 || unicode.IsControl(r):
			continue
		case r == '/' || r == '\\' || r == ':':
			sb.WriteByte('_')
		default:
			sb.WriteRune(r)
		}
	}

	cleaned := strings.TrimSpace(sb.String())
	cleaned = strings.TrimLeft(cleaned, ".")

	for strings.Contains(cleaned, "..") {
		cleaned = strings.ReplaceAll(cleaned, "..", ".")
	}

	if cleaned == "" || cleaned == "." {
		return fallback
	}

	runes := []rune(cleaned)
	if len(runes) > maxArtifactFilenameRunes {
		ext := filepath.Ext(cleaned)
		extRunes := []rune(ext)

		if len(extRunes) > 0 && len(extRunes) < maxArtifactFilenameRunes/2 {
			stem := runes[:maxArtifactFilenameRunes-len(extRunes)]
			cleaned = string(stem) + ext
		} else {
			cleaned = string(runes[:maxArtifactFilenameRunes])
		}
	}

	return cleaned
}
