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
	// DefaultArtifactMaxTotalBytes is the default store-wide byte budget across
	// all tenants and in-flight staging/scratch bytes (96 MiB), leaving headroom
	// below a 128 MiB tmpfs mount for filesystem metadata and transient overhead.
	DefaultArtifactMaxTotalBytes = 96 << 20

	maxArtifactBytes             = 16 << 20 // 16 MiB per artifact
	maxArtifactsPerTenant        = 32
	maxTenantArtifactBytes       = 64 << 20 // 64 MiB total per tenant
	defaultArtifactMaxTotalBytes = DefaultArtifactMaxTotalBytes
	defaultArtifactTTL           = 30 * time.Minute
	defaultArtifactReapInterval  = 1 * time.Minute
	artifactIDPrefix             = "art_"
	artifactIDRandomBytes        = 16 // 128-bit random ID -> 32 hex chars
	maxArtifactFilenameRunes     = 200
	maxDOCXZipEntries            = 1000
	maxDOCXUncompressedBytes     = 64 << 20 // 64 MiB total decompressed limit
	artifactLockFilename         = ".workit-artifacts.lock"
	artifactMarkerFilename       = ".workit-artifact-store-v1"
	artifactMarkerTempPrefix     = ".workit-marker-tmp-"
	artifactMarkerContent        = "workit-artifact-store-v1\n"
)

type artifactMarkerState uint8

const (
	artifactMarkerMissing artifactMarkerState = iota
	artifactMarkerValid
	artifactMarkerEmpty
)

var (
	errArtifactNotFound          = errors.New("mcp: artifact not found")
	errArtifactTooLarge          = errors.New("mcp: artifact_too_large")
	errArtifactQuotaExceeded     = errors.New("mcp: artifact_quota_exceeded")
	errArtifactStoreFull         = errors.New("mcp: artifact_store_full")
	errArtifactEphemeralRequired = errors.New("mcp: artifact_ephemeral_required")
	errArtifactInvalidConfig     = errors.New("mcp: invalid artifact store configuration")
	errArtifactIntegrity         = errors.New("mcp: artifact integrity verification failed")
	errArtifactStoreClosed       = errors.New("mcp: artifact store is closed")
	errArtifactAccountRevoked    = errors.New("mcp: artifact account revoked")
	errArtifactDirLocked         = errors.New("mcp: artifact directory is locked by another instance")
	errArtifactDirConflict       = errors.New("mcp: artifact directory contains pre-existing conflicting files")
	errDOCXUnsafeArchive         = errors.New("mcp: unsafe docx archive")
)

type artifactStoreConfig struct {
	Dir                string
	TTL                time.Duration
	ReapInterval       time.Duration
	MaxArtifactBytes   int64
	MaxTenantArtifacts int
	MaxTenantBytes     int64
	MaxTotalBytes      int64
	RequireEphemeral   bool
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
	maxTotalBytes      int64
	nowFn              func() time.Time

	mu              sync.Mutex
	closed          bool
	activeRefs      int
	committedBytes  int64
	reservedBytes   int64
	tenantReserved  map[TenantKey]int64
	items           map[string]*artifactEntry
	accountGen      map[artifactAccountKey]uint64
	trackedWorkDirs map[string]struct{}

	stopCh       chan struct{}
	doneCh       chan struct{}
	closeOnce    sync.Once
	finalizeOnce sync.Once
}

type artifactByteReservation struct {
	store    *artifactStore
	tenant   TenantKey
	bytes    int64
	released bool
}

func newArtifactStore(cfg artifactStoreConfig) (*artifactStore, error) {
	if cfg.MaxTotalBytes < 0 {
		return nil, fmt.Errorf("%w: max total bytes must be non-negative", errArtifactInvalidConfig)
	}

	maxTotalBytes := cfg.MaxTotalBytes
	if maxTotalBytes == 0 {
		maxTotalBytes = defaultArtifactMaxTotalBytes
	}

	dir := strings.TrimSpace(cfg.Dir)
	ownedDir := false

	switch {
	case cfg.RequireEphemeral:
		if dir == "" {
			return nil, fmt.Errorf("%w: explicit artifact directory is required", errArtifactEphemeralRequired)
		}

		if err := verifyEphemeralTmpfsDir(dir, maxTotalBytes); err != nil {
			return nil, err
		}

		dir = filepath.Clean(dir)
	case dir == "":
		tmpDir, err := os.MkdirTemp("", "workit-artifacts-*")
		if err != nil {
			return nil, fmt.Errorf("create artifact temp dir: %w", err)
		}

		dir = tmpDir
		ownedDir = true
	default:
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create artifact dir: %w", err)
		}
	}

	cleanupDir := func() {
		if ownedDir {
			_ = os.RemoveAll(dir)
		}
	}

	if !cfg.RequireEphemeral {
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // private directory requires 0700 traverse bit.
			cleanupDir()

			return nil, fmt.Errorf("chmod artifact dir: %w", err)
		}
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
		maxTotalBytes:      maxTotalBytes,
		nowFn:              nowFn,
		tenantReserved:     make(map[TenantKey]int64),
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

func (s *artifactStore) reserveBytes(tenant TenantKey, n int64) (*artifactByteReservation, error) {
	if n < 0 {
		return nil, fmt.Errorf("%w: reservation size must be non-negative", errArtifactInvalidConfig)
	}

	normTenant := tenant.normalized()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errArtifactStoreClosed
	}

	s.pruneExpiredLocked(s.nowFn().UTC())

	if err := s.checkCapacityLocked(normTenant, n); err != nil {
		return nil, err
	}

	if n > 0 {
		s.reservedBytes += n
		if normTenant.Subject != "" {
			s.tenantReserved[normTenant] += n
		}
	}

	return &artifactByteReservation{
		store:  s,
		tenant: normTenant,
		bytes:  n,
	}, nil
}

func (s *artifactStore) checkCapacityLocked(normTenant TenantKey, delta int64) error {
	if delta <= 0 {
		return nil
	}

	if normTenant.Subject != "" {
		var tenantCommitted int64

		for _, entry := range s.items {
			if entry.meta.Tenant == normTenant {
				tenantCommitted += entry.meta.SizeBytes
			}
		}

		tenantUsed := tenantCommitted + s.tenantReserved[normTenant]
		if tenantUsed >= s.maxTenantBytes || delta > s.maxTenantBytes-tenantUsed {
			return fmt.Errorf(
				"%w: max %d artifacts and %d bytes per tenant",
				errArtifactQuotaExceeded,
				s.maxTenantArtifacts,
				s.maxTenantBytes,
			)
		}
	}

	globalUsed := s.committedBytes + s.reservedBytes
	if globalUsed >= s.maxTotalBytes || delta > s.maxTotalBytes-globalUsed {
		return fmt.Errorf(
			"%w: global artifact store capacity %d bytes exceeded",
			errArtifactStoreFull,
			s.maxTotalBytes,
		)
	}

	return nil
}

func (r *artifactByteReservation) grow(delta int64) error {
	if delta <= 0 {
		return nil
	}

	r.store.mu.Lock()
	defer r.store.mu.Unlock()

	if r.released || r.store.closed {
		return errArtifactStoreClosed
	}

	r.store.pruneExpiredLocked(r.store.nowFn().UTC())

	if err := r.store.checkCapacityLocked(r.tenant, delta); err != nil {
		return err
	}

	r.store.reservedBytes += delta
	r.bytes += delta

	if r.tenant.Subject != "" {
		r.store.tenantReserved[r.tenant] += delta
	}

	return nil
}

func (r *artifactByteReservation) shrinkTo(target int64) {
	if target < 0 {
		target = 0
	}

	r.store.mu.Lock()
	defer r.store.mu.Unlock()

	if r.released || target >= r.bytes {
		return
	}

	diff := r.bytes - target
	r.bytes = target
	r.store.reservedBytes -= diff

	if r.tenant.Subject != "" {
		r.store.tenantReserved[r.tenant] -= diff
		if r.store.tenantReserved[r.tenant] <= 0 {
			delete(r.store.tenantReserved, r.tenant)
		}
	}
}

func (r *artifactByteReservation) reserved() int64 {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()

	return r.bytes
}

func (r *artifactByteReservation) release() {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()

	r.releaseLocked()
}

func (r *artifactByteReservation) releaseLocked() {
	if r.released {
		return
	}

	r.released = true

	if r.bytes <= 0 {
		return
	}

	r.store.reservedBytes -= r.bytes

	if r.tenant.Subject != "" {
		r.store.tenantReserved[r.tenant] -= r.bytes
		if r.store.tenantReserved[r.tenant] <= 0 {
			delete(r.store.tenantReserved, r.tenant)
		}
	}

	r.bytes = 0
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

	res, err := s.reserveBytes(normTenant, 0)
	if err != nil {
		return artifactMeta{}, err
	}
	defer res.release()

	tmpPath, sizeBytes, sumHex, err := s.writeBoundedTempFile(r, res)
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

	tenantCount := 0

	for _, entry := range s.items {
		if entry.meta.Tenant == normTenant {
			tenantCount++
		}
	}

	if tenantCount >= s.maxTenantArtifacts {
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

	res.releaseLocked()

	s.committedBytes += sizeBytes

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

func (s *artifactStore) writeBoundedTempFile(r io.Reader, res *artifactByteReservation) (string, int64, string, error) {
	var (
		tmpFile *os.File
		tmpPath string
		written int64
	)

	cleanup := true

	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}

		if cleanup && tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	ensureTempFile := func() error {
		if tmpFile != nil {
			return nil
		}

		f, err := os.CreateTemp(s.dir, ".art-tmp-*")
		if err != nil {
			return fmt.Errorf("create artifact temp file: %w", err)
		}

		tmpFile = f
		tmpPath = f.Name()

		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod artifact temp file: %w", err)
		}

		return nil
	}

	hasher := sha256.New()
	buf := make([]byte, 32*1024)

	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			if int64(n) > s.maxArtifactBytes-written {
				return "", 0, "", fmt.Errorf(
					"%w: artifact exceeds %d byte limit",
					errArtifactTooLarge,
					s.maxArtifactBytes,
				)
			}

			if res != nil {
				if err := res.grow(int64(n)); err != nil {
					return "", 0, "", err
				}
			}

			if err := ensureTempFile(); err != nil {
				return "", 0, "", err
			}

			if _, err := tmpFile.Write(buf[:n]); err != nil {
				return "", 0, "", fmt.Errorf("write artifact bytes: %w", err)
			}

			_, _ = hasher.Write(buf[:n])
			written += int64(n)
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}

			return "", 0, "", fmt.Errorf("write artifact bytes: %w", readErr)
		}
	}

	if err := ensureTempFile(); err != nil {
		return "", 0, "", err
	}

	closeErr := tmpFile.Close()
	tmpFile = nil

	if closeErr != nil {
		return "", 0, "", fmt.Errorf("close artifact temp file: %w", closeErr)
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
			if shouldRemove {
				s.committedBytes -= entry.meta.SizeBytes
			}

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
	if entry.removed {
		return
	}

	delete(s.items, id)
	entry.removed = true

	if entry.refs == 0 {
		s.committedBytes -= entry.meta.SizeBytes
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
