package mcp

import (
	"archive/zip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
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
	errArtifactTempNameExhausted = errors.New("mcp: exhausted unique temporary names")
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

// VerifyEphemeralArtifactDir verifies that dir satisfies the platform's
// ephemeral tmpfs artifact directory requirements for a store with budget
// minCapacityBytes without creating or modifying any files.
func VerifyEphemeralArtifactDir(dir string, minCapacityBytes int64) error {
	if minCapacityBytes < 0 {
		return fmt.Errorf("%w: max total bytes must be non-negative", errArtifactInvalidConfig)
	}

	if minCapacityBytes == 0 {
		minCapacityBytes = defaultArtifactMaxTotalBytes
	}

	return verifyEphemeralTmpfsDir(dir, minCapacityBytes)
}

type artifactEntry struct {
	meta    artifactMeta
	name    string
	refs    int
	removed bool
}

type pendingRemoval struct {
	name       string
	tenant     TenantKey
	sizeBytes  int64
	isArtifact bool
	isDir      bool
}

type artifactStore struct {
	dir                string
	ownedDir           bool
	rootMu             sync.RWMutex
	root               *os.Root
	dirLock            artifactDirLock
	ttl                time.Duration
	reapInterval       time.Duration
	maxArtifactBytes   int64
	maxTenantArtifacts int
	maxTenantBytes     int64
	maxTotalBytes      int64
	nowFn              func() time.Time

	mu                   sync.Mutex
	closed               bool
	activeRefs           int
	finalized            bool
	finalizeErr          error
	committedBytes       int64
	tenantCommittedBytes map[TenantKey]int64
	tenantCommittedCount map[TenantKey]int
	reservedBytes        int64
	tenantReserved       map[TenantKey]int64
	items                map[string]*artifactEntry
	pendingRemovals      map[string]*pendingRemoval
	accountGen           map[artifactAccountKey]uint64
	trackedWorkDirs      map[string]struct{}

	stopCh       chan struct{}
	doneCh       chan struct{}
	closeOnce    sync.Once
	finalizeOnce sync.Once
}

type artifactByteReservation struct {
	store    *artifactStore
	tenant   TenantKey
	bytes    int64
	limitErr error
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

	var (
		root        *os.Root
		createdInfo os.FileInfo
	)

	switch {
	case cfg.RequireEphemeral:
		if dir == "" {
			return nil, fmt.Errorf("%w: explicit artifact directory is required", errArtifactEphemeralRequired)
		}

		verifiedRoot, cleanedDir, verifyErr := openAndVerifyEphemeralTmpfsRoot(dir, maxTotalBytes)
		if verifyErr != nil {
			return nil, verifyErr
		}

		root = verifiedRoot
		dir = cleanedDir
	case dir == "":
		tmpDir, err := os.MkdirTemp("", "workit-artifacts-*")
		if err != nil {
			return nil, fmt.Errorf("create artifact temp dir: %w", err)
		}

		if info, lstatErr := os.Lstat(tmpDir); lstatErr == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			createdInfo = info
		}

		dir = tmpDir
		ownedDir = true
	default:
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create artifact dir: %w", err)
		}
	}

	cleanupDir := func() {
		if root != nil {
			if ownedDir {
				_ = cleanupOwnedArtifactRoot(dir, root, createdInfo)
				return
			}

			_ = root.Close()

			return
		}

		if ownedDir {
			_ = cleanupOwnedArtifactRoot(dir, nil, createdInfo)
		}
	}

	if !cfg.RequireEphemeral {
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // private directory requires 0700 traverse bit.
			cleanupDir()

			return nil, fmt.Errorf("chmod artifact dir: %w", err)
		}

		openedRoot, openErr := os.OpenRoot(dir)
		if openErr != nil {
			cleanupDir()

			return nil, fmt.Errorf("open artifact dir root: %w", openErr)
		}

		root = openedRoot
	}

	dirLock, err := acquireArtifactDirLock(root, dir)
	if err != nil {
		cleanupDir()

		return nil, err
	}

	markerState, markerErr := validateArtifactMarker(root)
	if markerErr != nil {
		_ = dirLock.Unlock()

		cleanupDir()

		return nil, markerErr
	}

	switch markerState {
	case artifactMarkerMissing, artifactMarkerEmpty:
		if conflictErr := checkUnmarkedArtifactDirConflicts(root); conflictErr != nil {
			_ = dirLock.Unlock()

			cleanupDir()

			return nil, conflictErr
		}

		if writeErr := writeArtifactMarker(root); writeErr != nil {
			_ = dirLock.Unlock()

			cleanupDir()

			return nil, writeErr
		}
	case artifactMarkerValid:
		if sweepErr := sweepOwnedArtifactEntries(root); sweepErr != nil {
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
		dir:                  dir,
		ownedDir:             ownedDir,
		root:                 root,
		dirLock:              dirLock,
		ttl:                  ttl,
		reapInterval:         reapInterval,
		maxArtifactBytes:     maxBytes,
		maxTenantArtifacts:   maxCount,
		maxTenantBytes:       maxTenantBytes,
		maxTotalBytes:        maxTotalBytes,
		nowFn:                nowFn,
		tenantCommittedBytes: make(map[TenantKey]int64),
		tenantCommittedCount: make(map[TenantKey]int),
		tenantReserved:       make(map[TenantKey]int64),
		items:                make(map[string]*artifactEntry),
		pendingRemovals:      make(map[string]*pendingRemoval),
		accountGen:           make(map[artifactAccountKey]uint64),
		trackedWorkDirs:      make(map[string]struct{}),
		stopCh:               make(chan struct{}),
		doneCh:               make(chan struct{}),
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

func randomASCIIDigits() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate random suffix: %w", err)
	}

	return strconv.FormatUint(binary.BigEndian.Uint64(b[:]), 10), nil
}

func createTempFileInRoot(root *os.Root, prefix string) (*os.File, string, error) {
	const maxAttempts = 64

	for range maxAttempts {
		suffix, err := randomASCIIDigits()
		if err != nil {
			return nil, "", err
		}

		name := prefix + suffix

		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, name, nil
		}

		if !errors.Is(err, os.ErrExist) {
			return nil, "", fmt.Errorf("open temp file %q in root: %w", name, err)
		}
	}

	return nil, "", fmt.Errorf("create temp file with prefix %q: %w", prefix, errArtifactTempNameExhausted)
}

func createWorkDirInRoot(root *os.Root) (string, error) {
	const maxAttempts = 64

	for range maxAttempts {
		suffix, err := randomASCIIDigits()
		if err != nil {
			return "", err
		}

		name := ".docx-work-" + suffix

		err = root.Mkdir(name, 0o700)
		if err == nil {
			return name, nil
		}

		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("mkdir %q in root: %w", name, err)
		}
	}

	return "", fmt.Errorf("create docx work dir: %w", errArtifactTempNameExhausted)
}

func readRootDirEntries(root *os.Root) ([]os.DirEntry, error) {
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open artifact dir: %w", err)
	}
	defer dirFile.Close()

	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("read artifact dir: %w", err)
	}

	return entries, nil
}

func validateArtifactMarker(root *os.Root) (artifactMarkerState, error) {
	info, err := root.Lstat(artifactMarkerFilename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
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

	data, err := root.ReadFile(artifactMarkerFilename)
	if err != nil {
		return artifactMarkerMissing, fmt.Errorf("read artifact store marker: %w", err)
	}

	if string(data) != artifactMarkerContent {
		return artifactMarkerMissing, fmt.Errorf("%w: marker %s has invalid content", errArtifactDirConflict, artifactMarkerFilename)
	}

	return artifactMarkerValid, nil
}

func writeArtifactMarker(root *os.Root) error {
	f, tmpName, err := createTempFileInRoot(root, artifactMarkerTempPrefix)
	if err != nil {
		return fmt.Errorf("create artifact store marker temp file: %w", err)
	}

	cleanup := true

	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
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

	if err := root.Rename(tmpName, artifactMarkerFilename); err != nil {
		return fmt.Errorf("rename artifact store marker: %w", err)
	}

	cleanup = false

	if err := syncRootDir(root); err != nil {
		return fmt.Errorf("sync artifact store dir: %w", err)
	}

	return nil
}

func syncRootDir(root *os.Root) error {
	if runtime.GOOS == "windows" {
		// Windows FlushFileBuffers rejects read-only directory handles with ACCESS_DENIED.
		return nil
	}

	dirFile, err := root.Open(".")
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

func checkUnmarkedArtifactDirConflicts(root *os.Root) error {
	entries, err := readRootDirEntries(root)
	if err != nil {
		return err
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

func sweepOwnedArtifactEntries(root *os.Root) error {
	entries, err := readRootDirEntries(root)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if !isOwnedArtifactEntry(entry) {
			continue
		}

		var rmErr error
		if entry.Type().IsDir() {
			rmErr = root.RemoveAll(entry.Name())
		} else {
			rmErr = root.Remove(entry.Name())
		}

		if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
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

func (s *artifactStore) removeInRoot(relPath string, isDir bool) error {
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()

	if s.root == nil {
		return errArtifactStoreClosed
	}

	if isDir {
		if err := s.root.RemoveAll(relPath); err != nil {
			return fmt.Errorf("remove dir %q in root: %w", relPath, err)
		}

		return nil
	}

	if err := s.root.Remove(relPath); err != nil {
		return fmt.Errorf("remove %q in root: %w", relPath, err)
	}

	return nil
}

func (s *artifactStore) renameInRoot(oldName, newName string) error {
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()

	if s.root == nil {
		return errArtifactStoreClosed
	}

	if err := s.root.Rename(oldName, newName); err != nil {
		return fmt.Errorf("rename %q to %q in root: %w", oldName, newName, err)
	}

	return nil
}

func (s *artifactStore) openInRoot(relPath string) (*os.File, error) {
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()

	if s.root == nil {
		return nil, errArtifactStoreClosed
	}

	f, err := s.root.Open(relPath)
	if err != nil {
		return nil, fmt.Errorf("open %q in root: %w", relPath, err)
	}

	return f, nil
}

func (s *artifactStore) openFileInRoot(relPath string, flag int, perm os.FileMode) (*os.File, error) {
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()

	if s.root == nil {
		return nil, errArtifactStoreClosed
	}

	f, err := s.root.OpenFile(relPath, flag, perm)
	if err != nil {
		return nil, fmt.Errorf("open file %q in root: %w", relPath, err)
	}

	return f, nil
}

func (s *artifactStore) statInRoot(relPath string) (os.FileInfo, error) {
	s.rootMu.RLock()
	defer s.rootMu.RUnlock()

	if s.root == nil {
		return nil, errArtifactStoreClosed
	}

	info, err := s.root.Stat(relPath)
	if err != nil {
		return nil, fmt.Errorf("stat %q in root: %w", relPath, err)
	}

	return info, nil
}

func (s *artifactStore) removeScratchFile(relPath string, res *artifactByteReservation) error {
	err := s.removeInRoot(relPath, false)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		if res != nil {
			res.release()
		}

		return nil
	}

	// Keep reserved bytes charged until the file is confirmed removed or absent.
	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		sizeBytes int64
		tenant    TenantKey
	)

	if res != nil && !res.released {
		sizeBytes = res.bytes
		tenant = res.tenant
		res.released = true
		res.bytes = 0
	}

	if existing, ok := s.pendingRemovals[relPath]; ok {
		existing.sizeBytes += sizeBytes
	} else {
		s.pendingRemovals[relPath] = &pendingRemoval{
			name:       relPath,
			tenant:     tenant,
			sizeBytes:  sizeBytes,
			isArtifact: false,
			isDir:      false,
		}
	}

	return err
}

func (s *artifactStore) drainPendingRemovals() error {
	s.mu.Lock()

	if len(s.pendingRemovals) == 0 {
		s.mu.Unlock()
		return nil
	}

	snapshot := make([]*pendingRemoval, 0, len(s.pendingRemovals))
	for _, pr := range s.pendingRemovals {
		snapshot = append(snapshot, pr)
	}

	s.mu.Unlock()

	var firstErr error

	for _, pr := range snapshot {
		err := s.removeInRoot(pr.name, pr.isDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = fmt.Errorf("remove pending artifact path %s: %w", pr.name, err)
			}

			continue
		}

		s.mu.Lock()

		if cur, ok := s.pendingRemovals[pr.name]; ok && cur == pr {
			delete(s.pendingRemovals, pr.name)

			if pr.isDir {
				delete(s.trackedWorkDirs, pr.name)
			}

			if pr.isArtifact {
				s.committedBytes -= pr.sizeBytes
				if pr.tenant.Subject != "" {
					s.tenantCommittedBytes[pr.tenant] -= pr.sizeBytes
					if s.tenantCommittedBytes[pr.tenant] <= 0 {
						delete(s.tenantCommittedBytes, pr.tenant)
					}

					s.tenantCommittedCount[pr.tenant]--
					if s.tenantCommittedCount[pr.tenant] <= 0 {
						delete(s.tenantCommittedCount, pr.tenant)
					}
				}
			} else if pr.sizeBytes > 0 {
				s.reservedBytes -= pr.sizeBytes
				if pr.tenant.Subject != "" {
					s.tenantReserved[pr.tenant] -= pr.sizeBytes
					if s.tenantReserved[pr.tenant] <= 0 {
						delete(s.tenantReserved, pr.tenant)
					}
				}
			}
		}

		s.mu.Unlock()
	}

	return firstErr
}

func (s *artifactStore) reapExpired() {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return
	}

	if len(s.items) > 0 {
		s.pruneExpiredLocked(s.nowFn().UTC())
	}

	hasPending := len(s.pendingRemovals) > 0
	s.mu.Unlock()

	if hasPending {
		_ = s.drainPendingRemovals()
	}
}

func (s *artifactStore) Close() error {
	var immediateDrainErr error

	s.closeOnce.Do(func() {
		close(s.stopCh)
		<-s.doneCh

		s.mu.Lock()
		s.closed = true

		for id, entry := range s.items {
			s.deleteEntryLocked(id, entry)
		}

		hasRefs := s.activeRefs > 0
		s.mu.Unlock()

		if hasRefs {
			immediateDrainErr = s.drainPendingRemovals()
		}
	})

	s.mu.Lock()
	finalized := s.finalized
	finErr := s.finalizeErr
	canFinalize := s.closed && s.activeRefs == 0 && !s.finalized
	s.mu.Unlock()

	if canFinalize {
		return s.finalizeDirAndLock()
	}

	if finalized {
		return finErr
	}

	return immediateDrainErr
}

func (s *artifactStore) finalizeDirAndLock() error {
	s.finalizeOnce.Do(func() {
		var errs []error

		if drainErr := s.drainPendingRemovals(); drainErr != nil {
			errs = append(errs, drainErr)
		}

		s.mu.Lock()

		workDirs := make([]string, 0, len(s.trackedWorkDirs))
		for name := range s.trackedWorkDirs {
			workDirs = append(workDirs, name)
		}

		clear(s.trackedWorkDirs)
		s.mu.Unlock()

		for _, name := range workDirs {
			if err := s.removeInRoot(name, true); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove tracked work dir: %w", err))
			}
		}

		if s.dirLock != nil {
			if err := s.dirLock.Unlock(); err != nil {
				errs = append(errs, fmt.Errorf("unlock artifact dir: %w", err))
			}
		}

		s.rootMu.Lock()
		root := s.root
		s.root = nil
		s.rootMu.Unlock()

		if root != nil {
			if s.ownedDir {
				if err := cleanupOwnedArtifactRoot(s.dir, root, nil); err != nil {
					errs = append(errs, err)
				}
			} else if err := root.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close artifact dir root: %w", err))
			}
		}

		s.mu.Lock()
		s.finalizeErr = errors.Join(errs...)
		s.finalized = true
		s.mu.Unlock()
	})

	s.mu.Lock()
	retErr := s.finalizeErr
	s.mu.Unlock()

	return retErr
}

func removeRootContents(root *os.Root) error {
	dirFile, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open artifact dir root for cleanup: %w", err)
	}

	entries, readErr := dirFile.ReadDir(-1)
	closeErr := dirFile.Close()

	if readErr != nil {
		return fmt.Errorf("read artifact dir root entries: %w", readErr)
	}

	var errs []error
	if closeErr != nil {
		errs = append(errs, fmt.Errorf("close artifact dir root handle: %w", closeErr))
	}

	for _, entry := range entries {
		if rmErr := root.RemoveAll(entry.Name()); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %q from ephemeral artifact dir: %w", entry.Name(), rmErr))
		}
	}

	return errors.Join(errs...)
}

func cleanupOwnedArtifactRoot(dir string, root *os.Root, createdInfo os.FileInfo) error {
	var (
		errs         []error
		expectedInfo os.FileInfo
		statErr      error
	)

	if root != nil {
		expectedInfo, statErr = root.Stat(".")

		if rmErr := removeRootContents(root); rmErr != nil {
			errs = append(errs, rmErr)
		}

		if closeErr := root.Close(); closeErr != nil {
			errs = append(errs, fmt.Errorf("close artifact dir root: %w", closeErr))
		}

		if len(errs) > 0 {
			return errors.Join(errs...)
		}

		if statErr != nil {
			return fmt.Errorf("stat artifact dir root: %w", statErr)
		}
	} else {
		if createdInfo == nil || createdInfo.Mode()&os.ModeSymlink != 0 || !createdInfo.IsDir() {
			return nil
		}

		expectedInfo = createdInfo
	}

	pathInfo, lstatErr := os.Lstat(dir)
	if lstatErr != nil {
		if errors.Is(lstatErr, os.ErrNotExist) {
			return nil
		}

		return fmt.Errorf("lstat ephemeral artifact dir: %w", lstatErr)
	}

	if pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.IsDir() || !os.SameFile(expectedInfo, pathInfo) {
		return nil
	}

	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove ephemeral artifact dir: %w", err)
	}

	return nil
}

func (s *artifactStore) createWorkDir() (string, func(), error) {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return "", nil, errArtifactStoreClosed
	}

	s.mu.Unlock()

	s.rootMu.RLock()

	if s.root == nil {
		s.rootMu.RUnlock()
		return "", nil, errArtifactStoreClosed
	}

	workName, err := createWorkDirInRoot(s.root)
	if err != nil {
		s.rootMu.RUnlock()
		return "", nil, fmt.Errorf("create docx work dir: %w", err)
	}

	if chmodErr := s.root.Chmod(workName, 0o700); chmodErr != nil {
		_ = s.root.RemoveAll(workName)
		s.rootMu.RUnlock()

		return "", nil, fmt.Errorf("chmod docx work dir: %w", chmodErr)
	}

	s.rootMu.RUnlock()

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		_ = s.removeInRoot(workName, true)

		return "", nil, errArtifactStoreClosed
	}

	s.trackedWorkDirs[workName] = struct{}{}
	s.mu.Unlock()

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			rmErr := s.removeInRoot(workName, true)
			if rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
				s.mu.Lock()
				delete(s.trackedWorkDirs, workName)
				hasPending := len(s.pendingRemovals) > 0
				s.mu.Unlock()

				if hasPending {
					_ = s.drainPendingRemovals()
				}

				return
			}

			s.mu.Lock()

			if _, exists := s.pendingRemovals[workName]; !exists {
				s.pendingRemovals[workName] = &pendingRemoval{
					name:  workName,
					isDir: true,
				}
			}

			s.mu.Unlock()
		})
	}

	return workName, cleanup, nil
}

func (s *artifactStore) CaptureGeneration(tenant TenantKey, provider Provider, account string) uint64 {
	key := makeArtifactAccountKey(tenant, provider, account)

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.accountGen[key]
}

func (s *artifactStore) pruneAndDrain() error {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return errArtifactStoreClosed
	}

	s.pruneExpiredLocked(s.nowFn().UTC())
	hasPending := len(s.pendingRemovals) > 0
	s.mu.Unlock()

	if hasPending {
		_ = s.drainPendingRemovals()
	}

	return nil
}

func (s *artifactStore) reserveBytes(tenant TenantKey, n int64) (*artifactByteReservation, error) {
	if n < 0 {
		return nil, fmt.Errorf("%w: reservation size must be non-negative", errArtifactInvalidConfig)
	}

	normTenant := tenant.normalized()

	if err := s.pruneAndDrain(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errArtifactStoreClosed
	}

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

// reserveUpTo atomically reserves up to maxDesired bytes within both tenant
// and global remaining capacity, recording the sentinel error representing the
// binding limit (errArtifactTooLarge, errArtifactQuotaExceeded, or
// errArtifactStoreFull) on the returned reservation.
func (s *artifactStore) reserveUpTo(tenant TenantKey, maxDesired int64) (*artifactByteReservation, error) {
	if maxDesired <= 0 {
		return nil, fmt.Errorf("%w: reservation ceiling must be positive", errArtifactInvalidConfig)
	}

	normTenant := tenant.normalized()

	if err := s.pruneAndDrain(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, errArtifactStoreClosed
	}

	availTenant := int64(math.MaxInt64)

	if normTenant.Subject != "" {
		tenantUsed := s.tenantCommittedBytes[normTenant] + s.tenantReserved[normTenant]

		availTenant = s.maxTenantBytes - tenantUsed
		if availTenant <= 0 {
			return nil, fmt.Errorf(
				"%w: max %d artifacts and %d bytes per tenant",
				errArtifactQuotaExceeded,
				s.maxTenantArtifacts,
				s.maxTenantBytes,
			)
		}
	}

	globalUsed := s.committedBytes + s.reservedBytes

	availGlobal := s.maxTotalBytes - globalUsed
	if availGlobal <= 0 {
		return nil, fmt.Errorf(
			"%w: global artifact store capacity %d bytes exceeded",
			errArtifactStoreFull,
			s.maxTotalBytes,
		)
	}

	budget := maxDesired
	limitErr := errArtifactTooLarge

	if normTenant.Subject != "" && availTenant < budget && availTenant <= availGlobal {
		budget = availTenant
		limitErr = errArtifactQuotaExceeded
	} else if availGlobal < budget {
		budget = availGlobal
		limitErr = errArtifactStoreFull
	}

	s.reservedBytes += budget
	if normTenant.Subject != "" {
		s.tenantReserved[normTenant] += budget
	}

	return &artifactByteReservation{
		store:    s,
		tenant:   normTenant,
		bytes:    budget,
		limitErr: limitErr,
	}, nil
}

func (s *artifactStore) checkCapacityLocked(normTenant TenantKey, delta int64) error {
	if delta <= 0 {
		return nil
	}

	if normTenant.Subject != "" {
		tenantUsed := s.tenantCommittedBytes[normTenant] + s.tenantReserved[normTenant]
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

	if err := r.store.pruneAndDrain(); err != nil {
		return err
	}

	r.store.mu.Lock()
	defer r.store.mu.Unlock()

	if r.released || r.store.closed {
		return errArtifactStoreClosed
	}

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

func (s *artifactStore) acquireActiveRef() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return errArtifactStoreClosed
	}

	s.activeRefs++

	return nil
}

func (s *artifactStore) releaseActiveRef() {
	s.mu.Lock()

	s.activeRefs--
	shouldFinalize := s.closed && s.activeRefs == 0

	s.mu.Unlock()

	if shouldFinalize {
		_ = s.finalizeDirAndLock()
	}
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

	if refErr := s.acquireActiveRef(); refErr != nil {
		return artifactMeta{}, refErr
	}
	defer s.releaseActiveRef()

	res, err := s.reserveBytes(normTenant, 0)
	if err != nil {
		return artifactMeta{}, err
	}
	defer res.release()

	tmpName, sizeBytes, sumHex, err := s.writeBoundedTempFile(r, res)
	if err != nil {
		return artifactMeta{}, err
	}

	cleanupTmp := true

	defer func() {
		if cleanupTmp {
			_ = s.removeScratchFile(tmpName, res)
		}
	}()

	finalName := id + ".bin"
	acctKey := makeArtifactAccountKey(normTenant, params.Provider, params.Account)

	if err := s.pruneAndDrain(); err != nil {
		return artifactMeta{}, err
	}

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

	if s.tenantCommittedCount[normTenant] >= s.maxTenantArtifacts {
		return artifactMeta{}, fmt.Errorf(
			"%w: max %d artifacts and %d bytes per tenant",
			errArtifactQuotaExceeded,
			s.maxTenantArtifacts,
			s.maxTenantBytes,
		)
	}

	if err := s.renameInRoot(tmpName, finalName); err != nil {
		return artifactMeta{}, fmt.Errorf("commit artifact file: %w", err)
	}

	cleanupTmp = false

	res.releaseLocked()

	s.committedBytes += sizeBytes
	s.tenantCommittedBytes[normTenant] += sizeBytes
	s.tenantCommittedCount[normTenant]++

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
		name: finalName,
	}

	return meta, nil
}

func (s *artifactStore) writeBoundedTempFile(r io.Reader, res *artifactByteReservation) (string, int64, string, error) {
	var (
		tmpFile *os.File
		tmpName string
		written int64
	)

	cleanup := true

	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}

		if cleanup && tmpName != "" {
			_ = s.removeScratchFile(tmpName, res)
		}
	}()

	ensureTempFile := func() error {
		if tmpFile != nil {
			return nil
		}

		s.rootMu.RLock()

		if s.root == nil {
			s.rootMu.RUnlock()
			return errArtifactStoreClosed
		}

		f, name, err := createTempFileInRoot(s.root, ".art-tmp-")
		s.rootMu.RUnlock()

		if err != nil {
			return fmt.Errorf("create artifact temp file: %w", err)
		}

		tmpFile = f
		tmpName = name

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

	return tmpName, written, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (s *artifactStore) OpenVerified(tenant TenantKey, id string) (artifactMeta, *os.File, func(), error) {
	if err := tenant.Validate(); err != nil {
		return artifactMeta{}, nil, nil, err
	}

	trimmedID := strings.TrimSpace(id)
	if !isValidArtifactID(trimmedID) {
		return artifactMeta{}, nil, nil, errArtifactNotFound
	}

	normTenant := tenant.normalized()

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return artifactMeta{}, nil, nil, errArtifactStoreClosed
	}

	now := s.nowFn().UTC()

	entry, ok := s.items[trimmedID]
	if !ok {
		s.mu.Unlock()
		return artifactMeta{}, nil, nil, errArtifactNotFound
	}

	if !now.Before(entry.meta.ExpiresAt) {
		s.deleteEntryLocked(trimmedID, entry)
		s.mu.Unlock()
		_ = s.drainPendingRemovals()

		return artifactMeta{}, nil, nil, errArtifactNotFound
	}

	// Strictly hide existence across tenants.
	if entry.meta.Tenant != normTenant {
		s.mu.Unlock()
		return artifactMeta{}, nil, nil, errArtifactNotFound
	}

	entry.refs++
	s.activeRefs++
	meta := entry.meta
	meta.accountGen = s.accountGen[makeArtifactAccountKey(entry.meta.Tenant, entry.meta.Provider, entry.meta.Account)]
	fileName := entry.name

	s.mu.Unlock()

	var verifiedFile *os.File

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			if verifiedFile != nil {
				_ = verifiedFile.Close()
				verifiedFile = nil
			}

			s.mu.Lock()

			entry.refs--
			s.activeRefs--
			shouldDrain := false

			if entry.removed && entry.refs == 0 {
				s.enqueueArtifactRemovalLocked(entry)
				shouldDrain = true
			}

			shouldFinalize := s.closed && s.activeRefs == 0

			s.mu.Unlock()

			if shouldDrain && !shouldFinalize {
				_ = s.drainPendingRemovals()
			}

			if shouldFinalize {
				_ = s.finalizeDirAndLock()
			}
		})
	}

	f, err := s.openAndVerifyArtifactFile(fileName, meta.SHA256, meta.SizeBytes)
	if err != nil {
		release()
		return artifactMeta{}, nil, nil, err
	}

	verifiedFile = f

	return meta, f, release, nil
}

func (s *artifactStore) PurgeAccount(tenant TenantKey, provider Provider, account string) int {
	key := makeArtifactAccountKey(tenant, provider, account)

	s.mu.Lock()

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

	hasPending := len(s.pendingRemovals) > 0
	s.mu.Unlock()

	if hasPending {
		_ = s.drainPendingRemovals()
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
		s.enqueueArtifactRemovalLocked(entry)
	}
}

func (s *artifactStore) enqueueArtifactRemovalLocked(entry *artifactEntry) {
	if _, exists := s.pendingRemovals[entry.name]; exists {
		return
	}

	s.pendingRemovals[entry.name] = &pendingRemoval{
		name:       entry.name,
		tenant:     entry.meta.Tenant,
		sizeBytes:  entry.meta.SizeBytes,
		isArtifact: true,
		isDir:      false,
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

func (s *artifactStore) openAndVerifyArtifactFile(fileName, expectedSHA256 string, expectedSize int64) (*os.File, error) {
	f, err := s.openInRoot(fileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errArtifactNotFound
		}

		return nil, fmt.Errorf("%w: open file: %w", errArtifactIntegrity, err)
	}

	hasher := sha256.New()

	n, err := io.Copy(hasher, io.LimitReader(f, expectedSize+1))
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: read file: %w", errArtifactIntegrity, err)
	}

	if n != expectedSize {
		_ = f.Close()
		return nil, fmt.Errorf("%w: size mismatch", errArtifactIntegrity)
	}

	actualHex := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedSHA256)) != 1 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: sha256 mismatch", errArtifactIntegrity)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: rewind file: %w", errArtifactIntegrity, err)
	}

	return f, nil
}

func validateDOCXZipSafety(r io.ReaderAt, size int64) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("%w: invalid zip archive: %w", errDOCXUnsafeArchive, err)
	}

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
