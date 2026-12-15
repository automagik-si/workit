// Package grantclient implements Tier 1A client-held post-quantum sealed grant
// local storage (OS-backed seed store + exclusive flock + atomic fsynced blob
// files) and the local offer/use/replacement verification adapter.
package grantclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"

	"github.com/automagik-si/workit/internal/config"
	"github.com/automagik-si/workit/internal/grantseal"
	"github.com/automagik-si/workit/internal/secrets"
)

const (
	grantRecordSchemaVersion = 1
	seedKeyDomainV1          = "workit/client-seed-key/v1"
	ownerDirDomainV1         = "workit/client-owner-dir/v1"
	defaultLockPollInterval  = 15 * time.Millisecond
	grantDirPerm             = 0o700
	grantFilePerm            = 0o600
	grantsSubdirName         = "client-grants"
)

var (
	// ErrUnsupportedSecretStore indicates the configured secret store is plaintext,
	// file-backed, or otherwise not an OS-backed keyring.
	ErrUnsupportedSecretStore = errors.New("grantclient: OS-backed secret store is required; plaintext/file keyrings are refused")
	// ErrRecordNotFound indicates no local sealed grant record exists for the requested ID.
	ErrRecordNotFound = errors.New("grantclient: local sealed grant record not found")
	// ErrInvalidRecord indicates a corrupted or malformed local sealed grant record.
	ErrInvalidRecord = errors.New("grantclient: invalid local sealed grant record")
	// ErrGenerationRollback indicates an attempt to overwrite a newer local grant generation with an older one.
	ErrGenerationRollback = errors.New("grantclient: refused local grant generation rollback")
	// ErrLockRequired indicates a mutating store operation was called without holding the matching exclusive grant lock.
	ErrLockRequired = errors.New("grantclient: exclusive grant lock is required")
)

// SeedStore stores per-grant 32-byte X-Wing seeds strictly in an OS-backed secret store.
type SeedStore interface {
	IsOSBacked() bool
	BackendName() string
	PutSeed(key string, seed32 []byte) error
	GetSeed(key string) ([]byte, error)
	DeleteSeed(key string) error
}

// OSKeyringSeedStore adapts secrets.OSKeyring to SeedStore.
type OSKeyringSeedStore struct {
	ring secrets.OSKeyring
}

// NewOSKeyringSeedStore wraps an OS-backed secrets.OSKeyring, failing closed if nil or non-OS-backed.
func NewOSKeyringSeedStore(ring secrets.OSKeyring) (*OSKeyringSeedStore, error) {
	if ring == nil || !ring.IsOSBacked() {
		return nil, ErrUnsupportedSecretStore
	}

	return &OSKeyringSeedStore{ring: ring}, nil
}

// IsOSBacked reports whether the underlying keyring is verified OS-backed.
func (s *OSKeyringSeedStore) IsOSBacked() bool {
	return s != nil && s.ring != nil && s.ring.IsOSBacked()
}

// BackendName returns the name of the OS-backed secret store.
func (s *OSKeyringSeedStore) BackendName() string {
	if s == nil || s.ring == nil {
		return ""
	}

	return s.ring.BackendName()
}

// PutSeed writes an exact 32-byte X-Wing private seed to the OS-backed keyring.
func (s *OSKeyringSeedStore) PutSeed(key string, seed32 []byte) error {
	if !s.IsOSBacked() {
		return ErrUnsupportedSecretStore
	}

	if len(seed32) != grantseal.SeedSize {
		return fmt.Errorf("%w: seed must be %d bytes", grantseal.ErrInvalidKey, grantseal.SeedSize)
	}

	if err := s.ring.SetRaw(key, seed32); err != nil {
		return fmt.Errorf("store grant seed in os keyring: %w", err)
	}

	return nil
}

// GetSeed reads an exact 32-byte X-Wing private seed from the OS-backed keyring.
func (s *OSKeyringSeedStore) GetSeed(key string) ([]byte, error) {
	if !s.IsOSBacked() {
		return nil, ErrUnsupportedSecretStore
	}

	data, err := s.ring.GetRaw(key)
	if err != nil {
		return nil, fmt.Errorf("read grant seed from os keyring: %w", err)
	}

	if len(data) != grantseal.SeedSize {
		clear(data)
		return nil, fmt.Errorf("%w: stored seed length %d != %d", grantseal.ErrInvalidKey, len(data), grantseal.SeedSize)
	}

	return data, nil
}

// DeleteSeed removes a grant seed from the OS-backed keyring.
func (s *OSKeyringSeedStore) DeleteSeed(key string) error {
	if !s.IsOSBacked() {
		return ErrUnsupportedSecretStore
	}

	if err := s.ring.DeleteRaw(key); err != nil {
		return fmt.Errorf("delete grant seed from os keyring: %w", err)
	}

	return nil
}

// GrantRecord holds the local encrypted sealed grant blob, guest receipt, and
// non-secret metadata persisted on disk under 0600 permissions.
// Raw X-Wing seeds, DEKs, and provider refresh tokens are NEVER stored here.
type GrantRecord struct {
	Version     int    `json:"version"`
	Environment string `json:"environment"`
	ResourceURL string `json:"resource_url"`
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	GrantID     []byte `json:"-"`
	Generation  uint64 `json:"generation"`
	Provider    string `json:"provider"`
	Account     string `json:"account"`
	Blob        []byte `json:"-"`
	SignerID    []byte `json:"-"`
	Receipt     []byte `json:"-"`
	BlobHash    []byte `json:"-"`
	BindingHash []byte `json:"-"`
	ExpiresAt   uint64 `json:"expires_at"`
	PendingAck  bool   `json:"pending_ack"`
}

type diskGrantRecord struct {
	Version     int    `json:"version"`
	Environment string `json:"environment"`
	ResourceURL string `json:"resource_url"`
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	GrantID     string `json:"grant_id"`
	Generation  uint64 `json:"generation"`
	Provider    string `json:"provider"`
	Account     string `json:"account"`
	Blob        string `json:"blob"`
	SignerID    string `json:"signer_id"`
	Receipt     string `json:"receipt"`
	BlobHash    string `json:"blob_hash"`
	BindingHash string `json:"binding_hash"`
	ExpiresAt   uint64 `json:"expires_at"`
	PendingAck  bool   `json:"pending_ack"`
}

// GrantLock represents an acquired exclusive file lock for a specific local grant.
type GrantLock struct {
	fl          *flock.Flock
	resourceURL string
	issuer      string
	subject     string
	grantID     []byte
	ownerDir    string
	recordPath  string
}

// Unlock releases the exclusive file lock.
func (l *GrantLock) Unlock() error {
	if l == nil || l.fl == nil {
		return nil
	}

	if err := l.fl.Unlock(); err != nil {
		return fmt.Errorf("unlock local grant lock: %w", err)
	}

	return nil
}

// Store manages local client-held sealed grants using an OS-backed SeedStore
// and atomic, flock-serialized 0600 files for encrypted blobs and receipts.
type Store struct {
	baseDir string
	seeds   SeedStore
}

// NewStore creates a client grant store rooted at baseDir using seeds.
// Callers must verify OS-backed storage via VerifyStorageReady (or NewStore
// checks it upfront) before starting provider consent.
func NewStore(baseDir string, seeds SeedStore) (*Store, error) {
	if seeds == nil || !seeds.IsOSBacked() {
		return nil, ErrUnsupportedSecretStore
	}

	trimmed := strings.TrimSpace(baseDir)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: base directory is required", ErrInvalidRecord)
	}

	return &Store{
		baseDir: trimmed,
		seeds:   seeds,
	}, nil
}

// OpenDefaultStore opens the production OS-backed keyring and default config-dir
// client grants store, refusing plaintext/file keyrings before consent.
func OpenDefaultStore() (*Store, error) {
	osRing, err := secrets.OpenOSBackedKeyring()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedSecretStore, err)
	}

	seedStore, err := NewOSKeyringSeedStore(osRing)
	if err != nil {
		return nil, err
	}

	cfgDir, err := config.Dir()
	if err != nil {
		return nil, fmt.Errorf("resolve workit config dir: %w", err)
	}

	st, err := NewStore(filepath.Join(cfgDir, grantsSubdirName), seedStore)
	if err != nil {
		return nil, err
	}

	if err := st.VerifyStorageReady(); err != nil {
		return nil, err
	}

	return st, nil
}

// VerifyStorageReady verifies that the OS-backed seed store is supported and
// the local encrypted grant directory is writable with 0700 permissions.
func (s *Store) VerifyStorageReady() error {
	if s == nil || s.seeds == nil || !s.seeds.IsOSBacked() {
		return ErrUnsupportedSecretStore
	}

	if err := os.MkdirAll(s.baseDir, grantDirPerm); err != nil {
		return fmt.Errorf("create local grant directory: %w", err)
	}

	return nil
}

// SeedKey returns the canonical OS keyring identifier scoped to (resourceURL, issuer, subject, grantID).
func SeedKey(resourceURL, issuer, subject string, grantID []byte) (string, error) {
	if len(grantID) != grantseal.IDSize {
		return "", fmt.Errorf("%w: grant_id must be %d bytes", ErrInvalidRecord, grantseal.IDSize)
	}

	normRes := strings.TrimRight(strings.TrimSpace(resourceURL), "/")
	normIss := strings.TrimRight(strings.TrimSpace(issuer), "/")
	normSub := strings.TrimSpace(subject)

	if normRes == "" || normIss == "" || normSub == "" {
		return "", fmt.Errorf("%w: resourceURL, issuer, and subject are required", ErrInvalidRecord)
	}

	framed, err := grantseal.EncodeFields(
		[]byte(seedKeyDomainV1),
		[]byte(normRes),
		[]byte(normIss),
		[]byte(normSub),
		grantID,
	)
	if err != nil {
		return "", fmt.Errorf("encode seed key context: %w", err)
	}

	sum := sha256.Sum256(framed)

	return "workit:grant-seed:v1:" + hex.EncodeToString(sum[:]), nil
}

func (s *Store) ownerDirPath(resourceURL, issuer, subject string) (string, error) {
	normRes := strings.TrimRight(strings.TrimSpace(resourceURL), "/")
	normIss := strings.TrimRight(strings.TrimSpace(issuer), "/")
	normSub := strings.TrimSpace(subject)

	if normRes == "" || normIss == "" || normSub == "" {
		return "", fmt.Errorf("%w: resourceURL, issuer, and subject are required", ErrInvalidRecord)
	}

	framed, err := grantseal.EncodeFields(
		[]byte(ownerDirDomainV1),
		[]byte(normRes),
		[]byte(normIss),
		[]byte(normSub),
	)
	if err != nil {
		return "", fmt.Errorf("encode owner directory context: %w", err)
	}

	sum := sha256.Sum256(framed)

	return filepath.Join(s.baseDir, hex.EncodeToString(sum[:16])), nil
}

// LockGrant acquires an exclusive local file lock for (resourceURL, issuer, subject, grantID).
func (s *Store) LockGrant(
	ctx context.Context,
	resourceURL, issuer, subject string,
	grantID []byte,
) (*GrantLock, error) {
	if err := s.VerifyStorageReady(); err != nil {
		return nil, err
	}

	if len(grantID) != grantseal.IDSize {
		return nil, fmt.Errorf("%w: grant_id must be %d bytes", ErrInvalidRecord, grantseal.IDSize)
	}

	ownerDir, err := s.ownerDirPath(resourceURL, issuer, subject)
	if err != nil {
		return nil, err
	}

	if mkErr := os.MkdirAll(ownerDir, grantDirPerm); mkErr != nil {
		return nil, fmt.Errorf("create owner grant directory: %w", mkErr)
	}

	grantHex := hex.EncodeToString(grantID)
	lockPath := filepath.Join(ownerDir, grantHex+".lock")
	recordPath := filepath.Join(ownerDir, grantHex+".json")

	fl := flock.New(lockPath)

	locked, err := fl.TryLockContext(ctx, defaultLockPollInterval)
	if err != nil {
		return nil, fmt.Errorf("acquire local grant lock: %w", err)
	}

	if !locked {
		return nil, fmt.Errorf("%w: failed to acquire exclusive lock", ErrLockRequired)
	}

	return &GrantLock{
		fl:          fl,
		resourceURL: strings.TrimRight(strings.TrimSpace(resourceURL), "/"),
		issuer:      strings.TrimRight(strings.TrimSpace(issuer), "/"),
		subject:     strings.TrimSpace(subject),
		grantID:     bytes.Clone(grantID),
		ownerDir:    ownerDir,
		recordPath:  recordPath,
	}, nil
}

// SaveSeed stores a per-grant 32-byte X-Wing seed ONLY in the OS-backed SeedStore.
func (s *Store) SaveSeed(resourceURL, issuer, subject string, grantID, seed32 []byte) error {
	if err := s.VerifyStorageReady(); err != nil {
		return err
	}

	key, err := SeedKey(resourceURL, issuer, subject, grantID)
	if err != nil {
		return err
	}

	if err := s.seeds.PutSeed(key, seed32); err != nil {
		return fmt.Errorf("save grant seed: %w", err)
	}

	return nil
}

// LoadPrivateKey loads a per-grant X-Wing private key from the OS-backed SeedStore
// and immediately zeroes the intermediate seed slice.
func (s *Store) LoadPrivateKey(resourceURL, issuer, subject string, grantID []byte) (grantseal.PrivateKey, error) {
	if err := s.VerifyStorageReady(); err != nil {
		return grantseal.PrivateKey{}, err
	}

	key, err := SeedKey(resourceURL, issuer, subject, grantID)
	if err != nil {
		return grantseal.PrivateKey{}, err
	}

	seed, err := s.seeds.GetSeed(key)
	if err != nil {
		return grantseal.PrivateKey{}, fmt.Errorf("load grant seed: %w", err)
	}
	defer clear(seed)

	priv, _, err := grantseal.DeriveKeyPair(seed)
	if err != nil {
		return grantseal.PrivateKey{}, fmt.Errorf("derive grant keypair: %w", err)
	}

	return priv, nil
}

// DeleteSeed removes a per-grant X-Wing seed from the OS-backed SeedStore.
func (s *Store) DeleteSeed(resourceURL, issuer, subject string, grantID []byte) error {
	if err := s.VerifyStorageReady(); err != nil {
		return err
	}

	key, err := SeedKey(resourceURL, issuer, subject, grantID)
	if err != nil {
		return err
	}

	if err := s.seeds.DeleteSeed(key); err != nil {
		return fmt.Errorf("delete grant seed: %w", err)
	}

	return nil
}

// SaveRecordLocked atomically writes and fsyncs a versioned encrypted grant record
// (0600 temp file + fsync + rename + parent dir fsync) under an active exclusive lock.
func (s *Store) SaveRecordLocked(lock *GrantLock, rec GrantRecord) error {
	if lock == nil || lock.fl == nil || !lock.fl.Locked() {
		return ErrLockRequired
	}

	if err := validateGrantRecord(rec); err != nil {
		return err
	}

	if !bytes.Equal(lock.grantID, rec.GrantID) ||
		lock.resourceURL != strings.TrimRight(strings.TrimSpace(rec.ResourceURL), "/") ||
		lock.issuer != strings.TrimRight(strings.TrimSpace(rec.Issuer), "/") ||
		lock.subject != strings.TrimSpace(rec.Subject) {
		return fmt.Errorf("%w: lock does not match grant record", ErrLockRequired)
	}

	// Prevent accidental rollback to an older generation.
	if existing, err := readGrantRecordFile(lock.recordPath); err == nil {
		if rec.Generation < existing.Generation {
			return fmt.Errorf("%w: local generation %d > incoming %d", ErrGenerationRollback, existing.Generation, rec.Generation)
		}
	} else if !errors.Is(err, ErrRecordNotFound) {
		return err
	}

	disk := diskGrantRecord{
		Version:     grantRecordSchemaVersion,
		Environment: rec.Environment,
		ResourceURL: strings.TrimRight(strings.TrimSpace(rec.ResourceURL), "/"),
		Issuer:      strings.TrimRight(strings.TrimSpace(rec.Issuer), "/"),
		Subject:     strings.TrimSpace(rec.Subject),
		GrantID:     base64.RawURLEncoding.EncodeToString(rec.GrantID),
		Generation:  rec.Generation,
		Provider:    rec.Provider,
		Account:     rec.Account,
		Blob:        base64.RawURLEncoding.EncodeToString(rec.Blob),
		SignerID:    base64.RawURLEncoding.EncodeToString(rec.SignerID),
		Receipt:     base64.RawURLEncoding.EncodeToString(rec.Receipt),
		BlobHash:    base64.RawURLEncoding.EncodeToString(rec.BlobHash),
		BindingHash: base64.RawURLEncoding.EncodeToString(rec.BindingHash),
		ExpiresAt:   rec.ExpiresAt,
		PendingAck:  rec.PendingAck,
	}

	payload, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return fmt.Errorf("encode grant record: %w", err)
	}

	payload = append(payload, '\n')

	if err := writeAtomicFsyncFile(lock.ownerDir, lock.recordPath, payload); err != nil {
		return err
	}

	return nil
}

// LoadRecord reads a local encrypted grant record.
func (s *Store) LoadRecord(resourceURL, issuer, subject string, grantID []byte) (GrantRecord, error) {
	if len(grantID) != grantseal.IDSize {
		return GrantRecord{}, fmt.Errorf("%w: grant_id must be %d bytes", ErrInvalidRecord, grantseal.IDSize)
	}

	ownerDir, err := s.ownerDirPath(resourceURL, issuer, subject)
	if err != nil {
		return GrantRecord{}, err
	}

	return readGrantRecordFile(filepath.Join(ownerDir, hex.EncodeToString(grantID)+".json"))
}

// ListRecords lists all local encrypted grant records for (resourceURL, issuer, subject).
func (s *Store) ListRecords(resourceURL, issuer, subject string) ([]GrantRecord, error) {
	ownerDir, err := s.ownerDirPath(resourceURL, issuer, subject)
	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(ownerDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []GrantRecord{}, nil
		}

		return nil, fmt.Errorf("list local grant directory: %w", err)
	}

	records := make([]GrantRecord, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}

		rec, readErr := readGrantRecordFile(filepath.Join(ownerDir, ent.Name()))
		if readErr != nil {
			return nil, readErr
		}

		records = append(records, rec)
	}

	return records, nil
}

// DeleteRecordLocked removes the local encrypted grant record and its OS-backed seed.
func (s *Store) DeleteRecordLocked(lock *GrantLock) error {
	if lock == nil || lock.fl == nil || !lock.fl.Locked() {
		return ErrLockRequired
	}

	if err := os.Remove(lock.recordPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove local grant record: %w", err)
	}

	_ = syncDir(lock.ownerDir)

	return s.DeleteSeed(lock.resourceURL, lock.issuer, lock.subject, lock.grantID)
}

func validateGrantRecord(rec GrantRecord) error {
	if len(rec.GrantID) != grantseal.IDSize {
		return fmt.Errorf("%w: grant_id must be %d bytes", ErrInvalidRecord, grantseal.IDSize)
	}

	if rec.Generation == 0 {
		return fmt.Errorf("%w: generation must be > 0", ErrInvalidRecord)
	}

	if len(rec.Blob) == 0 || len(rec.Blob) > grantseal.MaxSealedGrantBlobBytes {
		return fmt.Errorf("%w: blob size out of range", ErrInvalidRecord)
	}

	if len(rec.SignerID) == 0 || len(rec.SignerID) > grantseal.MaxSignerIDBytes {
		return fmt.Errorf("%w: signer_id size out of range", ErrInvalidRecord)
	}

	if len(rec.Receipt) != grantseal.SignatureSize {
		return fmt.Errorf("%w: receipt must be %d bytes", ErrInvalidRecord, grantseal.SignatureSize)
	}

	if len(rec.BlobHash) != grantseal.DigestSize || len(rec.BindingHash) != grantseal.DigestSize {
		return fmt.Errorf("%w: blob_hash and binding_hash must be %d bytes", ErrInvalidRecord, grantseal.DigestSize)
	}

	if strings.TrimSpace(rec.Environment) == "" ||
		strings.TrimSpace(rec.ResourceURL) == "" ||
		strings.TrimSpace(rec.Issuer) == "" ||
		strings.TrimSpace(rec.Subject) == "" ||
		strings.TrimSpace(rec.Provider) == "" ||
		strings.TrimSpace(rec.Account) == "" {
		return fmt.Errorf("%w: missing required metadata fields", ErrInvalidRecord)
	}

	return nil
}

func readGrantRecordFile(path string) (GrantRecord, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // Controlled grant record path under Store.baseDir.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return GrantRecord{}, ErrRecordNotFound
		}

		return GrantRecord{}, fmt.Errorf("read local grant record: %w", err)
	}

	var disk diskGrantRecord

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	if decErr := dec.Decode(&disk); decErr != nil {
		return GrantRecord{}, fmt.Errorf("%w: %w", ErrInvalidRecord, decErr)
	}

	if disk.Version != grantRecordSchemaVersion {
		return GrantRecord{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidRecord, disk.Version)
	}

	grantID, err := decodeStrictBase64URL(disk.GrantID, grantseal.IDSize, grantseal.IDSize)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: grant_id: %w", ErrInvalidRecord, err)
	}

	blob, err := decodeStrictBase64URL(disk.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: blob: %w", ErrInvalidRecord, err)
	}

	signerID, err := decodeStrictBase64URL(disk.SignerID, 1, grantseal.MaxSignerIDBytes)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: signer_id: %w", ErrInvalidRecord, err)
	}

	receipt, err := decodeStrictBase64URL(disk.Receipt, grantseal.SignatureSize, grantseal.SignatureSize)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: receipt: %w", ErrInvalidRecord, err)
	}

	blobHash, err := decodeStrictBase64URL(disk.BlobHash, grantseal.DigestSize, grantseal.DigestSize)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: blob_hash: %w", ErrInvalidRecord, err)
	}

	bindingHash, err := decodeStrictBase64URL(disk.BindingHash, grantseal.DigestSize, grantseal.DigestSize)
	if err != nil {
		return GrantRecord{}, fmt.Errorf("%w: binding_hash: %w", ErrInvalidRecord, err)
	}

	rec := GrantRecord{
		Version:     disk.Version,
		Environment: disk.Environment,
		ResourceURL: disk.ResourceURL,
		Issuer:      disk.Issuer,
		Subject:     disk.Subject,
		GrantID:     grantID,
		Generation:  disk.Generation,
		Provider:    disk.Provider,
		Account:     disk.Account,
		Blob:        blob,
		SignerID:    signerID,
		Receipt:     receipt,
		BlobHash:    blobHash,
		BindingHash: bindingHash,
		ExpiresAt:   disk.ExpiresAt,
		PendingAck:  disk.PendingAck,
	}

	if err := validateGrantRecord(rec); err != nil {
		return GrantRecord{}, err
	}

	return rec, nil
}

func decodeStrictBase64URL(raw string, minLen, maxLen int) ([]byte, error) {
	if raw == "" || strings.ContainsAny(raw, "= \t\r\n+/") {
		return nil, ErrInvalidRecord
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRecord, err)
	}

	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, fmt.Errorf("%w: non-canonical base64url", ErrInvalidRecord)
	}

	if len(decoded) < minLen || len(decoded) > maxLen {
		return nil, fmt.Errorf("%w: decoded length %d out of range [%d,%d]", ErrInvalidRecord, len(decoded), minLen, maxLen)
	}

	return decoded, nil
}

func writeAtomicFsyncFile(dir, finalPath string, data []byte) error {
	tmpFile, err := os.CreateTemp(dir, ".grant-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp grant file: %w", err)
	}

	tmpPath := tmpFile.Name()
	cleanup := true

	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(grantFilePerm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp grant file: %w", err)
	}

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp grant file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("fsync temp grant file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp grant file: %w", err)
	}

	if err := os.Rename(tmpPath, finalPath); err != nil {
		return fmt.Errorf("atomic rename grant file: %w", err)
	}

	cleanup = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("fsync grant directory: %w", err)
	}

	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // Controlled store directory path.
	if err != nil {
		return fmt.Errorf("open dir for fsync: %w", err)
	}

	syncErr := f.Sync()
	closeErr := f.Close()

	if syncErr != nil {
		return fmt.Errorf("fsync dir: %w", syncErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close dir after fsync: %w", closeErr)
	}

	return nil
}
