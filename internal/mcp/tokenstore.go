package mcp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
)

const masterKeyLen = 32

// Provider identifies an external workspace OAuth provider.
type Provider string

const (
	// ProviderGoogle identifies Google Workspace OAuth credentials.
	ProviderGoogle Provider = "google"
	// ProviderM365 identifies Microsoft 365 OAuth credentials.
	ProviderM365 Provider = "m365"
)

var (
	// ErrInvalidTenantKey indicates a missing issuer or subject in TenantKey.
	ErrInvalidTenantKey = errors.New("mcp: tenant issuer and subject are required")
	// ErrInvalidProvider indicates an unsupported workspace provider.
	ErrInvalidProvider = errors.New("mcp: unsupported provider")
	// ErrMissingAccount indicates an empty provider account identifier.
	ErrMissingAccount = errors.New("mcp: account is required")
	// ErrMissingRefreshToken indicates an empty OAuth refresh token.
	ErrMissingRefreshToken = errors.New("mcp: refresh token is required")
	// ErrCredentialNotFound indicates no matching stored credential exists for the tenant.
	ErrCredentialNotFound = errors.New("mcp: credential not found")
	// ErrInvalidMasterKey indicates the AEAD master key is missing or not 32 bytes.
	ErrInvalidMasterKey = errors.New("mcp: master key must be 32 bytes (hex or base64)")
	// ErrDecryptFailed indicates AES-256-GCM decryption or AAD authentication failed.
	ErrDecryptFailed = errors.New("mcp: failed to decrypt credential")
	errNilDatabase   = errors.New("mcp: sqlite database is not initialized")
	errEmptyDBPath   = errors.New("mcp: sqlite db path is required")
)

// TenantKey uniquely isolates a caller by verified OIDC issuer and subject.
type TenantKey struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Validate checks that both Issuer and Subject are non-empty.
func (k TenantKey) Validate() error {
	if strings.TrimSpace(k.Issuer) == "" || strings.TrimSpace(k.Subject) == "" {
		return ErrInvalidTenantKey
	}

	return nil
}

func (k TenantKey) normalized() TenantKey {
	return TenantKey{
		Issuer:  strings.TrimSpace(k.Issuer),
		Subject: strings.TrimSpace(k.Subject),
	}
}

// Validate checks that the provider is one of the supported workspace providers.
func (p Provider) Validate() error {
	switch p {
	case ProviderGoogle, ProviderM365:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidProvider, string(p))
	}
}

// StoredCredential represents a tenant-scoped workspace OAuth refresh token.
type StoredCredential struct {
	Tenant       TenantKey `json:"tenant"`
	Provider     Provider  `json:"provider"`
	Account      string    `json:"account"`
	Scopes       []string  `json:"scopes,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ProviderTokenStore persists encrypted per-tenant OAuth refresh tokens.
type ProviderTokenStore interface {
	Put(ctx context.Context, cred StoredCredential) error
	Get(ctx context.Context, tenant TenantKey, provider Provider, account string) (StoredCredential, error)
	List(ctx context.Context, tenant TenantKey) ([]StoredCredential, error)
	Delete(ctx context.Context, tenant TenantKey, provider Provider, account string) error
}

// ParseMasterKey decodes a 32-byte AES-256 master key from hex (64 chars) or base64.
func ParseMasterKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInvalidMasterKey
	}

	if len(trimmed) == hex.EncodedLen(masterKeyLen) {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == masterKeyLen {
			return decoded, nil
		}
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}

	for _, enc := range encodings {
		decoded, err := enc.DecodeString(trimmed)
		if err == nil && len(decoded) == masterKeyLen {
			return decoded, nil
		}
	}

	return nil, ErrInvalidMasterKey
}

func deriveSubkey(masterKey []byte, domain string) ([]byte, error) {
	if len(masterKey) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	mac := hmac.New(sha256.New, masterKey)
	_, _ = mac.Write([]byte(domain))

	return mac.Sum(nil), nil
}

func normalizeAccount(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}

func init() {
	// Keep legacy account lookup consistent across database encodings.
	sqlite.MustRegisterCollationUtf8("mcp_account", func(left, right string) int {
		return strings.Compare(normalizeAccount(left), normalizeAccount(right))
	})
}

func credentialAAD(tenant TenantKey, provider Provider, account string) []byte {
	return []byte(tenant.Issuer + "\x00" + tenant.Subject + "\x00" + string(provider) + "\x00" + account)
}

func encryptWithAAD(key, aad, plaintext []byte) ([]byte, error) {
	if len(key) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("read gcm nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, plaintext, aad)

	return sealed, nil
}

func decryptWithAAD(key, aad, ciphertext []byte) ([]byte, error) {
	if len(key) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, ErrDecryptFailed
	}

	nonce := ciphertext[:nonceSize]
	payload := ciphertext[nonceSize:]

	plain, err := gcm.Open(nil, nonce, payload, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecryptFailed, err)
	}

	return plain, nil
}

// SQLiteTokenStore implements ProviderTokenStore backed by SQLite with AES-256-GCM encryption.
type SQLiteTokenStore struct {
	db        *sql.DB
	masterKey []byte
}

// NewSQLiteTokenStore opens or initializes a SQLite multi-tenant encrypted token store.
func NewSQLiteTokenStore(ctx context.Context, dbPath string, masterKey []byte) (*SQLiteTokenStore, error) {
	trimmedPath := strings.TrimSpace(dbPath)
	if trimmedPath == "" {
		return nil, errEmptyDBPath
	}

	subkey, err := deriveSubkey(masterKey, "workit-mcp:tokenstore")
	if err != nil {
		return nil, err
	}

	// Lock the database file down before SQLite touches it: the -wal and -shm
	// sidecars inherit the mode of the main file when WAL mode creates them.
	dbFile, onDisk := sqliteDiskPath(trimmedPath)
	if onDisk {
		if restrictErr := restrictSQLiteFiles(dbFile, sqliteCreatesFile(trimmedPath)); restrictErr != nil {
			return nil, restrictErr
		}
	}

	db, err := sql.Open("sqlite", trimmedPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite token store: %w", err)
	}

	db.SetMaxOpenConns(1)

	if err := initSQLiteTokenSchema(ctx, db); err != nil {
		_ = db.Close()

		return nil, err
	}

	if onDisk {
		if restrictErr := restrictSQLiteFiles(dbFile, false); restrictErr != nil {
			_ = db.Close()

			return nil, restrictErr
		}
	}

	return &SQLiteTokenStore{
		db:        db,
		masterKey: subkey,
	}, nil
}

func isMemorySQLitePath(dbPath string) bool {
	lower := strings.ToLower(strings.TrimSpace(dbPath))
	return lower == ":memory:" || strings.Contains(lower, "mode=memory")
}

// sqliteDiskPath maps a SQLite DSN to the file it names on disk. It reports
// false for in-memory databases, which have no file to protect.
func sqliteDiskPath(dsn string) (string, bool) {
	if isMemorySQLitePath(dsn) {
		return "", false
	}

	name, _, _ := strings.Cut(dsn, "?")

	if rest, isURI := strings.CutPrefix(name, "file:"); isURI {
		name = rest
		if strings.HasPrefix(name, "//") {
			// file://<authority>/<path>: drop the (empty or localhost) authority.
			slash := strings.IndexByte(name[2:], '/')
			if slash < 0 {
				return "", false
			}

			name = name[2+slash:]
		}

		// SQLite decodes %HH escapes in the path of a file: URI. Plain
		// filesystem paths are used as written.
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
	}

	if name == "" || name == ":memory:" {
		return "", false
	}

	return filepath.Clean(name), true
}

// sqliteCreatesFile reports whether opening dsn may create a missing database
// file. A file: URI with mode=ro or mode=rw makes SQLite reject a missing
// database, so the store must not create one ahead of it either.
func sqliteCreatesFile(dsn string) bool {
	name, query, _ := strings.Cut(strings.TrimSpace(dsn), "?")
	if !strings.HasPrefix(name, "file:") {
		return true
	}

	// ParseQuery keeps the pairs it could parse, so a malformed pair elsewhere
	// does not hide the mode.
	values, _ := url.ParseQuery(query)

	switch strings.ToLower(values.Get("mode")) {
	case "ro", "rw":
		return false
	default:
		return true
	}
}

// restrictSQLiteFiles forces mode 0600 on the database file and on any -wal
// and -shm sidecars that exist. With create set, a missing database file is
// created empty at 0600 so SQLite never creates it with a wider mode.
func restrictSQLiteFiles(dbFile string, create bool) error {
	if create {
		f, err := os.OpenFile(dbFile, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // Operator-configured store path.
		if err != nil {
			return fmt.Errorf("create sqlite token store: %w", err)
		}

		if err := f.Close(); err != nil {
			return fmt.Errorf("close sqlite token store: %w", err)
		}
	}

	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(dbFile+suffix, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("chmod sqlite token store%s: %w", suffix, err)
		}
	}

	return nil
}

func initSQLiteTokenSchema(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `PRAGMA journal_mode=WAL;`); err != nil {
		return fmt.Errorf("enable sqlite wal: %w", err)
	}

	if _, err := db.ExecContext(ctx, `PRAGMA busy_timeout=5000;`); err != nil {
		return fmt.Errorf("set sqlite busy_timeout: %w", err)
	}

	const schema = `
	CREATE TABLE IF NOT EXISTS mcp_provider_tokens (
		issuer TEXT NOT NULL,
		subject TEXT NOT NULL,
		provider TEXT NOT NULL,
		account TEXT NOT NULL,
		scopes_json TEXT NOT NULL,
		refresh_token_ct BLOB NOT NULL,
		updated_at TEXT NOT NULL,
		PRIMARY KEY (issuer, subject, provider, account)
	);`

	if _, err := db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("create sqlite token table: %w", err)
	}

	return nil
}

// Close closes the underlying SQLite database connection.
func (s *SQLiteTokenStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}

	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close sqlite token store: %w", err)
	}

	return nil
}

// DB exposes the underlying *sql.DB (primarily for integrity tests).
func (s *SQLiteTokenStore) DB() *sql.DB {
	return s.db
}

// Put encrypts and upserts a tenant-scoped workspace credential.
func (s *SQLiteTokenStore) Put(ctx context.Context, cred StoredCredential) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	norm, err := normalizeAndValidateCred(cred)
	if err != nil {
		return err
	}

	scopesJSON, err := json.Marshal(norm.Scopes)
	if err != nil {
		return fmt.Errorf("marshal scopes: %w", err)
	}

	aad := credentialAAD(norm.Tenant, norm.Provider, norm.Account)

	ct, err := encryptWithAAD(s.masterKey, aad, []byte(norm.RefreshToken))
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite token update: %w", err)
	}

	defer func() { _ = tx.Rollback() }()

	// Replace legacy aliases atomically with the newly sealed canonical row.
	const deleteAliases = `
	DELETE FROM mcp_provider_tokens
	WHERE issuer = ? AND subject = ? AND provider = ?
		AND account COLLATE mcp_account = ? AND account <> ?;`
	if _, err := tx.ExecContext(ctx, deleteAliases, norm.Tenant.Issuer, norm.Tenant.Subject,
		string(norm.Provider), norm.Account, norm.Account); err != nil {
		return fmt.Errorf("delete legacy sqlite account aliases: %w", err)
	}

	const upsert = `
	INSERT INTO mcp_provider_tokens (
		issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT (issuer, subject, provider, account) DO UPDATE SET
		scopes_json = excluded.scopes_json,
		refresh_token_ct = excluded.refresh_token_ct,
		updated_at = excluded.updated_at;`

	if _, err := tx.ExecContext(
		ctx,
		upsert,
		norm.Tenant.Issuer,
		norm.Tenant.Subject,
		string(norm.Provider),
		norm.Account,
		string(scopesJSON),
		ct,
		norm.UpdatedAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("upsert sqlite token: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite token update: %w", err)
	}

	return nil
}

// Get retrieves and decrypts a single tenant-scoped workspace credential.
func (s *SQLiteTokenStore) Get(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (StoredCredential, error) {
	if s == nil || s.db == nil {
		return StoredCredential{}, errNilDatabase
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return StoredCredential{}, err
	}

	if err := provider.Validate(); err != nil {
		return StoredCredential{}, err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return StoredCredential{}, ErrMissingAccount
	}

	const query = `
	SELECT account, scopes_json, refresh_token_ct, updated_at
	FROM mcp_provider_tokens
	WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?
	ORDER BY account
	LIMIT 1;`

	var storedAccount string
	var scopesJSON string
	var ct []byte
	var updatedRaw string

	err := s.db.QueryRowContext(
		ctx,
		query,
		normTenant.Issuer,
		normTenant.Subject,
		string(provider),
		normAccount,
	).Scan(&storedAccount, &scopesJSON, &ct, &updatedRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StoredCredential{}, ErrCredentialNotFound
		}

		return StoredCredential{}, fmt.Errorf("query sqlite token: %w", err)
	}

	return s.decodeRow(normTenant, provider, storedAccount, scopesJSON, ct, updatedRaw)
}

// List returns all credentials owned by the specified tenant.
func (s *SQLiteTokenStore) List(ctx context.Context, tenant TenantKey) ([]StoredCredential, error) {
	if s == nil || s.db == nil {
		return nil, errNilDatabase
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return nil, err
	}

	const query = `
	SELECT provider, account, scopes_json, refresh_token_ct, updated_at
	FROM (
		SELECT provider, account, scopes_json, refresh_token_ct, updated_at,
			row_number() OVER (
				PARTITION BY provider, account COLLATE mcp_account
				ORDER BY account
			) AS account_rank
		FROM mcp_provider_tokens
		WHERE issuer = ? AND subject = ?
	)
	WHERE account_rank = 1
	ORDER BY provider, account COLLATE mcp_account;`

	rows, err := s.db.QueryContext(ctx, query, normTenant.Issuer, normTenant.Subject)
	if err != nil {
		return nil, fmt.Errorf("list sqlite tokens: %w", err)
	}

	defer func() { _ = rows.Close() }()

	var out []StoredCredential

	for rows.Next() {
		var providerRaw string
		var account string
		var scopesJSON string
		var ct []byte
		var updatedRaw string

		if scanErr := rows.Scan(&providerRaw, &account, &scopesJSON, &ct, &updatedRaw); scanErr != nil {
			return nil, fmt.Errorf("scan sqlite token row: %w", scanErr)
		}

		cred, decErr := s.decodeRow(normTenant, Provider(providerRaw), account, scopesJSON, ct, updatedRaw)
		if decErr != nil {
			return nil, decErr
		}

		out = append(out, cred)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sqlite token rows: %w", err)
	}

	return out, nil
}

// Delete removes a single credential belonging to the specified tenant.
func (s *SQLiteTokenStore) Delete(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return err
	}

	if err := provider.Validate(); err != nil {
		return err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return ErrMissingAccount
	}

	const del = `
	DELETE FROM mcp_provider_tokens
	WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?;`

	res, err := s.db.ExecContext(ctx, del, normTenant.Issuer, normTenant.Subject, string(provider), normAccount)
	if err != nil {
		return fmt.Errorf("delete sqlite token: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check deleted rows: %w", err)
	}

	if affected == 0 {
		return ErrCredentialNotFound
	}

	return nil
}

func (s *SQLiteTokenStore) decodeRow(
	tenant TenantKey,
	provider Provider,
	account string,
	scopesJSON string,
	ct []byte,
	updatedRaw string,
) (StoredCredential, error) {
	if err := provider.Validate(); err != nil {
		return StoredCredential{}, err
	}

	// Rows written before normalization still authenticate their exact stored key.
	aad := credentialAAD(tenant, provider, account)

	plain, err := decryptWithAAD(s.masterKey, aad, ct)
	if err != nil {
		return StoredCredential{}, err
	}

	var scopes []string
	if strings.TrimSpace(scopesJSON) != "" {
		if unmarshalErr := json.Unmarshal([]byte(scopesJSON), &scopes); unmarshalErr != nil {
			return StoredCredential{}, fmt.Errorf("unmarshal scopes: %w", unmarshalErr)
		}
	}

	updatedAt, err := time.Parse(time.RFC3339Nano, updatedRaw)
	if err != nil {
		return StoredCredential{}, fmt.Errorf("parse updated_at: %w", err)
	}

	return StoredCredential{
		Tenant:       tenant,
		Provider:     provider,
		Account:      normalizeAccount(account),
		Scopes:       scopes,
		RefreshToken: string(plain),
		UpdatedAt:    updatedAt,
	}, nil
}

type memoryCredKey struct {
	issuer   string
	subject  string
	provider Provider
	account  string
}

type memoryCredEntry struct {
	scopes         []string
	refreshTokenCT []byte
	updatedAt      time.Time
}

// MemoryTokenStore is an in-memory encrypted ProviderTokenStore primarily for tests.
type MemoryTokenStore struct {
	mu        sync.RWMutex
	masterKey []byte
	entries   map[memoryCredKey]memoryCredEntry
}

// NewMemoryTokenStore constructs an in-memory encrypted token store.
// If masterKey is nil, a fresh ephemeral 32-byte key is generated.
func NewMemoryTokenStore(masterKey []byte) (*MemoryTokenStore, error) {
	rawKey := make([]byte, masterKeyLen)
	switch len(masterKey) {
	case 0:
		if _, err := io.ReadFull(rand.Reader, rawKey); err != nil {
			return nil, fmt.Errorf("generate memory store key: %w", err)
		}
	case masterKeyLen:
		copy(rawKey, masterKey)
	default:
		return nil, ErrInvalidMasterKey
	}

	subkey, err := deriveSubkey(rawKey, "workit-mcp:tokenstore")
	if err != nil {
		return nil, err
	}

	return &MemoryTokenStore{
		masterKey: subkey,
		entries:   make(map[memoryCredKey]memoryCredEntry),
	}, nil
}

// Put encrypts and stores a credential in memory.
func (m *MemoryTokenStore) Put(ctx context.Context, cred StoredCredential) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("put memory token: %w", err)
	}

	norm, err := normalizeAndValidateCred(cred)
	if err != nil {
		return err
	}

	aad := credentialAAD(norm.Tenant, norm.Provider, norm.Account)

	ct, err := encryptWithAAD(m.masterKey, aad, []byte(norm.RefreshToken))
	if err != nil {
		return err
	}

	key := memoryCredKey{
		issuer:   norm.Tenant.Issuer,
		subject:  norm.Tenant.Subject,
		provider: norm.Provider,
		account:  norm.Account,
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.entries[key] = memoryCredEntry{
		scopes:         append([]string(nil), norm.Scopes...),
		refreshTokenCT: ct,
		updatedAt:      norm.UpdatedAt,
	}

	return nil
}

// Get retrieves and decrypts a credential from memory.
func (m *MemoryTokenStore) Get(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (StoredCredential, error) {
	if err := ctx.Err(); err != nil {
		return StoredCredential{}, fmt.Errorf("get memory token: %w", err)
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return StoredCredential{}, err
	}

	if err := provider.Validate(); err != nil {
		return StoredCredential{}, err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return StoredCredential{}, ErrMissingAccount
	}

	key := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: provider,
		account:  normAccount,
	}

	m.mu.RLock()
	entry, ok := m.entries[key]
	m.mu.RUnlock()

	if !ok {
		return StoredCredential{}, ErrCredentialNotFound
	}

	aad := credentialAAD(normTenant, provider, normAccount)

	plain, err := decryptWithAAD(m.masterKey, aad, entry.refreshTokenCT)
	if err != nil {
		return StoredCredential{}, err
	}

	return StoredCredential{
		Tenant:       normTenant,
		Provider:     provider,
		Account:      normAccount,
		Scopes:       append([]string(nil), entry.scopes...),
		RefreshToken: string(plain),
		UpdatedAt:    entry.updatedAt,
	}, nil
}

// List returns all credentials owned by tenant in deterministic order.
func (m *MemoryTokenStore) List(ctx context.Context, tenant TenantKey) ([]StoredCredential, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list memory tokens: %w", err)
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return nil, err
	}

	m.mu.RLock()
	matched := make([]StoredCredential, 0)

	for k, entry := range m.entries {
		if k.issuer != normTenant.Issuer || k.subject != normTenant.Subject {
			continue
		}

		aad := credentialAAD(normTenant, k.provider, k.account)

		plain, err := decryptWithAAD(m.masterKey, aad, entry.refreshTokenCT)
		if err != nil {
			m.mu.RUnlock()

			return nil, err
		}

		matched = append(matched, StoredCredential{
			Tenant:       normTenant,
			Provider:     k.provider,
			Account:      k.account,
			Scopes:       append([]string(nil), entry.scopes...),
			RefreshToken: string(plain),
			UpdatedAt:    entry.updatedAt,
		})
	}

	m.mu.RUnlock()

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Provider != matched[j].Provider {
			return matched[i].Provider < matched[j].Provider
		}

		return matched[i].Account < matched[j].Account
	})

	return matched, nil
}

// Delete removes a credential from memory.
func (m *MemoryTokenStore) Delete(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete memory token: %w", err)
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return err
	}

	if err := provider.Validate(); err != nil {
		return err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return ErrMissingAccount
	}

	key := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: provider,
		account:  normAccount,
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.entries[key]; !ok {
		return ErrCredentialNotFound
	}

	delete(m.entries, key)

	return nil
}

func normalizeAndValidateCred(cred StoredCredential) (StoredCredential, error) {
	normTenant := cred.Tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return StoredCredential{}, err
	}

	if err := cred.Provider.Validate(); err != nil {
		return StoredCredential{}, err
	}

	account := normalizeAccount(cred.Account)
	if account == "" {
		return StoredCredential{}, ErrMissingAccount
	}

	if strings.TrimSpace(cred.RefreshToken) == "" {
		return StoredCredential{}, ErrMissingRefreshToken
	}

	updatedAt := cred.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	return StoredCredential{
		Tenant:       normTenant,
		Provider:     cred.Provider,
		Account:      account,
		Scopes:       append([]string(nil), cred.Scopes...),
		RefreshToken: cred.RefreshToken,
		UpdatedAt:    updatedAt.UTC(),
	}, nil
}
