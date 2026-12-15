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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
)

const (
	masterKeyLen              = 32
	maxPersistedOAuthClients  = 10_000
	brokerFamilyLookupTimeout = time.Second
)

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
	ErrDecryptFailed                = errors.New("mcp: failed to decrypt credential")
	errNilDatabase                  = errors.New("mcp: sqlite database is not initialized")
	errEmptyDBPath                  = errors.New("mcp: sqlite db path is required")
	errOAuthStateMismatch           = errors.New("mcp: oauth state payload key mismatch")
	errInconsistentFamilyOwner      = errors.New("mcp: oauth refresh family has inconsistent tenant ownership")
	errOwnerFieldTooLarge           = errors.New("mcp: tenant owner field exceeds uint32 length")
	errDuplicateCurrentRefreshToken = errors.New("mcp: duplicate active refresh token exists for oauth family")
	errInvalidCurrentRefreshIndex   = errors.New("mcp: invalid or missing idx_mcp_oauth_one_current index")
	errDuplicateRefreshFamily       = errors.New("mcp: oauth refresh family already exists")
	errInconsistentRefreshRecord    = errors.New("mcp: oauth refresh token record is inconsistent")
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
	Tenant          TenantKey `json:"tenant"`
	Provider        Provider  `json:"provider"`
	Account         string    `json:"account"`
	Scopes          []string  `json:"scopes,omitempty"`
	ConfirmedScopes []string  `json:"confirmed_scopes,omitempty"`
	RefreshToken    string    `json:"refresh_token,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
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

const (
	subkeyDomainBrokerEd25519      = "workit-mcp:broker-ed25519"
	subkeyDomainOAuthState         = "workit-mcp:oauth-state"
	subkeyDomainConnections        = "workit-mcp:connections"
	subkeyDomainTokenStore         = "workit-mcp:tokenstore" //nolint:gosec // Subkey domain label, not a credential.
	subkeyDomainOAuthClients       = "workit-mcp:oauth-clients"
	subkeyDomainOAuthAuthCodes     = "workit-mcp:oauth-auth-codes"
	subkeyDomainOAuthRefreshTokens = "workit-mcp:oauth-refresh-tokens" //nolint:gosec // Subkey domain label, not a credential.
	subkeyDomainOAuthOwnerIndex    = "workit-mcp:oauth-owner-index"
	subkeyDomainGrantOwnerTag      = grantOwnerTagDomain
	subkeyDomainGrantAccountTag    = grantAccountTagDomain
	subkeyDomainLeaseTag           = leaseTagDomain
	subkeyDomainLeaseOwnerTag      = leaseOwnerTagDomain
	subkeyDomainLeaseFamilyTag     = leaseFamilyTagDomain
	subkeyDomainLeaseClientTag     = leaseClientTagDomain
	subkeyDomainCursor             = cursorDomainLabel
)

var serviceMasterSubkeyDomains = []string{
	subkeyDomainBrokerEd25519,
	subkeyDomainOAuthState,
	subkeyDomainConnections,
	subkeyDomainTokenStore,
	subkeyDomainOAuthClients,
	subkeyDomainOAuthAuthCodes,
	subkeyDomainOAuthRefreshTokens,
	subkeyDomainOAuthOwnerIndex,
	subkeyDomainGrantOwnerTag,
	subkeyDomainGrantAccountTag,
	subkeyDomainLeaseTag,
	subkeyDomainLeaseOwnerTag,
	subkeyDomainLeaseFamilyTag,
	subkeyDomainLeaseClientTag,
	subkeyDomainCursor,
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
	db                  *sql.DB
	persistent          bool
	masterKey           []byte
	oauthClientsKey     []byte
	oauthAuthCodesKey   []byte
	oauthRefreshKey     []byte
	oauthOwnerIndexKey  []byte
	grantOwnerTagKey    []byte
	grantAccountTagKey  []byte
	leaseTags           leaseAuditTagKeys
	maxOAuthClients     int
	familyLookupTimeout time.Duration
	nowFn               func() time.Time
}

func (s *SQLiteTokenStore) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}

	return time.Now().UTC()
}

// NewSQLiteTokenStore opens or initializes a SQLite multi-tenant encrypted token store.
func NewSQLiteTokenStore(ctx context.Context, dbPath string, masterKey []byte) (*SQLiteTokenStore, error) {
	trimmedPath := strings.TrimSpace(dbPath)
	if trimmedPath == "" {
		return nil, errEmptyDBPath
	}

	subkey, err := deriveSubkey(masterKey, subkeyDomainTokenStore)
	if err != nil {
		return nil, err
	}

	oauthClientsKey, err := deriveSubkey(masterKey, subkeyDomainOAuthClients)
	if err != nil {
		return nil, err
	}

	oauthAuthCodesKey, err := deriveSubkey(masterKey, subkeyDomainOAuthAuthCodes)
	if err != nil {
		return nil, err
	}

	oauthRefreshKey, err := deriveSubkey(masterKey, subkeyDomainOAuthRefreshTokens)
	if err != nil {
		return nil, err
	}

	oauthOwnerIndexKey, err := deriveSubkey(masterKey, subkeyDomainOAuthOwnerIndex)
	if err != nil {
		return nil, err
	}

	grantOwnerTagKey, err := deriveSubkey(masterKey, subkeyDomainGrantOwnerTag)
	if err != nil {
		return nil, err
	}

	grantAccountTagKey, err := deriveSubkey(masterKey, subkeyDomainGrantAccountTag)
	if err != nil {
		return nil, err
	}

	leaseTags, err := deriveLeaseAuditTagKeys(masterKey)
	if err != nil {
		return nil, err
	}

	// Lock the database file down before SQLite touches it: the -wal and -shm
	// sidecars inherit the mode of the main file when WAL mode creates them.
	dbFile, inMemory, resolveErr := ResolveSQLiteDBPath(trimmedPath)
	if resolveErr != nil {
		return nil, resolveErr
	}

	onDisk := !inMemory && dbFile != ""
	if onDisk {
		if restrictErr := restrictSQLiteFiles(dbFile, sqliteCreatesFile(trimmedPath)); restrictErr != nil {
			return nil, restrictErr
		}
	}

	openDSN := withSQLiteForeignKeysDSN(trimmedPath)

	db, err := sql.Open("sqlite", openDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite token store: %w", err)
	}

	db.SetMaxOpenConns(1)

	if err := initSQLiteTokenSchema(ctx, db); err != nil {
		_ = db.Close()

		return nil, err
	}

	store := &SQLiteTokenStore{
		db:                 db,
		persistent:         onDisk,
		masterKey:          subkey,
		oauthClientsKey:    oauthClientsKey,
		oauthAuthCodesKey:  oauthAuthCodesKey,
		oauthRefreshKey:    oauthRefreshKey,
		oauthOwnerIndexKey: oauthOwnerIndexKey,
		grantOwnerTagKey:   grantOwnerTagKey,
		grantAccountTagKey: grantAccountTagKey,
		leaseTags:          leaseTags,
		maxOAuthClients:    maxPersistedOAuthClients,
	}

	if err := store.backfillOAuthRefreshFamilyOwners(ctx); err != nil {
		_ = db.Close()

		return nil, err
	}

	if err := store.runGrantBootHygiene(ctx, store.now()); err != nil {
		_ = db.Close()

		return nil, err
	}

	if onDisk {
		if restrictErr := restrictSQLiteFiles(dbFile, false); restrictErr != nil {
			_ = db.Close()

			return nil, restrictErr
		}
	}

	return store, nil
}

func (s *SQLiteTokenStore) isPersistentOAuthStateStore() bool {
	return s != nil && s.persistent && s.db != nil
}

func withSQLiteForeignKeysDSN(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return trimmed
	}

	// Literal filenames starting with "?" must use a file: URI with %3F so
	// modernc.org/sqlite can parse our trailing ?_pragma=... query parameters.
	if strings.HasPrefix(trimmed, "?") {
		escaped := strings.ReplaceAll(trimmed, "%", "%25")
		escaped = strings.ReplaceAll(escaped, "?", "%3F")
		escaped = strings.ReplaceAll(escaped, "#", "%23")

		return "file:" + escaped + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	}

	base := trimmed
	frag := ""
	hasFrag := false

	if strings.HasPrefix(trimmed, "file:") {
		base, frag, hasFrag = strings.Cut(trimmed, "#")
	}

	const requiredPragmas = "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"

	var rebuilt string

	if pathPart, query, hasQuery := strings.Cut(base, "?"); hasQuery {
		filtered := filterSQLiteForeignKeysPragma(query)
		if filtered == "" {
			rebuilt = pathPart + "?" + requiredPragmas
		} else {
			rebuilt = pathPart + "?" + filtered + "&" + requiredPragmas
		}
	} else {
		rebuilt = base + "?" + requiredPragmas
	}

	if hasFrag {
		rebuilt += "#" + frag
	}

	return rebuilt
}

func filterSQLiteForeignKeysPragma(query string) string {
	parts := strings.Split(query, "&")
	kept := make([]string, 0, len(parts))

	for _, part := range parts {
		if part == "" {
			continue
		}

		key, val, hasEq := strings.Cut(part, "=")
		if hasEq && key == "_pragma" {
			unescaped, err := url.QueryUnescape(val)
			if err == nil {
				lower := strings.ToLower(strings.TrimSpace(unescaped))
				if strings.HasPrefix(lower, "foreign_keys") || strings.HasPrefix(lower, "busy_timeout") {
					continue
				}
			}
		}

		kept = append(kept, part)
	}

	return strings.Join(kept, "&")
}

var (
	errInvalidSQLiteURI      = errors.New("mcp: invalid sqlite file URI")
	errConflictingSQLiteMode = errors.New("mcp: conflicting sqlite URI mode parameters")
)

// ResolveSQLiteDBPath maps a SQLite DSN or path to the on-disk database file
// path (preserving uncleaned path segments so callers can resolve symlinks in
// filesystem order before collapsing ".."), reporting inMemory=true for
// in-memory or unnamed ephemeral DSNs.
func ResolveSQLiteDBPath(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == ":memory:" {
		return "", true, nil
	}

	if rest, isURI := strings.CutPrefix(trimmed, "file:"); isURI {
		uriBody, _, _ := strings.Cut(rest, "#")
		name, query, hasQuery := strings.Cut(uriBody, "?")

		if strings.HasPrefix(name, "//") {
			// file://<authority>/<path>: drop the (empty or localhost) authority.
			slash := strings.IndexByte(name[2:], '/')
			if slash < 0 {
				return "", false, fmt.Errorf("%w %q: missing path", errInvalidSQLiteURI, raw)
			}

			name = name[2+slash:]
		}

		// SQLite decodes %HH escapes in the path of a file: URI.
		decoded, err := url.PathUnescape(name)
		if err != nil {
			return "", false, fmt.Errorf("%w %q: %w", errInvalidSQLiteURI, raw, err)
		}

		if hasQuery {
			values, parseErr := url.ParseQuery(query)
			if parseErr != nil {
				return "", false, fmt.Errorf("%w %q: %w", errInvalidSQLiteURI, raw, parseErr)
			}

			if modes := values["mode"]; len(modes) > 0 {
				firstMode := modes[0]
				for _, mode := range modes[1:] {
					if mode != firstMode {
						return "", false, fmt.Errorf("%w in %q", errConflictingSQLiteMode, raw)
					}
				}

				if firstMode == "memory" {
					return "", true, nil
				}
			}
		}

		if decoded == "" || decoded == ":memory:" {
			return "", true, nil
		}

		return decoded, false, nil
	}

	// Non-URI path: match modernc.org/sqlite's query separator rule (only strip
	// "?..." when "?" is at index >= 1 so a literal leading "?" filename such
	// as "?tokens.db" stays a disk file, while "data/tokens.db?_pragma=..."
	// strips driver parameters). Plain filenames like "mode=memory.db" also
	// resolve as regular disk files.
	name := trimmed
	if pos := strings.IndexByte(trimmed, '?'); pos >= 1 {
		name = trimmed[:pos]
	}

	if name == "" || name == ":memory:" {
		return "", true, nil
	}

	return name, false, nil
}

// sqliteCreatesFile reports whether opening dsn may create a missing database
// file. A file: URI with mode=ro or mode=rw makes SQLite reject a missing
// database, so the store must not create one ahead of it either.
func sqliteCreatesFile(dsn string) bool {
	trimmed := strings.TrimSpace(dsn)

	rest, isURI := strings.CutPrefix(trimmed, "file:")
	if !isURI {
		return true
	}

	uriBody, _, _ := strings.Cut(rest, "#")

	_, query, hasQuery := strings.Cut(uriBody, "?")
	if !hasQuery {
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
	initConn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection for schema init: %w", err)
	}

	fkErr := ensureSQLiteForeignKeys(ctx, initConn)
	_ = initConn.Close()

	if fkErr != nil {
		return fkErr
	}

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
		confirmed_scopes_json TEXT,
		refresh_token_ct BLOB NOT NULL,
		updated_at TEXT NOT NULL,
		PRIMARY KEY (issuer, subject, provider, account)
	);
	CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
		client_id TEXT PRIMARY KEY,
		ciphertext BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		last_used_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_mcp_oauth_clients_last_used
		ON mcp_oauth_clients (last_used_at, created_at);
	CREATE TABLE IF NOT EXISTS mcp_oauth_auth_codes (
		code_hash TEXT PRIMARY KEY,
		ciphertext BLOB NOT NULL,
		expires_at INTEGER NOT NULL,
		used INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_mcp_oauth_auth_codes_expires
		ON mcp_oauth_auth_codes (expires_at);
	CREATE TABLE IF NOT EXISTS mcp_oauth_refresh_families (
		family_id TEXT PRIMARY KEY,
		revoked INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL,
		owner_digest TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE IF NOT EXISTS mcp_oauth_refresh_tokens (
		token_hash TEXT PRIMARY KEY,
		family_id TEXT NOT NULL,
		ciphertext BLOB NOT NULL,
		expires_at INTEGER NOT NULL,
		used INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_mcp_oauth_refresh_tokens_family
		ON mcp_oauth_refresh_tokens (family_id);
	CREATE INDEX IF NOT EXISTS idx_mcp_oauth_refresh_tokens_expires
		ON mcp_oauth_refresh_tokens (expires_at);
	CREATE TABLE IF NOT EXISTS mcp_oauth_used_nonces (
		nonce_hash TEXT PRIMARY KEY,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_mcp_oauth_used_nonces_expires
		ON mcp_oauth_used_nonces (expires_at);`

	if _, err := db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("create sqlite token table: %w", err)
	}

	if err := ensureProviderTokenConfirmedScopesColumn(ctx, db); err != nil {
		return err
	}

	if err := ensureOAuthRefreshFamilyOwnerColumn(ctx, db); err != nil {
		return err
	}

	if err := ensureOAuthRefreshOneCurrentIndex(ctx, db); err != nil {
		return err
	}

	if err := ensureGrantHeadsSchema(ctx, db); err != nil {
		return err
	}

	if err := ensureVaultSchema(ctx, db); err != nil {
		return err
	}

	if err := ensureLeaseSchema(ctx, db); err != nil {
		return err
	}

	return nil
}

func ensureProviderTokenConfirmedScopesColumn(ctx context.Context, db *sql.DB) error {
	hasColumn, err := sqliteTableHasColumn(ctx, db, "mcp_provider_tokens", "confirmed_scopes_json")
	if err != nil {
		return err
	}

	if !hasColumn {
		if _, alterErr := db.ExecContext(
			ctx,
			`ALTER TABLE mcp_provider_tokens ADD COLUMN confirmed_scopes_json TEXT`,
		); alterErr != nil {
			return fmt.Errorf("add confirmed_scopes_json column to mcp_provider_tokens: %w", alterErr)
		}
	}

	return nil
}

func ensureOAuthRefreshFamilyOwnerColumn(ctx context.Context, db *sql.DB) error {
	hasColumn, err := sqliteTableHasColumn(ctx, db, "mcp_oauth_refresh_families", "owner_digest")
	if err != nil {
		return err
	}

	if !hasColumn {
		if _, alterErr := db.ExecContext(
			ctx,
			`ALTER TABLE mcp_oauth_refresh_families ADD COLUMN owner_digest TEXT NOT NULL DEFAULT ''`,
		); alterErr != nil {
			return fmt.Errorf("add owner_digest column to mcp_oauth_refresh_families: %w", alterErr)
		}
	}

	if _, idxErr := db.ExecContext(
		ctx,
		`CREATE INDEX IF NOT EXISTS idx_mcp_oauth_refresh_families_owner ON mcp_oauth_refresh_families (owner_digest)`,
	); idxErr != nil {
		return fmt.Errorf("create owner_digest index on mcp_oauth_refresh_families: %w", idxErr)
	}

	return nil
}

func ensureOAuthRefreshOneCurrentIndex(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection for current refresh index migration: %w", err)
	}

	defer func() { _ = conn.Close() }()

	if fkErr := ensureSQLiteForeignKeys(ctx, conn); fkErr != nil {
		return fkErr
	}

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin immediate sqlite migration tx: %w", err)
	}

	committed := false

	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()

	var dupMarker int

	dupErr := conn.QueryRowContext(
		ctx,
		`SELECT 1 FROM mcp_oauth_refresh_tokens WHERE used = 0 GROUP BY family_id HAVING COUNT(*) > 1 LIMIT 1`,
	).Scan(&dupMarker)
	if dupErr == nil {
		return errDuplicateCurrentRefreshToken
	}

	if !errors.Is(dupErr, sql.ErrNoRows) {
		return fmt.Errorf("check duplicate active oauth refresh tokens: %w", dupErr)
	}

	if _, err := conn.ExecContext(
		ctx,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_oauth_one_current ON mcp_oauth_refresh_tokens(family_id) WHERE used = 0`,
	); err != nil {
		return fmt.Errorf("create idx_mcp_oauth_one_current: %w", err)
	}

	if err := verifyOAuthRefreshOneCurrentIndex(ctx, conn); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit current refresh index migration: %w", err)
	}

	committed = true

	return nil
}

var (
	reOAuthOneCurrentIndexDDL = regexp.MustCompile(
		`(?i)^create unique index ` +
			`(?:"idx_mcp_oauth_one_current"|` + "`idx_mcp_oauth_one_current`" + `|\[idx_mcp_oauth_one_current\]|idx_mcp_oauth_one_current) ` +
			`on ` +
			`(?:"mcp_oauth_refresh_tokens"|` + "`mcp_oauth_refresh_tokens`" + `|\[mcp_oauth_refresh_tokens\]|mcp_oauth_refresh_tokens)` +
			`\s*\(\s*` +
			`(?:"family_id"|` + "`family_id`" + `|\[family_id\]|family_id)` +
			`\s*\)\s+where\s+(.+)$`,
	)
	reOAuthOneCurrentPredicate = regexp.MustCompile(
		`(?i)^(?:"used"|` + "`used`" + `|\[used\]|used)\s*=\s*0$`,
	)
)

func stripOuterBalancedParens(s string) string {
	s = strings.TrimSpace(s)

	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		wrapsEntire := true

		for i := range len(s) {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i < len(s)-1 {
					wrapsEntire = false
				}
			}

			if !wrapsEntire || depth < 0 {
				break
			}
		}

		if !wrapsEntire || depth != 0 {
			break
		}

		s = strings.TrimSpace(s[1 : len(s)-1])
	}

	return s
}

func isCanonicalOAuthRefreshOneCurrentIndexSQL(rawSQL string) bool {
	normalized := strings.Join(strings.Fields(rawSQL), " ")
	normalized = strings.TrimSpace(strings.TrimSuffix(normalized, ";"))

	matches := reOAuthOneCurrentIndexDDL.FindStringSubmatch(normalized)
	if len(matches) != 2 {
		return false
	}

	predicate := stripOuterBalancedParens(matches[1])

	return reOAuthOneCurrentPredicate.MatchString(predicate)
}

func verifyOAuthRefreshOneCurrentIndex(ctx context.Context, conn *sql.Conn) error {
	var (
		tableName string
		rawSQL    sql.NullString
	)

	err := conn.QueryRowContext(
		ctx,
		`SELECT tbl_name, sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_mcp_oauth_one_current'`,
	).Scan(&tableName, &rawSQL)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errInvalidCurrentRefreshIndex
		}

		return fmt.Errorf("inspect idx_mcp_oauth_one_current definition: %w", err)
	}

	if tableName != "mcp_oauth_refresh_tokens" || !rawSQL.Valid || !isCanonicalOAuthRefreshOneCurrentIndexSQL(rawSQL.String) {
		return errInvalidCurrentRefreshIndex
	}

	listRows, err := conn.QueryContext(ctx, `PRAGMA index_list('mcp_oauth_refresh_tokens')`)
	if err != nil {
		return fmt.Errorf("inspect sqlite index_list: %w", err)
	}

	defer func() { _ = listRows.Close() }()

	foundUniquePartial := false

	for listRows.Next() {
		var (
			seq     int
			name    string
			unique  int
			origin  string
			partial int
		)
		if scanErr := listRows.Scan(&seq, &name, &unique, &origin, &partial); scanErr != nil {
			return fmt.Errorf("scan sqlite index_list: %w", scanErr)
		}

		if name == "idx_mcp_oauth_one_current" && unique == 1 && partial == 1 {
			foundUniquePartial = true
		}
	}

	if listIterErr := listRows.Err(); listIterErr != nil {
		return fmt.Errorf("iterate sqlite index_list: %w", listIterErr)
	}

	if !foundUniquePartial {
		return errInvalidCurrentRefreshIndex
	}

	infoRows, err := conn.QueryContext(ctx, `PRAGMA index_xinfo('idx_mcp_oauth_one_current')`)
	if err != nil {
		return fmt.Errorf("inspect sqlite index_xinfo: %w", err)
	}

	defer func() { _ = infoRows.Close() }()

	type indexKeyCol struct {
		cid  int
		name sql.NullString
		desc int
		coll string
	}

	var keyCols []indexKeyCol

	for infoRows.Next() {
		var (
			seqno int
			cid   int
			name  sql.NullString
			desc  int
			coll  string
			key   int
		)
		if scanErr := infoRows.Scan(&seqno, &cid, &name, &desc, &coll, &key); scanErr != nil {
			return fmt.Errorf("scan sqlite index_xinfo: %w", scanErr)
		}

		if key != 0 {
			keyCols = append(keyCols, indexKeyCol{
				cid:  cid,
				name: name,
				desc: desc,
				coll: coll,
			})
		}
	}

	if infoIterErr := infoRows.Err(); infoIterErr != nil {
		return fmt.Errorf("iterate sqlite index_xinfo: %w", infoIterErr)
	}

	if len(keyCols) != 1 ||
		keyCols[0].cid < 0 ||
		!keyCols[0].name.Valid ||
		keyCols[0].name.String != "family_id" ||
		keyCols[0].desc != 0 ||
		!strings.EqualFold(keyCols[0].coll, "BINARY") {
		return errInvalidCurrentRefreshIndex
	}

	return nil
}

func sqliteTableHasColumn(ctx context.Context, db *sql.DB, tableName, columnName string) (bool, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, tableName))
	if err != nil {
		return false, fmt.Errorf("inspect sqlite table %s: %w", tableName, err)
	}

	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)

		if scanErr := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); scanErr != nil {
			return false, fmt.Errorf("scan sqlite table_info for %s: %w", tableName, scanErr)
		}

		if name == columnName {
			return true, nil
		}
	}

	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterate sqlite table_info for %s: %w", tableName, err)
	}

	return false, nil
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

	var confirmedScopesJSON sql.NullString

	if len(norm.ConfirmedScopes) > 0 {
		rawConfirmed, marshalErr := json.Marshal(norm.ConfirmedScopes)
		if marshalErr != nil {
			return fmt.Errorf("marshal confirmed scopes: %w", marshalErr)
		}

		confirmedScopesJSON = sql.NullString{
			String: string(rawConfirmed),
			Valid:  true,
		}
	}

	aad := credentialAAD(norm.Tenant, norm.Provider, norm.Account)

	ct, err := encryptWithAAD(s.masterKey, aad, []byte(norm.RefreshToken))
	if err != nil {
		return err
	}

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		hasSealed, sealedErr := s.hasSealedGrantTx(txCtx, conn, norm.Tenant, norm.Provider, norm.Account)
		if sealedErr != nil {
			return sealedErr
		}

		if hasSealed {
			return errCustodyModeConflict
		}

		// Replace legacy aliases atomically with the newly sealed canonical row.
		const deleteAliases = `
		DELETE FROM mcp_provider_tokens
		WHERE issuer = ? AND subject = ? AND provider = ?
			AND account COLLATE mcp_account = ? AND account <> ?;`
		if _, execErr := conn.ExecContext(txCtx, deleteAliases, norm.Tenant.Issuer, norm.Tenant.Subject,
			string(norm.Provider), norm.Account, norm.Account); execErr != nil {
			return fmt.Errorf("delete legacy sqlite account aliases: %w", execErr)
		}

		const upsert = `
		INSERT INTO mcp_provider_tokens (
			issuer, subject, provider, account, scopes_json, confirmed_scopes_json, refresh_token_ct, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (issuer, subject, provider, account) DO UPDATE SET
			scopes_json = excluded.scopes_json,
			confirmed_scopes_json = excluded.confirmed_scopes_json,
			refresh_token_ct = excluded.refresh_token_ct,
			updated_at = excluded.updated_at;`

		if _, execErr := conn.ExecContext(
			txCtx,
			upsert,
			norm.Tenant.Issuer,
			norm.Tenant.Subject,
			string(norm.Provider),
			norm.Account,
			string(scopesJSON),
			confirmedScopesJSON,
			ct,
			norm.UpdatedAt.UTC().Format(time.RFC3339Nano),
		); execErr != nil {
			return fmt.Errorf("upsert sqlite token: %w", execErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (s *SQLiteTokenStore) updateSharedIfExists(ctx context.Context, cred StoredCredential) error {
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

	var confirmedScopesJSON sql.NullString

	if len(norm.ConfirmedScopes) > 0 {
		rawConfirmed, marshalErr := json.Marshal(norm.ConfirmedScopes)
		if marshalErr != nil {
			return fmt.Errorf("marshal confirmed scopes: %w", marshalErr)
		}

		confirmedScopesJSON = sql.NullString{
			String: string(rawConfirmed),
			Valid:  true,
		}
	}

	aad := credentialAAD(norm.Tenant, norm.Provider, norm.Account)

	ct, err := encryptWithAAD(s.masterKey, aad, []byte(norm.RefreshToken))
	if err != nil {
		return err
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		hasSealed, sealedErr := s.hasSealedGrantTx(txCtx, conn, norm.Tenant, norm.Provider, norm.Account)
		if sealedErr != nil {
			return sealedErr
		}

		if hasSealed {
			return errCustodyModeConflict
		}

		var exists int

		existErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_provider_tokens
			 WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?
			 LIMIT 1`,
			norm.Tenant.Issuer,
			norm.Tenant.Subject,
			string(norm.Provider),
			norm.Account,
		).Scan(&exists)
		if existErr != nil {
			if errors.Is(existErr, sql.ErrNoRows) {
				return ErrCredentialNotFound
			}

			return fmt.Errorf("check existing sqlite token: %w", existErr)
		}

		const deleteAliases = `
		DELETE FROM mcp_provider_tokens
		WHERE issuer = ? AND subject = ? AND provider = ?
			AND account COLLATE mcp_account = ? AND account <> ?;`
		if _, execErr := conn.ExecContext(txCtx, deleteAliases, norm.Tenant.Issuer, norm.Tenant.Subject,
			string(norm.Provider), norm.Account, norm.Account); execErr != nil {
			return fmt.Errorf("delete legacy sqlite account aliases: %w", execErr)
		}

		const upsert = `
		INSERT INTO mcp_provider_tokens (
			issuer, subject, provider, account, scopes_json, confirmed_scopes_json, refresh_token_ct, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (issuer, subject, provider, account) DO UPDATE SET
			scopes_json = excluded.scopes_json,
			confirmed_scopes_json = excluded.confirmed_scopes_json,
			refresh_token_ct = excluded.refresh_token_ct,
			updated_at = excluded.updated_at;`

		if _, execErr := conn.ExecContext(
			txCtx,
			upsert,
			norm.Tenant.Issuer,
			norm.Tenant.Subject,
			string(norm.Provider),
			norm.Account,
			string(scopesJSON),
			confirmedScopesJSON,
			ct,
			norm.UpdatedAt.UTC().Format(time.RFC3339Nano),
		); execErr != nil {
			return fmt.Errorf("update sqlite token: %w", execErr)
		}

		return nil
	})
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
	SELECT account, scopes_json, confirmed_scopes_json, refresh_token_ct, updated_at
	FROM mcp_provider_tokens
	WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?
	ORDER BY account
	LIMIT 1;`

	var storedAccount string
	var scopesJSON string
	var confirmedScopesJSON sql.NullString
	var ct []byte
	var updatedRaw string

	err := s.db.QueryRowContext(
		ctx,
		query,
		normTenant.Issuer,
		normTenant.Subject,
		string(provider),
		normAccount,
	).Scan(&storedAccount, &scopesJSON, &confirmedScopesJSON, &ct, &updatedRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StoredCredential{}, ErrCredentialNotFound
		}

		return StoredCredential{}, fmt.Errorf("query sqlite token: %w", err)
	}

	return s.decodeRow(normTenant, provider, storedAccount, scopesJSON, confirmedScopesJSON, ct, updatedRaw)
}

func (s *SQLiteTokenStore) hasSharedCredential(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (bool, error) {
	if s == nil || s.db == nil {
		return false, errNilDatabase
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return false, err
	}

	if err := provider.Validate(); err != nil {
		return false, err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return false, ErrMissingAccount
	}

	const query = `
	SELECT 1
	FROM mcp_provider_tokens
	WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?
	LIMIT 1;`

	var marker int

	err := s.db.QueryRowContext(
		ctx,
		query,
		normTenant.Issuer,
		normTenant.Subject,
		string(provider),
		normAccount,
	).Scan(&marker)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	return false, fmt.Errorf("check sqlite shared credential existence: %w", err)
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
	SELECT provider, account, scopes_json, confirmed_scopes_json, refresh_token_ct, updated_at
	FROM (
		SELECT provider, account, scopes_json, confirmed_scopes_json, refresh_token_ct, updated_at,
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
		var confirmedScopesJSON sql.NullString
		var ct []byte
		var updatedRaw string

		if scanErr := rows.Scan(&providerRaw, &account, &scopesJSON, &confirmedScopesJSON, &ct, &updatedRaw); scanErr != nil {
			return nil, fmt.Errorf("scan sqlite token row: %w", scanErr)
		}

		cred, decErr := s.decodeRow(normTenant, Provider(providerRaw), account, scopesJSON, confirmedScopesJSON, ct, updatedRaw)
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
	confirmedScopesJSON sql.NullString,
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

	var confirmedScopes []string
	if confirmedScopesJSON.Valid && strings.TrimSpace(confirmedScopesJSON.String) != "" {
		if unmarshalErr := json.Unmarshal([]byte(confirmedScopesJSON.String), &confirmedScopes); unmarshalErr != nil {
			return StoredCredential{}, fmt.Errorf("unmarshal confirmed scopes: %w", unmarshalErr)
		}

		confirmedScopes = normalizeConfirmedScopes(confirmedScopes)
	}

	updatedAt, err := time.Parse(time.RFC3339Nano, updatedRaw)
	if err != nil {
		return StoredCredential{}, fmt.Errorf("parse updated_at: %w", err)
	}

	return StoredCredential{
		Tenant:          tenant,
		Provider:        provider,
		Account:         normalizeAccount(account),
		Scopes:          scopes,
		ConfirmedScopes: confirmedScopes,
		RefreshToken:    string(plain),
		UpdatedAt:       updatedAt,
	}, nil
}

type memoryCredKey struct {
	issuer   string
	subject  string
	provider Provider
	account  string
}

type memoryCredEntry struct {
	scopes          []string
	confirmedScopes []string
	refreshTokenCT  []byte
	updatedAt       time.Time
}

// MemoryTokenStore is an in-memory encrypted ProviderTokenStore primarily for tests.
type MemoryTokenStore struct {
	mu                 sync.RWMutex
	masterKey          []byte
	grantOwnerTagKey   []byte
	grantAccountTagKey []byte
	leaseTags          leaseAuditTagKeys
	entries            map[memoryCredKey]memoryCredEntry
	grants             map[string]GrantHead
	grantByAccount     map[memoryGrantAccountKey]string
	vaults             map[string]VaultRecord
	vaultByOwner       map[string]string
	vaultSlots         map[string]map[string]VaultSlot
	vaultGrants        map[string]VaultGrantBody
	nextLeaseEventID   int64
	leaseEvents        []LeaseEventRecord
	oauthState         *memoryOAuthStateStore
	nowFn              func() time.Time
}

func (m *MemoryTokenStore) now() time.Time {
	if m != nil && m.nowFn != nil {
		return m.nowFn().UTC()
	}

	return time.Now().UTC()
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

	subkey, err := deriveSubkey(rawKey, subkeyDomainTokenStore)
	if err != nil {
		return nil, err
	}

	grantOwnerTagKey, err := deriveSubkey(rawKey, subkeyDomainGrantOwnerTag)
	if err != nil {
		return nil, err
	}

	grantAccountTagKey, err := deriveSubkey(rawKey, subkeyDomainGrantAccountTag)
	if err != nil {
		return nil, err
	}

	leaseTags, err := deriveLeaseAuditTagKeys(rawKey)
	if err != nil {
		return nil, err
	}

	return &MemoryTokenStore{
		masterKey:          subkey,
		grantOwnerTagKey:   grantOwnerTagKey,
		grantAccountTagKey: grantAccountTagKey,
		leaseTags:          leaseTags,
		entries:            make(map[memoryCredKey]memoryCredEntry),
		grants:             make(map[string]GrantHead),
		grantByAccount:     make(map[memoryGrantAccountKey]string),
		vaults:             make(map[string]VaultRecord),
		vaultByOwner:       make(map[string]string),
		vaultSlots:         make(map[string]map[string]VaultSlot),
		vaultGrants:        make(map[string]VaultGrantBody),
		oauthState:         newMemoryOAuthStateStore(),
	}, nil
}

func (m *MemoryTokenStore) saveOAuthClient(ctx context.Context, client registeredClient, now time.Time) error {
	return m.oauthState.saveOAuthClient(ctx, client, now)
}

func (m *MemoryTokenStore) getOAuthClient(ctx context.Context, clientID string, now time.Time) (registeredClient, bool, error) {
	return m.oauthState.getOAuthClient(ctx, clientID, now)
}

func (m *MemoryTokenStore) consumeOAuthNonce(ctx context.Context, nonce string, expiresAt, now time.Time) (bool, error) {
	return m.oauthState.consumeOAuthNonce(ctx, nonce, expiresAt, now)
}

func (m *MemoryTokenStore) saveOAuthAuthCode(ctx context.Context, code string, rec authCodeRecord, now time.Time) error {
	return m.oauthState.saveOAuthAuthCode(ctx, code, rec, now)
}

func (m *MemoryTokenStore) consumeOAuthAuthCode(ctx context.Context, code string, now time.Time) (authCodeRecord, bool, error) {
	return m.oauthState.consumeOAuthAuthCode(ctx, code, now)
}

func (m *MemoryTokenStore) createOAuthRefreshToken(
	ctx context.Context,
	familyID string,
	token string,
	rec refreshTokenRecord,
	now time.Time,
) error {
	return m.oauthState.createOAuthRefreshToken(ctx, familyID, token, rec, now)
}

func (m *MemoryTokenStore) rotateOAuthRefreshToken(
	ctx context.Context,
	oldToken string,
	clientID string,
	newToken string,
	newExpiresAt time.Time,
	now time.Time,
) (refreshTokenRecord, refreshRotateStatus, error) {
	return m.oauthState.rotateOAuthRefreshToken(ctx, oldToken, clientID, newToken, newExpiresAt, now)
}

func (m *MemoryTokenStore) liveOAuthFamily(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	now time.Time,
) (bool, error) {
	return m.oauthState.liveOAuthFamily(ctx, tenant, familyID, clientID, scopes, now)
}

func (m *MemoryTokenStore) liveOAuthFamilyNow(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	nowFn func() time.Time,
) (bool, error) {
	return m.oauthState.liveOAuthFamilyNow(ctx, tenant, familyID, clientID, scopes, nowFn)
}

func (m *MemoryTokenStore) liveOAuthFamilyExpiry(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	nowFn func() time.Time,
) (time.Time, bool, error) {
	return m.oauthState.liveOAuthFamilyExpiry(ctx, tenant, familyID, clientID, scopes, nowFn)
}

// RevokeTenantSessions deletes all in-memory OAuth refresh sessions owned by tenant.
func (m *MemoryTokenStore) RevokeTenantSessions(ctx context.Context, tenant TenantKey) error {
	return m.oauthState.RevokeTenantSessions(ctx, tenant)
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

	hasSealed, sealedErr := m.hasSealedGrantLocked(norm.Tenant, norm.Provider, norm.Account)
	if sealedErr != nil {
		return sealedErr
	}

	if hasSealed {
		return errCustodyModeConflict
	}

	m.entries[key] = memoryCredEntry{
		scopes:          cloneStringSlice(norm.Scopes),
		confirmedScopes: cloneStringSlice(norm.ConfirmedScopes),
		refreshTokenCT:  ct,
		updatedAt:       norm.UpdatedAt,
	}

	return nil
}

func (m *MemoryTokenStore) updateSharedIfExists(ctx context.Context, cred StoredCredential) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("update memory token: %w", err)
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

	hasSealed, sealedErr := m.hasSealedGrantLocked(norm.Tenant, norm.Provider, norm.Account)
	if sealedErr != nil {
		return sealedErr
	}

	if hasSealed {
		return errCustodyModeConflict
	}

	if _, exists := m.entries[key]; !exists {
		return ErrCredentialNotFound
	}

	m.entries[key] = memoryCredEntry{
		scopes:          cloneStringSlice(norm.Scopes),
		confirmedScopes: cloneStringSlice(norm.ConfirmedScopes),
		refreshTokenCT:  ct,
		updatedAt:       norm.UpdatedAt,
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
		Tenant:          normTenant,
		Provider:        provider,
		Account:         normAccount,
		Scopes:          cloneStringSlice(entry.scopes),
		ConfirmedScopes: cloneStringSlice(entry.confirmedScopes),
		RefreshToken:    string(plain),
		UpdatedAt:       entry.updatedAt,
	}, nil
}

func (m *MemoryTokenStore) hasSharedCredential(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("check memory shared credential existence: %w", err)
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return false, err
	}

	if err := provider.Validate(); err != nil {
		return false, err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return false, ErrMissingAccount
	}

	key := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: provider,
		account:  normAccount,
	}

	m.mu.RLock()
	_, exists := m.entries[key]
	m.mu.RUnlock()

	return exists, nil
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
			Tenant:          normTenant,
			Provider:        k.provider,
			Account:         k.account,
			Scopes:          cloneStringSlice(entry.scopes),
			ConfirmedScopes: cloneStringSlice(entry.confirmedScopes),
			RefreshToken:    string(plain),
			UpdatedAt:       entry.updatedAt,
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
		Tenant:          normTenant,
		Provider:        cred.Provider,
		Account:         account,
		Scopes:          cloneStringSlice(cred.Scopes),
		ConfirmedScopes: normalizeConfirmedScopes(cred.ConfirmedScopes),
		RefreshToken:    cred.RefreshToken,
		UpdatedAt:       updatedAt.UTC(),
	}, nil
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}

	return append([]string(nil), in...)
}

func normalizeConfirmedScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))

	for _, raw := range scopes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		if _, exists := seen[trimmed]; exists {
			continue
		}

		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}

	if len(out) == 0 {
		return nil
	}

	sort.Strings(out)

	return out
}

type refreshRotateStatus int

const (
	refreshRotateOK refreshRotateStatus = iota
	refreshRotateNotFound
	refreshRotateReusedOrRevoked
	refreshRotateExpiredOrMismatch
)

type oauthStateStore interface {
	saveOAuthClient(ctx context.Context, client registeredClient, now time.Time) error
	getOAuthClient(ctx context.Context, clientID string, now time.Time) (registeredClient, bool, error)
	consumeOAuthNonce(ctx context.Context, nonce string, expiresAt, now time.Time) (bool, error)
	saveOAuthAuthCode(ctx context.Context, code string, rec authCodeRecord, now time.Time) error
	consumeOAuthAuthCode(ctx context.Context, code string, now time.Time) (authCodeRecord, bool, error)
	createOAuthRefreshToken(ctx context.Context, familyID, token string, rec refreshTokenRecord, now time.Time) error
	rotateOAuthRefreshToken(
		ctx context.Context,
		oldToken string,
		clientID string,
		newToken string,
		newExpiresAt time.Time,
		now time.Time,
	) (refreshTokenRecord, refreshRotateStatus, error)
	liveOAuthFamily(
		ctx context.Context,
		tenant TenantKey,
		familyID string,
		clientID string,
		scopes []string,
		now time.Time,
	) (bool, error)
	RevokeTenantSessions(ctx context.Context, tenant TenantKey) error
}

type clockedOAuthStateStore interface {
	liveOAuthFamilyNow(
		ctx context.Context,
		tenant TenantKey,
		familyID string,
		clientID string,
		scopes []string,
		nowFn func() time.Time,
	) (bool, error)
}

type oauthFamilyExpiryStore interface {
	liveOAuthFamilyExpiry(
		ctx context.Context,
		tenant TenantKey,
		familyID string,
		clientID string,
		scopes []string,
		nowFn func() time.Time,
	) (time.Time, bool, error)
}

func equalScopeSets(left, right []string) bool {
	setLeft := make(map[string]struct{}, len(left))
	for _, s := range left {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			setLeft[trimmed] = struct{}{}
		}
	}

	setRight := make(map[string]struct{}, len(right))
	for _, s := range right {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			setRight[trimmed] = struct{}{}
		}
	}

	if len(setLeft) == 0 || len(setLeft) != len(setRight) {
		return false
	}

	for s := range setLeft {
		if _, ok := setRight[s]; !ok {
			return false
		}
	}

	return true
}

func oauthOwnerDigest(key []byte, tenant TenantKey) (string, error) {
	if len(key) != masterKeyLen {
		return "", ErrInvalidMasterKey
	}

	norm := tenant.normalized()
	if err := norm.Validate(); err != nil {
		return "", err
	}

	if len(norm.Issuer) > math.MaxUint32 || len(norm.Subject) > math.MaxUint32 {
		return "", errOwnerFieldTooLarge
	}

	mac := hmac.New(sha256.New, key)
	var lenBuf [4]byte

	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(norm.Issuer))) //nolint:gosec // Length bounded by MaxUint32 check above.
	_, _ = mac.Write(lenBuf[:])
	_, _ = mac.Write([]byte(norm.Issuer))

	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(norm.Subject))) //nolint:gosec // Length bounded by MaxUint32 check above.
	_, _ = mac.Write(lenBuf[:])
	_, _ = mac.Write([]byte(norm.Subject))

	return hex.EncodeToString(mac.Sum(nil)), nil
}

func oauthClientAAD(clientID string) []byte {
	return []byte("mcp_oauth_clients\x00" + clientID)
}

func oauthAuthCodeAAD(codeHash string) []byte {
	return []byte("mcp_oauth_auth_codes\x00" + codeHash)
}

func oauthRefreshTokenAAD(tokenHash, familyID string) []byte {
	return []byte("mcp_oauth_refresh_tokens\x00" + tokenHash + "\x00" + familyID)
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *SQLiteTokenStore) oauthClientLimit() int {
	if s.maxOAuthClients > 0 {
		return s.maxOAuthClients
	}

	return maxPersistedOAuthClients
}

func (s *SQLiteTokenStore) withImmediateTx(
	ctx context.Context,
	fn func(txCtx context.Context, conn *sql.Conn) error,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection: %w", err)
	}

	defer func() { _ = conn.Close() }()

	if fkErr := ensureSQLiteForeignKeys(ctx, conn); fkErr != nil {
		return fkErr
	}

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin immediate sqlite tx: %w", err)
	}

	committed := false

	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()

	if err := fn(ctx, conn); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit sqlite tx: %w", err)
	}

	committed = true

	return nil
}

func (s *SQLiteTokenStore) saveOAuthClient(ctx context.Context, client registeredClient, now time.Time) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	raw, err := json.Marshal(client)
	if err != nil {
		return fmt.Errorf("marshal oauth client: %w", err)
	}

	ct, err := encryptWithAAD(s.oauthClientsKey, oauthClientAAD(client.ClientID), raw)
	if err != nil {
		return err
	}

	nowNano := now.UTC().UnixNano()
	limit := s.oauthClientLimit()

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		const upsert = `
		INSERT INTO mcp_oauth_clients (client_id, ciphertext, created_at, last_used_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (client_id) DO UPDATE SET
			ciphertext = excluded.ciphertext,
			last_used_at = excluded.last_used_at;`

		if _, err := conn.ExecContext(txCtx, upsert, client.ClientID, ct, nowNano, nowNano); err != nil {
			return fmt.Errorf("upsert oauth client: %w", err)
		}

		var count int
		if err := conn.QueryRowContext(txCtx, `SELECT COUNT(*) FROM mcp_oauth_clients`).Scan(&count); err != nil {
			return fmt.Errorf("count oauth clients: %w", err)
		}

		if excess := count - limit; excess > 0 {
			const evict = `
			DELETE FROM mcp_oauth_clients
			WHERE client_id IN (
				SELECT client_id FROM mcp_oauth_clients
				ORDER BY last_used_at ASC, created_at ASC, client_id ASC
				LIMIT ?
			);`

			if _, err := conn.ExecContext(txCtx, evict, excess); err != nil {
				return fmt.Errorf("evict oldest oauth clients: %w", err)
			}
		}

		return nil
	})
}

func (s *SQLiteTokenStore) getOAuthClient(
	ctx context.Context,
	clientID string,
	now time.Time,
) (registeredClient, bool, error) {
	if s == nil || s.db == nil {
		return registeredClient{}, false, errNilDatabase
	}

	var ct []byte

	err := s.db.QueryRowContext(
		ctx,
		`SELECT ciphertext FROM mcp_oauth_clients WHERE client_id = ?`,
		clientID,
	).Scan(&ct)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return registeredClient{}, false, nil
		}

		return registeredClient{}, false, fmt.Errorf("query oauth client: %w", err)
	}

	plain, err := decryptWithAAD(s.oauthClientsKey, oauthClientAAD(clientID), ct)
	if err != nil {
		return registeredClient{}, false, err
	}

	var rec registeredClient
	if err := json.Unmarshal(plain, &rec); err != nil {
		return registeredClient{}, false, fmt.Errorf("unmarshal oauth client: %w", err)
	}

	if rec.ClientID != clientID {
		return registeredClient{}, false, errOAuthStateMismatch
	}

	if _, err := s.db.ExecContext(
		ctx,
		`UPDATE mcp_oauth_clients SET last_used_at = ? WHERE client_id = ?`,
		now.UTC().UnixNano(),
		clientID,
	); err != nil {
		return registeredClient{}, false, fmt.Errorf("update oauth client last_used_at: %w", err)
	}

	return rec, true, nil
}

func (s *SQLiteTokenStore) consumeOAuthNonce(
	ctx context.Context,
	nonce string,
	expiresAt time.Time,
	now time.Time,
) (bool, error) {
	nonceHash := sha256Hex(nonce)
	nowNano := now.UTC().UnixNano()
	expNano := expiresAt.UTC().UnixNano()

	var consumed bool

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_oauth_used_nonces WHERE expires_at < ?`,
			nowNano,
		); err != nil {
			return fmt.Errorf("prune expired oauth nonces: %w", err)
		}

		res, err := conn.ExecContext(
			txCtx,
			`INSERT OR IGNORE INTO mcp_oauth_used_nonces (nonce_hash, expires_at) VALUES (?, ?)`,
			nonceHash,
			expNano,
		)
		if err != nil {
			return fmt.Errorf("insert oauth used nonce: %w", err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("check oauth nonce insert: %w", err)
		}

		consumed = affected == 1

		return nil
	})
	if err != nil {
		return false, err
	}

	return consumed, nil
}

func (s *SQLiteTokenStore) saveOAuthAuthCode(
	ctx context.Context,
	code string,
	rec authCodeRecord,
	now time.Time,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	rec.Used = false

	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal oauth auth code: %w", err)
	}

	codeHash := sha256Hex(code)

	ct, err := encryptWithAAD(s.oauthAuthCodesKey, oauthAuthCodeAAD(codeHash), raw)
	if err != nil {
		return err
	}

	nowNano := now.UTC().UnixNano()
	expNano := rec.ExpiresAt.UTC().UnixNano()

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_oauth_auth_codes WHERE expires_at < ?`,
			nowNano,
		); err != nil {
			return fmt.Errorf("prune expired oauth auth codes: %w", err)
		}

		if _, err := conn.ExecContext(
			txCtx,
			`INSERT INTO mcp_oauth_auth_codes (code_hash, ciphertext, expires_at, used) VALUES (?, ?, ?, 0)`,
			codeHash,
			ct,
			expNano,
		); err != nil {
			return fmt.Errorf("insert oauth auth code: %w", err)
		}

		return nil
	})
}

func (s *SQLiteTokenStore) consumeOAuthAuthCode(
	ctx context.Context,
	code string,
	now time.Time,
) (authCodeRecord, bool, error) {
	codeHash := sha256Hex(code)
	nowUTC := now.UTC()
	nowNano := nowUTC.UnixNano()

	var (
		rec authCodeRecord
		ok  bool
	)

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		var (
			ct        []byte
			expiresAt int64
			used      int
		)

		err := conn.QueryRowContext(
			txCtx,
			`SELECT ciphertext, expires_at, used FROM mcp_oauth_auth_codes WHERE code_hash = ?`,
			codeHash,
		).Scan(&ct, &expiresAt, &used)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}

			return fmt.Errorf("query oauth auth code: %w", err)
		}

		if used != 0 {
			return nil
		}

		res, err := conn.ExecContext(
			txCtx,
			`UPDATE mcp_oauth_auth_codes SET used = 1 WHERE code_hash = ? AND used = 0`,
			codeHash,
		)
		if err != nil {
			return fmt.Errorf("consume oauth auth code: %w", err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("check oauth auth code consumption: %w", err)
		}

		if affected != 1 {
			return nil
		}

		plain, err := decryptWithAAD(s.oauthAuthCodesKey, oauthAuthCodeAAD(codeHash), ct)
		if err != nil {
			return err
		}

		var decoded authCodeRecord
		if err := json.Unmarshal(plain, &decoded); err != nil {
			return fmt.Errorf("unmarshal oauth auth code: %w", err)
		}

		if decoded.Used || nowNano > expiresAt || nowUTC.After(decoded.ExpiresAt) {
			return nil
		}

		rec = decoded
		ok = true

		return nil
	})
	if err != nil {
		return authCodeRecord{}, false, err
	}

	return rec, ok, nil
}

type encryptedRefreshTokenRow struct {
	tokenHash string
	ct        []byte
}

func (s *SQLiteTokenStore) backfillOAuthRefreshFamilyOwners(ctx context.Context) error {
	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		familyIDs, err := selectRefreshFamiliesByOwner(txCtx, conn, "")
		if err != nil {
			return fmt.Errorf("select unindexed oauth refresh families: %w", err)
		}

		for _, familyID := range familyIDs {
			tokens, tokErr := selectRefreshFamilyTokens(txCtx, conn, familyID)
			if tokErr != nil {
				return fmt.Errorf("select refresh tokens for family %s: %w", familyID, tokErr)
			}

			// Orphaned empty legacy families have no token rows to attribute;
			// leave them untouched so startup stays healthy without skipping populated families.
			if len(tokens) == 0 {
				continue
			}

			var (
				familyTenant TenantKey
				hasTenant    bool
			)

			for _, tok := range tokens {
				plain, decErr := decryptWithAAD(s.oauthRefreshKey, oauthRefreshTokenAAD(tok.tokenHash, familyID), tok.ct)
				if decErr != nil {
					return fmt.Errorf("backfill decrypt refresh token for family %s: %w", familyID, decErr)
				}

				var rec refreshTokenRecord
				if unmarshalErr := json.Unmarshal(plain, &rec); unmarshalErr != nil {
					return fmt.Errorf("backfill unmarshal refresh token for family %s: %w", familyID, unmarshalErr)
				}

				if rec.FamilyID != familyID {
					return fmt.Errorf("backfill family %s: %w", familyID, errOAuthStateMismatch)
				}

				tenant := TenantKey{Issuer: rec.UpstreamIssuer, Subject: rec.Subject}.normalized()
				if valErr := tenant.Validate(); valErr != nil {
					return fmt.Errorf("backfill validate owner for family %s: %w", familyID, valErr)
				}

				if !hasTenant {
					familyTenant = tenant
					hasTenant = true
				} else if tenant != familyTenant {
					return fmt.Errorf("%w: family %s", errInconsistentFamilyOwner, familyID)
				}
			}

			digest, digestErr := oauthOwnerDigest(s.oauthOwnerIndexKey, familyTenant)
			if digestErr != nil {
				return digestErr
			}

			if _, updErr := conn.ExecContext(
				txCtx,
				`UPDATE mcp_oauth_refresh_families SET owner_digest = ? WHERE family_id = ?`,
				digest,
				familyID,
			); updErr != nil {
				return fmt.Errorf("backfill update oauth refresh family %s: %w", familyID, updErr)
			}
		}

		return nil
	})
}

func selectRefreshFamiliesByOwner(ctx context.Context, conn *sql.Conn, ownerDigest string) ([]string, error) {
	rows, err := conn.QueryContext(
		ctx,
		`SELECT family_id FROM mcp_oauth_refresh_families WHERE owner_digest = ?`,
		ownerDigest,
	)
	if err != nil {
		return nil, fmt.Errorf("query oauth refresh families by owner: %w", err)
	}

	defer func() { _ = rows.Close() }()

	var familyIDs []string

	for rows.Next() {
		var familyID string
		if scanErr := rows.Scan(&familyID); scanErr != nil {
			return nil, fmt.Errorf("scan oauth refresh family id: %w", scanErr)
		}

		familyIDs = append(familyIDs, familyID)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate oauth refresh family rows: %w", err)
	}

	return familyIDs, nil
}

func selectRefreshFamilyTokens(
	ctx context.Context,
	conn *sql.Conn,
	familyID string,
) ([]encryptedRefreshTokenRow, error) {
	rows, err := conn.QueryContext(
		ctx,
		`SELECT token_hash, ciphertext FROM mcp_oauth_refresh_tokens WHERE family_id = ?`,
		familyID,
	)
	if err != nil {
		return nil, fmt.Errorf("query oauth refresh family tokens: %w", err)
	}

	defer func() { _ = rows.Close() }()

	var out []encryptedRefreshTokenRow

	for rows.Next() {
		var row encryptedRefreshTokenRow
		if scanErr := rows.Scan(&row.tokenHash, &row.ct); scanErr != nil {
			return nil, fmt.Errorf("scan oauth refresh token row: %w", scanErr)
		}

		out = append(out, row)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate oauth refresh token rows: %w", err)
	}

	return out, nil
}

func (s *SQLiteTokenStore) createOAuthRefreshToken(
	ctx context.Context,
	familyID string,
	token string,
	rec refreshTokenRecord,
	now time.Time,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	tenant := TenantKey{Issuer: rec.UpstreamIssuer, Subject: rec.Subject}.normalized()
	if err := tenant.Validate(); err != nil {
		return err
	}

	ownerDigest, err := oauthOwnerDigest(s.oauthOwnerIndexKey, tenant)
	if err != nil {
		return err
	}

	rec.Token = ""
	rec.FamilyID = familyID
	rec.UpstreamIssuer = tenant.Issuer
	rec.Subject = tenant.Subject
	rec.Used = false

	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal oauth refresh token: %w", err)
	}

	tokenHash := sha256Hex(token)

	ct, err := encryptWithAAD(s.oauthRefreshKey, oauthRefreshTokenAAD(tokenHash, familyID), raw)
	if err != nil {
		return err
	}

	nowNano := now.UTC().UnixNano()
	expNano := rec.ExpiresAt.UTC().UnixNano()

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if err := pruneExpiredRefreshState(txCtx, conn, now); err != nil {
			return err
		}

		if _, err := conn.ExecContext(
			txCtx,
			`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at, owner_digest) VALUES (?, 0, ?, ?)`,
			familyID,
			nowNano,
			ownerDigest,
		); err != nil {
			return fmt.Errorf("insert oauth refresh family: %w", err)
		}

		if _, err := conn.ExecContext(
			txCtx,
			`INSERT INTO mcp_oauth_refresh_tokens (token_hash, family_id, ciphertext, expires_at, used) VALUES (?, ?, ?, ?, 0)`,
			tokenHash,
			familyID,
			ct,
			expNano,
		); err != nil {
			return fmt.Errorf("insert oauth refresh token: %w", err)
		}

		return nil
	})
}

// RevokeTenantSessions atomically deletes all OAuth refresh token families and
// every associated refresh token row (including spent members) owned by tenant.
func (s *SQLiteTokenStore) RevokeTenantSessions(ctx context.Context, tenant TenantKey) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return err
	}

	ownerDigest, err := oauthOwnerDigest(s.oauthOwnerIndexKey, normTenant)
	if err != nil {
		return err
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		familyIDs, selErr := selectRefreshFamiliesByOwner(txCtx, conn, ownerDigest)
		if selErr != nil {
			return selErr
		}

		for _, familyID := range familyIDs {
			if _, delTokErr := conn.ExecContext(
				txCtx,
				`DELETE FROM mcp_oauth_refresh_tokens WHERE family_id = ?`,
				familyID,
			); delTokErr != nil {
				return fmt.Errorf("delete tenant oauth refresh tokens: %w", delTokErr)
			}

			if _, delFamErr := conn.ExecContext(
				txCtx,
				`DELETE FROM mcp_oauth_refresh_families WHERE family_id = ?`,
				familyID,
			); delFamErr != nil {
				return fmt.Errorf("delete tenant oauth refresh family: %w", delFamErr)
			}
		}

		return nil
	})
}

func (s *SQLiteTokenStore) rotateOAuthRefreshToken(
	ctx context.Context,
	oldToken string,
	clientID string,
	newToken string,
	newExpiresAt time.Time,
	now time.Time,
) (refreshTokenRecord, refreshRotateStatus, error) {
	oldHash := sha256Hex(oldToken)
	newHash := sha256Hex(newToken)
	nowUTC := now.UTC()
	nowNano := nowUTC.UnixNano()
	newExpUTC := newExpiresAt.UTC()
	newExpNano := newExpUTC.UnixNano()

	var (
		outRec refreshTokenRecord
		status refreshRotateStatus
	)

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		var (
			familyID  string
			ct        []byte
			expiresAt int64
			used      int
		)

		err := conn.QueryRowContext(
			txCtx,
			`SELECT family_id, ciphertext, expires_at, used FROM mcp_oauth_refresh_tokens WHERE token_hash = ?`,
			oldHash,
		).Scan(&familyID, &ct, &expiresAt, &used)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				status = refreshRotateNotFound
				return nil
			}

			return fmt.Errorf("query oauth refresh token: %w", err)
		}

		var familyRevoked int

		famErr := conn.QueryRowContext(
			txCtx,
			`SELECT revoked FROM mcp_oauth_refresh_families WHERE family_id = ?`,
			familyID,
		).Scan(&familyRevoked)
		if famErr != nil {
			if errors.Is(famErr, sql.ErrNoRows) {
				familyRevoked = 1
			} else {
				return fmt.Errorf("query oauth refresh family: %w", famErr)
			}
		}

		plain, decErr := decryptWithAAD(s.oauthRefreshKey, oauthRefreshTokenAAD(oldHash, familyID), ct)
		if decErr != nil {
			return decErr
		}

		var rec refreshTokenRecord
		if unmarshalErr := json.Unmarshal(plain, &rec); unmarshalErr != nil {
			return fmt.Errorf("unmarshal oauth refresh token: %w", unmarshalErr)
		}

		if rec.FamilyID != familyID {
			return errOAuthStateMismatch
		}

		if used != 0 || rec.Used || familyRevoked != 0 {
			if _, revErr := conn.ExecContext(
				txCtx,
				`UPDATE mcp_oauth_refresh_families SET revoked = 1, updated_at = ? WHERE family_id = ?`,
				nowNano,
				familyID,
			); revErr != nil {
				return fmt.Errorf("revoke oauth refresh family: %w", revErr)
			}

			if _, revTokErr := conn.ExecContext(
				txCtx,
				`UPDATE mcp_oauth_refresh_tokens SET used = 1 WHERE family_id = ?`,
				familyID,
			); revTokErr != nil {
				return fmt.Errorf("revoke oauth refresh family tokens: %w", revTokErr)
			}

			outRec = refreshTokenRecord{
				FamilyID:       familyID,
				ClientID:       rec.ClientID,
				Subject:        rec.Subject,
				UpstreamIssuer: rec.UpstreamIssuer,
			}
			status = refreshRotateReusedOrRevoked

			return nil
		}

		if rec.ClientID != clientID || nowNano > expiresAt || nowUTC.After(rec.ExpiresAt) {
			status = refreshRotateExpiredOrMismatch
			return nil
		}

		res, updErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_oauth_refresh_tokens SET used = 1 WHERE token_hash = ? AND used = 0`,
			oldHash,
		)
		if updErr != nil {
			return fmt.Errorf("mark oauth refresh token used: %w", updErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check oauth refresh token update: %w", affErr)
		}

		if affected != 1 {
			outRec = refreshTokenRecord{
				FamilyID:       familyID,
				ClientID:       rec.ClientID,
				Subject:        rec.Subject,
				UpstreamIssuer: rec.UpstreamIssuer,
			}
			status = refreshRotateReusedOrRevoked
			return nil
		}

		if pruneErr := pruneExpiredRefreshState(txCtx, conn, nowUTC); pruneErr != nil {
			return pruneErr
		}

		if _, famUpdErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_oauth_refresh_families SET updated_at = ? WHERE family_id = ?`,
			nowNano,
			familyID,
		); famUpdErr != nil {
			return fmt.Errorf("update oauth refresh family timestamp: %w", famUpdErr)
		}

		nextRec := refreshTokenRecord{
			FamilyID:       familyID,
			ClientID:       rec.ClientID,
			Subject:        rec.Subject,
			UpstreamIssuer: rec.UpstreamIssuer,
			Scopes:         append([]string(nil), rec.Scopes...),
			ExpiresAt:      newExpUTC,
		}

		nextRaw, marshalErr := json.Marshal(nextRec)
		if marshalErr != nil {
			return fmt.Errorf("marshal rotated oauth refresh token: %w", marshalErr)
		}

		nextCT, encErr := encryptWithAAD(s.oauthRefreshKey, oauthRefreshTokenAAD(newHash, familyID), nextRaw)
		if encErr != nil {
			return encErr
		}

		if _, insErr := conn.ExecContext(
			txCtx,
			`INSERT INTO mcp_oauth_refresh_tokens (token_hash, family_id, ciphertext, expires_at, used) VALUES (?, ?, ?, ?, 0)`,
			newHash,
			familyID,
			nextCT,
			newExpNano,
		); insErr != nil {
			return fmt.Errorf("insert rotated oauth refresh token: %w", insErr)
		}

		outRec = nextRec
		status = refreshRotateOK

		return nil
	})
	if err != nil {
		return refreshTokenRecord{}, refreshRotateNotFound, err
	}

	return outRec, status, nil
}

func (s *SQLiteTokenStore) liveOAuthFamily(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	now time.Time,
) (bool, error) {
	return s.liveOAuthFamilyNow(ctx, tenant, familyID, clientID, scopes, func() time.Time { return now })
}

func (s *SQLiteTokenStore) liveOAuthFamilyNow(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	nowFn func() time.Time,
) (bool, error) {
	_, live, err := s.liveOAuthFamilyExpiry(ctx, tenant, familyID, clientID, scopes, nowFn)
	return live, err
}

func (s *SQLiteTokenStore) liveOAuthFamilyExpiry(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	nowFn func() time.Time,
) (time.Time, bool, error) {
	if s == nil || s.db == nil {
		return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, errNilDatabase)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, ctxErr)
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return time.Time{}, false, nil
	}

	if clientID == "" || strings.TrimSpace(clientID) != clientID {
		return time.Time{}, false, nil
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return time.Time{}, false, nil
	}

	ownerDigest, err := oauthOwnerDigest(s.oauthOwnerIndexKey, normTenant)
	if err != nil {
		if errors.Is(err, ErrInvalidMasterKey) {
			return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, err)
		}

		return time.Time{}, false, nil
	}

	if nowFn == nil {
		nowFn = time.Now
	}

	preNowNano := nowFn().UTC().UnixNano()

	lookupTimeout := s.familyLookupTimeout
	if lookupTimeout <= 0 {
		lookupTimeout = brokerFamilyLookupTimeout
	}

	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	checkLookupBudget := func() error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%w: %w", errBrokerSessionUnavailable, ctxErr)
		}

		if lookupErr := lookupCtx.Err(); lookupErr != nil {
			return fmt.Errorf("%w: %w", errBrokerSessionUnavailable, lookupErr)
		}

		return nil
	}

	const query = `
	SELECT t.token_hash, t.ciphertext, t.expires_at
	FROM mcp_oauth_refresh_families AS f
	JOIN mcp_oauth_refresh_tokens AS t ON t.family_id = f.family_id
	WHERE f.family_id = ? AND f.revoked = 0 AND f.owner_digest = ?
		AND t.used = 0 AND t.expires_at >= ?;`

	var (
		tokenHash      string
		ct             []byte
		outerExpiresAt int64
	)

	queryErr := s.db.QueryRowContext(lookupCtx, query, familyID, ownerDigest, preNowNano).
		Scan(&tokenHash, &ct, &outerExpiresAt)
	if queryErr != nil {
		if errors.Is(queryErr, sql.ErrNoRows) {
			if budgetErr := checkLookupBudget(); budgetErr != nil {
				return time.Time{}, false, budgetErr
			}

			return time.Time{}, false, nil
		}

		return time.Time{}, false, fmt.Errorf("%w: query live oauth family: %w", errBrokerSessionUnavailable, queryErr)
	}

	if budgetErr := checkLookupBudget(); budgetErr != nil {
		return time.Time{}, false, budgetErr
	}

	plain, decErr := decryptWithAAD(s.oauthRefreshKey, oauthRefreshTokenAAD(tokenHash, familyID), ct)
	if decErr != nil {
		return time.Time{}, false, fmt.Errorf("%w: decrypt live oauth family: %w", errBrokerSessionUnavailable, decErr)
	}

	var rec refreshTokenRecord
	if unmarshalErr := json.Unmarshal(plain, &rec); unmarshalErr != nil {
		return time.Time{}, false, fmt.Errorf("%w: decode live oauth family: %w", errBrokerSessionUnavailable, unmarshalErr)
	}

	recTenant := TenantKey{Issuer: rec.UpstreamIssuer, Subject: rec.Subject}.normalized()
	if rec.FamilyID != familyID ||
		rec.Used ||
		rec.ExpiresAt.IsZero() ||
		rec.ExpiresAt.UTC().UnixNano() != outerExpiresAt ||
		rec.ClientID == "" ||
		strings.TrimSpace(rec.ClientID) != rec.ClientID ||
		recTenant.Validate() != nil ||
		recTenant != normTenant {
		return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, errInconsistentRefreshRecord)
	}

	if rec.ClientID != clientID || !equalScopeSets(rec.Scopes, scopes) {
		if budgetErr := checkLookupBudget(); budgetErr != nil {
			return time.Time{}, false, budgetErr
		}

		return time.Time{}, false, nil
	}

	postNow := nowFn().UTC()

	if budgetErr := checkLookupBudget(); budgetErr != nil {
		return time.Time{}, false, budgetErr
	}

	if outerExpiresAt < postNow.UnixNano() || postNow.After(rec.ExpiresAt.UTC()) {
		return time.Time{}, false, nil
	}

	return rec.ExpiresAt.UTC(), true, nil
}

func pruneExpiredRefreshState(ctx context.Context, conn *sql.Conn, now time.Time) error {
	nowNano := now.UTC().UnixNano()
	if _, err := conn.ExecContext(
		ctx,
		`DELETE FROM mcp_oauth_refresh_tokens WHERE expires_at < ?`,
		nowNano,
	); err != nil {
		return fmt.Errorf("prune expired oauth refresh tokens: %w", err)
	}

	staleCutoff := now.UTC().Add(-defaultRefreshTokenTTL).UnixNano()
	if _, err := conn.ExecContext(
		ctx,
		`DELETE FROM mcp_oauth_refresh_families
		WHERE updated_at < ?
			AND NOT EXISTS (
				SELECT 1 FROM mcp_oauth_refresh_tokens t
				WHERE t.family_id = mcp_oauth_refresh_families.family_id
			)`,
		staleCutoff,
	); err != nil {
		return fmt.Errorf("prune expired oauth refresh families: %w", err)
	}

	return nil
}

type memoryOAuthClientEntry struct {
	client     registeredClient
	createdAt  time.Time
	lastUsedAt time.Time
}

type memoryRefreshFamily struct {
	owner            TenantKey
	revoked          bool
	updatedAt        time.Time
	currentTokenHash string
}

type memoryOAuthStateStore struct {
	mu            sync.Mutex
	maxClients    int
	clients       map[string]*memoryOAuthClientEntry
	usedNonces    map[string]time.Time
	authCodes     map[string]*authCodeRecord
	refreshTokens map[string]*refreshTokenRecord
	families      map[string]*memoryRefreshFamily
	leaseFamilies map[string]int64
}

func newMemoryOAuthStateStore() *memoryOAuthStateStore {
	return &memoryOAuthStateStore{
		maxClients:    maxPersistedOAuthClients,
		clients:       make(map[string]*memoryOAuthClientEntry),
		usedNonces:    make(map[string]time.Time),
		authCodes:     make(map[string]*authCodeRecord),
		refreshTokens: make(map[string]*refreshTokenRecord),
		families:      make(map[string]*memoryRefreshFamily),
		leaseFamilies: make(map[string]int64),
	}
}

func (m *memoryOAuthStateStore) clientLimit() int {
	if m.maxClients > 0 {
		return m.maxClients
	}

	return maxPersistedOAuthClients
}

func cloneRegisteredClient(c registeredClient) registeredClient {
	c.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	c.Scopes = append([]string(nil), c.Scopes...)

	return c
}

func (m *memoryOAuthStateStore) saveOAuthClient(ctx context.Context, client registeredClient, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("save memory oauth client: %w", err)
	}

	nowUTC := now.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.clients[client.ClientID]; ok {
		existing.client = cloneRegisteredClient(client)
		existing.lastUsedAt = nowUTC
	} else {
		m.clients[client.ClientID] = &memoryOAuthClientEntry{
			client:     cloneRegisteredClient(client),
			createdAt:  nowUTC,
			lastUsedAt: nowUTC,
		}
	}

	limit := m.clientLimit()
	for len(m.clients) > limit {
		var (
			victimID    string
			victimEntry *memoryOAuthClientEntry
		)

		for id, entry := range m.clients {
			if victimEntry == nil ||
				entry.lastUsedAt.Before(victimEntry.lastUsedAt) ||
				(entry.lastUsedAt.Equal(victimEntry.lastUsedAt) && entry.createdAt.Before(victimEntry.createdAt)) ||
				(entry.lastUsedAt.Equal(victimEntry.lastUsedAt) && entry.createdAt.Equal(victimEntry.createdAt) && id < victimID) {
				victimID = id
				victimEntry = entry
			}
		}

		delete(m.clients, victimID)
	}

	return nil
}

func (m *memoryOAuthStateStore) getOAuthClient(
	ctx context.Context,
	clientID string,
	now time.Time,
) (registeredClient, bool, error) {
	if err := ctx.Err(); err != nil {
		return registeredClient{}, false, fmt.Errorf("get memory oauth client: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.clients[clientID]
	if !ok {
		return registeredClient{}, false, nil
	}

	entry.lastUsedAt = now.UTC()

	return cloneRegisteredClient(entry.client), true, nil
}

func (m *memoryOAuthStateStore) consumeOAuthNonce(
	ctx context.Context,
	nonce string,
	expiresAt time.Time,
	now time.Time,
) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("consume memory oauth nonce: %w", err)
	}

	nowUTC := now.UTC()
	nonceHash := sha256Hex(nonce)

	m.mu.Lock()
	defer m.mu.Unlock()

	for n, exp := range m.usedNonces {
		if nowUTC.After(exp) {
			delete(m.usedNonces, n)
		}
	}

	if _, used := m.usedNonces[nonceHash]; used {
		return false, nil
	}

	m.usedNonces[nonceHash] = expiresAt.UTC()

	return true, nil
}

func (m *memoryOAuthStateStore) saveOAuthAuthCode(
	ctx context.Context,
	code string,
	rec authCodeRecord,
	now time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("save memory oauth auth code: %w", err)
	}

	nowUTC := now.UTC()
	codeHash := sha256Hex(code)

	m.mu.Lock()
	defer m.mu.Unlock()

	for k, existing := range m.authCodes {
		if nowUTC.After(existing.ExpiresAt) {
			delete(m.authCodes, k)
		}
	}

	recCopy := rec
	recCopy.Scopes = append([]string(nil), rec.Scopes...)
	recCopy.Used = false
	m.authCodes[codeHash] = &recCopy

	return nil
}

func (m *memoryOAuthStateStore) consumeOAuthAuthCode(
	ctx context.Context,
	code string,
	now time.Time,
) (authCodeRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return authCodeRecord{}, false, fmt.Errorf("consume memory oauth auth code: %w", err)
	}

	nowUTC := now.UTC()
	codeHash := sha256Hex(code)

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.authCodes[codeHash]
	if !ok || rec.Used {
		return authCodeRecord{}, false, nil
	}

	out := *rec
	out.Scopes = append([]string(nil), rec.Scopes...)
	rec.Used = true

	if nowUTC.After(rec.ExpiresAt) {
		return authCodeRecord{}, false, nil
	}

	return out, true, nil
}

func (m *memoryOAuthStateStore) createOAuthRefreshToken(
	ctx context.Context,
	familyID string,
	token string,
	rec refreshTokenRecord,
	now time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("create memory oauth refresh token: %w", err)
	}

	tenant := TenantKey{Issuer: rec.UpstreamIssuer, Subject: rec.Subject}.normalized()
	if err := tenant.Validate(); err != nil {
		return err
	}

	nowUTC := now.UTC()
	tokenHash := sha256Hex(token)

	m.mu.Lock()
	defer m.mu.Unlock()

	m.pruneRefreshLocked(nowUTC)

	if _, exists := m.families[familyID]; exists {
		return errDuplicateRefreshFamily
	}

	if _, exists := m.refreshTokens[tokenHash]; exists {
		return errDuplicateRefreshFamily
	}

	m.families[familyID] = &memoryRefreshFamily{
		owner:            tenant,
		updatedAt:        nowUTC,
		currentTokenHash: tokenHash,
	}
	recCopy := rec
	recCopy.Token = ""
	recCopy.FamilyID = familyID
	recCopy.UpstreamIssuer = tenant.Issuer
	recCopy.Subject = tenant.Subject

	recCopy.Scopes = append([]string(nil), rec.Scopes...)
	recCopy.Used = false
	m.refreshTokens[tokenHash] = &recCopy

	return nil
}

func (m *memoryOAuthStateStore) RevokeTenantSessions(ctx context.Context, tenant TenantKey) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("revoke memory oauth sessions: %w", err)
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	matchedFamilies := make(map[string]struct{})

	for famID, fam := range m.families {
		if fam.owner == normTenant {
			matchedFamilies[famID] = struct{}{}
		}
	}

	for _, tok := range m.refreshTokens {
		tokTenant := TenantKey{Issuer: tok.UpstreamIssuer, Subject: tok.Subject}.normalized()
		if tokTenant == normTenant {
			matchedFamilies[tok.FamilyID] = struct{}{}
		}
	}

	for tokenHash, tok := range m.refreshTokens {
		if _, matched := matchedFamilies[tok.FamilyID]; matched {
			delete(m.refreshTokens, tokenHash)
		}
	}

	for famID := range matchedFamilies {
		delete(m.families, famID)
		delete(m.leaseFamilies, famID)
	}

	return nil
}

func (m *memoryOAuthStateStore) rotateOAuthRefreshToken(
	ctx context.Context,
	oldToken string,
	clientID string,
	newToken string,
	newExpiresAt time.Time,
	now time.Time,
) (refreshTokenRecord, refreshRotateStatus, error) {
	if err := ctx.Err(); err != nil {
		return refreshTokenRecord{}, refreshRotateNotFound, fmt.Errorf("rotate memory oauth refresh token: %w", err)
	}

	nowUTC := now.UTC()
	oldHash := sha256Hex(oldToken)
	newHash := sha256Hex(newToken)

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.refreshTokens[oldHash]
	if !ok {
		return refreshTokenRecord{}, refreshRotateNotFound, nil
	}

	fam := m.families[rec.FamilyID]
	if rec.Used || fam == nil || fam.revoked {
		if fam != nil {
			fam.revoked = true
			fam.currentTokenHash = ""
			fam.updatedAt = nowUTC
		}

		for _, tok := range m.refreshTokens {
			if tok.FamilyID == rec.FamilyID {
				tok.Used = true
			}
		}

		return refreshTokenRecord{
			FamilyID:       rec.FamilyID,
			ClientID:       rec.ClientID,
			Subject:        rec.Subject,
			UpstreamIssuer: rec.UpstreamIssuer,
		}, refreshRotateReusedOrRevoked, nil
	}

	if rec.ClientID != clientID || nowUTC.After(rec.ExpiresAt) {
		return refreshTokenRecord{}, refreshRotateExpiredOrMismatch, nil
	}

	rec.Used = true
	fam.currentTokenHash = ""
	fam.updatedAt = nowUTC

	m.pruneRefreshLocked(nowUTC)

	nextRec := refreshTokenRecord{
		FamilyID:       rec.FamilyID,
		ClientID:       rec.ClientID,
		Subject:        rec.Subject,
		UpstreamIssuer: rec.UpstreamIssuer,
		Scopes:         append([]string(nil), rec.Scopes...),
		ExpiresAt:      newExpiresAt.UTC(),
	}

	nextCopy := nextRec
	nextCopy.Scopes = append([]string(nil), nextRec.Scopes...)
	m.refreshTokens[newHash] = &nextCopy
	fam.currentTokenHash = newHash

	return nextRec, refreshRotateOK, nil
}

func (m *memoryOAuthStateStore) liveOAuthFamily(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	now time.Time,
) (bool, error) {
	return m.liveOAuthFamilyNow(ctx, tenant, familyID, clientID, scopes, func() time.Time { return now })
}

func (m *memoryOAuthStateStore) liveOAuthFamilyNow(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	nowFn func() time.Time,
) (bool, error) {
	_, live, err := m.liveOAuthFamilyExpiry(ctx, tenant, familyID, clientID, scopes, nowFn)
	return live, err
}

func (m *memoryOAuthStateStore) liveOAuthFamilyExpiry(
	ctx context.Context,
	tenant TenantKey,
	familyID string,
	clientID string,
	scopes []string,
	nowFn func() time.Time,
) (time.Time, bool, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, ctxErr)
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return time.Time{}, false, nil
	}

	if clientID == "" || strings.TrimSpace(clientID) != clientID {
		return time.Time{}, false, nil
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return time.Time{}, false, nil
	}

	if nowFn == nil {
		nowFn = time.Now
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	fam, ok := m.families[familyID]
	if !ok || fam == nil || fam.revoked || fam.owner != normTenant || fam.currentTokenHash == "" {
		return time.Time{}, false, nil
	}

	rec, ok := m.refreshTokens[fam.currentTokenHash]
	if !ok || rec == nil || rec.Used {
		return time.Time{}, false, nil
	}

	recTenant := TenantKey{Issuer: rec.UpstreamIssuer, Subject: rec.Subject}.normalized()
	if rec.FamilyID != familyID ||
		rec.ExpiresAt.IsZero() ||
		rec.ClientID == "" ||
		strings.TrimSpace(rec.ClientID) != rec.ClientID ||
		recTenant.Validate() != nil ||
		recTenant != normTenant {
		return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, errInconsistentRefreshRecord)
	}

	if rec.ClientID != clientID || !equalScopeSets(rec.Scopes, scopes) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, ctxErr)
		}

		return time.Time{}, false, nil
	}

	nowUTC := nowFn().UTC()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return time.Time{}, false, fmt.Errorf("%w: %w", errBrokerSessionUnavailable, ctxErr)
	}

	if nowUTC.After(rec.ExpiresAt.UTC()) {
		return time.Time{}, false, nil
	}

	return rec.ExpiresAt.UTC(), true, nil
}

func (m *memoryOAuthStateStore) pruneRefreshLocked(nowUTC time.Time) {
	activeFamilies := make(map[string]struct{})

	for k, tok := range m.refreshTokens {
		if nowUTC.After(tok.ExpiresAt) {
			if fam := m.families[tok.FamilyID]; fam != nil && fam.currentTokenHash == k {
				fam.currentTokenHash = ""
			}

			delete(m.refreshTokens, k)

			continue
		}

		activeFamilies[tok.FamilyID] = struct{}{}
	}

	staleCutoff := nowUTC.Add(-defaultRefreshTokenTTL)
	for famID, fam := range m.families {
		if _, hasTokens := activeFamilies[famID]; !hasTokens && fam.updatedAt.Before(staleCutoff) {
			delete(m.families, famID)
			delete(m.leaseFamilies, famID)
		}
	}
}
