package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	leaseTableFamilies   = "mcp_lease_families"
	leaseTableEvents     = "mcp_lease_events"
	leaseEventTimeIndex  = "idx_lease_event_time"
	leaseColOwnerTag     = "owner_tag"
	leaseAuditTagLen     = 32
	leaseMaxReasonLen    = 64
	leaseAuditRetention  = 30 * 24 * time.Hour
	leaseReasonBootAbort = "server_restart"

	leaseTagDomain       = "workit-mcp:lease-audit-lease-tag:v1"
	leaseOwnerTagDomain  = "workit-mcp:lease-audit-owner-tag:v1"
	leaseFamilyTagDomain = "workit-mcp:lease-audit-family-tag:v1"
	leaseClientTagDomain = "workit-mcp:lease-audit-client-tag:v1"

	leaseTagLabel       = "workit/lease-audit-lease-tag/v1"
	leaseOwnerTagLabel  = "workit/lease-audit-owner-tag/v1"
	leaseFamilyTagLabel = "workit/lease-audit-family-tag/v1"
	leaseClientTagLabel = "workit/lease-audit-client-tag/v1"
)

// LeaseEventKind classifies lifecycle and dispatch audit records in mcp_lease_events.
type LeaseEventKind string

const (
	// LeaseEventIssued records successful delegated lease activation.
	LeaseEventIssued LeaseEventKind = "issued"
	// LeaseEventDispatch records an authorized delegated lease tool dispatch.
	LeaseEventDispatch LeaseEventKind = "dispatch"
	// LeaseEventRevoked records explicit or cascading delegated lease revocation.
	LeaseEventRevoked LeaseEventKind = "revoked"
	// LeaseEventExpired records delegated lease expiry at cutoff.
	LeaseEventExpired LeaseEventKind = "expired"
	// LeaseEventExhausted records delegated lease call-cap exhaustion.
	LeaseEventExhausted LeaseEventKind = "exhausted"
	// LeaseEventInterrupted records an active lease terminated by server restart/boot.
	LeaseEventInterrupted LeaseEventKind = "interrupted"
	// LeaseEventDenied records a policy-denied call on an active lease.
	LeaseEventDenied LeaseEventKind = "denied"
	// LeaseEventInvalidToken records upstream 401 invalidation of a lease access token.
	LeaseEventInvalidToken LeaseEventKind = "invalid_token"
)

var (
	errMissingLeaseStore   = errors.New("mcp: lease store is required")
	errInvalidLeaseSchema  = errors.New("mcp: invalid or tampered delegated lease schema")
	errInvalidLeaseEvent   = errors.New("mcp: invalid delegated lease audit event")
	errLeaseFamilyNotFound = errors.New("mcp: oauth refresh family not found for lease binding")
)

const canonicalLeaseFamiliesTableSQL = `
CREATE TABLE mcp_lease_families (
  family_id TEXT PRIMARY KEY NOT NULL REFERENCES mcp_oauth_refresh_families(family_id)
    ON DELETE CASCADE, bound_at INTEGER NOT NULL
)`

const canonicalLeaseEventsTableSQL = `
CREATE TABLE mcp_lease_events (
  event_id INTEGER PRIMARY KEY, at_s INTEGER NOT NULL, lease_tag BLOB NOT NULL,
  owner_tag BLOB NOT NULL, family_tag BLOB NOT NULL, client_tag BLOB NOT NULL,
  provider TEXT NOT NULL, ops TEXT NOT NULL, expires_at INTEGER NOT NULL,
  calls INTEGER NOT NULL, event TEXT NOT NULL, reason TEXT NOT NULL
)`

const canonicalLeaseEventTimeIndexSQL = `CREATE INDEX idx_lease_event_time ON mcp_lease_events(at_s)`

const leaseSchemaDDL = `
CREATE TABLE IF NOT EXISTS mcp_lease_families (
  family_id TEXT PRIMARY KEY NOT NULL REFERENCES mcp_oauth_refresh_families(family_id)
    ON DELETE CASCADE, bound_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_lease_events (
  event_id INTEGER PRIMARY KEY, at_s INTEGER NOT NULL, lease_tag BLOB NOT NULL,
  owner_tag BLOB NOT NULL, family_tag BLOB NOT NULL, client_tag BLOB NOT NULL,
  provider TEXT NOT NULL, ops TEXT NOT NULL, expires_at INTEGER NOT NULL,
  calls INTEGER NOT NULL, event TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lease_event_time ON mcp_lease_events(at_s);`

var expectedLeaseFamilyColumns = map[string]grantColumnSpec{
	"family_id": {colType: sqliteColTypeTEXT, notNull: 1, pk: 1},
	"bound_at":  {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
}

var expectedLeaseEventColumns = map[string]grantColumnSpec{
	"event_id":        {colType: sqliteColTypeINTEGER, notNull: 0, pk: 1},
	"at_s":            {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"lease_tag":       {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	leaseColOwnerTag:  {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"family_tag":      {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"client_tag":      {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	grantColProvider:  {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
	"ops":             {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
	grantColExpiresAt: {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"calls":           {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"event":           {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
	"reason":          {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
}

// LeaseEventInput carries raw identifiers that are pseudonymized via independent
// HMAC-SHA256 subkeys before persisting into mcp_lease_events.
// Never pass account emails, resource arguments, payloads, headers, tokens, or keys.
type LeaseEventInput struct {
	At        time.Time
	LeaseID   string
	Tenant    TenantKey
	FamilyID  string
	ClientID  string
	Provider  Provider
	Ops       []string
	ExpiresAt int64
	Calls     int64
	Event     LeaseEventKind
	Reason    string
}

// LeaseEventRecord represents a persisted pseudonymous audit row in mcp_lease_events.
type LeaseEventRecord struct {
	EventID   int64
	AtS       int64
	LeaseTag  []byte
	OwnerTag  []byte
	FamilyTag []byte
	ClientTag []byte
	Provider  Provider
	Ops       string
	ExpiresAt int64
	Calls     int64
	Event     LeaseEventKind
	Reason    string
}

// LeaseStore persists lease-bound family markers and pseudonymous lease audit events.
type LeaseStore interface {
	BindLeaseFamily(ctx context.Context, familyID string, boundAt time.Time) error
	IsLeaseFamilyBound(ctx context.Context, familyID string) (bool, error)
	BindLeaseFamilyAndRecordEvent(ctx context.Context, familyID string, boundAt time.Time, ev LeaseEventInput) error
	RecordLeaseEvent(ctx context.Context, ev LeaseEventInput) error
	ListLeaseEvents(ctx context.Context, limit int) ([]LeaseEventRecord, error)
	MarkActiveLeasesInterruptedOnBoot(ctx context.Context, now time.Time) (int64, error)
	PurgeExpiredLeaseEvents(ctx context.Context, cutoffUnix int64) (int64, error)
}

// Validate checks that k is a recognized delegated lease audit event kind.
func (k LeaseEventKind) Validate() error {
	switch k {
	case LeaseEventIssued,
		LeaseEventDispatch,
		LeaseEventRevoked,
		LeaseEventExpired,
		LeaseEventExhausted,
		LeaseEventInterrupted,
		LeaseEventDenied,
		LeaseEventInvalidToken:
		return nil
	default:
		return fmt.Errorf("%w: unknown event kind %q", errInvalidLeaseEvent, string(k))
	}
}

func (k LeaseEventKind) isTerminal() bool {
	switch k {
	case LeaseEventRevoked,
		LeaseEventExpired,
		LeaseEventExhausted,
		LeaseEventInterrupted,
		LeaseEventInvalidToken:
		return true
	case LeaseEventIssued, LeaseEventDispatch, LeaseEventDenied:
		return false
	default:
		return false
	}
}

type leaseAuditTagKeys struct {
	leaseTagKey  []byte
	ownerTagKey  []byte
	familyTagKey []byte
	clientTagKey []byte
}

func deriveLeaseAuditTagKeys(masterKey []byte) (leaseAuditTagKeys, error) {
	leaseKey, err := deriveSubkey(masterKey, subkeyDomainLeaseTag)
	if err != nil {
		return leaseAuditTagKeys{}, err
	}

	ownerKey, err := deriveSubkey(masterKey, subkeyDomainLeaseOwnerTag)
	if err != nil {
		return leaseAuditTagKeys{}, err
	}

	familyKey, err := deriveSubkey(masterKey, subkeyDomainLeaseFamilyTag)
	if err != nil {
		return leaseAuditTagKeys{}, err
	}

	clientKey, err := deriveSubkey(masterKey, subkeyDomainLeaseClientTag)
	if err != nil {
		return leaseAuditTagKeys{}, err
	}

	return leaseAuditTagKeys{
		leaseTagKey:  leaseKey,
		ownerTagKey:  ownerKey,
		familyTagKey: familyKey,
		clientTagKey: clientKey,
	}, nil
}

func computeFramedTag(key []byte, label string, fields ...string) ([]byte, error) {
	if len(key) != masterKeyLen {
		return nil, ErrInvalidMasterKey
	}

	mac := hmac.New(sha256.New, key)
	if err := writeFramedHMACField(mac, label); err != nil {
		return nil, err
	}

	for _, field := range fields {
		if err := writeFramedHMACField(mac, field); err != nil {
			return nil, err
		}
	}

	return mac.Sum(nil), nil
}

func computeLeaseEventTags(keys leaseAuditTagKeys, ev LeaseEventInput) (leaseTag, ownerTag, familyTag, clientTag []byte, err error) {
	leaseTag, err = computeFramedTag(keys.leaseTagKey, leaseTagLabel, ev.LeaseID)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	normTenant := ev.Tenant.normalized()

	ownerTag, err = computeFramedTag(keys.ownerTagKey, leaseOwnerTagLabel, normTenant.Issuer, normTenant.Subject)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	familyTag, err = computeFramedTag(keys.familyTagKey, leaseFamilyTagLabel, ev.FamilyID)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	clientTag, err = computeFramedTag(keys.clientTagKey, leaseClientTagLabel, ev.ClientID)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return leaseTag, ownerTag, familyTag, clientTag, nil
}

type preparedLeaseEvent struct {
	atS       int64
	leaseTag  []byte
	ownerTag  []byte
	familyTag []byte
	clientTag []byte
	provider  Provider
	ops       string
	expiresAt int64
	calls     int64
	event     LeaseEventKind
	reason    string
}

func prepareLeaseEvent(keys leaseAuditTagKeys, ev LeaseEventInput) (preparedLeaseEvent, error) {
	if ev.LeaseID == "" || strings.TrimSpace(ev.LeaseID) != ev.LeaseID {
		return preparedLeaseEvent{}, fmt.Errorf("%w: lease_id is required", errInvalidLeaseEvent)
	}

	normTenant := ev.Tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return preparedLeaseEvent{}, fmt.Errorf("%w: %w", errInvalidLeaseEvent, err)
	}

	if !isCanonicalBrokerSessionID(ev.FamilyID) {
		return preparedLeaseEvent{}, fmt.Errorf("%w: canonical broker family_id is required", errInvalidLeaseEvent)
	}

	if ev.ClientID == "" || strings.TrimSpace(ev.ClientID) != ev.ClientID {
		return preparedLeaseEvent{}, fmt.Errorf("%w: client_id is required", errInvalidLeaseEvent)
	}

	if err := ev.Provider.Validate(); err != nil {
		return preparedLeaseEvent{}, fmt.Errorf("%w: %w", errInvalidLeaseEvent, err)
	}

	canonicalOps, err := canonicalizeLeaseAuditOps(ev.Ops)
	if err != nil {
		return preparedLeaseEvent{}, err
	}

	if ev.ExpiresAt <= 0 {
		return preparedLeaseEvent{}, fmt.Errorf("%w: expires_at must be positive", errInvalidLeaseEvent)
	}

	if ev.Calls < 0 {
		return preparedLeaseEvent{}, fmt.Errorf("%w: calls must be non-negative", errInvalidLeaseEvent)
	}

	if evErr := ev.Event.Validate(); evErr != nil {
		return preparedLeaseEvent{}, evErr
	}

	reason, err := validateLeaseAuditReason(ev.Reason)
	if err != nil {
		return preparedLeaseEvent{}, err
	}

	atUTC := ev.At.UTC()
	if atUTC.IsZero() {
		atUTC = time.Now().UTC()
	}

	atS := atUTC.Unix()
	if atS <= 0 {
		return preparedLeaseEvent{}, fmt.Errorf("%w: at_s must be positive", errInvalidLeaseEvent)
	}

	ev.Tenant = normTenant

	leaseTag, ownerTag, familyTag, clientTag, err := computeLeaseEventTags(keys, ev)
	if err != nil {
		return preparedLeaseEvent{}, err
	}

	return preparedLeaseEvent{
		atS:       atS,
		leaseTag:  leaseTag,
		ownerTag:  ownerTag,
		familyTag: familyTag,
		clientTag: clientTag,
		provider:  ev.Provider,
		ops:       canonicalOps,
		expiresAt: ev.ExpiresAt,
		calls:     ev.Calls,
		event:     ev.Event,
		reason:    reason,
	}, nil
}

func canonicalizeLeaseAuditOps(ops []string) (string, error) {
	if len(ops) == 0 {
		return "", fmt.Errorf("%w: ops must not be empty", errInvalidLeaseEvent)
	}

	seen := make(map[string]struct{}, len(ops))
	clean := make([]string, 0, len(ops))

	for _, raw := range ops {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed != raw || len(trimmed) > 128 {
			return "", fmt.Errorf("%w: invalid op identifier", errInvalidLeaseEvent)
		}

		for i := range len(trimmed) {
			ch := trimmed[i]

			valid := (ch >= 'a' && ch <= 'z') ||
				(ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') ||
				ch == '.' || ch == '_' || ch == '-'
			if !valid {
				return "", fmt.Errorf("%w: disallowed character in op identifier", errInvalidLeaseEvent)
			}
		}

		if _, dup := seen[trimmed]; dup {
			continue
		}

		seen[trimmed] = struct{}{}
		clean = append(clean, trimmed)
	}

	sort.Strings(clean)

	return strings.Join(clean, ","), nil
}

func validateLeaseAuditReason(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "ok", nil
	}

	if trimmed != raw || len(trimmed) > leaseMaxReasonLen {
		return "", fmt.Errorf("%w: invalid audit reason", errInvalidLeaseEvent)
	}

	for i := range len(trimmed) {
		ch := trimmed[i]

		valid := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '_' || ch == '-' || ch == '.'
		if !valid {
			return "", fmt.Errorf("%w: audit reason must be a fixed identifier", errInvalidLeaseEvent)
		}
	}

	return trimmed, nil
}

func ensureLeaseSchema(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection for lease migration: %w", err)
	}

	defer func() { _ = conn.Close() }()

	if fkErr := ensureSQLiteForeignKeys(ctx, conn); fkErr != nil {
		return fkErr
	}

	if _, beginErr := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); beginErr != nil {
		return fmt.Errorf("begin immediate lease migration tx: %w", beginErr)
	}

	committed := false

	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()

	tableNames := []string{leaseTableFamilies, leaseTableEvents}

	preCounts, err := countSQLiteTablesIfPresent(ctx, conn, tableNames)
	if err != nil {
		return err
	}

	if _, ddlErr := conn.ExecContext(ctx, leaseSchemaDDL); ddlErr != nil {
		return fmt.Errorf("create delegated lease schema: %w", ddlErr)
	}

	if verifyErr := verifyLeaseSchema(ctx, conn); verifyErr != nil {
		return verifyErr
	}

	if fkCheckErr := verifySQLiteForeignKeyCheck(ctx, conn); fkCheckErr != nil {
		return fkCheckErr
	}

	postCounts, err := countSQLiteTablesIfPresent(ctx, conn, tableNames)
	if err != nil {
		return err
	}

	for _, name := range tableNames {
		if postCounts[name] != preCounts[name] {
			return fmt.Errorf(
				"%w: table %s row count changed during migration (%d -> %d)",
				errInvalidLeaseSchema,
				name,
				preCounts[name],
				postCounts[name],
			)
		}
	}

	if _, commitErr := conn.ExecContext(ctx, `COMMIT`); commitErr != nil {
		return fmt.Errorf("commit lease migration tx: %w", commitErr)
	}

	committed = true

	return nil
}

func verifyLeaseSchema(ctx context.Context, conn *sql.Conn) error {
	if err := verifyCanonicalLeaseTable(ctx, conn, leaseTableFamilies, canonicalLeaseFamiliesTableSQL, expectedLeaseFamilyColumns); err != nil {
		return err
	}

	if err := verifyCanonicalLeaseTable(ctx, conn, leaseTableEvents, canonicalLeaseEventsTableSQL, expectedLeaseEventColumns); err != nil {
		return err
	}

	return verifyLeaseEventTimeIndex(ctx, conn)
}

func verifyCanonicalLeaseTable(
	ctx context.Context,
	conn *sql.Conn,
	tableName string,
	canonicalDDL string,
	expectedCols map[string]grantColumnSpec,
) error {
	var tableSQL sql.NullString

	err := conn.QueryRowContext(
		ctx,
		`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`,
		tableName,
	).Scan(&tableSQL)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: missing %s table", errInvalidLeaseSchema, tableName)
		}

		return fmt.Errorf("inspect %s ddl: %w", tableName, err)
	}

	if !tableSQL.Valid || normalizeSQLiteDDL(tableSQL.String) != normalizeSQLiteDDL(canonicalDDL) {
		return fmt.Errorf("%w: %s table DDL does not match canonical contract", errInvalidLeaseSchema, tableName)
	}

	rows, err := conn.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info('%s')", tableName))
	if err != nil {
		return fmt.Errorf("inspect %s columns: %w", tableName, err)
	}

	defer func() { _ = rows.Close() }()

	seen := make(map[string]struct{}, len(expectedCols))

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
			return fmt.Errorf("scan %s column: %w", tableName, scanErr)
		}

		want, ok := expectedCols[name]
		if !ok {
			return fmt.Errorf("%w: unexpected column %s.%s", errInvalidLeaseSchema, tableName, name)
		}

		if !strings.EqualFold(colType, want.colType) || notNull != want.notNull || pk != want.pk {
			return fmt.Errorf("%w: column %s.%s definition mismatch", errInvalidLeaseSchema, tableName, name)
		}

		seen[name] = struct{}{}
	}

	if iterErr := rows.Err(); iterErr != nil {
		return fmt.Errorf("iterate %s columns: %w", tableName, iterErr)
	}

	if len(seen) != len(expectedCols) {
		return fmt.Errorf("%w: table %s has %d columns, want %d", errInvalidLeaseSchema, tableName, len(seen), len(expectedCols))
	}

	return nil
}

func verifyLeaseEventTimeIndex(ctx context.Context, conn *sql.Conn) error {
	var (
		tableName string
		rawSQL    sql.NullString
	)

	err := conn.QueryRowContext(
		ctx,
		`SELECT tbl_name, sql FROM sqlite_master WHERE type = 'index' AND name = ?`,
		leaseEventTimeIndex,
	).Scan(&tableName, &rawSQL)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: missing %s index", errInvalidLeaseSchema, leaseEventTimeIndex)
		}

		return fmt.Errorf("inspect %s index: %w", leaseEventTimeIndex, err)
	}

	if tableName != leaseTableEvents || !rawSQL.Valid || normalizeSQLiteDDL(rawSQL.String) != normalizeSQLiteDDL(canonicalLeaseEventTimeIndexSQL) {
		return fmt.Errorf("%w: %s index DDL mismatch", errInvalidLeaseSchema, leaseEventTimeIndex)
	}

	infoRows, err := conn.QueryContext(ctx, fmt.Sprintf("PRAGMA index_xinfo('%s')", leaseEventTimeIndex))
	if err != nil {
		return fmt.Errorf("inspect %s xinfo: %w", leaseEventTimeIndex, err)
	}

	defer func() { _ = infoRows.Close() }()

	type idxCol struct {
		cid  int
		name sql.NullString
		desc int
		coll string
	}

	var keyCols []idxCol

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
			return fmt.Errorf("scan %s xinfo: %w", leaseEventTimeIndex, scanErr)
		}

		if key != 0 {
			keyCols = append(keyCols, idxCol{cid: cid, name: name, desc: desc, coll: coll})
		}
	}

	if iterErr := infoRows.Err(); iterErr != nil {
		return fmt.Errorf("iterate %s xinfo: %w", leaseEventTimeIndex, iterErr)
	}

	if len(keyCols) != 1 ||
		keyCols[0].cid < 0 ||
		!keyCols[0].name.Valid ||
		keyCols[0].name.String != "at_s" ||
		keyCols[0].desc != 0 ||
		!strings.EqualFold(keyCols[0].coll, "BINARY") {
		return fmt.Errorf("%w: %s key column mismatch", errInvalidLeaseSchema, leaseEventTimeIndex)
	}

	return nil
}

// BindLeaseFamily durably marks an OAuth refresh family as lease-restricted in SQLite.
func (s *SQLiteTokenStore) BindLeaseFamily(ctx context.Context, familyID string, boundAt time.Time) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return fmt.Errorf("%w: invalid family_id", errInvalidLeaseEvent)
	}

	boundSec := boundAt.UTC().Unix()
	if boundSec <= 0 {
		boundSec = s.now().Unix()
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		return bindLeaseFamilySQLiteTx(txCtx, conn, familyID, boundSec)
	})
}

func bindLeaseFamilySQLiteTx(ctx context.Context, conn *sql.Conn, familyID string, boundSec int64) error {
	var exists int
	if err := conn.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM mcp_oauth_refresh_families WHERE family_id = ? AND revoked = 0`,
		familyID,
	).Scan(&exists); err != nil {
		return fmt.Errorf("verify oauth refresh family for lease bind: %w", err)
	}

	if exists == 0 {
		return errLeaseFamilyNotFound
	}

	if _, err := conn.ExecContext(
		ctx,
		`INSERT INTO mcp_lease_families (family_id, bound_at) VALUES (?, ?) ON CONFLICT(family_id) DO NOTHING`,
		familyID,
		boundSec,
	); err != nil {
		return fmt.Errorf("bind lease family: %w", err)
	}

	return nil
}

// IsLeaseFamilyBound reports whether familyID is marked as lease-restricted in SQLite.
func (s *SQLiteTokenStore) IsLeaseFamilyBound(ctx context.Context, familyID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, errNilDatabase
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return false, nil
	}

	var boundAt int64

	err := s.db.QueryRowContext(
		ctx,
		`SELECT bound_at FROM mcp_lease_families WHERE family_id = ?`,
		familyID,
	).Scan(&boundAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}

		return false, fmt.Errorf("query lease family binding: %w", err)
	}

	return boundAt > 0, nil
}

// BindLeaseFamilyAndRecordEvent atomically binds familyID and records a required lease event in one transaction.
func (s *SQLiteTokenStore) BindLeaseFamilyAndRecordEvent(
	ctx context.Context,
	familyID string,
	boundAt time.Time,
	ev LeaseEventInput,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if !isCanonicalBrokerSessionID(familyID) || ev.FamilyID != familyID {
		return fmt.Errorf("%w: family_id mismatch", errInvalidLeaseEvent)
	}

	prep, err := prepareLeaseEvent(s.leaseTags, ev)
	if err != nil {
		return err
	}

	boundSec := boundAt.UTC().Unix()
	if boundSec <= 0 {
		boundSec = prep.atS
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if bindErr := bindLeaseFamilySQLiteTx(txCtx, conn, familyID, boundSec); bindErr != nil {
			return bindErr
		}

		return insertLeaseEventSQLiteTx(txCtx, conn, prep)
	})
}

// RecordLeaseEvent inserts one pseudonymous audit event into mcp_lease_events.
func (s *SQLiteTokenStore) RecordLeaseEvent(ctx context.Context, ev LeaseEventInput) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	prep, err := prepareLeaseEvent(s.leaseTags, ev)
	if err != nil {
		return err
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		return insertLeaseEventSQLiteTx(txCtx, conn, prep)
	})
}

func insertLeaseEventSQLiteTx(ctx context.Context, conn *sql.Conn, prep preparedLeaseEvent) error {
	const insertSQL = `
	INSERT INTO mcp_lease_events (
		at_s, lease_tag, owner_tag, family_tag, client_tag,
		provider, ops, expires_at, calls, event, reason
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`

	if _, err := conn.ExecContext(
		ctx,
		insertSQL,
		prep.atS,
		prep.leaseTag,
		prep.ownerTag,
		prep.familyTag,
		prep.clientTag,
		string(prep.provider),
		prep.ops,
		prep.expiresAt,
		prep.calls,
		string(prep.event),
		prep.reason,
	); err != nil {
		return fmt.Errorf("insert lease audit event: %w", err)
	}

	return nil
}

// ListLeaseEvents returns persisted pseudonymous lease audit events in ascending event_id order.
func (s *SQLiteTokenStore) ListLeaseEvents(ctx context.Context, limit int) ([]LeaseEventRecord, error) {
	if s == nil || s.db == nil {
		return nil, errNilDatabase
	}

	query := `
	SELECT event_id, at_s, lease_tag, owner_tag, family_tag, client_tag,
		provider, ops, expires_at, calls, event, reason
	FROM mcp_lease_events
	ORDER BY event_id ASC`
	args := []any{}

	if limit > 0 {
		query += ` LIMIT ?`

		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list lease audit events: %w", err)
	}

	defer func() { _ = rows.Close() }()

	out := make([]LeaseEventRecord, 0)

	for rows.Next() {
		var (
			rec      LeaseEventRecord
			provider string
			event    string
		)

		if scanErr := rows.Scan(
			&rec.EventID,
			&rec.AtS,
			&rec.LeaseTag,
			&rec.OwnerTag,
			&rec.FamilyTag,
			&rec.ClientTag,
			&provider,
			&rec.Ops,
			&rec.ExpiresAt,
			&rec.Calls,
			&event,
			&rec.Reason,
		); scanErr != nil {
			return nil, fmt.Errorf("scan lease audit event: %w", scanErr)
		}

		rec.Provider = Provider(provider)
		rec.Event = LeaseEventKind(event)
		out = append(out, rec)
	}

	if iterErr := rows.Err(); iterErr != nil {
		return nil, fmt.Errorf("iterate lease audit events: %w", iterErr)
	}

	return out, nil
}

// MarkActiveLeasesInterruptedOnBoot records an interrupted terminal audit row for
// every previously issued lease that lacks a terminal audit row. It NEVER resumes
// or restores any lease into RAM.
func (s *SQLiteTokenStore) MarkActiveLeasesInterruptedOnBoot(ctx context.Context, now time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errNilDatabase
	}

	atS := now.UTC().Unix()
	if atS <= 0 {
		atS = s.now().Unix()
	}

	var marked int64

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		pending, selErr := selectUninterruptedLeasesSQLiteTx(txCtx, conn, atS)
		if selErr != nil {
			return selErr
		}

		for _, item := range pending {
			if insErr := insertLeaseEventSQLiteTx(txCtx, conn, item); insErr != nil {
				return insErr
			}

			marked++
		}

		return nil
	})
	if err != nil {
		return 0, err
	}

	return marked, nil
}

func selectUninterruptedLeasesSQLiteTx(
	ctx context.Context,
	conn *sql.Conn,
	atS int64,
) ([]preparedLeaseEvent, error) {
	const selectActive = `
	SELECT e.lease_tag, e.owner_tag, e.family_tag, e.client_tag,
		e.provider, e.ops, e.expires_at,
		(SELECT MAX(c.calls) FROM mcp_lease_events AS c WHERE c.lease_tag = e.lease_tag) AS max_calls
	FROM mcp_lease_events AS e
	WHERE e.event = 'issued'
		AND NOT EXISTS (
			SELECT 1 FROM mcp_lease_events AS t
			WHERE t.lease_tag = e.lease_tag
				AND t.event IN ('revoked', 'expired', 'exhausted', 'interrupted', 'invalid_token')
		)
	ORDER BY e.event_id ASC;`

	rows, err := conn.QueryContext(ctx, selectActive)
	if err != nil {
		return nil, fmt.Errorf("query previously active lease audit rows: %w", err)
	}

	defer func() { _ = rows.Close() }()

	var pending []preparedLeaseEvent

	seen := make(map[string]struct{})

	for rows.Next() {
		var (
			item     preparedLeaseEvent
			provider string
		)

		if scanErr := rows.Scan(
			&item.leaseTag,
			&item.ownerTag,
			&item.familyTag,
			&item.clientTag,
			&provider,
			&item.ops,
			&item.expiresAt,
			&item.calls,
		); scanErr != nil {
			return nil, fmt.Errorf("scan active lease audit row: %w", scanErr)
		}

		key := hex.EncodeToString(item.leaseTag)
		if _, dup := seen[key]; dup {
			continue
		}

		seen[key] = struct{}{}
		item.atS = atS
		item.provider = Provider(provider)
		item.event = LeaseEventInterrupted
		item.reason = leaseReasonBootAbort
		pending = append(pending, item)
	}

	if iterErr := rows.Err(); iterErr != nil {
		return nil, fmt.Errorf("iterate active lease audit rows: %w", iterErr)
	}

	return pending, nil
}

// PurgeExpiredLeaseEvents deletes pseudonymous audit rows older than cutoffUnix (at_s < cutoffUnix).
func (s *SQLiteTokenStore) PurgeExpiredLeaseEvents(ctx context.Context, cutoffUnix int64) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errNilDatabase
	}

	var deleted int64

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_lease_events WHERE at_s < ?`,
			cutoffUnix,
		)
		if err != nil {
			return fmt.Errorf("purge expired lease events: %w", err)
		}

		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("count purged lease events: %w", err)
		}

		deleted = n

		return nil
	})
	if err != nil {
		return 0, err
	}

	return deleted, nil
}

// DeleteOAuthRefreshFamily removes one refresh token family and its tokens, cascading to mcp_lease_families.
func (s *SQLiteTokenStore) DeleteOAuthRefreshFamily(ctx context.Context, familyID string) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return nil
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_oauth_refresh_tokens WHERE family_id = ?`,
			familyID,
		); err != nil {
			return fmt.Errorf("delete oauth refresh family tokens: %w", err)
		}

		if _, err := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_oauth_refresh_families WHERE family_id = ?`,
			familyID,
		); err != nil {
			return fmt.Errorf("delete oauth refresh family: %w", err)
		}

		return nil
	})
}

// BindLeaseFamily marks an in-memory OAuth refresh family as lease-restricted.
func (m *MemoryTokenStore) BindLeaseFamily(ctx context.Context, familyID string, boundAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("bind memory lease family: %w", err)
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return fmt.Errorf("%w: invalid family_id", errInvalidLeaseEvent)
	}

	boundSec := boundAt.UTC().Unix()
	if boundSec <= 0 {
		boundSec = m.now().Unix()
	}

	return m.oauthState.bindLeaseFamily(familyID, boundSec)
}

// IsLeaseFamilyBound reports whether familyID is marked as lease-restricted in memory.
func (m *MemoryTokenStore) IsLeaseFamilyBound(ctx context.Context, familyID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("check memory lease family binding: %w", err)
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return false, nil
	}

	return m.oauthState.isLeaseFamilyBound(familyID), nil
}

// BindLeaseFamilyAndRecordEvent atomically binds familyID and appends a required lease event in memory.
func (m *MemoryTokenStore) BindLeaseFamilyAndRecordEvent(
	ctx context.Context,
	familyID string,
	boundAt time.Time,
	ev LeaseEventInput,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("bind and record memory lease event: %w", err)
	}

	if !isCanonicalBrokerSessionID(familyID) || ev.FamilyID != familyID {
		return fmt.Errorf("%w: family_id mismatch", errInvalidLeaseEvent)
	}

	prep, err := prepareLeaseEvent(m.leaseTags, ev)
	if err != nil {
		return err
	}

	boundSec := boundAt.UTC().Unix()
	if boundSec <= 0 {
		boundSec = prep.atS
	}

	// Lock order: m.mu -> m.oauthState.mu (consistent; oauthState never acquires m.mu).
	m.mu.Lock()
	defer m.mu.Unlock()

	if bindErr := m.oauthState.bindLeaseFamily(familyID, boundSec); bindErr != nil {
		return bindErr
	}

	m.appendLeaseEventLocked(prep)

	return nil
}

// RecordLeaseEvent appends a pseudonymous lease audit event in memory.
func (m *MemoryTokenStore) RecordLeaseEvent(ctx context.Context, ev LeaseEventInput) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("record memory lease event: %w", err)
	}

	prep, err := prepareLeaseEvent(m.leaseTags, ev)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("record memory lease event: %w", err)
	}

	m.appendLeaseEventLocked(prep)

	return nil
}

func (m *MemoryTokenStore) appendLeaseEventLocked(prep preparedLeaseEvent) {
	m.nextLeaseEventID++
	m.leaseEvents = append(m.leaseEvents, LeaseEventRecord{
		EventID:   m.nextLeaseEventID,
		AtS:       prep.atS,
		LeaseTag:  cloneBytes(prep.leaseTag),
		OwnerTag:  cloneBytes(prep.ownerTag),
		FamilyTag: cloneBytes(prep.familyTag),
		ClientTag: cloneBytes(prep.clientTag),
		Provider:  prep.provider,
		Ops:       prep.ops,
		ExpiresAt: prep.expiresAt,
		Calls:     prep.calls,
		Event:     prep.event,
		Reason:    prep.reason,
	})
}

// ListLeaseEvents returns in-memory pseudonymous lease audit events in ascending event_id order.
func (m *MemoryTokenStore) ListLeaseEvents(ctx context.Context, limit int) ([]LeaseEventRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list memory lease events: %w", err)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	count := len(m.leaseEvents)
	if limit > 0 && limit < count {
		count = limit
	}

	out := make([]LeaseEventRecord, count)
	for i := range count {
		ev := m.leaseEvents[i]
		out[i] = LeaseEventRecord{
			EventID:   ev.EventID,
			AtS:       ev.AtS,
			LeaseTag:  cloneBytes(ev.LeaseTag),
			OwnerTag:  cloneBytes(ev.OwnerTag),
			FamilyTag: cloneBytes(ev.FamilyTag),
			ClientTag: cloneBytes(ev.ClientTag),
			Provider:  ev.Provider,
			Ops:       ev.Ops,
			ExpiresAt: ev.ExpiresAt,
			Calls:     ev.Calls,
			Event:     ev.Event,
			Reason:    ev.Reason,
		}
	}

	return out, nil
}

// MarkActiveLeasesInterruptedOnBoot records interrupted terminal rows for all
// previously issued in-memory lease audit entries lacking a terminal event.
func (m *MemoryTokenStore) MarkActiveLeasesInterruptedOnBoot(ctx context.Context, now time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("mark memory active leases interrupted: %w", err)
	}

	atS := now.UTC().Unix()
	if atS <= 0 {
		atS = m.now().Unix()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	terminated := make(map[string]struct{})
	maxCalls := make(map[string]int64)

	for _, ev := range m.leaseEvents {
		key := hex.EncodeToString(ev.LeaseTag)
		if ev.Calls > maxCalls[key] {
			maxCalls[key] = ev.Calls
		}

		if ev.Event.isTerminal() {
			terminated[key] = struct{}{}
		}
	}

	var (
		marked int64
		seen   = make(map[string]struct{})
	)

	snapshot := append([]LeaseEventRecord(nil), m.leaseEvents...)
	for _, ev := range snapshot {
		if ev.Event != LeaseEventIssued {
			continue
		}

		key := hex.EncodeToString(ev.LeaseTag)
		if _, done := terminated[key]; done {
			continue
		}

		if _, dup := seen[key]; dup {
			continue
		}

		seen[key] = struct{}{}

		m.appendLeaseEventLocked(preparedLeaseEvent{
			atS:       atS,
			leaseTag:  ev.LeaseTag,
			ownerTag:  ev.OwnerTag,
			familyTag: ev.FamilyTag,
			clientTag: ev.ClientTag,
			provider:  ev.Provider,
			ops:       ev.Ops,
			expiresAt: ev.ExpiresAt,
			calls:     maxCalls[key],
			event:     LeaseEventInterrupted,
			reason:    leaseReasonBootAbort,
		})

		marked++
	}

	return marked, nil
}

// PurgeExpiredLeaseEvents removes in-memory lease audit events with at_s < cutoffUnix.
func (m *MemoryTokenStore) PurgeExpiredLeaseEvents(ctx context.Context, cutoffUnix int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("purge memory lease events: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	kept := m.leaseEvents[:0]
	var deleted int64

	for _, ev := range m.leaseEvents {
		if ev.AtS < cutoffUnix {
			deleted++
			continue
		}

		kept = append(kept, ev)
	}

	for i := len(kept); i < len(m.leaseEvents); i++ {
		m.leaseEvents[i] = LeaseEventRecord{}
	}

	m.leaseEvents = kept

	return deleted, nil
}

// DeleteOAuthRefreshFamily deletes one in-memory OAuth refresh family and cascades its lease family marker.
func (m *MemoryTokenStore) DeleteOAuthRefreshFamily(ctx context.Context, familyID string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete memory oauth refresh family: %w", err)
	}

	if !isCanonicalBrokerSessionID(familyID) {
		return nil
	}

	m.oauthState.deleteFamily(familyID)

	return nil
}

func (m *memoryOAuthStateStore) bindLeaseFamily(familyID string, boundAt int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	fam, ok := m.families[familyID]
	if !ok || fam == nil || fam.revoked {
		return errLeaseFamilyNotFound
	}

	if _, exists := m.leaseFamilies[familyID]; !exists {
		m.leaseFamilies[familyID] = boundAt
	}

	return nil
}

func (m *memoryOAuthStateStore) isLeaseFamilyBound(familyID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	boundAt, ok := m.leaseFamilies[familyID]

	return ok && boundAt > 0
}

func (m *memoryOAuthStateStore) deleteFamily(familyID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for tokenHash, tok := range m.refreshTokens {
		if tok.FamilyID == familyID {
			delete(m.refreshTokens, tokenHash)
		}
	}

	delete(m.families, familyID)
	delete(m.leaseFamilies, familyID)
}
