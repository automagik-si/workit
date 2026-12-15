package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/automagik-si/workit/internal/grantseal"
)

const (
	vaultIDLen          = 16
	vaultRecipientPKLen = grantseal.PublicKeySize
	vaultSaltLen        = 32
	vaultWrappedKeyLen  = 60
	vaultPRFInputLen    = 32
	vaultMaxSlotIDLen   = 1024
	vaultMaxBlobLen     = grantseal.MaxSealedGrantBlobBytes
	vaultMaxSignerIDLen = grantseal.MaxSignerIDBytes
	vaultReceiptLen     = grantseal.SignatureSize

	vaultTableVaults      = "mcp_vaults"
	vaultTableSlots       = "mcp_vault_slots"
	vaultTableGrants      = "mcp_vault_grants"
	vaultColVaultID       = "vault_id"
	vaultColKind          = "kind"
	vaultRecoveryIndexSQL = `CREATE UNIQUE INDEX idx_one_recovery ON mcp_vault_slots(vault_id) WHERE kind='recovery'`
)

// VaultSlotKind identifies how a vault master key wrap slot is opened.
type VaultSlotKind string

const (
	// VaultSlotPasskey identifies a WebAuthn PRF-wrapped VMK slot.
	VaultSlotPasskey VaultSlotKind = "passkey"
	// VaultSlotRecovery identifies an offline recovery-code-wrapped VMK slot.
	VaultSlotRecovery VaultSlotKind = "recovery"
)

var (
	errMissingVaultStore         = errors.New("mcp: vault store is required")
	errInvalidVaultSchema        = errors.New("mcp: invalid or tampered browser vault schema")
	errInvalidVaultRecord        = errors.New("mcp: invalid vault record")
	errInvalidVaultSlot          = errors.New("mcp: invalid vault slot")
	errInvalidVaultGrantBody     = errors.New("mcp: invalid vault grant body")
	errVaultNotFound             = errors.New("mcp: vault not found")
	errVaultAlreadyExists        = errors.New("mcp: vault already exists")
	errVaultCASConflict          = errors.New("mcp: vault compare-and-swap conflict")
	errVaultSlotAlreadyExists    = errors.New("mcp: vault slot already exists")
	errVaultSlotNotFound         = errors.New("mcp: vault slot not found")
	errVaultRecoverySlotConflict = errors.New("mcp: vault already has a recovery slot")
	errVaultLastSlot             = errors.New("mcp: cannot remove last remaining vault slot")
	errVaultGrantModeMismatch    = errors.New("mcp: vault grant body requires vault-mode grant head")
	errVaultGrantParentMismatch  = errors.New("mcp: vault grant body does not match grant head or vault epoch")
	errVaultGrantAlreadyExists   = errors.New("mcp: vault grant body already exists")
	errVaultGrantNotFound        = errors.New("mcp: vault grant body not found")
)

const canonicalVaultsTableSQL = `
CREATE TABLE mcp_vaults (
  vault_id BLOB PRIMARY KEY NOT NULL CHECK(length(vault_id)=16),
  owner_tag BLOB NOT NULL UNIQUE,
  epoch INTEGER NOT NULL CHECK(epoch>0),
  revision INTEGER NOT NULL CHECK(revision>0),
  recipient_pk BLOB NOT NULL CHECK(length(recipient_pk)=1216),
  seed_salt BLOB NOT NULL CHECK(length(seed_salt)=32),
  wrapped_seed BLOB NOT NULL CHECK(length(wrapped_seed)=60)
)`

const canonicalVaultSlotsTableSQL = `
CREATE TABLE mcp_vault_slots (
  vault_id BLOB NOT NULL REFERENCES mcp_vaults(vault_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('passkey','recovery')),
  slot_id BLOB NOT NULL,
  epoch INTEGER NOT NULL,
  prf_input BLOB,
  salt BLOB NOT NULL CHECK(length(salt)=32),
  wrapped_vmk BLOB NOT NULL CHECK(length(wrapped_vmk)=60),
  PRIMARY KEY(vault_id,kind,slot_id),
  CHECK((kind='passkey' AND prf_input IS NOT NULL AND length(prf_input)=32)
     OR (kind='recovery' AND prf_input IS NULL))
)`

const canonicalVaultGrantsTableSQL = `
CREATE TABLE mcp_vault_grants (
  grant_id BLOB PRIMARY KEY NOT NULL REFERENCES mcp_grant_heads(grant_id) ON DELETE CASCADE,
  vault_id BLOB NOT NULL REFERENCES mcp_vaults(vault_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK(generation>0),
  blob BLOB NOT NULL CHECK(length(blob)<=49152),
  signer_id BLOB NOT NULL,
  receipt BLOB NOT NULL CHECK(length(receipt)=64)
)`

const vaultSchemaDDL = `
CREATE TABLE IF NOT EXISTS mcp_vaults (
  vault_id BLOB PRIMARY KEY NOT NULL CHECK(length(vault_id)=16),
  owner_tag BLOB NOT NULL UNIQUE,
  epoch INTEGER NOT NULL CHECK(epoch>0),
  revision INTEGER NOT NULL CHECK(revision>0),
  recipient_pk BLOB NOT NULL CHECK(length(recipient_pk)=1216),
  seed_salt BLOB NOT NULL CHECK(length(seed_salt)=32),
  wrapped_seed BLOB NOT NULL CHECK(length(wrapped_seed)=60)
);
CREATE TABLE IF NOT EXISTS mcp_vault_slots (
  vault_id BLOB NOT NULL REFERENCES mcp_vaults(vault_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('passkey','recovery')),
  slot_id BLOB NOT NULL,
  epoch INTEGER NOT NULL,
  prf_input BLOB,
  salt BLOB NOT NULL CHECK(length(salt)=32),
  wrapped_vmk BLOB NOT NULL CHECK(length(wrapped_vmk)=60),
  PRIMARY KEY(vault_id,kind,slot_id),
  CHECK((kind='passkey' AND prf_input IS NOT NULL AND length(prf_input)=32)
     OR (kind='recovery' AND prf_input IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_recovery ON mcp_vault_slots(vault_id) WHERE kind='recovery';
CREATE TABLE IF NOT EXISTS mcp_vault_grants (
  grant_id BLOB PRIMARY KEY NOT NULL REFERENCES mcp_grant_heads(grant_id) ON DELETE CASCADE,
  vault_id BLOB NOT NULL REFERENCES mcp_vaults(vault_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK(generation>0),
  blob BLOB NOT NULL CHECK(length(blob)<=49152),
  signer_id BLOB NOT NULL,
  receipt BLOB NOT NULL CHECK(length(receipt)=64)
);`

var expectedVaultColumns = map[string]grantColumnSpec{
	vaultColVaultID: {colType: sqliteColTypeBLOB, notNull: 1, pk: 1},
	"owner_tag":     {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"epoch":         {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"revision":      {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"recipient_pk":  {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"seed_salt":     {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"wrapped_seed":  {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
}

var expectedVaultSlotColumns = map[string]grantColumnSpec{
	vaultColVaultID: {colType: sqliteColTypeBLOB, notNull: 1, pk: 1},
	vaultColKind:    {colType: sqliteColTypeTEXT, notNull: 1, pk: 2},
	"slot_id":       {colType: sqliteColTypeBLOB, notNull: 1, pk: 3},
	"epoch":         {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"prf_input":     {colType: sqliteColTypeBLOB, notNull: 0, pk: 0},
	"salt":          {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"wrapped_vmk":   {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
}

var expectedVaultGrantColumns = map[string]grantColumnSpec{
	"grant_id":      {colType: sqliteColTypeBLOB, notNull: 1, pk: 1},
	vaultColVaultID: {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"generation":    {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"blob":          {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"signer_id":     {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"receipt":       {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
}

// VaultRecord holds the server-side metadata and wrapped X-Wing seed for a user's browser vault.
type VaultRecord struct {
	VaultID     []byte
	OwnerTag    []byte
	Epoch       int64
	Revision    int64
	RecipientPK []byte
	SeedSalt    []byte
	WrappedSeed []byte
}

// VaultSlot holds a single passkey PRF or offline recovery wrap of the vault master key.
type VaultSlot struct {
	VaultID    []byte
	Kind       VaultSlotKind
	SlotID     []byte
	Epoch      int64
	PRFInput   []byte
	Salt       []byte
	WrappedVMK []byte
}

// VaultGrantBody holds the encrypted sealed grant blob and guest receipt for a vault-mode grant head.
type VaultGrantBody struct {
	GrantID    []byte
	VaultID    []byte
	Generation int64
	Blob       []byte
	SignerID   []byte
	Receipt    []byte
}

// VaultExpected specifies the exact expected vault tuple for strict CAS updates.
type VaultExpected struct {
	VaultID  []byte
	Tenant   TenantKey
	Epoch    int64
	Revision int64
}

// VaultGrantExpected specifies the exact expected parent vault-mode grant head
// version tuple, including blob and binding digests, for strict CAS body mutations.
type VaultGrantExpected struct {
	GrantExpected
	BlobHash    []byte
	BindingHash []byte
}

// VaultResetInput holds the replacement epoch key material and slots for an atomic vault epoch reset.
type VaultResetInput struct {
	Expected     VaultExpected
	RecipientPK  []byte
	SeedSalt     []byte
	WrappedSeed  []byte
	PasskeySlot  VaultSlot
	RecoverySlot VaultSlot
}

// VaultStore persists browser vault epochs, unwrap slots, and vault-mode sealed grant bodies.
type VaultStore interface {
	CreateVault(ctx context.Context, tenant TenantKey, vault VaultRecord, passkeySlot VaultSlot, recoverySlot VaultSlot) (VaultRecord, error)
	GetVaultByOwner(ctx context.Context, tenant TenantKey) (VaultRecord, error)
	GetVaultSlots(ctx context.Context, tenant TenantKey, vaultID []byte) ([]VaultSlot, error)
	AddVaultSlot(ctx context.Context, expected VaultExpected, slot VaultSlot) (VaultRecord, error)
	RemoveVaultSlot(ctx context.Context, expected VaultExpected, kind VaultSlotKind, slotID []byte) (VaultRecord, error)
	ResetVaultEpoch(ctx context.Context, input VaultResetInput) (VaultRecord, error)
	CreatePendingVaultGrant(ctx context.Context, tenant TenantKey, account string, head GrantHead, body VaultGrantBody) (GrantHead, error)
	CommitVaultGrantReplacement(
		ctx context.Context,
		expected GrantExpected,
		nextGeneration int64,
		nextBlobHash []byte,
		nextBindingHash []byte,
		nextExpiresAt int64,
		body VaultGrantBody,
	) (GrantHead, error)
	PutVaultGrant(ctx context.Context, expected VaultGrantExpected, body VaultGrantBody) error
	UpdateVaultGrant(ctx context.Context, expected VaultGrantExpected, expectedPrevGeneration int64, body VaultGrantBody) error
	GetVaultGrant(ctx context.Context, tenant TenantKey, grantID []byte) (VaultGrantBody, error)
	DeleteVaultGrant(ctx context.Context, expected VaultGrantExpected) error
}

// Validate checks that k is a recognized vault slot kind.
func (k VaultSlotKind) Validate() error {
	switch k {
	case VaultSlotPasskey, VaultSlotRecovery:
		return nil
	default:
		return fmt.Errorf("%w: invalid slot kind %q", errInvalidVaultSlot, string(k))
	}
}

func cloneVaultRecord(r VaultRecord) VaultRecord {
	return VaultRecord{
		VaultID:     cloneBytes(r.VaultID),
		OwnerTag:    cloneBytes(r.OwnerTag),
		Epoch:       r.Epoch,
		Revision:    r.Revision,
		RecipientPK: cloneBytes(r.RecipientPK),
		SeedSalt:    cloneBytes(r.SeedSalt),
		WrappedSeed: cloneBytes(r.WrappedSeed),
	}
}

func cloneVaultSlot(s VaultSlot) VaultSlot {
	return VaultSlot{
		VaultID:    cloneBytes(s.VaultID),
		Kind:       s.Kind,
		SlotID:     cloneBytes(s.SlotID),
		Epoch:      s.Epoch,
		PRFInput:   cloneBytes(s.PRFInput),
		Salt:       cloneBytes(s.Salt),
		WrappedVMK: cloneBytes(s.WrappedVMK),
	}
}

func cloneVaultGrantBody(b VaultGrantBody) VaultGrantBody {
	return VaultGrantBody{
		GrantID:    cloneBytes(b.GrantID),
		VaultID:    cloneBytes(b.VaultID),
		Generation: b.Generation,
		Blob:       cloneBytes(b.Blob),
		SignerID:   cloneBytes(b.SignerID),
		Receipt:    cloneBytes(b.Receipt),
	}
}

func validateVaultRecord(r VaultRecord) error {
	if len(r.VaultID) != vaultIDLen {
		return fmt.Errorf("%w: vault_id must be %d bytes", errInvalidVaultRecord, vaultIDLen)
	}

	if len(r.OwnerTag) != grantTagLen {
		return fmt.Errorf("%w: owner_tag must be %d bytes", errInvalidVaultRecord, grantTagLen)
	}

	if r.Epoch <= 0 {
		return fmt.Errorf("%w: epoch must be positive", errInvalidVaultRecord)
	}

	if r.Revision <= 0 {
		return fmt.Errorf("%w: revision must be positive", errInvalidVaultRecord)
	}

	if len(r.RecipientPK) != vaultRecipientPKLen {
		return fmt.Errorf("%w: recipient_pk must be %d bytes", errInvalidVaultRecord, vaultRecipientPKLen)
	}

	if len(r.SeedSalt) != vaultSaltLen {
		return fmt.Errorf("%w: seed_salt must be %d bytes", errInvalidVaultRecord, vaultSaltLen)
	}

	if len(r.WrappedSeed) != vaultWrappedKeyLen {
		return fmt.Errorf("%w: wrapped_seed must be %d bytes", errInvalidVaultRecord, vaultWrappedKeyLen)
	}

	return nil
}

func validateVaultSlot(s VaultSlot) error {
	if len(s.VaultID) != vaultIDLen {
		return fmt.Errorf("%w: vault_id must be %d bytes", errInvalidVaultSlot, vaultIDLen)
	}

	if err := s.Kind.Validate(); err != nil {
		return err
	}

	if len(s.SlotID) == 0 || len(s.SlotID) > vaultMaxSlotIDLen {
		return fmt.Errorf("%w: slot_id length must be between 1 and %d bytes", errInvalidVaultSlot, vaultMaxSlotIDLen)
	}

	if s.Epoch <= 0 {
		return fmt.Errorf("%w: epoch must be positive", errInvalidVaultSlot)
	}

	if s.Kind == VaultSlotPasskey {
		if len(s.PRFInput) != vaultPRFInputLen {
			return fmt.Errorf("%w: passkey slot requires %d-byte prf_input", errInvalidVaultSlot, vaultPRFInputLen)
		}
	} else if s.PRFInput != nil {
		return fmt.Errorf("%w: recovery slot must have nil prf_input", errInvalidVaultSlot)
	}

	if len(s.Salt) != vaultSaltLen {
		return fmt.Errorf("%w: salt must be %d bytes", errInvalidVaultSlot, vaultSaltLen)
	}

	if len(s.WrappedVMK) != vaultWrappedKeyLen {
		return fmt.Errorf("%w: wrapped_vmk must be %d bytes", errInvalidVaultSlot, vaultWrappedKeyLen)
	}

	return nil
}

func validateVaultGrantBody(b VaultGrantBody) error {
	if len(b.GrantID) != grantIDLen {
		return fmt.Errorf("%w: grant_id must be %d bytes", errInvalidVaultGrantBody, grantIDLen)
	}

	if len(b.VaultID) != vaultIDLen {
		return fmt.Errorf("%w: vault_id must be %d bytes", errInvalidVaultGrantBody, vaultIDLen)
	}

	if b.Generation <= 0 {
		return fmt.Errorf("%w: generation must be positive", errInvalidVaultGrantBody)
	}

	if len(b.Blob) == 0 || len(b.Blob) > vaultMaxBlobLen {
		return fmt.Errorf("%w: blob length must be between 1 and %d bytes", errInvalidVaultGrantBody, vaultMaxBlobLen)
	}

	if len(b.SignerID) == 0 || len(b.SignerID) > vaultMaxSignerIDLen {
		return fmt.Errorf("%w: signer_id length must be between 1 and %d bytes", errInvalidVaultGrantBody, vaultMaxSignerIDLen)
	}

	if len(b.Receipt) != vaultReceiptLen {
		return fmt.Errorf("%w: receipt must be %d bytes", errInvalidVaultGrantBody, vaultReceiptLen)
	}

	return nil
}

func validateVaultExpected(e VaultExpected) error {
	if len(e.VaultID) != vaultIDLen {
		return fmt.Errorf("%w: expected vault_id must be %d bytes", errInvalidVaultRecord, vaultIDLen)
	}

	if err := e.Tenant.normalized().Validate(); err != nil {
		return err
	}

	if e.Epoch <= 0 {
		return fmt.Errorf("%w: expected epoch must be positive", errInvalidVaultRecord)
	}

	if e.Revision <= 0 {
		return fmt.Errorf("%w: expected revision must be positive", errInvalidVaultRecord)
	}

	return nil
}

func ensureVaultSchema(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection for vault migration: %w", err)
	}

	defer func() { _ = conn.Close() }()

	if fkErr := ensureSQLiteForeignKeys(ctx, conn); fkErr != nil {
		return fkErr
	}

	if _, beginErr := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); beginErr != nil {
		return fmt.Errorf("begin immediate vault migration tx: %w", beginErr)
	}

	committed := false

	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()

	tableNames := []string{vaultTableVaults, vaultTableSlots, vaultTableGrants}

	preCounts, err := countSQLiteTablesIfPresent(ctx, conn, tableNames)
	if err != nil {
		return err
	}

	if _, ddlErr := conn.ExecContext(ctx, vaultSchemaDDL); ddlErr != nil {
		return fmt.Errorf("create browser vault schema: %w", ddlErr)
	}

	if verifyErr := verifyVaultSchema(ctx, conn); verifyErr != nil {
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
			return fmt.Errorf("%w: table %s row count changed during migration (%d -> %d)", errInvalidVaultSchema, name, preCounts[name], postCounts[name])
		}
	}

	if _, commitErr := conn.ExecContext(ctx, `COMMIT`); commitErr != nil {
		return fmt.Errorf("commit vault migration tx: %w", commitErr)
	}

	committed = true

	return nil
}

func countSQLiteTablesIfPresent(ctx context.Context, conn *sql.Conn, tables []string) (map[string]int64, error) {
	counts := make(map[string]int64, len(tables))

	for _, table := range tables {
		var exists int
		if err := conn.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`,
			table,
		).Scan(&exists); err != nil {
			return nil, fmt.Errorf("check existing %s table: %w", table, err)
		}

		if exists == 0 {
			counts[table] = 0
			continue
		}

		var count int64
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
			return nil, fmt.Errorf("count %s rows: %w", table, err)
		}

		counts[table] = count
	}

	return counts, nil
}

func verifyVaultSchema(ctx context.Context, conn *sql.Conn) error {
	if err := verifyCanonicalSQLiteTable(ctx, conn, vaultTableVaults, canonicalVaultsTableSQL, expectedVaultColumns); err != nil {
		return err
	}

	if err := verifyCanonicalSQLiteTable(ctx, conn, vaultTableSlots, canonicalVaultSlotsTableSQL, expectedVaultSlotColumns); err != nil {
		return err
	}

	if err := verifyCanonicalSQLiteTable(ctx, conn, vaultTableGrants, canonicalVaultGrantsTableSQL, expectedVaultGrantColumns); err != nil {
		return err
	}

	return verifyVaultRecoveryPartialIndex(ctx, conn)
}

func verifyCanonicalSQLiteTable(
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
			return fmt.Errorf("%w: missing %s table", errInvalidVaultSchema, tableName)
		}

		return fmt.Errorf("inspect %s ddl: %w", tableName, err)
	}

	if !tableSQL.Valid || normalizeSQLiteDDL(tableSQL.String) != normalizeSQLiteDDL(canonicalDDL) {
		return fmt.Errorf("%w: %s table DDL does not match canonical contract", errInvalidVaultSchema, tableName)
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

		spec, allowed := expectedCols[name]
		if !allowed {
			return fmt.Errorf("%w: %s unexpected column %q", errInvalidVaultSchema, tableName, name)
		}

		if !strings.EqualFold(strings.TrimSpace(colType), spec.colType) || notNull != spec.notNull || pk != spec.pk {
			return fmt.Errorf("%w: %s column %q metadata mismatch", errInvalidVaultSchema, tableName, name)
		}

		seen[name] = struct{}{}
	}

	if iterErr := rows.Err(); iterErr != nil {
		return fmt.Errorf("iterate %s columns: %w", tableName, iterErr)
	}

	if len(seen) != len(expectedCols) {
		return fmt.Errorf("%w: %s missing required columns", errInvalidVaultSchema, tableName)
	}

	return nil
}

func verifyVaultRecoveryPartialIndex(ctx context.Context, conn *sql.Conn) error {
	var (
		indexTable string
		indexSQL   sql.NullString
	)

	err := conn.QueryRowContext(
		ctx,
		`SELECT tbl_name, sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_one_recovery'`,
	).Scan(&indexTable, &indexSQL)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: missing idx_one_recovery", errInvalidVaultSchema)
		}

		return fmt.Errorf("inspect idx_one_recovery: %w", err)
	}

	if indexTable != vaultTableSlots {
		return fmt.Errorf("%w: idx_one_recovery belongs to %q", errInvalidVaultSchema, indexTable)
	}

	if !indexSQL.Valid || normalizeSQLiteDDL(indexSQL.String) != normalizeSQLiteDDL(vaultRecoveryIndexSQL) {
		return fmt.Errorf("%w: idx_one_recovery DDL does not match canonical contract", errInvalidVaultSchema)
	}

	listRows, err := conn.QueryContext(ctx, `PRAGMA index_list('mcp_vault_slots')`)
	if err != nil {
		return fmt.Errorf("inspect mcp_vault_slots index_list: %w", err)
	}

	defer func() { _ = listRows.Close() }()

	found := false

	for listRows.Next() {
		var (
			seq     int
			name    string
			unique  int
			origin  string
			partial int
		)

		if scanErr := listRows.Scan(&seq, &name, &unique, &origin, &partial); scanErr != nil {
			return fmt.Errorf("scan mcp_vault_slots index_list: %w", scanErr)
		}

		if name == "idx_one_recovery" && unique == 1 && partial == 1 {
			found = true
		}
	}

	if iterErr := listRows.Err(); iterErr != nil {
		return fmt.Errorf("iterate mcp_vault_slots index_list: %w", iterErr)
	}

	if !found {
		return fmt.Errorf("%w: idx_one_recovery missing or not unique partial index", errInvalidVaultSchema)
	}

	cols, err := sqliteIndexKeyColumns(ctx, conn, "idx_one_recovery")
	if err != nil {
		return err
	}

	if len(cols) != 1 || cols[0] != vaultColVaultID {
		return fmt.Errorf("%w: idx_one_recovery key columns mismatch", errInvalidVaultSchema)
	}

	return nil
}

func scanVaultRecordRow(scanner interface{ Scan(dest ...any) error }) (VaultRecord, error) {
	var rec VaultRecord
	if err := scanner.Scan(
		&rec.VaultID,
		&rec.OwnerTag,
		&rec.Epoch,
		&rec.Revision,
		&rec.RecipientPK,
		&rec.SeedSalt,
		&rec.WrappedSeed,
	); err != nil {
		return VaultRecord{}, fmt.Errorf("scan vault row: %w", err)
	}

	if err := validateVaultRecord(rec); err != nil {
		return VaultRecord{}, err
	}

	return cloneVaultRecord(rec), nil
}

func scanVaultSlotRow(scanner interface{ Scan(dest ...any) error }) (VaultSlot, error) {
	var (
		slot     VaultSlot
		kindRaw  string
		prfInput []byte
	)

	if err := scanner.Scan(
		&slot.VaultID,
		&kindRaw,
		&slot.SlotID,
		&slot.Epoch,
		&prfInput,
		&slot.Salt,
		&slot.WrappedVMK,
	); err != nil {
		return VaultSlot{}, fmt.Errorf("scan vault slot row: %w", err)
	}

	slot.Kind = VaultSlotKind(kindRaw)
	if prfInput != nil {
		slot.PRFInput = cloneBytes(prfInput)
	}

	if err := validateVaultSlot(slot); err != nil {
		return VaultSlot{}, err
	}

	return cloneVaultSlot(slot), nil
}

func sqliteVaultByOwnerTx(ctx context.Context, conn *sql.Conn, ownerTag []byte) (VaultRecord, error) {
	row := conn.QueryRowContext(
		ctx,
		`SELECT vault_id, owner_tag, epoch, revision, recipient_pk, seed_salt, wrapped_seed
		 FROM mcp_vaults WHERE owner_tag = ?`,
		ownerTag,
	)

	rec, err := scanVaultRecordRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VaultRecord{}, errVaultNotFound
		}

		return VaultRecord{}, err
	}

	if !bytes.Equal(rec.OwnerTag, ownerTag) {
		return VaultRecord{}, errVaultNotFound
	}

	return rec, nil
}

func sqliteVaultByIDAndOwnerTx(ctx context.Context, conn *sql.Conn, vaultID, ownerTag []byte) (VaultRecord, error) {
	row := conn.QueryRowContext(
		ctx,
		`SELECT vault_id, owner_tag, epoch, revision, recipient_pk, seed_salt, wrapped_seed
		 FROM mcp_vaults WHERE vault_id = ? AND owner_tag = ?`,
		vaultID,
		ownerTag,
	)

	rec, err := scanVaultRecordRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VaultRecord{}, errVaultNotFound
		}

		return VaultRecord{}, err
	}

	if !bytes.Equal(rec.VaultID, vaultID) || !bytes.Equal(rec.OwnerTag, ownerTag) {
		return VaultRecord{}, errVaultNotFound
	}

	return rec, nil
}

func sqliteInsertVaultSlotTx(ctx context.Context, conn *sql.Conn, slot VaultSlot) error {
	var prfArg any
	if slot.Kind == VaultSlotPasskey {
		prfArg = slot.PRFInput
	}

	res, err := conn.ExecContext(
		ctx,
		`INSERT INTO mcp_vault_slots (vault_id, kind, slot_id, epoch, prf_input, salt, wrapped_vmk)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		slot.VaultID,
		string(slot.Kind),
		slot.SlotID,
		slot.Epoch,
		prfArg,
		slot.Salt,
		slot.WrappedVMK,
	)
	if err != nil {
		return fmt.Errorf("insert mcp_vault_slots: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check inserted vault slot rows: %w", err)
	}

	if affected != 1 {
		return fmt.Errorf("%w: expected 1 inserted vault slot row, got %d", errVaultCASConflict, affected)
	}

	return nil
}

func prepareInitialVaultInputs(
	ownerTag []byte,
	vault VaultRecord,
	passkeySlot VaultSlot,
	recoverySlot VaultSlot,
) (VaultRecord, VaultSlot, VaultSlot, error) {
	preparedVault := cloneVaultRecord(vault)
	if len(preparedVault.OwnerTag) > 0 && !bytes.Equal(preparedVault.OwnerTag, ownerTag) {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: owner_tag mismatch", errInvalidVaultRecord)
	}

	preparedVault.OwnerTag = cloneBytes(ownerTag)

	if preparedVault.Epoch != 1 {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: initial vault epoch must be 1", errInvalidVaultRecord)
	}

	if preparedVault.Revision != 1 {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: initial vault revision must be 1", errInvalidVaultRecord)
	}

	if err := validateVaultRecord(preparedVault); err != nil {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, err
	}

	pkSlot := cloneVaultSlot(passkeySlot)
	recSlot := cloneVaultSlot(recoverySlot)

	if pkSlot.Kind != VaultSlotPasskey {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: initial passkey slot must have kind passkey", errInvalidVaultSlot)
	}

	if recSlot.Kind != VaultSlotRecovery {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: initial recovery slot must have kind recovery", errInvalidVaultSlot)
	}

	if !bytes.Equal(pkSlot.VaultID, preparedVault.VaultID) || pkSlot.Epoch != preparedVault.Epoch {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: passkey slot vault_id or epoch mismatch", errInvalidVaultSlot)
	}

	if !bytes.Equal(recSlot.VaultID, preparedVault.VaultID) || recSlot.Epoch != preparedVault.Epoch {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: recovery slot vault_id or epoch mismatch", errInvalidVaultSlot)
	}

	if err := validateVaultSlot(pkSlot); err != nil {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, err
	}

	if err := validateVaultSlot(recSlot); err != nil {
		return VaultRecord{}, VaultSlot{}, VaultSlot{}, err
	}

	return preparedVault, pkSlot, recSlot, nil
}

// CreateVault atomically inserts a vault record along with its initial passkey and recovery slots.
func (s *SQLiteTokenStore) CreateVault(
	ctx context.Context,
	tenant TenantKey,
	vault VaultRecord,
	passkeySlot VaultSlot,
	recoverySlot VaultSlot,
) (VaultRecord, error) {
	if s == nil || s.db == nil {
		return VaultRecord{}, errNilDatabase
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	preparedVault, pkSlot, recSlot, err := prepareInitialVaultInputs(ownerTag, vault, passkeySlot, recoverySlot)
	if err != nil {
		return VaultRecord{}, err
	}

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		var marker int

		dupOwnerErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vaults WHERE owner_tag = ? LIMIT 1`,
			preparedVault.OwnerTag,
		).Scan(&marker)
		if dupOwnerErr == nil {
			return errVaultAlreadyExists
		}

		if !errors.Is(dupOwnerErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate vault owner: %w", dupOwnerErr)
		}

		dupIDErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vaults WHERE vault_id = ? LIMIT 1`,
			preparedVault.VaultID,
		).Scan(&marker)
		if dupIDErr == nil {
			return errVaultAlreadyExists
		}

		if !errors.Is(dupIDErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate vault_id: %w", dupIDErr)
		}

		res, execErr := conn.ExecContext(
			txCtx,
			`INSERT INTO mcp_vaults (vault_id, owner_tag, epoch, revision, recipient_pk, seed_salt, wrapped_seed)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			preparedVault.VaultID,
			preparedVault.OwnerTag,
			preparedVault.Epoch,
			preparedVault.Revision,
			preparedVault.RecipientPK,
			preparedVault.SeedSalt,
			preparedVault.WrappedSeed,
		)
		if execErr != nil {
			return fmt.Errorf("insert mcp_vaults: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check inserted mcp_vaults rows: %w", affErr)
		}

		if affected != 1 {
			return fmt.Errorf("%w: expected 1 inserted vault row, got %d", errVaultCASConflict, affected)
		}

		if slotErr := sqliteInsertVaultSlotTx(txCtx, conn, pkSlot); slotErr != nil {
			return slotErr
		}

		return sqliteInsertVaultSlotTx(txCtx, conn, recSlot)
	})
	if err != nil {
		return VaultRecord{}, err
	}

	return cloneVaultRecord(preparedVault), nil
}

// GetVaultByOwner fetches and validates the browser vault record owned by tenant.
func (s *SQLiteTokenStore) GetVaultByOwner(ctx context.Context, tenant TenantKey) (VaultRecord, error) {
	if s == nil || s.db == nil {
		return VaultRecord{}, errNilDatabase
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	var out VaultRecord

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		rec, getErr := sqliteVaultByOwnerTx(txCtx, conn, ownerTag)
		if getErr != nil {
			return getErr
		}

		out = rec

		return nil
	})
	if err != nil {
		return VaultRecord{}, err
	}

	return out, nil
}

// GetVaultSlots returns all validated slots for the owner's vault, checking epoch consistency.
func (s *SQLiteTokenStore) GetVaultSlots(ctx context.Context, tenant TenantKey, vaultID []byte) ([]VaultSlot, error) {
	if s == nil || s.db == nil {
		return nil, errNilDatabase
	}

	if len(vaultID) != vaultIDLen {
		return nil, fmt.Errorf("%w: vault_id must be %d bytes", errInvalidVaultRecord, vaultIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return nil, err
	}

	var out []VaultSlot

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		vault, getErr := sqliteVaultByIDAndOwnerTx(txCtx, conn, vaultID, ownerTag)
		if getErr != nil {
			return getErr
		}

		rows, queryErr := conn.QueryContext(
			txCtx,
			`SELECT vault_id, kind, slot_id, epoch, prf_input, salt, wrapped_vmk
			 FROM mcp_vault_slots
			 WHERE vault_id = ?
			 ORDER BY kind ASC, slot_id ASC`,
			vault.VaultID,
		)
		if queryErr != nil {
			return fmt.Errorf("query mcp_vault_slots: %w", queryErr)
		}

		defer func() { _ = rows.Close() }()

		for rows.Next() {
			slot, scanErr := scanVaultSlotRow(rows)
			if scanErr != nil {
				return scanErr
			}

			if !bytes.Equal(slot.VaultID, vault.VaultID) || slot.Epoch != vault.Epoch {
				return fmt.Errorf("%w: slot epoch %d does not match vault epoch %d", errInvalidVaultSlot, slot.Epoch, vault.Epoch)
			}

			out = append(out, slot)
		}

		if iterErr := rows.Err(); iterErr != nil {
			return fmt.Errorf("iterate mcp_vault_slots: %w", iterErr)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// AddVaultSlot appends a slot under strict (vault_id, owner_tag, epoch, revision) CAS, bumping revision only.
func (s *SQLiteTokenStore) AddVaultSlot(ctx context.Context, expected VaultExpected, slot VaultSlot) (VaultRecord, error) {
	if s == nil || s.db == nil {
		return VaultRecord{}, errNilDatabase
	}

	if err := validateVaultExpected(expected); err != nil {
		return VaultRecord{}, err
	}

	preparedSlot := cloneVaultSlot(slot)
	if err := validateVaultSlot(preparedSlot); err != nil {
		return VaultRecord{}, err
	}

	if !bytes.Equal(preparedSlot.VaultID, expected.VaultID) || preparedSlot.Epoch != expected.Epoch {
		return VaultRecord{}, fmt.Errorf("%w: slot vault_id or epoch does not match expected vault", errInvalidVaultSlot)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	var updated VaultRecord

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		cur, getErr := sqliteVaultByIDAndOwnerTx(txCtx, conn, expected.VaultID, ownerTag)
		if getErr != nil {
			return getErr
		}

		if cur.Epoch != expected.Epoch || cur.Revision != expected.Revision {
			return errVaultCASConflict
		}

		var marker int

		if preparedSlot.Kind == VaultSlotRecovery {
			recErr := conn.QueryRowContext(
				txCtx,
				`SELECT 1 FROM mcp_vault_slots WHERE vault_id = ? AND kind = 'recovery' LIMIT 1`,
				expected.VaultID,
			).Scan(&marker)
			if recErr == nil {
				return errVaultRecoverySlotConflict
			}

			if !errors.Is(recErr, sql.ErrNoRows) {
				return fmt.Errorf("check existing recovery slot: %w", recErr)
			}
		}

		dupErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vault_slots WHERE vault_id = ? AND kind = ? AND slot_id = ? LIMIT 1`,
			expected.VaultID,
			string(preparedSlot.Kind),
			preparedSlot.SlotID,
		).Scan(&marker)
		if dupErr == nil {
			return errVaultSlotAlreadyExists
		}

		if !errors.Is(dupErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate vault slot: %w", dupErr)
		}

		if insErr := sqliteInsertVaultSlotTx(txCtx, conn, preparedSlot); insErr != nil {
			return insErr
		}

		nextRev := expected.Revision + 1

		res, updErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_vaults SET revision = ?
			 WHERE vault_id = ? AND owner_tag = ? AND epoch = ? AND revision = ?`,
			nextRev,
			expected.VaultID,
			ownerTag,
			expected.Epoch,
			expected.Revision,
		)
		if updErr != nil {
			return fmt.Errorf("bump mcp_vaults revision: %w", updErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check mcp_vaults revision bump: %w", affErr)
		}

		if affected != 1 {
			return errVaultCASConflict
		}

		cur.Revision = nextRev
		updated = cur

		return nil
	})
	if err != nil {
		return VaultRecord{}, err
	}

	return updated, nil
}

// RemoveVaultSlot deletes a slot under strict CAS, bumping revision and refusing to delete the last remaining slot.
func (s *SQLiteTokenStore) RemoveVaultSlot(
	ctx context.Context,
	expected VaultExpected,
	kind VaultSlotKind,
	slotID []byte,
) (VaultRecord, error) {
	if s == nil || s.db == nil {
		return VaultRecord{}, errNilDatabase
	}

	if err := validateVaultExpected(expected); err != nil {
		return VaultRecord{}, err
	}

	if err := kind.Validate(); err != nil {
		return VaultRecord{}, err
	}

	if len(slotID) == 0 || len(slotID) > vaultMaxSlotIDLen {
		return VaultRecord{}, fmt.Errorf("%w: slot_id length must be between 1 and %d bytes", errInvalidVaultSlot, vaultMaxSlotIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	var updated VaultRecord

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		cur, getErr := sqliteVaultByIDAndOwnerTx(txCtx, conn, expected.VaultID, ownerTag)
		if getErr != nil {
			return getErr
		}

		if cur.Epoch != expected.Epoch || cur.Revision != expected.Revision {
			return errVaultCASConflict
		}

		var exists int

		exErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vault_slots WHERE vault_id = ? AND kind = ? AND slot_id = ? LIMIT 1`,
			expected.VaultID,
			string(kind),
			slotID,
		).Scan(&exists)
		if exErr != nil {
			if errors.Is(exErr, sql.ErrNoRows) {
				return errVaultSlotNotFound
			}

			return fmt.Errorf("check vault slot existence: %w", exErr)
		}

		var slotCount int
		if cntErr := conn.QueryRowContext(
			txCtx,
			`SELECT COUNT(*) FROM mcp_vault_slots WHERE vault_id = ?`,
			expected.VaultID,
		).Scan(&slotCount); cntErr != nil {
			return fmt.Errorf("count vault slots: %w", cntErr)
		}

		if slotCount <= 1 {
			return errVaultLastSlot
		}

		delRes, delErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_vault_slots WHERE vault_id = ? AND kind = ? AND slot_id = ?`,
			expected.VaultID,
			string(kind),
			slotID,
		)
		if delErr != nil {
			return fmt.Errorf("delete vault slot: %w", delErr)
		}

		delAffected, delAffErr := delRes.RowsAffected()
		if delAffErr != nil {
			return fmt.Errorf("check deleted vault slot rows: %w", delAffErr)
		}

		if delAffected != 1 {
			return errVaultSlotNotFound
		}

		nextRev := expected.Revision + 1

		updRes, updErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_vaults SET revision = ?
			 WHERE vault_id = ? AND owner_tag = ? AND epoch = ? AND revision = ?`,
			nextRev,
			expected.VaultID,
			ownerTag,
			expected.Epoch,
			expected.Revision,
		)
		if updErr != nil {
			return fmt.Errorf("bump mcp_vaults revision on slot removal: %w", updErr)
		}

		updAffected, updAffErr := updRes.RowsAffected()
		if updAffErr != nil {
			return fmt.Errorf("check mcp_vaults revision bump on slot removal: %w", updAffErr)
		}

		if updAffected != 1 {
			return errVaultCASConflict
		}

		cur.Revision = nextRev
		updated = cur

		return nil
	})
	if err != nil {
		return VaultRecord{}, err
	}

	return updated, nil
}

func validateVaultResetInput(input VaultResetInput) (int64, int64, VaultSlot, VaultSlot, error) {
	if err := validateVaultExpected(input.Expected); err != nil {
		return 0, 0, VaultSlot{}, VaultSlot{}, err
	}

	nextEpoch := input.Expected.Epoch + 1
	nextRevision := input.Expected.Revision + 1

	if len(input.RecipientPK) != vaultRecipientPKLen {
		return 0, 0, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: recipient_pk must be %d bytes", errInvalidVaultRecord, vaultRecipientPKLen)
	}

	if len(input.SeedSalt) != vaultSaltLen {
		return 0, 0, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: seed_salt must be %d bytes", errInvalidVaultRecord, vaultSaltLen)
	}

	if len(input.WrappedSeed) != vaultWrappedKeyLen {
		return 0, 0, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: wrapped_seed must be %d bytes", errInvalidVaultRecord, vaultWrappedKeyLen)
	}

	pkSlot := cloneVaultSlot(input.PasskeySlot)
	recSlot := cloneVaultSlot(input.RecoverySlot)

	if pkSlot.Kind != VaultSlotPasskey || !bytes.Equal(pkSlot.VaultID, input.Expected.VaultID) || pkSlot.Epoch != nextEpoch {
		return 0, 0, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: reset passkey slot must target next epoch", errInvalidVaultSlot)
	}

	if recSlot.Kind != VaultSlotRecovery || !bytes.Equal(recSlot.VaultID, input.Expected.VaultID) || recSlot.Epoch != nextEpoch {
		return 0, 0, VaultSlot{}, VaultSlot{}, fmt.Errorf("%w: reset recovery slot must target next epoch", errInvalidVaultSlot)
	}

	if err := validateVaultSlot(pkSlot); err != nil {
		return 0, 0, VaultSlot{}, VaultSlot{}, err
	}

	if err := validateVaultSlot(recSlot); err != nil {
		return 0, 0, VaultSlot{}, VaultSlot{}, err
	}

	return nextEpoch, nextRevision, pkSlot, recSlot, nil
}

// ResetVaultEpoch atomically deletes dependent vault grant heads/bodies, advances epoch and revision,
// and replaces the wrapped seed and slots.
func (s *SQLiteTokenStore) ResetVaultEpoch(ctx context.Context, input VaultResetInput) (VaultRecord, error) {
	if s == nil || s.db == nil {
		return VaultRecord{}, errNilDatabase
	}

	nextEpoch, nextRevision, pkSlot, recSlot, err := validateVaultResetInput(input)
	if err != nil {
		return VaultRecord{}, err
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, input.Expected.Tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	var updated VaultRecord

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		cur, getErr := sqliteVaultByIDAndOwnerTx(txCtx, conn, input.Expected.VaultID, ownerTag)
		if getErr != nil {
			return getErr
		}

		if cur.Epoch != input.Expected.Epoch || cur.Revision != input.Expected.Revision {
			return errVaultCASConflict
		}

		if _, delGrantsErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_vault_grants WHERE vault_id = ?`,
			input.Expected.VaultID,
		); delGrantsErr != nil {
			return fmt.Errorf("delete vault grant bodies on epoch reset: %w", delGrantsErr)
		}

		if _, delHeadsErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_grant_heads WHERE owner_tag = ? AND mode = 'vault' AND vault_id = ?`,
			ownerTag,
			input.Expected.VaultID,
		); delHeadsErr != nil {
			return fmt.Errorf("delete vault grant heads on epoch reset: %w", delHeadsErr)
		}

		if _, delSlotsErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_vault_slots WHERE vault_id = ?`,
			input.Expected.VaultID,
		); delSlotsErr != nil {
			return fmt.Errorf("delete old vault slots on epoch reset: %w", delSlotsErr)
		}

		res, updErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_vaults
			 SET epoch = ?, revision = ?, recipient_pk = ?, seed_salt = ?, wrapped_seed = ?
			 WHERE vault_id = ? AND owner_tag = ? AND epoch = ? AND revision = ?`,
			nextEpoch,
			nextRevision,
			input.RecipientPK,
			input.SeedSalt,
			input.WrappedSeed,
			input.Expected.VaultID,
			ownerTag,
			input.Expected.Epoch,
			input.Expected.Revision,
		)
		if updErr != nil {
			return fmt.Errorf("update mcp_vaults on epoch reset: %w", updErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check mcp_vaults epoch reset rows: %w", affErr)
		}

		if affected != 1 {
			return errVaultCASConflict
		}

		if insErr := sqliteInsertVaultSlotTx(txCtx, conn, pkSlot); insErr != nil {
			return insErr
		}

		if insErr := sqliteInsertVaultSlotTx(txCtx, conn, recSlot); insErr != nil {
			return insErr
		}

		updated = VaultRecord{
			VaultID:     cloneBytes(input.Expected.VaultID),
			OwnerTag:    cloneBytes(ownerTag),
			Epoch:       nextEpoch,
			Revision:    nextRevision,
			RecipientPK: cloneBytes(input.RecipientPK),
			SeedSalt:    cloneBytes(input.SeedSalt),
			WrappedSeed: cloneBytes(input.WrappedSeed),
		}

		return nil
	})
	if err != nil {
		return VaultRecord{}, err
	}

	return updated, nil
}

func validateVaultGrantExpected(expected VaultGrantExpected) error {
	if err := validateGrantExpected(expected.GrantExpected); err != nil {
		return err
	}

	if expected.Mode != CustodyVault {
		return errVaultGrantModeMismatch
	}

	if len(expected.BlobHash) != grantHashLen {
		return fmt.Errorf("%w: expected blob_hash must be %d bytes", errInvalidGrantHead, grantHashLen)
	}

	if len(expected.BindingHash) != grantHashLen {
		return fmt.Errorf("%w: expected binding_hash must be %d bytes", errInvalidGrantHead, grantHashLen)
	}

	if expected.State == GrantStateLocked {
		return errVaultGrantParentMismatch
	}

	return nil
}

func validateVaultGrantBodyMatchesExpected(expected VaultGrantExpected, body VaultGrantBody) error {
	if !bytes.Equal(body.GrantID, expected.GrantID) ||
		!bytes.Equal(body.VaultID, expected.VaultID) ||
		body.Generation != expected.Generation {
		return errVaultGrantParentMismatch
	}

	return nil
}

func classifySQLiteVaultGrantFailureTx(
	ctx context.Context,
	conn *sql.Conn,
	ownerTag []byte,
	grantID []byte,
) error {
	head, err := sqliteGrantByIDTx(ctx, conn, ownerTag, grantID)
	if err != nil {
		return err
	}

	if head.Mode != CustodyVault {
		return errVaultGrantModeMismatch
	}

	return errVaultGrantParentMismatch
}

func sqliteVaultRecipientMatchesHashTx(
	ctx context.Context,
	conn *sql.Conn,
	ownerTag []byte,
	vaultID []byte,
	epoch int64,
	expectedRecipientHash []byte,
) ([]byte, bool, error) {
	var recipientPK []byte

	err := conn.QueryRowContext(
		ctx,
		`SELECT recipient_pk FROM mcp_vaults WHERE vault_id = ? AND owner_tag = ? AND epoch = ?`,
		vaultID,
		ownerTag,
		epoch,
	).Scan(&recipientPK)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("query vault recipient_pk: %w", err)
	}

	pkHash := sha256.Sum256(recipientPK)
	if !bytes.Equal(pkHash[:], expectedRecipientHash) {
		return nil, false, nil
	}

	return recipientPK, true, nil
}

// CreatePendingVaultGrant atomically inserts both a pending vault-mode grant head and its sealed grant body
// inside a single SQLite IMMEDIATE transaction so enrollment never leaves an orphaned head without a body.
func (s *SQLiteTokenStore) CreatePendingVaultGrant(
	ctx context.Context,
	tenant TenantKey,
	account string,
	head GrantHead,
	body VaultGrantBody,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return GrantHead{}, err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return GrantHead{}, ErrMissingAccount
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, normTenant)
	if err != nil {
		return GrantHead{}, err
	}

	accountTag, err := computeGrantAccountTag(s.grantAccountTagKey, normAccount)
	if err != nil {
		return GrantHead{}, err
	}

	preparedHead := cloneGrantHead(head)
	if len(preparedHead.OwnerTag) > 0 && !bytes.Equal(preparedHead.OwnerTag, ownerTag) {
		return GrantHead{}, fmt.Errorf("%w: owner_tag mismatch", errInvalidGrantHead)
	}

	if len(preparedHead.AccountTag) > 0 && !bytes.Equal(preparedHead.AccountTag, accountTag) {
		return GrantHead{}, fmt.Errorf("%w: account_tag mismatch", errInvalidGrantHead)
	}

	preparedHead.OwnerTag = ownerTag
	preparedHead.AccountTag = accountTag

	if preparedHead.Mode != CustodyVault {
		return GrantHead{}, errVaultGrantModeMismatch
	}

	if preparedHead.State != GrantStatePending {
		return GrantHead{}, fmt.Errorf("%w: initial vault grant head must be pending", errInvalidGrantTransition)
	}

	if preparedHead.Generation != 1 {
		return GrantHead{}, fmt.Errorf("%w: initial vault grant generation must be 1", errInvalidGrantHead)
	}

	if preparedHead.Revision == 0 {
		preparedHead.Revision = 1
	} else if preparedHead.Revision != 1 {
		return GrantHead{}, fmt.Errorf("%w: initial vault grant revision must be 1", errInvalidGrantHead)
	}

	if valErr := validateGrantHead(preparedHead); valErr != nil {
		return GrantHead{}, valErr
	}

	preparedBody := cloneVaultGrantBody(body)
	if valErr := validateVaultGrantBody(preparedBody); valErr != nil {
		return GrantHead{}, valErr
	}

	if !bytes.Equal(preparedBody.GrantID, preparedHead.GrantID) ||
		!bytes.Equal(preparedBody.VaultID, preparedHead.VaultID) ||
		preparedBody.Generation != preparedHead.Generation {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	blobHash := sha256.Sum256(preparedBody.Blob)
	if !bytes.Equal(blobHash[:], preparedHead.BlobHash) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if dlErr := validateGrantCreationDeadlines(s.now(), preparedHead.ExpiresAt, preparedHead.PendingUntil); dlErr != nil {
			return dlErr
		}

		recipientPK, pkMatched, pkErr := sqliteVaultRecipientMatchesHashTx(
			txCtx,
			conn,
			ownerTag,
			preparedHead.VaultID,
			preparedHead.Epoch,
			preparedHead.RecipientHash,
		)
		if pkErr != nil {
			return pkErr
		}

		if !pkMatched {
			return errVaultGrantParentMismatch
		}

		var sharedMarker int

		sharedErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_provider_tokens
			 WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?
			 LIMIT 1`,
			normTenant.Issuer,
			normTenant.Subject,
			string(preparedHead.Provider),
			normAccount,
		).Scan(&sharedMarker)
		if sharedErr == nil {
			return errCustodyModeConflict
		}

		if !errors.Is(sharedErr, sql.ErrNoRows) {
			return fmt.Errorf("check shared credential conflict: %w", sharedErr)
		}

		var dupMarker int

		dupIDErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_grant_heads WHERE grant_id = ? LIMIT 1`,
			preparedHead.GrantID,
		).Scan(&dupMarker)
		if dupIDErr == nil {
			return errGrantAlreadyExists
		}

		if !errors.Is(dupIDErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate grant_id: %w", dupIDErr)
		}

		dupAccErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_grant_heads WHERE owner_tag = ? AND provider = ? AND account_tag = ? LIMIT 1`,
			preparedHead.OwnerTag,
			string(preparedHead.Provider),
			preparedHead.AccountTag,
		).Scan(&dupMarker)
		if dupAccErr == nil {
			return errGrantAlreadyExists
		}

		if !errors.Is(dupAccErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate account grant head: %w", dupAccErr)
		}

		dupBodyErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vault_grants WHERE grant_id = ? LIMIT 1`,
			preparedBody.GrantID,
		).Scan(&dupMarker)
		if dupBodyErr == nil {
			return errVaultGrantAlreadyExists
		}

		if !errors.Is(dupBodyErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate vault grant body: %w", dupBodyErr)
		}

		const insertHeadSQL = `
		INSERT INTO mcp_grant_heads (
			grant_id, owner_tag, account_tag, provider, mode, vault_id, epoch,
			recipient_hash, generation, blob_hash, binding_hash, expires_at,
			state, pending_until, revision
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

		headRes, headErr := conn.ExecContext(
			txCtx,
			insertHeadSQL,
			preparedHead.GrantID,
			preparedHead.OwnerTag,
			preparedHead.AccountTag,
			string(preparedHead.Provider),
			string(preparedHead.Mode),
			sqliteVaultIDArg(preparedHead.Mode, preparedHead.VaultID),
			preparedHead.Epoch,
			preparedHead.RecipientHash,
			preparedHead.Generation,
			preparedHead.BlobHash,
			preparedHead.BindingHash,
			preparedHead.ExpiresAt,
			string(preparedHead.State),
			sqlitePendingUntilArg(preparedHead.PendingUntil),
			preparedHead.Revision,
		)
		if headErr != nil {
			return fmt.Errorf("insert mcp_grant_heads: %w", headErr)
		}

		headAffected, affErr := headRes.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check inserted vault grant head rows: %w", affErr)
		}

		if headAffected != 1 {
			return fmt.Errorf("%w: unexpected head insert count %d", errInvalidGrantHead, headAffected)
		}

		const insertBodySQL = `
		INSERT INTO mcp_vault_grants (grant_id, vault_id, generation, blob, signer_id, receipt)
		SELECT h.grant_id, h.vault_id, h.generation, ?, ?, ?
		FROM mcp_grant_heads AS h
		JOIN mcp_vaults AS v ON v.vault_id = h.vault_id AND v.owner_tag = h.owner_tag
		WHERE h.grant_id = ?
		  AND h.owner_tag = ?
		  AND h.provider = ?
		  AND h.mode = 'vault'
		  AND h.vault_id = ?
		  AND h.epoch = ?
		  AND v.epoch = ?
		  AND h.recipient_hash = ?
		  AND v.recipient_pk = ?
		  AND h.generation = ?
		  AND h.state = 'pending'
		  AND h.revision = ?
		  AND h.blob_hash = ?
		  AND h.binding_hash = ?`

		bodyRes, bodyErr := conn.ExecContext(
			txCtx,
			insertBodySQL,
			preparedBody.Blob,
			preparedBody.SignerID,
			preparedBody.Receipt,
			preparedHead.GrantID,
			ownerTag,
			string(preparedHead.Provider),
			preparedHead.VaultID,
			preparedHead.Epoch,
			preparedHead.Epoch,
			preparedHead.RecipientHash,
			recipientPK,
			preparedHead.Generation,
			preparedHead.Revision,
			preparedHead.BlobHash,
			preparedHead.BindingHash,
		)
		if bodyErr != nil {
			return fmt.Errorf("insert mcp_vault_grants: %w", bodyErr)
		}

		bodyAffected, bodyAffErr := bodyRes.RowsAffected()
		if bodyAffErr != nil {
			return fmt.Errorf("check inserted vault grant body rows: %w", bodyAffErr)
		}

		if bodyAffected != 1 {
			return errVaultGrantParentMismatch
		}

		return nil
	})
	if err != nil {
		return GrantHead{}, err
	}

	return preparedHead, nil
}

// CommitVaultGrantReplacement atomically transitions an exchanging vault-mode grant head directly
// to current at generation+1 AND updates the matching mcp_vault_grants body inside one SQLite
// IMMEDIATE transaction. Any failure rolls back both tables so head and body never diverge.
func (s *SQLiteTokenStore) CommitVaultGrantReplacement(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
	nextExpiresAt int64,
	body VaultGrantBody,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.Mode != CustodyVault {
		return GrantHead{}, errVaultGrantModeMismatch
	}

	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: commit vault replacement requires exchanging state", errInvalidGrantTransition)
	}

	if nextGeneration != expected.Generation+1 {
		return GrantHead{}, fmt.Errorf("%w: next generation must increment by 1", errInvalidGrantTransition)
	}

	if len(nextBlobHash) != grantHashLen || len(nextBindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: replacement requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	if nextExpiresAt <= 0 {
		return GrantHead{}, fmt.Errorf("%w: replacement requires positive expires_at", errInvalidGrantHead)
	}

	preparedBody := cloneVaultGrantBody(body)
	if err := validateVaultGrantBody(preparedBody); err != nil {
		return GrantHead{}, err
	}

	if !bytes.Equal(preparedBody.GrantID, expected.GrantID) ||
		!bytes.Equal(preparedBody.VaultID, expected.VaultID) ||
		preparedBody.Generation != nextGeneration {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	blobHash := sha256.Sum256(preparedBody.Blob)
	if !bytes.Equal(blobHash[:], nextBlobHash) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	var updated GrantHead

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		nowSec := s.now().Unix()

		cur, curErr := sqliteGrantByIDOnlyTx(txCtx, conn, expected.GrantID)
		if curErr != nil {
			return curErr
		}

		if cur.Mode != CustodyVault {
			return errVaultGrantModeMismatch
		}

		if !grantHeadMatchesExpected(cur, ownerTag, expected) {
			return errGrantCASConflict
		}

		if cur.ExpiresAt <= nowSec {
			return errGrantExpired
		}

		if nextExpiresAt > cur.ExpiresAt {
			return fmt.Errorf("%w: replacement expires_at cannot extend existing grant", errInvalidGrantHead)
		}

		if nextExpiresAt <= nowSec {
			return errGrantExpired
		}

		recipientPK, pkMatched, pkErr := sqliteVaultRecipientMatchesHashTx(
			txCtx,
			conn,
			ownerTag,
			expected.VaultID,
			expected.Epoch,
			expected.RecipientHash,
		)
		if pkErr != nil {
			return pkErr
		}

		if !pkMatched {
			return errVaultGrantParentMismatch
		}

		var existingGen int64

		exErr := conn.QueryRowContext(
			txCtx,
			`SELECT generation FROM mcp_vault_grants WHERE grant_id = ? AND vault_id = ?`,
			expected.GrantID,
			expected.VaultID,
		).Scan(&existingGen)
		if errors.Is(exErr, sql.ErrNoRows) {
			return errVaultGrantNotFound
		}

		if exErr != nil {
			return fmt.Errorf("inspect existing vault grant body: %w", exErr)
		}

		if existingGen != expected.Generation {
			return errVaultCASConflict
		}

		const updateHeadSQL = `
		UPDATE mcp_grant_heads
		SET generation = ?, blob_hash = ?, binding_hash = ?, expires_at = ?,
		    state = 'current', pending_until = NULL, revision = revision + 1
		WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = 'vault'
		  AND vault_id = ? AND epoch = ? AND recipient_hash = ?
		  AND generation = ? AND state = 'exchanging' AND revision = ?
		  AND expires_at > ? AND expires_at >= ?`

		headRes, headErr := conn.ExecContext(
			txCtx,
			updateHeadSQL,
			nextGeneration,
			nextBlobHash,
			nextBindingHash,
			nextExpiresAt,
			expected.GrantID,
			ownerTag,
			string(expected.Provider),
			expected.VaultID,
			expected.Epoch,
			expected.RecipientHash,
			expected.Generation,
			expected.Revision,
			nowSec,
			nextExpiresAt,
		)
		if headErr != nil {
			return fmt.Errorf("commit rotated vault grant head: %w", headErr)
		}

		headAffected, headAffErr := headRes.RowsAffected()
		if headAffErr != nil {
			return fmt.Errorf("check rotated vault grant head rows: %w", headAffErr)
		}

		if headAffected != 1 {
			return errGrantCASConflict
		}

		const updateBodySQL = `
		UPDATE mcp_vault_grants
		SET generation = ?, blob = ?, signer_id = ?, receipt = ?
		WHERE grant_id = ?
		  AND vault_id = ?
		  AND generation = ?
		  AND EXISTS (
			SELECT 1
			FROM mcp_grant_heads AS h
			JOIN mcp_vaults AS v ON v.vault_id = h.vault_id AND v.owner_tag = h.owner_tag
			WHERE h.grant_id = mcp_vault_grants.grant_id
			  AND h.owner_tag = ?
			  AND h.provider = ?
			  AND h.mode = 'vault'
			  AND h.vault_id = mcp_vault_grants.vault_id
			  AND h.epoch = ?
			  AND v.epoch = ?
			  AND h.recipient_hash = ?
			  AND v.recipient_pk = ?
			  AND h.generation = ?
			  AND h.state = 'current'
			  AND h.revision = ?
			  AND h.blob_hash = ?
			  AND h.binding_hash = ?
		  )`

		bodyRes, bodyErr := conn.ExecContext(
			txCtx,
			updateBodySQL,
			preparedBody.Generation,
			preparedBody.Blob,
			preparedBody.SignerID,
			preparedBody.Receipt,
			expected.GrantID,
			expected.VaultID,
			expected.Generation,
			ownerTag,
			string(expected.Provider),
			expected.Epoch,
			expected.Epoch,
			expected.RecipientHash,
			recipientPK,
			nextGeneration,
			expected.Revision+1,
			nextBlobHash,
			nextBindingHash,
		)
		if bodyErr != nil {
			return fmt.Errorf("commit rotated vault grant body: %w", bodyErr)
		}

		bodyAffected, bodyAffErr := bodyRes.RowsAffected()
		if bodyAffErr != nil {
			return fmt.Errorf("check rotated vault grant body rows: %w", bodyAffErr)
		}

		if bodyAffected != 1 {
			return errVaultCASConflict
		}

		var getErr error

		updated, getErr = sqliteGrantByIDTx(txCtx, conn, ownerTag, expected.GrantID)

		return getErr
	})
	if err != nil {
		return GrantHead{}, err
	}

	return updated, nil
}

// PutVaultGrant inserts a sealed grant body only when the parent vault-mode grant head,
// state/version tuple, exact blob and binding digests, and enrolled vault recipient public key hash match atomically.
func (s *SQLiteTokenStore) PutVaultGrant(
	ctx context.Context,
	expected VaultGrantExpected,
	body VaultGrantBody,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if err := validateVaultGrantExpected(expected); err != nil {
		return err
	}

	prepared := cloneVaultGrantBody(body)
	if err := validateVaultGrantBody(prepared); err != nil {
		return err
	}

	if err := validateVaultGrantBodyMatchesExpected(expected, prepared); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	blobHash := sha256.Sum256(prepared.Blob)

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		var exists int

		exErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vault_grants WHERE grant_id = ? LIMIT 1`,
			prepared.GrantID,
		).Scan(&exists)
		if exErr == nil {
			return errVaultGrantAlreadyExists
		}

		if !errors.Is(exErr, sql.ErrNoRows) {
			return fmt.Errorf("check existing vault grant body: %w", exErr)
		}

		if !bytes.Equal(blobHash[:], expected.BlobHash) {
			return classifySQLiteVaultGrantFailureTx(txCtx, conn, ownerTag, prepared.GrantID)
		}

		recipientPK, pkMatched, pkErr := sqliteVaultRecipientMatchesHashTx(
			txCtx,
			conn,
			ownerTag,
			expected.VaultID,
			expected.Epoch,
			expected.RecipientHash,
		)
		if pkErr != nil {
			return pkErr
		}

		if !pkMatched {
			return classifySQLiteVaultGrantFailureTx(txCtx, conn, ownerTag, prepared.GrantID)
		}

		const insertSQL = `
		INSERT INTO mcp_vault_grants (grant_id, vault_id, generation, blob, signer_id, receipt)
		SELECT h.grant_id, h.vault_id, h.generation, ?, ?, ?
		FROM mcp_grant_heads AS h
		JOIN mcp_vaults AS v ON v.vault_id = h.vault_id AND v.owner_tag = h.owner_tag
		WHERE h.grant_id = ?
		  AND h.owner_tag = ?
		  AND h.provider = ?
		  AND h.mode = 'vault'
		  AND h.vault_id = ?
		  AND h.epoch = ?
		  AND v.epoch = ?
		  AND h.recipient_hash = ?
		  AND v.recipient_pk = ?
		  AND h.generation = ?
		  AND h.state = ?
		  AND h.state != 'locked'
		  AND h.revision = ?
		  AND h.blob_hash = ?
		  AND h.binding_hash = ?`

		res, execErr := conn.ExecContext(
			txCtx,
			insertSQL,
			prepared.Blob,
			prepared.SignerID,
			prepared.Receipt,
			expected.GrantID,
			ownerTag,
			string(expected.Provider),
			expected.VaultID,
			expected.Epoch,
			expected.Epoch,
			expected.RecipientHash,
			recipientPK,
			expected.Generation,
			string(expected.State),
			expected.Revision,
			expected.BlobHash,
			expected.BindingHash,
		)
		if execErr != nil {
			return fmt.Errorf("insert mcp_vault_grants: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check inserted mcp_vault_grants rows: %w", affErr)
		}

		if affected != 1 {
			return classifySQLiteVaultGrantFailureTx(txCtx, conn, ownerTag, prepared.GrantID)
		}

		return nil
	})
}

// UpdateVaultGrant replaces an existing vault-mode sealed grant body when it atomically matches
// the full expected parent head state/version tuple, exact blob and binding digests, previous body generation, and recipient key hash.
func (s *SQLiteTokenStore) UpdateVaultGrant(
	ctx context.Context,
	expected VaultGrantExpected,
	expectedPrevGeneration int64,
	body VaultGrantBody,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if err := validateVaultGrantExpected(expected); err != nil {
		return err
	}

	if expectedPrevGeneration <= 0 {
		return fmt.Errorf("%w: expected previous generation must be positive", errInvalidVaultGrantBody)
	}

	prepared := cloneVaultGrantBody(body)
	if err := validateVaultGrantBody(prepared); err != nil {
		return err
	}

	if err := validateVaultGrantBodyMatchesExpected(expected, prepared); err != nil {
		return err
	}

	if prepared.Generation <= expectedPrevGeneration {
		return fmt.Errorf("%w: new generation must exceed previous generation", errInvalidVaultGrantBody)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	blobHash := sha256.Sum256(prepared.Blob)

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		recipientPK, pkMatched, pkErr := sqliteVaultRecipientMatchesHashTx(
			txCtx,
			conn,
			ownerTag,
			expected.VaultID,
			expected.Epoch,
			expected.RecipientHash,
		)
		if pkErr != nil {
			return pkErr
		}

		if !pkMatched || !bytes.Equal(blobHash[:], expected.BlobHash) {
			var existingGen int64
			if exErr := conn.QueryRowContext(
				txCtx,
				`SELECT generation FROM mcp_vault_grants WHERE grant_id = ?`,
				prepared.GrantID,
			).Scan(&existingGen); errors.Is(exErr, sql.ErrNoRows) {
				head, headErr := sqliteGrantByIDTx(txCtx, conn, ownerTag, prepared.GrantID)
				if headErr == nil && head.Mode != CustodyVault {
					return errVaultGrantModeMismatch
				}

				return errVaultGrantNotFound
			} else if exErr != nil {
				return fmt.Errorf("inspect existing vault grant body: %w", exErr)
			}

			if existingGen != expectedPrevGeneration {
				return errVaultCASConflict
			}

			return classifySQLiteVaultGrantFailureTx(txCtx, conn, ownerTag, prepared.GrantID)
		}

		const updateSQL = `
		UPDATE mcp_vault_grants
		SET generation = ?, blob = ?, signer_id = ?, receipt = ?
		WHERE grant_id = ?
		  AND vault_id = ?
		  AND generation = ?
		  AND EXISTS (
			SELECT 1
			FROM mcp_grant_heads AS h
			JOIN mcp_vaults AS v ON v.vault_id = h.vault_id AND v.owner_tag = h.owner_tag
			WHERE h.grant_id = mcp_vault_grants.grant_id
			  AND h.owner_tag = ?
			  AND h.provider = ?
			  AND h.mode = 'vault'
			  AND h.vault_id = mcp_vault_grants.vault_id
			  AND h.epoch = ?
			  AND v.epoch = ?
			  AND h.recipient_hash = ?
			  AND v.recipient_pk = ?
			  AND h.generation = ?
			  AND h.state = ?
			  AND h.state != 'locked'
			  AND h.revision = ?
			  AND h.blob_hash = ?
			  AND h.binding_hash = ?
		  )`

		res, execErr := conn.ExecContext(
			txCtx,
			updateSQL,
			prepared.Generation,
			prepared.Blob,
			prepared.SignerID,
			prepared.Receipt,
			expected.GrantID,
			expected.VaultID,
			expectedPrevGeneration,
			ownerTag,
			string(expected.Provider),
			expected.Epoch,
			expected.Epoch,
			expected.RecipientHash,
			recipientPK,
			expected.Generation,
			string(expected.State),
			expected.Revision,
			expected.BlobHash,
			expected.BindingHash,
		)
		if execErr != nil {
			return fmt.Errorf("update mcp_vault_grants: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check updated mcp_vault_grants rows: %w", affErr)
		}

		if affected == 1 {
			return nil
		}

		var existingGen int64

		exErr := conn.QueryRowContext(
			txCtx,
			`SELECT generation FROM mcp_vault_grants WHERE grant_id = ?`,
			prepared.GrantID,
		).Scan(&existingGen)
		if errors.Is(exErr, sql.ErrNoRows) {
			head, headErr := sqliteGrantByIDTx(txCtx, conn, ownerTag, prepared.GrantID)
			if headErr == nil && head.Mode != CustodyVault {
				return errVaultGrantModeMismatch
			}

			return errVaultGrantNotFound
		}

		if exErr != nil {
			return fmt.Errorf("inspect existing vault grant body: %w", exErr)
		}

		if existingGen != expectedPrevGeneration {
			return errVaultCASConflict
		}

		return classifySQLiteVaultGrantFailureTx(txCtx, conn, ownerTag, prepared.GrantID)
	})
}

// GetVaultGrant fetches and verifies a vault-mode grant body against its authoritative head,
// active vault epoch, and enrolled vault recipient public key digest.
func (s *SQLiteTokenStore) GetVaultGrant(ctx context.Context, tenant TenantKey, grantID []byte) (VaultGrantBody, error) {
	if s == nil || s.db == nil {
		return VaultGrantBody{}, errNilDatabase
	}

	if len(grantID) != grantIDLen {
		return VaultGrantBody{}, fmt.Errorf("%w: grant_id must be %d bytes", errInvalidVaultGrantBody, grantIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return VaultGrantBody{}, err
	}

	var out VaultGrantBody

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		const querySQL = `
		SELECT g.grant_id, g.vault_id, g.generation, g.blob, g.signer_id, g.receipt,
		       h.blob_hash, h.recipient_hash, h.binding_hash, v.recipient_pk
		FROM mcp_vault_grants AS g
		JOIN mcp_grant_heads AS h ON h.grant_id = g.grant_id
		JOIN mcp_vaults AS v ON v.vault_id = h.vault_id AND v.owner_tag = h.owner_tag
		WHERE g.grant_id = ?
		  AND h.owner_tag = ?
		  AND h.mode = 'vault'
		  AND g.vault_id = h.vault_id
		  AND h.epoch = v.epoch
		  AND g.generation = h.generation`

		var (
			body                  VaultGrantBody
			expectedBlobHash      []byte
			expectedRecipientHash []byte
			bindingHash           []byte
			recipientPK           []byte
		)

		scanErr := conn.QueryRowContext(txCtx, querySQL, grantID, ownerTag).Scan(
			&body.GrantID,
			&body.VaultID,
			&body.Generation,
			&body.Blob,
			&body.SignerID,
			&body.Receipt,
			&expectedBlobHash,
			&expectedRecipientHash,
			&bindingHash,
			&recipientPK,
		)
		if scanErr != nil {
			if errors.Is(scanErr, sql.ErrNoRows) {
				return errVaultGrantNotFound
			}

			return fmt.Errorf("query mcp_vault_grants: %w", scanErr)
		}

		if valErr := validateVaultGrantBody(body); valErr != nil {
			return valErr
		}

		actualBlobHash := sha256.Sum256(body.Blob)
		actualRecipientHash := sha256.Sum256(recipientPK)

		if !bytes.Equal(actualBlobHash[:], expectedBlobHash) ||
			!bytes.Equal(actualRecipientHash[:], expectedRecipientHash) ||
			len(bindingHash) != grantHashLen {
			return errVaultGrantParentMismatch
		}

		out = cloneVaultGrantBody(body)

		return nil
	})
	if err != nil {
		return VaultGrantBody{}, err
	}

	return out, nil
}

// DeleteVaultGrant atomically removes a vault-mode grant body only when the parent grant head,
// exact blob and binding digests, non-locked state, and body generation match the expected version tuple.
func (s *SQLiteTokenStore) DeleteVaultGrant(ctx context.Context, expected VaultGrantExpected) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if err := validateVaultGrantExpected(expected); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		const deleteSQL = `
		DELETE FROM mcp_vault_grants
		WHERE grant_id = ?
		  AND vault_id = ?
		  AND generation = ?
		  AND EXISTS (
			SELECT 1
			FROM mcp_grant_heads AS h
			JOIN mcp_vaults AS v ON v.vault_id = h.vault_id AND v.owner_tag = h.owner_tag
			WHERE h.grant_id = mcp_vault_grants.grant_id
			  AND h.owner_tag = ?
			  AND h.provider = ?
			  AND h.mode = 'vault'
			  AND h.vault_id = ?
			  AND h.epoch = ?
			  AND v.epoch = ?
			  AND h.recipient_hash = ?
			  AND h.generation = ?
			  AND h.state = ?
			  AND h.state != 'locked'
			  AND h.revision = ?
			  AND h.blob_hash = ?
			  AND h.binding_hash = ?
		  )`

		res, execErr := conn.ExecContext(
			txCtx,
			deleteSQL,
			expected.GrantID,
			expected.VaultID,
			expected.Generation,
			ownerTag,
			string(expected.Provider),
			expected.VaultID,
			expected.Epoch,
			expected.Epoch,
			expected.RecipientHash,
			expected.Generation,
			string(expected.State),
			expected.Revision,
			expected.BlobHash,
			expected.BindingHash,
		)
		if execErr != nil {
			return fmt.Errorf("delete mcp_vault_grants: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check deleted mcp_vault_grants rows: %w", affErr)
		}

		if affected == 1 {
			return nil
		}

		var exists int

		exErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_vault_grants WHERE grant_id = ? LIMIT 1`,
			expected.GrantID,
		).Scan(&exists)
		if errors.Is(exErr, sql.ErrNoRows) {
			return errVaultGrantNotFound
		}

		if exErr != nil {
			return fmt.Errorf("inspect vault grant body after delete miss: %w", exErr)
		}

		head, headErr := sqliteGrantByIDTx(txCtx, conn, ownerTag, expected.GrantID)
		if headErr != nil {
			if errors.Is(headErr, errGrantNotFound) {
				return errVaultGrantNotFound
			}

			return headErr
		}

		if head.Mode != CustodyVault {
			return errVaultGrantModeMismatch
		}

		return errVaultCASConflict
	})
}

func makeMemoryVaultSlotKey(kind VaultSlotKind, slotID []byte) string {
	return string(kind) + ":" + hex.EncodeToString(slotID)
}

// CreateVault atomically inserts a vault and its initial passkey and recovery slots in memory.
func (m *MemoryTokenStore) CreateVault(
	ctx context.Context,
	tenant TenantKey,
	vault VaultRecord,
	passkeySlot VaultSlot,
	recoverySlot VaultSlot,
) (VaultRecord, error) {
	if err := ctx.Err(); err != nil {
		return VaultRecord{}, fmt.Errorf("create memory vault: %w", err)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	preparedVault, pkSlot, recSlot, err := prepareInitialVaultInputs(ownerTag, vault, passkeySlot, recoverySlot)
	if err != nil {
		return VaultRecord{}, err
	}

	vaultKey := hex.EncodeToString(preparedVault.VaultID)
	ownerKey := hex.EncodeToString(ownerTag)

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.vaultByOwner[ownerKey]; exists {
		return VaultRecord{}, errVaultAlreadyExists
	}

	if _, exists := m.vaults[vaultKey]; exists {
		return VaultRecord{}, errVaultAlreadyExists
	}

	m.vaults[vaultKey] = preparedVault
	m.vaultByOwner[ownerKey] = vaultKey
	m.vaultSlots[vaultKey] = map[string]VaultSlot{
		makeMemoryVaultSlotKey(pkSlot.Kind, pkSlot.SlotID):   pkSlot,
		makeMemoryVaultSlotKey(recSlot.Kind, recSlot.SlotID): recSlot,
	}

	return cloneVaultRecord(preparedVault), nil
}

// GetVaultByOwner fetches and validates the tenant's browser vault from memory.
func (m *MemoryTokenStore) GetVaultByOwner(ctx context.Context, tenant TenantKey) (VaultRecord, error) {
	if err := ctx.Err(); err != nil {
		return VaultRecord{}, fmt.Errorf("get memory vault: %w", err)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	ownerKey := hex.EncodeToString(ownerTag)

	m.mu.RLock()
	vaultKey, ok := m.vaultByOwner[ownerKey]

	var rec VaultRecord
	if ok {
		rec, ok = m.vaults[vaultKey]
	}

	m.mu.RUnlock()

	if !ok || !bytes.Equal(rec.OwnerTag, ownerTag) {
		return VaultRecord{}, errVaultNotFound
	}

	if valErr := validateVaultRecord(rec); valErr != nil {
		return VaultRecord{}, valErr
	}

	return cloneVaultRecord(rec), nil
}

// GetVaultSlots returns all validated slots for the owner's vault from memory in deterministic order.
func (m *MemoryTokenStore) GetVaultSlots(ctx context.Context, tenant TenantKey, vaultID []byte) ([]VaultSlot, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("get memory vault slots: %w", err)
	}

	if len(vaultID) != vaultIDLen {
		return nil, fmt.Errorf("%w: vault_id must be %d bytes", errInvalidVaultRecord, vaultIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return nil, err
	}

	vaultKey := hex.EncodeToString(vaultID)

	m.mu.RLock()

	vault, ok := m.vaults[vaultKey]
	if !ok || !bytes.Equal(vault.OwnerTag, ownerTag) {
		m.mu.RUnlock()
		return nil, errVaultNotFound
	}

	slotMap := m.vaultSlots[vaultKey]
	out := make([]VaultSlot, 0, len(slotMap))

	for _, slot := range slotMap {
		if valErr := validateVaultSlot(slot); valErr != nil {
			m.mu.RUnlock()
			return nil, valErr
		}

		if !bytes.Equal(slot.VaultID, vault.VaultID) || slot.Epoch != vault.Epoch {
			m.mu.RUnlock()
			return nil, fmt.Errorf("%w: slot epoch %d does not match vault epoch %d", errInvalidVaultSlot, slot.Epoch, vault.Epoch)
		}

		out = append(out, cloneVaultSlot(slot))
	}

	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return strings.Compare(string(out[i].Kind), string(out[j].Kind)) < 0
		}

		return bytes.Compare(out[i].SlotID, out[j].SlotID) < 0
	})

	return out, nil
}

// AddVaultSlot appends a slot to a memory vault under strict CAS, bumping revision only.
func (m *MemoryTokenStore) AddVaultSlot(ctx context.Context, expected VaultExpected, slot VaultSlot) (VaultRecord, error) {
	if err := ctx.Err(); err != nil {
		return VaultRecord{}, fmt.Errorf("add memory vault slot: %w", err)
	}

	if err := validateVaultExpected(expected); err != nil {
		return VaultRecord{}, err
	}

	preparedSlot := cloneVaultSlot(slot)
	if err := validateVaultSlot(preparedSlot); err != nil {
		return VaultRecord{}, err
	}

	if !bytes.Equal(preparedSlot.VaultID, expected.VaultID) || preparedSlot.Epoch != expected.Epoch {
		return VaultRecord{}, fmt.Errorf("%w: slot vault_id or epoch does not match expected vault", errInvalidVaultSlot)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	vaultKey := hex.EncodeToString(expected.VaultID)
	slotKey := makeMemoryVaultSlotKey(preparedSlot.Kind, preparedSlot.SlotID)

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.vaults[vaultKey]
	if !ok || !bytes.Equal(cur.OwnerTag, ownerTag) {
		return VaultRecord{}, errVaultNotFound
	}

	if cur.Epoch != expected.Epoch || cur.Revision != expected.Revision {
		return VaultRecord{}, errVaultCASConflict
	}

	slots := m.vaultSlots[vaultKey]
	if slots == nil {
		slots = make(map[string]VaultSlot)
		m.vaultSlots[vaultKey] = slots
	}

	if preparedSlot.Kind == VaultSlotRecovery {
		for _, existing := range slots {
			if existing.Kind == VaultSlotRecovery {
				return VaultRecord{}, errVaultRecoverySlotConflict
			}
		}
	}

	if _, dup := slots[slotKey]; dup {
		return VaultRecord{}, errVaultSlotAlreadyExists
	}

	slots[slotKey] = preparedSlot
	cur.Revision++
	m.vaults[vaultKey] = cur

	return cloneVaultRecord(cur), nil
}

// RemoveVaultSlot deletes a slot from a memory vault under strict CAS, refusing to delete the last slot.
func (m *MemoryTokenStore) RemoveVaultSlot(
	ctx context.Context,
	expected VaultExpected,
	kind VaultSlotKind,
	slotID []byte,
) (VaultRecord, error) {
	if err := ctx.Err(); err != nil {
		return VaultRecord{}, fmt.Errorf("remove memory vault slot: %w", err)
	}

	if err := validateVaultExpected(expected); err != nil {
		return VaultRecord{}, err
	}

	if err := kind.Validate(); err != nil {
		return VaultRecord{}, err
	}

	if len(slotID) == 0 || len(slotID) > vaultMaxSlotIDLen {
		return VaultRecord{}, fmt.Errorf("%w: slot_id length must be between 1 and %d bytes", errInvalidVaultSlot, vaultMaxSlotIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	vaultKey := hex.EncodeToString(expected.VaultID)
	slotKey := makeMemoryVaultSlotKey(kind, slotID)

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.vaults[vaultKey]
	if !ok || !bytes.Equal(cur.OwnerTag, ownerTag) {
		return VaultRecord{}, errVaultNotFound
	}

	if cur.Epoch != expected.Epoch || cur.Revision != expected.Revision {
		return VaultRecord{}, errVaultCASConflict
	}

	slots := m.vaultSlots[vaultKey]
	if _, exists := slots[slotKey]; !exists {
		return VaultRecord{}, errVaultSlotNotFound
	}

	if len(slots) <= 1 {
		return VaultRecord{}, errVaultLastSlot
	}

	delete(slots, slotKey)

	cur.Revision++
	m.vaults[vaultKey] = cur

	return cloneVaultRecord(cur), nil
}

// ResetVaultEpoch atomically removes dependent vault grant heads/bodies, advances epoch/revision, and swaps slots in memory.
func (m *MemoryTokenStore) ResetVaultEpoch(ctx context.Context, input VaultResetInput) (VaultRecord, error) {
	if err := ctx.Err(); err != nil {
		return VaultRecord{}, fmt.Errorf("reset memory vault epoch: %w", err)
	}

	nextEpoch, nextRevision, pkSlot, recSlot, err := validateVaultResetInput(input)
	if err != nil {
		return VaultRecord{}, err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, input.Expected.Tenant)
	if err != nil {
		return VaultRecord{}, err
	}

	vaultKey := hex.EncodeToString(input.Expected.VaultID)

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.vaults[vaultKey]
	if !ok || !bytes.Equal(cur.OwnerTag, ownerTag) {
		return VaultRecord{}, errVaultNotFound
	}

	if cur.Epoch != input.Expected.Epoch || cur.Revision != input.Expected.Revision {
		return VaultRecord{}, errVaultCASConflict
	}

	for idKey, body := range m.vaultGrants {
		if bytes.Equal(body.VaultID, input.Expected.VaultID) {
			delete(m.vaultGrants, idKey)
		}
	}

	for idKey, head := range m.grants {
		if head.Mode == CustodyVault && bytes.Equal(head.OwnerTag, ownerTag) && bytes.Equal(head.VaultID, input.Expected.VaultID) {
			delete(m.grants, idKey)
			delete(m.grantByAccount, makeMemoryGrantAccountKey(head.OwnerTag, head.Provider, head.AccountTag))
			delete(m.vaultGrants, idKey)
		}
	}

	updated := VaultRecord{
		VaultID:     cloneBytes(input.Expected.VaultID),
		OwnerTag:    cloneBytes(ownerTag),
		Epoch:       nextEpoch,
		Revision:    nextRevision,
		RecipientPK: cloneBytes(input.RecipientPK),
		SeedSalt:    cloneBytes(input.SeedSalt),
		WrappedSeed: cloneBytes(input.WrappedSeed),
	}

	m.vaults[vaultKey] = updated
	m.vaultSlots[vaultKey] = map[string]VaultSlot{
		makeMemoryVaultSlotKey(pkSlot.Kind, pkSlot.SlotID):   pkSlot,
		makeMemoryVaultSlotKey(recSlot.Kind, recSlot.SlotID): recSlot,
	}

	return cloneVaultRecord(updated), nil
}

func (m *MemoryTokenStore) verifyMemoryVaultGrantParentLocked(
	ownerTag []byte,
	expected VaultGrantExpected,
	body VaultGrantBody,
	blobHash [sha256.Size]byte,
) error {
	grantKey := hex.EncodeToString(body.GrantID)

	head, ok := m.grants[grantKey]
	if !ok || !bytes.Equal(head.OwnerTag, ownerTag) {
		return errGrantNotFound
	}

	if head.Mode != CustodyVault {
		return errVaultGrantModeMismatch
	}

	vaultKey := hex.EncodeToString(body.VaultID)

	vault, vOK := m.vaults[vaultKey]
	if !vOK || !bytes.Equal(vault.OwnerTag, ownerTag) {
		return errVaultGrantParentMismatch
	}

	pkHash := sha256.Sum256(vault.RecipientPK)

	if !grantHeadMatchesExpected(head, ownerTag, expected.GrantExpected) ||
		head.State == GrantStateLocked ||
		vault.Epoch != expected.Epoch ||
		!bytes.Equal(pkHash[:], head.RecipientHash) ||
		!bytes.Equal(blobHash[:], expected.BlobHash) ||
		!bytes.Equal(head.BlobHash, expected.BlobHash) ||
		!bytes.Equal(head.BindingHash, expected.BindingHash) {
		return errVaultGrantParentMismatch
	}

	return nil
}

// CreatePendingVaultGrant atomically inserts both a pending vault-mode grant head and its sealed body
// under a single memory store mutex lock so enrollment never leaves an orphaned head without a body.
func (m *MemoryTokenStore) CreatePendingVaultGrant(
	ctx context.Context,
	tenant TenantKey,
	account string,
	head GrantHead,
	body VaultGrantBody,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("create memory pending vault grant: %w", err)
	}

	normTenant := tenant.normalized()
	if err := normTenant.Validate(); err != nil {
		return GrantHead{}, err
	}

	normAccount := normalizeAccount(account)
	if normAccount == "" {
		return GrantHead{}, ErrMissingAccount
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, normTenant)
	if err != nil {
		return GrantHead{}, err
	}

	accountTag, err := computeGrantAccountTag(m.grantAccountTagKey, normAccount)
	if err != nil {
		return GrantHead{}, err
	}

	preparedHead := cloneGrantHead(head)
	if len(preparedHead.OwnerTag) > 0 && !bytes.Equal(preparedHead.OwnerTag, ownerTag) {
		return GrantHead{}, fmt.Errorf("%w: owner_tag mismatch", errInvalidGrantHead)
	}

	if len(preparedHead.AccountTag) > 0 && !bytes.Equal(preparedHead.AccountTag, accountTag) {
		return GrantHead{}, fmt.Errorf("%w: account_tag mismatch", errInvalidGrantHead)
	}

	preparedHead.OwnerTag = ownerTag
	preparedHead.AccountTag = accountTag

	if preparedHead.Mode != CustodyVault {
		return GrantHead{}, errVaultGrantModeMismatch
	}

	if preparedHead.State != GrantStatePending {
		return GrantHead{}, fmt.Errorf("%w: initial vault grant head must be pending", errInvalidGrantTransition)
	}

	if preparedHead.Generation != 1 {
		return GrantHead{}, fmt.Errorf("%w: initial vault grant generation must be 1", errInvalidGrantHead)
	}

	if preparedHead.Revision == 0 {
		preparedHead.Revision = 1
	} else if preparedHead.Revision != 1 {
		return GrantHead{}, fmt.Errorf("%w: initial vault grant revision must be 1", errInvalidGrantHead)
	}

	if valErr := validateGrantHead(preparedHead); valErr != nil {
		return GrantHead{}, valErr
	}

	preparedBody := cloneVaultGrantBody(body)
	if valErr := validateVaultGrantBody(preparedBody); valErr != nil {
		return GrantHead{}, valErr
	}

	if !bytes.Equal(preparedBody.GrantID, preparedHead.GrantID) ||
		!bytes.Equal(preparedBody.VaultID, preparedHead.VaultID) ||
		preparedBody.Generation != preparedHead.Generation {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	blobHash := sha256.Sum256(preparedBody.Blob)
	if !bytes.Equal(blobHash[:], preparedHead.BlobHash) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	idKey := hex.EncodeToString(preparedHead.GrantID)
	vaultKey := hex.EncodeToString(preparedHead.VaultID)
	accKey := makeMemoryGrantAccountKey(preparedHead.OwnerTag, preparedHead.Provider, preparedHead.AccountTag)
	credKey := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: preparedHead.Provider,
		account:  normAccount,
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if dlErr := validateGrantCreationDeadlines(m.now(), preparedHead.ExpiresAt, preparedHead.PendingUntil); dlErr != nil {
		return GrantHead{}, dlErr
	}

	vault, vOK := m.vaults[vaultKey]
	if !vOK || !bytes.Equal(vault.OwnerTag, ownerTag) || vault.Epoch != preparedHead.Epoch {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	pkHash := sha256.Sum256(vault.RecipientPK)
	if !bytes.Equal(pkHash[:], preparedHead.RecipientHash) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	if _, sharedExists := m.entries[credKey]; sharedExists {
		return GrantHead{}, errCustodyModeConflict
	}

	if _, dupID := m.grants[idKey]; dupID {
		return GrantHead{}, errGrantAlreadyExists
	}

	if _, dupAcc := m.grantByAccount[accKey]; dupAcc {
		return GrantHead{}, errGrantAlreadyExists
	}

	if _, dupBody := m.vaultGrants[idKey]; dupBody {
		return GrantHead{}, errVaultGrantAlreadyExists
	}

	m.grants[idKey] = cloneGrantHead(preparedHead)
	m.grantByAccount[accKey] = idKey
	m.vaultGrants[idKey] = preparedBody

	return cloneGrantHead(preparedHead), nil
}

// CommitVaultGrantReplacement atomically transitions an exchanging vault-mode grant head to current
// at generation+1 and updates the matching body under a single memory store mutex lock.
func (m *MemoryTokenStore) CommitVaultGrantReplacement(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
	nextExpiresAt int64,
	body VaultGrantBody,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("commit memory vault grant replacement: %w", err)
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.Mode != CustodyVault {
		return GrantHead{}, errVaultGrantModeMismatch
	}

	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: commit vault replacement requires exchanging state", errInvalidGrantTransition)
	}

	if nextGeneration != expected.Generation+1 {
		return GrantHead{}, fmt.Errorf("%w: next generation must increment by 1", errInvalidGrantTransition)
	}

	if len(nextBlobHash) != grantHashLen || len(nextBindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: replacement requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	if nextExpiresAt <= 0 {
		return GrantHead{}, fmt.Errorf("%w: replacement requires positive expires_at", errInvalidGrantHead)
	}

	preparedBody := cloneVaultGrantBody(body)
	if err := validateVaultGrantBody(preparedBody); err != nil {
		return GrantHead{}, err
	}

	if !bytes.Equal(preparedBody.GrantID, expected.GrantID) ||
		!bytes.Equal(preparedBody.VaultID, expected.VaultID) ||
		preparedBody.Generation != nextGeneration {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	blobHash := sha256.Sum256(preparedBody.Blob)
	if !bytes.Equal(blobHash[:], nextBlobHash) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	idKey := hex.EncodeToString(expected.GrantID)
	vaultKey := hex.EncodeToString(expected.VaultID)

	m.mu.Lock()
	defer m.mu.Unlock()

	nowSec := m.now().Unix()

	cur, ok := m.grants[idKey]
	if !ok {
		return GrantHead{}, errGrantNotFound
	}

	if cur.Mode != CustodyVault {
		return GrantHead{}, errVaultGrantModeMismatch
	}

	if !grantHeadMatchesExpected(cur, ownerTag, expected) {
		return GrantHead{}, errGrantCASConflict
	}

	if cur.ExpiresAt <= nowSec {
		return GrantHead{}, errGrantExpired
	}

	if nextExpiresAt > cur.ExpiresAt {
		return GrantHead{}, fmt.Errorf("%w: replacement expires_at cannot extend existing grant", errInvalidGrantHead)
	}

	if nextExpiresAt <= nowSec {
		return GrantHead{}, errGrantExpired
	}

	vault, vOK := m.vaults[vaultKey]
	if !vOK || !bytes.Equal(vault.OwnerTag, ownerTag) || vault.Epoch != expected.Epoch {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	pkHash := sha256.Sum256(vault.RecipientPK)
	if !bytes.Equal(pkHash[:], expected.RecipientHash) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	existingBody, bodyOK := m.vaultGrants[idKey]
	if !bodyOK {
		return GrantHead{}, errVaultGrantNotFound
	}

	if !bytes.Equal(existingBody.VaultID, expected.VaultID) {
		return GrantHead{}, errVaultGrantParentMismatch
	}

	if existingBody.Generation != expected.Generation {
		return GrantHead{}, errVaultCASConflict
	}

	cur.Generation = nextGeneration
	cur.BlobHash = cloneBytes(nextBlobHash)
	cur.BindingHash = cloneBytes(nextBindingHash)
	cur.ExpiresAt = nextExpiresAt
	cur.State = GrantStateCurrent
	cur.PendingUntil = nil
	cur.Revision++

	m.grants[idKey] = cloneGrantHead(cur)
	m.vaultGrants[idKey] = preparedBody

	return cloneGrantHead(cur), nil
}

// PutVaultGrant inserts a vault-mode grant body in memory after verifying full parent head, digests, and recipient binding.
func (m *MemoryTokenStore) PutVaultGrant(
	ctx context.Context,
	expected VaultGrantExpected,
	body VaultGrantBody,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("put memory vault grant: %w", err)
	}

	if err := validateVaultGrantExpected(expected); err != nil {
		return err
	}

	prepared := cloneVaultGrantBody(body)
	if err := validateVaultGrantBody(prepared); err != nil {
		return err
	}

	if err := validateVaultGrantBodyMatchesExpected(expected, prepared); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	blobHash := sha256.Sum256(prepared.Blob)
	grantKey := hex.EncodeToString(prepared.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.vaultGrants[grantKey]; exists {
		return errVaultGrantAlreadyExists
	}

	if parentErr := m.verifyMemoryVaultGrantParentLocked(ownerTag, expected, prepared, blobHash); parentErr != nil {
		return parentErr
	}

	m.vaultGrants[grantKey] = prepared

	return nil
}

// UpdateVaultGrant updates an existing vault-mode grant body in memory after verifying full parent head, digests, and generation CAS.
func (m *MemoryTokenStore) UpdateVaultGrant(
	ctx context.Context,
	expected VaultGrantExpected,
	expectedPrevGeneration int64,
	body VaultGrantBody,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("update memory vault grant: %w", err)
	}

	if err := validateVaultGrantExpected(expected); err != nil {
		return err
	}

	if expectedPrevGeneration <= 0 {
		return fmt.Errorf("%w: expected previous generation must be positive", errInvalidVaultGrantBody)
	}

	prepared := cloneVaultGrantBody(body)
	if err := validateVaultGrantBody(prepared); err != nil {
		return err
	}

	if err := validateVaultGrantBodyMatchesExpected(expected, prepared); err != nil {
		return err
	}

	if prepared.Generation <= expectedPrevGeneration {
		return fmt.Errorf("%w: new generation must exceed previous generation", errInvalidVaultGrantBody)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	blobHash := sha256.Sum256(prepared.Blob)
	grantKey := hex.EncodeToString(prepared.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.vaultGrants[grantKey]
	if !ok {
		if head, headOK := m.grants[grantKey]; headOK && bytes.Equal(head.OwnerTag, ownerTag) && head.Mode != CustodyVault {
			return errVaultGrantModeMismatch
		}

		return errVaultGrantNotFound
	}

	if !bytes.Equal(existing.VaultID, prepared.VaultID) {
		return errVaultGrantParentMismatch
	}

	if existing.Generation != expectedPrevGeneration {
		return errVaultCASConflict
	}

	if parentErr := m.verifyMemoryVaultGrantParentLocked(ownerTag, expected, prepared, blobHash); parentErr != nil {
		return parentErr
	}

	m.vaultGrants[grantKey] = prepared

	return nil
}

// GetVaultGrant fetches and verifies a vault-mode grant body from memory.
func (m *MemoryTokenStore) GetVaultGrant(ctx context.Context, tenant TenantKey, grantID []byte) (VaultGrantBody, error) {
	if err := ctx.Err(); err != nil {
		return VaultGrantBody{}, fmt.Errorf("get memory vault grant: %w", err)
	}

	if len(grantID) != grantIDLen {
		return VaultGrantBody{}, fmt.Errorf("%w: grant_id must be %d bytes", errInvalidVaultGrantBody, grantIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return VaultGrantBody{}, err
	}

	grantKey := hex.EncodeToString(grantID)

	m.mu.RLock()
	defer m.mu.RUnlock()

	body, ok := m.vaultGrants[grantKey]
	if !ok {
		return VaultGrantBody{}, errVaultGrantNotFound
	}

	head, headOK := m.grants[grantKey]
	if !headOK || !bytes.Equal(head.OwnerTag, ownerTag) || head.Mode != CustodyVault || !bytes.Equal(head.VaultID, body.VaultID) {
		return VaultGrantBody{}, errVaultGrantNotFound
	}

	vault, vOK := m.vaults[hex.EncodeToString(body.VaultID)]
	if !vOK || !bytes.Equal(vault.OwnerTag, ownerTag) || head.Epoch != vault.Epoch || body.Generation != head.Generation {
		return VaultGrantBody{}, errVaultGrantNotFound
	}

	if valErr := validateVaultGrantBody(body); valErr != nil {
		return VaultGrantBody{}, valErr
	}

	actualBlobHash := sha256.Sum256(body.Blob)
	actualRecipientHash := sha256.Sum256(vault.RecipientPK)

	if !bytes.Equal(actualBlobHash[:], head.BlobHash) ||
		!bytes.Equal(actualRecipientHash[:], head.RecipientHash) ||
		len(head.BindingHash) != grantHashLen {
		return VaultGrantBody{}, errVaultGrantParentMismatch
	}

	return cloneVaultGrantBody(body), nil
}

// DeleteVaultGrant atomically removes a vault-mode grant body matching the full expected version tuple,
// exact blob and binding digests, and non-locked state from memory.
func (m *MemoryTokenStore) DeleteVaultGrant(ctx context.Context, expected VaultGrantExpected) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete memory vault grant: %w", err)
	}

	if err := validateVaultGrantExpected(expected); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	grantKey := hex.EncodeToString(expected.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	body, ok := m.vaultGrants[grantKey]
	if !ok {
		return errVaultGrantNotFound
	}

	head, headOK := m.grants[grantKey]
	if !headOK || !bytes.Equal(head.OwnerTag, ownerTag) {
		return errVaultGrantNotFound
	}

	if head.Mode != CustodyVault {
		return errVaultGrantModeMismatch
	}

	vault, vOK := m.vaults[hex.EncodeToString(expected.VaultID)]
	if !bytes.Equal(body.VaultID, expected.VaultID) ||
		body.Generation != expected.Generation ||
		!grantHeadMatchesExpected(head, ownerTag, expected.GrantExpected) ||
		head.State == GrantStateLocked ||
		!vOK ||
		!bytes.Equal(vault.OwnerTag, ownerTag) ||
		vault.Epoch != expected.Epoch ||
		!bytes.Equal(head.BlobHash, expected.BlobHash) ||
		!bytes.Equal(head.BindingHash, expected.BindingHash) {
		return errVaultCASConflict
	}

	delete(m.vaultGrants, grantKey)

	return nil
}

var (
	_ VaultStore = (*SQLiteTokenStore)(nil)
	_ VaultStore = (*MemoryTokenStore)(nil)
)
