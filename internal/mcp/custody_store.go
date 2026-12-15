package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const canonicalGrantHeadsTableSQL = `
CREATE TABLE mcp_grant_heads (
  grant_id BLOB PRIMARY KEY NOT NULL CHECK(length(grant_id)=16),
  owner_tag BLOB NOT NULL, account_tag BLOB NOT NULL, provider TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('client','vault')), vault_id BLOB,
  epoch INTEGER NOT NULL, recipient_hash BLOB NOT NULL,
  generation INTEGER NOT NULL CHECK(generation>0), blob_hash BLOB NOT NULL,
  binding_hash BLOB NOT NULL, expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','current','exchanging','locked')),
  pending_until INTEGER, revision INTEGER NOT NULL,
  UNIQUE(owner_tag,provider,account_tag),
  CHECK((mode='client' AND vault_id IS NULL AND epoch=0)
     OR (mode='vault' AND vault_id IS NOT NULL AND epoch>0))
)`

const canonicalGrantExpiryIndexSQL = `CREATE INDEX idx_grant_expiry ON mcp_grant_heads(expires_at)`

const grantHeadsSchemaDDL = `
CREATE TABLE IF NOT EXISTS mcp_grant_heads (
  grant_id BLOB PRIMARY KEY NOT NULL CHECK(length(grant_id)=16),
  owner_tag BLOB NOT NULL, account_tag BLOB NOT NULL, provider TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('client','vault')), vault_id BLOB,
  epoch INTEGER NOT NULL, recipient_hash BLOB NOT NULL,
  generation INTEGER NOT NULL CHECK(generation>0), blob_hash BLOB NOT NULL,
  binding_hash BLOB NOT NULL, expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','current','exchanging','locked')),
  pending_until INTEGER, revision INTEGER NOT NULL,
  UNIQUE(owner_tag,provider,account_tag),
  CHECK((mode='client' AND vault_id IS NULL AND epoch=0)
     OR (mode='vault' AND vault_id IS NOT NULL AND epoch>0))
);
CREATE INDEX IF NOT EXISTS idx_grant_expiry ON mcp_grant_heads(expires_at);`

const (
	grantColProvider     = "provider"
	grantColExpiresAt    = "expires_at"
	grantColState        = "state"
	sqliteColTypeBLOB    = "BLOB"
	sqliteColTypeINTEGER = "INTEGER"
	sqliteColTypeTEXT    = "TEXT"
)

type grantColumnSpec struct {
	colType string
	notNull int
	pk      int
}

var expectedGrantHeadColumns = map[string]grantColumnSpec{
	"grant_id":        {colType: sqliteColTypeBLOB, notNull: 1, pk: 1},
	"owner_tag":       {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"account_tag":     {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	grantColProvider:  {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
	"mode":            {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
	"vault_id":        {colType: sqliteColTypeBLOB, notNull: 0, pk: 0},
	"epoch":           {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"recipient_hash":  {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"generation":      {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	"blob_hash":       {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	"binding_hash":    {colType: sqliteColTypeBLOB, notNull: 1, pk: 0},
	grantColExpiresAt: {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
	grantColState:     {colType: sqliteColTypeTEXT, notNull: 1, pk: 0},
	"pending_until":   {colType: sqliteColTypeINTEGER, notNull: 0, pk: 0},
	"revision":        {colType: sqliteColTypeINTEGER, notNull: 1, pk: 0},
}

func ensureSQLiteForeignKeys(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		return fmt.Errorf("enable sqlite foreign_keys: %w", err)
	}

	var enabled int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&enabled); err != nil {
		return fmt.Errorf("verify sqlite foreign_keys: %w", err)
	}

	if enabled != 1 {
		return errForeignKeysDisabled
	}

	return nil
}

func verifySQLiteForeignKeyCheck(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_check;`)
	if err != nil {
		return fmt.Errorf("run sqlite foreign_key_check: %w", err)
	}

	defer func() { _ = rows.Close() }()

	if rows.Next() {
		return errForeignKeyCheckFailed
	}

	if iterErr := rows.Err(); iterErr != nil {
		return fmt.Errorf("iterate sqlite foreign_key_check: %w", iterErr)
	}

	return nil
}

func ensureGrantHeadsSchema(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection for grant heads migration: %w", err)
	}

	defer func() { _ = conn.Close() }()

	if fkErr := ensureSQLiteForeignKeys(ctx, conn); fkErr != nil {
		return fkErr
	}

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin immediate grant heads migration tx: %w", err)
	}

	committed := false

	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()

	var (
		preExists int
		preCount  int64
	)

	if err := conn.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'mcp_grant_heads'`,
	).Scan(&preExists); err != nil {
		return fmt.Errorf("check existing mcp_grant_heads table: %w", err)
	}

	if preExists > 0 {
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_grant_heads`).Scan(&preCount); err != nil {
			return fmt.Errorf("count pre-migration mcp_grant_heads rows: %w", err)
		}
	}

	if _, err := conn.ExecContext(ctx, grantHeadsSchemaDDL); err != nil {
		return fmt.Errorf("create mcp_grant_heads schema: %w", err)
	}

	if err := verifyGrantHeadsSchema(ctx, conn); err != nil {
		return err
	}

	if err := verifySQLiteForeignKeyCheck(ctx, conn); err != nil {
		return err
	}

	var postCount int64
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_grant_heads`).Scan(&postCount); err != nil {
		return fmt.Errorf("count post-migration mcp_grant_heads rows: %w", err)
	}

	if postCount != preCount {
		return fmt.Errorf("%w: row count changed during migration (%d -> %d)", errInvalidGrantHeadsSchema, preCount, postCount)
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit grant heads migration tx: %w", err)
	}

	committed = true

	return nil
}

func normalizeSQLiteDDL(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))

	inSingleQuote := false
	prevSpace := false

	for i := range len(raw) {
		ch := raw[i]
		if ch == '\'' {
			inSingleQuote = !inSingleQuote

			b.WriteByte(ch)
			prevSpace = false

			continue
		}

		if inSingleQuote {
			b.WriteByte(ch)
			prevSpace = false

			continue
		}

		if ch == '"' || ch == '`' || ch == '[' || ch == ']' {
			continue
		}

		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}

			continue
		}

		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}

		b.WriteByte(ch)
		prevSpace = false
	}

	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(b.String()), ";"))
	for _, repl := range [][2]string{
		{" ( ", "("},
		{" (", "("},
		{"( ", "("},
		{" )", ")"},
		{") ", ")"},
		{" , ", ","},
		{" ,", ","},
		{", ", ","},
		{" = ", "="},
		{" =", "="},
		{"= ", "="},
		{" > ", ">"},
		{" >", ">"},
		{"> ", ">"},
		{" <= ", "<="},
		{" <=", "<="},
		{"<= ", "<="},
	} {
		for strings.Contains(s, repl[0]) {
			s = strings.ReplaceAll(s, repl[0], repl[1])
		}
	}

	return s
}

func verifyGrantHeadsSchema(ctx context.Context, conn *sql.Conn) error {
	var tableSQL sql.NullString

	tableErr := conn.QueryRowContext(
		ctx,
		`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mcp_grant_heads'`,
	).Scan(&tableSQL)
	if tableErr != nil {
		if errors.Is(tableErr, sql.ErrNoRows) {
			return fmt.Errorf("%w: missing mcp_grant_heads table", errInvalidGrantHeadsSchema)
		}

		return fmt.Errorf("inspect mcp_grant_heads ddl: %w", tableErr)
	}

	if !tableSQL.Valid || normalizeSQLiteDDL(tableSQL.String) != normalizeSQLiteDDL(canonicalGrantHeadsTableSQL) {
		return fmt.Errorf("%w: table DDL does not match canonical contract", errInvalidGrantHeadsSchema)
	}

	rows, err := conn.QueryContext(ctx, `PRAGMA table_info('mcp_grant_heads')`)
	if err != nil {
		return fmt.Errorf("inspect mcp_grant_heads columns: %w", err)
	}

	defer func() { _ = rows.Close() }()

	seen := make(map[string]struct{}, len(expectedGrantHeadColumns))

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
			return fmt.Errorf("scan mcp_grant_heads column: %w", scanErr)
		}

		spec, allowed := expectedGrantHeadColumns[name]
		if !allowed {
			return fmt.Errorf("%w: unexpected column %q", errInvalidGrantHeadsSchema, name)
		}

		if !strings.EqualFold(strings.TrimSpace(colType), spec.colType) || notNull != spec.notNull || pk != spec.pk {
			return fmt.Errorf("%w: column %q metadata mismatch", errInvalidGrantHeadsSchema, name)
		}

		seen[name] = struct{}{}
	}

	if iterErr := rows.Err(); iterErr != nil {
		return fmt.Errorf("iterate mcp_grant_heads columns: %w", iterErr)
	}

	if len(seen) != len(expectedGrantHeadColumns) {
		return fmt.Errorf("%w: missing required columns", errInvalidGrantHeadsSchema)
	}

	var (
		indexTable string
		indexSQL   sql.NullString
	)

	idxErr := conn.QueryRowContext(
		ctx,
		`SELECT tbl_name, sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_grant_expiry'`,
	).Scan(&indexTable, &indexSQL)
	if idxErr != nil {
		if errors.Is(idxErr, sql.ErrNoRows) {
			return fmt.Errorf("%w: missing idx_grant_expiry", errInvalidGrantHeadsSchema)
		}

		return fmt.Errorf("inspect idx_grant_expiry: %w", idxErr)
	}

	if indexTable != "mcp_grant_heads" {
		return fmt.Errorf("%w: idx_grant_expiry belongs to %q", errInvalidGrantHeadsSchema, indexTable)
	}

	if !indexSQL.Valid || normalizeSQLiteDDL(indexSQL.String) != normalizeSQLiteDDL(canonicalGrantExpiryIndexSQL) {
		return fmt.Errorf("%w: idx_grant_expiry DDL does not match canonical contract", errInvalidGrantHeadsSchema)
	}

	infoRows, err := conn.QueryContext(ctx, `PRAGMA index_xinfo('idx_grant_expiry')`)
	if err != nil {
		return fmt.Errorf("inspect idx_grant_expiry columns: %w", err)
	}

	defer func() { _ = infoRows.Close() }()

	var keyCols []string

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
			return fmt.Errorf("scan idx_grant_expiry column: %w", scanErr)
		}

		if key != 0 && name.Valid {
			keyCols = append(keyCols, name.String)
		}
	}

	if iterErr := infoRows.Err(); iterErr != nil {
		return fmt.Errorf("iterate idx_grant_expiry columns: %w", iterErr)
	}

	if len(keyCols) != 1 || keyCols[0] != grantColExpiresAt {
		return fmt.Errorf("%w: idx_grant_expiry key mismatch", errInvalidGrantHeadsSchema)
	}

	listRows, err := conn.QueryContext(ctx, `PRAGMA index_list('mcp_grant_heads')`)
	if err != nil {
		return fmt.Errorf("inspect mcp_grant_heads index_list: %w", err)
	}

	defer func() { _ = listRows.Close() }()

	var (
		foundExpiryIdx     bool
		uniqueConstraintIx []string
	)

	for listRows.Next() {
		var (
			seq     int
			name    string
			unique  int
			origin  string
			partial int
		)

		if scanErr := listRows.Scan(&seq, &name, &unique, &origin, &partial); scanErr != nil {
			return fmt.Errorf("scan mcp_grant_heads index_list: %w", scanErr)
		}

		if name == "idx_grant_expiry" && unique == 0 && partial == 0 {
			foundExpiryIdx = true
		}

		if unique == 1 && origin == "u" {
			uniqueConstraintIx = append(uniqueConstraintIx, name)
		}
	}

	if iterErr := listRows.Err(); iterErr != nil {
		return fmt.Errorf("iterate mcp_grant_heads index_list: %w", iterErr)
	}

	if !foundExpiryIdx {
		return fmt.Errorf("%w: idx_grant_expiry missing from index_list", errInvalidGrantHeadsSchema)
	}

	foundUniqueAccount := false

	for _, idxName := range uniqueConstraintIx {
		cols, colsErr := sqliteIndexKeyColumns(ctx, conn, idxName)
		if colsErr != nil {
			return colsErr
		}

		if len(cols) == 3 && cols[0] == "owner_tag" && cols[1] == grantColProvider && cols[2] == "account_tag" {
			foundUniqueAccount = true
			break
		}
	}

	if !foundUniqueAccount {
		return fmt.Errorf("%w: missing UNIQUE(owner_tag,provider,account_tag) constraint", errInvalidGrantHeadsSchema)
	}

	return nil
}

func sqliteIndexKeyColumns(ctx context.Context, conn *sql.Conn, idxName string) ([]string, error) {
	escaped := strings.ReplaceAll(idxName, "'", "''")

	rows, err := conn.QueryContext(ctx, fmt.Sprintf("PRAGMA index_xinfo('%s')", escaped))
	if err != nil {
		return nil, fmt.Errorf("inspect index %q columns: %w", idxName, err)
	}

	defer func() { _ = rows.Close() }()

	var cols []string

	for rows.Next() {
		var (
			seqno int
			cid   int
			name  sql.NullString
			desc  int
			coll  string
			key   int
		)

		if scanErr := rows.Scan(&seqno, &cid, &name, &desc, &coll, &key); scanErr != nil {
			return nil, fmt.Errorf("scan index %q column: %w", idxName, scanErr)
		}

		if key != 0 && name.Valid {
			cols = append(cols, name.String)
		}
	}

	if iterErr := rows.Err(); iterErr != nil {
		return nil, fmt.Errorf("iterate index %q columns: %w", idxName, iterErr)
	}

	return cols, nil
}

func (s *SQLiteTokenStore) runGrantBootHygiene(ctx context.Context, now time.Time) error {
	if _, err := s.LockUnresolvedExchangingGrants(ctx); err != nil {
		return err
	}

	if _, err := s.PurgeExpiredGrants(ctx, now); err != nil {
		return err
	}

	return nil
}

func (s *SQLiteTokenStore) hasSealedGrantTx(
	ctx context.Context,
	conn *sql.Conn,
	tenant TenantKey,
	provider Provider,
	account string,
) (bool, error) {
	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return false, err
	}

	accountTag, err := computeGrantAccountTag(s.grantAccountTagKey, account)
	if err != nil {
		return false, err
	}

	var marker int

	queryErr := conn.QueryRowContext(
		ctx,
		`SELECT 1 FROM mcp_grant_heads WHERE owner_tag = ? AND provider = ? AND account_tag = ? LIMIT 1`,
		ownerTag,
		string(provider),
		accountTag,
	).Scan(&marker)
	if queryErr == nil {
		return true, nil
	}

	if errors.Is(queryErr, sql.ErrNoRows) {
		return false, nil
	}

	return false, fmt.Errorf("check sealed grant head existence: %w", queryErr)
}

func scanGrantHeadRow(scanner interface{ Scan(dest ...any) error }) (GrantHead, error) {
	var (
		head         GrantHead
		providerRaw  string
		modeRaw      string
		stateRaw     string
		vaultID      []byte
		pendingUntil sql.NullInt64
	)

	if err := scanner.Scan(
		&head.GrantID,
		&head.OwnerTag,
		&head.AccountTag,
		&providerRaw,
		&modeRaw,
		&vaultID,
		&head.Epoch,
		&head.RecipientHash,
		&head.Generation,
		&head.BlobHash,
		&head.BindingHash,
		&head.ExpiresAt,
		&stateRaw,
		&pendingUntil,
		&head.Revision,
	); err != nil {
		return GrantHead{}, fmt.Errorf("scan grant head row: %w", err)
	}

	head.Provider = Provider(providerRaw)
	head.Mode = CustodyMode(modeRaw)
	head.State = GrantState(stateRaw)

	if len(vaultID) > 0 {
		head.VaultID = cloneBytes(vaultID)
	}

	if pendingUntil.Valid {
		v := pendingUntil.Int64
		head.PendingUntil = &v
	}

	if err := validateGrantHead(head); err != nil {
		return GrantHead{}, err
	}

	return cloneGrantHead(head), nil
}

const grantHeadSelectCols = `
	grant_id, owner_tag, account_tag, provider, mode, vault_id, epoch,
	recipient_hash, generation, blob_hash, binding_hash, expires_at,
	state, pending_until, revision`

func sqliteVaultIDArg(mode CustodyMode, vaultID []byte) any {
	if mode == CustodyClient {
		return nil
	}

	return vaultID
}

func sqlitePendingUntilArg(pendingUntil *int64) any {
	if pendingUntil == nil {
		return nil
	}

	return *pendingUntil
}

func sqliteGrantExistsTx(ctx context.Context, conn *sql.Conn, grantID []byte) (bool, error) {
	var marker int

	err := conn.QueryRowContext(ctx, `SELECT 1 FROM mcp_grant_heads WHERE grant_id = ? LIMIT 1`, grantID).Scan(&marker)
	if err == nil {
		return true, nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	return false, fmt.Errorf("check grant head existence: %w", err)
}

func sqliteGrantByIDOnlyTx(ctx context.Context, conn *sql.Conn, grantID []byte) (GrantHead, error) {
	row := conn.QueryRowContext(
		ctx,
		`SELECT `+grantHeadSelectCols+` FROM mcp_grant_heads WHERE grant_id = ?`,
		grantID,
	)

	head, err := scanGrantHeadRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return GrantHead{}, errGrantNotFound
		}

		return GrantHead{}, err
	}

	return head, nil
}

func sqliteGrantByIDTx(ctx context.Context, conn *sql.Conn, ownerTag, grantID []byte) (GrantHead, error) {
	row := conn.QueryRowContext(
		ctx,
		`SELECT `+grantHeadSelectCols+` FROM mcp_grant_heads WHERE grant_id = ? AND owner_tag = ?`,
		grantID,
		ownerTag,
	)

	head, err := scanGrantHeadRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return GrantHead{}, errGrantNotFound
		}

		return GrantHead{}, err
	}

	return head, nil
}

// CreatePendingGrant inserts a new pending sealed grant head in mcp_grant_heads.
// It fails closed with errCustodyModeConflict if a shared credential already exists
// for the same (tenant, provider, account).
func (s *SQLiteTokenStore) CreatePendingGrant(
	ctx context.Context,
	tenant TenantKey,
	account string,
	head GrantHead,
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

	prepared := cloneGrantHead(head)
	if len(prepared.OwnerTag) > 0 && !bytes.Equal(prepared.OwnerTag, ownerTag) {
		return GrantHead{}, fmt.Errorf("%w: owner_tag mismatch", errInvalidGrantHead)
	}

	if len(prepared.AccountTag) > 0 && !bytes.Equal(prepared.AccountTag, accountTag) {
		return GrantHead{}, fmt.Errorf("%w: account_tag mismatch", errInvalidGrantHead)
	}

	prepared.OwnerTag = ownerTag
	prepared.AccountTag = accountTag

	if prepared.State != GrantStatePending {
		return GrantHead{}, fmt.Errorf("%w: initial grant head must be pending", errInvalidGrantTransition)
	}

	if prepared.Revision == 0 {
		prepared.Revision = 1
	} else if prepared.Revision != 1 {
		return GrantHead{}, fmt.Errorf("%w: initial grant revision must be 1", errInvalidGrantHead)
	}

	if valErr := validateGrantHead(prepared); valErr != nil {
		return GrantHead{}, valErr
	}

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if dlErr := validateGrantCreationDeadlines(s.now(), prepared.ExpiresAt, prepared.PendingUntil); dlErr != nil {
			return dlErr
		}

		var sharedMarker int

		sharedErr := conn.QueryRowContext(
			txCtx,
			`SELECT 1 FROM mcp_provider_tokens
			 WHERE issuer = ? AND subject = ? AND provider = ? AND account COLLATE mcp_account = ?
			 LIMIT 1`,
			normTenant.Issuer,
			normTenant.Subject,
			string(prepared.Provider),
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
			prepared.GrantID,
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
			prepared.OwnerTag,
			string(prepared.Provider),
			prepared.AccountTag,
		).Scan(&dupMarker)
		if dupAccErr == nil {
			return errGrantAlreadyExists
		}

		if !errors.Is(dupAccErr, sql.ErrNoRows) {
			return fmt.Errorf("check duplicate account grant head: %w", dupAccErr)
		}

		const insertSQL = `
		INSERT INTO mcp_grant_heads (
			grant_id, owner_tag, account_tag, provider, mode, vault_id, epoch,
			recipient_hash, generation, blob_hash, binding_hash, expires_at,
			state, pending_until, revision
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

		res, execErr := conn.ExecContext(
			txCtx,
			insertSQL,
			prepared.GrantID,
			prepared.OwnerTag,
			prepared.AccountTag,
			string(prepared.Provider),
			string(prepared.Mode),
			sqliteVaultIDArg(prepared.Mode, prepared.VaultID),
			prepared.Epoch,
			prepared.RecipientHash,
			prepared.Generation,
			prepared.BlobHash,
			prepared.BindingHash,
			prepared.ExpiresAt,
			string(prepared.State),
			sqlitePendingUntilArg(prepared.PendingUntil),
			prepared.Revision,
		)
		if execErr != nil {
			return fmt.Errorf("insert mcp_grant_heads: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check inserted grant head rows: %w", affErr)
		}

		if affected != 1 {
			return fmt.Errorf("%w: unexpected insert count %d", errInvalidGrantHead, affected)
		}

		return nil
	})
	if err != nil {
		return GrantHead{}, err
	}

	return prepared, nil
}

// CommitGrant atomically transitions a pending grant head to current after verifying
// all expected CAS fields plus exact staged blob and binding digests.
func (s *SQLiteTokenStore) CommitGrant(
	ctx context.Context,
	expected GrantExpected,
	blobHash []byte,
	bindingHash []byte,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.State != GrantStatePending {
		return GrantHead{}, fmt.Errorf("%w: commit requires pending state", errInvalidGrantTransition)
	}

	if len(blobHash) != grantHashLen || len(bindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: commit requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	var (
		updated       GrantHead
		transitionErr error
	)

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		nowSec := s.now().Unix()

		cur, curErr := sqliteGrantByIDOnlyTx(txCtx, conn, expected.GrantID)
		if curErr != nil {
			return curErr
		}

		if !grantHeadMatchesExpected(cur, ownerTag, expected) ||
			!bytes.Equal(cur.BlobHash, blobHash) ||
			!bytes.Equal(cur.BindingHash, bindingHash) {
			return errGrantCASConflict
		}

		expiresElapsed := cur.ExpiresAt < nowSec
		pendingElapsed := cur.PendingUntil == nil || *cur.PendingUntil < nowSec

		if expiresElapsed || pendingElapsed {
			deadlineErr := errGrantPendingExpired
			if expiresElapsed {
				deadlineErr = errGrantExpired
			}

			if cur.Generation > 1 {
				const lockSQL = `
				UPDATE mcp_grant_heads
				SET state = 'locked', pending_until = NULL, revision = revision + 1
				WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
				  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
				  AND generation = ? AND state = 'pending' AND revision = ?`

				lockRes, lockErr := conn.ExecContext(
					txCtx,
					lockSQL,
					expected.GrantID,
					ownerTag,
					string(expected.Provider),
					string(expected.Mode),
					sqliteVaultIDArg(expected.Mode, expected.VaultID),
					expected.Epoch,
					expected.RecipientHash,
					expected.Generation,
					expected.Revision,
				)
				if lockErr != nil {
					return fmt.Errorf("lock expired pending replacement grant: %w", lockErr)
				}

				lockedRows, lockAffErr := lockRes.RowsAffected()
				if lockAffErr != nil {
					return fmt.Errorf("check locked expired pending replacement rows: %w", lockAffErr)
				}

				if lockedRows != 1 {
					return errGrantCASConflict
				}

				// Return nil so withImmediateTx commits the lock transition cleanly.
				transitionErr = deadlineErr

				return nil
			}

			return deadlineErr
		}

		const updateSQL = `
		UPDATE mcp_grant_heads
		SET state = 'current', pending_until = NULL, revision = revision + 1
		WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
		  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
		  AND generation = ? AND blob_hash = ? AND binding_hash = ?
		  AND state = 'pending' AND revision = ?
		  AND expires_at >= ? AND pending_until IS NOT NULL AND pending_until >= ?`

		res, execErr := conn.ExecContext(
			txCtx,
			updateSQL,
			expected.GrantID,
			ownerTag,
			string(expected.Provider),
			string(expected.Mode),
			sqliteVaultIDArg(expected.Mode, expected.VaultID),
			expected.Epoch,
			expected.RecipientHash,
			expected.Generation,
			blobHash,
			bindingHash,
			expected.Revision,
			nowSec,
			nowSec,
		)
		if execErr != nil {
			return fmt.Errorf("commit grant head: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check committed grant head rows: %w", affErr)
		}

		if affected != 1 {
			return errGrantCASConflict
		}

		var getErr error

		updated, getErr = sqliteGrantByIDTx(txCtx, conn, ownerTag, expected.GrantID)

		return getErr
	})
	if err != nil {
		return GrantHead{}, err
	}

	if transitionErr != nil {
		return GrantHead{}, transitionErr
	}

	return updated, nil
}

// BeginGrantExchange atomically transitions a grant head from current to exchanging.
func (s *SQLiteTokenStore) BeginGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if expected.State != GrantStateCurrent {
		return GrantHead{}, fmt.Errorf("%w: begin exchange requires current state", errInvalidGrantTransition)
	}

	return s.transitionGrantStateSQLite(ctx, expected, GrantStateExchanging, true)
}

// FinishGrantExchange atomically transitions a grant head from exchanging back to current.
func (s *SQLiteTokenStore) FinishGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: finish exchange requires exchanging state", errInvalidGrantTransition)
	}

	return s.transitionGrantStateSQLite(ctx, expected, GrantStateCurrent, true)
}

// LockGrant atomically transitions an active grant head to locked.
func (s *SQLiteTokenStore) LockGrant(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if expected.State == GrantStateLocked {
		return GrantHead{}, fmt.Errorf("%w: grant head is already locked", errInvalidGrantTransition)
	}

	return s.transitionGrantStateSQLite(ctx, expected, GrantStateLocked, false)
}

func (s *SQLiteTokenStore) transitionGrantStateSQLite(
	ctx context.Context,
	expected GrantExpected,
	nextState GrantState,
	enforceExpiry bool,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if err := nextState.Validate(); err != nil {
		return GrantHead{}, err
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

		if !grantHeadMatchesExpected(cur, ownerTag, expected) {
			return errGrantCASConflict
		}

		if enforceExpiry && cur.ExpiresAt < nowSec {
			return errGrantExpired
		}

		var (
			res     sql.Result
			execErr error
		)

		if enforceExpiry {
			const updateSQL = `
			UPDATE mcp_grant_heads
			SET state = ?, pending_until = NULL, revision = revision + 1
			WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
			  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
			  AND generation = ? AND state = ? AND revision = ?
			  AND expires_at >= ?`

			res, execErr = conn.ExecContext(
				txCtx,
				updateSQL,
				string(nextState),
				expected.GrantID,
				ownerTag,
				string(expected.Provider),
				string(expected.Mode),
				sqliteVaultIDArg(expected.Mode, expected.VaultID),
				expected.Epoch,
				expected.RecipientHash,
				expected.Generation,
				string(expected.State),
				expected.Revision,
				nowSec,
			)
		} else {
			const updateSQL = `
			UPDATE mcp_grant_heads
			SET state = ?, pending_until = NULL, revision = revision + 1
			WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
			  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
			  AND generation = ? AND state = ? AND revision = ?`

			res, execErr = conn.ExecContext(
				txCtx,
				updateSQL,
				string(nextState),
				expected.GrantID,
				ownerTag,
				string(expected.Provider),
				string(expected.Mode),
				sqliteVaultIDArg(expected.Mode, expected.VaultID),
				expected.Epoch,
				expected.RecipientHash,
				expected.Generation,
				string(expected.State),
				expected.Revision,
			)
		}

		if execErr != nil {
			return fmt.Errorf("transition grant head to %s: %w", nextState, execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check transitioned grant head rows: %w", affErr)
		}

		if affected != 1 {
			return errGrantCASConflict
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

// StageGrantReplacement atomically transitions an exchanging grant head to a pending
// next generation (generation = expected.Generation + 1) awaiting client ACK.
func (s *SQLiteTokenStore) StageGrantReplacement(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
	nextExpiresAt int64,
	pendingUntil int64,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: stage replacement requires exchanging state", errInvalidGrantTransition)
	}

	if nextGeneration != expected.Generation+1 {
		return GrantHead{}, fmt.Errorf("%w: next generation must increment by 1", errInvalidGrantTransition)
	}

	if len(nextBlobHash) != grantHashLen || len(nextBindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: replacement requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	if nextExpiresAt <= 0 {
		return GrantHead{}, fmt.Errorf("%w: stage replacement requires positive expires_at", errInvalidGrantHead)
	}

	if pendingUntil <= 0 {
		return GrantHead{}, fmt.Errorf("%w: stage replacement requires positive pending_until", errInvalidGrantHead)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	var updated GrantHead

	err = s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		now := s.now()
		nowSec := now.Unix()

		if winErr := validateGrantPendingWindow(now, pendingUntil); winErr != nil {
			return winErr
		}

		cur, curErr := sqliteGrantByIDOnlyTx(txCtx, conn, expected.GrantID)
		if curErr != nil {
			return curErr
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

		effectivePendingUntil := pendingUntil
		if effectivePendingUntil > nextExpiresAt {
			effectivePendingUntil = nextExpiresAt
		}

		if winErr := validateGrantPendingWindow(now, effectivePendingUntil); winErr != nil {
			return winErr
		}

		const updateSQL = `
		UPDATE mcp_grant_heads
		SET generation = ?, blob_hash = ?, binding_hash = ?, expires_at = ?,
		    state = 'pending', pending_until = ?, revision = revision + 1
		WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
		  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
		  AND generation = ? AND state = 'exchanging' AND revision = ?
		  AND expires_at > ? AND expires_at >= ?`

		res, execErr := conn.ExecContext(
			txCtx,
			updateSQL,
			nextGeneration,
			nextBlobHash,
			nextBindingHash,
			nextExpiresAt,
			effectivePendingUntil,
			expected.GrantID,
			ownerTag,
			string(expected.Provider),
			string(expected.Mode),
			sqliteVaultIDArg(expected.Mode, expected.VaultID),
			expected.Epoch,
			expected.RecipientHash,
			expected.Generation,
			expected.Revision,
			nowSec,
			nextExpiresAt,
		)
		if execErr != nil {
			return fmt.Errorf("stage grant replacement: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check staged grant replacement rows: %w", affErr)
		}

		if affected != 1 {
			return errGrantCASConflict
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

// ReplaceGrantCurrent atomically transitions an exchanging grant head directly to
// current at the next generation (used when replacement is committed atomically).
func (s *SQLiteTokenStore) ReplaceGrantCurrent(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: replace current requires exchanging state", errInvalidGrantTransition)
	}

	if nextGeneration != expected.Generation+1 {
		return GrantHead{}, fmt.Errorf("%w: next generation must increment by 1", errInvalidGrantTransition)
	}

	if len(nextBlobHash) != grantHashLen || len(nextBindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: replacement requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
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

		if !grantHeadMatchesExpected(cur, ownerTag, expected) {
			return errGrantCASConflict
		}

		if cur.ExpiresAt < nowSec {
			return errGrantExpired
		}

		if cur.PendingUntil != nil && *cur.PendingUntil < nowSec {
			return errGrantPendingExpired
		}

		const updateSQL = `
		UPDATE mcp_grant_heads
		SET generation = ?, blob_hash = ?, binding_hash = ?, state = 'current',
		    pending_until = NULL, revision = revision + 1
		WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
		  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
		  AND generation = ? AND state = 'exchanging' AND revision = ?
		  AND expires_at >= ? AND (pending_until IS NULL OR pending_until >= ?)`

		res, execErr := conn.ExecContext(
			txCtx,
			updateSQL,
			nextGeneration,
			nextBlobHash,
			nextBindingHash,
			expected.GrantID,
			ownerTag,
			string(expected.Provider),
			string(expected.Mode),
			sqliteVaultIDArg(expected.Mode, expected.VaultID),
			expected.Epoch,
			expected.RecipientHash,
			expected.Generation,
			expected.Revision,
			nowSec,
			nowSec,
		)
		if execErr != nil {
			return fmt.Errorf("replace current grant head: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check replaced grant head rows: %w", affErr)
		}

		if affected != 1 {
			return errGrantCASConflict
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

// DeleteGrant deletes a single sealed grant head matching the full expected version tuple.
func (s *SQLiteTokenStore) DeleteGrant(ctx context.Context, expected GrantExpected) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if err := validateGrantExpected(expected); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		const deleteSQL = `
		DELETE FROM mcp_grant_heads
		WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
		  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
		  AND generation = ? AND state = ? AND revision = ?`

		res, execErr := conn.ExecContext(
			txCtx,
			deleteSQL,
			expected.GrantID,
			ownerTag,
			string(expected.Provider),
			string(expected.Mode),
			sqliteVaultIDArg(expected.Mode, expected.VaultID),
			expected.Epoch,
			expected.RecipientHash,
			expected.Generation,
			string(expected.State),
			expected.Revision,
		)
		if execErr != nil {
			return fmt.Errorf("delete grant head: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check deleted grant head rows: %w", affErr)
		}

		if affected == 0 {
			exists, exErr := sqliteGrantExistsTx(txCtx, conn, expected.GrantID)
			if exErr != nil {
				return exErr
			}

			if !exists {
				return errGrantNotFound
			}

			return errGrantVersionConflict
		}

		if affected != 1 {
			return fmt.Errorf("%w: unexpected delete count %d", errGrantVersionConflict, affected)
		}

		return nil
	})
}

// DeleteGrantByAccount resolves and deletes the current sealed grant head matching (tenant, provider, account)
// within a single serialized transaction.
func (s *SQLiteTokenStore) DeleteGrantByAccount(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) error {
	if s == nil || s.db == nil {
		return errNilDatabase
	}

	if err := provider.Validate(); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return err
	}

	accountTag, err := computeGrantAccountTag(s.grantAccountTagKey, account)
	if err != nil {
		return err
	}

	return s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		row := conn.QueryRowContext(
			txCtx,
			`SELECT `+grantHeadSelectCols+` FROM mcp_grant_heads WHERE owner_tag = ? AND provider = ? AND account_tag = ?`,
			ownerTag,
			string(provider),
			accountTag,
		)

		head, scanErr := scanGrantHeadRow(row)
		if scanErr != nil {
			if errors.Is(scanErr, sql.ErrNoRows) {
				return errGrantNotFound
			}

			return scanErr
		}

		const deleteSQL = `
		DELETE FROM mcp_grant_heads
		WHERE grant_id = ? AND owner_tag = ? AND provider = ? AND mode = ?
		  AND vault_id IS ? AND epoch = ? AND recipient_hash = ?
		  AND generation = ? AND state = ? AND revision = ?`

		res, execErr := conn.ExecContext(
			txCtx,
			deleteSQL,
			head.GrantID,
			head.OwnerTag,
			string(head.Provider),
			string(head.Mode),
			sqliteVaultIDArg(head.Mode, head.VaultID),
			head.Epoch,
			head.RecipientHash,
			head.Generation,
			string(head.State),
			head.Revision,
		)
		if execErr != nil {
			return fmt.Errorf("delete grant head by account: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("check deleted account grant head rows: %w", affErr)
		}

		if affected != 1 {
			return fmt.Errorf("%w: unexpected account delete count %d", errGrantVersionConflict, affected)
		}

		return nil
	})
}

// GetGrant fetches and validates a single sealed grant head owned by tenant.
func (s *SQLiteTokenStore) GetGrant(ctx context.Context, tenant TenantKey, grantID []byte) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if len(grantID) != grantIDLen {
		return GrantHead{}, fmt.Errorf("%w: grant_id must be %d bytes", errInvalidGrantHead, grantIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return GrantHead{}, err
	}

	row := s.db.QueryRowContext(
		ctx,
		`SELECT `+grantHeadSelectCols+` FROM mcp_grant_heads WHERE grant_id = ? AND owner_tag = ?`,
		grantID,
		ownerTag,
	)

	head, scanErr := scanGrantHeadRow(row)
	if scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return GrantHead{}, errGrantNotFound
		}

		return GrantHead{}, scanErr
	}

	return head, nil
}

// GetGrantByAccount fetches and validates a sealed grant head matching (tenant, provider, account).
func (s *SQLiteTokenStore) GetGrantByAccount(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (GrantHead, error) {
	if s == nil || s.db == nil {
		return GrantHead{}, errNilDatabase
	}

	if err := provider.Validate(); err != nil {
		return GrantHead{}, err
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return GrantHead{}, err
	}

	accountTag, err := computeGrantAccountTag(s.grantAccountTagKey, account)
	if err != nil {
		return GrantHead{}, err
	}

	row := s.db.QueryRowContext(
		ctx,
		`SELECT `+grantHeadSelectCols+` FROM mcp_grant_heads WHERE owner_tag = ? AND provider = ? AND account_tag = ?`,
		ownerTag,
		string(provider),
		accountTag,
	)

	head, scanErr := scanGrantHeadRow(row)
	if scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return GrantHead{}, errGrantNotFound
		}

		return GrantHead{}, scanErr
	}

	return head, nil
}

// ListGrantsByOwner returns all validated sealed grant heads belonging to tenant in deterministic order.
func (s *SQLiteTokenStore) ListGrantsByOwner(ctx context.Context, tenant TenantKey) ([]GrantHead, error) {
	if s == nil || s.db == nil {
		return nil, errNilDatabase
	}

	ownerTag, err := computeGrantOwnerTag(s.grantOwnerTagKey, tenant)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(
		ctx,
		`SELECT `+grantHeadSelectCols+` FROM mcp_grant_heads WHERE owner_tag = ? ORDER BY provider, grant_id`,
		ownerTag,
	)
	if err != nil {
		return nil, fmt.Errorf("list grant heads by owner: %w", err)
	}

	defer func() { _ = rows.Close() }()

	var out []GrantHead

	for rows.Next() {
		head, scanErr := scanGrantHeadRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}

		out = append(out, head)
	}

	if iterErr := rows.Err(); iterErr != nil {
		return nil, fmt.Errorf("iterate grant heads: %w", iterErr)
	}

	return out, nil
}

// LockUnresolvedExchangingGrants marks any grant heads left in state='exchanging'
// after a prior crash as state='locked' and increments their revision.
func (s *SQLiteTokenStore) LockUnresolvedExchangingGrants(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errNilDatabase
	}

	var locked int64

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, execErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_grant_heads
			 SET state = 'locked', pending_until = NULL, revision = revision + 1
			 WHERE state = 'exchanging'`,
		)
		if execErr != nil {
			return fmt.Errorf("lock unresolved exchanging grants: %w", execErr)
		}

		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("count locked exchanging grants: %w", affErr)
		}

		locked = affected

		return nil
	})
	if err != nil {
		return 0, err
	}

	return locked, nil
}

// PurgeExpiredPendingGrants deletes expired initial pending rows (generation=1)
// and locks expired pending replacement rows (generation>1).
func (s *SQLiteTokenStore) PurgeExpiredPendingGrants(ctx context.Context, now time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errNilDatabase
	}

	nowSec := now.UTC().Unix()

	var total int64

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		lockRes, lockErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_grant_heads
			 SET state = 'locked', pending_until = NULL, revision = revision + 1
			 WHERE state = 'pending' AND generation > 1 AND pending_until IS NOT NULL AND pending_until < ?`,
			nowSec,
		)
		if lockErr != nil {
			return fmt.Errorf("lock expired pending replacement grants: %w", lockErr)
		}

		locked, affErr := lockRes.RowsAffected()
		if affErr != nil {
			return fmt.Errorf("count locked expired pending replacements: %w", affErr)
		}

		delRes, delErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_grant_heads
			 WHERE state = 'pending' AND generation = 1 AND pending_until IS NOT NULL AND pending_until < ?`,
			nowSec,
		)
		if delErr != nil {
			return fmt.Errorf("purge expired initial pending grants: %w", delErr)
		}

		deleted, delAffErr := delRes.RowsAffected()
		if delAffErr != nil {
			return fmt.Errorf("count purged expired initial pending grants: %w", delAffErr)
		}

		total = locked + deleted

		return nil
	})
	if err != nil {
		return 0, err
	}

	return total, nil
}

// PurgeExpiredGrants removes expired grant heads and handles expired pending grants.
func (s *SQLiteTokenStore) PurgeExpiredGrants(ctx context.Context, now time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errNilDatabase
	}

	nowSec := now.UTC().Unix()

	var total int64

	err := s.withImmediateTx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		expRes, expErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_grant_heads WHERE expires_at < ?`,
			nowSec,
		)
		if expErr != nil {
			return fmt.Errorf("purge expired grants: %w", expErr)
		}

		expired, expAffErr := expRes.RowsAffected()
		if expAffErr != nil {
			return fmt.Errorf("count purged expired grants: %w", expAffErr)
		}

		lockRes, lockErr := conn.ExecContext(
			txCtx,
			`UPDATE mcp_grant_heads
			 SET state = 'locked', pending_until = NULL, revision = revision + 1
			 WHERE state = 'pending' AND generation > 1 AND pending_until IS NOT NULL AND pending_until < ?`,
			nowSec,
		)
		if lockErr != nil {
			return fmt.Errorf("lock expired pending replacement grants: %w", lockErr)
		}

		locked, lockAffErr := lockRes.RowsAffected()
		if lockAffErr != nil {
			return fmt.Errorf("count locked expired pending replacements: %w", lockAffErr)
		}

		delRes, delErr := conn.ExecContext(
			txCtx,
			`DELETE FROM mcp_grant_heads
			 WHERE state = 'pending' AND generation = 1 AND pending_until IS NOT NULL AND pending_until < ?`,
			nowSec,
		)
		if delErr != nil {
			return fmt.Errorf("purge expired initial pending grants: %w", delErr)
		}

		deleted, delAffErr := delRes.RowsAffected()
		if delAffErr != nil {
			return fmt.Errorf("count purged expired initial pending grants: %w", delAffErr)
		}

		total = expired + locked + deleted

		return nil
	})
	if err != nil {
		return 0, err
	}

	return total, nil
}

// MemoryTokenStore GrantStore implementation.

type memoryGrantAccountKey struct {
	ownerTagHex   string
	provider      Provider
	accountTagHex string
}

func makeMemoryGrantAccountKey(ownerTag []byte, provider Provider, accountTag []byte) memoryGrantAccountKey {
	return memoryGrantAccountKey{
		ownerTagHex:   hex.EncodeToString(ownerTag),
		provider:      provider,
		accountTagHex: hex.EncodeToString(accountTag),
	}
}

func (m *MemoryTokenStore) hasSealedGrantLocked(tenant TenantKey, provider Provider, account string) (bool, error) {
	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return false, err
	}

	accountTag, err := computeGrantAccountTag(m.grantAccountTagKey, account)
	if err != nil {
		return false, err
	}

	_, exists := m.grantByAccount[makeMemoryGrantAccountKey(ownerTag, provider, accountTag)]

	return exists, nil
}

// CreatePendingGrant inserts a new pending sealed grant head in memory.
func (m *MemoryTokenStore) CreatePendingGrant(
	ctx context.Context,
	tenant TenantKey,
	account string,
	head GrantHead,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("create memory pending grant: %w", err)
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

	prepared := cloneGrantHead(head)
	if len(prepared.OwnerTag) > 0 && !bytes.Equal(prepared.OwnerTag, ownerTag) {
		return GrantHead{}, fmt.Errorf("%w: owner_tag mismatch", errInvalidGrantHead)
	}

	if len(prepared.AccountTag) > 0 && !bytes.Equal(prepared.AccountTag, accountTag) {
		return GrantHead{}, fmt.Errorf("%w: account_tag mismatch", errInvalidGrantHead)
	}

	prepared.OwnerTag = ownerTag
	prepared.AccountTag = accountTag

	if prepared.State != GrantStatePending {
		return GrantHead{}, fmt.Errorf("%w: initial grant head must be pending", errInvalidGrantTransition)
	}

	if prepared.Revision == 0 {
		prepared.Revision = 1
	} else if prepared.Revision != 1 {
		return GrantHead{}, fmt.Errorf("%w: initial grant revision must be 1", errInvalidGrantHead)
	}

	if valErr := validateGrantHead(prepared); valErr != nil {
		return GrantHead{}, valErr
	}

	idKey := hex.EncodeToString(prepared.GrantID)
	accKey := makeMemoryGrantAccountKey(prepared.OwnerTag, prepared.Provider, prepared.AccountTag)
	credKey := memoryCredKey{
		issuer:   normTenant.Issuer,
		subject:  normTenant.Subject,
		provider: prepared.Provider,
		account:  normAccount,
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if dlErr := validateGrantCreationDeadlines(m.now(), prepared.ExpiresAt, prepared.PendingUntil); dlErr != nil {
		return GrantHead{}, dlErr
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

	m.grants[idKey] = cloneGrantHead(prepared)
	m.grantByAccount[accKey] = idKey

	return cloneGrantHead(prepared), nil
}

// CommitGrant atomically transitions a pending grant head to current in memory.
func (m *MemoryTokenStore) CommitGrant(
	ctx context.Context,
	expected GrantExpected,
	blobHash []byte,
	bindingHash []byte,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("commit memory grant: %w", err)
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.State != GrantStatePending {
		return GrantHead{}, fmt.Errorf("%w: commit requires pending state", errInvalidGrantTransition)
	}

	if len(blobHash) != grantHashLen || len(bindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: commit requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	idKey := hex.EncodeToString(expected.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	nowSec := m.now().Unix()

	cur, ok := m.grants[idKey]
	if !ok {
		return GrantHead{}, errGrantNotFound
	}

	if !grantHeadMatchesExpected(cur, ownerTag, expected) ||
		!bytes.Equal(cur.BlobHash, blobHash) ||
		!bytes.Equal(cur.BindingHash, bindingHash) {
		return GrantHead{}, errGrantCASConflict
	}

	expiresElapsed := cur.ExpiresAt < nowSec
	pendingElapsed := cur.PendingUntil == nil || *cur.PendingUntil < nowSec

	if expiresElapsed || pendingElapsed {
		deadlineErr := errGrantPendingExpired
		if expiresElapsed {
			deadlineErr = errGrantExpired
		}

		if cur.Generation > 1 {
			cur.State = GrantStateLocked
			cur.PendingUntil = nil
			cur.Revision++
			m.grants[idKey] = cloneGrantHead(cur)
		}

		return GrantHead{}, deadlineErr
	}

	cur.State = GrantStateCurrent
	cur.PendingUntil = nil
	cur.Revision++
	m.grants[idKey] = cloneGrantHead(cur)

	return cloneGrantHead(cur), nil
}

// BeginGrantExchange atomically transitions a memory grant head from current to exchanging.
func (m *MemoryTokenStore) BeginGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if expected.State != GrantStateCurrent {
		return GrantHead{}, fmt.Errorf("%w: begin exchange requires current state", errInvalidGrantTransition)
	}

	return m.transitionGrantStateMemory(ctx, expected, GrantStateExchanging, true)
}

// FinishGrantExchange atomically transitions a memory grant head from exchanging back to current.
func (m *MemoryTokenStore) FinishGrantExchange(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: finish exchange requires exchanging state", errInvalidGrantTransition)
	}

	return m.transitionGrantStateMemory(ctx, expected, GrantStateCurrent, true)
}

// LockGrant atomically transitions an active memory grant head to locked.
func (m *MemoryTokenStore) LockGrant(ctx context.Context, expected GrantExpected) (GrantHead, error) {
	if expected.State == GrantStateLocked {
		return GrantHead{}, fmt.Errorf("%w: grant head is already locked", errInvalidGrantTransition)
	}

	return m.transitionGrantStateMemory(ctx, expected, GrantStateLocked, false)
}

func (m *MemoryTokenStore) transitionGrantStateMemory(
	ctx context.Context,
	expected GrantExpected,
	nextState GrantState,
	enforceExpiry bool,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("transition memory grant: %w", err)
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if err := nextState.Validate(); err != nil {
		return GrantHead{}, err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	idKey := hex.EncodeToString(expected.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.grants[idKey]
	if !ok {
		return GrantHead{}, errGrantNotFound
	}

	if !grantHeadMatchesExpected(cur, ownerTag, expected) {
		return GrantHead{}, errGrantCASConflict
	}

	if enforceExpiry && cur.ExpiresAt < m.now().Unix() {
		return GrantHead{}, errGrantExpired
	}

	cur.State = nextState
	cur.PendingUntil = nil
	cur.Revision++
	m.grants[idKey] = cloneGrantHead(cur)

	return cloneGrantHead(cur), nil
}

// StageGrantReplacement atomically transitions an exchanging memory grant head to pending next generation.
func (m *MemoryTokenStore) StageGrantReplacement(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
	nextExpiresAt int64,
	pendingUntil int64,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("stage memory grant replacement: %w", err)
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: stage replacement requires exchanging state", errInvalidGrantTransition)
	}

	if nextGeneration != expected.Generation+1 {
		return GrantHead{}, fmt.Errorf("%w: next generation must increment by 1", errInvalidGrantTransition)
	}

	if len(nextBlobHash) != grantHashLen || len(nextBindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: replacement requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	if nextExpiresAt <= 0 {
		return GrantHead{}, fmt.Errorf("%w: stage replacement requires positive expires_at", errInvalidGrantHead)
	}

	if pendingUntil <= 0 {
		return GrantHead{}, fmt.Errorf("%w: stage replacement requires positive pending_until", errInvalidGrantHead)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	idKey := hex.EncodeToString(expected.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	nowSec := now.Unix()

	if winErr := validateGrantPendingWindow(now, pendingUntil); winErr != nil {
		return GrantHead{}, winErr
	}

	cur, ok := m.grants[idKey]
	if !ok {
		return GrantHead{}, errGrantNotFound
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

	effectivePendingUntil := pendingUntil
	if effectivePendingUntil > nextExpiresAt {
		effectivePendingUntil = nextExpiresAt
	}

	if winErr := validateGrantPendingWindow(now, effectivePendingUntil); winErr != nil {
		return GrantHead{}, winErr
	}

	pu := effectivePendingUntil
	cur.Generation = nextGeneration
	cur.BlobHash = cloneBytes(nextBlobHash)
	cur.BindingHash = cloneBytes(nextBindingHash)
	cur.ExpiresAt = nextExpiresAt
	cur.State = GrantStatePending
	cur.PendingUntil = &pu
	cur.Revision++
	m.grants[idKey] = cloneGrantHead(cur)

	return cloneGrantHead(cur), nil
}

// ReplaceGrantCurrent atomically transitions an exchanging memory grant head to current next generation.
func (m *MemoryTokenStore) ReplaceGrantCurrent(
	ctx context.Context,
	expected GrantExpected,
	nextGeneration int64,
	nextBlobHash []byte,
	nextBindingHash []byte,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("replace memory grant current: %w", err)
	}

	if err := validateGrantExpected(expected); err != nil {
		return GrantHead{}, err
	}

	if expected.State != GrantStateExchanging {
		return GrantHead{}, fmt.Errorf("%w: replace current requires exchanging state", errInvalidGrantTransition)
	}

	if nextGeneration != expected.Generation+1 {
		return GrantHead{}, fmt.Errorf("%w: next generation must increment by 1", errInvalidGrantTransition)
	}

	if len(nextBlobHash) != grantHashLen || len(nextBindingHash) != grantHashLen {
		return GrantHead{}, fmt.Errorf("%w: replacement requires 32-byte blob_hash and binding_hash", errInvalidGrantHead)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return GrantHead{}, err
	}

	idKey := hex.EncodeToString(expected.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	nowSec := m.now().Unix()

	cur, ok := m.grants[idKey]
	if !ok {
		return GrantHead{}, errGrantNotFound
	}

	if !grantHeadMatchesExpected(cur, ownerTag, expected) {
		return GrantHead{}, errGrantCASConflict
	}

	if cur.ExpiresAt < nowSec {
		return GrantHead{}, errGrantExpired
	}

	if cur.PendingUntil != nil && *cur.PendingUntil < nowSec {
		return GrantHead{}, errGrantPendingExpired
	}

	cur.Generation = nextGeneration
	cur.BlobHash = cloneBytes(nextBlobHash)
	cur.BindingHash = cloneBytes(nextBindingHash)
	cur.State = GrantStateCurrent
	cur.PendingUntil = nil
	cur.Revision++
	m.grants[idKey] = cloneGrantHead(cur)

	return cloneGrantHead(cur), nil
}

// DeleteGrant removes a sealed grant head matching the full expected version tuple from memory.
func (m *MemoryTokenStore) DeleteGrant(ctx context.Context, expected GrantExpected) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete memory grant: %w", err)
	}

	if err := validateGrantExpected(expected); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, expected.Tenant)
	if err != nil {
		return err
	}

	idKey := hex.EncodeToString(expected.GrantID)

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.grants[idKey]
	if !ok {
		return errGrantNotFound
	}

	if !grantHeadMatchesExpected(cur, ownerTag, expected) {
		return errGrantVersionConflict
	}

	delete(m.grants, idKey)
	delete(m.grantByAccount, makeMemoryGrantAccountKey(cur.OwnerTag, cur.Provider, cur.AccountTag))
	delete(m.vaultGrants, idKey)

	return nil
}

// DeleteGrantByAccount resolves and removes the current sealed grant head matching (tenant, provider, account) from memory.
func (m *MemoryTokenStore) DeleteGrantByAccount(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("delete memory grant by account: %w", err)
	}

	if err := provider.Validate(); err != nil {
		return err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return err
	}

	accountTag, err := computeGrantAccountTag(m.grantAccountTagKey, account)
	if err != nil {
		return err
	}

	accKey := makeMemoryGrantAccountKey(ownerTag, provider, accountTag)

	m.mu.Lock()
	defer m.mu.Unlock()

	idKey, ok := m.grantByAccount[accKey]
	if !ok {
		return errGrantNotFound
	}

	cur, headOK := m.grants[idKey]
	if !headOK {
		delete(m.grantByAccount, accKey)
		return errGrantNotFound
	}

	if !bytes.Equal(cur.OwnerTag, ownerTag) || cur.Provider != provider || !bytes.Equal(cur.AccountTag, accountTag) {
		return errGrantVersionConflict
	}

	delete(m.grantByAccount, accKey)
	delete(m.grants, idKey)
	delete(m.vaultGrants, idKey)

	return nil
}

// GetGrant fetches and validates a sealed grant head owned by tenant from memory.
func (m *MemoryTokenStore) GetGrant(ctx context.Context, tenant TenantKey, grantID []byte) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("get memory grant: %w", err)
	}

	if len(grantID) != grantIDLen {
		return GrantHead{}, fmt.Errorf("%w: grant_id must be %d bytes", errInvalidGrantHead, grantIDLen)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return GrantHead{}, err
	}

	idKey := hex.EncodeToString(grantID)

	m.mu.RLock()
	cur, ok := m.grants[idKey]
	m.mu.RUnlock()

	if !ok || !bytes.Equal(cur.OwnerTag, ownerTag) {
		return GrantHead{}, errGrantNotFound
	}

	if err := validateGrantHead(cur); err != nil {
		return GrantHead{}, err
	}

	return cloneGrantHead(cur), nil
}

// GetGrantByAccount fetches and validates a sealed grant head matching (tenant, provider, account).
func (m *MemoryTokenStore) GetGrantByAccount(
	ctx context.Context,
	tenant TenantKey,
	provider Provider,
	account string,
) (GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return GrantHead{}, fmt.Errorf("get memory grant by account: %w", err)
	}

	if err := provider.Validate(); err != nil {
		return GrantHead{}, err
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return GrantHead{}, err
	}

	accountTag, err := computeGrantAccountTag(m.grantAccountTagKey, account)
	if err != nil {
		return GrantHead{}, err
	}

	accKey := makeMemoryGrantAccountKey(ownerTag, provider, accountTag)

	m.mu.RLock()

	idKey, ok := m.grantByAccount[accKey]

	var cur GrantHead
	if ok {
		cur, ok = m.grants[idKey]
	}

	m.mu.RUnlock()

	if !ok {
		return GrantHead{}, errGrantNotFound
	}

	if err := validateGrantHead(cur); err != nil {
		return GrantHead{}, err
	}

	return cloneGrantHead(cur), nil
}

// ListGrantsByOwner returns all validated sealed grant heads belonging to tenant in deterministic order.
func (m *MemoryTokenStore) ListGrantsByOwner(ctx context.Context, tenant TenantKey) ([]GrantHead, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list memory grants by owner: %w", err)
	}

	ownerTag, err := computeGrantOwnerTag(m.grantOwnerTagKey, tenant)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()

	var out []GrantHead

	for _, head := range m.grants {
		if !bytes.Equal(head.OwnerTag, ownerTag) {
			continue
		}

		if valErr := validateGrantHead(head); valErr != nil {
			m.mu.RUnlock()
			return nil, valErr
		}

		out = append(out, cloneGrantHead(head))
	}

	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return strings.Compare(string(out[i].Provider), string(out[j].Provider)) < 0
		}

		return bytes.Compare(out[i].GrantID, out[j].GrantID) < 0
	})

	return out, nil
}

// LockUnresolvedExchangingGrants marks all exchanging memory grant heads as locked.
func (m *MemoryTokenStore) LockUnresolvedExchangingGrants(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("lock memory exchanging grants: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	var locked int64

	for idKey, head := range m.grants {
		if head.State == GrantStateExchanging {
			head.State = GrantStateLocked
			head.PendingUntil = nil
			head.Revision++
			m.grants[idKey] = head
			locked++
		}
	}

	return locked, nil
}

// PurgeExpiredPendingGrants deletes expired initial pending heads and locks expired pending replacements.
func (m *MemoryTokenStore) PurgeExpiredPendingGrants(ctx context.Context, now time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("purge memory expired pending grants: %w", err)
	}

	nowSec := now.UTC().Unix()

	m.mu.Lock()
	defer m.mu.Unlock()

	var total int64

	for idKey, head := range m.grants {
		if head.State != GrantStatePending || head.PendingUntil == nil || *head.PendingUntil >= nowSec {
			continue
		}

		if head.Generation > 1 {
			head.State = GrantStateLocked
			head.PendingUntil = nil
			head.Revision++
			m.grants[idKey] = head
			total++

			continue
		}

		delete(m.grants, idKey)
		delete(m.grantByAccount, makeMemoryGrantAccountKey(head.OwnerTag, head.Provider, head.AccountTag))
		delete(m.vaultGrants, idKey)

		total++
	}

	return total, nil
}

// PurgeExpiredGrants deletes expired grants and processes expired pending heads in memory.
func (m *MemoryTokenStore) PurgeExpiredGrants(ctx context.Context, now time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("purge memory expired grants: %w", err)
	}

	nowSec := now.UTC().Unix()

	m.mu.Lock()
	defer m.mu.Unlock()

	var total int64

	for idKey, head := range m.grants {
		if head.ExpiresAt < nowSec {
			delete(m.grants, idKey)
			delete(m.grantByAccount, makeMemoryGrantAccountKey(head.OwnerTag, head.Provider, head.AccountTag))
			delete(m.vaultGrants, idKey)

			total++

			continue
		}

		if head.State == GrantStatePending && head.PendingUntil != nil && *head.PendingUntil < nowSec {
			if head.Generation > 1 {
				head.State = GrantStateLocked
				head.PendingUntil = nil
				head.Revision++
				m.grants[idKey] = head
				total++

				continue
			}

			delete(m.grants, idKey)
			delete(m.grantByAccount, makeMemoryGrantAccountKey(head.OwnerTag, head.Provider, head.AccountTag))
			delete(m.vaultGrants, idKey)

			total++
		}
	}

	return total, nil
}

var (
	_ GrantStore                       = (*SQLiteTokenStore)(nil)
	_ GrantStore                       = (*MemoryTokenStore)(nil)
	_ conditionalSharedUpdater         = (*SQLiteTokenStore)(nil)
	_ conditionalSharedUpdater         = (*MemoryTokenStore)(nil)
	_ sharedCredentialExistenceChecker = (*SQLiteTokenStore)(nil)
	_ sharedCredentialExistenceChecker = (*MemoryTokenStore)(nil)
	_ sharedCredentialExistenceChecker = sealedOnlyProviderStore{}
)
