package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testMasterKey(t *testing.T) []byte {
	t.Helper()

	key := make([]byte, masterKeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("read random key: %v", err)
	}

	return key
}

func TestParseMasterKey(t *testing.T) {
	t.Parallel()

	raw := testMasterKey(t)

	for _, tc := range []struct {
		name string
		in   string
	}{
		{name: "hex", in: hex.EncodeToString(raw)},
		{name: "base64_std", in: base64.StdEncoding.EncodeToString(raw)},
		{name: "base64_raw", in: base64.RawStdEncoding.EncodeToString(raw)},
		{name: "base64_raw_url", in: base64.RawURLEncoding.EncodeToString(raw)},
	} {
		got, err := ParseMasterKey(tc.in)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}

		if string(got) != string(raw) {
			t.Fatalf("%s: decoded key mismatch", tc.name)
		}
	}

	for _, bad := range []string{"", "short", hex.EncodeToString(raw[:16])} {
		if _, err := ParseMasterKey(bad); !errors.Is(err, ErrInvalidMasterKey) {
			t.Fatalf("expected ErrInvalidMasterKey for %q, got %v", bad, err)
		}
	}
}

func TestSQLiteAndMemoryTokenStore_CRUDAndIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	key := testMasterKey(t)

	dbPath := filepath.Join(t.TempDir(), "tokens.db")

	sqliteStore, err := NewSQLiteTokenStore(ctx, dbPath, key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = sqliteStore.Close() }()

	info, statErr := os.Stat(dbPath)
	if statErr != nil {
		t.Fatalf("stat sqlite db: %v", statErr)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected sqlite db file mode 0600, got %o", perm)
	}

	memStore, err := NewMemoryTokenStore(key)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	stores := []struct {
		name  string
		store ProviderTokenStore
	}{
		{name: "sqlite", store: sqliteStore},
		{name: "memory", store: memStore},
	}

	tenantA := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "user-a"}
	tenantB := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "user-b"}

	for _, st := range stores {
		credA := StoredCredential{
			Tenant:       tenantA,
			Provider:     ProviderGoogle,
			Account:      "alice@example.com",
			Scopes:       []string{"https://www.googleapis.com/auth/drive.file"},
			RefreshToken: "refresh-token-alice-secret",
			UpdatedAt:    time.Now().UTC().Truncate(time.Second),
		}

		if putErr := st.store.Put(ctx, credA); putErr != nil {
			t.Fatalf("%s put: %v", st.name, putErr)
		}

		got, getErr := st.store.Get(ctx, tenantA, ProviderGoogle, "alice@example.com")
		if getErr != nil {
			t.Fatalf("%s get: %v", st.name, getErr)
		}

		if got.RefreshToken != credA.RefreshToken || got.Account != credA.Account {
			t.Fatalf("%s unexpected credential: %+v", st.name, got)
		}

		// Tenant B cannot read or delete Tenant A's credential.
		if _, crossErr := st.store.Get(ctx, tenantB, ProviderGoogle, "alice@example.com"); !errors.Is(crossErr, ErrCredentialNotFound) {
			t.Fatalf("%s expected ErrCredentialNotFound for cross-tenant get, got %v", st.name, crossErr)
		}

		if delErr := st.store.Delete(ctx, tenantB, ProviderGoogle, "alice@example.com"); !errors.Is(delErr, ErrCredentialNotFound) {
			t.Fatalf("%s expected ErrCredentialNotFound for cross-tenant delete, got %v", st.name, delErr)
		}

		listB, listBErr := st.store.List(ctx, tenantB)
		if listBErr != nil || len(listB) != 0 {
			t.Fatalf("%s expected empty list for tenantB, got %v (err=%v)", st.name, listB, listBErr)
		}

		// Empty issuer or subject must fail validation.
		if badErr := st.store.Put(ctx, StoredCredential{
			Tenant:       TenantKey{Issuer: "", Subject: "user-a"},
			Provider:     ProviderGoogle,
			Account:      "alice@example.com",
			RefreshToken: "x",
		}); !errors.Is(badErr, ErrInvalidTenantKey) {
			t.Fatalf("%s expected ErrInvalidTenantKey, got %v", st.name, badErr)
		}
	}
}

func TestSQLiteTokenStore_AEADNonTransplantableAcrossTenants(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	key := testMasterKey(t)

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "aead.db"), key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	tenantA := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "alice"}
	tenantB := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "bob"}

	const secretRT = "super-secret-refresh-token-12345"

	if putErr := store.Put(ctx, StoredCredential{
		Tenant:       tenantA,
		Provider:     ProviderGoogle,
		Account:      "shared@example.com",
		Scopes:       []string{"drive.file"},
		RefreshToken: secretRT,
	}); putErr != nil {
		t.Fatalf("Put: %v", putErr)
	}

	// Verify ciphertext stored in SQLite is not plaintext.
	var ct []byte

	rowErr := store.DB().QueryRowContext(
		ctx,
		`SELECT refresh_token_ct FROM mcp_provider_tokens WHERE issuer = ? AND subject = ?`,
		tenantA.Issuer,
		tenantA.Subject,
	).Scan(&ct)
	if rowErr != nil {
		t.Fatalf("scan ciphertext: %v", rowErr)
	}

	if strings.Contains(string(ct), secretRT) {
		t.Fatalf("ciphertext contains plaintext refresh token")
	}

	// Transplant Tenant A's ciphertext directly into Tenant B's row in SQLite.
	_, execErr := store.DB().ExecContext(
		ctx,
		`INSERT INTO mcp_provider_tokens (issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tenantB.Issuer,
		tenantB.Subject,
		string(ProviderGoogle),
		"shared@example.com",
		`["drive.file"]`,
		ct,
		time.Now().UTC().Format(time.RFC3339Nano),
	)
	if execErr != nil {
		t.Fatalf("transplant ciphertext: %v", execErr)
	}

	// Decryption for Tenant B MUST fail due to AAD mismatch.
	if _, getErr := store.Get(ctx, tenantB, ProviderGoogle, "shared@example.com"); !errors.Is(getErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on transplanted ciphertext, got %v", getErr)
	}
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", filepath.Base(path), err)
	}

	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", filepath.Base(path), got, want)
	}
}

func TestSQLiteTokenStore_DatabaseAndSidecarsAreOwnerOnly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	key := testMasterKey(t)

	cred := StoredCredential{
		Tenant:       TenantKey{Issuer: "https://id.example.com", Subject: "alice"},
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		RefreshToken: "synthetic-refresh-token",
	}

	t.Run("new database and its sidecars are created 0600", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "tokens.db")

		store, err := NewSQLiteTokenStore(ctx, dbPath, key)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		defer func() { _ = store.Close() }()

		if putErr := store.Put(ctx, cred); putErr != nil {
			t.Fatalf("Put: %v", putErr)
		}

		// A committed write in WAL mode leaves both sidecars on disk while the
		// connection is open; they must have inherited the restricted mode.
		for _, suffix := range []string{"", "-wal", "-shm"} {
			assertFileMode(t, dbPath+suffix, 0o600)
		}
	})

	t.Run("existing wide-open database and sidecars are tightened", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "tokens.db")

		for _, suffix := range []string{"", "-wal", "-shm"} {
			if err := os.WriteFile(dbPath+suffix, nil, 0o600); err != nil {
				t.Fatalf("seed %s: %v", suffix, err)
			}

			// Chmod explicitly: WriteFile's mode is filtered by the process umask.
			if err := os.Chmod(dbPath+suffix, 0o666); err != nil {
				t.Fatalf("chmod %s: %v", suffix, err)
			}
		}

		store, err := NewSQLiteTokenStore(ctx, dbPath, key)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		defer func() { _ = store.Close() }()

		if putErr := store.Put(ctx, cred); putErr != nil {
			t.Fatalf("Put: %v", putErr)
		}

		for _, suffix := range []string{"", "-wal", "-shm"} {
			assertFileMode(t, dbPath+suffix, 0o600)
		}

		got, err := store.Get(ctx, cred.Tenant, cred.Provider, cred.Account)
		if err != nil || got.RefreshToken != cred.RefreshToken {
			t.Fatalf("Get after tightening: token mismatch or error %v", err)
		}
	})

	t.Run("percent-encoded file URI path is decoded like SQLite does", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(t.TempDir(), "state dir")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}

		dbPath := filepath.Join(dir, "tokens db.db")
		dsn := "file:" + strings.ReplaceAll(dbPath, " ", "%20")

		store, err := NewSQLiteTokenStore(ctx, dsn, key)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore(%q): %v", dsn, err)
		}

		defer func() { _ = store.Close() }()

		if putErr := store.Put(ctx, cred); putErr != nil {
			t.Fatalf("Put: %v", putErr)
		}

		for _, suffix := range []string{"", "-wal", "-shm"} {
			assertFileMode(t, dbPath+suffix, 0o600)
		}
	})

	t.Run("mode=rw does not create a missing database", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "tokens.db")

		store, err := NewSQLiteTokenStore(ctx, "file:"+dbPath+"?mode=rw", key)
		if err == nil {
			_ = store.Close()

			t.Fatal("expected an error opening a missing database with mode=rw")
		}

		if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected no database file to be created, stat err = %v", statErr)
		}
	})

	t.Run("conflicting URI mode parameters fail before creating file", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		dbPath := filepath.Join(dir, "b.db")
		dsn := "file:" + dbPath + "?mode=memory&mode=rwc"

		store, err := NewSQLiteTokenStore(ctx, dsn, key)
		if err == nil {
			_ = store.Close()

			t.Fatalf("expected error for conflicting sqlite URI modes %q", dsn)
		}

		if !errors.Is(err, errConflictingSQLiteMode) {
			t.Fatalf("expected errConflictingSQLiteMode, got %v", err)
		}

		if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected conflicting mode URI not to create %q, statErr=%v", dbPath, statErr)
		}
	})

	t.Run("uncreatable database path fails before opening", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "missing-dir", "tokens.db")

		if _, err := NewSQLiteTokenStore(ctx, dbPath, key); err == nil {
			t.Fatal("expected an error when the database file cannot be created")
		}
	})
}

func TestSQLiteTokenStore_LeadingQuestionMarkFilenameIsOwnerOnly(t *testing.T) {
	ctx := context.Background()
	key := testMasterKey(t)

	cred := StoredCredential{
		Tenant:       TenantKey{Issuer: "https://id.example.com", Subject: "alice"},
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		RefreshToken: "synthetic-refresh-token",
	}

	wd := t.TempDir()
	t.Chdir(wd)

	store, err := NewSQLiteTokenStore(ctx, "?tokens.db", key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore(?tokens.db): %v", err)
	}

	defer func() { _ = store.Close() }()

	if putErr := store.Put(ctx, cred); putErr != nil {
		t.Fatalf("Put: %v", putErr)
	}

	for _, suffix := range []string{"", "-wal", "-shm"} {
		assertFileMode(t, filepath.Join(wd, "?tokens.db"+suffix), 0o600)
	}
}

func TestSQLiteCreatesFile(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		dsn  string
		want bool
	}{
		{dsn: "/var/lib/workit/mcp_tokens.db", want: true},
		{dsn: "data/tokens.db?mode=rw", want: true},
		{dsn: "file:/data/tokens.db", want: true},
		{dsn: "file:/data/tokens.db?mode=rwc", want: true},
		{dsn: "file:/data/tokens.db?cache=shared&mode=rw", want: false},
		{dsn: "file:/data/tokens.db?mode=RO", want: false},
	} {
		if got := sqliteCreatesFile(tc.dsn); got != tc.want {
			t.Fatalf("sqliteCreatesFile(%q) = %t, want %t", tc.dsn, got, tc.want)
		}
	}
}

func TestSQLiteDiskPath(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		dsn      string
		want     string
		inMemory bool
		wantErr  error
	}{
		{dsn: "/var/lib/workit/mcp_tokens.db", want: "/var/lib/workit/mcp_tokens.db"},
		{dsn: "data/tokens.db?_pragma=busy_timeout(5000)", want: "data/tokens.db"},
		{dsn: "file:tokens.db", want: "tokens.db"},
		{dsn: "file:/data/tokens.db?cache=shared", want: "/data/tokens.db"},
		{dsn: "file:///data/tokens.db", want: "/data/tokens.db"},
		{dsn: "file://localhost/data/tokens.db", want: "/data/tokens.db"},
		{dsn: "file:/data/state%20dir/tokens%20db.db", want: "/data/state dir/tokens db.db"},
		{dsn: "/data/state%20dir/tokens.db", want: "/data/state%20dir/tokens.db"},
		{dsn: "mode=memory.db", want: "mode=memory.db"},
		{dsn: "/var/lib/mode=memory/tokens.db", want: "/var/lib/mode=memory/tokens.db"},
		{dsn: "file:mode=memory.db", want: "mode=memory.db"},
		{dsn: "file:mode=memory.db?cache=shared", want: "mode=memory.db"},
		{dsn: "tokens.db?mode=memory", want: "tokens.db"},
		{dsn: "?tokens.db", want: "?tokens.db"},
		{dsn: "alias/../tokens.db", want: "alias/../tokens.db"},
		{dsn: "file:alias/../tokens2.db", want: "alias/../tokens2.db"},
		{dsn: ":memory:", inMemory: true},
		{dsn: ":memory:?_pragma=busy_timeout(5000)", inMemory: true},
		{dsn: "file::memory:?cache=shared", inMemory: true},
		{dsn: "file:tokens.db?mode=memory&cache=shared", inMemory: true},
		{dsn: "file:tokens.db?cache=shared&mode=memory", inMemory: true},
		{dsn: "file:tokens.db?mode=memory&mode=memory", inMemory: true},
		{dsn: "file:", inMemory: true},
		{dsn: "file://localhost", wantErr: errInvalidSQLiteURI},
		{dsn: "file:artifacts/b.db?mode=memory&mode=rwc", wantErr: errConflictingSQLiteMode},
		{dsn: "file:artifacts/b.db?mode=rwc&mode=memory", wantErr: errConflictingSQLiteMode},
		{dsn: "file:artifacts/b.db?mode=ro&mode=rw", wantErr: errConflictingSQLiteMode},
	} {
		got, inMemory, err := ResolveSQLiteDBPath(tc.dsn)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ResolveSQLiteDBPath(%q) err = %v, want %v", tc.dsn, err, tc.wantErr)
			}

			continue
		}

		if err != nil {
			t.Fatalf("ResolveSQLiteDBPath(%q) unexpected error: %v", tc.dsn, err)
		}

		if got != tc.want || inMemory != tc.inMemory {
			t.Fatalf("ResolveSQLiteDBPath(%q) = (%q, %t), want (%q, %t)", tc.dsn, got, inMemory, tc.want, tc.inMemory)
		}
	}
}
