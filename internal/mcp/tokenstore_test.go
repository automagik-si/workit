package mcp

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

	tenantA := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "user-1"}
	tenantB := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "user-2"}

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

func TestTokenStore_ConfirmedScopesParity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	key := testMasterKey(t)

	const (
		scopeDrive         = "https://www.googleapis.com/auth/drive"
		scopeDriveMixed    = "https://www.googleapis.com/auth/Drive"
		scopePresentations = "https://www.googleapis.com/auth/presentations"
		scopeReadOnly      = "https://www.googleapis.com/auth/presentations.readonly"
	)

	newStores := []struct {
		name   string
		create func(t *testing.T) (store ProviderTokenStore, reopen func() ProviderTokenStore, cleanup func())
	}{
		{
			name: "memory",
			create: func(t *testing.T) (ProviderTokenStore, func() ProviderTokenStore, func()) {
				t.Helper()

				st, err := NewMemoryTokenStore(key)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				return st, nil, func() {}
			},
		},
		{
			name: "sqlite",
			create: func(t *testing.T) (ProviderTokenStore, func() ProviderTokenStore, func()) {
				t.Helper()

				dbPath := filepath.Join(t.TempDir(), "confirmed.db")

				openStore := func() *SQLiteTokenStore {
					st, err := NewSQLiteTokenStore(ctx, dbPath, key)
					if err != nil {
						t.Fatalf("NewSQLiteTokenStore: %v", err)
					}

					return st
				}

				current := openStore()

				reopen := func() ProviderTokenStore {
					if err := current.Close(); err != nil {
						t.Fatalf("Close sqlite store: %v", err)
					}

					current = openStore()

					return current
				}

				cleanup := func() {
					_ = current.Close()
				}

				return current, reopen, cleanup
			},
		},
	}

	tenantA := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "user-1"}
	tenantB := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "user-2"}

	for _, factory := range newStores {
		t.Run(factory.name, func(t *testing.T) {
			t.Parallel()

			store, reopen, cleanup := factory.create(t)
			defer cleanup()

			// 1. Round-trip normalization (sorted, deduplicated, trimmed, blank entries removed, case-sensitive)
			//    and defensive copy against caller slice mutation.
			inputConfirmed := []string{
				"  " + scopePresentations + "  ",
				"",
				"   ",
				scopeDrive,
				scopeDriveMixed,
				scopeDrive,
			}
			wantConfirmed := []string{scopeDriveMixed, scopeDrive, scopePresentations}

			credA1 := StoredCredential{
				Tenant:          tenantA,
				Provider:        ProviderGoogle,
				Account:         "user1@example.com",
				Scopes:          []string{scopeDrive, scopePresentations},
				ConfirmedScopes: inputConfirmed,
				RefreshToken:    "tok-1",
				UpdatedAt:       time.Now().UTC().Truncate(time.Second),
			}

			if err := store.Put(ctx, credA1); err != nil {
				t.Fatalf("Put credA1: %v", err)
			}

			// Mutate caller's input slice after Put; stored state must be unaffected.
			inputConfirmed[0] = "https://www.googleapis.com/auth/mutated"

			assertGetAndList := func(st ProviderTokenStore, want []string, wantRefresh string) {
				t.Helper()

				got, err := st.Get(ctx, tenantA, ProviderGoogle, credA1.Account)
				if err != nil {
					t.Fatalf("Get: %v", err)
				}

				if got.RefreshToken != wantRefresh {
					t.Fatalf("Get RefreshToken = %q, want %q", got.RefreshToken, wantRefresh)
				}

				if !slices.Equal(got.ConfirmedScopes, want) {
					t.Fatalf("Get ConfirmedScopes = %#v, want %#v", got.ConfirmedScopes, want)
				}

				if want == nil && got.ConfirmedScopes != nil {
					t.Fatalf("Get ConfirmedScopes = %#v, want nil", got.ConfirmedScopes)
				}

				if len(got.ConfirmedScopes) > 0 {
					got.ConfirmedScopes[0] = "https://www.googleapis.com/auth/mutated-from-get"
				}

				listed, err := st.List(ctx, tenantA)
				if err != nil {
					t.Fatalf("List: %v", err)
				}

				var found *StoredCredential

				for i := range listed {
					if listed[i].Provider == ProviderGoogle && listed[i].Account == credA1.Account {
						found = &listed[i]
						break
					}
				}

				if found == nil {
					t.Fatalf("List missing %s", credA1.Account)
				}

				if found.RefreshToken != wantRefresh {
					t.Fatalf("List RefreshToken = %q, want %q", found.RefreshToken, wantRefresh)
				}

				if !slices.Equal(found.ConfirmedScopes, want) {
					t.Fatalf("List ConfirmedScopes = %#v, want %#v", found.ConfirmedScopes, want)
				}

				if want == nil && found.ConfirmedScopes != nil {
					t.Fatalf("List ConfirmedScopes = %#v, want nil", found.ConfirmedScopes)
				}

				if len(found.ConfirmedScopes) > 0 {
					found.ConfirmedScopes[0] = "https://www.googleapis.com/auth/mutated-from-list"
				}

				// Re-read after mutating List slice to confirm defensive copy.
				reRead, err := st.Get(ctx, tenantA, ProviderGoogle, credA1.Account)
				if err != nil {
					t.Fatalf("re-read Get: %v", err)
				}

				if !slices.Equal(reRead.ConfirmedScopes, want) {
					t.Fatalf("re-read ConfirmedScopes = %#v, want %#v", reRead.ConfirmedScopes, want)
				}
			}

			assertGetAndList(store, wantConfirmed, credA1.RefreshToken)

			if reopen != nil {
				store = reopen()
				assertGetAndList(store, wantConfirmed, credA1.RefreshToken)
			}

			// 2. Tenant & account isolation (second account, second tenant, and M365 credential).
			if err := store.Put(ctx, StoredCredential{
				Tenant:          tenantA,
				Provider:        ProviderGoogle,
				Account:         "user2@example.com",
				Scopes:          []string{scopeReadOnly},
				ConfirmedScopes: []string{scopeReadOnly},
				RefreshToken:    "tok-2",
			}); err != nil {
				t.Fatalf("Put credA2: %v", err)
			}

			if err := store.Put(ctx, StoredCredential{
				Tenant:          tenantA,
				Provider:        ProviderM365,
				Account:         "user1@example.com",
				Scopes:          []string{"offline_access", "User.Read"},
				ConfirmedScopes: nil,
				RefreshToken:    "tok-3",
			}); err != nil {
				t.Fatalf("Put m365: %v", err)
			}

			if err := store.Put(ctx, StoredCredential{
				Tenant:          tenantB,
				Provider:        ProviderGoogle,
				Account:         "user1@example.com",
				Scopes:          []string{scopeDrive},
				ConfirmedScopes: []string{"", " \t "},
				RefreshToken:    "tok-4",
			}); err != nil {
				t.Fatalf("Put tenantB: %v", err)
			}

			gotA2, err := store.Get(ctx, tenantA, ProviderGoogle, "user2@example.com")
			if err != nil || !slices.Equal(gotA2.ConfirmedScopes, []string{scopeReadOnly}) {
				t.Fatalf("tenantA secondary ConfirmedScopes = %#v (err=%v), want [%q]", gotA2.ConfirmedScopes, err, scopeReadOnly)
			}

			gotM365, err := store.Get(ctx, tenantA, ProviderM365, "user1@example.com")
			if err != nil || gotM365.ConfirmedScopes != nil {
				t.Fatalf("tenantA m365 ConfirmedScopes = %#v (err=%v), want nil", gotM365.ConfirmedScopes, err)
			}

			gotB, err := store.Get(ctx, tenantB, ProviderGoogle, "user1@example.com")
			if err != nil || gotB.ConfirmedScopes != nil {
				t.Fatalf("tenantB ConfirmedScopes = %#v (err=%v), want nil", gotB.ConfirmedScopes, err)
			}

			// 3. Reconnect replacement: narrower ConfirmedScopes replaces older grants atomically.
			credA1.Scopes = []string{scopeReadOnly}
			credA1.ConfirmedScopes = []string{scopeReadOnly}
			credA1.RefreshToken = "tok-5"

			if err := store.Put(ctx, credA1); err != nil {
				t.Fatalf("Put narrowed credA1: %v", err)
			}

			assertGetAndList(store, []string{scopeReadOnly}, credA1.RefreshToken)

			if reopen != nil {
				store = reopen()
				assertGetAndList(store, []string{scopeReadOnly}, credA1.RefreshToken)
			}

			// 4. Reconnect replacement: empty ConfirmedScopes clears stored confirmed_scopes_json cleanly.
			credA1.ConfirmedScopes = []string{}
			credA1.RefreshToken = "tok-6"

			if err := store.Put(ctx, credA1); err != nil {
				t.Fatalf("Put cleared credA1: %v", err)
			}

			assertGetAndList(store, nil, credA1.RefreshToken)

			if reopen != nil {
				store = reopen()
				assertGetAndList(store, nil, credA1.RefreshToken)

				if sqlStore, ok := store.(*SQLiteTokenStore); ok {
					var rawConfirmed sql.NullString

					err := sqlStore.DB().QueryRowContext(
						ctx,
						`SELECT confirmed_scopes_json FROM mcp_provider_tokens WHERE issuer = ? AND subject = ? AND provider = ? AND account = ?`,
						tenantA.Issuer,
						tenantA.Subject,
						string(ProviderGoogle),
						credA1.Account,
					).Scan(&rawConfirmed)
					if err != nil {
						t.Fatalf("query raw confirmed_scopes_json: %v", err)
					}

					if rawConfirmed.Valid {
						t.Fatalf("expected SQL NULL for cleared confirmed_scopes_json, got %q", rawConfirmed.String)
					}
				}
			}
		})
	}
}

func TestSQLiteTokenStore_LegacyUpgradeNoConfirmedScopesBackfill(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	key := testMasterKey(t)
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Build a pre-migration database whose mcp_provider_tokens table has NO confirmed_scopes_json column.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy db: %v", err)
	}

	const legacySchema = `
	CREATE TABLE mcp_provider_tokens (
		issuer TEXT NOT NULL,
		subject TEXT NOT NULL,
		provider TEXT NOT NULL,
		account TEXT NOT NULL,
		scopes_json TEXT NOT NULL,
		refresh_token_ct BLOB NOT NULL,
		updated_at TEXT NOT NULL,
		PRIMARY KEY (issuer, subject, provider, account)
	);`
	if _, execErr := rawDB.ExecContext(ctx, legacySchema); execErr != nil {
		_ = rawDB.Close()

		t.Fatalf("create legacy schema: %v", execErr)
	}

	tenant := TenantKey{Issuer: "https://id.automagik.si/api/auth", Subject: "legacy-user"}
	account := "legacy@example.com"
	legacyScopes := []string{
		"https://www.googleapis.com/auth/drive",
		"https://www.googleapis.com/auth/presentations",
	}

	subkey, err := deriveSubkey(key, "workit-mcp:tokenstore")
	if err != nil {
		_ = rawDB.Close()

		t.Fatalf("deriveSubkey: %v", err)
	}

	ct, err := encryptWithAAD(subkey, credentialAAD(tenant, ProviderGoogle, account), []byte("tok-7"))
	if err != nil {
		_ = rawDB.Close()

		t.Fatalf("encryptWithAAD: %v", err)
	}

	if _, insertErr := rawDB.ExecContext(
		ctx,
		`INSERT INTO mcp_provider_tokens (issuer, subject, provider, account, scopes_json, refresh_token_ct, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tenant.Issuer,
		tenant.Subject,
		string(ProviderGoogle),
		account,
		`["https://www.googleapis.com/auth/drive","https://www.googleapis.com/auth/presentations"]`,
		ct,
		time.Now().UTC().Format(time.RFC3339Nano),
	); insertErr != nil {
		_ = rawDB.Close()

		t.Fatalf("insert legacy row: %v", insertErr)
	}

	if closeErr := rawDB.Close(); closeErr != nil {
		t.Fatalf("close raw legacy db: %v", closeErr)
	}

	// Reopen via NewSQLiteTokenStore; migration must add confirmed_scopes_json with ZERO backfill.
	store, err := NewSQLiteTokenStore(ctx, dbPath, key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore upgrade: %v", err)
	}

	hasCol, err := sqliteTableHasColumn(ctx, store.DB(), "mcp_provider_tokens", "confirmed_scopes_json")
	if err != nil || !hasCol {
		_ = store.Close()

		t.Fatalf("confirmed_scopes_json column missing after migration (hasCol=%t, err=%v)", hasCol, err)
	}

	got, err := store.Get(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		_ = store.Close()

		t.Fatalf("Get legacy row: %v", err)
	}

	if !slices.Equal(got.Scopes, legacyScopes) || got.RefreshToken != "tok-7" {
		_ = store.Close()

		t.Fatalf("legacy row corrupted: %+v", got)
	}

	if got.ConfirmedScopes != nil {
		_ = store.Close()

		t.Fatalf("legacy row must NOT backfill ConfirmedScopes from scopes_json, got %#v", got.ConfirmedScopes)
	}

	listed, err := store.List(ctx, tenant)
	if err != nil || len(listed) != 1 || listed[0].ConfirmedScopes != nil || !slices.Equal(listed[0].Scopes, legacyScopes) {
		_ = store.Close()

		t.Fatalf("List legacy row = %+v (err=%v), want intact Scopes and nil ConfirmedScopes", listed, err)
	}

	// Reopening a second time must remain idempotent and keep legacy ConfirmedScopes nil.
	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close after first open: %v", closeErr)
	}

	store, err = NewSQLiteTokenStore(ctx, dbPath, key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore second open: %v", err)
	}

	// Subsequent Put persists ConfirmedScopes and survives close/reopen.
	wantConfirmed := []string{"https://www.googleapis.com/auth/presentations"}
	if putErr := store.Put(ctx, StoredCredential{
		Tenant:          tenant,
		Provider:        ProviderGoogle,
		Account:         account,
		Scopes:          legacyScopes,
		ConfirmedScopes: wantConfirmed,
		RefreshToken:    "tok-8",
	}); putErr != nil {
		_ = store.Close()

		t.Fatalf("Put reconnected row: %v", putErr)
	}

	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close after reconnect Put: %v", closeErr)
	}

	store, err = NewSQLiteTokenStore(ctx, dbPath, key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore third open: %v", err)
	}

	defer func() { _ = store.Close() }()

	gotAfter, err := store.Get(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		t.Fatalf("Get after reopen: %v", err)
	}

	if gotAfter.RefreshToken != "tok-8" || !slices.Equal(gotAfter.ConfirmedScopes, wantConfirmed) {
		t.Fatalf("reopened credential = %+v, want ConfirmedScopes=%v", gotAfter, wantConfirmed)
	}

	listedAfter, err := store.List(ctx, tenant)
	if err != nil || len(listedAfter) != 1 || !slices.Equal(listedAfter[0].ConfirmedScopes, wantConfirmed) {
		t.Fatalf("List after reopen = %+v (err=%v), want ConfirmedScopes=%v", listedAfter, err, wantConfirmed)
	}
}

func TestSQLiteTokenStore_OneCurrentIndexMigrationPlanAndContention(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	key := make([]byte, masterKeyLen)
	for i := range key {
		key[i] = byte(i + 11)
	}

	// 1. Fresh DB migration & idempotent reopen + EXPLAIN QUERY PLAN verification.
	dbPath := filepath.Join(t.TempDir(), "one_current_plan.db")

	store, err := NewSQLiteTokenStore(ctx, dbPath, key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	// Verify idempotent reopen.
	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close first open: %v", closeErr)
	}

	store, err = NewSQLiteTokenStore(ctx, dbPath, key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore reopen: %v", err)
	}

	defer func() { _ = store.Close() }()

	// Seed multiple families and perform 100 rotations in the target family.
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "plan-user"}
	targetFam := mustCanonicalTestFamilyID(t, 700)
	now := time.Now().UTC()
	curRT := "rt-plan-000"

	if cErr := store.createOAuthRefreshToken(ctx, targetFam, curRT, refreshTokenRecord{
		ClientID:       "plan-client",
		Subject:        tenant.Subject,
		UpstreamIssuer: tenant.Issuer,
		Scopes:         []string{scopeRead, scopeWrite},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); cErr != nil {
		t.Fatalf("create target family: %v", cErr)
	}

	for i := range 20 {
		otherFam := mustCanonicalTestFamilyID(t, 701+i)
		if cErr := store.createOAuthRefreshToken(ctx, otherFam, fmt.Sprintf("rt-other-%03d", i), refreshTokenRecord{
			ClientID:       "plan-client",
			Subject:        fmt.Sprintf("other-user-%d", i),
			UpstreamIssuer: tenant.Issuer,
			Scopes:         []string{scopeRead},
			ExpiresAt:      now.Add(24 * time.Hour),
		}, now); cErr != nil {
			t.Fatalf("create bystander family %d: %v", i, cErr)
		}
	}

	for step := range 100 {
		nextRT := fmt.Sprintf("rt-plan-%03d", step+1)
		stepTime := now.Add(time.Duration(step+1) * time.Millisecond)

		_, status, rotErr := store.rotateOAuthRefreshToken(
			ctx, curRT, "plan-client", nextRT, stepTime.Add(24*time.Hour), stepTime,
		)
		if rotErr != nil || status != refreshRotateOK {
			t.Fatalf("rotation %d failed: status=%v err=%v", step, status, rotErr)
		}

		curRT = nextRT
	}

	// Measure liveOAuthFamily lookup after 100 rotations (must stay fast and exact).
	ownerDigest, err := oauthOwnerDigest(store.oauthOwnerIndexKey, tenant)
	if err != nil {
		t.Fatalf("oauthOwnerDigest: %v", err)
	}

	start := time.Now()
	live, err := store.liveOAuthFamily(ctx, tenant, targetFam, "plan-client", []string{scopeWrite, scopeRead}, now.Add(200*time.Millisecond))
	elapsed := time.Since(start)

	if err != nil || !live {
		t.Fatalf("liveOAuthFamily after 100 rotations = (%t, %v), want (true, nil)", live, err)
	}

	if elapsed > 500*time.Millisecond {
		t.Fatalf("liveOAuthFamily after 100 rotations took %v, want < 500ms", elapsed)
	}

	// Verify EXPLAIN QUERY PLAN with the actual modernc.org/sqlite driver and populated rows.
	const explainSQL = `
	EXPLAIN QUERY PLAN
	SELECT t.token_hash, t.ciphertext, t.expires_at
	FROM mcp_oauth_refresh_families AS f
	JOIN mcp_oauth_refresh_tokens AS t ON t.family_id = f.family_id
	WHERE f.family_id = ? AND f.revoked = 0 AND f.owner_digest = ?
		AND t.used = 0 AND t.expires_at >= ?;`

	rows, err := store.DB().QueryContext(ctx, explainSQL, targetFam, ownerDigest, now.UnixNano())
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}

	defer func() { _ = rows.Close() }()

	var planLines []string

	for rows.Next() {
		var (
			id     int
			parent int
			notuse int
			detail string
		)
		if scanErr := rows.Scan(&id, &parent, &notuse, &detail); scanErr != nil {
			t.Fatalf("scan EXPLAIN QUERY PLAN: %v", scanErr)
		}

		planLines = append(planLines, detail)
	}

	if iterErr := rows.Err(); iterErr != nil {
		t.Fatalf("iterate EXPLAIN QUERY PLAN: %v", iterErr)
	}

	fullPlan := strings.Join(planLines, "\n")
	if strings.Contains(fullPlan, "SCAN ") {
		t.Fatalf("EXPLAIN QUERY PLAN performed a table scan:\n%s", fullPlan)
	}

	if !strings.Contains(fullPlan, "sqlite_autoindex_mcp_oauth_refresh_families_1") ||
		!strings.Contains(fullPlan, "idx_mcp_oauth_one_current") {
		t.Fatalf("EXPLAIN QUERY PLAN did not use expected indexes:\n%s", fullPlan)
	}

	// Verify existing full family index and owner_digest index are preserved.
	for _, wantIdx := range []string{
		"idx_mcp_oauth_refresh_tokens_family",
		"idx_mcp_oauth_refresh_families_owner",
		"idx_mcp_oauth_one_current",
	} {
		var gotName string
		if scanErr := store.DB().QueryRowContext(
			ctx,
			`SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?`,
			wantIdx,
		).Scan(&gotName); scanErr != nil {
			t.Fatalf("expected index %s to exist: %v", wantIdx, scanErr)
		}
	}
}

func TestSQLiteTokenStore_MigrationRefusesDuplicateCurrentAndInvalidIndex(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	key := make([]byte, masterKeyLen)
	for i := range key {
		key[i] = byte(i + 23)
	}

	refreshKey, err := deriveSubkey(key, "workit-mcp:oauth-refresh-tokens")
	if err != nil {
		t.Fatalf("deriveSubkey: %v", err)
	}

	// 1. Legacy DB containing two used=0 rows for the same family_id MUST fail startup explicitly!
	dupPath := filepath.Join(t.TempDir(), "dup_current.db")
	legacyDB := seedLegacySQLiteDBWithoutOwnerDigest(t, dupPath)
	now := time.Now().UTC()
	dupFam := mustCanonicalTestFamilyID(t, 801)

	if _, execErr := legacyDB.ExecContext(
		ctx,
		`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at) VALUES (?, 0, ?)`,
		dupFam, now.UnixNano(),
	); execErr != nil {
		t.Fatalf("insert dup family: %v", execErr)
	}

	for _, tok := range []string{"rt-dup-1", "rt-dup-2"} {
		insertLegacyRefreshRow(t, legacyDB, refreshKey, dupFam, tok, refreshTokenRecord{
			ClientID:       "c1",
			Subject:        "alice",
			UpstreamIssuer: DefaultUpstreamIssuer,
			Scopes:         []string{scopeRead},
			ExpiresAt:      now.Add(24 * time.Hour),
		}, 0)
	}

	if closeErr := legacyDB.Close(); closeErr != nil {
		t.Fatalf("close legacyDB: %v", closeErr)
	}

	if s, openErr := NewSQLiteTokenStore(ctx, dupPath, key); !errors.Is(openErr, errDuplicateCurrentRefreshToken) {
		if s != nil {
			_ = s.Close()
		}

		t.Fatalf("NewSQLiteTokenStore with duplicate used=0 = %v, want errDuplicateCurrentRefreshToken", openErr)
	}

	// Verify rollback left BOTH duplicate rows untouched (never picked an arbitrary winner) and no partial index created.
	checkDB, err := sql.Open("sqlite", dupPath)
	if err != nil {
		t.Fatalf("reopen checkDB: %v", err)
	}

	defer func() { _ = checkDB.Close() }()

	var activeCount int
	if err := checkDB.QueryRowContext(
		ctx, `SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE family_id = ? AND used = 0`, dupFam,
	).Scan(&activeCount); err != nil {
		t.Fatalf("count active rows: %v", err)
	}

	if activeCount != 2 {
		t.Fatalf("expected 2 untouched active rows after failed migration, got %d", activeCount)
	}

	var idxCount int
	if err := checkDB.QueryRowContext(
		ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_mcp_oauth_one_current'`,
	).Scan(&idxCount); err != nil {
		t.Fatalf("count index: %v", err)
	}

	if idxCount != 0 {
		t.Fatalf("expected idx_mcp_oauth_one_current not to exist after rollback, got %d", idxCount)
	}

	// 2. Pre-existing drifted indexes with the canonical name MUST fail verification,
	// roll back without altering existing data, and continue failing on reopen!
	invalidIndexCases := []struct {
		name string
		ddl  string
	}{
		{
			name: "non_unique_non_partial",
			ddl:  `CREATE INDEX idx_mcp_oauth_one_current ON mcp_oauth_refresh_tokens(family_id)`,
		},
		{
			name: "narrower_where_predicate",
			ddl:  `CREATE UNIQUE INDEX idx_mcp_oauth_one_current ON mcp_oauth_refresh_tokens(family_id) WHERE used = 0 AND expires_at > 0`,
		},
		{
			name: "composite_expression_key",
			ddl:  `CREATE UNIQUE INDEX idx_mcp_oauth_one_current ON mcp_oauth_refresh_tokens(family_id, lower(token_hash)) WHERE used = 0`,
		},
		{
			name: "parenthesized_conjunction_predicate",
			ddl:  `CREATE UNIQUE INDEX idx_mcp_oauth_one_current ON mcp_oauth_refresh_tokens(family_id) WHERE (used = 0) AND (expires_at > 0)`,
		},
	}

	for i, tc := range invalidIndexCases {
		badIdxPath := filepath.Join(t.TempDir(), "bad_idx_"+tc.name+".db")
		badDB := seedLegacySQLiteDBWithoutOwnerDigest(t, badIdxPath)
		seedFam := mustCanonicalTestFamilyID(t, 820+i)

		if _, execErr := badDB.ExecContext(
			ctx,
			`INSERT INTO mcp_oauth_refresh_families (family_id, revoked, updated_at) VALUES (?, 0, ?)`,
			seedFam, now.UnixNano(),
		); execErr != nil {
			t.Fatalf("%s: insert seed family: %v", tc.name, execErr)
		}

		insertLegacyRefreshRow(t, badDB, refreshKey, seedFam, "rt-seed-"+tc.name, refreshTokenRecord{
			ClientID:       "c1",
			Subject:        "alice",
			UpstreamIssuer: DefaultUpstreamIssuer,
			Scopes:         []string{scopeRead},
			ExpiresAt:      now.Add(24 * time.Hour),
		}, 0)

		if _, execErr := badDB.ExecContext(ctx, tc.ddl); execErr != nil {
			t.Fatalf("%s: create drifted index: %v", tc.name, execErr)
		}

		if closeErr := badDB.Close(); closeErr != nil {
			t.Fatalf("%s: close badDB: %v", tc.name, closeErr)
		}

		// First open and reopen MUST both refuse the drifted index.
		for attempt := range 2 {
			if s, openErr := NewSQLiteTokenStore(ctx, badIdxPath, key); !errors.Is(openErr, errInvalidCurrentRefreshIndex) {
				if s != nil {
					_ = s.Close()
				}

				t.Fatalf("%s attempt %d: NewSQLiteTokenStore = %v, want errInvalidCurrentRefreshIndex", tc.name, attempt+1, openErr)
			}
		}

		// Verify rollback preserved existing rows and left the drifted index intact.
		verifyDB, openRawErr := sql.Open("sqlite", badIdxPath)
		if openRawErr != nil {
			t.Fatalf("%s: reopen raw db: %v", tc.name, openRawErr)
		}

		var rowCount int
		if scanErr := verifyDB.QueryRowContext(
			ctx, `SELECT COUNT(*) FROM mcp_oauth_refresh_tokens WHERE family_id = ? AND used = 0`, seedFam,
		).Scan(&rowCount); scanErr != nil {
			_ = verifyDB.Close()

			t.Fatalf("%s: count seed rows: %v", tc.name, scanErr)
		}

		if rowCount != 1 {
			_ = verifyDB.Close()

			t.Fatalf("%s: expected 1 untouched row after rollback, got %d", tc.name, rowCount)
		}

		var gotIndexSQL string
		if scanErr := verifyDB.QueryRowContext(
			ctx, `SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_mcp_oauth_one_current'`,
		).Scan(&gotIndexSQL); scanErr != nil {
			_ = verifyDB.Close()

			t.Fatalf("%s: inspect preserved index sql: %v", tc.name, scanErr)
		}

		if gotIndexSQL != tc.ddl {
			_ = verifyDB.Close()

			t.Fatalf("%s: drifted index sql mutated to %q, want %q", tc.name, gotIndexSQL, tc.ddl)
		}

		_ = verifyDB.Close()
	}

	// 3. Canonical quoted/parenthesized equivalent DDL MUST still pass verification.
	quotedPath := filepath.Join(t.TempDir(), "canonical_quoted_idx.db")
	quotedDB := seedLegacySQLiteDBWithoutOwnerDigest(t, quotedPath)

	if _, execErr := quotedDB.ExecContext(
		ctx,
		`CREATE UNIQUE INDEX "idx_mcp_oauth_one_current" ON "mcp_oauth_refresh_tokens" ("family_id") WHERE ("used" = 0)`,
	); execErr != nil {
		t.Fatalf("create canonical quoted index: %v", execErr)
	}

	if closeErr := quotedDB.Close(); closeErr != nil {
		t.Fatalf("close quotedDB: %v", closeErr)
	}

	quotedStore, openErr := NewSQLiteTokenStore(ctx, quotedPath, key)
	if openErr != nil {
		t.Fatalf("NewSQLiteTokenStore with canonical quoted index = %v, want nil", openErr)
	}

	_ = quotedStore.Close()
}

func TestMemoryOAuthStateStore_LiveFamilyParity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	mem := newMemoryOAuthStateStore()
	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "mem-user"}
	famID := mustCanonicalTestFamilyID(t, 901)
	t0 := time.Now().UTC().Truncate(time.Second)
	exp := t0.Add(time.Hour)

	if err := mem.createOAuthRefreshToken(ctx, famID, "rt-mem-1", refreshTokenRecord{
		ClientID:       "mem-client",
		Subject:        tenant.Subject,
		UpstreamIssuer: tenant.Issuer,
		Scopes:         []string{scopeRead, scopeWrite},
		ExpiresAt:      exp,
	}, t0); err != nil {
		t.Fatalf("createOAuthRefreshToken: %v", err)
	}

	// Duplicate family creation MUST fail.
	if err := mem.createOAuthRefreshToken(ctx, famID, "rt-mem-dup", refreshTokenRecord{
		ClientID:       "mem-client",
		Subject:        tenant.Subject,
		UpstreamIssuer: tenant.Issuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      exp,
	}, t0); !errors.Is(err, errDuplicateRefreshFamily) {
		t.Fatalf("duplicate family create = %v, want errDuplicateRefreshFamily", err)
	}

	// Exact expiry equality allowed; 1ns past expiry denied.
	if live, err := mem.liveOAuthFamily(ctx, tenant, famID, "mem-client", []string{scopeWrite, scopeRead}, exp); err != nil || !live {
		t.Fatalf("exact expiry boundary = (%t, %v), want (true, nil)", live, err)
	}

	if live, err := mem.liveOAuthFamily(ctx, tenant, famID, "mem-client", []string{scopeRead, scopeWrite}, exp.Add(time.Nanosecond)); err != nil || live {
		t.Fatalf("past expiry = (%t, %v), want (false, nil)", live, err)
	}

	// Rotate updates currentTokenHash cleanly; reuse revokes family and clears currentTokenHash.
	if _, st, err := mem.rotateOAuthRefreshToken(ctx, "rt-mem-1", "mem-client", "rt-mem-2", exp.Add(time.Hour), t0.Add(time.Minute)); err != nil || st != refreshRotateOK {
		t.Fatalf("rotate = (%v, %v), want ok", st, err)
	}

	if live, err := mem.liveOAuthFamily(ctx, tenant, famID, "mem-client", []string{scopeRead, scopeWrite}, t0.Add(2*time.Minute)); err != nil || !live {
		t.Fatalf("live after rotate = (%t, %v), want (true, nil)", live, err)
	}

	if _, st, err := mem.rotateOAuthRefreshToken(ctx, "rt-mem-1", "mem-client", "rt-mem-3", exp.Add(2*time.Hour), t0.Add(3*time.Minute)); err != nil || st != refreshRotateReusedOrRevoked {
		t.Fatalf("reuse rotate = (%v, %v), want reused", st, err)
	}

	if live, err := mem.liveOAuthFamily(ctx, tenant, famID, "mem-client", []string{scopeRead, scopeWrite}, t0.Add(3*time.Minute)); err != nil || live {
		t.Fatalf("live after reuse = (%t, %v), want (false, nil)", live, err)
	}
}

func TestSQLiteTokenStore_LiveFamilyLookupBudgetEnforcedAfterPostScanWork(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	key := make([]byte, masterKeyLen)
	for i := range key {
		key[i] = byte(i + 41)
	}

	store, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "lookup_budget.db"), key)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = store.Close() }()

	// Use a short per-store lookup timeout so the test deterministically exercises
	// lookupCtx expiry (while the parent context has no deadline) without waiting 1s+.
	store.familyLookupTimeout = 40 * time.Millisecond

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "budget-user"}
	famID := mustCanonicalTestFamilyID(t, 951)
	t0 := time.Now().UTC().Truncate(time.Second)
	exp := t0.Add(time.Hour)

	if err := store.createOAuthRefreshToken(ctx, famID, "rt-budget-1", refreshTokenRecord{
		ClientID:       "budget-client",
		Subject:        tenant.Subject,
		UpstreamIssuer: tenant.Issuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      exp,
	}, t0); err != nil {
		t.Fatalf("createOAuthRefreshToken: %v", err)
	}

	// 1. Live record where the second (post-scan) clock call outlives lookupCtx MUST
	// return typed unavailability — NEVER (true, nil).
	var calls int

	live, lookupErr := store.liveOAuthFamilyNow(ctx, tenant, famID, "budget-client", []string{scopeRead}, func() time.Time {
		calls++
		if calls == 2 {
			time.Sleep(80 * time.Millisecond)
		}

		return t0
	})
	if live || !errors.Is(lookupErr, errBrokerSessionUnavailable) || !errors.Is(lookupErr, context.DeadlineExceeded) {
		t.Fatalf("post-scan budget expiry on live record = (%t, %v), want (false, errBrokerSessionUnavailable/DeadlineExceeded)", live, lookupErr)
	}

	// 2. Post-scan clock call that both outlives lookupCtx AND returns a timestamp past
	// expiry MUST STILL return typed unavailability — NOT ordinary (false, nil) denial.
	calls = 0

	live, lookupErr = store.liveOAuthFamilyNow(ctx, tenant, famID, "budget-client", []string{scopeRead}, func() time.Time {
		calls++
		if calls == 2 {
			time.Sleep(80 * time.Millisecond)

			return exp.Add(time.Minute)
		}

		return t0
	})
	if live || !errors.Is(lookupErr, errBrokerSessionUnavailable) || !errors.Is(lookupErr, context.DeadlineExceeded) {
		t.Fatalf("post-scan budget expiry past record expiry = (%t, %v), want (false, errBrokerSessionUnavailable/DeadlineExceeded)", live, lookupErr)
	}

	// 3. Within budget, the same live family still returns (true, nil).
	live, lookupErr = store.liveOAuthFamilyNow(ctx, tenant, famID, "budget-client", []string{scopeRead}, func() time.Time {
		return t0
	})
	if !live || lookupErr != nil {
		t.Fatalf("within-budget live lookup = (%t, %v), want (true, nil)", live, lookupErr)
	}
}

func TestSQLiteGrantHeadsMigrationFKEnforcementAndRollback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x5a, masterKeyLen)
	dbPath := filepath.Join(t.TempDir(), "grant-migration.db")
	alice := TenantKey{Issuer: "https://id.example.test", Subject: "alice-mig"}
	now := time.Now().UTC()

	// 1. Fresh open enables foreign_keys=1, passes foreign_key_check, creates exact schema.
	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore fresh: %v", err)
	}

	var fkEnabled int
	if fkErr := store.DB().QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&fkEnabled); fkErr != nil {
		t.Fatalf("query PRAGMA foreign_keys: %v", fkErr)
	}

	if fkEnabled != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", fkEnabled)
	}

	// Verify zero credential/ciphertext/client-secret columns in mcp_grant_heads.
	colRows, colErr := store.DB().QueryContext(ctx, `PRAGMA table_info('mcp_grant_heads')`)
	if colErr != nil {
		t.Fatalf("PRAGMA table_info(mcp_grant_heads): %v", colErr)
	}

	defer func() { _ = colRows.Close() }()

	var cols []string

	for colRows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if scanErr := colRows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); scanErr != nil {
			t.Fatalf("scan table_info: %v", scanErr)
		}

		cols = append(cols, name)
	}

	if iterErr := colRows.Err(); iterErr != nil {
		t.Fatalf("iterate table_info: %v", iterErr)
	}

	if closeErr := colRows.Close(); closeErr != nil {
		t.Fatalf("close table_info: %v", closeErr)
	}

	if len(cols) != len(expectedGrantHeadColumns) {
		t.Fatalf("mcp_grant_heads column count = %d (%v), want %d", len(cols), cols, len(expectedGrantHeadColumns))
	}

	for _, col := range cols {
		if _, ok := expectedGrantHeadColumns[col]; !ok {
			t.Fatalf("unexpected column %q in mcp_grant_heads", col)
		}
	}

	// Insert a current head, an exchanging head (crash simulation), and an expired initial pending head.
	curHead := makeTestGrantHead(CustodyClient, 0xa1, 0x11, 0x22, 0x33, now.Add(24*time.Hour).Unix(), now.Add(5*time.Minute).Unix())

	c1, err := store.CreatePendingGrant(ctx, alice, "cur@example.test", curHead)
	if err != nil {
		t.Fatalf("CreatePendingGrant cur: %v", err)
	}

	if _, commitErr := store.CommitGrant(ctx, expectedFromHead(alice, c1), c1.BlobHash, c1.BindingHash); commitErr != nil {
		t.Fatalf("CommitGrant cur: %v", commitErr)
	}

	exchHead := makeTestGrantHead(CustodyClient, 0xa2, 0x11, 0x22, 0x33, now.Add(24*time.Hour).Unix(), now.Add(5*time.Minute).Unix())

	e1, err := store.CreatePendingGrant(ctx, alice, "exch@example.test", exchHead)
	if err != nil {
		t.Fatalf("CreatePendingGrant exch: %v", err)
	}

	e2, err := store.CommitGrant(ctx, expectedFromHead(alice, e1), e1.BlobHash, e1.BindingHash)
	if err != nil {
		t.Fatalf("CommitGrant exch: %v", err)
	}

	if _, exchErr := store.BeginGrantExchange(ctx, expectedFromHead(alice, e2)); exchErr != nil {
		t.Fatalf("BeginGrantExchange exch: %v", exchErr)
	}

	// Seed an initial pending grant in the past using a controlled clock so it is expired on reopen.
	seedPast := now.Add(-10 * time.Minute)
	store.nowFn = func() time.Time { return seedPast }

	expPending := makeTestGrantHead(CustodyClient, 0xa3, 0x11, 0x22, 0x33, now.Add(24*time.Hour).Unix(), seedPast.Add(2*time.Minute).Unix())
	if _, pendErr := store.CreatePendingGrant(ctx, alice, "expired@example.test", expPending); pendErr != nil {
		t.Fatalf("CreatePendingGrant expired pending: %v", pendErr)
	}

	store.nowFn = nil

	// Repeat migration idempotently on open DB before reopen.
	if migErr := ensureGrantHeadsSchema(ctx, store.DB()); migErr != nil {
		t.Fatalf("repeat ensureGrantHeadsSchema: %v", migErr)
	}

	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("close store: %v", closeErr)
	}

	// 2. Reopen verifies FK enabled, repeat migration idempotent, exchanging->locked, expired pending purged.
	reopened, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore reopen: %v", err)
	}

	defer func() { _ = reopened.Close() }()

	if fkReopenErr := reopened.DB().QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&fkEnabled); fkReopenErr != nil {
		t.Fatalf("query PRAGMA foreign_keys after reopen: %v", fkReopenErr)
	}

	if fkEnabled != 1 {
		t.Fatalf("PRAGMA foreign_keys after reopen = %d, want 1", fkEnabled)
	}

	// Force pool connection recycling so database/sql closes the old physical connection
	// and opens a brand new physical connection; DSN _pragma=foreign_keys(1) must keep FK=1.
	reopened.DB().SetMaxIdleConns(0)
	reopened.DB().SetConnMaxIdleTime(1 * time.Millisecond)

	var recycledFK int
	if recycleErr := reopened.DB().QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&recycledFK); recycleErr != nil {
		t.Fatalf("query PRAGMA foreign_keys after pool recycle: %v", recycleErr)
	}

	if recycledFK != 1 {
		t.Fatalf("PRAGMA foreign_keys on recycled physical connection = %d, want 1", recycledFK)
	}

	// Run one more query so stats reflect the closed idle physical connection.
	var recycledFK2 int
	if recycleErr := reopened.DB().QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&recycledFK2); recycleErr != nil {
		t.Fatalf("second query PRAGMA foreign_keys after pool recycle: %v", recycleErr)
	}

	if recycledFK2 != 1 {
		t.Fatalf("PRAGMA foreign_keys on second recycled physical connection = %d, want 1", recycledFK2)
	}

	if closed := reopened.DB().Stats().MaxIdleClosed; closed == 0 {
		t.Fatalf("expected pool recycling to close at least 1 idle physical connection, got MaxIdleClosed=%d", closed)
	}

	// Even adversarial DSNs attempting _pragma=foreign_keys(0) or _pragma=busy_timeout(1000)
	// MUST enforce foreign_keys=1 and busy_timeout=5000 on every recycled physical connection.
	overrideCases := []struct {
		name  string
		query string
	}{
		{name: "foreign_keys_0", query: "?_pragma=foreign_keys(0)"},
		{name: "busy_timeout_1000", query: "?_pragma=busy_timeout(1000)"},
		{name: "foreign_keys_0_and_busy_timeout_1000", query: "?_pragma=foreign_keys(0)&_pragma=busy_timeout(1000)"},
	}

	for _, tc := range overrideCases {
		overridePath := filepath.Join(t.TempDir(), "override-"+tc.name+".db")

		overrideStore, openErr := NewSQLiteTokenStore(ctx, overridePath+tc.query, masterKey)
		if openErr != nil {
			t.Fatalf("NewSQLiteTokenStore %s: %v", tc.name, openErr)
		}

		overrideStore.DB().SetMaxIdleConns(0)
		overrideStore.DB().SetConnMaxIdleTime(1 * time.Millisecond)

		for connIdx := range 2 {
			conn, connErr := overrideStore.DB().Conn(ctx)
			if connErr != nil {
				_ = overrideStore.Close()

				t.Fatalf("%s conn %d: %v", tc.name, connIdx, connErr)
			}

			var (
				overrideFK int
				overrideBT int
			)

			if fkErr := conn.QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&overrideFK); fkErr != nil {
				_ = conn.Close()
				_ = overrideStore.Close()

				t.Fatalf("%s conn %d PRAGMA foreign_keys: %v", tc.name, connIdx, fkErr)
			}

			if btErr := conn.QueryRowContext(ctx, `PRAGMA busy_timeout;`).Scan(&overrideBT); btErr != nil {
				_ = conn.Close()
				_ = overrideStore.Close()

				t.Fatalf("%s conn %d PRAGMA busy_timeout: %v", tc.name, connIdx, btErr)
			}

			if closeConnErr := conn.Close(); closeConnErr != nil {
				_ = overrideStore.Close()

				t.Fatalf("%s conn %d close: %v", tc.name, connIdx, closeConnErr)
			}

			if overrideFK != 1 {
				_ = overrideStore.Close()

				t.Fatalf("%s conn %d PRAGMA foreign_keys = %d, want 1", tc.name, connIdx, overrideFK)
			}

			if overrideBT != 5000 {
				_ = overrideStore.Close()

				t.Fatalf("%s conn %d PRAGMA busy_timeout = %d, want 5000", tc.name, connIdx, overrideBT)
			}
		}

		closed := overrideStore.DB().Stats().MaxIdleClosed
		_ = overrideStore.Close()

		if closed < 2 {
			t.Fatalf("%s expected MaxIdleClosed >= 2 after pool recycling, got %d", tc.name, closed)
		}
	}

	fkRows, fkCheckErr := reopened.DB().QueryContext(ctx, `PRAGMA foreign_key_check;`)
	if fkCheckErr != nil {
		t.Fatalf("PRAGMA foreign_key_check: %v", fkCheckErr)
	}

	defer func() { _ = fkRows.Close() }()

	if fkRows.Next() {
		t.Fatal("PRAGMA foreign_key_check returned violations on reopened DB")
	}

	if iterErr := fkRows.Err(); iterErr != nil {
		t.Fatalf("iterate PRAGMA foreign_key_check: %v", iterErr)
	}

	if closeErr := fkRows.Close(); closeErr != nil {
		t.Fatalf("close PRAGMA foreign_key_check: %v", closeErr)
	}

	gotCur, err := reopened.GetGrant(ctx, alice, curHead.GrantID)
	if err != nil || gotCur.State != GrantStateCurrent {
		t.Fatalf("current head after reopen = (%+v, %v), want state=current", gotCur, err)
	}

	gotExch, err := reopened.GetGrant(ctx, alice, exchHead.GrantID)
	if err != nil || gotExch.State != GrantStateLocked || gotExch.Revision != 4 {
		t.Fatalf("exchanging head after reopen = (%+v, %v), want state=locked rev=4", gotExch, err)
	}

	if _, getExpErr := reopened.GetGrant(ctx, alice, expPending.GrantID); !errors.Is(getExpErr, errGrantNotFound) {
		t.Fatalf("expired initial pending head after reopen = %v, want errGrantNotFound", getExpErr)
	}

	// 3. Rollback & refusal on tampered mcp_grant_heads schema (e.g. extra disallowed column).
	tamperedPath := filepath.Join(t.TempDir(), "tampered.db")

	rawDB, err := sql.Open("sqlite", tamperedPath)
	if err != nil {
		t.Fatalf("open tampered db: %v", err)
	}

	if _, execErr := rawDB.ExecContext(ctx, `
		CREATE TABLE mcp_grant_heads (
			grant_id BLOB PRIMARY KEY NOT NULL,
			expires_at INTEGER NOT NULL,
			refresh_token_ct BLOB
		);
	`); execErr != nil {
		_ = rawDB.Close()

		t.Fatalf("seed tampered table: %v", execErr)
	}

	_ = rawDB.Close()

	if _, openErr := NewSQLiteTokenStore(ctx, tamperedPath, masterKey); !errors.Is(openErr, errInvalidGrantHeadsSchema) {
		t.Fatalf("NewSQLiteTokenStore on tampered mcp_grant_heads = %v, want errInvalidGrantHeadsSchema", openErr)
	}

	// Verify rollback left no dangling idx_grant_expiry after failed migration.
	verifyDB, err := sql.Open("sqlite", tamperedPath)
	if err != nil {
		t.Fatalf("reopen tampered db for rollback check: %v", err)
	}

	var idxCount int
	if scanErr := verifyDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_grant_expiry'`).Scan(&idxCount); scanErr != nil {
		_ = verifyDB.Close()

		t.Fatalf("check rollback index count: %v", scanErr)
	}

	_ = verifyDB.Close()

	if idxCount != 0 {
		t.Fatalf("failed migration did not roll back idx_grant_expiry (count=%d)", idxCount)
	}

	// 3b. Rollback & refusal on same-column constraint-drift tables populated with existing rows!
	constraintDriftCases := []struct {
		name string
		ddl  string
	}{
		{
			name: "missing_unique_constraint",
			ddl: `CREATE TABLE mcp_grant_heads (
				grant_id BLOB PRIMARY KEY NOT NULL CHECK(length(grant_id)=16),
				owner_tag BLOB NOT NULL, account_tag BLOB NOT NULL, provider TEXT NOT NULL,
				mode TEXT NOT NULL CHECK(mode IN ('client','vault')), vault_id BLOB,
				epoch INTEGER NOT NULL, recipient_hash BLOB NOT NULL,
				generation INTEGER NOT NULL CHECK(generation>0), blob_hash BLOB NOT NULL,
				binding_hash BLOB NOT NULL, expires_at INTEGER NOT NULL,
				state TEXT NOT NULL CHECK(state IN ('pending','current','exchanging','locked')),
				pending_until INTEGER, revision INTEGER NOT NULL,
				CHECK((mode='client' AND vault_id IS NULL AND epoch=0)
				   OR (mode='vault' AND vault_id IS NOT NULL AND epoch>0))
			);`,
		},
		{
			name: "missing_check_constraint",
			ddl: `CREATE TABLE mcp_grant_heads (
				grant_id BLOB PRIMARY KEY NOT NULL,
				owner_tag BLOB NOT NULL, account_tag BLOB NOT NULL, provider TEXT NOT NULL,
				mode TEXT NOT NULL, vault_id BLOB,
				epoch INTEGER NOT NULL, recipient_hash BLOB NOT NULL,
				generation INTEGER NOT NULL, blob_hash BLOB NOT NULL,
				binding_hash BLOB NOT NULL, expires_at INTEGER NOT NULL,
				state TEXT NOT NULL,
				pending_until INTEGER, revision INTEGER NOT NULL,
				UNIQUE(owner_tag,provider,account_tag)
			);`,
		},
	}

	for _, drift := range constraintDriftCases {
		driftPath := filepath.Join(t.TempDir(), drift.name+".db")

		driftDB, openErr := sql.Open("sqlite", driftPath)
		if openErr != nil {
			t.Fatalf("%s: open drift db: %v", drift.name, openErr)
		}

		if _, execErr := driftDB.ExecContext(ctx, drift.ddl); execErr != nil {
			_ = driftDB.Close()

			t.Fatalf("%s: create drift table: %v", drift.name, execErr)
		}

		const seedRowSQL = `
			INSERT INTO mcp_grant_heads (
				grant_id, owner_tag, account_tag, provider, mode, vault_id, epoch,
				recipient_hash, generation, blob_hash, binding_hash, expires_at,
				state, pending_until, revision
			) VALUES (?, ?, ?, 'google', 'client', NULL, 0, ?, 1, ?, ?, ?, 'current', NULL, 2)`

		for _, idByte := range []byte{0xc1, 0xc2} {
			if _, insErr := driftDB.ExecContext(
				ctx,
				seedRowSQL,
				testFixedBytes(idByte, grantIDLen),
				testFixedBytes(0xd1, grantTagLen),
				testFixedBytes(idByte, grantTagLen),
				testFixedBytes(0xd2, grantHashLen),
				testFixedBytes(0xd3, grantHashLen),
				testFixedBytes(0xd4, grantHashLen),
				now.Add(24*time.Hour).Unix(),
			); insErr != nil {
				_ = driftDB.Close()

				t.Fatalf("%s: seed row: %v", drift.name, insErr)
			}
		}

		_ = driftDB.Close()

		if _, openErr := NewSQLiteTokenStore(ctx, driftPath, masterKey); !errors.Is(openErr, errInvalidGrantHeadsSchema) {
			t.Fatalf("%s: NewSQLiteTokenStore = %v, want errInvalidGrantHeadsSchema", drift.name, openErr)
		}

		checkDB, chkErr := sql.Open("sqlite", driftPath)
		if chkErr != nil {
			t.Fatalf("%s: reopen drift db: %v", drift.name, chkErr)
		}

		var driftIdxCount, preservedRows int
		if scanErr := checkDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_grant_expiry'`).Scan(&driftIdxCount); scanErr != nil {
			_ = checkDB.Close()

			t.Fatalf("%s: check drift idx count: %v", drift.name, scanErr)
		}

		if scanErr := checkDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_grant_heads`).Scan(&preservedRows); scanErr != nil {
			_ = checkDB.Close()

			t.Fatalf("%s: check preserved rows: %v", drift.name, scanErr)
		}

		_ = checkDB.Close()

		if driftIdxCount != 0 {
			t.Fatalf("%s: failed migration did not roll back idx_grant_expiry (count=%d)", drift.name, driftIdxCount)
		}

		if preservedRows != 2 {
			t.Fatalf("%s: failed migration altered existing rows (count=%d, want 2)", drift.name, preservedRows)
		}
	}

	// 4. Fail closed when PRAGMA foreign_key_check detects an existing FK violation.
	fkViolPath := filepath.Join(t.TempDir(), "fk-violation.db")

	fkDB, err := sql.Open("sqlite", fkViolPath)
	if err != nil {
		t.Fatalf("open fk-violation db: %v", err)
	}

	if _, fkExecErr := fkDB.ExecContext(ctx, `
		PRAGMA foreign_keys = OFF;
		CREATE TABLE fk_parent (id INTEGER PRIMARY KEY);
		CREATE TABLE fk_child (parent_id INTEGER NOT NULL REFERENCES fk_parent(id));
		INSERT INTO fk_child (parent_id) VALUES (999);
	`); fkExecErr != nil {
		_ = fkDB.Close()

		t.Fatalf("seed fk violation: %v", fkExecErr)
	}

	_ = fkDB.Close()

	if _, openErr := NewSQLiteTokenStore(ctx, fkViolPath, masterKey); !errors.Is(openErr, errForeignKeyCheckFailed) {
		t.Fatalf("NewSQLiteTokenStore with FK violation = %v, want errForeignKeyCheckFailed", openErr)
	}
}
