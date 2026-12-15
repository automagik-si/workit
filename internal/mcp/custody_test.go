package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testFixedBytes(b byte, n int) []byte {
	return bytes.Repeat([]byte{b}, n)
}

func makeTestGrantHead(mode CustodyMode, idByte, recipByte, blobByte, bindByte byte, exp, pendingUntil int64) GrantHead {
	pu := pendingUntil
	head := GrantHead{
		GrantID:       testFixedBytes(idByte, grantIDLen),
		Provider:      ProviderGoogle,
		Mode:          mode,
		RecipientHash: testFixedBytes(recipByte, grantHashLen),
		Generation:    1,
		BlobHash:      testFixedBytes(blobByte, grantHashLen),
		BindingHash:   testFixedBytes(bindByte, grantHashLen),
		ExpiresAt:     exp,
		State:         GrantStatePending,
		PendingUntil:  &pu,
		Revision:      1,
	}

	if mode == CustodyVault {
		head.VaultID = testFixedBytes(0x71, grantVaultIDLen)
		head.Epoch = 1
	}

	return head
}

func expectedFromHead(tenant TenantKey, head GrantHead) GrantExpected {
	return GrantExpected{
		GrantID:       cloneBytes(head.GrantID),
		Tenant:        tenant,
		Provider:      head.Provider,
		Mode:          head.Mode,
		VaultID:       cloneBytes(head.VaultID),
		Epoch:         head.Epoch,
		RecipientHash: cloneBytes(head.RecipientHash),
		Generation:    head.Generation,
		State:         head.State,
		Revision:      head.Revision,
	}
}

func TestCustodyModeAndPolicyValidation(t *testing.T) {
	t.Parallel()

	for _, mode := range []CustodyMode{CustodyShared, CustodyClient, CustodyVault} {
		if err := mode.Validate(); err != nil {
			t.Fatalf("mode %q Validate() = %v, want nil", mode, err)
		}
	}

	for _, bad := range []CustodyMode{"", "legacy", "CLIENT", "unknown"} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalidCustodyMode) {
			t.Fatalf("mode %q Validate() = %v, want ErrInvalidCustodyMode", bad, err)
		}
	}

	if CustodyShared.IsSealed() || !CustodyClient.IsSealed() || !CustodyVault.IsSealed() {
		t.Fatal("IsSealed() returned unexpected classification")
	}

	validPolicies := []struct {
		policy  CustodyPolicy
		wantDef CustodyMode
	}{
		{CustodyPolicy{}, CustodyShared},
		{CustodyPolicy{DefaultMode: CustodyShared}, CustodyShared},
		{CustodyPolicy{DefaultMode: CustodyClient}, CustodyClient},
		{CustodyPolicy{DefaultMode: CustodyVault}, CustodyVault},
		{CustodyPolicy{SealedOnly: true}, CustodyClient},
		{CustodyPolicy{DefaultMode: CustodyClient, SealedOnly: true}, CustodyClient},
		{CustodyPolicy{DefaultMode: CustodyVault, SealedOnly: true}, CustodyVault},
	}
	for _, tc := range validPolicies {
		if err := tc.policy.Validate(); err != nil {
			t.Fatalf("policy %+v Validate() = %v, want nil", tc.policy, err)
		}

		if got := tc.policy.EffectiveDefaultMode(); got != tc.wantDef {
			t.Fatalf("policy %+v EffectiveDefaultMode() = %q, want %q", tc.policy, got, tc.wantDef)
		}
	}

	invalidPolicies := []CustodyPolicy{
		{DefaultMode: CustodyShared, SealedOnly: true},
		{DefaultMode: CustodyMode("bogus")},
		{DefaultMode: CustodyMode("bogus"), SealedOnly: true},
	}
	for _, p := range invalidPolicies {
		if err := p.Validate(); !errors.Is(err, errInvalidCustodyPolicy) {
			t.Fatalf("policy %+v Validate() = %v, want errInvalidCustodyPolicy", p, err)
		}
	}
}

func TestGrantTagSubkeyDomainSeparation(t *testing.T) {
	t.Parallel()

	masterKey := testFixedBytes(0x2a, masterKeyLen)

	ownerKey, err := deriveSubkey(masterKey, grantOwnerTagDomain)
	if err != nil {
		t.Fatalf("derive owner tag key: %v", err)
	}

	accountKey, err := deriveSubkey(masterKey, grantAccountTagDomain)
	if err != nil {
		t.Fatalf("derive account tag key: %v", err)
	}

	oauthIndexKey, err := deriveSubkey(masterKey, "workit-mcp:oauth-owner-index")
	if err != nil {
		t.Fatalf("derive oauth owner index key: %v", err)
	}

	tokenKey, err := deriveSubkey(masterKey, "workit-mcp:tokenstore")
	if err != nil {
		t.Fatalf("derive tokenstore key: %v", err)
	}

	if bytes.Equal(ownerKey, accountKey) ||
		bytes.Equal(ownerKey, oauthIndexKey) ||
		bytes.Equal(ownerKey, tokenKey) ||
		bytes.Equal(accountKey, oauthIndexKey) ||
		bytes.Equal(accountKey, tokenKey) {
		t.Fatal("grant tag subkeys must be domain-separated from each other and from oauth/AES keys")
	}

	t1 := TenantKey{Issuer: "https://id.example.test", Subject: "user-alpha"}
	t1Spaced := TenantKey{Issuer: "  https://id.example.test ", Subject: " user-alpha  "}
	t2 := TenantKey{Issuer: "https://id.example.test/sub", Subject: "alpha"}

	tag1, err := computeGrantOwnerTag(ownerKey, t1)
	if err != nil {
		t.Fatalf("computeGrantOwnerTag t1: %v", err)
	}

	tag1Spaced, err := computeGrantOwnerTag(ownerKey, t1Spaced)
	if err != nil {
		t.Fatalf("computeGrantOwnerTag t1Spaced: %v", err)
	}

	tag2, err := computeGrantOwnerTag(ownerKey, t2)
	if err != nil {
		t.Fatalf("computeGrantOwnerTag t2: %v", err)
	}

	if len(tag1) != grantTagLen || !bytes.Equal(tag1, tag1Spaced) {
		t.Fatal("normalized tenants must yield identical 32-byte owner_tag")
	}

	if bytes.Equal(tag1, tag2) {
		t.Fatal("distinct tenants must yield distinct owner_tag")
	}

	acc1, err := computeGrantAccountTag(accountKey, "Alice@Example.Test")
	if err != nil {
		t.Fatalf("computeGrantAccountTag acc1: %v", err)
	}

	acc1Norm, err := computeGrantAccountTag(accountKey, "  alice@example.test ")
	if err != nil {
		t.Fatalf("computeGrantAccountTag acc1Norm: %v", err)
	}

	acc2, err := computeGrantAccountTag(accountKey, "bob@example.test")
	if err != nil {
		t.Fatalf("computeGrantAccountTag acc2: %v", err)
	}

	if len(acc1) != grantTagLen || !bytes.Equal(acc1, acc1Norm) {
		t.Fatal("normalized accounts must yield identical 32-byte account_tag")
	}

	if bytes.Equal(acc1, acc2) {
		t.Fatal("distinct accounts must yield distinct account_tag")
	}
}

func TestGrantStoreParityMemoryAndSQLite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x33, masterKeyLen)
	alice := TenantKey{Issuer: "https://id.example.test", Subject: "alice-sub"}
	bob := TenantKey{Issuer: "https://id.example.test", Subject: "bob-sub"}
	baseNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	backends := []struct {
		name string
		open func(t *testing.T, clock func() time.Time) (GrantStore, ProviderTokenStore, func())
	}{
		{
			name: "memory",
			open: func(t *testing.T, clock func() time.Time) (GrantStore, ProviderTokenStore, func()) {
				t.Helper()

				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				st.nowFn = clock

				return st, st, func() {}
			},
		},
		{
			name: "sqlite",
			open: func(t *testing.T, clock func() time.Time) (GrantStore, ProviderTokenStore, func()) {
				t.Helper()

				dbPath := filepath.Join(t.TempDir(), "grants.db")

				st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}

				st.nowFn = clock

				return st, st, func() { _ = st.Close() }
			},
		},
	}

	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			now := baseNow

			gs, ps, cleanup := backend.open(t, func() time.Time { return now })
			defer cleanup()

			// 1. Client mode lifecycle: pending -> current -> exchanging -> pending(gen=2) -> current(gen=2) -> locked -> delete.
			head1 := makeTestGrantHead(CustodyClient, 0x01, 0xaa, 0xbb, 0xcc, now.Add(24*time.Hour).Unix(), now.Add(5*time.Minute).Unix())

			created, err := gs.CreatePendingGrant(ctx, alice, "Alice@Example.Test", head1)
			if err != nil {
				t.Fatalf("CreatePendingGrant client: %v", err)
			}

			if created.Revision != 1 || created.State != GrantStatePending || created.Generation != 1 {
				t.Fatalf("unexpected created head: %+v", created)
			}

			// Duplicate grant_id or same account rejected.
			if _, dupErr := gs.CreatePendingGrant(ctx, alice, "alice@example.test", head1); !errors.Is(dupErr, errGrantAlreadyExists) {
				t.Fatalf("duplicate CreatePendingGrant = %v, want errGrantAlreadyExists", dupErr)
			}

			// Cross-tenant Get/Commit/Delete must not access Alice's head.
			if _, crossErr := gs.GetGrant(ctx, bob, created.GrantID); !errors.Is(crossErr, errGrantNotFound) {
				t.Fatalf("cross-tenant GetGrant = %v, want errGrantNotFound", crossErr)
			}

			badOwnerExp := expectedFromHead(bob, created)
			if _, crossCommit := gs.CommitGrant(ctx, badOwnerExp, created.BlobHash, created.BindingHash); !errors.Is(crossCommit, errGrantCASConflict) {
				t.Fatalf("cross-tenant CommitGrant = %v, want errGrantCASConflict", crossCommit)
			}

			// Wrong digest rejected on commit.
			if _, badBlobErr := gs.CommitGrant(ctx, expectedFromHead(alice, created), testFixedBytes(0xee, grantHashLen), created.BindingHash); !errors.Is(badBlobErr, errGrantCASConflict) {
				t.Fatalf("wrong blob_hash CommitGrant = %v, want errGrantCASConflict", badBlobErr)
			}

			// Valid commit: pending -> current.
			committed, err := gs.CommitGrant(ctx, expectedFromHead(alice, created), created.BlobHash, created.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant: %v", err)
			}

			if committed.State != GrantStateCurrent || committed.Revision != 2 || committed.PendingUntil != nil {
				t.Fatalf("unexpected committed head: %+v", committed)
			}

			// Stale revision rejected.
			if _, staleErr := gs.BeginGrantExchange(ctx, expectedFromHead(alice, created)); !errors.Is(staleErr, errInvalidGrantTransition) {
				t.Fatalf("BeginGrantExchange from pending expected = %v, want errInvalidGrantTransition", staleErr)
			}

			staleCur := expectedFromHead(alice, committed)
			staleCur.Revision = 1

			if _, staleErr := gs.BeginGrantExchange(ctx, staleCur); !errors.Is(staleErr, errGrantCASConflict) {
				t.Fatalf("BeginGrantExchange stale revision = %v, want errGrantCASConflict", staleErr)
			}

			// current -> exchanging -> current (no rotation).
			exchanging, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, committed))
			if err != nil {
				t.Fatalf("BeginGrantExchange: %v", err)
			}

			if exchanging.State != GrantStateExchanging || exchanging.Revision != 3 {
				t.Fatalf("unexpected exchanging head: %+v", exchanging)
			}

			restored, err := gs.FinishGrantExchange(ctx, expectedFromHead(alice, exchanging))
			if err != nil {
				t.Fatalf("FinishGrantExchange: %v", err)
			}

			if restored.State != GrantStateCurrent || restored.Revision != 4 {
				t.Fatalf("unexpected restored head: %+v", restored)
			}

			// current -> exchanging -> stage replacement (gen=2) -> commit(gen=2).
			exchanging2, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, restored))
			if err != nil {
				t.Fatalf("BeginGrantExchange 2: %v", err)
			}

			staged, err := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exchanging2),
				2,
				testFixedBytes(0xb2, grantHashLen),
				testFixedBytes(0xc2, grantHashLen),
				exchanging2.ExpiresAt,
				now.Add(5*time.Minute).Unix(),
			)
			if err != nil {
				t.Fatalf("StageGrantReplacement: %v", err)
			}

			if staged.State != GrantStatePending || staged.Generation != 2 || staged.Revision != 6 || staged.PendingUntil == nil {
				t.Fatalf("unexpected staged replacement: %+v", staged)
			}

			committed2, err := gs.CommitGrant(ctx, expectedFromHead(alice, staged), staged.BlobHash, staged.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant gen 2: %v", err)
			}

			if committed2.State != GrantStateCurrent || committed2.Generation != 2 || committed2.Revision != 7 {
				t.Fatalf("unexpected committed gen 2: %+v", committed2)
			}

			// Shared Put for same account fails closed with errCustodyModeConflict.
			sharedPutErr := ps.Put(ctx, StoredCredential{
				Tenant:       alice,
				Provider:     ProviderGoogle,
				Account:      "alice@example.test",
				Scopes:       []string{"openid"},
				RefreshToken: "aaa-bbb-ccc-111",
				UpdatedAt:    now,
			})
			if !errors.Is(sharedPutErr, errCustodyModeConflict) {
				t.Fatalf("shared Put against active sealed head = %v, want errCustodyModeConflict", sharedPutErr)
			}

			// 2. Vault mode lifecycle: pending -> current -> exchanging -> ReplaceGrantCurrent(gen=2) -> LockGrant.
			vaultHead := makeTestGrantHead(CustodyVault, 0x02, 0xab, 0xbc, 0xcd, now.Add(24*time.Hour).Unix(), now.Add(5*time.Minute).Unix())
			vaultHead.Provider = ProviderM365

			vCreated, err := gs.CreatePendingGrant(ctx, alice, "alice@contoso.test", vaultHead)
			if err != nil {
				t.Fatalf("CreatePendingGrant vault: %v", err)
			}

			// Wrong epoch rejected on CAS.
			badEpoch := expectedFromHead(alice, vCreated)
			badEpoch.Epoch = 2

			if _, badEpErr := gs.CommitGrant(ctx, badEpoch, vCreated.BlobHash, vCreated.BindingHash); !errors.Is(badEpErr, errGrantCASConflict) {
				t.Fatalf("wrong epoch CommitGrant = %v, want errGrantCASConflict", badEpErr)
			}

			vCur, err := gs.CommitGrant(ctx, expectedFromHead(alice, vCreated), vCreated.BlobHash, vCreated.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant vault: %v", err)
			}

			vExch, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, vCur))
			if err != nil {
				t.Fatalf("BeginGrantExchange vault: %v", err)
			}

			vRepl, err := gs.ReplaceGrantCurrent(
				ctx,
				expectedFromHead(alice, vExch),
				2,
				testFixedBytes(0xd2, grantHashLen),
				testFixedBytes(0xe2, grantHashLen),
			)
			if err != nil {
				t.Fatalf("ReplaceGrantCurrent vault: %v", err)
			}

			if vRepl.State != GrantStateCurrent || vRepl.Generation != 2 || vRepl.Revision != 4 {
				t.Fatalf("unexpected vault replaced head: %+v", vRepl)
			}

			vLocked, err := gs.LockGrant(ctx, expectedFromHead(alice, vRepl))
			if err != nil {
				t.Fatalf("LockGrant vault: %v", err)
			}

			if vLocked.State != GrantStateLocked || vLocked.Revision != 5 {
				t.Fatalf("unexpected locked head: %+v", vLocked)
			}

			// ListGrantsByOwner returns both heads deterministically.
			listed, err := gs.ListGrantsByOwner(ctx, alice)
			if err != nil {
				t.Fatalf("ListGrantsByOwner: %v", err)
			}

			if len(listed) != 2 {
				t.Fatalf("ListGrantsByOwner len = %d, want 2", len(listed))
			}

			// Stale version DeleteGrant MUST fail closed with errGrantVersionConflict!
			staleRevDel := expectedFromHead(alice, committed2)
			staleRevDel.Revision--

			if delErr := gs.DeleteGrant(ctx, staleRevDel); !errors.Is(delErr, errGrantVersionConflict) {
				t.Fatalf("DeleteGrant stale revision = %v, want errGrantVersionConflict", delErr)
			}

			staleStateDel := expectedFromHead(alice, committed2)
			staleStateDel.State = GrantStatePending

			if delErr := gs.DeleteGrant(ctx, staleStateDel); !errors.Is(delErr, errGrantVersionConflict) {
				t.Fatalf("DeleteGrant stale state = %v, want errGrantVersionConflict", delErr)
			}

			staleGenDel := expectedFromHead(alice, committed2)
			staleGenDel.Generation = 1

			if delErr := gs.DeleteGrant(ctx, staleGenDel); !errors.Is(delErr, errGrantVersionConflict) {
				t.Fatalf("DeleteGrant stale generation = %v, want errGrantVersionConflict", delErr)
			}

			wrongOwnerDel := expectedFromHead(bob, committed2)
			if delErr := gs.DeleteGrant(ctx, wrongOwnerDel); !errors.Is(delErr, errGrantVersionConflict) {
				t.Fatalf("DeleteGrant wrong owner = %v, want errGrantVersionConflict", delErr)
			}

			// Exact version DeleteGrant succeeds, then late CommitGrant / LockGrant NEVER resurrects it!
			if delErr := gs.DeleteGrant(ctx, expectedFromHead(alice, committed2)); delErr != nil {
				t.Fatalf("DeleteGrant: %v", delErr)
			}

			// Deleting an already-deleted head returns errGrantNotFound.
			if delErr := gs.DeleteGrant(ctx, expectedFromHead(alice, committed2)); !errors.Is(delErr, errGrantNotFound) {
				t.Fatalf("DeleteGrant already deleted = %v, want errGrantNotFound", delErr)
			}

			if _, lockDeleted := gs.LockGrant(ctx, expectedFromHead(alice, committed2)); !errors.Is(lockDeleted, errGrantNotFound) {
				t.Fatalf("LockGrant on deleted head = %v, want errGrantNotFound", lockDeleted)
			}

			if _, commitDeleted := gs.CommitGrant(ctx, expectedFromHead(alice, staged), staged.BlobHash, staged.BindingHash); !errors.Is(commitDeleted, errGrantNotFound) {
				t.Fatalf("late CommitGrant on deleted head = %v, want errGrantNotFound", commitDeleted)
			}

			// Verify PurgeExpiredPendingGrants: gen=1 pending deleted, gen>1 pending locked.
			expInit := makeTestGrantHead(CustodyClient, 0x03, 0x11, 0x22, 0x33, now.Add(2*time.Hour).Unix(), now.Add(2*time.Minute).Unix())
			if _, initErr := gs.CreatePendingGrant(ctx, bob, "init@example.test", expInit); initErr != nil {
				t.Fatalf("CreatePendingGrant expired init: %v", initErr)
			}

			expRepl := makeTestGrantHead(CustodyClient, 0x04, 0x12, 0x23, 0x34, now.Add(2*time.Hour).Unix(), now.Add(2*time.Minute).Unix())
			expRepl.Generation = 2

			if _, replErr := gs.CreatePendingGrant(ctx, bob, "repl@example.test", expRepl); replErr != nil {
				t.Fatalf("CreatePendingGrant expired repl: %v", replErr)
			}

			purged, err := gs.PurgeExpiredPendingGrants(ctx, now.Add(3*time.Minute))
			if err != nil {
				t.Fatalf("PurgeExpiredPendingGrants: %v", err)
			}

			if purged != 2 {
				t.Fatalf("PurgeExpiredPendingGrants = %d, want 2", purged)
			}

			if _, getErr := gs.GetGrant(ctx, bob, expInit.GrantID); !errors.Is(getErr, errGrantNotFound) {
				t.Fatalf("expired gen=1 pending head still present: %v", getErr)
			}

			gotRepl, err := gs.GetGrant(ctx, bob, expRepl.GrantID)
			if err != nil {
				t.Fatalf("GetGrant expired gen=2 pending: %v", err)
			}

			if gotRepl.State != GrantStateLocked || gotRepl.PendingUntil != nil || gotRepl.Revision != 2 {
				t.Fatalf("expired gen=2 pending head = %+v, want locked rev=2", gotRepl)
			}

			// LockUnresolvedExchangingGrants marks exchanging rows locked.
			crashHead := makeTestGrantHead(CustodyClient, 0x05, 0x41, 0x42, 0x43, now.Add(2*time.Hour).Unix(), now.Add(5*time.Minute).Unix())

			c1, err := gs.CreatePendingGrant(ctx, bob, "crash@example.test", crashHead)
			if err != nil {
				t.Fatalf("CreatePendingGrant crash: %v", err)
			}

			c2, err := gs.CommitGrant(ctx, expectedFromHead(bob, c1), c1.BlobHash, c1.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant crash: %v", err)
			}

			if _, exchErr := gs.BeginGrantExchange(ctx, expectedFromHead(bob, c2)); exchErr != nil {
				t.Fatalf("BeginGrantExchange crash: %v", exchErr)
			}

			lockedCount, err := gs.LockUnresolvedExchangingGrants(ctx)
			if err != nil {
				t.Fatalf("LockUnresolvedExchangingGrants: %v", err)
			}

			if lockedCount != 1 {
				t.Fatalf("LockUnresolvedExchangingGrants = %d, want 1", lockedCount)
			}

			afterBoot, err := gs.GetGrant(ctx, bob, crashHead.GrantID)
			if err != nil {
				t.Fatalf("GetGrant after boot lock: %v", err)
			}

			if afterBoot.State != GrantStateLocked || afterBoot.Revision != 4 {
				t.Fatalf("after boot lock = %+v, want locked rev=4", afterBoot)
			}

			// PurgeExpiredGrants deletes rows past expires_at.
			expiredAll, err := gs.PurgeExpiredGrants(ctx, now.Add(48*time.Hour))
			if err != nil {
				t.Fatalf("PurgeExpiredGrants: %v", err)
			}

			if expiredAll < 3 {
				t.Fatalf("PurgeExpiredGrants = %d, want >= 3", expiredAll)
			}
		})
	}
}

func TestGrantStoreValidationAndConcurrentCAS(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x44, masterKeyLen)
	alice := TenantKey{Issuer: "https://id.example.test", Subject: "alice-cas"}
	now := time.Now().UTC()

	dbPath := filepath.Join(t.TempDir(), "cas.db")

	st, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	defer func() { _ = st.Close() }()

	// Invalid field lengths and mode/vault/epoch combinations must be rejected.
	badCases := []struct {
		name   string
		mutate func(h *GrantHead)
	}{
		{"short_grant_id", func(h *GrantHead) { h.GrantID = []byte{1, 2, 3} }},
		{"client_with_vault_id", func(h *GrantHead) { h.VaultID = testFixedBytes(0x01, grantVaultIDLen) }},
		{"client_with_epoch", func(h *GrantHead) { h.Epoch = 1 }},
		{"vault_without_vault_id", func(h *GrantHead) { h.Mode = CustodyVault; h.VaultID = nil; h.Epoch = 1 }},
		{"vault_with_zero_epoch", func(h *GrantHead) {
			h.Mode = CustodyVault
			h.VaultID = testFixedBytes(0x01, grantVaultIDLen)
			h.Epoch = 0
		}},
		{"shared_mode_rejected", func(h *GrantHead) { h.Mode = CustodyShared }},
		{"short_recipient_hash", func(h *GrantHead) { h.RecipientHash = []byte{1, 2} }},
		{"short_blob_hash", func(h *GrantHead) { h.BlobHash = []byte{1, 2} }},
		{"short_binding_hash", func(h *GrantHead) { h.BindingHash = []byte{1, 2} }},
		{"zero_generation", func(h *GrantHead) { h.Generation = 0 }},
		{"zero_expires_at", func(h *GrantHead) { h.ExpiresAt = 0 }},
		{"missing_pending_until", func(h *GrantHead) { h.PendingUntil = nil }},
	}

	for _, tc := range badCases {
		head := makeTestGrantHead(CustodyClient, 0x55, 0x11, 0x22, 0x33, now.Add(time.Hour).Unix(), now.Add(5*time.Minute).Unix())
		tc.mutate(&head)

		if _, valErr := st.CreatePendingGrant(ctx, alice, "bad@example.test", head); valErr == nil {
			t.Fatalf("case %s: expected validation error, got nil", tc.name)
		}
	}

	// Concurrent BeginGrantExchange race: exactly 1 goroutine MUST win the CAS!
	head := makeTestGrantHead(CustodyClient, 0x66, 0x11, 0x22, 0x33, now.Add(time.Hour).Unix(), now.Add(5*time.Minute).Unix())

	created, err := st.CreatePendingGrant(ctx, alice, "race@example.test", head)
	if err != nil {
		t.Fatalf("CreatePendingGrant: %v", err)
	}

	committed, err := st.CommitGrant(ctx, expectedFromHead(alice, created), created.BlobHash, created.BindingHash)
	if err != nil {
		t.Fatalf("CommitGrant: %v", err)
	}

	const workers = 8
	var (
		wins      atomic.Int32
		conflicts atomic.Int32
		start     = make(chan struct{})
		wg        sync.WaitGroup
	)

	exp := expectedFromHead(alice, committed)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			_, casErr := st.BeginGrantExchange(ctx, exp)
			switch {
			case casErr == nil:
				wins.Add(1)
			case errors.Is(casErr, errGrantCASConflict):
				conflicts.Add(1)
			default:
				t.Errorf("unexpected concurrent CAS error: %v", casErr)
			}
		}()
	}

	close(start)
	wg.Wait()

	if wins.Load() != 1 || conflicts.Load() != workers-1 {
		t.Fatalf("concurrent BeginGrantExchange wins=%d conflicts=%d, want 1 and %d", wins.Load(), conflicts.Load(), workers-1)
	}
}

type fakeGrantUseResolver struct {
	fn func(ctx context.Context, req GrantUseRequest) (GrantUseResult, error)
}

func (f fakeGrantUseResolver) UseGrant(ctx context.Context, req GrantUseRequest) (GrantUseResult, error) {
	return f.fn(ctx, req)
}

func TestAccessTokenOnlyClientsAndUseGrant(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	var googleAuthHeader, m365AuthHeader string

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		googleAuthHeader = r.Header.Get("Authorization")

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer googleSrv.Close()

	m365Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m365AuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
	}))
	defer m365Srv.Close()

	mem, err := NewMemoryTokenStore(testFixedBytes(0x77, masterKeyLen))
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	pf := newProviderFactory(providerFactoryConfig{
		TokenStore:       mem,
		GrantStore:       mem,
		M365GraphBaseURL: m365Srv.URL,
	})

	if _, badErr := pf.googleAccessTokenHTTPClient(ctx, "   ", nil); !errors.Is(badErr, errInvalidAccessToken) {
		t.Fatalf("blank google access token = %v, want errInvalidAccessToken", badErr)
	}

	if _, badErr := pf.m365AccessTokenClient(ctx, "   "); !errors.Is(badErr, errInvalidAccessToken) {
		t.Fatalf("blank m365 access token = %v, want errInvalidAccessToken", badErr)
	}

	ghc, err := pf.googleAccessTokenHTTPClient(ctx, "tok-aaa-111", nil)
	if err != nil {
		t.Fatalf("googleAccessTokenHTTPClient: %v", err)
	}

	if _, ok := ghc.Transport.(*staticBearerTransport); !ok {
		t.Fatalf("google access token transport = %T, want *staticBearerTransport (no oauth2.TokenSource)", ghc.Transport)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, googleSrv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

	resp, err := ghc.Do(req)
	if err != nil {
		t.Fatalf("google access token request: %v", err)
	}

	_ = resp.Body.Close()

	if googleAuthHeader != "Bearer tok-aaa-111" {
		t.Fatalf("google Authorization header = %q, want Bearer tok-aaa-111", googleAuthHeader)
	}

	mc, err := pf.m365AccessTokenClient(ctx, "tok-bbb-222")
	if err != nil {
		t.Fatalf("m365AccessTokenClient: %v", err)
	}

	if probeErr := mc.ProbeMail(ctx); probeErr != nil {
		t.Fatalf("m365AccessTokenClient ProbeMail: %v", probeErr)
	}

	if m365AuthHeader != "Bearer tok-bbb-222" {
		t.Fatalf("m365 Authorization header = %q, want Bearer tok-bbb-222", m365AuthHeader)
	}

	// Default useGrant fails closed when no GrantUseResolver is wired.
	if _, useErr := pf.useGrant(ctx, GrantUseRequest{Provider: ProviderGoogle}); !errors.Is(useErr, errSealedGrantUnlockRequired) {
		t.Fatalf("useGrant without resolver = %v, want errSealedGrantUnlockRequired", useErr)
	}

	// Wired GrantUseResolver returns operation-local access-token-only HTTP client.
	pf.grantUse = fakeGrantUseResolver{
		fn: func(useCtx context.Context, useReq GrantUseRequest) (GrantUseResult, error) {
			hc, hcErr := pf.googleAccessTokenHTTPClient(useCtx, "tok-ccc-333", useReq.CheckRedirect)
			if hcErr != nil {
				return GrantUseResult{}, hcErr
			}

			return GrantUseResult{
				GrantID:    testFixedBytes(0x88, grantIDLen),
				Generation: 1,
				Provider:   useReq.Provider,
				Account:    useReq.Account,
				HTTPClient: hc,
			}, nil
		},
	}

	useRes, err := pf.useGrant(ctx, GrantUseRequest{
		Tenant:      TenantKey{Issuer: "https://id.example.test", Subject: "alice"},
		Provider:    ProviderGoogle,
		Account:     "alice@example.test",
		OperationID: "gmail.messages.list",
		ReadOnly:    true,
	})
	if err != nil {
		t.Fatalf("useGrant with resolver: %v", err)
	}

	if _, ok := useRes.HTTPClient.Transport.(*staticBearerTransport); !ok {
		t.Fatalf("useGrant client transport = %T, want *staticBearerTransport", useRes.HTTPClient.Transport)
	}
}

func TestGrantDeadlinesAndRuntimePurge(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	masterKey := testFixedBytes(0x5a, masterKeyLen)
	alice := TenantKey{Issuer: "https://id.example.test", Subject: "alice-dl"}
	baseNow := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

	backends := []struct {
		name string
		open func(t *testing.T, clock func() time.Time) (GrantStore, ProviderTokenStore, func())
	}{
		{
			name: "memory",
			open: func(t *testing.T, clock func() time.Time) (GrantStore, ProviderTokenStore, func()) {
				t.Helper()

				st, err := NewMemoryTokenStore(masterKey)
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				st.nowFn = clock

				return st, st, func() {}
			},
		},
		{
			name: "sqlite",
			open: func(t *testing.T, clock func() time.Time) (GrantStore, ProviderTokenStore, func()) {
				t.Helper()

				st, err := NewSQLiteTokenStore(ctx, filepath.Join(t.TempDir(), "deadlines.db"), masterKey)
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}

				st.nowFn = clock

				return st, st, func() { _ = st.Close() }
			},
		},
	}

	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			var clockUnix atomic.Int64
			clockUnix.Store(baseNow.Unix())
			clock := func() time.Time { return time.Unix(clockUnix.Load(), 0).UTC() }

			gs, ps, cleanup := backend.open(t, clock)
			defer cleanup()

			// 1. CreatePendingGrant rejects expired expires_at, past/zero pending_until, and pending_until > 5m.
			badDeadlines := []struct {
				name         string
				expiresAt    int64
				pendingUntil int64
			}{
				{"expires_at_at_now", baseNow.Unix(), baseNow.Add(2 * time.Minute).Unix()},
				{"expires_at_in_past", baseNow.Add(-1 * time.Second).Unix(), baseNow.Add(2 * time.Minute).Unix()},
				{"pending_until_at_now", baseNow.Add(time.Hour).Unix(), baseNow.Unix()},
				{"pending_until_in_past", baseNow.Add(time.Hour).Unix(), baseNow.Add(-1 * time.Second).Unix()},
				{"pending_until_exceeds_5m", baseNow.Add(time.Hour).Unix(), baseNow.Add(maxGrantPendingTTL + time.Second).Unix()},
			}
			for i, tc := range badDeadlines {
				h := makeTestGrantHead(CustodyClient, byte(0x20+i), 0x11, 0x22, 0x33, tc.expiresAt, tc.pendingUntil)
				if _, err := gs.CreatePendingGrant(ctx, alice, "bad-dl@example.test", h); !errors.Is(err, errInvalidGrantHead) {
					t.Fatalf("%s: CreatePendingGrant = %v, want errInvalidGrantHead", tc.name, err)
				}
			}

			// 2. Gen 1 pending: ACK at exact pending_until boundary succeeds.
			hOK := makeTestGrantHead(CustodyClient, 0x31, 0x11, 0x22, 0x33, baseNow.Add(time.Hour).Unix(), baseNow.Add(maxGrantPendingTTL).Unix())

			pOK, err := gs.CreatePendingGrant(ctx, alice, "gen1-ok@example.test", hOK)
			if err != nil {
				t.Fatalf("CreatePendingGrant gen1-ok: %v", err)
			}

			clockUnix.Store(baseNow.Add(maxGrantPendingTTL).Unix())

			cOK, err := gs.CommitGrant(ctx, expectedFromHead(alice, pOK), pOK.BlobHash, pOK.BindingHash)
			if err != nil || cOK.State != GrantStateCurrent {
				t.Fatalf("CommitGrant gen1 at boundary = (%+v, %v), want current", cOK, err)
			}

			// 3. Gen 1 pending: late ACK AFTER pending_until (BEFORE any sweep) MUST fail errGrantPendingExpired!
			clockUnix.Store(baseNow.Unix())

			hLate1 := makeTestGrantHead(CustodyClient, 0x32, 0x11, 0x22, 0x33, baseNow.Add(time.Hour).Unix(), baseNow.Add(2*time.Minute).Unix())

			pLate1, err := gs.CreatePendingGrant(ctx, alice, "gen1-late@example.test", hLate1)
			if err != nil {
				t.Fatalf("CreatePendingGrant gen1-late: %v", err)
			}

			clockUnix.Store(baseNow.Add(2*time.Minute + time.Second).Unix())

			if _, lateErr := gs.CommitGrant(ctx, expectedFromHead(alice, pLate1), pLate1.BlobHash, pLate1.BindingHash); !errors.Is(lateErr, errGrantPendingExpired) {
				t.Fatalf("late CommitGrant gen1 = %v, want errGrantPendingExpired", lateErr)
			}

			gotLate1, err := gs.GetGrant(ctx, alice, pLate1.GrantID)
			if err != nil || gotLate1.State != GrantStatePending {
				t.Fatalf("gen1 after denied late ACK = (%+v, %v), want still pending (not current)", gotLate1, err)
			}

			// 4. Gen 1 pending: late ACK AFTER expires_at (even if pending_until > now, before sweep) fails errGrantExpired!
			clockUnix.Store(baseNow.Unix())

			hExp1 := makeTestGrantHead(CustodyClient, 0x33, 0x11, 0x22, 0x33, baseNow.Add(1*time.Minute).Unix(), baseNow.Add(5*time.Minute).Unix())

			pExp1, err := gs.CreatePendingGrant(ctx, alice, "gen1-exp@example.test", hExp1)
			if err != nil {
				t.Fatalf("CreatePendingGrant gen1-exp: %v", err)
			}

			clockUnix.Store(baseNow.Add(2 * time.Minute).Unix())

			if _, expErr := gs.CommitGrant(ctx, expectedFromHead(alice, pExp1), pExp1.BlobHash, pExp1.BindingHash); !errors.Is(expErr, errGrantExpired) {
				t.Fatalf("CommitGrant gen1 after expires_at = %v, want errGrantExpired", expErr)
			}

			// 5. Gen > 1 replacement: StageGrantReplacement rejects pending_until > 5m, accepts valid window,
			//    and late ACK AFTER pending_until (BEFORE sweep) fails errGrantPendingExpired AND locks the head!
			clockUnix.Store(baseNow.Unix())

			exch2, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, cOK))
			if err != nil {
				t.Fatalf("BeginGrantExchange gen2: %v", err)
			}

			if _, badStage := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exch2),
				2,
				testFixedBytes(0x41, grantHashLen),
				testFixedBytes(0x42, grantHashLen),
				exch2.ExpiresAt,
				baseNow.Add(maxGrantPendingTTL+time.Second).Unix(),
			); !errors.Is(badStage, errInvalidGrantHead) {
				t.Fatalf("StageGrantReplacement >5m = %v, want errInvalidGrantHead", badStage)
			}

			// Extending expires_at during StageGrantReplacement MUST be rejected!
			if _, extStage := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exch2),
				2,
				testFixedBytes(0x41, grantHashLen),
				testFixedBytes(0x42, grantHashLen),
				exch2.ExpiresAt+60,
				baseNow.Add(3*time.Minute).Unix(),
			); !errors.Is(extStage, errInvalidGrantHead) {
				t.Fatalf("StageGrantReplacement extend expires_at = %v, want errInvalidGrantHead", extStage)
			}

			// Already-expired nextExpiresAt (<= now) MUST be rejected!
			if _, expStage := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exch2),
				2,
				testFixedBytes(0x41, grantHashLen),
				testFixedBytes(0x42, grantHashLen),
				baseNow.Unix(),
				baseNow.Add(3*time.Minute).Unix(),
			); !errors.Is(expStage, errGrantExpired) {
				t.Fatalf("StageGrantReplacement expired nextExpiresAt = %v, want errGrantExpired", expStage)
			}

			// Shortening expires_at atomically updates expires_at and clamps pending_until <= nextExpiresAt.
			shortenedExp := baseNow.Add(10 * time.Minute).Unix()
			staged2, err := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exch2),
				2,
				testFixedBytes(0x41, grantHashLen),
				testFixedBytes(0x42, grantHashLen),
				shortenedExp,
				baseNow.Add(3*time.Minute).Unix(),
			)
			if err != nil {
				t.Fatalf("StageGrantReplacement valid: %v", err)
			}

			if staged2.ExpiresAt != shortenedExp {
				t.Fatalf("StageGrantReplacement shortened expires_at = %d, want %d", staged2.ExpiresAt, shortenedExp)
			}

			clockUnix.Store(baseNow.Add(3*time.Minute + time.Second).Unix())

			if _, lateReplErr := gs.CommitGrant(ctx, expectedFromHead(alice, staged2), staged2.BlobHash, staged2.BindingHash); !errors.Is(lateReplErr, errGrantPendingExpired) {
				t.Fatalf("late CommitGrant gen2 = %v, want errGrantPendingExpired", lateReplErr)
			}

			gotLocked2, err := gs.GetGrant(ctx, alice, staged2.GrantID)
			if err != nil || gotLocked2.State != GrantStateLocked || gotLocked2.PendingUntil != nil || gotLocked2.ExpiresAt != shortenedExp || gotLocked2.Revision != staged2.Revision+1 {
				t.Fatalf("gen2 after late ACK = (%+v, %v), want locked expires_at=%d rev=%d", gotLocked2, err, shortenedExp, staged2.Revision+1)
			}

			// 5b. Gen > 1 replacement: expires_at elapsing BEFORE pending_until (T+61s when expires_at=T+60s,
			//     pending_until=T+120s) fails errGrantExpired AND persists lock transition!
			clockUnix.Store(baseNow.Unix())

			hExpBeforePend := makeTestGrantHead(CustodyClient, 0x38, 0x11, 0x22, 0x33, baseNow.Add(60*time.Second).Unix(), baseNow.Add(120*time.Second).Unix())

			pExpBeforePend, err := gs.CreatePendingGrant(ctx, alice, "gen2-exp-before-pend@example.test", hExpBeforePend)
			if err != nil {
				t.Fatalf("CreatePendingGrant gen2-exp-before-pend: %v", err)
			}

			cExpBeforePend, err := gs.CommitGrant(ctx, expectedFromHead(alice, pExpBeforePend), pExpBeforePend.BlobHash, pExpBeforePend.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant gen2-exp-before-pend: %v", err)
			}

			exchExpBeforePend, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, cExpBeforePend))
			if err != nil {
				t.Fatalf("BeginGrantExchange gen2-exp-before-pend: %v", err)
			}

			stagedExpBeforePend, err := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exchExpBeforePend),
				2,
				testFixedBytes(0x43, grantHashLen),
				testFixedBytes(0x44, grantHashLen),
				exchExpBeforePend.ExpiresAt,
				baseNow.Add(120*time.Second).Unix(),
			)
			if err != nil {
				t.Fatalf("StageGrantReplacement gen2-exp-before-pend: %v", err)
			}

			if stagedExpBeforePend.PendingUntil == nil || *stagedExpBeforePend.PendingUntil != exchExpBeforePend.ExpiresAt {
				t.Fatalf("StageGrantReplacement clamped pending_until = %v, want %d", stagedExpBeforePend.PendingUntil, exchExpBeforePend.ExpiresAt)
			}

			clockUnix.Store(baseNow.Add(61 * time.Second).Unix())

			if _, ackErr := gs.CommitGrant(
				ctx,
				expectedFromHead(alice, stagedExpBeforePend),
				stagedExpBeforePend.BlobHash,
				stagedExpBeforePend.BindingHash,
			); !errors.Is(ackErr, errGrantExpired) {
				t.Fatalf("CommitGrant gen2 after expires_at before pending_until = %v, want errGrantExpired", ackErr)
			}

			gotLockedExpBeforePend, err := gs.GetGrant(ctx, alice, stagedExpBeforePend.GrantID)
			if err != nil ||
				gotLockedExpBeforePend.State != GrantStateLocked ||
				gotLockedExpBeforePend.PendingUntil != nil ||
				gotLockedExpBeforePend.Revision != stagedExpBeforePend.Revision+1 {
				t.Fatalf(
					"gen2 after expires_at before pending_until = (%+v, %v), want locked rev=%d nil pending_until",
					gotLockedExpBeforePend,
					err,
					stagedExpBeforePend.Revision+1,
				)
			}

			// 5c. Gen > 1 replacement: BOTH expires_at and pending_until elapsed (T+121s when expires_at=T+60s,
			//     pending_until=T+120s) fails errGrantExpired AND persists lock transition!
			clockUnix.Store(baseNow.Unix())

			hExpBoth := makeTestGrantHead(CustodyClient, 0x39, 0x11, 0x22, 0x33, baseNow.Add(60*time.Second).Unix(), baseNow.Add(120*time.Second).Unix())

			pExpBoth, err := gs.CreatePendingGrant(ctx, alice, "gen2-exp-both@example.test", hExpBoth)
			if err != nil {
				t.Fatalf("CreatePendingGrant gen2-exp-both: %v", err)
			}

			cExpBoth, err := gs.CommitGrant(ctx, expectedFromHead(alice, pExpBoth), pExpBoth.BlobHash, pExpBoth.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant gen2-exp-both: %v", err)
			}

			exchExpBoth, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, cExpBoth))
			if err != nil {
				t.Fatalf("BeginGrantExchange gen2-exp-both: %v", err)
			}

			stagedExpBoth, err := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exchExpBoth),
				2,
				testFixedBytes(0x45, grantHashLen),
				testFixedBytes(0x46, grantHashLen),
				exchExpBoth.ExpiresAt,
				baseNow.Add(120*time.Second).Unix(),
			)
			if err != nil {
				t.Fatalf("StageGrantReplacement gen2-exp-both: %v", err)
			}

			clockUnix.Store(baseNow.Add(121 * time.Second).Unix())

			if _, ackErr := gs.CommitGrant(
				ctx,
				expectedFromHead(alice, stagedExpBoth),
				stagedExpBoth.BlobHash,
				stagedExpBoth.BindingHash,
			); !errors.Is(ackErr, errGrantExpired) {
				t.Fatalf("CommitGrant gen2 after both deadlines = %v, want errGrantExpired", ackErr)
			}

			gotLockedExpBoth, err := gs.GetGrant(ctx, alice, stagedExpBoth.GrantID)
			if err != nil ||
				gotLockedExpBoth.State != GrantStateLocked ||
				gotLockedExpBoth.PendingUntil != nil ||
				gotLockedExpBoth.Revision != stagedExpBoth.Revision+1 {
				t.Fatalf(
					"gen2 after both deadlines = (%+v, %v), want locked rev=%d nil pending_until",
					gotLockedExpBoth,
					err,
					stagedExpBoth.Revision+1,
				)
			}

			// 5d. StageGrantReplacement at exact expires_at == now MUST be rejected cleanly!
			clockUnix.Store(baseNow.Unix())

			hStageEq := makeTestGrantHead(CustodyClient, 0x3a, 0x11, 0x22, 0x33, baseNow.Add(60*time.Second).Unix(), baseNow.Add(30*time.Second).Unix())

			pStageEq, err := gs.CreatePendingGrant(ctx, alice, "stage-at-exp@example.test", hStageEq)
			if err != nil {
				t.Fatalf("CreatePendingGrant stage-at-exp: %v", err)
			}

			cStageEq, err := gs.CommitGrant(ctx, expectedFromHead(alice, pStageEq), pStageEq.BlobHash, pStageEq.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant stage-at-exp: %v", err)
			}

			exchStageEq, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, cStageEq))
			if err != nil {
				t.Fatalf("BeginGrantExchange stage-at-exp: %v", err)
			}

			clockUnix.Store(baseNow.Add(60 * time.Second).Unix())

			if _, stageEqErr := gs.StageGrantReplacement(
				ctx,
				expectedFromHead(alice, exchStageEq),
				2,
				testFixedBytes(0x47, grantHashLen),
				testFixedBytes(0x48, grantHashLen),
				exchStageEq.ExpiresAt,
				baseNow.Add(120*time.Second).Unix(),
			); !errors.Is(stageEqErr, errGrantExpired) {
				t.Fatalf("StageGrantReplacement at expires_at == now = %v, want errGrantExpired", stageEqErr)
			}

			gotStageEq, err := gs.GetGrant(ctx, alice, exchStageEq.GrantID)
			if err != nil ||
				gotStageEq.State != GrantStateExchanging ||
				gotStageEq.Generation != 1 ||
				gotStageEq.Revision != exchStageEq.Revision {
				t.Fatalf(
					"head after rejected StageGrantReplacement at expires_at == now = (%+v, %v), want exchanging gen=1 rev=%d",
					gotStageEq,
					err,
					exchStageEq.Revision,
				)
			}

			// 6. BeginGrantExchange and ReplaceGrantCurrent reject expired grants (after expires_at, before sweep)!
			clockUnix.Store(baseNow.Unix())

			hExp2 := makeTestGrantHead(CustodyClient, 0x34, 0x11, 0x22, 0x33, baseNow.Add(10*time.Minute).Unix(), baseNow.Add(5*time.Minute).Unix())

			pExp2, err := gs.CreatePendingGrant(ctx, alice, "exp-exch@example.test", hExp2)
			if err != nil {
				t.Fatalf("CreatePendingGrant exp-exch: %v", err)
			}

			cExp2, err := gs.CommitGrant(ctx, expectedFromHead(alice, pExp2), pExp2.BlobHash, pExp2.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant exp-exch: %v", err)
			}

			exchBeforeExp, err := gs.BeginGrantExchange(ctx, expectedFromHead(alice, cExp2))
			if err != nil {
				t.Fatalf("BeginGrantExchange before expiry: %v", err)
			}

			clockUnix.Store(baseNow.Add(11 * time.Minute).Unix())

			if _, replExpErr := gs.ReplaceGrantCurrent(
				ctx,
				expectedFromHead(alice, exchBeforeExp),
				2,
				testFixedBytes(0x51, grantHashLen),
				testFixedBytes(0x52, grantHashLen),
			); !errors.Is(replExpErr, errGrantExpired) {
				t.Fatalf("ReplaceGrantCurrent after expires_at = %v, want errGrantExpired", replExpErr)
			}

			hExp3 := makeTestGrantHead(CustodyClient, 0x35, 0x11, 0x22, 0x33, baseNow.Add(20*time.Minute).Unix(), baseNow.Add(14*time.Minute).Unix())

			pExp3, err := gs.CreatePendingGrant(ctx, alice, "exp-begin@example.test", hExp3)
			if err != nil {
				t.Fatalf("CreatePendingGrant exp-begin: %v", err)
			}

			cExp3, err := gs.CommitGrant(ctx, expectedFromHead(alice, pExp3), pExp3.BlobHash, pExp3.BindingHash)
			if err != nil {
				t.Fatalf("CommitGrant exp-begin: %v", err)
			}

			clockUnix.Store(baseNow.Add(21 * time.Minute).Unix())

			if _, beginExpErr := gs.BeginGrantExchange(ctx, expectedFromHead(alice, cExp3)); !errors.Is(beginExpErr, errGrantExpired) {
				t.Fatalf("BeginGrantExchange after expires_at = %v, want errGrantExpired", beginExpErr)
			}

			// 7. Scheduled runtime background purge loop cleans expired pending & expired grants while server runs,
			//    and shuts down cleanly on Close().
			clockUnix.Store(baseNow.Add(30 * time.Minute).Unix())

			runNow := clock()

			hRunPend := makeTestGrantHead(CustodyClient, 0x36, 0x11, 0x22, 0x33, runNow.Add(time.Hour).Unix(), runNow.Add(2*time.Minute).Unix())
			if _, runErr := gs.CreatePendingGrant(ctx, alice, "runtime-pend@example.test", hRunPend); runErr != nil {
				t.Fatalf("CreatePendingGrant runtime-pend: %v", runErr)
			}

			hRunCur := makeTestGrantHead(CustodyClient, 0x37, 0x11, 0x22, 0x33, runNow.Add(10*time.Minute).Unix(), runNow.Add(2*time.Minute).Unix())

			pRunCur, err := gs.CreatePendingGrant(ctx, alice, "runtime-cur@example.test", hRunCur)
			if err != nil {
				t.Fatalf("CreatePendingGrant runtime-cur: %v", err)
			}

			if _, cErr := gs.CommitGrant(ctx, expectedFromHead(alice, pRunCur), pRunCur.BlobHash, pRunCur.BindingHash); cErr != nil {
				t.Fatalf("CommitGrant runtime-cur: %v", cErr)
			}

			srv, err := NewServer(Config{
				BaseURL:            "https://workit.example.test",
				ResourceURL:        "https://workit.example.test",
				UpstreamIssuer:     alice.Issuer,
				MasterKey:          masterKey,
				TokenStore:         ps,
				GrantPurgeInterval: 10 * time.Millisecond,
				Now:                clock,
			})
			if err != nil {
				t.Fatalf("NewServer runtime purge: %v", err)
			}

			// Advance past pending_until -> background sweep purges hRunPend while keeping hRunCur.
			clockUnix.Store(runNow.Add(3 * time.Minute).Unix())

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				_, gErr := gs.GetGrant(ctx, alice, hRunPend.GrantID)
				if errors.Is(gErr, errGrantNotFound) {
					break
				}

				time.Sleep(10 * time.Millisecond)
			}

			if _, gErr := gs.GetGrant(ctx, alice, hRunPend.GrantID); !errors.Is(gErr, errGrantNotFound) {
				t.Fatalf("runtime sweep did not purge expired pending grant: %v", gErr)
			}

			if _, gErr := gs.GetGrant(ctx, alice, hRunCur.GrantID); gErr != nil {
				t.Fatalf("runtime sweep prematurely purged unexpired current grant: %v", gErr)
			}

			// Advance past expires_at -> background sweep purges hRunCur.
			clockUnix.Store(runNow.Add(15 * time.Minute).Unix())

			deadline = time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				_, gErr := gs.GetGrant(ctx, alice, hRunCur.GrantID)
				if errors.Is(gErr, errGrantNotFound) {
					break
				}

				time.Sleep(10 * time.Millisecond)
			}

			if _, gErr := gs.GetGrant(ctx, alice, hRunCur.GrantID); !errors.Is(gErr, errGrantNotFound) {
				t.Fatalf("runtime sweep did not purge expired current grant: %v", gErr)
			}

			// Close must stop background purge goroutine cleanly (and be idempotent).
			if closeErr := srv.Close(); closeErr != nil {
				t.Fatalf("srv.Close: %v", closeErr)
			}

			if closeErr := srv.Close(); closeErr != nil {
				t.Fatalf("second srv.Close: %v", closeErr)
			}
		})
	}
}
