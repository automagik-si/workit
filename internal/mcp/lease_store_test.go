package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testLeaseCanonicalSID(seed byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 16))
}

func TestLeaseStoreSubkeysRegisteredAndDistinct(t *testing.T) {
	t.Parallel()

	required := []string{
		subkeyDomainLeaseTag,
		subkeyDomainLeaseOwnerTag,
		subkeyDomainLeaseFamilyTag,
		subkeyDomainLeaseClientTag,
	}

	for _, domain := range required {
		if !slices.Contains(serviceMasterSubkeyDomains, domain) {
			t.Fatalf("missing lease audit subkey domain %q in serviceMasterSubkeyDomains", domain)
		}
	}

	masterKey := bytes.Repeat([]byte{0x42}, masterKeyLen)

	keys, err := deriveLeaseAuditTagKeys(masterKey)
	if err != nil {
		t.Fatalf("deriveLeaseAuditTagKeys: %v", err)
	}

	all := [][]byte{masterKey, keys.leaseTagKey, keys.ownerTagKey, keys.familyTagKey, keys.clientTagKey}
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if bytes.Equal(all[i], all[j]) {
				t.Fatalf("lease audit subkey %d collides with key %d", i, j)
			}
		}
	}
}

func TestLeaseStoreSQLiteSchemaIdempotencyAndTamperRollback(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	masterKey := bytes.Repeat([]byte{0x33}, masterKeyLen)
	dbPath := filepath.Join(t.TempDir(), "lease_schema.db")

	store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
	if err != nil {
		t.Fatalf("NewSQLiteTokenStore: %v", err)
	}

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	tenant := TenantKey{Issuer: "https://id.example.test", Subject: "user-schema-1"}
	famID := testLeaseCanonicalSID(0x21)

	if createErr := store.createOAuthRefreshToken(ctx, famID, "refresh-tok-0001", refreshTokenRecord{
		FamilyID:       famID,
		ClientID:       "client-schema",
		Subject:        tenant.Subject,
		UpstreamIssuer: tenant.Issuer,
		Scopes:         []string{scopeRead},
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); createErr != nil {
		t.Fatalf("createOAuthRefreshToken: %v", createErr)
	}

	if bindErr := store.BindLeaseFamilyAndRecordEvent(ctx, famID, now, LeaseEventInput{
		At:        now,
		LeaseID:   testLeaseCanonicalSID(0x31),
		Tenant:    tenant,
		FamilyID:  famID,
		ClientID:  "client-schema",
		Provider:  ProviderGoogle,
		Ops:       []string{toolGmailSearch},
		ExpiresAt: now.Add(time.Hour).Unix(),
		Calls:     0,
		Event:     LeaseEventIssued,
		Reason:    "approved",
	}); bindErr != nil {
		t.Fatalf("BindLeaseFamilyAndRecordEvent: %v", bindErr)
	}

	// Re-running schema init must be idempotent and preserve existing rows.
	if initErr := initSQLiteTokenSchema(ctx, store.DB()); initErr != nil {
		t.Fatalf("second initSQLiteTokenSchema: %v", initErr)
	}

	bound, err := store.IsLeaseFamilyBound(ctx, famID)
	if err != nil || !bound {
		t.Fatalf("IsLeaseFamilyBound after re-init = (%v, %v), want (true, nil)", bound, err)
	}

	events, err := store.ListLeaseEvents(ctx, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("ListLeaseEvents after re-init = (%d, %v), want (1, nil)", len(events), err)
	}

	_ = store.Close()

	// Tampered index DDL must fail closed on reopen without losing rows.
	tamperDBPath := filepath.Join(t.TempDir(), "lease_tamper.db")

	st2, err := NewSQLiteTokenStore(ctx, tamperDBPath, masterKey)
	if err != nil {
		t.Fatalf("open tamper db: %v", err)
	}

	if _, err := st2.DB().ExecContext(ctx, `DROP INDEX idx_lease_event_time`); err != nil {
		t.Fatalf("drop index: %v", err)
	}

	if _, err := st2.DB().ExecContext(ctx, `CREATE INDEX idx_lease_event_time ON mcp_lease_events(provider)`); err != nil {
		t.Fatalf("create tampered index: %v", err)
	}

	_ = st2.Close()

	if _, reopenErr := NewSQLiteTokenStore(ctx, tamperDBPath, masterKey); !errors.Is(reopenErr, errInvalidLeaseSchema) {
		t.Fatalf("reopen tampered lease index err = %v, want errInvalidLeaseSchema", reopenErr)
	}
}

func TestLeaseStoreSQLiteAndMemoryParity(t *testing.T) {
	t.Parallel()

	type leaseTestBackend interface {
		LeaseStore
		oauthStateStore
		DeleteOAuthRefreshFamily(ctx context.Context, familyID string) error
	}

	backends := []struct {
		name  string
		build func(t *testing.T) leaseTestBackend
	}{
		{
			name: "sqlite",
			build: func(t *testing.T) leaseTestBackend {
				t.Helper()

				st, err := NewSQLiteTokenStore(t.Context(), filepath.Join(t.TempDir(), "parity.db"), bytes.Repeat([]byte{0x44}, masterKeyLen))
				if err != nil {
					t.Fatalf("NewSQLiteTokenStore: %v", err)
				}

				t.Cleanup(func() { _ = st.Close() })

				return st
			},
		},
		{
			name: "memory",
			build: func(t *testing.T) leaseTestBackend {
				t.Helper()

				st, err := NewMemoryTokenStore(bytes.Repeat([]byte{0x44}, masterKeyLen))
				if err != nil {
					t.Fatalf("NewMemoryTokenStore: %v", err)
				}

				return st
			},
		},
	}

	for _, tc := range backends {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			st := tc.build(t)
			now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
			tenant := TenantKey{Issuer: "https://id.example.test", Subject: "alice-sub"}
			famA := testLeaseCanonicalSID(0x51)
			famB := testLeaseCanonicalSID(0x52)
			missingFam := testLeaseCanonicalSID(0x53)

			// Binding an unknown refresh family MUST fail cleanly (FK parity).
			if err := st.BindLeaseFamily(ctx, missingFam, now); !errors.Is(err, errLeaseFamilyNotFound) {
				t.Fatalf("BindLeaseFamily missing = %v, want errLeaseFamilyNotFound", err)
			}

			for idx, fam := range []string{famA, famB} {
				tok := "refresh-token-aaa-0" + string(rune('1'+idx))
				if err := st.createOAuthRefreshToken(ctx, fam, tok, refreshTokenRecord{
					FamilyID:       fam,
					ClientID:       "client-parity",
					Subject:        tenant.Subject,
					UpstreamIssuer: tenant.Issuer,
					Scopes:         []string{scopeRead},
					ExpiresAt:      now.Add(24 * time.Hour),
				}, now); err != nil {
					t.Fatalf("createOAuthRefreshToken(%s): %v", fam, err)
				}
			}

			leaseActive := testLeaseCanonicalSID(0x61)
			leaseDone := testLeaseCanonicalSID(0x62)

			if err := st.BindLeaseFamilyAndRecordEvent(ctx, famA, now, LeaseEventInput{
				At:        now,
				LeaseID:   leaseActive,
				Tenant:    tenant,
				FamilyID:  famA,
				ClientID:  "client-parity",
				Provider:  ProviderGoogle,
				Ops:       []string{toolGmailGet, toolGmailSearch},
				ExpiresAt: now.Add(time.Hour).Unix(),
				Calls:     0,
				Event:     LeaseEventIssued,
				Reason:    "approved",
			}); err != nil {
				t.Fatalf("BindLeaseFamilyAndRecordEvent active: %v", err)
			}

			if err := st.RecordLeaseEvent(ctx, LeaseEventInput{
				At:        now.Add(time.Minute),
				LeaseID:   leaseActive,
				Tenant:    tenant,
				FamilyID:  famA,
				ClientID:  "client-parity",
				Provider:  ProviderGoogle,
				Ops:       []string{toolGmailSearch},
				ExpiresAt: now.Add(time.Hour).Unix(),
				Calls:     3,
				Event:     LeaseEventDispatch,
				Reason:    "ok",
			}); err != nil {
				t.Fatalf("RecordLeaseEvent dispatch: %v", err)
			}

			// Second lease already revoked before boot.
			if err := st.BindLeaseFamilyAndRecordEvent(ctx, famB, now, LeaseEventInput{
				At:        now.Add(-31 * 24 * time.Hour),
				LeaseID:   leaseDone,
				Tenant:    tenant,
				FamilyID:  famB,
				ClientID:  "client-parity",
				Provider:  ProviderM365,
				Ops:       []string{toolM365OutlookSearch},
				ExpiresAt: now.Add(-30 * 24 * time.Hour).Unix(),
				Calls:     1,
				Event:     LeaseEventIssued,
				Reason:    "approved",
			}); err != nil {
				t.Fatalf("BindLeaseFamilyAndRecordEvent old: %v", err)
			}

			if err := st.RecordLeaseEvent(ctx, LeaseEventInput{
				At:        now.Add(-31 * 24 * time.Hour),
				LeaseID:   leaseDone,
				Tenant:    tenant,
				FamilyID:  famB,
				ClientID:  "client-parity",
				Provider:  ProviderM365,
				Ops:       []string{toolM365OutlookSearch},
				ExpiresAt: now.Add(-30 * 24 * time.Hour).Unix(),
				Calls:     1,
				Event:     LeaseEventRevoked,
				Reason:    "owner_revoke",
			}); err != nil {
				t.Fatalf("RecordLeaseEvent revoked: %v", err)
			}

			// Zero PII/secrets check across all stored audit rows.
			allEvents, err := st.ListLeaseEvents(ctx, 0)
			if err != nil || len(allEvents) != 4 {
				t.Fatalf("ListLeaseEvents = (%d, %v), want 4", len(allEvents), err)
			}

			for _, ev := range allEvents {
				if len(ev.LeaseTag) != leaseAuditTagLen || len(ev.OwnerTag) != leaseAuditTagLen ||
					len(ev.FamilyTag) != leaseAuditTagLen || len(ev.ClientTag) != leaseAuditTagLen {
					t.Fatalf("audit tags must be 32-byte HMAC digests: %+v", ev)
				}

				for _, forbidden := range []string{leaseActive, leaseDone, famA, famB, "client-parity", tenant.Issuer, tenant.Subject} {
					if leaseEventHasRawSubstring(ev, forbidden) {
						t.Fatalf("audit row leaked raw identifier %q: %+v", forbidden, ev)
					}
				}
			}

			// Boot interruption marks ONLY leaseActive (with latest calls=3), idempotently.
			marked, err := st.MarkActiveLeasesInterruptedOnBoot(ctx, now.Add(2*time.Minute))
			if err != nil || marked != 1 {
				t.Fatalf("MarkActiveLeasesInterruptedOnBoot #1 = (%d, %v), want (1, nil)", marked, err)
			}

			markedAgain, err := st.MarkActiveLeasesInterruptedOnBoot(ctx, now.Add(3*time.Minute))
			if err != nil || markedAgain != 0 {
				t.Fatalf("MarkActiveLeasesInterruptedOnBoot #2 = (%d, %v), want (0, nil)", markedAgain, err)
			}

			afterBoot, err := st.ListLeaseEvents(ctx, 0)
			if err != nil || len(afterBoot) != 5 {
				t.Fatalf("ListLeaseEvents after boot = (%d, %v), want 5", len(afterBoot), err)
			}

			last := afterBoot[len(afterBoot)-1]
			if last.Event != LeaseEventInterrupted || last.Calls != 3 || last.Reason != leaseReasonBootAbort {
				t.Fatalf("unexpected interrupted row: %+v", last)
			}

			// 30-day TTL purge removes only the 2 old rows (31 days old).
			purged, err := st.PurgeExpiredLeaseEvents(ctx, now.Add(-leaseAuditRetention).Unix())
			if err != nil || purged != 2 {
				t.Fatalf("PurgeExpiredLeaseEvents = (%d, %v), want (2, nil)", purged, err)
			}

			// DeleteOAuthRefreshFamily cascades removal of mcp_lease_families in both SQLite and Memory.
			if delErr := st.DeleteOAuthRefreshFamily(ctx, famA); delErr != nil {
				t.Fatalf("DeleteOAuthRefreshFamily: %v", delErr)
			}

			boundA, err := st.IsLeaseFamilyBound(ctx, famA)
			if err != nil || boundA {
				t.Fatalf("IsLeaseFamilyBound(famA) after family delete = (%v, %v), want (false, nil)", boundA, err)
			}

			// RevokeTenantSessions cascades removal of remaining lease family markers.
			if revErr := st.RevokeTenantSessions(ctx, tenant); revErr != nil {
				t.Fatalf("RevokeTenantSessions: %v", revErr)
			}

			boundB, err := st.IsLeaseFamilyBound(ctx, famB)
			if err != nil || boundB {
				t.Fatalf("IsLeaseFamilyBound(famB) after RevokeTenantSessions = (%v, %v), want (false, nil)", boundB, err)
			}
		})
	}
}

func leaseEventHasRawSubstring(ev LeaseEventRecord, needle string) bool {
	if needle == "" {
		return false
	}

	needleBytes := []byte(needle)

	return bytes.Contains(ev.LeaseTag, needleBytes) ||
		bytes.Contains(ev.OwnerTag, needleBytes) ||
		bytes.Contains(ev.FamilyTag, needleBytes) ||
		bytes.Contains(ev.ClientTag, needleBytes) ||
		strings.Contains(string(ev.Provider), needle) ||
		strings.Contains(ev.Ops, needle) ||
		strings.Contains(string(ev.Event), needle) ||
		strings.Contains(ev.Reason, needle)
}
