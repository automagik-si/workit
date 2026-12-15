package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

func newTestGuestIdentity(seedByte byte) (ed25519.PrivateKey, ed25519.PublicKey, []byte) {
	priv := ed25519.NewKeyFromSeed(testFixedBytes(seedByte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)

	return priv, pub, []byte("guest-key-1")
}

func TestCustodyEndpointsDisabledByDefaultAndIdentitySeparation(t *testing.T) {
	t.Parallel()

	masterKey := testFixedBytes(0x31, masterKeyLen)

	st, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	// Default EnableClientCustody=false: ALL /custody/v1/* endpoints MUST return 404.
	srvDisabled, err := NewServer(Config{
		BaseURL:        "https://workit.example.test",
		ResourceURL:    "https://workit.example.test",
		UpstreamIssuer: "https://id.example.test",
		MasterKey:      masterKey,
		TokenStore:     st,
	})
	if err != nil {
		t.Fatalf("NewServer(default): %v", err)
	}
	defer func() { _ = srvDisabled.Close() }()

	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/custody/v1/start"},
		{http.MethodPost, "/custody/v1/claim"},
		{http.MethodPost, "/custody/v1/ack"},
		{http.MethodPost, "/custody/v1/offer"},
		{http.MethodPost, "/custody/v1/use"},
		{http.MethodDelete, "/custody/v1/grants/AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		req := httptest.NewRequestWithContext(context.Background(), ep.method, ep.path, nil)
		rec := httptest.NewRecorder()
		srvDisabled.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s with EnableClientCustody=false = %d, want 404", ep.method, ep.path, rec.Code)
		}
	}

	// Missing GuestSignerKey/GuestSignerID when EnableClientCustody=true MUST fail startup cleanly.
	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
	}); srvErr == nil {
		t.Fatal("expected NewServer to fail when EnableClientCustody=true without GuestSignerKey")
	}

	validGuestPriv, validGuestPub, validGuestID := newTestGuestIdentity(0x34)
	validBrokerKey := ed25519.NewKeyFromSeed(testFixedBytes(0x35, ed25519.SeedSize))

	// Missing GuestSignerID with valid key MUST fail.
	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      validGuestPriv,
	}); srvErr == nil {
		t.Fatal("expected NewServer to reject missing GuestSignerID")
	}

	// Wrong key length (32-byte seed instead of 64-byte Ed25519 private key) MUST fail.
	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      ed25519.PrivateKey(testFixedBytes(0x36, ed25519.SeedSize)),
		GuestSignerID:       validGuestID,
	}); srvErr == nil {
		t.Fatal("expected NewServer to reject 32-byte GuestSignerKey")
	}

	// All-zero seed MUST fail.
	zeroSeedPriv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      zeroSeedPriv,
		GuestSignerID:       validGuestID,
	}); srvErr == nil {
		t.Fatal("expected NewServer to reject all-zero GuestSignerKey seed")
	}

	// Internally inconsistent 64-byte Ed25519 private key (public half mutated) MUST fail.
	inconsistentPriv := bytes.Clone(validGuestPriv)
	inconsistentPriv[ed25519.SeedSize] ^= 0x01

	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      ed25519.PrivateKey(inconsistentPriv),
		GuestSignerID:       validGuestID,
	}); srvErr == nil {
		t.Fatal("expected NewServer to reject internally inconsistent 64-byte GuestSignerKey")
	}

	// Reusing BrokerSigningKey (exact match or SHA-256 derived seed) as GuestSignerKey MUST fail.
	sharedKey := ed25519.NewKeyFromSeed(testFixedBytes(0x32, ed25519.SeedSize))
	brokerDigest := sha256.Sum256(sharedKey)
	brokerDigestPriv := ed25519.NewKeyFromSeed(brokerDigest[:])

	for _, tc := range []struct {
		name string
		key  ed25519.PrivateKey
	}{
		{name: "exact_broker_key", key: sharedKey},
		{name: "sha256_broker_key", key: brokerDigestPriv},
	} {
		if _, srvErr := NewServer(Config{
			BaseURL:             "https://workit.example.test",
			ResourceURL:         "https://workit.example.test",
			UpstreamIssuer:      "https://id.example.test",
			MasterKey:           masterKey,
			TokenStore:          st,
			EnableClientCustody: true,
			BrokerSigningKey:    sharedKey,
			GuestSignerKey:      tc.key,
			GuestSignerID:       []byte("guest-k1"),
		}); srvErr == nil {
			t.Fatalf("expected NewServer to reject GuestSignerKey collision with BrokerSigningKey (%s)", tc.name)
		}
	}

	// Collision with MasterKey (raw seed, SHA-256 digest, or ANY registered service master-derived subkey)
	// MUST fail even when BrokerSigningKey is explicitly configured to a distinct key.
	masterSeedPriv := ed25519.NewKeyFromSeed(masterKey)
	masterDigest := sha256.Sum256(masterKey)
	masterDigestPriv := ed25519.NewKeyFromSeed(masterDigest[:])

	type masterCollisionCase struct {
		name string
		key  ed25519.PrivateKey
	}

	masterCollisionCases := make([]masterCollisionCase, 0, 2+3*len(serviceMasterSubkeyDomains))
	masterCollisionCases = append(
		masterCollisionCases,
		masterCollisionCase{name: "master_key_seed", key: masterSeedPriv},
		masterCollisionCase{name: "sha256_master_key", key: masterDigestPriv},
	)

	for _, domain := range serviceMasterSubkeyDomains {
		sub, subErr := deriveSubkey(masterKey, domain)
		if subErr != nil {
			t.Fatalf("deriveSubkey(%q): %v", domain, subErr)
		}

		subPriv := ed25519.NewKeyFromSeed(sub)
		subDigest := sha256.Sum256(sub)
		subDigestPriv := ed25519.NewKeyFromSeed(subDigest[:])
		subFullDigest := sha256.Sum256(subPriv)
		subFullDigestPriv := ed25519.NewKeyFromSeed(subFullDigest[:])

		masterCollisionCases = append(
			masterCollisionCases,
			masterCollisionCase{name: "subkey_seed:" + domain, key: subPriv},
			masterCollisionCase{name: "subkey_sha256:" + domain, key: subDigestPriv},
			masterCollisionCase{name: "subkey_ed25519_sha256:" + domain, key: subFullDigestPriv},
		)
	}

	for _, tc := range masterCollisionCases {
		if _, srvErr := NewServer(Config{
			BaseURL:             "https://workit.example.test",
			ResourceURL:         "https://workit.example.test",
			UpstreamIssuer:      "https://id.example.test",
			MasterKey:           masterKey,
			TokenStore:          st,
			EnableClientCustody: true,
			BrokerSigningKey:    validBrokerKey,
			GuestSignerKey:      tc.key,
			GuestSignerID:       validGuestID,
		}); srvErr == nil {
			t.Fatalf("expected NewServer to reject GuestSignerKey collision with MasterKey (%s)", tc.name)
		}
	}

	// Mismatched trust set entry for active GuestSignerID MUST fail.
	otherPub := ed25519.NewKeyFromSeed(testFixedBytes(0x37, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      validGuestPriv,
		GuestSignerID:       validGuestID,
		GuestTrustSet:       map[string]ed25519.PublicKey{string(validGuestID): otherPub},
	}); srvErr == nil {
		t.Fatal("expected NewServer to reject GuestTrustSet mismatch for active GuestSignerID")
	}

	// Non-empty bad GuestSignerKey MUST also fail validation even when EnableClientCustody=false.
	if _, srvErr := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: false,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      masterSeedPriv,
	}); srvErr == nil {
		t.Fatal("expected NewServer to reject GuestSignerKey colliding with MasterKey even when custody disabled")
	}

	// Valid distinct identity (distinct MasterKey, BrokerSigningKey, GuestSignerKey + matching TrustSet) MUST succeed.
	srvValid, err := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      "https://id.example.test",
		MasterKey:           masterKey,
		TokenStore:          st,
		EnableClientCustody: true,
		BrokerSigningKey:    validBrokerKey,
		GuestSignerKey:      validGuestPriv,
		GuestSignerID:       validGuestID,
		GuestTrustSet:       map[string]ed25519.PublicKey{string(validGuestID): validGuestPub},
	})
	if err != nil {
		t.Fatalf("NewServer(valid distinct guest identity): %v", err)
	}
	defer func() { _ = srvValid.Close() }()
}

func TestCustodyHTTPStrictJSONBase64AndAuthGuards(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	masterKey := testFixedBytes(0x41, masterKeyLen)

	st, err := NewMemoryTokenStore(masterKey)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}
	st.nowFn = func() time.Time { return now }

	guestPriv, _, guestID := newTestGuestIdentity(0x42)
	brokerPriv := ed25519.NewKeyFromSeed(testFixedBytes(0x43, ed25519.SeedSize))

	alice := TenantKey{Issuer: "https://id.example.test", Subject: "alice-http"}
	validator := &staticDirectValidator{
		tokens: map[string]TokenClaims{
			"tok-aaa-1": {
				Issuer:   alice.Issuer,
				Subject:  alice.Subject,
				Scopes:   []string{scopeRead, scopeWrite},
				ClientID: "cli-1",
				JTI:      "jti-aaa-1",
			},
			"tok-aaa-2": {
				Issuer:   alice.Issuer,
				Subject:  alice.Subject,
				Scopes:   []string{scopeRead},
				ClientID: "cli-1",
				JTI:      "jti-aaa-2",
			},
		},
	}

	srv, err := NewServer(Config{
		BaseURL:             "https://workit.example.test",
		ResourceURL:         "https://workit.example.test",
		UpstreamIssuer:      alice.Issuer,
		MasterKey:           masterKey,
		TokenStore:          st,
		BearerValidator:     validator,
		BrokerSigningKey:    brokerPriv,
		EnableClientCustody: true,
		Environment:         "staging",
		GuestSignerKey:      guestPriv,
		GuestSignerID:       guestID,
		GoogleClientID:      "gid-aaa",
		GoogleClientSecret:  "gcred-aaa",
		M365ClientID:        "mid-aaa",
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// Mint a real live-family broker JWT to test broker rejection on write routes.
	brokerTok := mintLiveBrokerToken(t, srv, alice, "mcp-client-1", []string{scopeRead, scopeWrite})

	// 1. Broker token MUST receive 403 direct_token_required on start, claim, ack, DELETE.
	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/custody/v1/start"},
		{http.MethodPost, "/custody/v1/claim"},
		{http.MethodPost, "/custody/v1/ack"},
		{http.MethodDelete, "/custody/v1/grants/" + base64.RawURLEncoding.EncodeToString(testFixedBytes(0x11, 16))},
	} {
		req := httptest.NewRequestWithContext(context.Background(), ep.method, ep.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+brokerTok)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "direct_token_required") {
			t.Fatalf("broker on %s %s = %d %s, want 403 direct_token_required", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Direct token lacking workit:write MUST receive 403 insufficient_scope.
	reqRO := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/custody/v1/start", strings.NewReader(`{}`))
	reqRO.Header.Set("Authorization", "Bearer tok-aaa-2")
	recRO := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRO, reqRO)

	if recRO.Code != http.StatusForbidden || !strings.Contains(recRO.Body.String(), "insufficient_scope") {
		t.Fatalf("read-only direct start = %d %s, want 403 insufficient_scope", recRO.Code, recRO.Body.String())
	}

	// 3. Body > 128 KiB MUST be rejected with 413 Request Entity Too Large.
	oversized := bytes.Repeat([]byte("a"), grantseal.MaxHTTPJSONBodyBytes+32)
	reqBig := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/custody/v1/start", bytes.NewReader(oversized))
	reqBig.Header.Set("Authorization", "Bearer tok-aaa-1")
	recBig := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBig, reqBig)

	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", recBig.Code)
	}

	_, ownerPub, err := grantseal.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(ownerPub.Bytes())

	// 4. Duplicate keys, unknown fields, trailing data, padded base64url, and M365 write MUST all be rejected!
	badPayloads := []struct {
		name string
		body string
	}{
		{"duplicate_key", `{"mode":"client","mode":"client","provider":"google","owner_public_key":"` + pubB64 + `"}`},
		{"unknown_field", `{"mode":"client","provider":"google","owner_public_key":"` + pubB64 + `","extra":1}`},
		{"trailing_data", `{"mode":"client","provider":"google","owner_public_key":"` + pubB64 + `"} {}`},
		{"padded_b64url", `{"mode":"client","provider":"google","owner_public_key":"` + base64.URLEncoding.EncodeToString(ownerPub.Bytes()) + `"}`},
		{"m365_write", `{"mode":"client","provider":"m365","readonly":false,"owner_public_key":"` + pubB64 + `"}`},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/custody/v1/start", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer tok-aaa-1")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s = %d %s, want 400", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// 5. Proposal closed schema rejects write ops, generic URLs, wildcards, unknown constraints, max_calls > 1.
	binding := grantseal.GrantBinding{
		Environment:        "staging",
		ResourceURL:        "https://workit.example.test",
		Issuer:             alice.Issuer,
		Subject:            alice.Subject,
		Mode:               grantseal.ModeClient,
		GrantID:            testFixedBytes(0x51, grantseal.IDSize),
		Generation:         1,
		Provider:           string(ProviderGoogle),
		Account:            "alice@example.test",
		RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		ConfirmedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
		OwnerPublicKeyHash: ownerPub.Digest(),
		IssuedAt:           uint64(now.Unix()),
		ExpiresAt:          uint64(now.Add(24 * time.Hour).Unix()),
	}

	blob, dek, err := grantseal.SealGrant(ownerPub, binding, []byte("tok-aaa-1"))
	if err != nil {
		t.Fatalf("SealGrant: %v", err)
	}

	clear(dek)

	receipt, err := grantseal.SignReceipt(guestPriv, guestID, blob)
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	blobDigest := sha256.Sum256(blob)
	bindingDigest, _ := binding.BindingDigest()
	pendingUntil := now.Add(5 * time.Minute).Unix()
	ownerDigest := ownerPub.Digest()

	head, err := st.CreatePendingGrant(context.Background(), alice, binding.Account, GrantHead{
		GrantID:       binding.GrantID,
		Provider:      ProviderGoogle,
		Mode:          CustodyClient,
		RecipientHash: ownerDigest[:],
		Generation:    1,
		BlobHash:      blobDigest[:],
		BindingHash:   bindingDigest[:],
		ExpiresAt:     int64(binding.ExpiresAt),
		State:         GrantStatePending,
		PendingUntil:  &pendingUntil,
		Revision:      1,
	})
	if err != nil {
		t.Fatalf("CreatePendingGrant: %v", err)
	}

	if _, err := st.CommitGrant(context.Background(), grantExpectedFromHead(alice, head), blobDigest[:], bindingDigest[:]); err != nil {
		t.Fatalf("CommitGrant: %v", err)
	}

	reqHash := sha256.Sum256([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	badProposals := []struct {
		name     string
		proposal custodyProposalHTTP
	}{
		{
			name: "write_op_rejected",
			proposal: custodyProposalHTTP{
				Action:      custodyActionMCPRead,
				ClientID:    "cli-1",
				AllowedOps:  []string{"gmail_send"},
				MaxCalls:    1,
				Deadline:    uint64(now.Add(30 * time.Second).Unix()),
				RequestHash: encodeCanonicalBase64URL(reqHash[:]),
			},
		},
		{
			name: "generic_url_rejected",
			proposal: custodyProposalHTTP{
				Action:      custodyActionMCPRead,
				ClientID:    "cli-1",
				AllowedOps:  []string{"https://gmail.googleapis.com/gmail/v1/users/me/messages"},
				MaxCalls:    1,
				Deadline:    uint64(now.Add(30 * time.Second).Unix()),
				RequestHash: encodeCanonicalBase64URL(reqHash[:]),
			},
		},
		{
			name: "unknown_constraint_rejected",
			proposal: custodyProposalHTTP{
				Action:              custodyActionMCPRead,
				ClientID:            "cli-1",
				AllowedOps:          []string{"gmail.users.messages.list"},
				ResourceConstraints: map[string]string{"url": "https://evil.example"},
				MaxCalls:            1,
				Deadline:            uint64(now.Add(30 * time.Second).Unix()),
				RequestHash:         encodeCanonicalBase64URL(reqHash[:]),
			},
		},
		{
			name: "max_calls_gt_1_rejected",
			proposal: custodyProposalHTTP{
				Action:      custodyActionMCPRead,
				ClientID:    "cli-1",
				AllowedOps:  []string{"gmail.users.messages.list"},
				MaxCalls:    5,
				Deadline:    uint64(now.Add(30 * time.Second).Unix()),
				RequestHash: encodeCanonicalBase64URL(reqHash[:]),
			},
		},
	}

	for _, tc := range badProposals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			payload, _ := json.Marshal(custodyOfferHTTPRequest{
				Blob:           encodeCanonicalBase64URL(blob),
				SignerID:       encodeCanonicalBase64URL(receipt.SignerID),
				Receipt:        encodeCanonicalBase64URL(receipt.Signature),
				OwnerPublicKey: pubB64,
				Proposal:       tc.proposal,
			})
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/custody/v1/offer", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer tok-aaa-1")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), errCodeProposalRejected) {
				t.Fatalf("%s = %d %s, want 403 proposal_rejected", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func mintLiveBrokerToken(t *testing.T, srv *Server, tenant TenantKey, clientID string, scopes []string) string {
	t.Helper()

	ctx := context.Background()
	now := srv.nowFn().UTC()
	sidBytes := testFixedBytes(0x77, brokerSessionIDBytes)
	sid := base64.RawURLEncoding.EncodeToString(sidBytes)
	normTenant := tenant.normalized()

	if err := srv.oauthAS.stateStore.createOAuthRefreshToken(ctx, sid, "rt-broker-aaa-1", refreshTokenRecord{
		FamilyID:       sid,
		ClientID:       clientID,
		Subject:        normTenant.Subject,
		UpstreamIssuer: normTenant.Issuer,
		Scopes:         scopes,
		ExpiresAt:      now.Add(24 * time.Hour),
	}, now); err != nil {
		t.Fatalf("createOAuthRefreshToken: %v", err)
	}

	tok, err := srv.oauthAS.signAccessToken(clientID, normTenant.Subject, normTenant.Issuer, sid, scopes)
	if err != nil {
		t.Fatalf("signAccessToken: %v", err)
	}

	return tok
}
