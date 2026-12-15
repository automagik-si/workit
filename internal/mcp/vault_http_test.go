package mcp

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

func testWrapVaultVMK(
	t *testing.T,
	vBytes []byte,
	kind VaultSlotKind,
	slotID []byte,
	prfInput []byte,
	salt []byte,
	ikm32 []byte,
	vmk32 []byte,
) []byte {
	t.Helper()

	var inputField []byte
	if kind == VaultSlotPasskey {
		inputField = prfInput
	}

	xBytes, err := grantseal.EncodeFields([]byte("workit/vmk-wrap/v1"), vBytes, []byte(kind), slotID, inputField, salt)
	if err != nil {
		t.Fatalf("encode X: %v", err)
	}

	kek, err := hkdf.Key(sha512.New384, ikm32, salt, string(xBytes), 32)
	if err != nil {
		t.Fatalf("hkdf KEK: %v", err)
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatalf("aes KEK: %v", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm KEK: %v", err)
	}

	nonce := bytes.Repeat([]byte{0x31}, 12)
	ct := gcm.Seal(nil, nonce, vmk32, xBytes)

	return append(nonce, ct...)
}

func testUnwrapVaultVMK(
	vBytes []byte,
	kind VaultSlotKind,
	slotID []byte,
	prfInput []byte,
	salt []byte,
	wrapped60 []byte,
	ikm32 []byte,
) ([]byte, error) {
	var inputField []byte
	if kind == VaultSlotPasskey {
		inputField = prfInput
	}

	xBytes, err := grantseal.EncodeFields([]byte("workit/vmk-wrap/v1"), vBytes, []byte(kind), slotID, inputField, salt)
	if err != nil {
		return nil, fmt.Errorf("encode X: %w", err)
	}

	kek, err := hkdf.Key(sha512.New384, ikm32, salt, string(xBytes), 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf KEK: %w", err)
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("aes KEK: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm KEK: %w", err)
	}

	pt, err := gcm.Open(nil, wrapped60[:12], wrapped60[12:], xBytes)
	if err != nil {
		return nil, fmt.Errorf("open VMK: %w", err)
	}

	return pt, nil
}

func testWrapVaultSeed(t *testing.T, vBytes, seedSalt, vmk32, seed32 []byte) []byte {
	t.Helper()

	yBytes, err := grantseal.EncodeFields([]byte("workit/vault-seed/v1"), vBytes, seedSalt)
	if err != nil {
		t.Fatalf("encode Y: %v", err)
	}

	skk, err := hkdf.Key(sha512.New384, vmk32, seedSalt, string(yBytes), 32)
	if err != nil {
		t.Fatalf("hkdf SKK: %v", err)
	}

	block, err := aes.NewCipher(skk)
	if err != nil {
		t.Fatalf("aes SKK: %v", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm SKK: %v", err)
	}

	nonce := bytes.Repeat([]byte{0x32}, 12)
	ct := gcm.Seal(nil, nonce, seed32, yBytes)

	return append(nonce, ct...)
}

func testUnwrapVaultSeed(vBytes, seedSalt, wrapped60, vmk32 []byte) ([]byte, error) {
	yBytes, err := grantseal.EncodeFields([]byte("workit/vault-seed/v1"), vBytes, seedSalt)
	if err != nil {
		return nil, fmt.Errorf("encode Y: %w", err)
	}

	skk, err := hkdf.Key(sha512.New384, vmk32, seedSalt, string(yBytes), 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf SKK: %w", err)
	}

	block, err := aes.NewCipher(skk)
	if err != nil {
		return nil, fmt.Errorf("aes SKK: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm SKK: %w", err)
	}

	pt, err := gcm.Open(nil, wrapped60[:12], wrapped60[12:], yBytes)
	if err != nil {
		return nil, fmt.Errorf("open seed: %w", err)
	}

	return pt, nil
}

func testBuildVaultContextV(t *testing.T, env, resourceURL, issuer, subject, rpID string, vaultID []byte, epoch uint64, pub []byte) []byte {
	t.Helper()

	pubDigest := sha256.Sum256(pub)

	var epochBuf [8]byte
	for i := range 8 {
		epochBuf[7-i] = byte(epoch >> (8 * i))
	}

	v, err := grantseal.EncodeFields(
		[]byte(env),
		[]byte(resourceURL),
		[]byte(issuer),
		[]byte(subject),
		[]byte(rpID),
		vaultID,
		epochBuf[:],
		pubDigest[:],
	)
	if err != nil {
		t.Fatalf("encode V: %v", err)
	}

	return v
}

func issueTestVaultPermit(
	ctx context.Context,
	t *testing.T,
	srv *Server,
	resourceURL string,
	sessCookie *http.Cookie,
	csrfToken string,
	action string,
	epoch int64,
	revision int64,
	proposalDigest []byte,
	credID string,
	signer any,
	alg int64,
	flags byte,
	signCount uint32,
) string {
	t.Helper()

	chReq := vaultChallengeHTTPRequest{
		Action:       action,
		Epoch:        epoch,
		Revision:     revision,
		CredentialID: credID,
	}
	if len(proposalDigest) > 0 {
		chReq.ProposalDigest = encodeCanonicalBase64URL(proposalDigest)
	}

	chBody, _ := json.Marshal(chReq)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/challenge", bytes.NewReader(chBody))
	req.Header.Set("Origin", resourceURL)
	req.Header.Set(vaultCSRFHeader, csrfToken)
	req.AddCookie(sessCookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("challenge(%s) = %d, body = %s", action, rec.Code, rec.Body.String())
	}

	var ch vaultChallengeHTTPResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}

	chBytes, err := decodeCanonicalBase64URL(ch.Challenge, vaultChallengeBytes)
	if err != nil {
		t.Fatal(err)
	}

	cd := buildTestClientDataJSON("webauthn.get", chBytes, resourceURL, nil)
	ad := buildTestAuthData(defaultVaultRPID, flags, signCount, nil)
	sig := signTestAssertion(t, signer, alg, ad, cd)

	verBody, _ := json.Marshal(vaultVerifyHTTPRequest{
		ChallengeID:       ch.ChallengeID,
		RawID:             credID,
		ClientDataJSON:    encodeCanonicalBase64URL(cd),
		AuthenticatorData: encodeCanonicalBase64URL(ad),
		Signature:         encodeCanonicalBase64URL(sig),
	})

	vReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/verify", bytes.NewReader(verBody))
	vReq.Header.Set("Origin", resourceURL)
	vReq.Header.Set(vaultCSRFHeader, csrfToken)
	vReq.AddCookie(sessCookie)
	vRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(vRec, vReq)

	if vRec.Code != http.StatusOK {
		t.Fatalf("verify(%s) = %d, body = %s", action, vRec.Code, vRec.Body.String())
	}

	var out vaultVerifyHTTPResponse
	if err := json.Unmarshal(vRec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}

	return out.PermitID
}

func TestVaultHTTPDisabledGateAndSecurityGuards(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	resourceURL := "https://workit.automagik.si"
	masterKey := bytes.Repeat([]byte{0x29}, masterKeyLen)
	now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	planeA := newMockPlaneAIDServer(t, resourceURL, nowFn)

	// 1. Default EnableBrowserVault == false: ALL Phase 2B-6 routes return 404.
	t.Run("disabled_returns_404", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "disabled-vault-http.db")

		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = store.Close() })

		srv, err := NewServer(Config{
			BaseURL:              resourceURL,
			ResourceURL:          resourceURL,
			UpstreamIssuer:       planeA.issuer,
			UpstreamAuthURL:      planeA.issuer + "/oauth2/authorize",
			UpstreamTokenURL:     planeA.issuer + "/oauth2/token",
			UpstreamJWKSURL:      planeA.issuer + "/jwks",
			UpstreamClientID:     planeA.clientID,
			UpstreamClientSecret: planeA.clientAuth,
			MasterKey:            masterKey,
			TokenStore:           store,
			EnableBrowserVault:   false,
			Now:                  nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()

		sampleID := encodeCanonicalBase64URL(bytes.Repeat([]byte{0x11}, grantIDLen))
		for _, ep := range []struct{ method, path string }{
			{http.MethodGet, "/vault/v1/manifest"},
			{http.MethodPost, "/vault/v1/create"},
			{http.MethodPost, "/vault/v1/slots/add"},
			{http.MethodDelete, "/vault/v1/slots/" + sampleID},
			{http.MethodPost, "/vault/v1/reset"},
			{http.MethodPost, "/vault/v1/grants/start"},
			{http.MethodPost, "/vault/v1/grants/ack"},
			{http.MethodPost, "/vault/v1/grants/" + sampleID + "/offer"},
			{http.MethodDelete, "/vault/v1/grants/" + sampleID},
			{http.MethodPost, "/vault/v1/execute"},
		} {
			req := httptest.NewRequestWithContext(ctx, ep.method, ep.path, nil)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Fatalf("disabled %s %s = %d, want 404", ep.method, ep.path, rec.Code)
			}
		}
	})

	// 2. Enabled server guards: origin, CSRF, scope, strict JSON, permit binding, slot & reset guards.
	t.Run("enabled_guards_and_validation", func(t *testing.T) {
		t.Parallel()

		dbPath := filepath.Join(t.TempDir(), "enabled-vault-http.db")

		store, err := NewSQLiteTokenStore(ctx, dbPath, masterKey)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = store.Close() })

		guestPub, guestPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signerID := []byte("guest-vault-http-01")

		var clockMu sync.Mutex
		curTime := now
		clockFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()

			return curTime
		}

		srv, err := NewServer(Config{
			BaseURL:                   resourceURL,
			ResourceURL:               resourceURL,
			Environment:               "staging",
			UpstreamIssuer:            planeA.issuer,
			UpstreamAuthURL:           planeA.issuer + "/oauth2/authorize",
			UpstreamTokenURL:          planeA.issuer + "/oauth2/token",
			UpstreamJWKSURL:           planeA.issuer + "/jwks",
			UpstreamClientID:          planeA.clientID,
			UpstreamClientSecret:      planeA.clientAuth,
			UpstreamPasskeyLookupURL:  planeA.httpServer.URL + "/api/id/passkeys/v1/lookup",
			UpstreamPasskeyCounterURL: planeA.httpServer.URL + "/api/id/passkeys/v1/counter",
			MasterKey:                 masterKey,
			TokenStore:                store,
			EnableBrowserVault:        true,
			VaultRPID:                 defaultVaultRPID,
			GuestSignerKey:            guestPriv,
			GuestSignerID:             signerID,
			GuestTrustSet:             map[string]ed25519.PublicKey{string(signerID): guestPub},
			HTTPClient:                planeA.httpServer.Client(),
			Now:                       clockFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()

		sub := "user-vault-http-guards"

		p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		credRaw := bytes.Repeat([]byte{0x41}, 16)
		credID := planeA.registerPasskeyWithDeviceType(sub, credRaw, encodeTestCOSEEC2(t, &p256Key.PublicKey, vaultCOSEAlgES256, vaultCOSECrvP256, 32), 1, true, "singleDevice", false)

		sessCookie, csrfToken := loginTestVaultBrowserSession(ctx, t, srv, planeA, sub, "/vault")

		// Manifest succeeds and returns security headers + zero CORS + active credentials.
		mReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/manifest", nil)
		mReq.AddCookie(sessCookie)
		mRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(mRec, mReq)

		if mRec.Code != http.StatusOK {
			t.Fatalf("GET /vault/v1/manifest = %d, body = %s", mRec.Code, mRec.Body.String())
		}

		if mRec.Header().Get("Cache-Control") != "no-store" || mRec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("unexpected manifest headers: %+v", mRec.Header())
		}

		var manifest vaultManifestHTTPResponse
		if unmErr := json.Unmarshal(mRec.Body.Bytes(), &manifest); unmErr != nil {
			t.Fatal(unmErr)
		}

		if manifest.HasVault || len(manifest.Credentials) != 1 || manifest.Credentials[0].CredentialID != credID {
			t.Fatalf("unexpected initial manifest: %+v", manifest)
		}

		// Duplicate JSON key rejected with 400.
		dupReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", strings.NewReader(`{"permit_id":"a","permit_id":"b"}`))
		dupReq.Header.Set("Origin", resourceURL)
		dupReq.Header.Set(vaultCSRFHeader, csrfToken)
		dupReq.AddCookie(sessCookie)
		dupRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(dupRec, dupReq)

		if dupRec.Code != http.StatusBadRequest {
			t.Fatalf("duplicate key /create = %d, want 400", dupRec.Code)
		}

		// Oversized JSON (> 128 KiB) rejected with 413.
		bigBody := `{"permit_id":"` + strings.Repeat("a", grantseal.MaxHTTPJSONBodyBytes+64) + `"}`
		bigReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", strings.NewReader(bigBody))
		bigReq.Header.Set("Origin", resourceURL)
		bigReq.Header.Set(vaultCSRFHeader, csrfToken)
		bigReq.AddCookie(sessCookie)
		bigRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(bigRec, bigReq)

		if bigRec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized /create = %d, want 413", bigRec.Code)
		}

		// Create vault with valid X-Wing key + permit, then verify duplicate create returns 409 and deleting last slot returns 409.
		_, xPub, err := grantseal.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		vaultID := bytes.Repeat([]byte{0x55}, vaultIDLen)
		recSlotID := bytes.Repeat([]byte{0x66}, vaultIDLen)

		permitCreate := issueTestVaultPermit(
			ctx, t, srv, resourceURL, sessCookie, csrfToken,
			vaultActionCreate, 0, 0, nil, credID, p256Key, vaultCOSEAlgES256,
			byte(vaultWebAuthnFlagUP|vaultWebAuthnFlagUV), 2,
		)

		createPayload := vaultCreateHTTPRequest{
			PermitID:    permitCreate,
			VaultID:     encodeCanonicalBase64URL(vaultID),
			RecipientPK: encodeCanonicalBase64URL(xPub.Bytes()),
			SeedSalt:    encodeCanonicalBase64URL(bytes.Repeat([]byte{0x12}, vaultSaltLen)),
			WrappedSeed: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x13}, vaultWrappedKeyLen)),
			PasskeySlot: vaultCreateSlotInput{
				SlotID:     credID,
				PRFInput:   encodeCanonicalBase64URL(bytes.Repeat([]byte{0x14}, vaultPRFInputLen)),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x15}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x16}, vaultWrappedKeyLen)),
			},
			RecoverySlot: vaultCreateSlotInput{
				SlotID:     encodeCanonicalBase64URL(recSlotID),
				Salt:       encodeCanonicalBase64URL(bytes.Repeat([]byte{0x17}, vaultSaltLen)),
				WrappedVMK: encodeCanonicalBase64URL(bytes.Repeat([]byte{0x18}, vaultWrappedKeyLen)),
			},
		}
		cBytes, _ := json.Marshal(createPayload)
		cReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", bytes.NewReader(cBytes))
		cReq.Header.Set("Origin", resourceURL)
		cReq.Header.Set(vaultCSRFHeader, csrfToken)
		cReq.AddCookie(sessCookie)
		cRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cRec, cReq)

		if cRec.Code != http.StatusCreated {
			t.Fatalf("POST /vault/v1/create = %d, body = %s", cRec.Code, cRec.Body.String())
		}

		// Finding 10: GET /vault/v1/manifest MUST return public bootstrap metadata ONLY
		// (NO wrapped_seed, NO seed_salt, NO recipient_pk, NO salt, NO wrapped_vmk, NO blob)!
		mAfterReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/vault/v1/manifest", nil)
		mAfterReq.AddCookie(sessCookie)
		mAfterRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(mAfterRec, mAfterReq)

		if mAfterRec.Code != http.StatusOK {
			t.Fatalf("GET /vault/v1/manifest after create = %d, body = %s", mAfterRec.Code, mAfterRec.Body.String())
		}

		rawManifest := mAfterRec.Body.String()
		for _, forbiddenField := range []string{`"wrapped_seed"`, `"seed_salt"`, `"recipient_pk"`, `"wrapped_vmk"`, `"salt"`, `"blob":`} {
			if strings.Contains(rawManifest, forbiddenField) {
				t.Fatalf("GET /vault/v1/manifest leaked %s before verified unlock: %s", forbiddenField, rawManifest)
			}
		}

		// Finding 10: POST /vault/v1/unlock MUST reject missing Origin (403), missing CSRF (403), and unverified permit (403).
		unlockBodyBad, _ := json.Marshal(vaultUnlockHTTPRequest{
			PermitID:         encodeCanonicalBase64URL(bytes.Repeat([]byte{0x44}, 32)),
			Action:           vaultActionUnlock,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		for _, tc := range []struct {
			name   string
			origin string
			csrf   string
		}{
			{name: "missing_origin", origin: "", csrf: csrfToken},
			{name: "missing_csrf", origin: resourceURL, csrf: ""},
			{name: "unverified_permit", origin: resourceURL, csrf: csrfToken},
		} {
			uReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(unlockBodyBad))
			if tc.origin != "" {
				uReq.Header.Set("Origin", tc.origin)
			}

			if tc.csrf != "" {
				uReq.Header.Set(vaultCSRFHeader, tc.csrf)
			}

			uReq.AddCookie(sessCookie)
			uRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(uRec, uReq)

			if uRec.Code != http.StatusForbidden {
				t.Fatalf("POST /vault/v1/unlock (%s) = %d, want 403", tc.name, uRec.Code)
			}
		}

		// Valid verified vault_unlock permit retrieves wrapped_seed + recipient_pk + matching passkey slot ONLY.
		permitUnlock := issueTestVaultPermit(
			ctx, t, srv, resourceURL, sessCookie, csrfToken,
			vaultActionUnlock, 1, 1, nil, credID, p256Key, vaultCOSEAlgES256,
			byte(vaultWebAuthnFlagUP|vaultWebAuthnFlagUV), 3,
		)
		unlockBodyOK, _ := json.Marshal(vaultUnlockHTTPRequest{
			PermitID:         permitUnlock,
			Action:           vaultActionUnlock,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		uOKReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(unlockBodyOK))
		uOKReq.Header.Set("Origin", resourceURL)
		uOKReq.Header.Set(vaultCSRFHeader, csrfToken)
		uOKReq.AddCookie(sessCookie)
		uOKRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(uOKRec, uOKReq)

		if uOKRec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/unlock valid = %d, body = %s", uOKRec.Code, uOKRec.Body.String())
		}

		var unlocked vaultUnlockHTTPResponse
		if unmErr := json.Unmarshal(uOKRec.Body.Bytes(), &unlocked); unmErr != nil {
			t.Fatal(unmErr)
		}

		if unlocked.WrappedSeed != createPayload.WrappedSeed || unlocked.RecipientPK != createPayload.RecipientPK || len(unlocked.Slots) != 1 || unlocked.Slots[0].Kind != string(VaultSlotPasskey) || unlocked.Slots[0].WrappedVMK != createPayload.PasskeySlot.WrappedVMK {
			t.Fatalf("unexpected /vault/v1/unlock response: %+v", unlocked)
		}

		// Valid verified vault_recover permit retrieves recovery slot ONLY.
		permitRecover := issueTestVaultPermit(
			ctx, t, srv, resourceURL, sessCookie, csrfToken,
			vaultActionRecover, 1, 1, nil, credID, p256Key, vaultCOSEAlgES256,
			byte(vaultWebAuthnFlagUP|vaultWebAuthnFlagUV), 4,
		)
		unlockRecBody, _ := json.Marshal(vaultUnlockHTTPRequest{
			PermitID:         permitRecover,
			Action:           vaultActionRecover,
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
		})
		uRecReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(unlockRecBody))
		uRecReq.Header.Set("Origin", resourceURL)
		uRecReq.Header.Set(vaultCSRFHeader, csrfToken)
		uRecReq.AddCookie(sessCookie)
		uRecRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(uRecRec, uRecReq)

		if uRecRec.Code != http.StatusOK {
			t.Fatalf("POST /vault/v1/unlock recover = %d, body = %s", uRecRec.Code, uRecRec.Body.String())
		}

		var unlockedRec vaultUnlockHTTPResponse
		if unmErr := json.Unmarshal(uRecRec.Body.Bytes(), &unlockedRec); unmErr != nil {
			t.Fatal(unmErr)
		}

		if len(unlockedRec.Slots) != 1 || unlockedRec.Slots[0].Kind != string(VaultSlotRecovery) || unlockedRec.Slots[0].WrappedVMK != createPayload.RecoverySlot.WrappedVMK {
			t.Fatalf("unexpected /vault/v1/unlock recover response: %+v", unlockedRec)
		}

		// Replaying create permit MUST fail with 403.
		cReq2 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", bytes.NewReader(cBytes))
		cReq2.Header.Set("Origin", resourceURL)
		cReq2.Header.Set(vaultCSRFHeader, csrfToken)
		cReq2.AddCookie(sessCookie)
		cRec2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cRec2, cReq2)

		if cRec2.Code != http.StatusForbidden {
			t.Fatalf("replayed permit /create = %d, want 403", cRec2.Code)
		}

		// Removing recovery slot succeeds (rev 1 -> 2), then attempting to remove the LAST remaining passkey slot fails 409!
		permitRm1 := issueTestVaultPermit(
			ctx, t, srv, resourceURL, sessCookie, csrfToken,
			vaultActionRemoveSlot, 1, 1, nil, credID, p256Key, vaultCOSEAlgES256,
			byte(vaultWebAuthnFlagUP|vaultWebAuthnFlagUV), 5,
		)
		rmBody1, _ := json.Marshal(vaultSlotDeleteHTTPRequest{
			PermitID:         permitRm1,
			VaultID:          encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:    1,
			ExpectedRevision: 1,
			Kind:             string(VaultSlotRecovery),
		})
		rmReq1 := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/slots/"+encodeCanonicalBase64URL(recSlotID), bytes.NewReader(rmBody1))
		rmReq1.Header.Set("Origin", resourceURL)
		rmReq1.Header.Set(vaultCSRFHeader, csrfToken)
		rmReq1.AddCookie(sessCookie)
		rmRec1 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rmRec1, rmReq1)

		if rmRec1.Code != http.StatusOK {
			t.Fatalf("DELETE recovery slot = %d, body = %s", rmRec1.Code, rmRec1.Body.String())
		}

		permitRmLast := issueTestVaultPermit(
			ctx, t, srv, resourceURL, sessCookie, csrfToken,
			vaultActionRemoveSlot, 1, 2, nil, credID, p256Key, vaultCOSEAlgES256,
			byte(vaultWebAuthnFlagUP|vaultWebAuthnFlagUV), 6,
		)
		rmBodyLast, _ := json.Marshal(vaultSlotDeleteHTTPRequest{
			PermitID:         permitRmLast,
			VaultID:          encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:    1,
			ExpectedRevision: 2,
			Kind:             string(VaultSlotPasskey),
		})
		rmReqLast := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/vault/v1/slots/"+credID, bytes.NewReader(rmBodyLast))
		rmReqLast.Header.Set("Origin", resourceURL)
		rmReqLast.Header.Set(vaultCSRFHeader, csrfToken)
		rmReqLast.AddCookie(sessCookie)
		rmRecLast := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rmRecLast, rmReqLast)

		if rmRecLast.Code != http.StatusConflict {
			t.Fatalf("DELETE last remaining slot = %d, want 409", rmRecLast.Code)
		}

		// Destructive reset without confirm_destructive=true MUST be rejected (400).
		resetNoConfirmBody, _ := json.Marshal(vaultResetHTTPRequest{
			PermitID:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x99}, 32)),
			Action:             vaultActionReset,
			ConfirmDestructive: false,
			VaultID:            encodeCanonicalBase64URL(vaultID),
			ExpectedEpoch:      1,
			ExpectedRevision:   2,
			RecipientPK:        encodeCanonicalBase64URL(xPub.Bytes()),
			SeedSalt:           encodeCanonicalBase64URL(bytes.Repeat([]byte{0x12}, vaultSaltLen)),
			WrappedSeed:        encodeCanonicalBase64URL(bytes.Repeat([]byte{0x13}, vaultWrappedKeyLen)),
			PasskeySlot:        createPayload.PasskeySlot,
			RecoverySlot:       createPayload.RecoverySlot,
		})
		rnReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/reset", bytes.NewReader(resetNoConfirmBody))
		rnReq.Header.Set("Origin", resourceURL)
		rnReq.Header.Set(vaultCSRFHeader, csrfToken)
		rnReq.AddCookie(sessCookie)
		rnRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rnRec, rnReq)

		if rnRec.Code != http.StatusBadRequest {
			t.Fatalf("destructive reset without confirm_destructive = %d, want 400", rnRec.Code)
		}
	})
}
