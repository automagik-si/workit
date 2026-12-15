package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/grantseal"
)

type leaseTestHarness struct {
	t           *testing.T
	resourceURL string
	masterKey   []byte
	guestPriv   ed25519.PrivateKey
	guestPub    ed25519.PublicKey
	guestID     []byte
	planeA      *mockPlaneAIDServer
	mockGoogle  *httptest.Server
	mockM365    *httptest.Server
	store       ProviderTokenStore
	sqliteStore *SQLiteTokenStore
	memStore    *MemoryTokenStore
	leaseStore  LeaseStore
	srv         *Server
	dbPath      string

	clockMu sync.Mutex
	now     time.Time

	googleMu            sync.Mutex
	googleAccessExpSec  int64
	googleRotateRefresh bool
	googleReturn401     bool
	googleRefreshCount  atomic.Int64
	googleReadCount     atomic.Int64
	googleReadDelay     time.Duration
	googleAccessToken   string
	googleRefreshToken  string

	m365Mu          sync.Mutex
	m365AccessExp   int64
	m365Return401   bool
	m365ReadCount   atomic.Int64
	m365AccessToken string

	sub      string
	tenant   TenantKey
	credID   string
	edPriv   ed25519.PrivateKey
	vaultID  []byte
	xPriv    grantseal.PrivateKey
	xPub     grantseal.PublicKey
	cookie   *http.Cookie
	csrf     string
	grantID  string
	grantGen int64
}

func newLeaseTestHarness(ctx context.Context, t *testing.T, backend string, enableLeases bool) *leaseTestHarness {
	t.Helper()

	h := &leaseTestHarness{
		t:                  t,
		resourceURL:        "https://workit.automagik.si",
		masterKey:          bytes.Repeat([]byte{0x61}, masterKeyLen),
		guestPriv:          ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x62}, ed25519.SeedSize)),
		guestID:            []byte("guest-lease-v1"),
		now:                time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC),
		googleAccessExpSec: 3600,
		googleAccessToken:  "goog-at-initial",
		googleRefreshToken: "goog-rt-initial",
		m365AccessExp:      3600,
		m365AccessToken:    "m365-at-initial",
		sub:                "lease-owner-1",
	}
	h.guestPub = h.guestPriv.Public().(ed25519.PublicKey)

	nowFn := h.currentTime
	h.planeA = newMockPlaneAIDServer(t, h.resourceURL, nowFn)
	h.tenant = TenantKey{Issuer: h.planeA.issuer, Subject: h.sub}

	h.mockGoogle = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/google/token":
			_ = r.ParseForm()

			h.googleMu.Lock()
			expSec := h.googleAccessExpSec
			rotate := h.googleRotateRefresh
			at := h.googleAccessToken
			rt := h.googleRefreshToken
			h.googleMu.Unlock()

			if r.FormValue("grant_type") == "authorization_code" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  at,
					"refresh_token": rt,
					"expires_in":    expSec,
					"scope":         "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly https://www.googleapis.com/auth/drive.readonly",
					"token_type":    "Bearer",
				})

				return
			}

			n := h.googleRefreshCount.Add(1)

			resp := map[string]any{
				"access_token": at,
				"expires_in":   expSec,
				"scope":        "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly https://www.googleapis.com/auth/drive.readonly",
				"token_type":   "Bearer",
			}
			if rotate {
				resp["refresh_token"] = rt + "-rot-" + string(rune('a'+n%20))
			}

			_ = json.NewEncoder(w).Encode(resp)
		case r.URL.Path == "/google/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "lease-alice@example.test"})
		case strings.Contains(r.URL.Path, "/gmail/v1/users/me/messages") ||
			strings.Contains(r.URL.Path, "/calendar/v3/") ||
			strings.Contains(r.URL.Path, "/drive/v3/"):
			h.googleMu.Lock()
			ret401 := h.googleReturn401
			delay := h.googleReadDelay
			h.googleMu.Unlock()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}

			if ret401 {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 401, "message": "invalid_token"}})

				return
			}

			h.googleReadCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{{"id": "msg-lease-1", "threadId": "thr-1"}},
				"items":    []map[string]any{{"id": "evt-lease-1", "summary": "Standup"}},
				"files":    []map[string]any{{"id": "file-lease-1", "name": "notes.txt"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.mockGoogle.Close)

	h.mockM365 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()

			h.m365Mu.Lock()
			expSec := h.m365AccessExp
			at := h.m365AccessToken
			h.m365Mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  at,
				"refresh_token": "m365-rt-initial",
				"expires_in":    expSec,
				"scope":         "Mail.Read Calendars.Read User.Read offline_access",
				"token_type":    "Bearer",
			})
		case r.URL.Path == "/v1.0/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"mail": "lease-m365@example.test"})
		case strings.Contains(r.URL.Path, "/v1.0/me/messages"):
			h.m365Mu.Lock()
			ret401 := h.m365Return401
			h.m365Mu.Unlock()

			if ret401 {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "InvalidAuthenticationToken"}})

				return
			}

			h.m365ReadCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"id": "m365-msg-1", "subject": "Hello"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.mockM365.Close)

	switch backend {
	case "sqlite":
		h.dbPath = filepath.Join(t.TempDir(), "leases.db")

		st, err := NewSQLiteTokenStore(ctx, h.dbPath, h.masterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}

		st.nowFn = nowFn
		h.sqliteStore = st
		h.store = st
		h.leaseStore = st

		t.Cleanup(func() { _ = st.Close() })
	case "memory":
		st, err := NewMemoryTokenStore(h.masterKey)
		if err != nil {
			t.Fatalf("NewMemoryTokenStore: %v", err)
		}

		st.nowFn = nowFn
		h.memStore = st
		h.store = st
		h.leaseStore = st
	default:
		t.Fatalf("unknown backend %q", backend)
	}

	srv := h.buildServer(enableLeases)
	h.srv = srv

	t.Cleanup(func() { _ = srv.Close() })

	return h
}

func (h *leaseTestHarness) currentTime() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()

	return h.now
}

func (h *leaseTestHarness) advanceTime(d time.Duration) {
	h.clockMu.Lock()
	h.now = h.now.Add(d)
	h.clockMu.Unlock()
}

func (h *leaseTestHarness) buildServer(enableLeases bool) *Server {
	h.t.Helper()

	upstreamClientID := h.planeA.clientID
	upstreamClientKey := h.planeA.clientAuth

	if h.memStore != nil {
		upstreamClientID = ""
		upstreamClientKey = ""
	}

	srv, err := NewServer(Config{
		BaseURL:                   h.resourceURL,
		ResourceURL:               h.resourceURL,
		UpstreamIssuer:            h.planeA.issuer,
		UpstreamAuthURL:           h.planeA.issuer + "/oauth2/authorize",
		UpstreamTokenURL:          h.planeA.issuer + "/oauth2/token",
		UpstreamJWKSURL:           h.planeA.issuer + "/jwks",
		UpstreamClientID:          upstreamClientID,
		UpstreamClientSecret:      upstreamClientKey,
		UpstreamPasskeyLookupURL:  h.planeA.httpServer.URL + vaultLookupPath,
		UpstreamPasskeyCounterURL: h.planeA.httpServer.URL + vaultCounterPath,
		GoogleClientID:            "goog-client-id",
		GoogleClientSecret:        "test",
		GoogleAuthURL:             h.mockGoogle.URL + "/google/auth",
		GoogleTokenURL:            h.mockGoogle.URL + "/google/token",
		GoogleUserinfoURL:         h.mockGoogle.URL + "/google/userinfo",
		GoogleAPIEndpoint:         h.mockGoogle.URL,
		M365ClientID:              "m365-client-id",
		M365TenantID:              "common",
		M365AuthBaseURL:           h.mockM365.URL,
		M365GraphMeURL:            h.mockM365.URL + "/v1.0/me",
		M365GraphBaseURL:          h.mockM365.URL + "/v1.0",
		MasterKey:                 h.masterKey,
		TokenStore:                h.store,
		EnableBrowserVault:        true,
		EnableDelegatedLeases:     enableLeases,
		Environment:               "test",
		GuestSignerKey:            h.guestPriv,
		GuestSignerID:             h.guestID,
		GuestTrustSet:             map[string]ed25519.PublicKey{string(h.guestID): h.guestPub},
		HTTPClient:                h.planeA.httpServer.Client(),
		Now:                       h.currentTime,
		ArtifactDir:               h.t.TempDir(),
	})
	if err != nil {
		h.t.Fatalf("NewServer: %v", err)
	}

	if h.memStore != nil && srv.vaultAuth != nil {
		srv.vaultAuth.upstreamClientID = h.planeA.clientID
		srv.vaultAuth.upstreamClientKey = h.planeA.clientAuth
	}

	return srv
}

func (h *leaseTestHarness) enrollVaultAndGoogleGrant(ctx context.Context) {
	h.t.Helper()

	edPub, edPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		h.t.Fatal(err)
	}

	h.edPriv = edPriv
	rawCredID := bytes.Repeat([]byte{0x4a}, 16)
	h.credID = h.planeA.registerPasskeyWithDeviceType(h.sub, rawCredID, encodeTestCOSEEd25519(edPub), 0, true, "multiDevice", true)

	h.cookie, h.csrf = loginTestVaultBrowserSession(ctx, h.t, h.srv, h.planeA, h.sub, "/unlock")

	seedBytes := bytes.Repeat([]byte{0x29}, grantseal.SeedSize)

	xPriv, xPub, err := grantseal.DeriveKeyPair(seedBytes)
	if err != nil {
		h.t.Fatal(err)
	}

	h.xPriv = xPriv
	h.xPub = xPub
	h.vaultID = bytes.Repeat([]byte{0x5b}, vaultIDLen)

	vmk := bytes.Repeat([]byte{0x21}, 32)

	prfInput := bytes.Repeat([]byte{0x22}, 32)
	prfOut := bytes.Repeat([]byte{0x23}, 32)
	pkSalt := bytes.Repeat([]byte{0x24}, 32)
	recSlotID := bytes.Repeat([]byte{0x25}, 16)
	recKeyBytes := bytes.Repeat([]byte{0x26}, 32)
	recSalt := bytes.Repeat([]byte{0x27}, 32)
	seedSalt := bytes.Repeat([]byte{0x28}, 32)

	vBytes := testBuildVaultContextV(h.t, "test", h.resourceURL, h.planeA.issuer, h.sub, defaultVaultRPID, h.vaultID, 1, xPub.Bytes())
	wrappedSeed := testWrapVaultSeed(h.t, vBytes, seedSalt, vmk, seedBytes)
	wrappedPK := testWrapVaultVMK(h.t, vBytes, VaultSlotPasskey, rawCredID, prfInput, pkSalt, prfOut, vmk)
	wrappedRec := testWrapVaultVMK(h.t, vBytes, VaultSlotRecovery, recSlotID, nil, recSalt, recKeyBytes, vmk)

	flags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)
	permitCreate := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionCreate, 0, 0, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)

	createBody, _ := json.Marshal(vaultCreateHTTPRequest{
		PermitID:    permitCreate,
		VaultID:     encodeCanonicalBase64URL(h.vaultID),
		RecipientPK: encodeCanonicalBase64URL(xPub.Bytes()),
		SeedSalt:    encodeCanonicalBase64URL(seedSalt),
		WrappedSeed: encodeCanonicalBase64URL(wrappedSeed),
		PasskeySlot: vaultCreateSlotInput{
			SlotID:     h.credID,
			PRFInput:   encodeCanonicalBase64URL(prfInput),
			Salt:       encodeCanonicalBase64URL(pkSalt),
			WrappedVMK: encodeCanonicalBase64URL(wrappedPK),
		},
		RecoverySlot: vaultCreateSlotInput{
			SlotID:     encodeCanonicalBase64URL(recSlotID),
			Salt:       encodeCanonicalBase64URL(recSalt),
			WrappedVMK: encodeCanonicalBase64URL(wrappedRec),
		},
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/create", bytes.NewReader(createBody))
	req.Header.Set("Origin", h.resourceURL)
	req.Header.Set(vaultCSRFHeader, h.csrf)
	req.AddCookie(h.cookie)

	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		h.t.Fatalf("vault create = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Connect Google vault-mode sealed grant and ACK it.
	ro := true
	permitConnect := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionConnect, 1, 1, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	startBody, _ := json.Marshal(vaultGrantStartHTTPRequest{
		PermitID:         permitConnect,
		ExpectedEpoch:    1,
		ExpectedRevision: 1,
		Provider:         string(ProviderGoogle),
		Services:         []string{"gmail", "calendar", "drive"},
		Readonly:         &ro,
	})
	sReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/start", bytes.NewReader(startBody))
	sReq.Header.Set("Origin", h.resourceURL)
	sReq.Header.Set(vaultCSRFHeader, h.csrf)
	sReq.AddCookie(h.cookie)

	sRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(sRec, sReq)

	if sRec.Code != http.StatusOK {
		h.t.Fatalf("vault grants/start = %d, body = %s", sRec.Code, sRec.Body.String())
	}

	var startResp vaultGrantStartHTTPResponse
	if err := json.Unmarshal(sRec.Body.Bytes(), &startResp); err != nil {
		h.t.Fatalf("decode startResp: %v", err)
	}

	cbRec, _ := runConnectionConsentFlow(ctx, h.t, h.srv, ProviderGoogle, startResp.AuthorizeURL, "auth-code-1")
	if cbRec.Code != http.StatusOK {
		h.t.Fatalf("callback = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}

	// Unlock to read pending grant hashes and ACK it.
	pUnl := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionUnlock, 1, 1, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	uBody, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnl, Action: vaultActionUnlock, ExpectedEpoch: 1, ExpectedRevision: 1})
	uReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(uBody))
	uReq.Header.Set("Origin", h.resourceURL)
	uReq.Header.Set(vaultCSRFHeader, h.csrf)
	uReq.AddCookie(h.cookie)

	uRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(uRec, uReq)

	if uRec.Code != http.StatusOK {
		h.t.Fatalf("unlock = %d, body = %s", uRec.Code, uRec.Body.String())
	}

	var unl vaultUnlockHTTPResponse
	if err := json.Unmarshal(uRec.Body.Bytes(), &unl); err != nil {
		h.t.Fatalf("decode unlock: %v", err)
	}

	if len(unl.Grants) != 1 {
		h.t.Fatalf("expected 1 pending vault grant, got %d", len(unl.Grants))
	}

	bHash, _ := decodeCanonicalBase64URL(unl.Grants[0].BlobHash, grantHashLen)
	pAck := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionConnect, 1, 1, bHash, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	ackBody, _ := json.Marshal(vaultGrantAckHTTPRequest{
		PermitID:         pAck,
		GrantID:          unl.Grants[0].GrantID,
		Epoch:            1,
		ExpectedRevision: unl.Grants[0].Revision,
		Generation:       unl.Grants[0].Generation,
		BlobHash:         unl.Grants[0].BlobHash,
		BindingHash:      unl.Grants[0].BindingHash,
	})
	aReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/grants/ack", bytes.NewReader(ackBody))
	aReq.Header.Set("Origin", h.resourceURL)
	aReq.Header.Set(vaultCSRFHeader, h.csrf)
	aReq.AddCookie(h.cookie)

	aRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(aRec, aReq)

	if aRec.Code != http.StatusOK {
		h.t.Fatalf("grants/ack = %d, body = %s", aRec.Code, aRec.Body.String())
	}

	h.grantID = unl.Grants[0].GrantID
	h.grantGen = unl.Grants[0].Generation
}

func (h *leaseTestHarness) issueBrokerFamily(ctx context.Context, clientID string, scopes []string, refreshTTL time.Duration) (string, string, string) {
	h.t.Helper()

	now := h.currentTime()

	if refreshTTL <= 0 {
		refreshTTL = defaultRefreshTokenTTL
	}

	famID, err := randomURLToken(16)
	if err != nil {
		h.t.Fatal(err)
	}

	refreshTok, err := randomURLToken(32)
	if err != nil {
		h.t.Fatal(err)
	}

	if saveErr := h.srv.oauthAS.stateStore.saveOAuthClient(ctx, registeredClient{
		ClientID:                clientID,
		ClientName:              "Test Broker Client",
		RedirectURIs:            []string{"http://127.0.0.1:9999/cb"},
		TokenEndpointAuthMethod: "none",
		Scopes:                  scopes,
		IssuedAt:                now.Unix(),
	}, now); saveErr != nil {
		h.t.Fatalf("saveOAuthClient: %v", saveErr)
	}

	if createErr := h.srv.oauthAS.stateStore.createOAuthRefreshToken(ctx, famID, refreshTok, refreshTokenRecord{
		FamilyID:       famID,
		ClientID:       clientID,
		Subject:        h.sub,
		UpstreamIssuer: h.planeA.issuer,
		Scopes:         cloneStringSlice(scopes),
		ExpiresAt:      now.Add(refreshTTL),
	}, now); createErr != nil {
		h.t.Fatalf("createOAuthRefreshToken: %v", createErr)
	}

	accessJWT, err := h.srv.oauthAS.signAccessToken(clientID, h.sub, h.planeA.issuer, famID, scopes)
	if err != nil {
		h.t.Fatalf("signAccessToken: %v", err)
	}

	return accessJWT, refreshTok, famID
}

func (h *leaseTestHarness) issueDirectToken(sub string, scopes []string) string {
	h.t.Helper()

	now := h.currentTime()

	tok, err := signEdDSAJWT(
		h.planeA.priv,
		map[string]any{"alg": jwtAlgEdDSA, "typ": "at+jwt", "kid": h.planeA.kid},
		map[string]any{
			"iss":   h.planeA.issuer,
			"sub":   sub,
			"aud":   h.resourceURL,
			"scope": strings.Join(scopes, " "),
			"iat":   now.Unix(),
			"exp":   now.Add(10 * time.Minute).Unix(),
			"jti":   "jti-direct-" + sub,
		},
	)
	if err != nil {
		h.t.Fatalf("sign direct jwt: %v", err)
	}

	return tok
}

func (h *leaseTestHarness) rotateBrokerToken(ctx context.Context, clientID, refreshTok string) (string, string, int) {
	h.t.Helper()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshTok},
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		return "", "", rec.Code
	}

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}

	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)

	return tokResp.AccessToken, tokResp.RefreshToken, rec.Code
}

func (h *leaseTestHarness) approveProposalEndToEnd(ctx context.Context, pairingRef string, epoch, revision int64) (leaseSummary, int, string) {
	h.t.Helper()

	flags := byte(vaultWebAuthnFlagUP | vaultWebAuthnFlagUV | vaultWebAuthnFlagBE | vaultWebAuthnFlagBS)

	// 1. Lookup proposal on /unlock.
	lookupBody, _ := json.Marshal(leaseProposalLookupHTTPRequest{PairingRef: pairingRef})
	lReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals/lookup", bytes.NewReader(lookupBody))
	lReq.Header.Set("Origin", h.resourceURL)
	lReq.Header.Set(vaultCSRFHeader, h.csrf)
	lReq.AddCookie(h.cookie)

	lRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(lRec, lReq)

	if lRec.Code != http.StatusOK {
		return leaseSummary{}, lRec.Code, lRec.Body.String()
	}

	var lookupResp leaseProposalLookupHTTPResponse
	if err := json.Unmarshal(lRec.Body.Bytes(), &lookupResp); err != nil {
		h.t.Fatalf("decode lookupResp: %v", err)
	}

	digestBytes, err := decodeCanonicalBase64URL(lookupResp.ProposalDigest, grantseal.DigestSize)
	if err != nil {
		h.t.Fatalf("decode proposal_digest: %v", err)
	}

	// 2. Unlock vault grant blob so client has current generation ciphertext.
	pUnl := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, vaultActionUnlock, epoch, revision, nil, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	uBody, _ := json.Marshal(vaultUnlockHTTPRequest{PermitID: pUnl, Action: vaultActionUnlock, ExpectedEpoch: epoch, ExpectedRevision: revision})
	uReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/vault/v1/unlock", bytes.NewReader(uBody))
	uReq.Header.Set("Origin", h.resourceURL)
	uReq.Header.Set(vaultCSRFHeader, h.csrf)
	uReq.AddCookie(h.cookie)

	uRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(uRec, uReq)

	if uRec.Code != http.StatusOK {
		return leaseSummary{}, uRec.Code, uRec.Body.String()
	}

	var unl vaultUnlockHTTPResponse
	_ = json.Unmarshal(uRec.Body.Bytes(), &unl)

	var blobBytes []byte

	for _, g := range unl.Grants {
		if g.GrantID == lookupResp.Grant.GrantID {
			blobBytes, _ = decodeCanonicalBase64URLRange(g.Blob, 1, grantseal.MaxSealedGrantBlobBytes)
			break
		}
	}

	if len(blobBytes) == 0 {
		h.t.Fatal("missing unlocked grant blob for lease approval")
	}

	// 3. Request one-shot X-Wing guest offer with verified lease_approve permit.
	pOffer := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, leaseActionApprove, epoch, revision, digestBytes, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	offBody, _ := json.Marshal(leaseProposalOfferHTTPRequest{
		PermitID:         pOffer,
		PairingRef:       pairingRef,
		GrantID:          lookupResp.Grant.GrantID,
		ExpectedEpoch:    epoch,
		ExpectedRevision: revision,
	})
	oReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/proposals/offer", bytes.NewReader(offBody))
	oReq.Header.Set("Origin", h.resourceURL)
	oReq.Header.Set(vaultCSRFHeader, h.csrf)
	oReq.AddCookie(h.cookie)

	oRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(oRec, oReq)

	if oRec.Code != http.StatusOK {
		return leaseSummary{}, oRec.Code, oRec.Body.String()
	}

	var offerResp leaseOfferHTTPResponse
	_ = json.Unmarshal(oRec.Body.Bytes(), &offerResp)

	// 4. Open DEK locally and seal guest-use frame bound to exact Q and T.
	dek, bind, err := grantseal.OpenGrantDEK(h.xPriv, blobBytes)
	if err != nil {
		h.t.Fatalf("OpenGrantDEK: %v", err)
	}
	defer clear(dek)

	bootID, _ := decodeCanonicalBase64URL(offerResp.BootID, grantseal.IDSize)
	ch, _ := decodeCanonicalBase64URL(offerResp.Challenge, grantseal.ChallengeSize)
	gPubRaw, _ := decodeCanonicalBase64URL(offerResp.GuestPublicKey, grantseal.PublicKeySize)
	gPub, _ := grantseal.ParsePublicKey(gPubRaw)

	var reqHash [grantseal.DigestSize]byte
	copy(reqHash[:], digestBytes)

	tBytes, err := (grantseal.GuestOfferTranscript{
		Binding:    bind,
		BlobDigest: sha256.Sum256(blobBytes),
		Proposal: grantseal.OperationProposal{
			Action:              offerResp.Proposal.Action,
			ClientID:            offerResp.Proposal.ClientID,
			SID:                 offerResp.Proposal.SID,
			AllowedOps:          offerResp.Proposal.AllowedOps,
			ResourceConstraints: offerResp.Proposal.ResourceConstraints,
			MaxCalls:            offerResp.Proposal.MaxCalls,
			Deadline:            offerResp.Proposal.Deadline,
			RequestHash:         reqHash,
		},
		BootID:         bootID,
		Challenge:      ch,
		GuestPublicKey: gPub,
		OfferExpiry:    offerResp.OfferExpiry,
	}).MarshalBinary()
	if err != nil {
		h.t.Fatalf("MarshalBinary T: %v", err)
	}

	frame, err := grantseal.SealGuestUse(gPub, dek, tBytes)
	if err != nil {
		h.t.Fatalf("SealGuestUse: %v", err)
	}

	// 5. Submit POST /leases/v1/approve with second verified one-use lease_approve permit.
	pApprove := issueTestVaultPermit(ctx, h.t, h.srv, h.resourceURL, h.cookie, h.csrf, leaseActionApprove, epoch, revision, digestBytes, h.credID, h.edPriv, vaultCOSEAlgEdDSA, flags, 0)
	appBody, _ := json.Marshal(leaseApproveHTTPRequest{
		PermitID:         pApprove,
		PairingRef:       pairingRef,
		ExpectedEpoch:    epoch,
		ExpectedRevision: revision,
		OfferID:          offerResp.OfferID,
		GuestFrame:       encodeCanonicalBase64URL(frame),
	})
	appReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/leases/v1/approve", bytes.NewReader(appBody))
	appReq.Header.Set("Origin", h.resourceURL)
	appReq.Header.Set(vaultCSRFHeader, h.csrf)
	appReq.AddCookie(h.cookie)

	appRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(appRec, appReq)

	if appRec.Code != http.StatusCreated {
		return leaseSummary{}, appRec.Code, appRec.Body.String()
	}

	var summary leaseSummary
	_ = json.Unmarshal(appRec.Body.Bytes(), &summary)

	return summary, appRec.Code, appRec.Body.String()
}

func (h *leaseTestHarness) mcpInit(ctx context.Context, bearer string) string {
	h.t.Helper()

	req := httptest.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`),
	)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		h.t.Fatalf("mcp initialize = %d, body = %s", rec.Code, rec.Body.String())
	}

	return rec.Header().Get(headerMCPSessionID)
}

func (h *leaseTestHarness) mcpCall(ctx context.Context, bearer, sessionID, toolName string, args any) (int, jsonRPCResponse) {
	h.t.Helper()

	argsJSON, _ := json.Marshal(args)
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": json.RawMessage(argsJSON),
		},
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerMCPSessionID, sessionID)

	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)

	var resp jsonRPCResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)

	return rec.Code, resp
}

func TestLeaseHTTPFeatureGateDisabledByDefault(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	h := newLeaseTestHarness(ctx, t, "memory", false)
	brokerJWT, _, _ := h.issueBrokerFamily(ctx, "cli-disabled", []string{scopeRead}, time.Hour)
	directJWT := h.issueDirectToken(h.sub, []string{scopeRead, scopeWrite})

	routes := []struct {
		method string
		path   string
		token  string
	}{
		{http.MethodPost, "/leases/v1/proposals", brokerJWT},
		{http.MethodPost, "/leases/v1/proposals/lookup", directJWT},
		{http.MethodPost, "/leases/v1/proposals/offer", directJWT},
		{http.MethodPost, "/leases/v1/approve", directJWT},
		{http.MethodGet, "/leases/v1", directJWT},
		{http.MethodDelete, "/leases/v1/" + testLeaseCanonicalSID(0x99), directJWT},
	}

	for _, tc := range routes {
		req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+tc.token)

		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s with EnableDelegatedLeases=false returned %d, want 404", tc.method, tc.path, rec.Code)
		}
	}

	// workit_lease_request MUST be hidden from tools/list and rejected by tools/call.
	sessID := h.mcpInit(ctx, brokerJWT)
	listReq := httptest.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}`),
	)
	listReq.Header.Set("Authorization", "Bearer "+brokerJWT)
	listReq.Header.Set(headerMCPSessionID, sessID)

	listRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(listRec, listReq)

	if strings.Contains(listRec.Body.String(), toolNameWorkitLeaseRequest) {
		t.Fatalf("tools/list leaked %s while EnableDelegatedLeases=false", toolNameWorkitLeaseRequest)
	}

	_, callResp := h.mcpCall(ctx, brokerJWT, sessID, toolNameWorkitLeaseRequest, map[string]any{
		"provider":    "google",
		"account":     "lease-alice@example.test",
		"allowed_ops": []string{toolGmailSearch},
	})
	if callResp.Error == nil || callResp.Error.Code != -32601 {
		t.Fatalf("tools/call %s while disabled = %+v, want -32601", toolNameWorkitLeaseRequest, callResp.Error)
	}
}

func TestLeaseHTTPProposalValidationAndDirectBoundaries(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	h := newLeaseTestHarness(ctx, t, "memory", true)
	h.enrollVaultAndGoogleGrant(ctx)

	brokerJWT, _, _ := h.issueBrokerFamily(ctx, "cli-validate", []string{scopeRead}, time.Hour)
	directJWT := h.issueDirectToken(h.sub, []string{scopeRead, scopeWrite})

	// 1. Direct token CANNOT create a broker lease proposal (403 broker_token_required).
	pBody := `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"]}`
	dReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/leases/v1/proposals", strings.NewReader(pBody))
	dReq.Header.Set("Authorization", "Bearer "+directJWT)

	dRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(dRec, dReq)

	if dRec.Code != http.StatusForbidden {
		t.Fatalf("direct token POST /leases/v1/proposals = %d, want 403", dRec.Code)
	}

	// 2. Broker token CANNOT list or revoke leases (403 direct_token_required).
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/leases/v1"},
		{http.MethodDelete, "/leases/v1/" + testLeaseCanonicalSID(0x77)},
	} {
		bReq := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		bReq.Header.Set("Authorization", "Bearer "+brokerJWT)

		bRec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(bRec, bReq)

		if bRec.Code != http.StatusForbidden || !strings.Contains(bRec.Body.String(), errCodeDirectTokenRequired) {
			t.Fatalf("broker %s %s = %d (%s), want 403 %s", tc.method, tc.path, bRec.Code, bRec.Body.String(), errCodeDirectTokenRequired)
		}
	}

	// 3. Proposal policy validation rejects writes, doctor, artifacts, generic URLs, >1h, >100 calls.
	badPayloads := []struct {
		name string
		body string
	}{
		{"write_op", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_send"]}`},
		{"workit_apply", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["workit_apply"]}`},
		{"doctor_op", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["workit_connection_status"]}`},
		{"artifact_op", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["workit_artifact_fetch"]}`},
		{"unknown_constraint", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"resource_constraints":{"url":"x"}}`},
		{"generic_url_constraint", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"resource_constraints":{"query":"https://evil.example/x"}}`},
		{"over_1h", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"duration_s":3601}`},
		{"over_100_calls", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"max_calls":101}`},
		{"unknown_field", `{"provider":"google","account":"lease-alice@example.test","allowed_ops":["gmail_search"],"extra":true}`},
	}

	for _, tc := range badPayloads {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/leases/v1/proposals", strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+brokerJWT)

		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad proposal %s returned %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 4. Valid proposal succeeds (201) with Cache-Control: no-store & zero CORS; duplicate concurrent proposal returns 409.
	okReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/leases/v1/proposals", strings.NewReader(pBody))
	okReq.Header.Set("Authorization", "Bearer "+brokerJWT)

	okRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(okRec, okReq)

	if okRec.Code != http.StatusCreated {
		t.Fatalf("valid proposal = %d (%s), want 201", okRec.Code, okRec.Body.String())
	}

	if okRec.Header().Get("Cache-Control") != "no-store" || okRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected security headers: cc=%q acao=%q", okRec.Header().Get("Cache-Control"), okRec.Header().Get("Access-Control-Allow-Origin"))
	}

	dupReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/leases/v1/proposals", strings.NewReader(pBody))
	dupReq.Header.Set("Authorization", "Bearer "+brokerJWT)

	dupRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(dupRec, dupReq)

	if dupRec.Code != http.StatusConflict {
		t.Fatalf("concurrent duplicate proposal = %d, want 409", dupRec.Code)
	}

	// 5. Missing Origin or bad CSRF on /leases/v1/proposals/lookup MUST be rejected (403).
	var propResp leaseProposalCreateHTTPResponse
	_ = json.Unmarshal(okRec.Body.Bytes(), &propResp)

	lBody, _ := json.Marshal(leaseProposalLookupHTTPRequest{PairingRef: propResp.PairingRef})
	badOriginReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/leases/v1/proposals/lookup", bytes.NewReader(lBody))
	badOriginReq.Header.Set("Origin", "https://evil.example")
	badOriginReq.Header.Set(vaultCSRFHeader, h.csrf)
	badOriginReq.AddCookie(h.cookie)

	badOriginRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(badOriginRec, badOriginReq)

	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("lookup with bad Origin = %d, want 403", badOriginRec.Code)
	}

	// 6. Approve lease, verify GET /leases/v1 hides access tokens, verify cross-tenant DELETE returns 404, owner DELETE returns 204.
	summary, code, body := h.approveProposalEndToEnd(ctx, propResp.PairingRef, 1, 1)
	if code != http.StatusCreated {
		t.Fatalf("approveProposalEndToEnd = %d (%s)", code, body)
	}

	listReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/leases/v1", nil)
	listReq.Header.Set("Authorization", "Bearer "+directJWT)

	listRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(listRec, listReq)

	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /leases/v1 = %d, body = %s", listRec.Code, listRec.Body.String())
	}

	if strings.Contains(listRec.Body.String(), h.googleAccessToken) || strings.Contains(listRec.Body.String(), h.googleRefreshToken) {
		t.Fatalf("GET /leases/v1 leaked provider token material: %s", listRec.Body.String())
	}

	// Another direct tenant cannot delete owner's lease (404).
	otherJWT := h.issueDirectToken("other-tenant-sub", []string{scopeRead, scopeWrite})
	otherDel := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/leases/v1/"+summary.LeaseID, nil)
	otherDel.Header.Set("Authorization", "Bearer "+otherJWT)

	otherDelRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(otherDelRec, otherDel)

	if otherDelRec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant DELETE /leases/v1/{id} = %d, want 404", otherDelRec.Code)
	}

	// Owner DELETE returns 204 and immediately removes lease.
	ownerDel := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/leases/v1/"+summary.LeaseID, nil)
	ownerDel.Header.Set("Authorization", "Bearer "+directJWT)

	ownerDelRec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(ownerDelRec, ownerDel)

	if ownerDelRec.Code != http.StatusNoContent {
		t.Fatalf("owner DELETE /leases/v1/{id} = %d, want 204", ownerDelRec.Code)
	}
}
