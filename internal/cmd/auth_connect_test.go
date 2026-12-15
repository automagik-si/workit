package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keepapi "google.golang.org/api/keep/v1"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/googleauth"
	"github.com/automagik-si/workit/internal/grantclient"
	"github.com/automagik-si/workit/internal/grantseal"
	"github.com/automagik-si/workit/internal/secrets"
)

func TestAuthConnectGoogleDefaultAndAllServices(t *testing.T) {
	cmd := AuthConnectCmd{Provider: cloudconn.Google}
	req, err := cmd.startRequest(false)
	const core = "gmail,calendar,drive,docs,sheets,slides,contacts,tasks"
	if err != nil || strings.Join(req.Services, ",") != core || req.Readonly == nil || *req.Readonly {
		t.Fatalf("default start request = %+v, want core services with write access, err=%v", req, err)
	}

	cmd.Services = "all"
	req, err = cmd.startRequest(false)
	all := googleauth.UserServices()
	if err != nil || len(req.Services) != len(all) {
		t.Fatalf("explicit all services = %v, want %v, err=%v", req.Services, all, err)
	}
	for i, svc := range all {
		if req.Services[i] != string(svc) {
			t.Fatalf("explicit all services = %v, want %v", req.Services, all)
		}
	}
}

func TestAuthConnectWaitListAndDisconnect(t *testing.T) {
	const account = "workspace+alias@example.test"
	var polls atomic.Int32
	var started atomic.Bool
	var disconnected atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-id-access" {
			t.Errorf("missing Automagik ID bearer on %s", r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			list := []cloudconn.Connection{}
			if !disconnected.Load() {
				updated := time.Unix(120, 0).UTC()
				if started.Load() && polls.Add(1) > 1 {
					updated = updated.Add(time.Minute)
				}
				list = append(list, cloudconn.Connection{Provider: cloudconn.Google, Account: account, UpdatedAt: updated})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"connections": list})
		case r.Method == http.MethodPost && r.URL.Path == "/connections/google/start":
			var req cloudconn.StartRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Readonly == nil || !*req.Readonly ||
				strings.Join(req.Services, ",") != "gmail,calendar,drive,docs" {
				t.Errorf("unexpected start request: %+v (%v)", req, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			started.Store(true)
			_ = json.NewEncoder(w).Encode(cloudconn.StartResult{AuthURL: srv.URL + "/connections/google/begin?ticket=fixture"})
		case r.Method == http.MethodDelete && r.URL.Path == "/connections/google/"+account:
			disconnected.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	setupConnectedCLI(t, srv.URL)

	stderr := captureStderr(t, func() {
		stdout := captureStdout(t, func() {
			err := Execute([]string{
				"--json", "auth", "connect", "google", "--services", "gmail,calendar,drive,docs", "--readonly", "--no-browser",
			})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
		})
		if !strings.Contains(stdout, account) || strings.Contains(stdout, "ticket=fixture") {
			t.Fatalf("unexpected connect output: %s", stdout)
		}
	})
	if !strings.Contains(stderr, "/connections/google/begin?ticket=fixture") || polls.Load() < 2 {
		t.Fatalf("connect did not print a link and wait for reconnection: %s, polls=%d", stderr, polls.Load())
	}

	out := captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "connections"}); err != nil {
			t.Fatalf("list: %v", err)
		}
	})
	if !strings.Contains(out, account) {
		t.Fatalf("cloud account missing from list: %s", out)
	}
	if got, err := requireAccount(&RootFlags{}); err != nil || got != account {
		t.Fatalf("account selection = %q, %v", got, err)
	}
	_ = captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "connections", "disconnect", "google", account}); err != nil {
			t.Fatalf("disconnect: %v", err)
		}
	})
	if !disconnected.Load() {
		t.Fatal("disconnect did not reach Workit")
	}
}

func TestAuthConnectNoWaitAndServerErrors(t *testing.T) {
	var pollStatus atomic.Int32
	var postCalls atomic.Int32
	var listCalls atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			postCalls.Add(1)
			var req cloudconn.StartRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Readonly == nil || !*req.Readonly ||
				r.URL.Path != "/connections/m365/start" {
				t.Errorf("unexpected M365 start request: %+v (%v)", req, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(cloudconn.StartResult{AuthURL: srv.URL + "/connections/m365/begin"})
		case http.MethodGet:
			listCalls.Add(1)
			if status := pollStatus.Load(); status != 0 {
				w.WriteHeader(int(status))
				return
			}
			_, _ = fmt.Fprint(w, `{"connections":[]}`)
		}
	}))
	defer srv.Close()

	setupConnectedCLI(t, srv.URL)
	out := captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "connect", "m365", "--server", srv.URL, "--no-browser", "--no-wait"}); err != nil {
			t.Fatalf("no-wait connect: %v", err)
		}
	})
	if !strings.Contains(out, "/connections/m365/begin") || postCalls.Load() != 1 || listCalls.Load() != 0 {
		t.Fatalf("unexpected no-wait output or requests: %s", out)
	}
	pollStatus.Store(http.StatusServiceUnavailable)
	if err := Execute([]string{"auth", "connect", "m365", "--server", srv.URL, "--no-browser"}); err == nil ||
		!strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("expected clear server error, got %v", err)
	}
	srv.Close()
	if err := Execute([]string{"auth", "connections", "--server", srv.URL}); err == nil ||
		!strings.Contains(err.Error(), "cannot reach Workit connection server") {
		t.Fatalf("expected clear connection failure, got %v", err)
	}
}

func TestAuthConnectionCommandsRejectForeignServer(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	setupConnectedCLI(t, "https://resource.example.test")

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"connect", []string{"auth", "connect", "google", "--no-browser", "--no-wait"}},
		{"list", []string{"auth", "connections", "list"}},
		{"disconnect", []string{"auth", "connections", "disconnect", "google", "fixture@example.test"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := Execute(append(tt.args, "--server", srv.URL))
			if err == nil || !strings.Contains(err.Error(), "wk auth id-login --resource <server>") {
				t.Errorf("expected resource login guidance, got %v", err)
			}
			if got := requests.Load(); got != 0 {
				t.Errorf("foreign server received %d HTTP requests, want zero", got)
			}
		})
	}
}

func setupConnectedCLI(t *testing.T, resource string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "fixture-keyring-password")
	t.Setenv("WK_ACCOUNT", "")
	t.Setenv("WK_ID_SUBJECT", "")
	originalInterval := connectPollInterval
	connectPollInterval = time.Millisecond
	t.Cleanup(func() { connectPollInterval = originalInterval })

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := automagikid.SaveSession(store, automagikid.LoginResult{
		Subject: "subject-1", Resource: resource, AccessToken: "fixture-id-access", ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestKeepUsesCloudConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" || r.Header.Get("Authorization") != "Bearer fixture-id-access" {
			t.Errorf("unexpected connection request: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, `{"connections":[{"provider":"google","account":"workspace@example.test"}]}`)
	}))
	defer srv.Close()
	setupConnectedCLI(t, srv.URL)

	original := newKeepService
	t.Cleanup(func() { newKeepService = original })
	newKeepService = func(_ context.Context, account string) (*keepapi.Service, error) {
		if account != "workspace@example.test" {
			t.Errorf("resolved Keep account = %q", account)
		}
		return &keepapi.Service{}, nil
	}
	if svc, err := getKeepService(context.Background(), &RootFlags{}, &KeepCmd{}); err != nil || svc == nil {
		t.Fatalf("Keep cloud service setup failed: %v", err)
	}
	cmd := AuthConnectCmd{Provider: cloudconn.Google, Services: "drive,keep", Readonly: true}
	req, err := cmd.startRequest(false)
	if err != nil || strings.Join(req.Services, ",") != "drive,keep" || req.Readonly == nil || !*req.Readonly {
		t.Fatalf("Keep OAuth request was not accepted: %+v, %v", req, err)
	}
}

type testOSSeedStore struct {
	mu    sync.Mutex
	items map[string][]byte
}

func (s *testOSSeedStore) IsOSBacked() bool    { return true }
func (s *testOSSeedStore) BackendName() string { return "test-os-keychain" }

func (s *testOSSeedStore) PutSeed(key string, seed32 []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[key] = bytes.Clone(seed32)
	return nil
}

func (s *testOSSeedStore) GetSeed(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.items[key]
	if !ok {
		return nil, grantclient.ErrRecordNotFound
	}
	return bytes.Clone(v), nil
}

func (s *testOSSeedStore) DeleteSeed(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
	return nil
}

func TestAuthConnectClientCustodyGuardsAndEndToEndCLI(t *testing.T) {
	var httpCalls atomic.Int32
	var claimPolls atomic.Int32
	var acked atomic.Bool
	var deleted atomic.Bool
	var ownerPub grantseal.PublicKey
	var lastOfferPriv grantseal.PrivateKey
	var lastOfferT []byte

	signerSeed := bytes.Repeat([]byte{0x44}, ed25519.SeedSize)
	signerPriv := ed25519.NewKeyFromSeed(signerSeed)
	signerPub := signerPriv.Public().(ed25519.PublicKey)
	signerID := []byte("guest-cli-1")
	grantID := bytes.Repeat([]byte{0x12}, grantseal.IDSize)
	claimTok := bytes.Repeat([]byte{0x23}, 32)
	claimTokB64 := base64.RawURLEncoding.EncodeToString(claimTok)
	grantIDB64 := base64.RawURLEncoding.EncodeToString(grantID)
	bootID := bytes.Repeat([]byte{0x34}, grantseal.IDSize)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/start":
			var req struct {
				OwnerPublicKey string `json:"owner_public_key"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			rawPub, _ := base64.RawURLEncoding.DecodeString(req.OwnerPublicKey)
			ownerPub, _ = grantseal.ParsePublicKey(rawPub)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"grant_id":      grantIDB64,
				"authorize_url": srv.URL + "/connections/google/begin?ticket=stx1.aaa",
				"expires_at":    time.Now().Add(5 * time.Minute).UTC(),
				"claim_secret":  claimTokB64,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/claim":
			if claimPolls.Add(1) == 1 {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending", "grant_id": grantIDB64, "expires_at": time.Now().Add(5 * time.Minute).UTC()})
				return
			}
			now := time.Now().UTC()
			binding := grantseal.GrantBinding{
				Environment:        "production",
				ResourceURL:        srv.URL,
				Issuer:             automagikid.DefaultIssuer,
				Subject:            "subject-1",
				Mode:               grantseal.ModeClient,
				GrantID:            grantID,
				Generation:         1,
				Provider:           "google",
				Account:            "alice@example.test",
				RequestedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
				ConfirmedScopes:    []string{"https://www.googleapis.com/auth/gmail.readonly"},
				OwnerPublicKeyHash: ownerPub.Digest(),
				IssuedAt:           uint64(now.Unix()),
				ExpiresAt:          uint64(now.Add(24 * time.Hour).Unix()),
			}
			blob, dek, err := grantseal.SealGrant(ownerPub, binding, []byte("tok-aaa-1"))
			if err != nil {
				t.Errorf("SealGrant: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			clear(dek)
			receipt, _ := grantseal.SignReceipt(signerPriv, signerID, blob)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"grant_id":   grantIDB64,
				"generation": 1,
				"blob":       base64.RawURLEncoding.EncodeToString(blob),
				"signer_id":  base64.RawURLEncoding.EncodeToString(receipt.SignerID),
				"receipt":    base64.RawURLEncoding.EncodeToString(receipt.Signature),
				"expires_at": now.Add(5 * time.Minute),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/ack":
			acked.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"grant_id":   grantIDB64,
				"generation": 1,
				"state":      "current",
				"revision":   2,
				"expires_at": time.Now().Add(24 * time.Hour).UTC(),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/offer":
			var req struct {
				Blob     string `json:"blob"`
				Proposal struct {
					Action              string            `json:"action"`
					ClientID            string            `json:"client_id"`
					SID                 string            `json:"sid"`
					AllowedOps          []string          `json:"allowed_ops"`
					ResourceConstraints map[string]string `json:"resource_constraints"`
					MaxCalls            uint64            `json:"max_calls"`
					Deadline            uint64            `json:"deadline"`
					RequestHash         string            `json:"request_hash"`
				} `json:"proposal"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			blobBytes, _ := base64.RawURLEncoding.DecodeString(req.Blob)
			reqHashBytes, _ := base64.RawURLEncoding.DecodeString(req.Proposal.RequestHash)
			var reqHash [32]byte
			copy(reqHash[:], reqHashBytes)
			binding, blobDigest, _ := grantseal.InspectGrant(blobBytes)
			guestPriv, guestPub, _ := grantseal.GenerateKeyPair()
			challenge := bytes.Repeat([]byte{0x55}, grantseal.ChallengeSize)
			offerExp := uint64(time.Now().UTC().Add(30 * time.Second).Unix())
			tr := grantseal.GuestOfferTranscript{
				Binding:    binding,
				BlobDigest: blobDigest,
				Proposal: grantseal.OperationProposal{
					Action:              req.Proposal.Action,
					ClientID:            req.Proposal.ClientID,
					SID:                 req.Proposal.SID,
					AllowedOps:          req.Proposal.AllowedOps,
					ResourceConstraints: req.Proposal.ResourceConstraints,
					MaxCalls:            req.Proposal.MaxCalls,
					Deadline:            req.Proposal.Deadline,
					RequestHash:         reqHash,
				},
				BootID:         bootID,
				Challenge:      challenge,
				GuestPublicKey: guestPub,
				OfferExpiry:    offerExp,
			}
			tBytes, _ := tr.MarshalBinary()
			sig, _ := grantseal.SignOffer(signerPriv, signerID, tBytes)
			lastOfferPriv = guestPriv
			lastOfferT = tBytes
			_ = json.NewEncoder(w).Encode(map[string]any{
				"offer_id":                 base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x66}, 32)),
				"boot_id":                  base64.RawURLEncoding.EncodeToString(bootID),
				"challenge":                base64.RawURLEncoding.EncodeToString(challenge),
				"guest_public_key":         base64.RawURLEncoding.EncodeToString(guestPub.Bytes()),
				"offer_expiry":             offerExp,
				"signer_id":                base64.RawURLEncoding.EncodeToString(sig.SignerID),
				"offer_signature":          base64.RawURLEncoding.EncodeToString(sig.Signature),
				"replacement_claim_secret": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32)),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/use":
			var req struct {
				GuestFrame string `json:"guest_frame"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			frameBytes, _ := base64.RawURLEncoding.DecodeString(req.GuestFrame)
			dek, err := grantseal.OpenGuestUse(lastOfferPriv, frameBytes, lastOfferT)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			clear(dek)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"replacement_required": false,
				"workit_grant":         "wg-cli-aaa",
				"expires_at":           time.Now().Add(30 * time.Second).UTC(),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&rpc)
			if rpc.Method == "initialize" {
				w.Header().Set("Mcp-Session-Id", "sess-cli-1")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 0, "result": map[string]any{}})
				return
			}
			if r.Header.Get("Workit-Grant") != "wg-cli-aaa" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"messages": []string{"m-1"}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/custody/v1/grants/"+grantIDB64:
			deleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	setupConnectedCLI(t, srv.URL)
	trustSpec := base64.RawURLEncoding.EncodeToString(signerID) + "=" + base64.RawURLEncoding.EncodeToString(signerPub)
	t.Setenv("WK_CUSTODY_TRUST_KEYS", trustSpec)

	// 1. --custody=client MUST refuse --no-wait BEFORE consent (0 HTTP requests).
	if err := Execute([]string{"auth", "connect", "google", "--custody=client", "--readonly", "--no-browser", "--no-wait"}); err == nil ||
		!strings.Contains(err.Error(), "--no-wait is not supported") {
		t.Fatalf("expected --no-wait refusal, got %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on --no-wait refusal, got %d", httpCalls.Load())
	}

	// 2. --custody=client MUST refuse plaintext/file keyring BEFORE consent (0 HTTP requests).
	if err := Execute([]string{"auth", "connect", "google", "--custody=client", "--readonly", "--no-browser"}); err == nil ||
		!strings.Contains(err.Error(), "OS-backed") {
		t.Fatalf("expected file keyring refusal before consent, got %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on file keyring refusal, got %d", httpCalls.Load())
	}

	// 3. --custody=client --dry-run prints non-secret metadata only.
	dryOut := captureStdout(t, func() {
		if err := Execute([]string{"--dry-run", "--json", "auth", "connect", "google", "--custody=client", "--readonly"}); err != nil {
			t.Fatalf("dry-run client custody: %v", err)
		}
	})
	if strings.Contains(dryOut, claimTokB64) || strings.Contains(dryOut, "tok-aaa") {
		t.Fatalf("dry-run leaked secret material: %s", dryOut)
	}

	// 4. Inject mock OS-backed grant store + approval callback and run full CLI lifecycle.
	grantStore, err := grantclient.NewStore(t.TempDir(), &testOSSeedStore{items: make(map[string][]byte)})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	origOpen := openGrantClientStore
	origApprove := clientCustodyApproveFn
	openGrantClientStore = func() (*grantclient.Store, error) { return grantStore, nil }
	clientCustodyApproveFn = func(context.Context, grantclient.ApprovalPrompt) error { return nil }
	t.Cleanup(func() {
		openGrantClientStore = origOpen
		clientCustodyApproveFn = origApprove
	})

	stderr := captureStderr(t, func() {
		stdout := captureStdout(t, func() {
			if err := Execute([]string{"--json", "auth", "connect", "google", "--custody=client", "--services", "gmail", "--readonly", "--no-browser"}); err != nil {
				t.Fatalf("client custody connect: %v", err)
			}
		})
		if !strings.Contains(stdout, "alice@example.test") || !strings.Contains(stdout, `"custody": "client"`) {
			t.Fatalf("unexpected client custody connect output: %s", stdout)
		}
		// Zero secret material in stdout/JSON!
		if strings.Contains(stdout, claimTokB64) || strings.Contains(stdout, "tok-aaa-1") || strings.Contains(stdout, "blob") {
			t.Fatalf("secret material leaked in connect stdout: %s", stdout)
		}
	})
	if !strings.Contains(stderr, "/connections/google/begin?ticket=stx1.aaa") || !acked.Load() {
		t.Fatalf("expected consent link and ACK; stderr=%s acked=%v", stderr, acked.Load())
	}

	// 5. List local grants, run read via MCP with Workit-Grant, and delete grant.
	listOut := captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "grants", "list"}); err != nil {
			t.Fatalf("grants list: %v", err)
		}
	})
	if !strings.Contains(listOut, grantIDB64) || !strings.Contains(listOut, "alice@example.test") {
		t.Fatalf("unexpected grants list output: %s", listOut)
	}

	readOut := captureStdout(t, func() {
		if err := Execute([]string{
			"--json", "auth", "grants", "read", grantIDB64,
			"--tool", "workit_read",
			"--ops", "gmail.users.messages.list",
			"--args-json", `{"calls":[{"id":"c1","op":"gmail.users.messages.list"}]}`,
		}); err != nil {
			t.Fatalf("grants read: %v", err)
		}
	})
	if !strings.Contains(readOut, "m-1") || strings.Contains(readOut, "wg-cli-aaa") {
		t.Fatalf("unexpected grants read output: %s", readOut)
	}

	delOut := captureStdout(t, func() {
		if err := Execute([]string{"--json", "auth", "grants", "delete", grantIDB64}); err != nil {
			t.Fatalf("grants delete: %v", err)
		}
	})
	if !deleted.Load() || !strings.Contains(delOut, `"deleted": true`) {
		t.Fatalf("grants delete failed: deleted=%v out=%s", deleted.Load(), delOut)
	}
}

func TestAuthGrantsDryRunHonorsNoStorageAndNoNetwork(t *testing.T) {
	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	// File-backend keyring environment: opening OS-backed client custody store MUST fail if touched!
	setupConnectedCLI(t, srv.URL)
	grantIDB64 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, grantseal.IDSize))

	cases := []struct {
		name   string
		args   []string
		wantOp string
	}{
		{
			name:   "recover",
			args:   []string{"--json", "--dry-run", "auth", "grants", "recover", grantIDB64},
			wantOp: "auth.grants.recover",
		},
		{
			name:   "delete",
			args:   []string{"--json", "--dry-run", "auth", "grants", "delete", grantIDB64},
			wantOp: "auth.grants.delete",
		},
		{
			name:   "connect_client",
			args:   []string{"--json", "--dry-run", "auth", "connect", "google", "--custody=client", "--readonly"},
			wantOp: "auth.connect",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				if err := Execute(tc.args); err != nil {
					t.Fatalf("Execute(%v) failed: %v", tc.args, err)
				}
			})

			var parsed map[string]any
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatalf("dry-run JSON invalid (%q): %v", out, err)
			}

			if dry, _ := parsed["dry_run"].(bool); !dry {
				t.Fatalf("expected dry_run=true in %s", out)
			}

			if op, _ := parsed["op"].(string); op != tc.wantOp {
				t.Fatalf("dry-run op = %q, want %q", op, tc.wantOp)
			}

			if got := httpCalls.Load(); got != 0 {
				t.Fatalf("dry-run made %d HTTP calls, want 0", got)
			}
		})
	}
}

func TestParseGuestSignerPrivateKeyEncodings(t *testing.T) {
	t.Parallel()

	seed := bytes.Repeat([]byte{0x3a}, ed25519.SeedSize)
	expectedPriv := ed25519.NewKeyFromSeed(seed)

	validCases := []struct {
		name string
		raw  string
	}{
		{name: "raw_b64url_seed_32b", raw: base64.RawURLEncoding.EncodeToString(seed)},
		{name: "raw_b64url_priv_64b", raw: base64.RawURLEncoding.EncodeToString(expectedPriv)},
		{name: "std_b64_seed_32b", raw: base64.StdEncoding.EncodeToString(seed)},
		{name: "std_b64_priv_64b", raw: base64.StdEncoding.EncodeToString(expectedPriv)},
		{name: "hex_seed_64chars_lower", raw: hex.EncodeToString(seed)},
		{name: "hex_seed_64chars_upper", raw: strings.ToUpper(hex.EncodeToString(seed))},
		{name: "hex_priv_128chars_lower", raw: hex.EncodeToString(expectedPriv)},
		{name: "hex_priv_128chars_upper", raw: strings.ToUpper(hex.EncodeToString(expectedPriv))},
		{name: "hex_seed_with_whitespace", raw: "  " + hex.EncodeToString(seed) + "\n"},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseGuestSignerPrivateKey(tc.raw)
			if err != nil {
				t.Fatalf("parseGuestSignerPrivateKey(%s) error: %v", tc.name, err)
			}

			if !bytes.Equal(got, expectedPriv) {
				t.Fatalf("parseGuestSignerPrivateKey(%s) key mismatch", tc.name)
			}
		})
	}

	zeroSeed := make([]byte, ed25519.SeedSize)
	zeroPriv := ed25519.NewKeyFromSeed(zeroSeed)
	badPubPriv := bytes.Clone(expectedPriv)
	badPubPriv[ed25519.SeedSize] ^= 0x01

	invalidCases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "whitespace", raw: "   \t\n"},
		{name: "invalid_chars", raw: "not!valid@encoding#"},
		{name: "short_hex_16b", raw: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 16))},
		{name: "wrong_len_64_non_hex", raw: strings.Repeat("z", 64)},
		{name: "wrong_len_b64_24b", raw: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 24))},
		{name: "wrong_len_b64_48b", raw: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 48))},
		{name: "all_zero_seed_32b", raw: base64.RawURLEncoding.EncodeToString(zeroSeed)},
		{name: "all_zero_priv_64b", raw: base64.RawURLEncoding.EncodeToString(zeroPriv)},
		{name: "inconsistent_priv_64b", raw: base64.RawURLEncoding.EncodeToString(badPubPriv)},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseGuestSignerPrivateKey(tc.raw); err == nil {
				t.Fatalf("parseGuestSignerPrivateKey(%s) succeeded, want error", tc.name)
			}
		})
	}
}
