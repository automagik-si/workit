package cloudconn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/grantclient"
	"github.com/automagik-si/workit/internal/grantseal"
	"github.com/automagik-si/workit/internal/secrets"
)

func testFixedSlice(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}

	return out
}

func TestCloudconnCustodyClientEndpointsAndGuards(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("WK_KEYRING_PASSWORD", "pw-aaaa-1111")
	t.Setenv("WK_ID_SUBJECT", "")

	var leakClaimInURL atomic.Bool
	var claimCalls atomic.Int32
	var ackRecovery atomic.Bool
	var ackWithHandle atomic.Bool
	var deleteMode atomic.Int32
	var gotWorkitGrant atomic.Value
	var srv *httptest.Server

	grantID := testFixedSlice(0x11, grantseal.IDSize)
	claimTok := testFixedSlice(0x22, 32)
	claimTokB64 := base64.RawURLEncoding.EncodeToString(claimTok)
	grantIDB64 := base64.RawURLEncoding.EncodeToString(grantID)
	fakeBlobB64 := base64.RawURLEncoding.EncodeToString(testFixedSlice(0x33, 64))
	fakeSigB64 := base64.RawURLEncoding.EncodeToString(testFixedSlice(0x44, grantseal.SignatureSize))
	fakeSignerB64 := base64.RawURLEncoding.EncodeToString([]byte("signer-1"))
	fakeHashB64 := base64.RawURLEncoding.EncodeToString(testFixedSlice(0x55, grantseal.DigestSize))

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/start":
			authURL := srv.URL + "/connections/google/begin?ticket=stx1.aaa"
			if leakClaimInURL.Load() {
				authURL += "&leak=" + claimTokB64
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"grant_id":      grantIDB64,
				"authorize_url": authURL,
				"expires_at":    time.Now().Add(5 * time.Minute).UTC(),
				"claim_secret":  claimTokB64,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/claim":
			n := claimCalls.Add(1)
			switch n {
			case 1:
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":     "pending",
					"grant_id":   grantIDB64,
					"expires_at": time.Now().Add(5 * time.Minute).UTC(),
				})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"grant_id":   grantIDB64,
					"generation": 1,
					"blob":       fakeBlobB64,
					"signer_id":  fakeSignerB64,
					"receipt":    fakeSigB64,
					"expires_at": time.Now().Add(5 * time.Minute).UTC(),
				})
			default:
				w.WriteHeader(http.StatusGone)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "claim_expired"})
			}

		case r.Method == http.MethodPost && r.URL.Path == "/custody/v1/ack":
			if ackRecovery.Load() {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "recovery_offer_required"})

				return
			}

			respBody := map[string]any{
				"grant_id":   grantIDB64,
				"generation": 1,
				"state":      "current",
				"revision":   2,
				"expires_at": time.Now().Add(24 * time.Hour).UTC(),
			}
			if ackWithHandle.Load() {
				respBody["workit_grant"] = "wg-ack-aaa"
				respBody["workit_grant_expires_at"] = time.Now().Add(45 * time.Second).UTC()
			}
			_ = json.NewEncoder(w).Encode(respBody)

		case r.Method == http.MethodDelete && r.URL.Path == "/custody/v1/grants/"+grantIDB64:
			switch deleteMode.Load() {
			case 1:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "grant_not_found", "error_description": "grant not found"})
			case 2:
				http.NotFound(w, r)
			default:
				w.WriteHeader(http.StatusNoContent)
			}

		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&rpc)

			if rpc.Method == "initialize" {
				if r.Header.Get(headerWorkitGrant) != "" {
					t.Error("initialize must not carry Workit-Grant header")
				}

				w.Header().Set(headerMCPSessionID, "sess-aaa-1")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 0, "result": map[string]any{}})

				return
			}

			gotWorkitGrant.Store(r.Header.Get(headerWorkitGrant))
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"ok": true}})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store, err := secrets.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}

	if _, saveErr := automagikid.SaveSession(store, automagikid.LoginResult{
		Issuer:      "https://id.example.test",
		Subject:     "alice-cloudconn",
		Resource:    srv.URL,
		AccessToken: "tok-aaa-id",
		ExpiresAt:   time.Now().Add(time.Hour),
	}); saveErr != nil {
		t.Fatal(saveErr)
	}

	client, err := New(context.Background(), store, srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Verify claim secret leaked into authorize_url is rejected!
	leakClaimInURL.Store(true)

	if _, leakErr := client.StartClientCustody(context.Background(), grantclient.StartRequest{
		Mode:           grantseal.ModeClient,
		Provider:       Google,
		OwnerPublicKey: testFixedSlice(0x66, grantseal.PublicKeySize),
	}); !errors.Is(leakErr, errClaimSecretInAuthURL) {
		t.Fatalf("leaked claim in authorize_url = %v, want errClaimSecretInAuthURL", leakErr)
	}

	leakClaimInURL.Store(false)

	started, err := client.StartClientCustody(context.Background(), grantclient.StartRequest{
		Mode:           grantseal.ModeClient,
		Provider:       Google,
		OwnerPublicKey: testFixedSlice(0x66, grantseal.PublicKeySize),
	})
	if err != nil {
		t.Fatalf("StartClientCustody: %v", err)
	}

	if len(started.GrantID) != grantseal.IDSize || len(started.ClaimSecret) != 32 {
		t.Fatalf("unexpected StartResponse: %+v", started)
	}

	// Claim: 202 pending -> 200 ready -> 410 gone.
	_, pending, err := client.ClaimClientCustody(context.Background(), grantclient.ClaimRequest{GrantID: grantID, ClaimSecret: claimTok})
	if err != nil || !pending {
		t.Fatalf("claim 1 = (pending=%v, err=%v), want (true, nil)", pending, err)
	}

	claimed, pending, err := client.ClaimClientCustody(context.Background(), grantclient.ClaimRequest{GrantID: grantID, ClaimSecret: claimTok})
	if err != nil || pending || claimed.Generation != 1 {
		t.Fatalf("claim 2 = (%+v, pending=%v, err=%v)", claimed, pending, err)
	}

	if _, _, goneErr := client.ClaimClientCustody(context.Background(), grantclient.ClaimRequest{GrantID: grantID, ClaimSecret: claimTok}); !errors.Is(goneErr, grantclient.ErrClaimGone) {
		t.Fatalf("claim 3 = %v, want ErrClaimGone", goneErr)
	}

	// Ack: recovery_offer_required maps cleanly to ErrRecoveryOfferRequired.
	ackRecovery.Store(true)
	hashBytes, _ := base64.RawURLEncoding.DecodeString(fakeHashB64)

	if _, recErr := client.AckClientCustody(context.Background(), grantclient.AckRequest{
		GrantID: grantID, Generation: 1, BlobHash: hashBytes, BindingHash: hashBytes, ClaimSecret: claimTok,
	}); !errors.Is(recErr, grantclient.ErrRecoveryOfferRequired) {
		t.Fatalf("ack recovery = %v, want ErrRecoveryOfferRequired", recErr)
	}

	ackRecovery.Store(false)

	ackResp, err := client.AckClientCustody(context.Background(), grantclient.AckRequest{
		GrantID: grantID, Generation: 1, BlobHash: hashBytes, BindingHash: hashBytes, ClaimSecret: claimTok,
	})
	if err != nil || ackResp.State != "current" || ackResp.WorkitGrant != "" {
		t.Fatalf("ack ok = (%+v, %v)", ackResp, err)
	}

	ackWithHandle.Store(true)

	ackHandleResp, err := client.AckClientCustody(context.Background(), grantclient.AckRequest{
		GrantID: grantID, Generation: 1, BlobHash: hashBytes, BindingHash: hashBytes, ClaimSecret: claimTok,
	})

	ackWithHandle.Store(false)

	if err != nil || ackHandleResp.WorkitGrant != "wg-ack-aaa" || ackHandleResp.WorkitGrantExpiresAt.IsZero() {
		t.Fatalf("ack with withheld handle = (%+v, %v)", ackHandleResp, err)
	}

	// ExecuteMCPWithGrant auto-initializes session and attaches Workit-Grant header ONLY to tools/call.
	execResp, err := client.ExecuteMCPWithGrant(context.Background(), "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`), "wg-handle-aaa")
	if err != nil || execResp.SessionID != "sess-aaa-1" {
		t.Fatalf("ExecuteMCPWithGrant = (%+v, %v)", execResp, err)
	}

	if got, _ := gotWorkitGrant.Load().(string); got != "wg-handle-aaa" {
		t.Fatalf("server received Workit-Grant = %q, want wg-handle-aaa", got)
	}

	// Delete grant expects 204; structured grant_not_found maps to ErrGrantNotFound; plain 404 does not.
	if err := client.DeleteClientCustodyGrant(context.Background(), grantID); err != nil {
		t.Fatalf("DeleteClientCustodyGrant: %v", err)
	}

	deleteMode.Store(1)

	if err := client.DeleteClientCustodyGrant(context.Background(), grantID); !errors.Is(err, grantclient.ErrGrantNotFound) {
		t.Fatalf("DeleteClientCustodyGrant(grant_not_found) = %v, want ErrGrantNotFound", err)
	}

	deleteMode.Store(2)

	if err := client.DeleteClientCustodyGrant(context.Background(), grantID); err == nil || errors.Is(err, grantclient.ErrGrantNotFound) {
		t.Fatalf("DeleteClientCustodyGrant(plain 404) = %v, want non-ErrGrantNotFound error", err)
	}
}
