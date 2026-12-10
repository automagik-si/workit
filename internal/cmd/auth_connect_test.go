package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keepapi "google.golang.org/api/keep/v1"

	"github.com/automagik-si/workit/internal/automagikid"
	"github.com/automagik-si/workit/internal/cloudconn"
	"github.com/automagik-si/workit/internal/googleauth"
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
