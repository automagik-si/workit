package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/automagik-si/workit/internal/mcp"
)

// testMCPMasterKeyHex is a synthetic 32-byte (64 hex chars) master key for tests,
// generated at init time so no static key-shaped literal lives in the source.
var testMCPMasterKeyHex = strings.Repeat("0123456789abcdef", 4)

// testMCPInvalidMasterKey decodes as base64 but not to 32 bytes, so it must be rejected.
var testMCPInvalidMasterKey = strings.Repeat("z", 8)

func TestMCPServe_FailsClosedWithoutOrInvalidMasterKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))

	t.Run("missing master key", func(t *testing.T) {
		t.Setenv("WK_MCP_MASTER_KEY", "")

		err := Execute([]string{"mcp", "serve", "--addr", "127.0.0.1:0"})
		if err == nil {
			t.Fatal("expected error when WK_MCP_MASTER_KEY is missing")
		}
		if !errors.Is(err, mcp.ErrInvalidMasterKey) {
			t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
		}
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit code 2, got %d", ExitCode(err))
		}
	})

	t.Run("invalid master key", func(t *testing.T) {
		t.Setenv("WK_MCP_MASTER_KEY", testMCPInvalidMasterKey)

		err := Execute([]string{"mcp", "serve", "--addr", "127.0.0.1:0"})
		if err == nil {
			t.Fatal("expected error when WK_MCP_MASTER_KEY is invalid")
		}
		if !errors.Is(err, mcp.ErrInvalidMasterKey) {
			t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
		}
	})
}

func TestMCPServe_BuildConfigFromFlagsAndEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)
	t.Setenv("WK_MCP_RESOURCE_URL", "https://mcp.example.com")
	t.Setenv("WK_MCP_ISSUER", "https://id.example.com/api/auth")
	t.Setenv("WK_MCP_WORKIT_CLIENT_ID", "custom-mcp-client")
	t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", "custom-mcp-secret")
	t.Setenv("WK_CLIENT_ID", "google-client-id")
	t.Setenv("WK_CLIENT_SECRET", "google-client-secret")
	t.Setenv("WK_M365_CLIENT_ID", "m365-client-id")
	t.Setenv("WK_M365_TENANT_ID", "m365-tenant-id")
	t.Setenv("WK_MCP_ALLOWED_ORIGINS", "https://app.example.com, https://admin.example.com")

	cmd := &MCPServeCmd{}
	cfg, dbPath, err := cmd.buildConfig(&RootFlags{ReadOnly: true})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}

	if cfg.Addr != ":8080" {
		t.Fatalf("Addr = %q, want :8080", cfg.Addr)
	}
	if cfg.ResourceURL != "https://mcp.example.com" || cfg.BaseURL != "https://mcp.example.com" {
		t.Fatalf("unexpected ResourceURL=%q BaseURL=%q", cfg.ResourceURL, cfg.BaseURL)
	}
	if cfg.UpstreamIssuer != "https://id.example.com/api/auth" {
		t.Fatalf("UpstreamIssuer = %q", cfg.UpstreamIssuer)
	}
	if cfg.UpstreamClientID != "custom-mcp-client" || cfg.UpstreamClientSecret != "custom-mcp-secret" {
		t.Fatalf("unexpected upstream client credentials: id=%q", cfg.UpstreamClientID)
	}
	if cfg.GoogleClientID != "google-client-id" || cfg.GoogleClientSecret != "google-client-secret" {
		t.Fatalf("unexpected Google credentials: id=%q", cfg.GoogleClientID)
	}
	if cfg.M365ClientID != "m365-client-id" || cfg.M365TenantID != "m365-tenant-id" {
		t.Fatalf("unexpected M365 credentials: id=%q tenant=%q", cfg.M365ClientID, cfg.M365TenantID)
	}
	if !cfg.ReadOnly {
		t.Fatal("expected ReadOnly=true")
	}
	if len(cfg.AllowedOrigins) != 2 || cfg.AllowedOrigins[0] != "https://app.example.com" {
		t.Fatalf("unexpected AllowedOrigins: %v", cfg.AllowedOrigins)
	}
	if !strings.HasSuffix(dbPath, filepath.Join("workit", "mcp_tokens.db")) {
		t.Fatalf("expected default dbPath in config dir, got %q", dbPath)
	}
}

func TestMCPServe_LiveHealthzAndProtectedResourceRoundtrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)

	dbPath := filepath.Join(t.TempDir(), "custom", "mcp_tokens.db")
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := &MCPServeCmd{
		Addr:             "127.0.0.1:0",
		ResourceURL:      "https://workit.automagik.si",
		Issuer:           "https://id.automagik.si/api/auth",
		DBPath:           dbPath,
		AppName:          "Workit MCP",
		SupportEmail:     "support@automagik.dev",
		OperatorName:     "Automagik",
		UpstreamClientID: "workit-mcp",
		onListen: func(addr net.Addr) {
			addrCh <- addr.String()
		},
	}

	go func() {
		errCh <- cmd.Run(ctx, &RootFlags{ReadOnly: true})
	}()

	var listenAddr string
	select {
	case listenAddr = <-addrCh:
	case runErr := <-errCh:
		t.Fatalf("server exited early: %v", runErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mcp server to listen")
	}

	base := "http://" + listenAddr
	httpClient := &http.Client{Timeout: 5 * time.Second}

	// 1. Verify /healthz.
	healthReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/healthz", nil)
	if err != nil {
		t.Fatalf("NewRequest healthz: %v", err)
	}
	healthResp, err := httpClient.Do(healthReq)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer func() { _ = healthResp.Body.Close() }()

	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", healthResp.StatusCode)
	}

	var healthPayload map[string]string
	if decErr := json.NewDecoder(healthResp.Body).Decode(&healthPayload); decErr != nil {
		t.Fatalf("decode /healthz: %v", decErr)
	}
	if healthPayload["status"] != "ok" {
		t.Fatalf("unexpected /healthz payload: %+v", healthPayload)
	}

	// 2. Verify /.well-known/oauth-protected-resource.
	prmReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/.well-known/oauth-protected-resource", nil)
	if err != nil {
		t.Fatalf("NewRequest prm: %v", err)
	}
	prmResp, err := httpClient.Do(prmReq)
	if err != nil {
		t.Fatalf("GET /.well-known/oauth-protected-resource: %v", err)
	}
	defer func() { _ = prmResp.Body.Close() }()

	if prmResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.well-known/oauth-protected-resource status = %d, want 200", prmResp.StatusCode)
	}

	var prm struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		ScopesSupported        []string `json:"scopes_supported"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}
	if decErr := json.NewDecoder(prmResp.Body).Decode(&prm); decErr != nil {
		t.Fatalf("decode protected resource metadata: %v", decErr)
	}
	if prm.Resource != "https://workit.automagik.si" {
		t.Fatalf("resource = %q, want https://workit.automagik.si", prm.Resource)
	}
	if len(prm.AuthorizationServers) < 2 || prm.AuthorizationServers[0] != "https://workit.automagik.si" || prm.AuthorizationServers[1] != "https://id.automagik.si/api/auth" {
		t.Fatalf("unexpected authorization_servers: %v", prm.AuthorizationServers)
	}
	if len(prm.ScopesSupported) != 2 || prm.ScopesSupported[0] != "workit:read" || prm.ScopesSupported[1] != "workit:write" {
		t.Fatalf("unexpected scopes_supported: %v", prm.ScopesSupported)
	}

	// 3. Trigger graceful shutdown via ctx.Done().
	cancel()

	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("expected clean shutdown, got: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}

func TestMCPServe_DryRunAndReadOnlyFlagAllowed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)

	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute([]string{"--json", "--dry-run", "--read-only", "mcp", "serve"}); err != nil {
				t.Fatalf("Execute mcp serve --dry-run --read-only: %v", err)
			}
		})
	})

	var payload struct {
		DryRun  bool           `json:"dry_run"`
		Op      string         `json:"op"`
		Request map[string]any `json:"request"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v\nout=%q", err, out)
	}
	if !payload.DryRun || payload.Op != "mcp.serve" {
		t.Fatalf("unexpected dry-run payload: %+v", payload)
	}
	if ro, ok := payload.Request["read_only"].(bool); !ok || !ro {
		t.Fatalf("expected read_only=true in dry-run request, got %+v", payload.Request)
	}
}

func TestMCPServerVersion(t *testing.T) {
	origVersion := version
	t.Cleanup(func() { version = origVersion })

	cases := []struct {
		buildVer string
		want     string
	}{
		{"", ""},
		{"dev", ""},
		{"0.12.0-dev", ""},
		{"v2.261214.4", "2.261214.4"},
		{"2.261214.5", "2.261214.5"},
	}

	for _, tc := range cases {
		version = tc.buildVer
		if got := mcpServerVersion(); got != tc.want {
			t.Errorf("mcpServerVersion() with version=%q = %q, want %q", tc.buildVer, got, tc.want)
		}
	}
}
