package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"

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

func runMCPServeDryRunJSON(t *testing.T, args ...string) map[string]any {
	t.Helper()

	fullArgs := append([]string{"--json", "--dry-run", "mcp", "serve"}, args...)
	out := captureStdout(t, func() {
		_ = captureStderr(t, func() {
			if err := Execute(fullArgs); err != nil {
				t.Fatalf("Execute(%v): %v", fullArgs, err)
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

	return payload.Request
}

func unsetEnvForTest(t *testing.T, keys ...string) {
	t.Helper()

	for _, key := range keys {
		prev, existed := os.LookupEnv(key)
		_ = os.Unsetenv(key)
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(key, prev)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

func TestMCPServe_ArtifactFlagsPrecedenceDryRunAndEphemeralValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)
	unsetEnvForTest(t, "WK_ARTIFACT_DIR", "WK_ARTIFACT_MAX_TOTAL_BYTES", "WK_MCP_REQUIRE_EPHEMERAL_ARTIFACTS")

	t.Run("db-sibling fallback and default max total bytes", func(t *testing.T) {
		tmpBase := t.TempDir()
		canonBase, err := filepath.EvalSymlinks(tmpBase)
		if err != nil {
			t.Fatalf("EvalSymlinks(%q): %v", tmpBase, err)
		}

		dbPath := filepath.Join(tmpBase, "state", "mcp_tokens.db")
		req := runMCPServeDryRunJSON(t, "--db-path", dbPath)

		wantDir := filepath.Clean(filepath.Join(canonBase, "state", "artifacts"))
		if got := req["artifact_dir"]; got != wantDir {
			t.Fatalf("artifact_dir = %v, want %q", got, wantDir)
		}
		if got := req["artifact_dir_source"]; got != "db-sibling" {
			t.Fatalf("artifact_dir_source = %v, want db-sibling", got)
		}
		if got, ok := req["artifact_max_total_bytes"].(float64); !ok || int64(got) != mcp.DefaultArtifactMaxTotalBytes {
			t.Fatalf("artifact_max_total_bytes = %v, want %d", req["artifact_max_total_bytes"], mcp.DefaultArtifactMaxTotalBytes)
		}
		if got, ok := req["require_ephemeral_artifacts"].(bool); !ok || got {
			t.Fatalf("require_ephemeral_artifacts = %v, want false", req["require_ephemeral_artifacts"])
		}
	})

	t.Run("in-memory DB fallback uses temp source", func(t *testing.T) {
		req := runMCPServeDryRunJSON(t, "--db-path", ":memory:")

		if got := req["artifact_dir"]; got != "" {
			t.Fatalf("artifact_dir = %v, want empty string", got)
		}
		if got := req["artifact_dir_source"]; got != "temp" {
			t.Fatalf("artifact_dir_source = %v, want temp", got)
		}
	})

	t.Run("WK_ARTIFACT_DIR env wins over db-sibling and expands tilde", func(t *testing.T) {
		t.Setenv("WK_ARTIFACT_DIR", "~/ephemeral-env/sub/..")
		dbPath := filepath.Join(t.TempDir(), "state", "mcp_tokens.db")

		req := runMCPServeDryRunJSON(t, "--db-path", dbPath)

		wantDir := filepath.Clean(filepath.Join(home, "ephemeral-env"))
		if got := req["artifact_dir"]; got != wantDir {
			t.Fatalf("artifact_dir = %v, want %q", got, wantDir)
		}
		if got := req["artifact_dir_source"]; got != "env" {
			t.Fatalf("artifact_dir_source = %v, want env", got)
		}
	})

	t.Run("artifact-dir flag wins over WK_ARTIFACT_DIR env", func(t *testing.T) {
		t.Setenv("WK_ARTIFACT_DIR", filepath.Join(t.TempDir(), "from-env"))
		flagDir := filepath.Join(t.TempDir(), "from-flag")

		req := runMCPServeDryRunJSON(t, "--artifact-dir", flagDir)

		if got := req["artifact_dir"]; got != filepath.Clean(flagDir) {
			t.Fatalf("artifact_dir = %v, want %q", got, filepath.Clean(flagDir))
		}
		if got := req["artifact_dir_source"]; got != "flag" {
			t.Fatalf("artifact_dir_source = %v, want flag", got)
		}
	})

	t.Run("artifact-max-total-bytes from env and flag override", func(t *testing.T) {
		t.Setenv("WK_ARTIFACT_MAX_TOTAL_BYTES", "50331648")
		reqEnv := runMCPServeDryRunJSON(t)
		if got, ok := reqEnv["artifact_max_total_bytes"].(float64); !ok || int64(got) != 50331648 {
			t.Fatalf("env artifact_max_total_bytes = %v, want 50331648", reqEnv["artifact_max_total_bytes"])
		}

		reqFlag := runMCPServeDryRunJSON(t, "--artifact-max-total-bytes", "67108864")
		if got, ok := reqFlag["artifact_max_total_bytes"].(float64); !ok || int64(got) != 67108864 {
			t.Fatalf("flag artifact_max_total_bytes = %v, want 67108864", reqFlag["artifact_max_total_bytes"])
		}
	})

	t.Run("negative artifact-max-total-bytes rejected cleanly", func(t *testing.T) {
		_ = captureStderr(t, func() {
			err := Execute([]string{"--dry-run", "mcp", "serve", "--artifact-max-total-bytes=-1"})
			if err == nil {
				t.Fatal("expected error for negative --artifact-max-total-bytes")
			}
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
			}
		})

		t.Setenv("WK_ARTIFACT_MAX_TOTAL_BYTES", "-1024")
		_, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{})
		if err == nil {
			t.Fatal("expected buildConfig error for negative WK_ARTIFACT_MAX_TOTAL_BYTES")
		}
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
		}
	})

	t.Run("require-ephemeral-artifacts reports in dry-run when explicit dir provided", func(t *testing.T) {
		explicitDir := filepath.Join(t.TempDir(), "tmpfs-mount")
		req := runMCPServeDryRunJSON(
			t,
			"--artifact-dir", explicitDir,
			"--artifact-max-total-bytes", "33554432",
			"--require-ephemeral-artifacts",
		)

		if got := req["artifact_dir"]; got != filepath.Clean(explicitDir) {
			t.Fatalf("artifact_dir = %v, want %q", got, filepath.Clean(explicitDir))
		}
		if got := req["artifact_dir_source"]; got != "flag" {
			t.Fatalf("artifact_dir_source = %v, want flag", got)
		}
		if got, ok := req["artifact_max_total_bytes"].(float64); !ok || int64(got) != 33554432 {
			t.Fatalf("artifact_max_total_bytes = %v, want 33554432", req["artifact_max_total_bytes"])
		}
		if got, ok := req["require_ephemeral_artifacts"].(bool); !ok || !got {
			t.Fatalf("require_ephemeral_artifacts = %v, want true", req["require_ephemeral_artifacts"])
		}
	})

	t.Run("require-ephemeral-artifacts rejects missing explicit dir without falling back to db-sibling", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "state", "mcp_tokens.db")
		_ = captureStderr(t, func() {
			err := Execute([]string{"--dry-run", "mcp", "serve", "--db-path", dbPath, "--require-ephemeral-artifacts"})
			if err == nil {
				t.Fatal("expected error when --require-ephemeral-artifacts is set without --artifact-dir/WK_ARTIFACT_DIR")
			}
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
			}
		})

		t.Setenv("WK_MCP_REQUIRE_EPHEMERAL_ARTIFACTS", "true")
		_, _, err := (&MCPServeCmd{DBPath: dbPath}).buildConfig(&RootFlags{})
		if err == nil {
			t.Fatal("expected buildConfig error when WK_MCP_REQUIRE_EPHEMERAL_ARTIFACTS=true without WK_ARTIFACT_DIR")
		}
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
		}
	})

	t.Run("require-ephemeral-artifacts fails closed on startup for non-tmpfs directory", func(t *testing.T) {
		nonTmpfsDir := filepath.Join(t.TempDir(), "plain-dir")
		if err := os.MkdirAll(nonTmpfsDir, 0o700); err != nil {
			t.Fatalf("mkdir nonTmpfsDir: %v", err)
		}
		if err := os.Chmod(nonTmpfsDir, 0o700); err != nil {
			t.Fatalf("chmod nonTmpfsDir: %v", err)
		}

		cmd := &MCPServeCmd{
			Addr:                      "127.0.0.1:0",
			DBPath:                    ":memory:",
			ArtifactDir:               nonTmpfsDir,
			RequireEphemeralArtifacts: true,
		}

		err := cmd.Run(context.Background(), &RootFlags{ReadOnly: true})
		if err == nil {
			t.Fatal("expected startup error for non-tmpfs directory when RequireEphemeralArtifacts=true")
		}
		if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
			t.Fatalf("expected artifact_ephemeral_required error, got %v", err)
		}

		entries, readErr := os.ReadDir(nonTmpfsDir)
		if readErr != nil {
			t.Fatalf("readdir nonTmpfsDir: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected failed ephemeral preflight to leave dir untouched, found %d entries", len(entries))
		}
	})

	t.Run("dry-run never creates db parent directory", func(t *testing.T) {
		absentParent := filepath.Join(t.TempDir(), "never-created-parent")
		dbPath := filepath.Join(absentParent, "mcp_tokens.db")

		_ = runMCPServeDryRunJSON(t, "--db-path", dbPath)

		if _, statErr := os.Stat(absentParent); !os.IsNotExist(statErr) {
			t.Fatalf("expected --dry-run to not create %q, statErr=%v", absentParent, statErr)
		}
	})

	t.Run("require-ephemeral-artifacts rejects overlapping absent artifact dir without creating dir or db", func(t *testing.T) {
		absentDir := filepath.Join(t.TempDir(), "absent-ephemeral")
		overlapDB := filepath.Join(absentDir, "token.db")

		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", absentDir,
				"--db-path", overlapDB,
			})
			if err == nil {
				t.Fatal("expected error for absent overlapping --artifact-dir/--db-path with --require-ephemeral-artifacts")
			}
			if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
				t.Fatalf("expected artifact_ephemeral_required error, got %v", err)
			}
		})

		if _, statErr := os.Stat(absentDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected absent dir %q to remain absent after error, statErr=%v", absentDir, statErr)
		}
	})

	t.Run("require-ephemeral-artifacts validates dir before creating separate db parent or touching existing non-tmpfs dir", func(t *testing.T) {
		nonTmpfsDir := filepath.Join(t.TempDir(), "existing-non-tmpfs")
		if err := os.MkdirAll(nonTmpfsDir, 0o700); err != nil {
			t.Fatalf("mkdir nonTmpfsDir: %v", err)
		}
		if err := os.Chmod(nonTmpfsDir, 0o700); err != nil {
			t.Fatalf("chmod nonTmpfsDir: %v", err)
		}

		// Case 1: overlapping DB inside existing non-tmpfs dir leaves dir untouched.
		overlapDB := filepath.Join(nonTmpfsDir, "token.db")
		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", nonTmpfsDir,
				"--db-path", overlapDB,
			})
			if err == nil {
				t.Fatal("expected error for existing non-tmpfs overlapping path")
			}
		})

		entries, readErr := os.ReadDir(nonTmpfsDir)
		if readErr != nil {
			t.Fatalf("readdir nonTmpfsDir: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected existing non-tmpfs dir untouched after overlap rejection, found %d entries", len(entries))
		}

		// Case 2: separate absent DB parent must NOT be created when ephemeral preflight fails.
		separateDBParent := filepath.Join(t.TempDir(), "separate-db-state")
		separateDB := filepath.Join(separateDBParent, "token.db")
		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", nonTmpfsDir,
				"--db-path", separateDB,
			})
			if err == nil {
				t.Fatal("expected error for non-tmpfs artifact dir with separate db")
			}
			if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
				t.Fatalf("expected artifact_ephemeral_required error, got %v", err)
			}
		})

		if _, statErr := os.Stat(separateDBParent); !os.IsNotExist(statErr) {
			t.Fatalf("expected separate db parent %q to remain absent after failed ephemeral preflight, statErr=%v", separateDBParent, statErr)
		}

		entries, readErr = os.ReadDir(nonTmpfsDir)
		if readErr != nil {
			t.Fatalf("readdir nonTmpfsDir: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected existing non-tmpfs dir untouched after preflight rejection, found %d entries", len(entries))
		}
	})

	t.Run("SQLite URI DSNs resolve cleanly without creating literal file: dirs", func(t *testing.T) {
		wd := t.TempDir()
		t.Chdir(wd)

		// 1. file::memory:?cache=shared resolves as in-memory (temp artifact source).
		reqMem := runMCPServeDryRunJSON(t, "--db-path", "file::memory:?cache=shared")
		if got := reqMem["artifact_dir"]; got != "" {
			t.Fatalf("artifact_dir = %v, want empty string for file::memory:?cache=shared", got)
		}
		if got := reqMem["artifact_dir_source"]; got != "temp" {
			t.Fatalf("artifact_dir_source = %v, want temp for file::memory:?cache=shared", got)
		}
		if _, statErr := os.Stat(filepath.Join(wd, "file:")); !os.IsNotExist(statErr) {
			t.Fatalf("unexpected literal file: directory created in cwd, statErr=%v", statErr)
		}

		// 2. file:///abs/path.db resolves its real sibling directory cleanly.
		tmpStateBase := t.TempDir()
		canonStateBase, err := filepath.EvalSymlinks(tmpStateBase)
		if err != nil {
			t.Fatalf("EvalSymlinks(%q): %v", tmpStateBase, err)
		}

		absStateDir := filepath.Join(tmpStateBase, "uri-state")
		uriDB := "file://" + filepath.ToSlash(filepath.Join(absStateDir, "mcp_tokens.db")) + "?cache=shared"
		reqURI := runMCPServeDryRunJSON(t, "--db-path", uriDB)
		wantSibling := filepath.Clean(filepath.Join(canonStateBase, "uri-state", "artifacts"))
		if got := reqURI["artifact_dir"]; got != wantSibling {
			t.Fatalf("artifact_dir = %v, want %q for file URI", got, wantSibling)
		}
		if got := reqURI["artifact_dir_source"]; got != "db-sibling" {
			t.Fatalf("artifact_dir_source = %v, want db-sibling for file URI", got)
		}
		if _, statErr := os.Stat(filepath.Join(wd, "file:")); !os.IsNotExist(statErr) {
			t.Fatalf("unexpected literal file: directory created in cwd for file URI, statErr=%v", statErr)
		}
		if _, statErr := os.Stat(absStateDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected dry-run not to create %q, statErr=%v", absStateDir, statErr)
		}
	})

	t.Run("artifact-max-total-bytes uses strict base-10 across Kong and direct struct paths", func(t *testing.T) {
		cases := []struct {
			raw     string
			want    int64
			wantErr bool
		}{
			{raw: "0100", want: 100},
			{raw: "0", want: mcp.DefaultArtifactMaxTotalBytes},
			{raw: "50331648", want: 50331648},
			{raw: "0x10", wantErr: true},
			{raw: "-1", wantErr: true},
		}

		for _, tc := range cases {
			t.Run("kong-flag-"+tc.raw, func(t *testing.T) {
				unsetEnvForTest(t, "WK_ARTIFACT_MAX_TOTAL_BYTES")

				if tc.wantErr {
					_ = captureStderr(t, func() {
						err := Execute([]string{"--dry-run", "mcp", "serve", "--artifact-max-total-bytes=" + tc.raw})
						if err == nil {
							t.Fatalf("expected error for --artifact-max-total-bytes=%s", tc.raw)
						}
						if ExitCode(err) != 2 {
							t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
						}
					})
					return
				}

				req := runMCPServeDryRunJSON(t, "--artifact-max-total-bytes="+tc.raw)
				if got, ok := req["artifact_max_total_bytes"].(float64); !ok || int64(got) != tc.want {
					t.Fatalf("kong flag %q -> artifact_max_total_bytes = %v, want %d", tc.raw, req["artifact_max_total_bytes"], tc.want)
				}
			})

			t.Run("kong-env-"+tc.raw, func(t *testing.T) {
				t.Setenv("WK_ARTIFACT_MAX_TOTAL_BYTES", tc.raw)

				if tc.wantErr {
					_ = captureStderr(t, func() {
						err := Execute([]string{"--dry-run", "mcp", "serve"})
						if err == nil {
							t.Fatalf("expected error for WK_ARTIFACT_MAX_TOTAL_BYTES=%s", tc.raw)
						}
						if ExitCode(err) != 2 {
							t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
						}
					})
					return
				}

				req := runMCPServeDryRunJSON(t)
				if got, ok := req["artifact_max_total_bytes"].(float64); !ok || int64(got) != tc.want {
					t.Fatalf("kong env %q -> artifact_max_total_bytes = %v, want %d", tc.raw, req["artifact_max_total_bytes"], tc.want)
				}
			})

			t.Run("direct-struct-env-"+tc.raw, func(t *testing.T) {
				t.Setenv("WK_ARTIFACT_MAX_TOTAL_BYTES", tc.raw)

				cfg, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{})
				if tc.wantErr {
					if err == nil {
						t.Fatalf("expected buildConfig error for WK_ARTIFACT_MAX_TOTAL_BYTES=%s", tc.raw)
					}
					if ExitCode(err) != 2 {
						t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
					}
					return
				}

				if err != nil {
					t.Fatalf("buildConfig(%q): %v", tc.raw, err)
				}
				if cfg.ArtifactMaxTotalBytes != tc.want {
					t.Fatalf("direct struct %q -> ArtifactMaxTotalBytes = %d, want %d", tc.raw, cfg.ArtifactMaxTotalBytes, tc.want)
				}
			})
		}
	})

	t.Run("require-ephemeral-artifacts rejects symlink alias pointing to artifact dir with missing nested DB subdirs", func(t *testing.T) {
		base := t.TempDir()
		artDir := filepath.Join(base, "real-artifacts")
		if err := os.MkdirAll(artDir, 0o700); err != nil {
			t.Fatalf("mkdir artDir: %v", err)
		}

		aliasPath := filepath.Join(base, "alias-to-artifacts")
		if err := os.Symlink(artDir, aliasPath); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}

		nestedMissingDB := filepath.Join(aliasPath, "nested", "missing", "token.db")
		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", artDir,
				"--db-path", nestedMissingDB,
			})
			if err == nil {
				t.Fatal("expected overlap error for symlink alias with missing nested DB subdir")
			}
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit code 2, got %d (%v)", ExitCode(err), err)
			}
			if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
				t.Fatalf("expected artifact_ephemeral_required error, got %v", err)
			}
		})

		if _, statErr := os.Stat(filepath.Join(artDir, "nested")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected nested dir inside artifact dir to remain absent, statErr=%v", statErr)
		}

		// Also verify a dangling symlink to an absent artifact dir is caught.
		absentArtDir := filepath.Join(base, "absent-artifacts")
		danglingAlias := filepath.Join(base, "dangling-alias")
		if err := os.Symlink(absentArtDir, danglingAlias); err != nil {
			t.Fatalf("create dangling symlink: %v", err)
		}

		danglingDB := filepath.Join(danglingAlias, "nested", "token.db")
		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", absentArtDir,
				"--db-path", danglingDB,
			})
			if err == nil {
				t.Fatal("expected overlap error for dangling symlink alias to absent artifact dir")
			}
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit code 2 for dangling alias, got %d (%v)", ExitCode(err), err)
			}
			if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
				t.Fatalf("expected artifact_ephemeral_required for dangling alias, got %v", err)
			}
		})
		// Also verify symlink + parent traversal ("alias/../tokens.db",
		// "file:alias/../tokens2.db", and dangling symlink targeting
		// "alias/../pending") resolve symlinks before collapsing "..".
		wd := t.TempDir()
		t.Chdir(wd)

		ephemeralDir := filepath.Join(wd, "artifacts")
		if err := os.MkdirAll(filepath.Join(ephemeralDir, "subdir"), 0o700); err != nil {
			t.Fatalf("mkdir artifacts/subdir: %v", err)
		}

		if err := os.Symlink(filepath.Join("artifacts", "subdir"), filepath.Join(wd, "alias")); err != nil {
			t.Fatalf("symlink alias -> artifacts/subdir: %v", err)
		}

		if err := os.Symlink("alias/../pending", filepath.Join(wd, "dangling-pending")); err != nil {
			t.Fatalf("symlink dangling-pending -> alias/../pending: %v", err)
		}

		for _, tc := range []struct {
			name   string
			dbPath string
		}{
			{name: "plain alias/../tokens.db", dbPath: "alias/../tokens.db"},
			{name: "uri file:alias/../tokens2.db", dbPath: "file:alias/../tokens2.db"},
			{name: "dangling symlink targeting alias/../pending", dbPath: "dangling-pending"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_ = captureStderr(t, func() {
					err := Execute([]string{
						"mcp", "serve",
						"--addr", "127.0.0.1:0",
						"--require-ephemeral-artifacts",
						"--artifact-dir", ephemeralDir,
						"--db-path", tc.dbPath,
					})
					if err == nil {
						t.Fatalf("expected overlap error for %q", tc.dbPath)
					}
					if ExitCode(err) != 2 {
						t.Fatalf("expected exit code 2 for %q, got %d (%v)", tc.dbPath, ExitCode(err), err)
					}
					if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
						t.Fatalf("expected artifact_ephemeral_required for %q, got %v", tc.dbPath, err)
					}
				})
			})
		}

		// Conflicting URI modes must fail closed before opening or creating any file.
		conflictDSN := "file:" + filepath.Join(ephemeralDir, "b.db") + "?mode=memory&mode=rwc"
		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", ephemeralDir,
				"--db-path", conflictDSN,
			})
			if err == nil {
				t.Fatalf("expected error for conflicting SQLite URI modes %q", conflictDSN)
			}
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit code 2 for conflicting modes, got %d (%v)", ExitCode(err), err)
			}
		})

		if _, statErr := os.Stat(filepath.Join(ephemeralDir, "b.db")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected conflicting mode URI not to create b.db, statErr=%v", statErr)
		}

		// Plain leading-"?" filename inside artifact dir must be overlap-rejected.
		t.Chdir(ephemeralDir)
		_ = captureStderr(t, func() {
			err := Execute([]string{
				"mcp", "serve",
				"--addr", "127.0.0.1:0",
				"--require-ephemeral-artifacts",
				"--artifact-dir", ephemeralDir,
				"--db-path", "?tokens.db",
			})
			if err == nil {
				t.Fatal("expected overlap error for plain ?tokens.db inside artifact dir")
			}
			if ExitCode(err) != 2 {
				t.Fatalf("expected exit code 2 for ?tokens.db overlap, got %d (%v)", ExitCode(err), err)
			}
			if !strings.Contains(err.Error(), "artifact_ephemeral_required") {
				t.Fatalf("expected artifact_ephemeral_required for ?tokens.db, got %v", err)
			}
		})

		if _, statErr := os.Stat(filepath.Join(ephemeralDir, "?tokens.db")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected ?tokens.db not to be created inside artifact dir, statErr=%v", statErr)
		}
	})

	t.Run("plain filename mode=memory.db classifies as disk file matching SQLite PRAGMA database_list", func(t *testing.T) {
		wd := t.TempDir()
		t.Chdir(wd)

		if err := os.MkdirAll(filepath.Join(wd, "target", "subdir"), 0o700); err != nil {
			t.Fatalf("mkdir target/subdir: %v", err)
		}

		if err := os.Symlink(filepath.Join("target", "subdir"), filepath.Join(wd, "alias")); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}

		// 1. CLI dry-run treats plain filename "mode=memory.db" as a disk DB (db-sibling artifact dir).
		req := runMCPServeDryRunJSON(t, "--db-path", "mode=memory.db")
		if got := req["artifact_dir_source"]; got != "db-sibling" {
			t.Fatalf("artifact_dir_source = %v, want db-sibling for plain mode=memory.db", got)
		}

		canonWD, err := filepath.EvalSymlinks(wd)
		if err != nil {
			t.Fatalf("EvalSymlinks(%q): %v", wd, err)
		}

		wantSibling := filepath.Clean(filepath.Join(canonWD, "artifacts"))
		if got := req["artifact_dir"]; got != wantSibling {
			t.Fatalf("artifact_dir = %v, want %q for plain mode=memory.db", got, wantSibling)
		}

		// 2. Cross-check ResolveSQLiteDBPath + resolveCanonicalWithMissingTail
		// against real SQLiteTokenStore + PRAGMA database_list and 0600 perms.
		masterKey, keyErr := mcp.ParseMasterKey(testMCPMasterKeyHex)
		if keyErr != nil {
			t.Fatalf("ParseMasterKey: %v", keyErr)
		}

		cases := []struct {
			dsn        string
			wantMemory bool
		}{
			{dsn: "mode=memory.db", wantMemory: false},
			{dsn: "file:mode=memory.db", wantMemory: false},
			{dsn: "?tokens.db", wantMemory: false},
			{dsn: "alias/../tokens.db", wantMemory: false},
			{dsn: "file:alias/../tokens2.db", wantMemory: false},
			{dsn: ":memory:", wantMemory: true},
			{dsn: "file::memory:?cache=shared", wantMemory: true},
			{dsn: "file:named_mem.db?mode=memory&cache=shared", wantMemory: true},
		}

		for _, tc := range cases {
			diskPath, inMemory, resolveErr := mcp.ResolveSQLiteDBPath(tc.dsn)
			if resolveErr != nil {
				t.Fatalf("ResolveSQLiteDBPath(%q): %v", tc.dsn, resolveErr)
			}

			if inMemory != tc.wantMemory {
				t.Fatalf("ResolveSQLiteDBPath(%q) inMemory=%t, want %t (diskPath=%q)", tc.dsn, inMemory, tc.wantMemory, diskPath)
			}

			var wantCanon string
			if !tc.wantMemory {
				var canonErr error
				wantCanon, canonErr = resolveCanonicalWithMissingTail(diskPath)
				if canonErr != nil {
					t.Fatalf("resolveCanonicalWithMissingTail(%q): %v", diskPath, canonErr)
				}
			}

			store, openErr := mcp.NewSQLiteTokenStore(context.Background(), tc.dsn, masterKey)
			if openErr != nil {
				t.Fatalf("NewSQLiteTokenStore(%q): %v", tc.dsn, openErr)
			}

			var (
				seq      int
				dbName   string
				filePath string
			)

			scanErr := store.DB().QueryRowContext(context.Background(), `PRAGMA database_list;`).Scan(&seq, &dbName, &filePath)
			_ = store.Close()

			if scanErr != nil {
				t.Fatalf("PRAGMA database_list(%q): %v", tc.dsn, scanErr)
			}

			sqliteIsMemory := filePath == ""
			if sqliteIsMemory != inMemory {
				t.Fatalf("DSN %q classification mismatch: ResolveSQLiteDBPath inMemory=%t, SQLite PRAGMA database_list file=%q",
					tc.dsn, inMemory, filePath)
			}

			if !tc.wantMemory {
				gotCanon, evalErr := filepath.EvalSymlinks(filePath)
				if evalErr != nil {
					t.Fatalf("EvalSymlinks(%q): %v", filePath, evalErr)
				}
				if wantCanon != gotCanon {
					t.Fatalf("DSN %q resolved canonical path %q != SQLite file %q (canon %q)",
						tc.dsn, wantCanon, filePath, gotCanon)
				}

				info, statErr := os.Stat(gotCanon)
				if statErr != nil {
					t.Fatalf("stat %q: %v", gotCanon, statErr)
				}
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Fatalf("DSN %q file %q mode = %o, want 0600", tc.dsn, gotCanon, perm)
				}
			}
		}
	})

	t.Run("default db-sibling artifact dir resolves symlinks before parent collapse in dry-run and startup", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			dbPath string
			dbFile string
		}{
			{name: "plain alias/../tokens.db", dbPath: "alias/../tokens.db", dbFile: "tokens.db"},
			{name: "uri file:alias/../tokens2.db", dbPath: "file:alias/../tokens2.db", dbFile: "tokens2.db"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wd := t.TempDir()
				t.Chdir(wd)

				targetDir := filepath.Join(wd, "target")
				if err := os.MkdirAll(filepath.Join(targetDir, "subdir"), 0o700); err != nil {
					t.Fatalf("mkdir target/subdir: %v", err)
				}

				if err := os.Symlink(filepath.Join("target", "subdir"), filepath.Join(wd, "alias")); err != nil {
					t.Skipf("symlink creation unavailable: %v", err)
				}

				canonTarget, err := filepath.EvalSymlinks(targetDir)
				if err != nil {
					t.Fatalf("EvalSymlinks(target): %v", err)
				}

				wantArtifactDir := filepath.Clean(filepath.Join(canonTarget, "artifacts"))

				// 1. Dry-run must resolve alias before collapsing ".." and report <target>/artifacts.
				req := runMCPServeDryRunJSON(t, "--db-path", tc.dbPath)
				if got := req["artifact_dir"]; got != wantArtifactDir {
					t.Fatalf("dry-run artifact_dir = %v, want %q", got, wantArtifactDir)
				}

				if got := req["artifact_dir_source"]; got != "db-sibling" {
					t.Fatalf("dry-run artifact_dir_source = %v, want db-sibling", got)
				}

				if _, statErr := os.Stat(wantArtifactDir); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("expected dry-run not to create %q, statErr=%v", wantArtifactDir, statErr)
				}

				if _, statErr := os.Stat(filepath.Join(wd, "artifacts")); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("expected dry-run not to create ./artifacts, statErr=%v", statErr)
				}

				// 2. Startup must create both the SQLite DB and the artifact store under <target>/.
				addrCh := make(chan string, 1)
				errCh := make(chan error, 1)

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				cmd := &MCPServeCmd{
					Addr:   "127.0.0.1:0",
					DBPath: tc.dbPath,
					onListen: func(addr net.Addr) {
						addrCh <- addr.String()
					},
				}

				go func() {
					errCh <- cmd.Run(ctx, &RootFlags{ReadOnly: true})
				}()

				select {
				case <-addrCh:
				case runErr := <-errCh:
					t.Fatalf("server exited early for %q: %v", tc.dbPath, runErr)
				case <-time.After(5 * time.Second):
					cancel()
					t.Fatalf("timed out waiting for mcp server startup for %q", tc.dbPath)
				}

				if _, statErr := os.Stat(filepath.Join(canonTarget, tc.dbFile)); statErr != nil {
					cancel()
					t.Fatalf("expected SQLite DB at %q: %v", filepath.Join(canonTarget, tc.dbFile), statErr)
				}

				if _, statErr := os.Stat(filepath.Join(wantArtifactDir, ".workit-artifact-store-v1")); statErr != nil {
					cancel()
					t.Fatalf("expected artifact store marker in %q: %v", wantArtifactDir, statErr)
				}

				if _, statErr := os.Stat(filepath.Join(wantArtifactDir, ".workit-artifacts.lock")); statErr != nil {
					cancel()
					t.Fatalf("expected artifact store lock in %q: %v", wantArtifactDir, statErr)
				}

				if _, statErr := os.Stat(filepath.Join(wd, "artifacts")); !errors.Is(statErr, os.ErrNotExist) {
					cancel()
					t.Fatalf("expected ./artifacts to remain absent, statErr=%v", statErr)
				}

				if _, statErr := os.Stat(filepath.Join(wd, tc.dbFile)); !errors.Is(statErr, os.ErrNotExist) {
					cancel()
					t.Fatalf("expected ./%s to remain absent, statErr=%v", tc.dbFile, statErr)
				}

				cancel()

				select {
				case runErr := <-errCh:
					if runErr != nil {
						t.Fatalf("expected clean shutdown for %q, got %v", tc.dbPath, runErr)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out waiting for shutdown for %q", tc.dbPath)
				}
			})
		}
	})
}

func unsetPhase2MCPFlagEnvs(t *testing.T) {
	t.Helper()

	unsetEnvForTest(
		t,
		"WK_MCP_ENABLE_CLIENT_CUSTODY",
		"WK_MCP_CUSTODY_ENVIRONMENT",
		"WK_MCP_CUSTODY_DEFAULT_MODE",
		"WK_MCP_CUSTODY_SEALED_ONLY",
		"WK_MCP_ENABLE_BROWSER_VAULT",
		"WK_MCP_ENABLE_DELEGATED_LEASES",
		"WK_MCP_ENABLE_DELEGATED_LEASE_WRITES",
		"WK_MCP_VAULT_RP_ID",
		"WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL",
		"WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL",
		"WK_MCP_WORKIT_CLIENT_ID",
		"WK_MCP_WORKIT_CLIENT_SECRET",
		"WK_MCP_GUEST_SIGNER_KEY",
		"WK_MCP_GUEST_SIGNER_ID",
		"WK_MCP_GUEST_TRUST_KEYS",
	)
}

func newTestGuestSignerMaterial(t *testing.T) (privB64, signerID, trustSpec string) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate guest signer key: %v", err)
	}

	signerID = "guest-signer-test-1"
	privB64 = base64.RawURLEncoding.EncodeToString(priv.Seed())
	trustSpec = base64.RawURLEncoding.EncodeToString([]byte(signerID)) + "=" + base64.RawURLEncoding.EncodeToString(pub)

	return privB64, signerID, trustSpec
}

func TestMCPServe_Phase2CustodyVaultAndLeaseFlags(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)
	unsetPhase2MCPFlagEnvs(t)

	guestKey, guestID, guestTrust := newTestGuestSignerMaterial(t)
	upstreamSecret := newSyntheticSecret(t, "upstream")

	t.Run("default zero-config keeps all Phase 2 switches disabled and shared custody", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)

		cfg, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{})
		if err != nil {
			t.Fatalf("buildConfig default: %v", err)
		}

		if cfg.EnableClientCustody || cfg.EnableBrowserVault || cfg.EnableDelegatedLeases || cfg.EnableDelegatedLeaseWrites {
			t.Fatalf("expected all Phase 2 enable flags false by default, got client=%t vault=%t leases=%t leaseWrites=%t",
				cfg.EnableClientCustody, cfg.EnableBrowserVault, cfg.EnableDelegatedLeases, cfg.EnableDelegatedLeaseWrites)
		}
		if cfg.CustodyPolicy.EffectiveDefaultMode() != mcp.CustodyShared {
			t.Fatalf("EffectiveDefaultMode = %q, want %q", cfg.CustodyPolicy.EffectiveDefaultMode(), mcp.CustodyShared)
		}
		if cfg.CustodyPolicy.SealedOnly {
			t.Fatal("expected CustodyPolicy.SealedOnly=false by default")
		}
		if cfg.VaultRPID != "" || cfg.UpstreamPasskeyLookupURL != "" || cfg.UpstreamPasskeyCounterURL != "" {
			t.Fatalf("expected empty vault overrides by default, got rpid=%q lookup=%q counter=%q",
				cfg.VaultRPID, cfg.UpstreamPasskeyLookupURL, cfg.UpstreamPasskeyCounterURL)
		}

		req := runMCPServeDryRunJSON(t)
		if req["custody_default_mode"] != string(mcp.CustodyShared) {
			t.Fatalf("dry-run custody_default_mode = %v, want shared", req["custody_default_mode"])
		}
		for _, boolKey := range []string{
			"custody_sealed_only",
			"enable_client_custody",
			"enable_browser_vault",
			"enable_delegated_leases",
			"enable_delegated_lease_writes",
		} {
			if got, ok := req[boolKey].(bool); !ok || got {
				t.Fatalf("dry-run %s = %v, want false", boolKey, req[boolKey])
			}
		}

		// Default NewServer must return 404 for /vault and /leases/v1/proposals.
		dbPath := filepath.Join(t.TempDir(), "default.db")
		store, storeErr := mcp.NewSQLiteTokenStore(context.Background(), dbPath, cfg.MasterKey)
		if storeErr != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", storeErr)
		}
		defer func() { _ = store.Close() }()

		cfg.TokenStore = store
		srv, srvErr := mcp.NewServer(cfg)
		if srvErr != nil {
			t.Fatalf("NewServer(default): %v", srvErr)
		}
		defer func() { _ = srv.Close() }()

		for _, tc := range []struct {
			method string
			path   string
		}{
			{method: http.MethodGet, path: "/vault"},
			{method: http.MethodPost, path: "/leases/v1/proposals"},
		} {
			rec := httptest.NewRecorder()
			reqHTTP := httptest.NewRequestWithContext(context.Background(), tc.method, "https://workit.automagik.si"+tc.path, nil)
			srv.Handler().ServeHTTP(rec, reqHTTP)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("default server %s %s status = %d, want 404", tc.method, tc.path, rec.Code)
			}
		}
	})

	t.Run("Tier 1A client custody with sealed-only via Kong flags and direct env fallback", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_GUEST_TRUST_KEYS", guestTrust)

		// Kong CLI flags.
		req := runMCPServeDryRunJSON(
			t,
			"--enable-client-custody",
			"--custody-default-mode", "CLIENT",
			"--custody-sealed-only",
			"--custody-environment", "staging",
		)
		if req["enable_client_custody"] != true {
			t.Fatalf("enable_client_custody = %v, want true", req["enable_client_custody"])
		}
		if req["custody_default_mode"] != string(mcp.CustodyClient) {
			t.Fatalf("custody_default_mode = %v, want client", req["custody_default_mode"])
		}
		if req["custody_sealed_only"] != true {
			t.Fatalf("custody_sealed_only = %v, want true", req["custody_sealed_only"])
		}
		if req["custody_environment"] != "staging" {
			t.Fatalf("custody_environment = %v, want staging", req["custody_environment"])
		}

		// Direct struct env fallback.
		t.Setenv("WK_MCP_ENABLE_CLIENT_CUSTODY", "true")
		t.Setenv("WK_MCP_CUSTODY_DEFAULT_MODE", "  Client  ")
		t.Setenv("WK_MCP_CUSTODY_SEALED_ONLY", "true")
		t.Setenv("WK_MCP_CUSTODY_ENVIRONMENT", "staging")

		cfg, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{})
		if err != nil {
			t.Fatalf("buildConfig Tier 1A env: %v", err)
		}
		if !cfg.EnableClientCustody || !cfg.CustodyPolicy.SealedOnly || cfg.CustodyPolicy.EffectiveDefaultMode() != mcp.CustodyClient {
			t.Fatalf("unexpected Tier 1A config: enable=%t policy=%+v", cfg.EnableClientCustody, cfg.CustodyPolicy)
		}
		if len(cfg.GuestSignerKey) != ed25519.PrivateKeySize || string(cfg.GuestSignerID) != guestID || len(cfg.GuestTrustSet) != 1 {
			t.Fatalf("unexpected guest signer wiring: keyLen=%d id=%q trustLen=%d", len(cfg.GuestSignerKey), string(cfg.GuestSignerID), len(cfg.GuestTrustSet))
		}
	})

	t.Run("Tier 1B browser vault via Kong flags and direct env fallback", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", upstreamSecret)

		const (
			rpID       = "vault.example.org"
			lookupURL  = "https://id.example.org/api/id/passkeys/v1/lookup"
			counterURL = "https://id.example.org/api/id/passkeys/v1/counter"
		)

		req := runMCPServeDryRunJSON(
			t,
			"--enable-browser-vault",
			"--custody-default-mode", "vault",
			"--custody-sealed-only",
			"--vault-rp-id", rpID,
			"--upstream-passkey-lookup-url", lookupURL,
			"--upstream-passkey-counter-url", counterURL,
		)
		if req["enable_browser_vault"] != true || req["custody_default_mode"] != "vault" || req["custody_sealed_only"] != true {
			t.Fatalf("unexpected Tier 1B dry-run payload: %+v", req)
		}
		if req["vault_rp_id"] != rpID || req["upstream_passkey_lookup_url"] != lookupURL || req["upstream_passkey_counter_url"] != counterURL {
			t.Fatalf("unexpected Tier 1B vault fields: %+v", req)
		}

		// Direct struct env fallback with explicit loopback HTTP passkey endpoints.
		t.Setenv("WK_MCP_ENABLE_BROWSER_VAULT", "true")
		t.Setenv("WK_MCP_CUSTODY_DEFAULT_MODE", "vault")
		t.Setenv("WK_MCP_CUSTODY_SEALED_ONLY", "true")
		t.Setenv("WK_MCP_VAULT_RP_ID", "localhost")
		t.Setenv("WK_MCP_UPSTREAM_PASSKEY_LOOKUP_URL", "http://127.0.0.1:8081/api/id/passkeys/v1/lookup")
		t.Setenv("WK_MCP_UPSTREAM_PASSKEY_COUNTER_URL", "http://[::1]:8081/api/id/passkeys/v1/counter")

		cfg, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{})
		if err != nil {
			t.Fatalf("buildConfig Tier 1B env: %v", err)
		}
		if !cfg.EnableBrowserVault || cfg.CustodyPolicy.EffectiveDefaultMode() != mcp.CustodyVault || !cfg.CustodyPolicy.SealedOnly {
			t.Fatalf("unexpected Tier 1B env config: vault=%t policy=%+v", cfg.EnableBrowserVault, cfg.CustodyPolicy)
		}
		if cfg.VaultRPID != "localhost" || cfg.UpstreamPasskeyLookupURL != "http://127.0.0.1:8081/api/id/passkeys/v1/lookup" || cfg.UpstreamPasskeyCounterURL != "http://[::1]:8081/api/id/passkeys/v1/counter" {
			t.Fatalf("unexpected Tier 1B loopback overrides: rpid=%q lookup=%q counter=%q", cfg.VaultRPID, cfg.UpstreamPasskeyLookupURL, cfg.UpstreamPasskeyCounterURL)
		}
	})

	t.Run("Tier 2 delegated leases read-only allowed with --read-only", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", upstreamSecret)
		t.Setenv("WK_MCP_ENABLE_BROWSER_VAULT", "true")
		t.Setenv("WK_MCP_ENABLE_DELEGATED_LEASES", "true")

		cfg, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{ReadOnly: true})
		if err != nil {
			t.Fatalf("buildConfig Tier 2 read-only: %v", err)
		}
		if !cfg.EnableBrowserVault || !cfg.EnableDelegatedLeases || cfg.EnableDelegatedLeaseWrites || !cfg.ReadOnly {
			t.Fatalf("unexpected Tier 2 read-only config: vault=%t leases=%t writes=%t ro=%t",
				cfg.EnableBrowserVault, cfg.EnableDelegatedLeases, cfg.EnableDelegatedLeaseWrites, cfg.ReadOnly)
		}

		// Also verify via Kong CLI with --read-only.
		out := captureStdout(t, func() {
			_ = captureStderr(t, func() {
				if execErr := Execute([]string{
					"--json", "--dry-run", "--read-only",
					"mcp", "serve",
					"--enable-browser-vault",
					"--enable-delegated-leases",
				}); execErr != nil {
					t.Fatalf("Execute Tier 2 read-only: %v", execErr)
				}
			})
		})
		var payload struct {
			Request map[string]any `json:"request"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if payload.Request["read_only"] != true || payload.Request["enable_delegated_leases"] != true || payload.Request["enable_delegated_lease_writes"] != false {
			t.Fatalf("unexpected dry-run payload: %+v", payload.Request)
		}
	})

	t.Run("Tier 2 delegated leases with writes builds real mcp.NewServer serving /vault and /leases/v1/proposals", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_GUEST_TRUST_KEYS", guestTrust)
		t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", upstreamSecret)

		dbPath := filepath.Join(t.TempDir(), "phase2.db")
		cmd := &MCPServeCmd{
			DBPath:                     dbPath,
			CustodyDefaultMode:         "vault",
			CustodySealedOnly:          true,
			EnableClientCustody:        true,
			EnableBrowserVault:         true,
			EnableDelegatedLeases:      true,
			EnableDelegatedLeaseWrites: true,
			VaultRPID:                  "automagik.si",
			UpstreamPasskeyLookupURL:   "https://id.automagik.si/api/id/passkeys/v1/lookup",
			UpstreamPasskeyCounterURL:  "https://id.automagik.si/api/id/passkeys/v1/counter",
		}

		cfg, resolvedDB, err := cmd.buildConfig(&RootFlags{ReadOnly: false})
		if err != nil {
			t.Fatalf("buildConfig full Phase 2: %v", err)
		}
		if !cfg.EnableClientCustody || !cfg.EnableBrowserVault || !cfg.EnableDelegatedLeases || !cfg.EnableDelegatedLeaseWrites {
			t.Fatalf("expected all Phase 2 flags enabled, got %+v", cfg)
		}

		store, err := mcp.NewSQLiteTokenStore(context.Background(), resolvedDB, cfg.MasterKey)
		if err != nil {
			t.Fatalf("NewSQLiteTokenStore: %v", err)
		}
		defer func() { _ = store.Close() }()

		cfg.TokenStore = store
		srv, err := mcp.NewServer(cfg)
		if err != nil {
			t.Fatalf("mcp.NewServer(full Phase 2): %v", err)
		}
		defer func() { _ = srv.Close() }()

		// 1. /vault serves isolated shell HTML with pinned SHA-384 CSP.
		vaultRec := httptest.NewRecorder()
		vaultReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://workit.automagik.si/vault", nil)
		srv.Handler().ServeHTTP(vaultRec, vaultReq)
		if vaultRec.Code != http.StatusOK {
			t.Fatalf("GET /vault status = %d, want 200 (body=%q)", vaultRec.Code, vaultRec.Body.String())
		}
		if csp := vaultRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sha384-") {
			t.Fatalf("GET /vault CSP = %q, want pinned sha384 hash", csp)
		}

		// 2. /leases/v1/proposals is mounted (returns 401 without bearer, not 404).
		leaseRec := httptest.NewRecorder()
		leaseReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://workit.automagik.si/leases/v1/proposals", strings.NewReader("{}"))
		srv.Handler().ServeHTTP(leaseRec, leaseReq)
		if leaseRec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /leases/v1/proposals without bearer status = %d, want 401", leaseRec.Code)
		}
	})

	t.Run("dry-run outputs new non-secret fields and leaks zero secrets", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_GUEST_TRUST_KEYS", guestTrust)
		t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", upstreamSecret)

		var stderr string
		stdout := captureStdout(t, func() {
			stderr = captureStderr(t, func() {
				if err := Execute([]string{
					"--json", "--dry-run",
					"mcp", "serve",
					"--enable-client-custody",
					"--enable-browser-vault",
					"--enable-delegated-leases",
					"--enable-delegated-lease-writes",
					"--custody-default-mode", "vault",
					"--custody-sealed-only",
					"--vault-rp-id", "automagik.si",
					"--upstream-passkey-lookup-url", "https://id.automagik.si/api/id/passkeys/v1/lookup",
					"--upstream-passkey-counter-url", "https://id.automagik.si/api/id/passkeys/v1/counter",
				}); err != nil {
					t.Fatalf("Execute full Phase 2 dry-run: %v", err)
				}
			})
		})

		var payload struct {
			DryRun  bool           `json:"dry_run"`
			Op      string         `json:"op"`
			Request map[string]any `json:"request"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("unmarshal dry-run JSON: %v\nstdout=%q", err, stdout)
		}
		if !payload.DryRun || payload.Op != "mcp.serve" {
			t.Fatalf("unexpected dry-run envelope: %+v", payload)
		}
		for k, want := range map[string]any{
			"custody_default_mode":          "vault",
			"custody_sealed_only":           true,
			"enable_client_custody":         true,
			"enable_browser_vault":          true,
			"enable_delegated_leases":       true,
			"enable_delegated_lease_writes": true,
			"vault_rp_id":                   "automagik.si",
			"upstream_passkey_lookup_url":   "https://id.automagik.si/api/id/passkeys/v1/lookup",
			"upstream_passkey_counter_url":  "https://id.automagik.si/api/id/passkeys/v1/counter",
		} {
			if payload.Request[k] != want {
				t.Fatalf("dry-run request[%q] = %#v, want %#v", k, payload.Request[k], want)
			}
		}

		for _, secret := range []string{testMCPMasterKeyHex, upstreamSecret, guestKey, guestID, guestTrust} {
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Fatalf("dry-run output leaked secret material")
			}
		}
	})
}

func TestMCPServe_Phase2FlagsFailClosedMatrix(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)
	unsetPhase2MCPFlagEnvs(t)

	guestKey, guestID, _ := newTestGuestSignerMaterial(t)
	upstreamSecret := newSyntheticSecret(t, "upstream")

	cases := []struct {
		name        string
		env         map[string]string
		args        []string
		globalArgs  []string
		wantContain string
	}{
		{
			name:        "invalid custody default mode",
			args:        []string{"--custody-default-mode", "bogus"},
			wantContain: "invalid custody policy",
		},
		{
			name:        "sealed-only with shared default mode",
			args:        []string{"--custody-sealed-only", "--custody-default-mode", "shared", "--enable-client-custody"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_GUEST_SIGNER_ID": guestID},
			wantContain: "sealed_only cannot use shared default mode",
		},
		{
			name:        "sealed-only without client custody or browser vault",
			args:        []string{"--custody-sealed-only"},
			wantContain: "--custody-sealed-only requires --enable-client-custody or --enable-browser-vault",
		},
		{
			name:        "custody default mode client without enable-client-custody",
			args:        []string{"--custody-default-mode", "client"},
			wantContain: `custody default mode "client" requires --enable-client-custody`,
		},
		{
			name:        "sealed-only with browser vault but default mode omitted (defaults to client)",
			args:        []string{"--custody-sealed-only", "--enable-browser-vault"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_GUEST_SIGNER_ID": guestID, "WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret},
			wantContain: `custody default mode "client" requires --enable-client-custody`,
		},
		{
			name:        "custody default mode vault without enable-browser-vault",
			args:        []string{"--custody-default-mode", "vault"},
			wantContain: `custody default mode "vault" requires --enable-browser-vault`,
		},
		{
			name:        "enable-browser-vault without guest signer key",
			args:        []string{"--enable-browser-vault"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_ID": guestID, "WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret},
			wantContain: "WK_MCP_GUEST_SIGNER_KEY",
		},
		{
			name:        "enable-browser-vault without guest signer id",
			args:        []string{"--enable-browser-vault"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret},
			wantContain: "WK_MCP_GUEST_SIGNER_ID",
		},
		{
			name:        "enable-browser-vault without upstream client secret",
			args:        []string{"--enable-browser-vault"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_GUEST_SIGNER_ID": guestID},
			wantContain: "--enable-browser-vault requires --upstream-client-id and WK_MCP_WORKIT_CLIENT_SECRET",
		},
		{
			name:        "enable-delegated-leases without enable-browser-vault",
			args:        []string{"--enable-delegated-leases"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_GUEST_SIGNER_ID": guestID, "WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret},
			wantContain: "--enable-delegated-leases requires --enable-browser-vault",
		},
		{
			name:        "enable-delegated-lease-writes without enable-delegated-leases",
			args:        []string{"--enable-browser-vault", "--enable-delegated-lease-writes"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_GUEST_SIGNER_ID": guestID, "WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret},
			wantContain: "--enable-delegated-lease-writes requires --enable-delegated-leases",
		},
		{
			name:        "enable-delegated-lease-writes combined with read-only",
			globalArgs:  []string{"--read-only"},
			args:        []string{"--enable-browser-vault", "--enable-delegated-leases", "--enable-delegated-lease-writes"},
			env:         map[string]string{"WK_MCP_GUEST_SIGNER_KEY": guestKey, "WK_MCP_GUEST_SIGNER_ID": guestID, "WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret},
			wantContain: "--enable-delegated-lease-writes cannot be combined with --read-only",
		},
		{
			name:        "non-https non-loopback passkey lookup url",
			args:        []string{"--upstream-passkey-lookup-url", "http://id.example.org/api/id/passkeys/v1/lookup"},
			wantContain: "--upstream-passkey-lookup-url",
		},
		{
			name:        "non-https non-loopback passkey counter url",
			args:        []string{"--upstream-passkey-counter-url", "http://id.example.org/api/id/passkeys/v1/counter"},
			wantContain: "--upstream-passkey-counter-url",
		},
		{
			name:        "passkey lookup url with userinfo",
			args:        []string{"--upstream-passkey-lookup-url", "https://user@id.example.org/lookup"},
			wantContain: "--upstream-passkey-lookup-url",
		},
		{
			name:        "passkey counter url with fragment",
			args:        []string{"--upstream-passkey-counter-url", "https://id.example.org/counter#frag"},
			wantContain: "--upstream-passkey-counter-url",
		},
		{
			name:        "passkey lookup url with ftp scheme",
			args:        []string{"--upstream-passkey-lookup-url", "ftp://id.example.org/lookup"},
			wantContain: "--upstream-passkey-lookup-url",
		},
		{
			name:        "vault-rp-id with scheme",
			args:        []string{"--vault-rp-id", "https://automagik.si"},
			wantContain: "--vault-rp-id",
		},
		{
			name:        "vault-rp-id with slash",
			args:        []string{"--vault-rp-id", "automagik.si/vault"},
			wantContain: "--vault-rp-id",
		},
		{
			name:        "vault-rp-id with whitespace",
			args:        []string{"--vault-rp-id", "automagik.si extra"},
			wantContain: "--vault-rp-id",
		},
		{
			name:        "vault-rp-id with control char",
			args:        []string{"--vault-rp-id", "automagik.si\x00"},
			wantContain: "--vault-rp-id",
		},
		{
			name:        "vault-rp-id with port",
			args:        []string{"--vault-rp-id", "automagik.si:443"},
			wantContain: "--vault-rp-id",
		},
		{
			name:        "vault-rp-id with empty label",
			args:        []string{"--vault-rp-id", "bad..example"},
			wantContain: "--vault-rp-id",
		},
		{
			name:        "passkey lookup url with query string",
			args:        []string{"--upstream-passkey-lookup-url", "https://id.example/api/id/passkeys/v1/lookup?token=TEST_CANARY"},
			wantContain: "--upstream-passkey-lookup-url",
		},
		{
			name:        "passkey counter url with query string",
			args:        []string{"--upstream-passkey-counter-url", "https://id.example/api/id/passkeys/v1/counter?token=TEST_CANARY"},
			wantContain: "--upstream-passkey-counter-url",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unsetPhase2MCPFlagEnvs(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			argv := append([]string{"--dry-run"}, tc.globalArgs...)
			argv = append(argv, "mcp", "serve")
			argv = append(argv, tc.args...)

			var err error
			var stderr string
			stdout := captureStdout(t, func() {
				stderr = captureStderr(t, func() {
					err = Execute(argv)
				})
			})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if ExitCode(err) != 2 {
				t.Fatalf("ExitCode = %d, want 2 (err=%v)", ExitCode(err), err)
			}
			if !strings.Contains(err.Error(), tc.wantContain) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantContain)
			}
			if strings.Contains(stdout, "TEST_CANARY") || strings.Contains(stderr, "TEST_CANARY") || strings.Contains(err.Error(), "TEST_CANARY") {
				t.Fatalf("canary leaked in output or error: stdout=%q stderr=%q err=%q", stdout, stderr, err.Error())
			}
		})
	}

	t.Run("invalid boolean env values rejected cleanly in Kong and direct struct paths", func(t *testing.T) {
		for _, envName := range []string{
			"WK_MCP_ENABLE_CLIENT_CUSTODY",
			"WK_MCP_CUSTODY_SEALED_ONLY",
			"WK_MCP_ENABLE_BROWSER_VAULT",
			"WK_MCP_ENABLE_DELEGATED_LEASES",
			"WK_MCP_ENABLE_DELEGATED_LEASE_WRITES",
		} {
			t.Run(envName, func(t *testing.T) {
				unsetPhase2MCPFlagEnvs(t)
				t.Setenv(envName, "notabool")

				// Direct struct path (!parsedByKong).
				_, _, directErr := (&MCPServeCmd{}).buildConfig(&RootFlags{})
				if directErr == nil {
					t.Fatalf("expected direct buildConfig error for %s=notabool", envName)
				}
				if ExitCode(directErr) != 2 {
					t.Fatalf("direct ExitCode = %d, want 2 (err=%v)", ExitCode(directErr), directErr)
				}
				if !strings.Contains(directErr.Error(), envName) {
					t.Fatalf("direct error = %q, want env name %q", directErr.Error(), envName)
				}

				// Kong CLI path.
				var kongErr error
				_ = captureStderr(t, func() {
					kongErr = Execute([]string{"--dry-run", "mcp", "serve"})
				})
				if kongErr == nil {
					t.Fatalf("expected Kong error for %s=notabool", envName)
				}
				if ExitCode(kongErr) != 2 {
					t.Fatalf("Kong ExitCode = %d, want 2 (err=%v)", ExitCode(kongErr), kongErr)
				}
			})
		}
	})
}

func TestMCPServe_Phase2BoolEnvParityWithKong(t *testing.T) {
	const testEnv = "WK_MCP_TEST_BOOL_PARITY"

	type kongProbe struct {
		Flag bool `name:"flag" env:"WK_MCP_TEST_BOOL_PARITY"`
	}

	inputs := []struct {
		name  string
		set   bool
		value string
	}{
		{name: "unset", set: false},
		{name: "empty", set: true, value: ""},
		{name: "true", set: true, value: "true"},
		{name: "TRUE", set: true, value: "TRUE"},
		{name: "false", set: true, value: "false"},
		{name: "FALSE", set: true, value: "FALSE"},
		{name: "1", set: true, value: "1"},
		{name: "0", set: true, value: "0"},
		{name: "yes", set: true, value: "yes"},
		{name: "YES", set: true, value: "YES"},
		{name: "no", set: true, value: "no"},
		{name: "NO", set: true, value: "NO"},
		{name: "t", set: true, value: "t"},
		{name: "f", set: true, value: "f"},
		{name: "T", set: true, value: "T"},
		{name: "F", set: true, value: "F"},
		{name: "leading space", set: true, value: " true"},
		{name: "trailing space", set: true, value: "true "},
		{name: "padded 1", set: true, value: " 1 "},
		{name: "on", set: true, value: "on"},
		{name: "off", set: true, value: "off"},
		{name: "notabool", set: true, value: "notabool"},
	}

	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnvForTest(t, testEnv)
			if tc.set {
				t.Setenv(testEnv, tc.value)
			}

			var probe kongProbe
			parser, err := kong.New(&probe)
			if err != nil {
				t.Fatalf("kong.New: %v", err)
			}
			_, kongErr := parser.Parse(nil)

			gotVal, gotErr := resolveBoolFlagEnv(false, false, testEnv)

			if (kongErr != nil) != (gotErr != nil) {
				t.Fatalf("value=%q (set=%v): kongErr=%v, resolveBoolFlagEnv err=%v", tc.value, tc.set, kongErr, gotErr)
			}
			if gotErr == nil && gotVal != probe.Flag {
				t.Fatalf("value=%q (set=%v): kong=%v, resolveBoolFlagEnv=%v", tc.value, tc.set, probe.Flag, gotVal)
			}
			if gotErr != nil && ExitCode(gotErr) != 2 {
				t.Fatalf("value=%q: resolveBoolFlagEnv ExitCode=%d, want 2 (err=%v)", tc.value, ExitCode(gotErr), gotErr)
			}
		})
	}
}

func TestMCPServe_Phase2RealStartupValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("WK_MCP_MASTER_KEY", testMCPMasterKeyHex)
	t.Setenv("WK_MCP_SECRETS_DIR", filepath.Join(home, "empty-secrets"))
	unsetPhase2MCPFlagEnvs(t)

	guestKey, guestID, _ := newTestGuestSignerMaterial(t)
	upstreamSecret := newSyntheticSecret(t, "upstream")

	masterKeyBytes, err := mcp.ParseMasterKey(testMCPMasterKeyHex)
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	masterKeyAsGuestSeed := base64.RawURLEncoding.EncodeToString(masterKeyBytes)

	failCases := []struct {
		name string
		env  map[string]string
		cmd  MCPServeCmd
		args []string
	}{
		{
			name: "browser vault with non-loopback http issuer",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
				Issuer:             "http://id.example/api/auth",
			},
			args: []string{"--enable-browser-vault", "--issuer", "http://id.example/api/auth"},
		},
		{
			name: "browser vault with malformed issuer",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
				Issuer:             "not-a-url",
			},
			args: []string{"--enable-browser-vault", "--issuer", "not-a-url"},
		},
		{
			name: "browser vault with partially supplied override and non-loopback http issuer",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault:       true,
				Issuer:                   "http://id.example/api/auth",
				UpstreamPasskeyLookupURL: "https://id.example/lookup",
			},
			args: []string{
				"--enable-browser-vault",
				"--issuer", "http://id.example/api/auth",
				"--upstream-passkey-lookup-url", "https://id.example/lookup",
			},
		},
		{
			name: "browser vault with both overrides and non-loopback http issuer",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault:        true,
				Issuer:                    "http://id.example/api/auth",
				UpstreamPasskeyLookupURL:  "https://id.example/lookup",
				UpstreamPasskeyCounterURL: "https://id.example/counter",
			},
			args: []string{
				"--enable-browser-vault",
				"--issuer", "http://id.example/api/auth",
				"--upstream-passkey-lookup-url", "https://id.example/lookup",
				"--upstream-passkey-counter-url", "https://id.example/counter",
			},
		},
		{
			name: "browser vault with both overrides and malformed issuer",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault:        true,
				Issuer:                    "not-a-url",
				UpstreamPasskeyLookupURL:  "https://id.example/lookup",
				UpstreamPasskeyCounterURL: "https://id.example/counter",
			},
			args: []string{
				"--enable-browser-vault",
				"--issuer", "not-a-url",
				"--upstream-passkey-lookup-url", "https://id.example/lookup",
				"--upstream-passkey-counter-url", "https://id.example/counter",
			},
		},
		{
			name: "browser vault with both overrides and issuer query canary",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault:        true,
				Issuer:                    "https://id.example/api/auth?token=TEST_CANARY",
				UpstreamPasskeyLookupURL:  "https://id.example/lookup",
				UpstreamPasskeyCounterURL: "https://id.example/counter",
			},
			args: []string{
				"--enable-browser-vault",
				"--issuer", "https://id.example/api/auth?token=TEST_CANARY",
				"--upstream-passkey-lookup-url", "https://id.example/lookup",
				"--upstream-passkey-counter-url", "https://id.example/counter",
			},
		},
		{
			name: "browser vault with non-loopback http resource url",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
				ResourceURL:        "http://workit.example",
			},
			args: []string{"--enable-browser-vault", "--resource-url", "http://workit.example"},
		},
		{
			name: "browser vault with vault-rp-id port",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
				VaultRPID:          "automagik.si:443",
			},
			args: []string{"--enable-browser-vault", "--vault-rp-id", "automagik.si:443"},
		},
		{
			name: "browser vault with vault-rp-id empty label",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
				VaultRPID:          "bad..example",
			},
			args: []string{"--enable-browser-vault", "--vault-rp-id", "bad..example"},
		},
		{
			name: "129-byte guest signer id",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      strings.Repeat("x", 129),
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
			},
			args: []string{"--enable-browser-vault"},
		},
		{
			name: "guest signer key seed equal to master key",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     masterKeyAsGuestSeed,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault: true,
			},
			args: []string{"--enable-browser-vault"},
		},
		{
			name: "passkey lookup url with query canary",
			env: map[string]string{
				"WK_MCP_GUEST_SIGNER_KEY":     guestKey,
				"WK_MCP_GUEST_SIGNER_ID":      guestID,
				"WK_MCP_WORKIT_CLIENT_SECRET": upstreamSecret,
			},
			cmd: MCPServeCmd{
				EnableBrowserVault:       true,
				UpstreamPasskeyLookupURL: "https://id.example/api/id/passkeys/v1/lookup?token=TEST_CANARY",
			},
			args: []string{
				"--enable-browser-vault",
				"--upstream-passkey-lookup-url", "https://id.example/api/id/passkeys/v1/lookup?token=TEST_CANARY",
			},
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			unsetPhase2MCPFlagEnvs(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			// 1. Direct MCPServeCmd.Run startup check (no --dry-run!).
			caseDir := t.TempDir()
			dbPath := filepath.Join(caseDir, "nested", "should-not-exist.db")

			listened := false
			cmd := tc.cmd
			cmd.Addr = "127.0.0.1:0"
			cmd.DBPath = dbPath
			cmd.onListen = func(net.Addr) {
				listened = true
			}

			runErr := cmd.Run(context.Background(), &RootFlags{})
			if runErr == nil {
				t.Fatalf("direct Run(%s): expected error, got nil", tc.name)
			}
			if ExitCode(runErr) != 2 {
				t.Fatalf("direct Run(%s): ExitCode = %d, want 2 (err=%v)", tc.name, ExitCode(runErr), runErr)
			}
			if listened {
				t.Fatalf("direct Run(%s): bound listener on invalid config", tc.name)
			}
			if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("direct Run(%s): SQLite DB file should not exist (statErr=%v)", tc.name, statErr)
			}
			if _, dirStatErr := os.Stat(filepath.Dir(dbPath)); !errors.Is(dirStatErr, os.ErrNotExist) {
				t.Fatalf("direct Run(%s): SQLite parent dir should not have been created (statErr=%v)", tc.name, dirStatErr)
			}
			if strings.Contains(runErr.Error(), "TEST_CANARY") {
				t.Fatalf("direct Run(%s): leaked query canary in error %q", tc.name, runErr.Error())
			}

			// 2. Full CLI Execute startup check (no --dry-run!).
			cliDBPath := filepath.Join(t.TempDir(), "cli-nested", "should-not-exist.db")
			argv := append([]string{"mcp", "serve", "--addr", "127.0.0.1:0", "--db-path", cliDBPath}, tc.args...)

			var cliErr error
			var stderr string
			stdout := captureStdout(t, func() {
				stderr = captureStderr(t, func() {
					cliErr = Execute(argv)
				})
			})
			if cliErr == nil {
				t.Fatalf("CLI Execute(%s): expected error, got nil", tc.name)
			}
			if ExitCode(cliErr) != 2 {
				t.Fatalf("CLI Execute(%s): ExitCode = %d, want 2 (err=%v)", tc.name, ExitCode(cliErr), cliErr)
			}
			if _, statErr := os.Stat(cliDBPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("CLI Execute(%s): SQLite DB file should not exist (statErr=%v)", tc.name, statErr)
			}
			if _, dirStatErr := os.Stat(filepath.Dir(cliDBPath)); !errors.Is(dirStatErr, os.ErrNotExist) {
				t.Fatalf("CLI Execute(%s): SQLite parent dir should not have been created (statErr=%v)", tc.name, dirStatErr)
			}
			if strings.Contains(stdout, "TEST_CANARY") || strings.Contains(stderr, "TEST_CANARY") || strings.Contains(cliErr.Error(), "TEST_CANARY") {
				t.Fatalf("CLI Execute(%s): leaked query canary", tc.name)
			}

			// 3. Full CLI Execute --dry-run --json check.
			dryDBPath := filepath.Join(t.TempDir(), "dry-nested", "should-not-exist.db")
			dryArgv := append([]string{"--dry-run", "--json", "mcp", "serve", "--addr", "127.0.0.1:0", "--db-path", dryDBPath}, tc.args...)

			var dryErr error
			var dryStderr string
			dryStdout := captureStdout(t, func() {
				dryStderr = captureStderr(t, func() {
					dryErr = Execute(dryArgv)
				})
			})
			if dryErr == nil {
				t.Fatalf("CLI dry-run(%s): expected error, got nil (stdout=%q)", tc.name, dryStdout)
			}
			if ExitCode(dryErr) != 2 {
				t.Fatalf("CLI dry-run(%s): ExitCode = %d, want 2 (err=%v)", tc.name, ExitCode(dryErr), dryErr)
			}
			if _, statErr := os.Stat(dryDBPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("CLI dry-run(%s): SQLite DB file should not exist (statErr=%v)", tc.name, statErr)
			}
			if _, dirStatErr := os.Stat(filepath.Dir(dryDBPath)); !errors.Is(dirStatErr, os.ErrNotExist) {
				t.Fatalf("CLI dry-run(%s): SQLite parent dir should not have been created (statErr=%v)", tc.name, dirStatErr)
			}
			if strings.Contains(dryStdout, "TEST_CANARY") || strings.Contains(dryStderr, "TEST_CANARY") || strings.Contains(dryErr.Error(), "TEST_CANARY") {
				t.Fatalf("CLI dry-run(%s): leaked query canary", tc.name)
			}
		})
	}

	t.Run("browser vault with loopback http issuer starts and shuts down cleanly", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", upstreamSecret)

		dbPath := filepath.Join(t.TempDir(), "loopback-issuer.db")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var listenedAddr net.Addr
		cmd := &MCPServeCmd{
			Addr:               "127.0.0.1:0",
			DBPath:             dbPath,
			EnableBrowserVault: true,
			Issuer:             "http://127.0.0.1:9999/api/auth",
			onListen: func(addr net.Addr) {
				listenedAddr = addr
				cancel()
			},
		}

		if runErr := cmd.Run(ctx, &RootFlags{}); runErr != nil {
			t.Fatalf("loopback issuer Run failed: %v", runErr)
		}
		if listenedAddr == nil {
			t.Fatal("expected server with loopback http issuer to bind listener")
		}
	})

	t.Run("browser vault with loopback http issuer and both overrides starts and shuts down cleanly", func(t *testing.T) {
		unsetPhase2MCPFlagEnvs(t)
		t.Setenv("WK_MCP_GUEST_SIGNER_KEY", guestKey)
		t.Setenv("WK_MCP_GUEST_SIGNER_ID", guestID)
		t.Setenv("WK_MCP_WORKIT_CLIENT_SECRET", upstreamSecret)

		dbPath := filepath.Join(t.TempDir(), "loopback-issuer-both-overrides.db")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var listenedAddr net.Addr
		cmd := &MCPServeCmd{
			Addr:                      "127.0.0.1:0",
			DBPath:                    dbPath,
			EnableBrowserVault:        true,
			Issuer:                    "http://127.0.0.1:9999/api/auth",
			UpstreamPasskeyLookupURL:  "https://id.example/lookup",
			UpstreamPasskeyCounterURL: "https://id.example/counter",
			onListen: func(addr net.Addr) {
				listenedAddr = addr
				cancel()
			},
		}

		if runErr := cmd.Run(ctx, &RootFlags{}); runErr != nil {
			t.Fatalf("loopback issuer with both overrides Run failed: %v", runErr)
		}
		if listenedAddr == nil {
			t.Fatal("expected server with loopback http issuer and both overrides to bind listener")
		}
	})
}
