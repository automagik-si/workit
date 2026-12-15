package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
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
