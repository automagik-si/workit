package cmd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newSyntheticMasterKey returns a freshly generated 32-byte key and its hex form.
func newSyntheticMasterKey(t *testing.T) ([]byte, string) {
	t.Helper()

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generate synthetic master key: %v", err)
	}

	return raw, hex.EncodeToString(raw)
}

// newSyntheticSecret returns a random printable value tagged with label.
func newSyntheticSecret(t *testing.T, label string) string {
	t.Helper()

	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generate synthetic secret: %v", err)
	}

	return label + "-" + hex.EncodeToString(raw)
}

func writeSecretFile(t *testing.T, dir, key, content string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(dir, key), []byte(content), 0o600); err != nil {
		t.Fatalf("write secret file %s: %v", key, err)
	}
}

func isolateMCPConfigHome(t *testing.T) {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
}

func TestReadMCPSecret_FileFirstThenEnv(t *testing.T) {
	const key = "WK_MCP_TEST_SECRET"

	fileValue := newSyntheticSecret(t, "file")
	envValue := newSyntheticSecret(t, "env")

	t.Run("file wins over env and trailing whitespace is trimmed", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv(key, envValue)
		writeSecretFile(t, dir, key, fileValue+" \t\r\n\n")

		got, err := readMCPSecret(dir, key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != fileValue {
			t.Fatalf("expected the file value to win, got a %d-byte value", len(got))
		}
	})

	t.Run("only trailing whitespace is trimmed from a file", func(t *testing.T) {
		dir := t.TempDir()
		content := "  " + fileValue + " inner"
		writeSecretFile(t, dir, key, content+"\n")

		got, err := readMCPSecret(dir, key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != content {
			t.Fatalf("expected leading and inner whitespace preserved, got %d bytes", len(got))
		}
	})

	t.Run("absent file falls back to env", func(t *testing.T) {
		t.Setenv(key, "  "+envValue+"\n")

		got, err := readMCPSecret(t.TempDir(), key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != envValue {
			t.Fatalf("expected the trimmed env value, got a %d-byte value", len(got))
		}
	})

	t.Run("absent directory falls back to env", func(t *testing.T) {
		t.Setenv(key, envValue)

		got, err := readMCPSecret(filepath.Join(t.TempDir(), "missing"), key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != envValue {
			t.Fatalf("expected the env value, got a %d-byte value", len(got))
		}
	})

	t.Run("empty secrets dir reads env only", func(t *testing.T) {
		t.Setenv(key, envValue)

		got, err := readMCPSecret("", key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != envValue {
			t.Fatalf("expected the env value, got a %d-byte value", len(got))
		}
	})

	t.Run("absent everywhere is empty without error", func(t *testing.T) {
		t.Setenv(key, "")

		got, err := readMCPSecret(t.TempDir(), key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != "" {
			t.Fatalf("expected an empty value, got %d bytes", len(got))
		}
	})

	t.Run("present empty file is authoritative", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv(key, envValue)
		writeSecretFile(t, dir, key, "\n")

		got, err := readMCPSecret(dir, key)
		if err != nil {
			t.Fatalf("readMCPSecret: %v", err)
		}
		if got != "" {
			t.Fatalf("expected the empty file to win over env, got %d bytes", len(got))
		}
	})
}

func TestReadMCPSecret_BoundsAndFailsClosed(t *testing.T) {
	const key = "WK_MCP_TEST_SECRET"

	envValue := newSyntheticSecret(t, "env")
	t.Setenv(key, envValue)

	t.Run("file at the size limit is accepted", func(t *testing.T) {
		dir := t.TempDir()
		content := strings.Repeat("a", maxMCPSecretFileBytes)
		writeSecretFile(t, dir, key, content)

		got, err := readMCPSecret(dir, key)
		if err != nil {
			t.Fatalf("readMCPSecret at limit: %v", err)
		}
		if len(got) != maxMCPSecretFileBytes {
			t.Fatalf("expected %d bytes, got %d", maxMCPSecretFileBytes, len(got))
		}
	})

	t.Run("oversized file is rejected without leaking content", func(t *testing.T) {
		dir := t.TempDir()
		marker := newSyntheticSecret(t, "oversized")
		writeSecretFile(t, dir, key, marker+strings.Repeat("b", maxMCPSecretFileBytes))

		got, err := readMCPSecret(dir, key)
		if !errors.Is(err, errMCPSecretTooLarge) {
			t.Fatalf("expected errMCPSecretTooLarge, got %v", err)
		}
		if got != "" {
			t.Fatalf("expected no value on error, got %d bytes", len(got))
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), envValue) {
			t.Fatal("error message leaked a secret value")
		}
		if !strings.Contains(err.Error(), key) {
			t.Fatalf("expected the error to name the key, got %q", err.Error())
		}
	})

	t.Run("directory in place of a secret file is rejected", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, key), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}

		got, err := readMCPSecret(dir, key)
		if !errors.Is(err, errMCPSecretNotRegular) {
			t.Fatalf("expected errMCPSecretNotRegular, got %v", err)
		}
		if got != "" {
			t.Fatal("expected no env fallback when the secret path is a directory")
		}
	})

	t.Run("secrets dir that is a file is rejected", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}

		got, err := readMCPSecret(notDir, key)
		if err == nil {
			t.Fatal("expected an error when the secrets dir is a regular file")
		}
		if got != "" {
			t.Fatal("expected no env fallback when the secrets dir is unusable")
		}
	})

	t.Run("unreadable file is rejected instead of falling back", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("file permissions are not enforced for root")
		}

		dir := t.TempDir()
		fileValue := newSyntheticSecret(t, "file")
		writeSecretFile(t, dir, key, fileValue)

		if err := os.Chmod(filepath.Join(dir, key), 0o000); err != nil {
			t.Fatalf("chmod: %v", err)
		}

		got, err := readMCPSecret(dir, key)
		if err == nil {
			t.Fatal("expected an error for an unreadable secret file")
		}
		if got != "" {
			t.Fatal("expected no env fallback for an unreadable secret file")
		}
		if strings.Contains(err.Error(), fileValue) || strings.Contains(err.Error(), envValue) {
			t.Fatal("error message leaked a secret value")
		}
	})
}

func TestMCPServe_BuildConfigReadsAllSecretsFileFirst(t *testing.T) {
	isolateMCPConfigHome(t)

	fileKey, fileKeyHex := newSyntheticMasterKey(t)
	_, envKeyHex := newSyntheticMasterKey(t)

	keys := []string{
		mcpEnvUpstreamClientSecret,
		mcpEnvGoogleClientID,
		mcpEnvGoogleClientSecret,
		mcpEnvM365ClientID,
		mcpEnvM365TenantID,
	}

	dir := t.TempDir()
	fileValues := make(map[string]string, len(keys))

	t.Setenv(mcpEnvMasterKey, envKeyHex)
	writeSecretFile(t, dir, mcpEnvMasterKey, fileKeyHex+"\n")

	for _, key := range keys {
		fileValues[key] = newSyntheticSecret(t, "file")
		t.Setenv(key, newSyntheticSecret(t, "env"))
		writeSecretFile(t, dir, key, fileValues[key]+"\n")
	}

	cmd := &MCPServeCmd{SecretsDir: dir}

	cfg, _, err := cmd.buildConfig(&RootFlags{})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}

	if !bytes.Equal(cfg.MasterKey, fileKey) {
		t.Fatal("expected the master key from the secret file, not the environment")
	}

	for key, got := range map[string]string{
		mcpEnvUpstreamClientSecret: cfg.UpstreamClientSecret,
		mcpEnvGoogleClientID:       cfg.GoogleClientID,
		mcpEnvGoogleClientSecret:   cfg.GoogleClientSecret,
		mcpEnvM365ClientID:         cfg.M365ClientID,
		mcpEnvM365TenantID:         cfg.M365TenantID,
	} {
		if got != fileValues[key] {
			t.Fatalf("%s: expected the secret file value to win over the environment", key)
		}
	}
}

func TestMCPServe_BuildConfigSecretsEnvFallbackAndFlagPrecedence(t *testing.T) {
	isolateMCPConfigHome(t)

	envKey, envKeyHex := newSyntheticMasterKey(t)
	envSecret := newSyntheticSecret(t, "env")
	envGoogleID := newSyntheticSecret(t, "env")

	t.Setenv(mcpEnvMasterKey, envKeyHex)
	t.Setenv(mcpEnvUpstreamClientSecret, envSecret)
	t.Setenv(mcpEnvGoogleClientID, envGoogleID)
	t.Setenv(mcpEnvGoogleClientSecret, "")
	t.Setenv(mcpEnvM365ClientID, "")
	t.Setenv(mcpEnvM365TenantID, "")

	t.Run("empty secrets dir falls back to env for every secret", func(t *testing.T) {
		cmd := &MCPServeCmd{SecretsDir: t.TempDir()}

		cfg, _, err := cmd.buildConfig(&RootFlags{})
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		if !bytes.Equal(cfg.MasterKey, envKey) {
			t.Fatal("expected the master key from the environment")
		}
		if cfg.UpstreamClientSecret != envSecret || cfg.GoogleClientID != envGoogleID {
			t.Fatal("expected env fallback for upstream client secret and Google client ID")
		}
		if cfg.GoogleClientSecret != "" || cfg.M365ClientID != "" || cfg.M365TenantID != "" {
			t.Fatal("expected unset secrets to stay empty")
		}
	})

	t.Run("secrets dir from WK_MCP_SECRETS_DIR", func(t *testing.T) {
		dir := t.TempDir()
		fileSecret := newSyntheticSecret(t, "file")
		writeSecretFile(t, dir, mcpEnvUpstreamClientSecret, fileSecret+"\n")
		t.Setenv("WK_MCP_SECRETS_DIR", dir)

		cfg, _, err := (&MCPServeCmd{}).buildConfig(&RootFlags{})
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		if cfg.UpstreamClientSecret != fileSecret {
			t.Fatal("expected the upstream client secret from WK_MCP_SECRETS_DIR")
		}
		if !bytes.Equal(cfg.MasterKey, envKey) {
			t.Fatal("expected the master key to fall back to the environment")
		}
	})

	t.Run("explicit flag wins over file and env", func(t *testing.T) {
		dir := t.TempDir()
		flagSecret := newSyntheticSecret(t, "flag")
		writeSecretFile(t, dir, mcpEnvUpstreamClientSecret, newSyntheticSecret(t, "file")+"\n")

		cmd := &MCPServeCmd{SecretsDir: dir, UpstreamClientSecret: flagSecret}

		cfg, _, err := cmd.buildConfig(&RootFlags{})
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		if cfg.UpstreamClientSecret != flagSecret {
			t.Fatal("expected --upstream-client-secret to win over the secret file and env")
		}
	})

	t.Run("unusable master key file fails closed instead of using env", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, mcpEnvMasterKey), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}

		_, _, err := (&MCPServeCmd{SecretsDir: dir}).buildConfig(&RootFlags{})
		if !errors.Is(err, errMCPSecretNotRegular) {
			t.Fatalf("expected errMCPSecretNotRegular, got %v", err)
		}
	})
}

func TestMCPServe_SecretsDirFlagDryRunNeverPrintsSecrets(t *testing.T) {
	isolateMCPConfigHome(t)

	_, fileKeyHex := newSyntheticMasterKey(t)
	fileSecret := newSyntheticSecret(t, "file")

	dir := t.TempDir()
	writeSecretFile(t, dir, mcpEnvMasterKey, fileKeyHex+"\n")
	writeSecretFile(t, dir, mcpEnvUpstreamClientSecret, fileSecret+"\n")

	// No master key in the environment: only the secret file can satisfy startup.
	t.Setenv(mcpEnvMasterKey, "")
	t.Setenv(mcpEnvUpstreamClientSecret, "")

	var stderr string

	stdout := captureStdout(t, func() {
		stderr = captureStderr(t, func() {
			if err := Execute([]string{"--json", "--dry-run", "mcp", "serve", "--secrets-dir", dir}); err != nil {
				t.Fatalf("Execute mcp serve --dry-run --secrets-dir: %v", err)
			}
		})
	})

	var payload struct {
		DryRun  bool           `json:"dry_run"`
		Request map[string]any `json:"request"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v", err)
	}
	if !payload.DryRun || payload.Request["secrets_dir"] != dir {
		t.Fatalf("expected dry-run request to report secrets_dir, got %+v", payload.Request)
	}

	for _, secret := range []string{fileKeyHex, fileSecret} {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatal("dry-run output leaked a secret value")
		}
	}
}
