package secrets

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeedsFileBackendSetup(t *testing.T) {
	origResolve := resolveBackendInfoForAutoKey
	origProbe := isSecretServiceAvailable

	t.Cleanup(func() {
		resolveBackendInfoForAutoKey = origResolve
		isSecretServiceAvailable = origProbe
	})

	resolveBackendInfoForAutoKey = func() (KeyringBackendInfo, error) {
		return KeyringBackendInfo{Value: "auto", Source: "default"}, nil
	}
	isSecretServiceAvailable = func() bool { return true }

	tests := []struct {
		name     string
		goos     string
		dbusAddr string
		want     bool
	}{
		{"linux headless", "linux", "", true},
		{"linux with dbus and secret service", "linux", "/run/user/1000/bus", false},
		{"darwin", "darwin", "", false},
		{"windows", "windows", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := needsFileBackendSetup(tt.goos, tt.dbusAddr)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("needsFileBackendSetup(%q, %q) = %v, want %v", tt.goos, tt.dbusAddr, got, tt.want)
			}
		})
	}

	t.Run("linux with dbus but no secret service", func(t *testing.T) {
		isSecretServiceAvailable = func() bool { return false }

		got, err := needsFileBackendSetup("linux", "/run/user/1000/bus")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got {
			t.Error("expected true when D-Bus present but SecretService unavailable")
		}
	})
}

func TestNeedsFileBackendSetup_ExplicitBackend(t *testing.T) {
	origResolve := resolveBackendInfoForAutoKey

	t.Cleanup(func() { resolveBackendInfoForAutoKey = origResolve })

	tests := []struct {
		name    string
		backend string
		want    bool
	}{
		{"explicit file", "file", false},
		{"explicit keychain", "keychain", false},
		{"auto", "auto", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolveBackendInfoForAutoKey = func() (KeyringBackendInfo, error) {
				return KeyringBackendInfo{Value: tt.backend, Source: "config"}, nil
			}

			got, err := needsFileBackendSetup("linux", "")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEnsureKeyringKey(t *testing.T) {
	dir := t.TempDir()

	pw1, err := ensureKeyringKey(dir)
	if err != nil {
		t.Fatalf("ensureKeyringKey: %v", err)
	}

	if len(pw1) != keyringPasswordBytes*2 {
		t.Fatalf("password length = %d, want %d", len(pw1), keyringPasswordBytes*2)
	}

	path := filepath.Join(dir, keyringKeyFile)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat keyring.key: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("permissions = %o, want 600", perm)
	}

	pw2, err := ensureKeyringKey(dir)
	if err != nil {
		t.Fatalf("ensureKeyringKey (idempotent): %v", err)
	}

	if pw1 != pw2 {
		t.Errorf("password changed on second call: %q vs %q", pw1, pw2)
	}
}

func TestSetupKeyringIfNeeded_NoOp(t *testing.T) {
	origGOOS := autoKeyRuntimeGOOS
	origResolve := resolveBackendInfoForAutoKey
	origGetenv := autoKeyGetenv

	t.Cleanup(func() {
		autoKeyRuntimeGOOS = origGOOS
		resolveBackendInfoForAutoKey = origResolve
		autoKeyGetenv = origGetenv
	})

	t.Run("darwin", func(t *testing.T) {
		autoKeyRuntimeGOOS = "darwin"
		resolveBackendInfoForAutoKey = func() (KeyringBackendInfo, error) {
			return KeyringBackendInfo{Value: "keychain", Source: "default"}, nil
		}
		autoKeyGetenv = func(string) string { return "" }

		var buf bytes.Buffer
		if err := SetupKeyringIfNeeded(&buf); err != nil {
			t.Fatalf("expected no-op: %v", err)
		}

		if buf.Len() != 0 {
			t.Errorf("expected no output for no-op, got: %s", buf.String())
		}
	})

	t.Run("password already set", func(t *testing.T) {
		autoKeyRuntimeGOOS = "linux"
		resolveBackendInfoForAutoKey = func() (KeyringBackendInfo, error) {
			return KeyringBackendInfo{Value: "auto", Source: "default"}, nil
		}
		autoKeyGetenv = func(key string) string {
			if key == keyringPasswordEnv {
				return "already-set"
			}

			return ""
		}

		var buf bytes.Buffer
		if err := SetupKeyringIfNeeded(&buf); err != nil {
			t.Fatalf("expected no-op: %v", err)
		}

		if buf.Len() != 0 {
			t.Errorf("expected no output when password already set, got: %s", buf.String())
		}
	})
}

func TestSetupKeyringIfNeeded_FullFlow_NoShellMutation(t *testing.T) {
	dir := t.TempDir()
	homeDir := t.TempDir()

	bashrcPath := filepath.Join(homeDir, ".bashrc")
	if err := os.WriteFile(bashrcPath, []byte("# original\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origGOOS := autoKeyRuntimeGOOS
	origResolve := resolveBackendInfoForAutoKey
	origGetenv := autoKeyGetenv
	origSetenv := autoKeySetenv
	origEnsureDir := ensureConfigDirForAutoKey

	t.Cleanup(func() {
		autoKeyRuntimeGOOS = origGOOS
		resolveBackendInfoForAutoKey = origResolve
		autoKeyGetenv = origGetenv
		autoKeySetenv = origSetenv
		ensureConfigDirForAutoKey = origEnsureDir
	})

	autoKeyRuntimeGOOS = "linux"
	resolveBackendInfoForAutoKey = func() (KeyringBackendInfo, error) {
		return KeyringBackendInfo{Value: "auto", Source: "default"}, nil
	}

	envMap := map[string]string{}
	autoKeyGetenv = func(key string) string { return envMap[key] }
	autoKeySetenv = func(key, value string) error {
		envMap[key] = value
		return nil
	}
	ensureConfigDirForAutoKey = func() (string, error) { return dir, nil }

	var buf bytes.Buffer
	if err := SetupKeyringIfNeeded(&buf); err != nil {
		t.Fatalf("SetupKeyringIfNeeded: %v", err)
	}

	keyPath := filepath.Join(dir, keyringKeyFile)

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("keyring.key not created: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("keyring.key permissions = %o, want 600", perm)
	}

	if _, statErr := os.Stat(filepath.Join(dir, "credentials.env")); !os.IsNotExist(statErr) {
		t.Errorf("credentials.env should not be created")
	}

	if envMap[keyringPasswordEnv] == "" {
		t.Error("WK_KEYRING_PASSWORD not set in process")
	}

	if envMap[keyringBackendEnv] != "file" {
		t.Errorf("WK_KEYRING_BACKEND = %q, want 'file'", envMap[keyringBackendEnv])
	}

	bashrcData, err := os.ReadFile(bashrcPath)
	if err != nil {
		t.Fatal(err)
	}

	if string(bashrcData) != "# original\n" {
		t.Errorf("shell profile was unexpectedly mutated: %q", string(bashrcData))
	}

	if !strings.Contains(buf.String(), "Keyring auto-setup complete") {
		t.Errorf("expected setup message, got: %s", buf.String())
	}
}
