package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/config"
)

const (
	keyringKeyFile            = "keyring.key"
	keyringPasswordBytes      = 32 // 32 bytes = 64 hex chars
	secretServiceProbeTimeout = 2 * time.Second
)

// Stubs for testability.
var (
	resolveBackendInfoForAutoKey = ResolveKeyringBackendInfo
	ensureConfigDirForAutoKey    = config.EnsureDir
	autoKeyRuntimeGOOS           = runtime.GOOS
	autoKeyGetenv                = os.Getenv
	autoKeySetenv                = os.Setenv
)

// isSecretServiceAvailable checks whether the org.freedesktop.secrets D-Bus
// service is registered on the session bus. Returns false if dbus-send is not
// installed or the service is not available.
var isSecretServiceAvailable = func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), secretServiceProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "dbus-send",
		"--session",
		"--dest=org.freedesktop.DBus",
		"--type=method_call",
		"--print-reply",
		"/org/freedesktop/DBus",
		"org.freedesktop.DBus.NameHasOwner",
		"string:org.freedesktop.secrets",
	)

	out, err := cmd.Output()
	if err != nil {
		return false
	}

	return strings.Contains(string(out), "true")
}

// needsFileBackendSetup reports whether the current environment will use
// the keyring file backend and therefore needs automatic password setup.
func needsFileBackendSetup(goos string, dbusAddr string) (bool, error) {
	if goos != "linux" {
		return false, nil
	}

	info, err := resolveBackendInfoForAutoKey()
	if err != nil {
		return false, fmt.Errorf("resolve keyring backend: %w", err)
	}

	// Only auto-setup when the backend would auto-detect to "file".
	// If user explicitly set "file" or "keychain", respect their choice.
	if info.Value != keyringBackendAuto {
		return false, nil
	}

	if dbusAddr == "" {
		return true, nil
	}

	if !isSecretServiceAvailable() {
		return true, nil
	}

	return false, nil
}

// SetupKeyringIfNeeded detects whether the file keyring backend will be used
// on headless Linux and, if so, generates or reuses keyring.key in the config
// directory and sets WK_KEYRING_PASSWORD and WK_KEYRING_BACKEND in-process.
//
// On macOS, Windows, or Linux with a working SecretService, this is a no-op.
func SetupKeyringIfNeeded(w io.Writer) error {
	needed, err := needsFileBackendSetup(autoKeyRuntimeGOOS, autoKeyGetenv("DBUS_SESSION_BUS_ADDRESS"))
	if err != nil {
		return err
	}

	if !needed {
		return nil
	}

	if autoKeyGetenv(keyringPasswordEnv) != "" {
		return nil
	}

	configDir, err := ensureConfigDirForAutoKey()
	if err != nil {
		return fmt.Errorf("ensure config dir: %w", err)
	}

	password, err := ensureKeyringKey(configDir)
	if err != nil {
		return fmt.Errorf("ensure keyring key: %w", err)
	}

	if err := autoKeySetenv(keyringPasswordEnv, password); err != nil {
		return fmt.Errorf("setenv %s: %w", keyringPasswordEnv, err)
	}

	if err := autoKeySetenv(keyringBackendEnv, "file"); err != nil {
		return fmt.Errorf("setenv %s: %w", keyringBackendEnv, err)
	}

	if w != nil {
		fmt.Fprintf(w, "Keyring auto-setup complete.\n")
		fmt.Fprintf(w, "  Password saved to: %s\n", filepath.Join(configDir, keyringKeyFile))
	}

	return nil
}

func generateKeyringPassword() (string, error) {
	b := make([]byte, keyringPasswordBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random password: %w", err)
	}

	return hex.EncodeToString(b), nil
}

func ensureKeyringKey(configDir string) (string, error) {
	path := filepath.Join(configDir, keyringKeyFile)

	data, err := os.ReadFile(path) //nolint:gosec // config path
	if err == nil {
		pw := strings.TrimSpace(string(data))
		if pw != "" {
			return pw, nil
		}
	}

	password, err := generateKeyringPassword()
	if err != nil {
		return "", err
	}

	if err := os.WriteFile(path, []byte(password+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write keyring key: %w", err)
	}

	return password, nil
}
