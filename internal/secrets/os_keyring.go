package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/99designs/keyring"

	"github.com/automagik-si/workit/internal/config"
)

const (
	osLinux                = "linux"
	keyringBackendKeychain = "keychain"
)

// ErrOSKeyringRequired indicates that an OS-backed secret store is unavailable
// or that a plaintext/file keyring backend is configured and refused for Tier 1A client custody.
var ErrOSKeyringRequired = errors.New("os-backed secret store is required for client custody; file and plaintext keyring backends are refused")

// OSKeyring exposes raw byte storage backed strictly by an OS secret store
// (macOS Keychain, Windows Credential Manager, or Linux SecretService/KWallet).
type OSKeyring interface {
	IsOSBacked() bool
	BackendName() string
	SetRaw(key string, data []byte) error
	GetRaw(key string) ([]byte, error)
	DeleteRaw(key string) error
}

type osBackedKeyring struct {
	ring        keyring.Keyring
	backendName string
}

func (k *osBackedKeyring) IsOSBacked() bool {
	return k != nil && k.ring != nil && k.backendName != "" && k.backendName != "file"
}

func (k *osBackedKeyring) BackendName() string {
	if k == nil {
		return ""
	}

	return k.backendName
}

func (k *osBackedKeyring) SetRaw(key string, data []byte) error {
	if !k.IsOSBacked() {
		return ErrOSKeyringRequired
	}

	if err := k.ring.Set(keyringItem(key, bytes.Clone(data))); err != nil {
		return wrapKeychainError(fmt.Errorf("store secret in os keyring: %w", err))
	}

	return nil
}

func (k *osBackedKeyring) GetRaw(key string) ([]byte, error) {
	if !k.IsOSBacked() {
		return nil, ErrOSKeyringRequired
	}

	item, err := k.ring.Get(key)
	if err != nil {
		return nil, wrapKeychainError(fmt.Errorf("read secret from os keyring: %w", err))
	}

	return bytes.Clone(item.Data), nil
}

func (k *osBackedKeyring) DeleteRaw(key string) error {
	if !k.IsOSBacked() {
		return ErrOSKeyringRequired
	}

	if err := k.ring.Remove(key); err != nil && !errors.Is(err, keyring.ErrKeyNotFound) {
		return wrapKeychainError(fmt.Errorf("delete secret from os keyring: %w", err))
	}

	return nil
}

// OpenOSBackedKeyring opens an OS-backed keyring strictly refusing file-fallback,
// plaintext, or unavailable secret stores.
func OpenOSBackedKeyring() (OSKeyring, error) {
	backendInfo, err := ResolveKeyringBackendInfo()
	if err != nil {
		return nil, err
	}

	if backendInfo.Value == "file" {
		return nil, fmt.Errorf("%w (configured backend: %s via %s)", ErrOSKeyringRequired, backendInfo.Value, backendInfo.Source)
	}

	backends, backendLabel, err := osOnlyBackends(runtime.GOOS, backendInfo.Value, os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	if err != nil {
		return nil, err
	}

	cfg := keyring.Config{
		ServiceName:              config.AppName,
		KeychainTrustApplication: false,
		AllowedBackends:          backends,
	}

	var ring keyring.Keyring
	if runtime.GOOS == osLinux {
		ring, err = openKeyringWithTimeout(cfg, keyringOpenTimeout)
	} else {
		ring, err = keyringOpenFunc(cfg)
	}

	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOSKeyringRequired, err)
	}

	if isDisallowedKeyringType(ring) {
		return nil, fmt.Errorf("%w: resolved backend is file-based or in-memory", ErrOSKeyringRequired)
	}

	return &osBackedKeyring{
		ring:        ring,
		backendName: backendLabel,
	}, nil
}

func osOnlyBackends(goos, configuredBackend, dbusAddr string) ([]keyring.BackendType, string, error) {
	switch goos {
	case "darwin":
		if configuredBackend != "" && configuredBackend != keyringBackendAuto && configuredBackend != keyringBackendKeychain {
			return nil, "", fmt.Errorf("%w: unsupported backend %q", ErrOSKeyringRequired, configuredBackend)
		}

		return []keyring.BackendType{keyring.KeychainBackend}, string(keyring.KeychainBackend), nil

	case "windows":
		if configuredBackend != "" && configuredBackend != keyringBackendAuto && configuredBackend != keyringBackendKeychain {
			return nil, "", fmt.Errorf("%w: unsupported backend %q", ErrOSKeyringRequired, configuredBackend)
		}

		return []keyring.BackendType{keyring.WinCredBackend}, string(keyring.WinCredBackend), nil

	case osLinux:
		if configuredBackend == keyringBackendKeychain {
			return nil, "", fmt.Errorf("%w: macOS keychain backend is unavailable on linux", ErrOSKeyringRequired)
		}

		if strings.TrimSpace(dbusAddr) == "" {
			return nil, "", fmt.Errorf("%w: DBUS_SESSION_BUS_ADDRESS is unset on linux", ErrOSKeyringRequired)
		}

		return []keyring.BackendType{keyring.SecretServiceBackend, keyring.KWalletBackend}, "secret-service", nil

	default:
		return nil, "", fmt.Errorf("%w: unsupported platform %s", ErrOSKeyringRequired, goos)
	}
}

func isDisallowedKeyringType(ring keyring.Keyring) bool {
	if ring == nil {
		return true
	}

	typeName := strings.ToLower(fmt.Sprintf("%T", ring))

	return strings.Contains(typeName, "file") || strings.Contains(typeName, "array")
}
