package secrets

import (
	"errors"
	"testing"

	"github.com/99designs/keyring"
)

func TestOpenOSBackedKeyringRefusesFileBackendAndMissingDBus(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WK_KEYRING_BACKEND", "file")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bus")

	if _, err := OpenOSBackedKeyring(); !errors.Is(err, ErrOSKeyringRequired) {
		t.Fatalf("OpenOSBackedKeyring(file) = %v, want ErrOSKeyringRequired", err)
	}

	t.Setenv("WK_KEYRING_BACKEND", "auto")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	if _, err := OpenOSBackedKeyring(); !errors.Is(err, ErrOSKeyringRequired) {
		t.Fatalf("OpenOSBackedKeyring(linux no dbus) = %v, want ErrOSKeyringRequired", err)
	}
}

func TestOSOnlyBackendsMatrix(t *testing.T) {
	t.Parallel()

	if backends, name, err := osOnlyBackends("darwin", "auto", ""); err != nil || len(backends) != 1 || name != "keychain" {
		t.Fatalf("darwin auto = (%v, %q, %v)", backends, name, err)
	}

	if backends, name, err := osOnlyBackends("windows", "auto", ""); err != nil || len(backends) != 1 || name != "wincred" {
		t.Fatalf("windows auto = (%v, %q, %v)", backends, name, err)
	}

	if backends, name, err := osOnlyBackends("linux", "auto", "unix:path=/run/user/1000/bus"); err != nil || len(backends) != 2 || name != "secret-service" {
		t.Fatalf("linux dbus = (%v, %q, %v)", backends, name, err)
	}

	if _, _, err := osOnlyBackends("linux", "auto", ""); !errors.Is(err, ErrOSKeyringRequired) {
		t.Fatalf("linux no dbus = %v, want ErrOSKeyringRequired", err)
	}

	if _, _, err := osOnlyBackends("plan9", "auto", ""); !errors.Is(err, ErrOSKeyringRequired) {
		t.Fatalf("unsupported os = %v, want ErrOSKeyringRequired", err)
	}
}

func TestOSBackedKeyringRejectsDisallowedRingTypes(t *testing.T) {
	t.Parallel()

	if !isDisallowedKeyringType(nil) {
		t.Fatal("nil ring must be disallowed")
	}

	if !isDisallowedKeyringType(keyring.NewArrayKeyring(nil)) {
		t.Fatal("array keyring must be disallowed")
	}
}
