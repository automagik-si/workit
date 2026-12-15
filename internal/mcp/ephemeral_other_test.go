//go:build !linux

package mcp

import (
	"errors"
	"strings"
	"testing"
)

func TestVerifyEphemeralTmpfsDir_UnsupportedOnNonLinux(t *testing.T) {
	t.Parallel()

	err := verifyEphemeralTmpfsDir(t.TempDir(), defaultArtifactMaxTotalBytes)
	if !errors.Is(err, errArtifactEphemeralRequired) {
		t.Fatalf("expected errArtifactEphemeralRequired, got %v", err)
	}

	if !strings.Contains(err.Error(), "ephemeral tmpfs verification is only supported on Linux") {
		t.Fatalf("unexpected error message: %v", err)
	}
}
