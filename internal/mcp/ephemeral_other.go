//go:build !linux

package mcp

import "fmt"

func verifyEphemeralTmpfsDir(_ string, _ int64) error {
	return fmt.Errorf("%w: ephemeral tmpfs verification is only supported on Linux", errArtifactEphemeralRequired)
}
