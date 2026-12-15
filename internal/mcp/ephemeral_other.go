//go:build !linux

package mcp

import (
	"fmt"
	"os"
)

func verifyEphemeralTmpfsDir(dir string, minCapacityBytes int64) error {
	root, _, err := openAndVerifyEphemeralTmpfsRoot(dir, minCapacityBytes)
	if err != nil {
		return err
	}

	_ = root.Close()

	return nil
}

func openAndVerifyEphemeralTmpfsRoot(_ string, _ int64) (*os.Root, string, error) {
	return nil, "", fmt.Errorf("%w: ephemeral tmpfs verification is only supported on Linux", errArtifactEphemeralRequired)
}
