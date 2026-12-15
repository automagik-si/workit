//go:build !unix

package mcp

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/gofrs/flock"
)

type artifactDirLock interface {
	Unlock() error
}

func acquireArtifactDirLock(_ *os.Root, dir string) (artifactDirLock, error) {
	lockPath := filepath.Join(dir, artifactLockFilename)
	dirLock := flock.New(lockPath)

	locked, err := dirLock.TryLock()
	if err != nil {
		return nil, fmt.Errorf("lock artifact dir: %w", err)
	}

	if !locked {
		return nil, errArtifactDirLocked
	}

	_ = os.Chmod(lockPath, 0o600)

	return dirLock, nil
}
