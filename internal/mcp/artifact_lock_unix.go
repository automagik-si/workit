//go:build unix

package mcp

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type artifactDirLock interface {
	Unlock() error
}

type unixArtifactDirLock struct {
	file *os.File
}

func (l *unixArtifactDirLock) Unlock() error {
	if l == nil || l.file == nil {
		return nil
	}

	unlockErr := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil

	if unlockErr != nil {
		return fmt.Errorf("unlock artifact dir flock: %w", unlockErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close artifact dir lock file: %w", closeErr)
	}

	return nil
}

func acquireArtifactDirLock(root *os.Root, _ string) (artifactDirLock, error) {
	f, err := root.OpenFile(artifactLockFilename, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock artifact dir: %w", err)
	}

	_ = f.Chmod(0o600)

	if lockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); lockErr != nil {
		_ = f.Close()

		if errors.Is(lockErr, syscall.EWOULDBLOCK) || errors.Is(lockErr, syscall.EAGAIN) {
			return nil, errArtifactDirLocked
		}

		return nil, fmt.Errorf("lock artifact dir: %w", lockErr)
	}

	return &unixArtifactDirLock{file: f}, nil
}
