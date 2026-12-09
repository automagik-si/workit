//go:build unix

package cmd

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadMCPSecret_FIFOFailsWithoutBlocking(t *testing.T) {
	const key = "WK_MCP_TEST_SECRET"

	t.Setenv(key, newSyntheticSecret(t, "env"))

	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, key), 0o600); err != nil {
		t.Skipf("mkfifo not supported here: %v", err)
	}

	type result struct {
		val string
		err error
	}

	done := make(chan result, 1)

	go func() {
		val, err := readMCPSecret(dir, key)
		done <- result{val: val, err: err}
	}()

	select {
	case res := <-done:
		if !errors.Is(res.err, errMCPSecretNotRegular) {
			t.Fatalf("expected errMCPSecretNotRegular, got %v", res.err)
		}

		if res.val != "" {
			t.Fatal("expected no env fallback when the secret path is a FIFO")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readMCPSecret blocked on a FIFO with no writer")
	}
}
