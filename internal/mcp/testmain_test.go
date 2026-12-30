package mcp

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestMain gives the package's tests one temporary folder and removes it when
// they are over, because a Server that a test never closes keeps its artifact
// folder.
func TestMain(m *testing.M) {
	os.Exit(runInOwnTempDir(m))
}

func runInOwnTempDir(m *testing.M) int {
	dir, err := os.MkdirTemp("", "workit-mcp-tests-*")
	if err != nil {
		panic(err)
	}

	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			fmt.Fprintf(os.Stderr, "remove test temp dir: %v\n", rmErr)
		}
	}()

	// Chrome runs in its profile folder, so a relative path would not hold there.
	if dir, err = filepath.Abs(dir); err != nil {
		panic(err)
	}

	if err := os.Setenv("TMPDIR", dir); err != nil {
		panic(err)
	}

	return m.Run()
}
