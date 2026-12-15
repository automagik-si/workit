//go:build linux

package mcp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseMountInfoAndVerifyMountInfoEntry(t *testing.T) {
	t.Parallel()

	sampleMountInfo := strings.Join([]string{
		"29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro",
		"35 29 0:31 / /tmp rw,nosuid,nodev,noexec shared:12 - tmpfs none rw,size=524288k",
		"41 29 0:41 / /run/workit-artifacts rw,nosuid,nodev,noexec,relatime - tmpfs workit-artifacts rw,size=131072k,mode=700",
		"42 29 0:42 / /run/workit-no-noexec rw,nosuid,nodev,relatime - tmpfs workit-no-noexec rw,size=131072k,mode=700",
		"43 29 0:43 / /run/workit-no-nosuid rw,nodev,noexec,relatime - tmpfs workit-no-nosuid rw,size=131072k,mode=700",
		"44 29 0:44 / /run/workit-no-nodev rw,nosuid,noexec,relatime - tmpfs workit-no-nodev rw,size=131072k,mode=700",
		"45 29 0:45 / /run/workit-ro ro,nosuid,nodev,noexec,relatime - tmpfs workit-ro rw,size=131072k,mode=700",
		"46 29 0:46 / /run/workit-super-ro rw,nosuid,nodev,noexec,relatime - tmpfs workit-super-ro ro,size=131072k,mode=700",
		"47 29 8:2 / /run/workit-ext4 rw,nosuid,nodev,noexec,relatime - ext4 /dev/sdb1 rw",
		`48 29 0:48 / /run/workit\040artifacts\134sub rw,nosuid,nodev,noexec - tmpfs workit-escaped rw,size=131072k,mode=700`,
		"49 29 8:3 / /run/workit-overmount rw,relatime - ext4 /dev/sdc1 rw",
		"50 49 0:50 / /run/workit-overmount rw,nosuid,nodev,noexec - tmpfs workit-overmount rw,size=131072k,mode=700",
		"51 29 0:51 / /run/workit-bad-overmount rw,nosuid,nodev,noexec - tmpfs workit-bad-1 rw,size=131072k,mode=700",
		"52 51 0:52 / /run/workit-bad-overmount rw,nosuid,nodev - tmpfs workit-bad-2 rw,size=131072k,mode=700",
	}, "\n") + "\n"

	cases := []struct {
		name           string
		target         string
		wantMountPoint string
		wantErrSubstr  string
	}{
		{
			name:           "dedicated tmpfs with strict flags passes",
			target:         "/run/workit-artifacts",
			wantMountPoint: "/run/workit-artifacts",
		},
		{
			name:           "escaped path with space and backslash passes",
			target:         `/run/workit artifacts\sub`,
			wantMountPoint: `/run/workit artifacts\sub`,
		},
		{
			name:           "later valid tmpfs overmount wins",
			target:         "/run/workit-overmount",
			wantMountPoint: "/run/workit-overmount",
		},
		{
			name:           "later invalid overmount wins and fails",
			target:         "/run/workit-bad-overmount",
			wantMountPoint: "/run/workit-bad-overmount",
			wantErrSubstr:  `missing required option "noexec"`,
		},
		{
			name:           "missing noexec rejected",
			target:         "/run/workit-no-noexec",
			wantMountPoint: "/run/workit-no-noexec",
			wantErrSubstr:  `missing required option "noexec"`,
		},
		{
			name:           "missing nosuid rejected",
			target:         "/run/workit-no-nosuid",
			wantMountPoint: "/run/workit-no-nosuid",
			wantErrSubstr:  `missing required option "nosuid"`,
		},
		{
			name:           "missing nodev rejected",
			target:         "/run/workit-no-nodev",
			wantMountPoint: "/run/workit-no-nodev",
			wantErrSubstr:  `missing required option "nodev"`,
		},
		{
			name:           "read-only mount option rejected",
			target:         "/run/workit-ro",
			wantMountPoint: "/run/workit-ro",
			wantErrSubstr:  `missing required option "rw"`,
		},
		{
			name:           "read-only superblock option rejected",
			target:         "/run/workit-super-ro",
			wantMountPoint: "/run/workit-super-ro",
			wantErrSubstr:  "read-only",
		},
		{
			name:           "shared parent /tmp subdir rejected",
			target:         "/tmp/workit-artifacts",
			wantMountPoint: "/tmp",
			wantErrSubstr:  "dedicated tmpfs mount point",
		},
		{
			name:           "prefix boundary /tmp2 does not match /tmp",
			target:         "/tmp2/workit-artifacts",
			wantMountPoint: "/",
			wantErrSubstr:  "dedicated tmpfs mount point",
		},
		{
			name:           "ext4 mount rejected",
			target:         "/run/workit-ext4",
			wantMountPoint: "/run/workit-ext4",
			wantErrSubstr:  `filesystem type is "ext4", want tmpfs`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			entry, found, err := parseMountInfoForPath(strings.NewReader(sampleMountInfo), tc.target)
			if err != nil {
				t.Fatalf("parseMountInfoForPath(%q): %v", tc.target, err)
			}

			if !found {
				t.Fatalf("parseMountInfoForPath(%q): expected found=true", tc.target)
			}

			if entry.mountPoint != tc.wantMountPoint {
				t.Fatalf("mountPoint = %q, want %q", entry.mountPoint, tc.wantMountPoint)
			}

			verifyErr := verifyMountInfoEntry(entry, tc.target)
			if tc.wantErrSubstr == "" {
				if verifyErr != nil {
					t.Fatalf("verifyMountInfoEntry(%q) unexpected error: %v", tc.target, verifyErr)
				}

				return
			}

			if !errors.Is(verifyErr, errArtifactEphemeralRequired) {
				t.Fatalf("expected errArtifactEphemeralRequired, got %v", verifyErr)
			}

			if !strings.Contains(verifyErr.Error(), tc.wantErrSubstr) {
				t.Fatalf("error %q does not contain %q", verifyErr.Error(), tc.wantErrSubstr)
			}
		})
	}
}

func TestVerifyEphemeralTmpfsDir_RejectsInvalidSymlinksAndNonTmpfs(t *testing.T) {
	t.Parallel()

	base := t.TempDir()

	t.Run("empty path rejected", func(t *testing.T) {
		t.Parallel()

		if err := verifyEphemeralTmpfsDir("", defaultArtifactMaxTotalBytes); !errors.Is(err, errArtifactEphemeralRequired) {
			t.Fatalf("expected errArtifactEphemeralRequired for empty path, got %v", err)
		}
	})

	t.Run("relative path rejected", func(t *testing.T) {
		t.Parallel()

		if err := verifyEphemeralTmpfsDir("relative/artifacts", defaultArtifactMaxTotalBytes); !errors.Is(err, errArtifactEphemeralRequired) {
			t.Fatalf("expected errArtifactEphemeralRequired for relative path, got %v", err)
		}
	})

	t.Run("missing directory rejected", func(t *testing.T) {
		t.Parallel()

		missing := filepath.Join(base, "does-not-exist")
		if err := verifyEphemeralTmpfsDir(missing, defaultArtifactMaxTotalBytes); !errors.Is(err, errArtifactEphemeralRequired) {
			t.Fatalf("expected errArtifactEphemeralRequired for missing dir, got %v", err)
		}
	})

	t.Run("regular file rejected", func(t *testing.T) {
		t.Parallel()

		filePath := filepath.Join(base, "not-a-dir")
		if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}

		if err := verifyEphemeralTmpfsDir(filePath, defaultArtifactMaxTotalBytes); !errors.Is(err, errArtifactEphemeralRequired) {
			t.Fatalf("expected errArtifactEphemeralRequired for regular file, got %v", err)
		}
	})

	t.Run("direct symlink rejected", func(t *testing.T) {
		t.Parallel()

		realDir := filepath.Join(base, "real-dir")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatalf("mkdir realDir: %v", err)
		}

		linkPath := filepath.Join(base, "link-dir")
		if err := os.Symlink(realDir, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		err := verifyEphemeralTmpfsDir(linkPath, defaultArtifactMaxTotalBytes)
		if !errors.Is(err, errArtifactEphemeralRequired) || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink errArtifactEphemeralRequired, got %v", err)
		}
	})

	t.Run("symlink in parent path rejected", func(t *testing.T) {
		t.Parallel()

		realParent := filepath.Join(base, "real-parent")

		child := filepath.Join(realParent, "artifacts")
		if err := os.MkdirAll(child, 0o700); err != nil {
			t.Fatalf("mkdir child: %v", err)
		}

		linkParent := filepath.Join(base, "link-parent")
		if err := os.Symlink(realParent, linkParent); err != nil {
			t.Fatalf("symlink parent: %v", err)
		}

		err := verifyEphemeralTmpfsDir(filepath.Join(linkParent, "artifacts"), defaultArtifactMaxTotalBytes)
		if !errors.Is(err, errArtifactEphemeralRequired) || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected parent symlink errArtifactEphemeralRequired, got %v", err)
		}
	})

	t.Run("non-0700 directory rejected", func(t *testing.T) {
		t.Parallel()

		wideDir := filepath.Join(base, "wide-dir")
		if err := os.MkdirAll(wideDir, 0o755); err != nil {
			t.Fatalf("mkdir wideDir: %v", err)
		}

		if err := os.Chmod(wideDir, 0o755); err != nil {
			t.Fatalf("chmod wideDir: %v", err)
		}

		err := verifyEphemeralTmpfsDir(wideDir, defaultArtifactMaxTotalBytes)
		if !errors.Is(err, errArtifactEphemeralRequired) {
			t.Fatalf("expected errArtifactEphemeralRequired for 0755 dir, got %v", err)
		}
	})

	t.Run("special mode bits (sticky/setgid) on 0700 directory rejected", func(t *testing.T) {
		t.Parallel()

		stickyDir := filepath.Join(base, "sticky-dir")
		if err := os.MkdirAll(stickyDir, 0o700); err != nil {
			t.Fatalf("mkdir stickyDir: %v", err)
		}

		if err := os.Chmod(stickyDir, 0o700|os.ModeSticky); err != nil {
			t.Fatalf("chmod stickyDir: %v", err)
		}

		err := verifyEphemeralTmpfsDir(stickyDir, defaultArtifactMaxTotalBytes)
		if !errors.Is(err, errArtifactEphemeralRequired) {
			t.Fatalf("expected errArtifactEphemeralRequired for sticky 1700 dir, got %v", err)
		}
	})

	t.Run("newArtifactStore RequireEphemeral fails closed without touching non-tmpfs dir", func(t *testing.T) {
		t.Parallel()

		plainDir := filepath.Join(base, "plain-0700")
		if err := os.MkdirAll(plainDir, 0o700); err != nil {
			t.Fatalf("mkdir plainDir: %v", err)
		}

		if err := os.Chmod(plainDir, 0o700); err != nil {
			t.Fatalf("chmod plainDir: %v", err)
		}

		store, err := newArtifactStore(artifactStoreConfig{
			Dir:              plainDir,
			ReapInterval:     time.Hour,
			RequireEphemeral: true,
		})
		if !errors.Is(err, errArtifactEphemeralRequired) {
			if store != nil {
				_ = store.Close()
			}

			t.Fatalf("expected errArtifactEphemeralRequired for non-dedicated-tmpfs dir, got %v", err)
		}

		entries, readErr := os.ReadDir(plainDir)
		if readErr != nil {
			t.Fatalf("readdir plainDir: %v", readErr)
		}

		if len(entries) != 0 {
			t.Fatalf("expected failed preflight to leave dir untouched, found %d entries", len(entries))
		}
	})
}

func TestArtifactStore_LinuxRootHandleDevInoLifecycle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}

	dirSt, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t, got %T", dirInfo.Sys())
	}

	store, err := newArtifactStore(artifactStoreConfig{
		Dir:          dir,
		ReapInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("newArtifactStore: %v", err)
	}

	assertDevIno := func(stage string) {
		t.Helper()

		store.rootMu.RLock()
		root := store.root
		store.rootMu.RUnlock()

		if root == nil {
			t.Fatalf("%s: expected store.root != nil", stage)
		}

		rootInfo, statErr := root.Stat(".")
		if statErr != nil {
			t.Fatalf("%s: root.Stat(.): %v", stage, statErr)
		}

		rootSt, ok := rootInfo.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("%s: expected *syscall.Stat_t, got %T", stage, rootInfo.Sys())
		}

		if rootSt.Dev != dirSt.Dev || rootSt.Ino != dirSt.Ino {
			t.Fatalf("%s: root (Dev=%d, Ino=%d) != dir (Dev=%d, Ino=%d)", stage, rootSt.Dev, rootSt.Ino, dirSt.Dev, dirSt.Ino)
		}
	}

	assertDevIno("init")

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "linux-root"}

	meta, err := store.Put(tenant, artifactPutParams{
		Account:  "user@example.com",
		Provider: ProviderGoogle,
		Filename: "devino.bin",
	}, 0, bytes.NewReader([]byte("linux-root-dev-ino")))
	if err != nil {
		_ = store.Close()

		t.Fatalf("Put: %v", err)
	}

	assertDevIno("after Put")

	_, _, rel, err := store.OpenVerified(tenant, meta.ID)
	if err != nil {
		_ = store.Close()

		t.Fatalf("OpenVerified: %v", err)
	}

	assertDevIno("during OpenVerified")

	rel()

	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	store.rootMu.RLock()
	rootAfter := store.root
	store.rootMu.RUnlock()

	if rootAfter != nil {
		t.Fatal("expected store.root == nil after Close")
	}
}
