//go:build linux

package mcp

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	tmpfsMagic          int64 = 0x01021994 // Linux TMPFS_MAGIC
	procSelfMountInfo         = "/proc/self/mountinfo"
	mountInfoMaxLineLen       = 1 << 20 // 1 MiB
)

type mountInfoEntry struct {
	majorMinor   string
	mountPoint   string
	mountOptions []string
	fsType       string
	superOptions []string
}

// verifyEphemeralTmpfsDir verifies that dir is a pre-existing, non-symlink
// directory mounted on a dedicated tmpfs with 0700 permissions, owned by the
// current effective UID, mounted rw,nodev,nosuid,noexec, and with sufficient
// filesystem capacity.
func verifyEphemeralTmpfsDir(dir string, minCapacityBytes int64) error {
	root, _, err := openAndVerifyEphemeralTmpfsRoot(dir, minCapacityBytes)
	if err != nil {
		return err
	}

	_ = root.Close()

	return nil
}

// openAndVerifyEphemeralTmpfsRoot verifies dir as a dedicated ephemeral tmpfs
// mount and returns the pinned *os.Root handle for that exact verified
// directory together with its canonical cleaned path.
func openAndVerifyEphemeralTmpfsRoot(dir string, minCapacityBytes int64) (*os.Root, string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, "", fmt.Errorf("%w: artifact directory must be explicitly configured", errArtifactEphemeralRequired)
	}

	cleaned := filepath.Clean(trimmed)
	if !filepath.IsAbs(cleaned) {
		return nil, "", fmt.Errorf("%w: artifact directory %q must be an absolute path", errArtifactEphemeralRequired, trimmed)
	}

	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("%w: stat artifact directory %q: %w", errArtifactEphemeralRequired, cleaned, err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("%w: artifact directory %q must not be a symlink", errArtifactEphemeralRequired, cleaned)
	}

	if !info.IsDir() {
		return nil, "", fmt.Errorf("%w: artifact path %q is not a directory", errArtifactEphemeralRequired, cleaned)
	}

	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("%w: resolve artifact directory %q: %w", errArtifactEphemeralRequired, cleaned, err)
	}

	if resolved != cleaned {
		return nil, "", fmt.Errorf("%w: artifact directory %q contains symlink component (resolves to %q)", errArtifactEphemeralRequired, cleaned, resolved)
	}

	// Pin the directory via *os.Root so all subsequent store operations remain
	// confined to this exact directory handle.
	root, err := os.OpenRoot(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("%w: open artifact directory root %q: %w", errArtifactEphemeralRequired, cleaned, err)
	}

	closeRoot := true

	defer func() {
		if closeRoot {
			_ = root.Close()
		}
	}()

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, "", fmt.Errorf("%w: open pinned artifact directory %q: %w", errArtifactEphemeralRequired, cleaned, err)
	}

	defer func() { _ = dirFile.Close() }()

	fd := int(dirFile.Fd())

	var st syscall.Stat_t
	if fstatErr := syscall.Fstat(fd, &st); fstatErr != nil {
		return nil, "", fmt.Errorf("%w: fstat artifact directory %q: %w", errArtifactEphemeralRequired, cleaned, fstatErr)
	}

	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil, "", fmt.Errorf("%w: opened artifact path %q is not a directory", errArtifactEphemeralRequired, cleaned)
	}

	// Re-verify non-symlink path identity against the pinned root FD to eliminate
	// any symlink swap between the pre-open check and os.OpenRoot.
	noFollowFD, err := syscall.Open(cleaned, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("%w: open artifact directory %q without following symlinks: %w", errArtifactEphemeralRequired, cleaned, err)
	}

	var noFollowSt syscall.Stat_t
	noFollowStatErr := syscall.Fstat(noFollowFD, &noFollowSt)
	_ = syscall.Close(noFollowFD)

	if noFollowStatErr != nil {
		return nil, "", fmt.Errorf("%w: fstat non-symlink artifact directory %q: %w", errArtifactEphemeralRequired, cleaned, noFollowStatErr)
	}

	if noFollowSt.Dev != st.Dev || noFollowSt.Ino != st.Ino {
		return nil, "", fmt.Errorf("%w: artifact directory %q changed during verification", errArtifactEphemeralRequired, cleaned)
	}

	resolvedAfter, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("%w: resolve artifact directory %q after open: %w", errArtifactEphemeralRequired, cleaned, err)
	}

	if resolvedAfter != cleaned {
		return nil, "", fmt.Errorf("%w: artifact directory %q contains symlink component (resolves to %q)", errArtifactEphemeralRequired, cleaned, resolvedAfter)
	}

	// Mask 0o7777 so setuid, setgid, and sticky bits are also rejected.
	if perm := st.Mode & 0o7777; perm != 0o700 {
		return nil, "", fmt.Errorf("%w: artifact directory %q mode is %04o, want 0700", errArtifactEphemeralRequired, cleaned, perm)
	}

	euid := os.Geteuid()
	if euid < 0 || uint64(st.Uid) != uint64(euid) {
		return nil, "", fmt.Errorf("%w: artifact directory %q owner uid %d does not match effective uid %d", errArtifactEphemeralRequired, cleaned, st.Uid, euid)
	}

	var stfs syscall.Statfs_t
	if statfsErr := syscall.Fstatfs(fd, &stfs); statfsErr != nil {
		return nil, "", fmt.Errorf("%w: fstatfs artifact directory %q: %w", errArtifactEphemeralRequired, cleaned, statfsErr)
	}

	if int64(stfs.Type) != tmpfsMagic {
		return nil, "", fmt.Errorf("%w: artifact directory %q is not on tmpfs (fs magic 0x%x)", errArtifactEphemeralRequired, cleaned, int64(stfs.Type))
	}

	if stfs.Bsize <= 0 || stfs.Blocks == 0 {
		return nil, "", fmt.Errorf("%w: artifact directory %q tmpfs reports zero capacity", errArtifactEphemeralRequired, cleaned)
	}

	bsize := uint64(stfs.Bsize)
	totalBytes := uint64(math.MaxUint64)

	if stfs.Blocks <= math.MaxUint64/bsize {
		totalBytes = stfs.Blocks * bsize
	}

	if minCapacityBytes > 0 {
		if totalBytes < uint64(minCapacityBytes) {
			return nil, "", fmt.Errorf(
				"%w: artifact directory %q tmpfs capacity %d bytes is smaller than required %d bytes",
				errArtifactEphemeralRequired,
				cleaned,
				totalBytes,
				minCapacityBytes,
			)
		}
	} else if stfs.Bavail == 0 {
		return nil, "", fmt.Errorf("%w: artifact directory %q tmpfs reports zero available space", errArtifactEphemeralRequired, cleaned)
	}

	mountFile, err := os.Open(procSelfMountInfo)
	if err != nil {
		return nil, "", fmt.Errorf("%w: open %s: %w", errArtifactEphemeralRequired, procSelfMountInfo, err)
	}

	defer func() { _ = mountFile.Close() }()

	entry, found, err := parseMountInfoForPath(mountFile, cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("%w: parse %s: %w", errArtifactEphemeralRequired, procSelfMountInfo, err)
	}

	if !found {
		return nil, "", fmt.Errorf("%w: no mountinfo entry found for %q", errArtifactEphemeralRequired, cleaned)
	}

	if err := verifyMountInfoEntry(entry, cleaned); err != nil {
		return nil, "", err
	}

	wantDev := formatLinuxDev(uint64(st.Dev))
	if entry.majorMinor != "" && entry.majorMinor != wantDev {
		return nil, "", fmt.Errorf(
			"%w: artifact directory %q device %s does not match mountinfo device %s",
			errArtifactEphemeralRequired,
			cleaned,
			wantDev,
			entry.majorMinor,
		)
	}

	closeRoot = false

	return root, cleaned, nil
}

// parseMountInfoForPath finds the active longest-prefix mount entry for target
// in a /proc/self/mountinfo stream. When multiple mounts share the same mount
// point (overmounts), the later entry wins.
func parseMountInfoForPath(r io.Reader, target string) (mountInfoEntry, bool, error) {
	cleanTarget := filepath.Clean(strings.TrimSpace(target))
	if !filepath.IsAbs(cleanTarget) {
		return mountInfoEntry{}, false, fmt.Errorf("%w: mountinfo target %q must be absolute", errArtifactEphemeralRequired, target)
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), mountInfoMaxLineLen)

	var (
		best    mountInfoEntry
		bestLen int
		found   bool
	)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		entry, ok := parseMountInfoLine(line)
		if !ok {
			continue
		}

		if !mountPointMatchesTarget(entry.mountPoint, cleanTarget) {
			continue
		}

		mpLen := len(entry.mountPoint)
		if !found || mpLen >= bestLen {
			best = entry
			bestLen = mpLen
			found = true
		}
	}

	if err := scanner.Err(); err != nil {
		return mountInfoEntry{}, false, fmt.Errorf("read mountinfo: %w", err)
	}

	return best, found, nil
}

func parseMountInfoLine(line string) (mountInfoEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return mountInfoEntry{}, false
	}

	sepIdx := -1

	for i := 6; i < len(fields); i++ {
		if fields[i] == "-" {
			sepIdx = i
			break
		}
	}

	if sepIdx < 6 || sepIdx+2 >= len(fields) {
		return mountInfoEntry{}, false
	}

	var superOpts []string
	if sepIdx+3 < len(fields) {
		superOpts = splitMountOptions(fields[sepIdx+3])
	}

	return mountInfoEntry{
		majorMinor:   fields[2],
		mountPoint:   filepath.Clean(unescapeMountInfoPath(fields[4])),
		mountOptions: splitMountOptions(fields[5]),
		fsType:       fields[sepIdx+1],
		superOptions: superOpts,
	}, true
}

func splitMountOptions(raw string) []string {
	if raw == "" {
		return nil
	}

	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))

	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}

	return out
}

func mountPointMatchesTarget(mountPoint, cleanTarget string) bool {
	if mountPoint == cleanTarget {
		return true
	}

	if mountPoint == "/" {
		return strings.HasPrefix(cleanTarget, "/")
	}

	return strings.HasPrefix(cleanTarget, mountPoint+"/")
}

// unescapeMountInfoPath decodes Linux proc mountinfo octal escape sequences
// (e.g. \040 for space, \011 for tab, \012 for newline, \134 for backslash).
func unescapeMountInfoPath(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}

	var sb strings.Builder
	sb.Grow(len(raw))

	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+3 < len(raw) &&
			isOctalDigit(raw[i+1]) && isOctalDigit(raw[i+2]) && isOctalDigit(raw[i+3]) {
			v, err := strconv.ParseUint(raw[i+1:i+4], 8, 8)
			if err == nil {
				sb.WriteByte(byte(v))
				i += 3

				continue
			}
		}

		sb.WriteByte(raw[i])
	}

	return sb.String()
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

// verifyMountInfoEntry verifies that entry describes a dedicated rw tmpfs mount
// mounted directly at targetDir with nodev, nosuid, and noexec options.
func verifyMountInfoEntry(entry mountInfoEntry, targetDir string) error {
	cleanTarget := filepath.Clean(strings.TrimSpace(targetDir))
	if entry.mountPoint != cleanTarget {
		return fmt.Errorf(
			"%w: artifact directory %q must be a dedicated tmpfs mount point (resolved mount is %q)",
			errArtifactEphemeralRequired,
			cleanTarget,
			entry.mountPoint,
		)
	}

	if entry.fsType != "tmpfs" {
		return fmt.Errorf(
			"%w: artifact directory %q filesystem type is %q, want tmpfs",
			errArtifactEphemeralRequired,
			cleanTarget,
			entry.fsType,
		)
	}

	for _, reqOpt := range []string{"rw", "nodev", "nosuid", "noexec"} {
		if !mountOptionPresent(entry.mountOptions, reqOpt) {
			return fmt.Errorf(
				"%w: artifact directory %q tmpfs mount is missing required option %q",
				errArtifactEphemeralRequired,
				cleanTarget,
				reqOpt,
			)
		}
	}

	if mountOptionPresent(entry.superOptions, "ro") {
		return fmt.Errorf(
			"%w: artifact directory %q tmpfs superblock is mounted read-only",
			errArtifactEphemeralRequired,
			cleanTarget,
		)
	}

	return nil
}

func mountOptionPresent(options []string, target string) bool {
	for _, opt := range options {
		if opt == target {
			return true
		}
	}

	return false
}

func formatLinuxDev(dev uint64) string {
	major := ((dev >> 8) & 0xfff) | ((dev >> 32) & ^uint64(0xfff))
	minor := (dev & 0xff) | ((dev >> 12) & 0xffffff00)

	return fmt.Sprintf("%d:%d", major, minor)
}
