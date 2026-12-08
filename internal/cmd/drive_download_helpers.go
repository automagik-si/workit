package cmd

import (
	"context"
	"crypto/md5" //nolint:gosec // Drive exposes md5Checksum; used for integrity, not security
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/api/drive/v3"

	"github.com/automagik-dev/workit/internal/config"
)

func resolveDriveDownloadDestPath(meta *drive.File, outPathFlag string) (string, error) {
	if meta == nil {
		return "", errors.New("missing file metadata")
	}
	if strings.TrimSpace(meta.Id) == "" {
		return "", errors.New("file has no id")
	}
	if strings.TrimSpace(meta.Name) == "" {
		return "", errors.New("file has no name")
	}

	destPath := strings.TrimSpace(outPathFlag)
	// Expand ~ to home directory (shell doesn't expand when path is quoted).
	if destPath != "" {
		expanded, err := config.ExpandPath(destPath)
		if err != nil {
			return "", err
		}
		destPath = expanded
	}
	// Sanitize filename to prevent path traversal.
	safeName := filepath.Base(meta.Name)
	if safeName == "" || safeName == "." || safeName == ".." {
		safeName = "download"
	}
	defaultName := fmt.Sprintf("%s_%s", meta.Id, safeName)

	if destPath == "" {
		dir, err := config.EnsureDriveDownloadsDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, defaultName), nil
	}

	if st, err := os.Stat(destPath); err == nil && st.IsDir() {
		return filepath.Join(destPath, defaultName), nil
	}
	return destPath, nil
}

// resumeDriveFile continues an interrupted binary download: it requests only the
// bytes missing from destPath (Range: bytes=<size>-), appends them, and verifies
// the result against the Drive metadata size and md5Checksum when present.
// It fails closed if the server does not honour the Range request.
func resumeDriveFile(ctx context.Context, svc *drive.Service, meta *drive.File, destPath string) (string, int64, error) {
	if strings.HasPrefix(meta.MimeType, "application/vnd.google-apps.") {
		return "", 0, usage("--resume is not supported for Google Workspace exports")
	}

	f, err := os.OpenFile(destPath, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // user-provided path
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return "", 0, err
	}
	if meta.Size > 0 && offset > meta.Size {
		return "", 0, fmt.Errorf("cannot resume: %s has %d bytes, more than the remote file (%d bytes)", destPath, offset, meta.Size)
	}

	if meta.Size == 0 || offset < meta.Size {
		call := svc.Files.Get(meta.Id).SupportsAllDrives(true).Context(ctx)
		wantStatus := http.StatusOK
		if offset > 0 {
			call.Header().Set("Range", fmt.Sprintf("bytes=%d-", offset))
			wantStatus = http.StatusPartialContent
		}
		resp, dlErr := call.Download()
		if dlErr != nil {
			return "", 0, dlErr
		}
		defer resp.Body.Close()

		if resp.StatusCode != wantStatus {
			return "", 0, fmt.Errorf("cannot resume: expected HTTP %d for Range request, got %s", wantStatus, resp.Status)
		}
		if offset > 0 && !strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", offset)) {
			return "", 0, fmt.Errorf("cannot resume: unexpected Content-Range %q for offset %d", resp.Header.Get("Content-Range"), offset)
		}
		n, copyErr := io.Copy(f, resp.Body)
		if copyErr != nil {
			return "", 0, copyErr
		}
		offset += n
	}

	if meta.Size > 0 && offset != meta.Size {
		return "", 0, fmt.Errorf("size mismatch after resume: %s has %d bytes, Drive reports %d", destPath, offset, meta.Size)
	}
	if meta.Md5Checksum != "" {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", 0, err
		}
		h := md5.New() //nolint:gosec // integrity check against Drive md5Checksum
		if _, err := io.Copy(h, f); err != nil {
			return "", 0, err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != meta.Md5Checksum {
			return "", 0, fmt.Errorf("md5 mismatch after resume: %s has %s, Drive reports %s; delete it and download again", destPath, got, meta.Md5Checksum)
		}
	}
	return destPath, offset, nil
}
