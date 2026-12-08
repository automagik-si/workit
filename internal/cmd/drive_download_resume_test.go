package cmd

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

func TestResumeDriveFile(t *testing.T) {
	const full = "hello, resumable world"
	sum := md5.Sum([]byte(full))
	goodMD5 := hex.EncodeToString(sum[:])

	newSvc := func(t *testing.T, h http.HandlerFunc) *drive.Service {
		t.Helper()
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		svc, err := drive.NewService(context.Background(),
			option.WithoutAuthentication(),
			option.WithHTTPClient(srv.Client()),
			option.WithEndpoint(srv.URL+"/"),
		)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}
	partial := func(t *testing.T) string {
		t.Helper()
		dest := filepath.Join(t.TempDir(), "file.bin")
		if err := os.WriteFile(dest, []byte(full[:5]), 0o600); err != nil {
			t.Fatal(err)
		}
		return dest
	}
	// rangeServer serves `body` from the requested offset with a 206.
	rangeServer := func(t *testing.T, body string, gotRange *string) http.HandlerFunc {
		t.Helper()
		return func(w http.ResponseWriter, r *http.Request) {
			*gotRange = r.Header.Get("Range")
			var off int
			if _, err := fmt.Sscanf(*gotRange, "bytes=%d-", &off); err != nil {
				t.Errorf("bad Range %q", *gotRange)
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, len(body)-1, len(body)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, body[off:])
		}
	}
	meta := &drive.File{Id: "id1", MimeType: "application/octet-stream", Size: int64(len(full)), Md5Checksum: goodMD5}

	t.Run("sends Range and appends", func(t *testing.T) {
		var gotRange string
		dest := partial(t)
		_, n, err := resumeDriveFile(context.Background(), newSvc(t, rangeServer(t, full, &gotRange)), meta, dest)
		if err != nil {
			t.Fatalf("resume: %v", err)
		}
		if gotRange != "bytes=5-" {
			t.Fatalf("Range = %q", gotRange)
		}
		b, _ := os.ReadFile(dest)
		if string(b) != full || n != int64(len(full)) {
			t.Fatalf("got %q (%d bytes)", b, n)
		}
	})

	t.Run("200 fails closed", func(t *testing.T) {
		dest := partial(t)
		svc := newSvc(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, full) })
		if _, _, err := resumeDriveFile(context.Background(), svc, meta, dest); err == nil || !strings.Contains(err.Error(), "206") {
			t.Fatalf("expected 206 error, got %v", err)
		}
		if b, _ := os.ReadFile(dest); string(b) != full[:5] {
			t.Fatalf("partial file modified: %q", b)
		}
	})

	t.Run("size mismatch fails", func(t *testing.T) {
		var gotRange string
		m := *meta
		m.Size++
		_, _, err := resumeDriveFile(context.Background(), newSvc(t, rangeServer(t, full, &gotRange)), &m, partial(t))
		if err == nil || !strings.Contains(err.Error(), "size mismatch") {
			t.Fatalf("expected size mismatch, got %v", err)
		}
	})

	t.Run("md5 mismatch fails", func(t *testing.T) {
		var gotRange string
		corrupt := full[:5] + strings.Repeat("x", len(full)-5)
		_, _, err := resumeDriveFile(context.Background(), newSvc(t, rangeServer(t, corrupt, &gotRange)), meta, partial(t))
		if err == nil || !strings.Contains(err.Error(), "md5 mismatch") {
			t.Fatalf("expected md5 mismatch, got %v", err)
		}
	})
}
