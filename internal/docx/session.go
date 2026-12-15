// Package docx provides read/write access to OOXML (.docx) documents.
//
// A DOCX file is a ZIP archive containing XML parts. The EditSession type
// opens a DOCX, lazily parses individual XML parts into etree Documents,
// caches them, and can save modifications atomically (write to temp, rename).
package docx

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/beevik/etree"
)

// Sentinel errors for session operations.
var (
	errPartNotFound = errors.New("part not found in docx")
	// ErrOutputTooLarge is returned by SaveBounded when compressed or uncompressed
	// output exceeds the configured byte budget.
	ErrOutputTooLarge = errors.New("docx output exceeds size limit")
)

// xmlDoc holds both the raw bytes and parsed DOM for a single ZIP entry.
type xmlDoc struct {
	raw []byte          // original bytes from the ZIP
	doc *etree.Document // lazily parsed XML
}

// EditSession provides lazy, cached access to the XML parts of a DOCX file.
// It supports atomic save: modifications are written to a temp file and then
// renamed, so the source file is never partially overwritten.
type EditSession struct {
	path    string             // original DOCX file path
	zipFile *zip.ReadCloser    // opened ZIP handle
	parts   map[string]*xmlDoc // cached parsed XML DOMs (keyed by ZIP entry name)
	dirty   map[string]bool    // parts that have been modified
	rawData map[string][]byte  // raw bytes for all entries (read eagerly)
}

// Open opens a DOCX file and returns an EditSession.
// The ZIP handle remains open until Close is called.
func Open(path string) (*EditSession, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("open docx %s: %w", path, err)
	}

	session, err := openFromZipReader(&zr.Reader, path, zr)
	if err != nil {
		_ = zr.Close()
		return nil, err
	}

	return session, nil
}

// OpenReaderAt opens a DOCX archive directly from an io.ReaderAt bounded to size
// bytes and returns an EditSession without performing any path-based file opens.
func OpenReaderAt(r io.ReaderAt, size int64) (*EditSession, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("open docx reader: %w", err)
	}

	return openFromZipReader(zr, "", nil)
}

func openFromZipReader(zr *zip.Reader, path string, rc *zip.ReadCloser) (*EditSession, error) {
	// Read all raw entries eagerly so we can copy them on Save.
	rawData := make(map[string][]byte, len(zr.File))

	for _, f := range zr.File {
		entryRC, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open entry %s: %w", f.Name, err)
		}

		data, err := io.ReadAll(entryRC)
		_ = entryRC.Close()

		if err != nil {
			return nil, fmt.Errorf("read entry %s: %w", f.Name, err)
		}

		rawData[f.Name] = data
	}

	return &EditSession{
		path:    path,
		zipFile: rc,
		parts:   make(map[string]*xmlDoc),
		dirty:   make(map[string]bool),
		rawData: rawData,
	}, nil
}

// Part returns the parsed XML document for a given part path
// (e.g. "word/document.xml"). It lazily parses on first access and caches
// the result for subsequent calls.
func (s *EditSession) Part(name string) (*etree.Document, error) {
	// Return cached parse if available.
	if xd, ok := s.parts[name]; ok && xd.doc != nil {
		return xd.doc, nil
	}

	raw, ok := s.rawData[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", errPartNotFound, name)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return nil, fmt.Errorf("parse xml %s: %w", name, err)
	}

	s.parts[name] = &xmlDoc{raw: raw, doc: doc}

	return doc, nil
}

// RawPart returns the raw bytes for a ZIP entry without parsing XML.
func (s *EditSession) RawPart(name string) ([]byte, error) {
	raw, ok := s.rawData[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", errPartNotFound, name)
	}

	return raw, nil
}

// MarkDirty marks a part as modified. Dirty parts are re-serialized from
// their etree Document when Save is called.
func (s *EditSession) MarkDirty(name string) {
	s.dirty[name] = true
}

// errDirtyPartNoParsed is returned when a dirty part has no parsed document.
var errDirtyPartNoParsed = errors.New("dirty part has no parsed document")

type boundedWriter struct {
	w       io.Writer
	written int64
	limit   int64
}

func (bw *boundedWriter) Write(p []byte) (int, error) {
	if bw.limit > 0 && bw.written+int64(len(p)) > bw.limit {
		return 0, ErrOutputTooLarge
	}

	n, err := bw.w.Write(p)
	bw.written += int64(n)

	if err != nil {
		return n, fmt.Errorf("write bounded output: %w", err)
	}

	return n, nil
}

// Save writes the DOCX to outputPath. Unmodified entries are copied verbatim
// from the original ZIP. Dirty parts are serialized from their cached DOM.
func (s *EditSession) Save(outputPath string) error {
	return s.SaveBounded(outputPath, 0, 0)
}

// SaveToWriterBounded streams the DOCX ZIP archive directly into w while
// enforcing optional positive limits on total compressed bytes written and
// total uncompressed entry bytes. It returns the number of compressed bytes
// written to w (including any partial write before an error).
func (s *EditSession) SaveToWriterBounded(w io.Writer, maxCompressedBytes, maxUncompressedBytes int64) (int64, error) {
	compWriter := &boundedWriter{w: w, limit: maxCompressedBytes}
	zw := zip.NewWriter(compWriter)

	// Collect entry names in a deterministic order.
	names := s.ListParts()

	var totalUncompressed int64

	for _, name := range names {
		entryOut, err := zw.Create(name)
		if err != nil {
			_ = zw.Close()

			return compWriter.written, fmt.Errorf("create zip entry %s: %w", name, err)
		}

		if s.dirty[name] {
			// Stream-serialize the modified DOM directly into the bounded ZIP entry.
			xd, ok := s.parts[name]
			if !ok || xd.doc == nil {
				_ = zw.Close()

				return compWriter.written, fmt.Errorf("%w: %s", errDirtyPartNoParsed, name)
			}

			var entryLimit int64
			if maxUncompressedBytes > 0 {
				entryLimit = maxUncompressedBytes - totalUncompressed
				if entryLimit <= 0 {
					_ = zw.Close()

					return compWriter.written, fmt.Errorf("serialize %s: %w", name, ErrOutputTooLarge)
				}
			}

			// Serialize without Indent so whitespace-only xml:space="preserve" leaves
			// (such as preserved spaces between runs or in <w:delText>) are never stripped.
			entryWriter := &boundedWriter{w: entryOut, limit: entryLimit}

			n, err := xd.doc.WriteTo(entryWriter)
			if err != nil {
				_ = zw.Close()

				return compWriter.written, fmt.Errorf("serialize %s: %w", name, err)
			}

			totalUncompressed += n
		} else {
			raw := s.rawData[name]
			if maxUncompressedBytes > 0 && totalUncompressed+int64(len(raw)) > maxUncompressedBytes {
				_ = zw.Close()

				return compWriter.written, fmt.Errorf("copy %s: %w", name, ErrOutputTooLarge)
			}

			// Copy unmodified entry verbatim.
			if _, err := entryOut.Write(raw); err != nil {
				_ = zw.Close()

				return compWriter.written, fmt.Errorf("copy %s: %w", name, err)
			}

			totalUncompressed += int64(len(raw))
		}
	}

	if err := zw.Close(); err != nil {
		return compWriter.written, fmt.Errorf("close zip writer: %w", err)
	}

	return compWriter.written, nil
}

// SaveBounded writes the DOCX to outputPath while enforcing optional positive
// limits on the total compressed ZIP size and total uncompressed entry bytes.
func (s *EditSession) SaveBounded(outputPath string, maxCompressedBytes, maxUncompressedBytes int64) error {
	// Write to a temp file first, then rename for atomicity.
	dir := filepath.Dir(outputPath)

	tmp, err := os.CreateTemp(dir, ".docx-save-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}

	tmpPath := tmp.Name()
	cleanup := true

	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := s.SaveToWriterBounded(tmp, maxCompressedBytes, maxUncompressedBytes); err != nil {
		_ = tmp.Close()

		return err
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	// Atomic rename.
	if err := os.Rename(tmpPath, outputPath); err != nil {
		return fmt.Errorf("rename to %s: %w", outputPath, err)
	}

	cleanup = false

	return nil
}

// SaveInPlace saves the modified DOCX back to its original path.
// Uses temp file + rename for atomicity.
func (s *EditSession) SaveInPlace() error {
	return s.Save(s.path)
}

// Close releases resources held by the EditSession.
func (s *EditSession) Close() error {
	if s.zipFile != nil {
		return fmt.Errorf("close zip: %w", s.zipFile.Close())
	}

	return nil
}

// ListParts returns all file paths in the DOCX ZIP, sorted alphabetically.
func (s *EditSession) ListParts() []string {
	names := make([]string, 0, len(s.rawData))

	for name := range s.rawData {
		names = append(names, name)
	}

	sort.Strings(names)

	return names
}

// AddRawPart injects a new ZIP entry into the session with the given raw bytes.
// If the part already exists, it is overwritten. The part is also marked dirty
// so that subsequent Save calls serialize it from the cached DOM if parsed.
func (s *EditSession) AddRawPart(name string, data []byte) {
	s.rawData[name] = data
}

// Path returns the original file path of the DOCX.
func (s *EditSession) Path() string {
	return s.path
}
