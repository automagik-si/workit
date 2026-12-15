package docx_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"

	"github.com/automagik-si/workit/internal/docx"
)

func TestTrackReplace(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "track.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Hello world</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	n, err := docx.TrackReplace(session, "Hello", "Goodbye", "Test Author")
	if err != nil {
		t.Fatalf("TrackReplace: %v", err)
	}

	if n != 1 {
		t.Errorf("replacements = %d, want 1", n)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	session.Close()

	// Verify the XML structure.
	session2, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer session2.Close()

	doc, err := session2.Part("word/document.xml")
	if err != nil {
		t.Fatalf("Part: %v", err)
	}

	xml, _ := doc.WriteToString()

	// Verify <w:del> is present with old text.
	if !strings.Contains(xml, "delText") {
		t.Errorf("expected <w:delText> in output, got:\n%s", xml)
	}

	if !strings.Contains(xml, "Hello") {
		t.Errorf("expected deleted text 'Hello' in output, got:\n%s", xml)
	}

	// Verify <w:ins> is present with new text.
	if !strings.Contains(xml, "<w:ins") {
		t.Errorf("expected <w:ins> in output, got:\n%s", xml)
	}

	if !strings.Contains(xml, "Goodbye") {
		t.Errorf("expected inserted text 'Goodbye' in output, got:\n%s", xml)
	}

	// Verify author attribution.
	if !strings.Contains(xml, `w:author="Test Author"`) {
		t.Errorf("expected author attribution, got:\n%s", xml)
	}

	// Verify surrounding text " world" is preserved.
	if !strings.Contains(xml, "world") {
		t.Errorf("expected surrounding text 'world' preserved, got:\n%s", xml)
	}
}

func TestAcceptChanges(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "accept.docx")
	// Build a doc with existing tracked changes.
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:del w:id="1" w:author="Bot" w:date="2026-02-24T12:00:00Z">
        <w:r><w:delText xml:space="preserve">old</w:delText></w:r>
      </w:del>
      <w:ins w:id="2" w:author="Bot" w:date="2026-02-24T12:00:00Z">
        <w:r><w:t xml:space="preserve">new</w:t></w:r>
      </w:ins>
    </w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	if acceptErr := docx.AcceptChanges(session); acceptErr != nil {
		t.Fatalf("AcceptChanges: %v", acceptErr)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	session.Close()

	// Re-open and verify.
	session2, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer session2.Close()

	md, err := docx.ReadAsMarkdown(session2)
	if err != nil {
		t.Fatalf("ReadAsMarkdown: %v", err)
	}

	// After accepting: "old" should be gone, "new" should remain.
	if strings.Contains(md, "old") {
		t.Errorf("deleted text 'old' should be removed after accept, got:\n%s", md)
	}

	if !strings.Contains(md, "new") {
		t.Errorf("inserted text 'new' should remain after accept, got:\n%s", md)
	}

	// Verify no tracked change markers remain.
	doc, _ := session2.Part("word/document.xml")

	xml, _ := doc.WriteToString()
	if strings.Contains(xml, "<w:del") {
		t.Errorf("expected no <w:del> after accept, got:\n%s", xml)
	}

	if strings.Contains(xml, "<w:ins") {
		t.Errorf("expected no <w:ins> after accept, got:\n%s", xml)
	}
}

func TestRejectChanges(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "reject.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:del w:id="1" w:author="Bot" w:date="2026-02-24T12:00:00Z">
        <w:r><w:delText xml:space="preserve">old</w:delText></w:r>
      </w:del>
      <w:ins w:id="2" w:author="Bot" w:date="2026-02-24T12:00:00Z">
        <w:r><w:t xml:space="preserve">new</w:t></w:r>
      </w:ins>
    </w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	if rejectErr := docx.RejectChanges(session); rejectErr != nil {
		t.Fatalf("RejectChanges: %v", rejectErr)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	session.Close()

	// Re-open and verify.
	session2, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer session2.Close()

	md, err := docx.ReadAsMarkdown(session2)
	if err != nil {
		t.Fatalf("ReadAsMarkdown: %v", err)
	}

	// After rejecting: "new" should be gone, "old" should remain (as regular text).
	if strings.Contains(md, "new") {
		t.Errorf("inserted text 'new' should be removed after reject, got:\n%s", md)
	}

	if !strings.Contains(md, "old") {
		t.Errorf("deleted text 'old' should be restored after reject, got:\n%s", md)
	}

	// Verify no tracked change markers remain.
	doc, _ := session2.Part("word/document.xml")

	xml, _ := doc.WriteToString()
	if strings.Contains(xml, "<w:del") {
		t.Errorf("expected no <w:del> after reject, got:\n%s", xml)
	}

	if strings.Contains(xml, "<w:ins") {
		t.Errorf("expected no <w:ins> after reject, got:\n%s", xml)
	}
}

func TestTrackReplacePreservesFormatting(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "format.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:rPr><w:b/></w:rPr>
        <w:t>Bold Hello world</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	n, err := docx.TrackReplace(session, "Hello", "Hi", "Reviewer")
	if err != nil {
		t.Fatalf("TrackReplace: %v", err)
	}

	if n != 1 {
		t.Errorf("replacements = %d, want 1", n)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	session.Close()

	session2, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer session2.Close()

	doc, err := session2.Part("word/document.xml")
	if err != nil {
		t.Fatalf("Part: %v", err)
	}

	xml, _ := doc.WriteToString()

	// The bold formatting should be preserved in the del/ins runs.
	// The <w:b/> element should appear inside both the del and ins run properties.
	body := findBodyFromDoc(doc)
	if body == nil {
		t.Fatal("no body")
	}

	p := firstParagraph(body)
	if p == nil {
		t.Fatal("no paragraph")
	}

	// Check that "Bold " (text before match) preserves bold formatting.
	foundBoldBefore := false

	for _, child := range p.ChildElements() {
		if child.Tag == "r" {
			txt := extractRunText(child)
			if strings.Contains(txt, "Bold") {
				if hasBoldFormatting(child) {
					foundBoldBefore = true
				}
			}
		}
	}

	if !foundBoldBefore {
		t.Errorf("text before match should preserve bold formatting, got:\n%s", xml)
	}

	// Check that <w:del> and <w:ins> runs have bold formatting.
	foundBoldDel := false
	foundBoldIns := false

	for _, child := range p.ChildElements() {
		if child.Tag == "del" {
			for _, r := range child.ChildElements() {
				if r.Tag == "r" && hasBoldFormatting(r) {
					foundBoldDel = true
				}
			}
		}

		if child.Tag == "ins" {
			for _, r := range child.ChildElements() {
				if r.Tag == "r" && hasBoldFormatting(r) {
					foundBoldIns = true
				}
			}
		}
	}

	if !foundBoldDel {
		t.Errorf("deleted run should preserve bold formatting, got:\n%s", xml)
	}

	if !foundBoldIns {
		t.Errorf("inserted run should preserve bold formatting, got:\n%s", xml)
	}
}

func TestTrackReplaceRoundTrip(t *testing.T) {
	// TrackReplace followed by AcceptChanges should produce the same result
	// as a plain Replace.
	tmp := filepath.Join(t.TempDir(), "roundtrip.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>The quick brown fox</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	n, err := docx.TrackReplace(session, "quick brown", "slow red", "Bot")
	if err != nil {
		t.Fatalf("TrackReplace: %v", err)
	}

	if n != 1 {
		t.Errorf("replacements = %d, want 1", n)
	}

	if acceptErr := docx.AcceptChanges(session); acceptErr != nil {
		t.Fatalf("AcceptChanges: %v", acceptErr)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	session.Close()

	session2, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer session2.Close()

	md, err := docx.ReadAsMarkdown(session2)
	if err != nil {
		t.Fatalf("ReadAsMarkdown: %v", err)
	}

	if !strings.Contains(md, "The slow red fox") {
		t.Errorf("expected 'The slow red fox', got:\n%s", md)
	}
}

func TestTrackReplaceRepeatedInSingleRun(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "repeated-single-run.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:rPr><w:b/></w:rPr>
        <w:t>Master Services Agreement</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	preCount, err := docx.CountTrackReplaceMatches(session, "er")
	if err != nil {
		t.Fatalf("CountTrackReplaceMatches: %v", err)
	}

	if preCount != 2 {
		t.Fatalf("preCount = %d, want 2", preCount)
	}

	n, err := docx.TrackReplace(session, "er", "ER", "Reviewer")
	if err != nil {
		t.Fatalf("TrackReplace: %v", err)
	}

	if n != 2 {
		t.Fatalf("replacements = %d, want 2", n)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}

	session.Close()

	// Verify AcceptChanges produces exact expected text.
	accPath := filepath.Join(t.TempDir(), "accepted.docx")

	accSession, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open accept: %v", err)
	}
	defer accSession.Close()

	if accErr := docx.AcceptChanges(accSession); accErr != nil {
		t.Fatalf("AcceptChanges: %v", accErr)
	}

	if saveErr := accSession.Save(accPath); saveErr != nil {
		t.Fatalf("Save accepted: %v", saveErr)
	}

	accMD, err := docx.ReadAsMarkdown(accSession)
	if err != nil {
		t.Fatalf("ReadAsMarkdown accepted: %v", err)
	}

	if strings.TrimSpace(accMD) != "MastER SERvices Agreement" {
		t.Fatalf("accepted text = %q, want %q", strings.TrimSpace(accMD), "MastER SERvices Agreement")
	}

	// Verify RejectChanges recovers exact original text.
	rejSession, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open reject: %v", err)
	}
	defer rejSession.Close()

	if rejErr := docx.RejectChanges(rejSession); rejErr != nil {
		t.Fatalf("RejectChanges: %v", rejErr)
	}

	rejMD, err := docx.ReadAsMarkdown(rejSession)
	if err != nil {
		t.Fatalf("ReadAsMarkdown rejected: %v", err)
	}

	if strings.TrimSpace(rejMD) != "Master Services Agreement" {
		t.Fatalf("rejected text = %q, want %q", strings.TrimSpace(rejMD), "Master Services Agreement")
	}
}

func TestTrackReplaceRespectsRevisionBoundaries(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "revision-boundary.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>A</w:t></w:r>
      <w:ins w:id="1" w:author="Prior" w:date="2026-12-01T00:00:00Z">
        <w:r><w:t>B</w:t></w:r>
      </w:ins>
      <w:r><w:t>C</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>X</w:t></w:r>
      <w:del w:id="2" w:author="Prior" w:date="2026-12-01T00:00:00Z">
        <w:r><w:delText>Y</w:delText></w:r>
      </w:del>
      <w:r><w:t>Z</w:t></w:r>
    </w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	// Must NOT match "AC" across <w:ins>B</w:ins>.
	if n, trErr := docx.TrackReplace(session, "AC", "XYZ", "Reviewer"); trErr != nil || n != 0 {
		t.Fatalf("TrackReplace(AC) = (%d, %v), want (0, nil)", n, trErr)
	}

	// Must NOT match "XZ" across <w:del>Y</w:del>.
	if n, trErr := docx.TrackReplace(session, "XZ", "QRS", "Reviewer"); trErr != nil || n != 0 {
		t.Fatalf("TrackReplace(XZ) = (%d, %v), want (0, nil)", n, trErr)
	}

	// Replacing text adjacent to <w:ins>B</w:ins> works and preserves B.
	if n, trErr := docx.TrackReplace(session, "C", "D", "Reviewer"); trErr != nil || n != 1 {
		t.Fatalf("TrackReplace(C->D) = (%d, %v), want (1, nil)", n, trErr)
	}

	if accErr := docx.AcceptChanges(session); accErr != nil {
		t.Fatalf("AcceptChanges: %v", accErr)
	}

	md, err := docx.ReadAsMarkdown(session)
	if err != nil {
		t.Fatalf("ReadAsMarkdown: %v", err)
	}

	if !strings.Contains(md, "ABD") {
		t.Fatalf("expected accepted paragraph 'ABD', got:\n%s", md)
	}
}

func TestSaveBounded_EnforcesCompressedAndUncompressedLimits(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "bounded.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>`+strings.Repeat("payload ", 200)+`</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	if _, err := docx.TrackReplace(session, "payload", "changed", "Author"); err != nil {
		t.Fatalf("TrackReplace: %v", err)
	}

	outUncomp := filepath.Join(t.TempDir(), "too-big-uncomp.docx")
	if err := session.SaveBounded(outUncomp, 0, 512); !errors.Is(err, docx.ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge for uncompressed cap, got %v", err)
	}

	outComp := filepath.Join(t.TempDir(), "too-big-comp.docx")
	if err := session.SaveBounded(outComp, 128, 0); !errors.Is(err, docx.ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge for compressed cap, got %v", err)
	}

	var partialBuf bytes.Buffer

	written, err := session.SaveToWriterBounded(&partialBuf, 128, 0)
	if !errors.Is(err, docx.ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge from SaveToWriterBounded compressed cap, got %v", err)
	}

	if written != int64(partialBuf.Len()) || written > 128 {
		t.Fatalf("unexpected SaveToWriterBounded partial write count: written=%d buf=%d", written, partialBuf.Len())
	}

	var fullBuf bytes.Buffer

	fullWritten, err := session.SaveToWriterBounded(&fullBuf, 1<<20, 1<<20)
	if err != nil {
		t.Fatalf("SaveToWriterBounded full: %v", err)
	}

	if fullWritten != int64(fullBuf.Len()) || fullWritten == 0 {
		t.Fatalf("unexpected SaveToWriterBounded full count: written=%d buf=%d", fullWritten, fullBuf.Len())
	}

	reopened, err := docx.OpenReaderAt(bytes.NewReader(fullBuf.Bytes()), fullWritten)
	if err != nil {
		t.Fatalf("OpenReaderAt: %v", err)
	}
	defer reopened.Close()

	valRes, err := docx.ValidateReaderAt(bytes.NewReader(fullBuf.Bytes()), fullWritten)
	if err != nil {
		t.Fatalf("ValidateReaderAt: %v", err)
	}

	if !valRes.Valid {
		t.Fatalf("expected valid DOCX from SaveToWriterBounded, errors=%v", valRes.Errors)
	}
}

func TestTrackReplace_MixedStructuralRunsPreserved(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "mixed-runs.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Lead </w:t></w:r>
      <w:r><w:t>A</w:t><w:tab/><w:t>C</w:t></w:r>
      <w:r><w:t> Tail</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>A</w:t><w:br/><w:t>C</w:t></w:r>
    </w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	// Must NOT match "AC" across <w:tab/> or <w:br/> inside mixed runs.
	if cnt, cntErr := docx.CountTrackReplaceMatches(session, "AC"); cntErr != nil || cnt != 0 {
		t.Fatalf("CountTrackReplaceMatches(AC) = (%d, %v), want (0, nil)", cnt, cntErr)
	}

	if n, trErr := docx.TrackReplace(session, "AC", "XYZ", "Reviewer"); trErr != nil || n != 0 {
		t.Fatalf("TrackReplace(AC) = (%d, %v), want (0, nil)", n, trErr)
	}

	// Must NOT match "A" inside a mixed run with <w:tab/> or <w:br/> (never drops or reorders <w:br/>).
	if n, trErr := docx.TrackReplace(session, "A", "X", "Reviewer"); trErr != nil || n != 0 {
		t.Fatalf("TrackReplace(A) = (%d, %v), want (0, nil)", n, trErr)
	}

	// Plain runs adjacent to the mixed run remain editable without touching <w:tab/> or <w:br/>.
	if n, trErr := docx.TrackReplace(session, "Lead", "Start", "Reviewer"); trErr != nil || n != 1 {
		t.Fatalf("TrackReplace(Lead) = (%d, %v), want (1, nil)", n, trErr)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("SaveInPlace: %v", saveErr)
	}

	_ = session.Close()

	reopened, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer reopened.Close()

	doc, err := reopened.Part("word/document.xml")
	if err != nil {
		t.Fatalf("Part: %v", err)
	}

	xmlStr, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("WriteToString: %v", err)
	}

	if !strings.Contains(xmlStr, "<w:t>A</w:t><w:tab/><w:t>C</w:t>") {
		t.Fatalf("expected <w:t>A</w:t><w:tab/><w:t>C</w:t> intact, got:\n%s", xmlStr)
	}

	if !strings.Contains(xmlStr, "<w:t>A</w:t><w:br/><w:t>C</w:t>") {
		t.Fatalf("expected <w:t>A</w:t><w:br/><w:t>C</w:t> intact, got:\n%s", xmlStr)
	}
}

func TestTrackReplace_PreservesWhitespaceOnlyLeavesOnSave(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "whitespace-leaves.docx")
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>foo foo</w:t></w:r></w:p>
    <w:p><w:r><w:t>left</w:t></w:r><w:r><w:t xml:space="preserve"> </w:t></w:r><w:r><w:t>right</w:t></w:r></w:p>
    <w:p><w:r><w:t>pre</w:t></w:r><w:del w:id="1" w:author="Prior" w:date="2026-12-01T00:00:00Z"><w:r><w:delText xml:space="preserve"> </w:delText></w:r></w:del><w:r><w:t>post</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	n, err := docx.TrackReplace(session, "foo", "bar", "Reviewer")
	if err != nil || n != 2 {
		t.Fatalf("TrackReplace(foo->bar) = (%d, %v), want (2, nil)", n, err)
	}

	if saveErr := session.SaveInPlace(); saveErr != nil {
		t.Fatalf("SaveInPlace: %v", saveErr)
	}

	_ = session.Close()

	// Verify raw saved XML keeps both untouched whitespace-only <w:t> and prior <w:delText>.
	rawSess, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("re-Open raw: %v", err)
	}

	rawXML, err := rawSess.RawPart("word/document.xml")
	_ = rawSess.Close()

	if err != nil {
		t.Fatalf("RawPart: %v", err)
	}

	xmlStr := string(rawXML)
	if !strings.Contains(xmlStr, `<w:t xml:space="preserve"> </w:t>`) {
		t.Fatalf("expected preserved space <w:t> leaf in saved XML, got:\n%s", xmlStr)
	}

	if !strings.Contains(xmlStr, `<w:delText xml:space="preserve"> </w:delText>`) {
		t.Fatalf("expected preserved space <w:delText> leaf in saved XML, got:\n%s", xmlStr)
	}

	// Verify AcceptChanges produces exact "bar bar" and "left right" (no space collapse!).
	accPath := filepath.Join(t.TempDir(), "accepted.docx")

	accSess, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open accept: %v", err)
	}

	if accErr := docx.AcceptChanges(accSess); accErr != nil {
		_ = accSess.Close()

		t.Fatalf("AcceptChanges: %v", accErr)
	}

	if saveErr := accSess.Save(accPath); saveErr != nil {
		_ = accSess.Close()

		t.Fatalf("Save accepted: %v", saveErr)
	}

	_ = accSess.Close()

	accCheck, err := docx.Open(accPath)
	if err != nil {
		t.Fatalf("Open accPath: %v", err)
	}

	accMD, err := docx.ReadAsMarkdown(accCheck)
	_ = accCheck.Close()

	if err != nil {
		t.Fatalf("ReadAsMarkdown accepted: %v", err)
	}

	if !strings.Contains(accMD, "bar bar") { //nolint:dupword // verifies preserved space between adjacent replaced words.
		t.Fatalf("expected 'bar bar' on accept, got:\n%s", accMD)
	}

	if !strings.Contains(accMD, "left right") {
		t.Fatalf("expected 'left right' on accept, got:\n%s", accMD)
	}

	// Verify RejectChanges recovers exact "foo foo", "left right", and "pre post".
	rejPath := filepath.Join(t.TempDir(), "rejected.docx")

	rejSess, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open reject: %v", err)
	}

	if rejErr := docx.RejectChanges(rejSess); rejErr != nil {
		_ = rejSess.Close()

		t.Fatalf("RejectChanges: %v", rejErr)
	}

	if saveErr := rejSess.Save(rejPath); saveErr != nil {
		_ = rejSess.Close()

		t.Fatalf("Save rejected: %v", saveErr)
	}

	_ = rejSess.Close()

	rejCheck, err := docx.Open(rejPath)
	if err != nil {
		t.Fatalf("Open rejPath: %v", err)
	}

	rejMD, err := docx.ReadAsMarkdown(rejCheck)
	_ = rejCheck.Close()

	if err != nil {
		t.Fatalf("ReadAsMarkdown rejected: %v", err)
	}

	if !strings.Contains(rejMD, "foo foo") { //nolint:dupword // verifies preserved space between adjacent restored words.
		t.Fatalf("expected 'foo foo' on reject, got:\n%s", rejMD)
	}

	if !strings.Contains(rejMD, "pre post") {
		t.Fatalf("expected prior deleted space restored as 'pre post' on reject, got:\n%s", rejMD)
	}
}

func TestCountTrackReplaceMatches_ZeroOffsetSliceAllocOn256KiBParagraph(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "large-256k.docx")
	payload := strings.Repeat("a", 256*1024)
	buildMinimalDOCX(t, tmp, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>`+payload+`</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	session, err := docx.Open(tmp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer session.Close()

	// Warm up lazy XML parse so we measure only CountTrackReplaceMatches.
	cnt, err := docx.CountTrackReplaceMatches(session, "a")
	if err != nil {
		t.Fatalf("CountTrackReplaceMatches: %v", err)
	}

	if cnt != 256*1024 {
		t.Fatalf("count = %d, want %d", cnt, 256*1024)
	}

	allocs := testing.AllocsPerRun(5, func() {
		n, countErr := docx.CountTrackReplaceMatches(session, "a")
		if countErr != nil || n != 256*1024 {
			t.Fatalf("unexpected count=%d err=%v", n, countErr)
		}
	})

	// Previously allocated a 262,144-element []int slice across ~20 doublings (>4 MiB);
	// with strings.Count + single-run fast path, allocs stay tiny and O(1).
	if allocs > 20 {
		t.Fatalf("expected O(1) allocations on 256 KiB paragraph, got %.1f allocs/run", allocs)
	}
}

// Test helpers.
func findBodyFromDoc(doc *etree.Document) *etree.Element {
	root := doc.Root()
	if root == nil {
		return nil
	}

	for _, child := range root.ChildElements() {
		if child.Tag == "body" {
			return child
		}
	}

	return nil
}

func firstParagraph(body *etree.Element) *etree.Element {
	for _, child := range body.ChildElements() {
		if child.Tag == "p" {
			return child
		}
	}

	return nil
}

func extractRunText(r *etree.Element) string {
	var sb strings.Builder

	for _, child := range r.ChildElements() {
		if child.Tag == "t" {
			sb.WriteString(child.Text())
		}
	}

	return sb.String()
}

func hasBoldFormatting(r *etree.Element) bool {
	for _, child := range r.ChildElements() {
		if child.Tag == "rPr" {
			for _, prop := range child.ChildElements() {
				if prop.Tag == "b" {
					return true
				}
			}
		}
	}

	return false
}
