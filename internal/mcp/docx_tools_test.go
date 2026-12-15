package mcp

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/automagik-si/workit/internal/docx"
)

func buildTestContractDOCXBytes(t *testing.T) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	parts := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`,
		"word/_rels/document.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
</Relationships>`,
		"word/comments.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="1" w:author="Counsel" w:date="2026-12-01T10:00:00Z">
    <w:p><w:r><w:t>Please verify payment terms.</w:t></w:r></w:p>
  </w:comment>
</w:comments>`,
		"word/document.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="Title"/></w:pPr>
      <w:r><w:t>Master Services Agreement</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t xml:space="preserve">Payment is due within </w:t></w:r>
      <w:r><w:rPr><w:b/></w:rPr><w:t>Net </w:t></w:r>
      <w:r><w:t>30 days</w:t></w:r>
      <w:r><w:t xml:space="preserve"> of invoice date. Prior note: </w:t></w:r>
      <w:ins w:id="1" w:author="PriorReviewer" w:date="2026-12-01T09:00:00Z">
        <w:r><w:t>USD</w:t></w:r>
      </w:ins>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>Clause</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Value</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>Liability Cap</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>12 months of fees</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>`,
	}

	for name, content := range parts {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}

		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}

	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	return buf.Bytes()
}

func decodeStructuredToolResult(t *testing.T, resp jsonRPCResponse) (map[string]any, bool, string) {
	t.Helper()

	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}

	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}

	var toolRes struct {
		Content           []mcpToolContent `json:"content"`
		StructuredContent map[string]any   `json:"structuredContent"`
		IsError           bool             `json:"isError"`
	}
	if err := json.Unmarshal(raw, &toolRes); err != nil {
		t.Fatalf("unmarshal tool result: %v (%s)", err, raw)
	}

	var text string
	if len(toolRes.Content) > 0 {
		text = toolRes.Content[0].Text
	}

	return toolRes.StructuredContent, toolRes.IsError, text
}

func TestDOCXArtifacts_FullEndToEndRoundTripAndSecurity(t *testing.T) {
	t.Parallel()

	contractBytes := buildTestContractDOCXBytes(t)
	contractSum := sha256.Sum256(contractBytes)
	contractSHA := hex.EncodeToString(contractSum[:])
	contractB64URL := base64.RawURLEncoding.EncodeToString(contractBytes)
	contractB64Std := base64.StdEncoding.EncodeToString(contractBytes)

	var (
		mu                sync.Mutex
		uploadedMeta      map[string]any
		uploadedBody      []byte
		uploadRequestPath string
		uploadMethod      string
		driveCalls        atomic.Int32
		gmailCalls        atomic.Int32
	)

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "g-test-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})

		// Drive binary DOCX metadata & download
		case (r.URL.Path == "/files/drv-docx" || r.URL.Path == "/drive/v3/files/drv-docx") && r.URL.Query().Get("alt") == "media":
			driveCalls.Add(1)
			w.Header().Set("Content-Type", docxMimeType)
			_, _ = w.Write(contractBytes)

		case r.URL.Path == "/files/drv-docx" || r.URL.Path == "/drive/v3/files/drv-docx":
			driveCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             "drv-docx",
				"name":           "MSA-v1.docx",
				"mimeType":       docxMimeType,
				"size":           strconv.Itoa(len(contractBytes)),
				"headRevisionId": "rev-42",
			})

		// Google Doc Workspace export as DOCX
		case r.URL.Path == "/files/gdoc-1" || r.URL.Path == "/drive/v3/files/gdoc-1":
			driveCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           "gdoc-1",
				"name":         "Quarterly Proposal",
				"mimeType":     googleDocMimeType,
				"modifiedTime": "2026-12-10T10:00:00Z",
			})

		case r.URL.Path == "/files/gdoc-1/export" || r.URL.Path == "/drive/v3/files/gdoc-1/export":
			driveCalls.Add(1)

			if got := r.URL.Query().Get("mimeType"); got != docxMimeType {
				http.Error(w, "unexpected export mime: "+got, http.StatusBadRequest)
				return
			}

			w.Header().Set("Content-Type", docxMimeType)
			_, _ = w.Write(contractBytes)

		// Oversize Drive file (reports small metadata, streams 16 MiB + 1)
		case (r.URL.Path == "/files/drv-huge" || r.URL.Path == "/drive/v3/files/drv-huge") && r.URL.Query().Get("alt") == "media":
			driveCalls.Add(1)
			_, _ = w.Write(bytes.Repeat([]byte("Z"), maxArtifactBytes+1))

		case r.URL.Path == "/files/drv-huge" || r.URL.Path == "/drive/v3/files/drv-huge":
			driveCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "drv-huge",
				"name":     "huge.docx",
				"mimeType": docxMimeType,
			})

		// Gmail message metadata + attachment download
		case r.URL.Path == "/users/me/messages/msg-1" || r.URL.Path == "/gmail/v1/users/me/messages/msg-1":
			gmailCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "msg-1",
				"payload": map[string]any{
					"mimeType": "multipart/mixed",
					"parts": []map[string]any{
						{
							"filename": "EmailContract.docx",
							"mimeType": docxMimeType,
							"body":     map[string]any{"attachmentId": "att-1"},
						},
					},
				},
			})

		case r.URL.Path == "/users/me/messages/msg-1/attachments/att-1" || r.URL.Path == "/gmail/v1/users/me/messages/msg-1/attachments/att-1":
			gmailCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"size": len(contractBytes),
				"data": contractB64URL,
			})

		// Drive multipart file upload (create NEW file)
		case (r.URL.Path == "/upload/drive/v3/files" || r.URL.Path == "/upload/files") && r.Method == http.MethodPost:
			driveCalls.Add(1)

			mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
				http.Error(w, "expected multipart upload", http.StatusBadRequest)
				return
			}

			mr := multipart.NewReader(r.Body, params["boundary"])

			p1, err := mr.NextPart()
			if err != nil {
				http.Error(w, "missing metadata part", http.StatusBadRequest)
				return
			}

			var meta map[string]any
			if decErr := json.NewDecoder(p1).Decode(&meta); decErr != nil {
				http.Error(w, "bad metadata json", http.StatusBadRequest)
				return
			}

			p2, err := mr.NextPart()
			if err != nil {
				http.Error(w, "missing media part", http.StatusBadRequest)
				return
			}

			body, err := io.ReadAll(p2)
			if err != nil {
				http.Error(w, "read media part", http.StatusBadRequest)
				return
			}

			mu.Lock()
			uploadedMeta = meta
			uploadedBody = body
			uploadRequestPath = r.URL.Path
			uploadMethod = r.Method

			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "drv-new-999",
				"name":        meta["name"],
				"mimeType":    meta["mimeType"],
				"webViewLink": "https://drive.google.com/file/d/drv-new-999/view",
			})

		default:
			t.Logf("unhandled google request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	bobTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "bob"}

	// Alice has full Google Drive + Gmail scopes on primary account.
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive.file", "https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: "alice-rt",
	})
	// Alice also has a drive-readonly account to verify upload scope preflight.
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice-ro@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive.readonly"},
		RefreshToken: "alice-ro-rt",
	})
	// Alice has a gmail-only account to verify Drive read scope preflight.
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice-mail@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/gmail.readonly"},
		RefreshToken: "alice-mail-rt",
	})
	// Bob has his own Google account.
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       bobTenant,
		Provider:     ProviderGoogle,
		Account:      "bob@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive"},
		RefreshToken: "bob-rt",
	})

	makeServer := func(readOnly bool) *Server {
		s, srvErr := NewServer(Config{
			BaseURL:            "https://workit.automagik.si",
			ResourceURL:        "https://workit.automagik.si",
			UpstreamIssuer:     DefaultUpstreamIssuer,
			GoogleClientID:     "cid",
			GoogleClientSecret: "csec",
			GoogleTokenURL:     googleSrv.URL + "/token",
			GoogleAPIEndpoint:  googleSrv.URL,
			MasterKey:          testMasterKey(t),
			TokenStore:         store,
			ReadOnly:           readOnly,
			UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
				StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
			}),
		})
		if srvErr != nil {
			t.Fatalf("NewServer: %v", srvErr)
		}

		t.Cleanup(func() { _ = s.Close() })

		return s
	}

	srv := makeServer(false)
	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	tokAliceWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	tokBobWrite := mintTestDirectToken(t, priv, "bob", DefaultResourceURL, "workit:read workit:write")

	sessAliceRead := initializeTestSession(t, srv, tokAliceRead)
	sessAliceWrite := initializeTestSession(t, srv, tokAliceWrite)
	sessBobWrite := initializeTestSession(t, srv, tokBobWrite)

	// 1. Scope preflight: gmail-only account cannot fetch from Drive (zero upstream Drive calls).
	driveBefore := driveCalls.Load()
	scopeResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_fetch", map[string]any{
		"account": "alice-mail@example.com",
		"source":  "drive",
		"file_id": "drv-docx",
	})

	_, isErr, errText := decodeStructuredToolResult(t, scopeResp)
	if !isErr || !strings.Contains(errText, "drive read scope required") {
		t.Fatalf("expected drive read scope error, got isErr=%v text=%q", isErr, errText)
	}

	if driveCalls.Load() != driveBefore {
		t.Fatalf("expected zero Drive API calls on scope preflight failure, got %d", driveCalls.Load()-driveBefore)
	}

	// Scope preflight: drive-readonly account cannot fetch Gmail attachment (zero upstream Gmail calls).
	gmailBefore := gmailCalls.Load()
	gmailScopeResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_fetch", map[string]any{
		"account":       "alice-ro@example.com",
		"source":        "gmail_attachment",
		"message_id":    "msg-1",
		"attachment_id": "att-1",
	})

	_, isErr, errText = decodeStructuredToolResult(t, gmailScopeResp)
	if !isErr || !strings.Contains(errText, "gmail read scope required") {
		t.Fatalf("expected gmail read scope error, got isErr=%v text=%q", isErr, errText)
	}

	if gmailCalls.Load() != gmailBefore {
		t.Fatalf("expected zero Gmail API calls on scope preflight failure")
	}

	// 2. Fetch binary DOCX from Google Drive.
	fetchDriveResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_fetch", map[string]any{
		"account": "alice@example.com",
		"source":  "drive",
		"file_id": "drv-docx",
	})

	driveData, isErr, rawDriveText := decodeStructuredToolResult(t, fetchDriveResp)
	if isErr {
		t.Fatalf("fetch drive docx failed: %s", rawDriveText)
	}

	// Ensure ZERO base64 bytes leaked in tool response!
	if strings.Contains(rawDriveText, contractB64Std[:40]) || strings.Contains(rawDriveText, contractB64URL[:40]) {
		t.Fatalf("raw base64 leaked in workit_artifact_fetch response")
	}

	origArtifactID, _ := driveData["artifact_id"].(string)
	if !isValidArtifactID(origArtifactID) {
		t.Fatalf("invalid artifact_id: %q", origArtifactID)
	}

	if driveData["sha256"] != contractSHA {
		t.Fatalf("sha256 mismatch: got %v want %s", driveData["sha256"], contractSHA)
	}

	if driveData["source_revision"] != "rev-42" {
		t.Fatalf("expected source_revision rev-42, got %v", driveData["source_revision"])
	}

	// 3. Fetch Google Doc Workspace export -> derivative flag + explicit Suggestions note.
	exportResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_fetch", map[string]any{
		"account": "alice@example.com",
		"source":  "drive",
		"file_id": "gdoc-1",
	})

	exportData, isErr, exportText := decodeStructuredToolResult(t, exportResp)
	if isErr {
		t.Fatalf("fetch gdoc export failed: %s", exportText)
	}

	if exportData["is_derivative_export"] != true {
		t.Fatalf("expected is_derivative_export=true, got %v", exportData["is_derivative_export"])
	}

	if note, _ := exportData["note"].(string); !strings.Contains(note, "Google Docs Suggestions") {
		t.Fatalf("expected derivative export note mentioning Google Docs Suggestions, got %q", note)
	}

	if exportData["filename"] != "Quarterly Proposal.docx" {
		t.Fatalf("expected .docx filename, got %v", exportData["filename"])
	}

	// 4. Fetch Gmail attachment -> stored cleanly, zero base64 in JSON response.
	gmailAttResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_fetch", map[string]any{
		"account":       "alice@example.com",
		"source":        "gmail_attachment",
		"message_id":    "msg-1",
		"attachment_id": "att-1",
	})

	gmailAttData, isErr, gmailAttText := decodeStructuredToolResult(t, gmailAttResp)
	if isErr {
		t.Fatalf("fetch gmail attachment failed: %s", gmailAttText)
	}

	if strings.Contains(gmailAttText, contractB64Std[:40]) || strings.Contains(gmailAttText, contractB64URL[:40]) {
		t.Fatalf("raw base64 leaked in gmail attachment fetch response")
	}

	if gmailAttData["filename"] != "EmailContract.docx" || gmailAttData["sha256"] != contractSHA {
		t.Fatalf("unexpected gmail attachment metadata: %+v", gmailAttData)
	}

	// 5. Oversize Drive file rejected cleanly.
	hugeResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_fetch", map[string]any{
		"account": "alice@example.com",
		"source":  "drive",
		"file_id": "drv-huge",
	})

	_, isErr, hugeText := decodeStructuredToolResult(t, hugeResp)
	if !isErr || !strings.Contains(hugeText, "artifact_too_large") {
		t.Fatalf("expected artifact_too_large, got isErr=%v text=%q", isErr, hugeText)
	}

	// 6. Inspect DOCX artifact (paragraphs, tables, comments, existing tracked changes, truncation).
	inspectResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_inspect", map[string]any{
		"artifact_id": origArtifactID,
	})

	inspectData, isErr, inspectText := decodeStructuredToolResult(t, inspectResp)
	if isErr {
		t.Fatalf("workit_docx_inspect failed: %s", inspectText)
	}

	if inspectData["paragraphs_count"] != float64(2) || inspectData["tables_count"] != float64(1) || inspectData["comments_count"] != float64(1) {
		t.Fatalf("unexpected inspect counts: %+v", inspectData)
	}

	if inspectData["truncated"] != false {
		t.Fatalf("expected truncated=false, got %v", inspectData["truncated"])
	}

	textOut, _ := inspectData["text"].(string)
	if !strings.Contains(textOut, "Net 30 days") || !strings.Contains(textOut, "12 months of fees") {
		t.Fatalf("inspect text missing expected content: %q", textOut)
	}

	trackedMap, _ := inspectData["existing_tracked_changes"].(map[string]any)
	if trackedMap["insertions"] != float64(1) || trackedMap["total"] != float64(1) {
		t.Fatalf("expected 1 existing insertion, got %+v", trackedMap)
	}

	// Bounded max_chars sets truncated=true.
	truncResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_inspect", map[string]any{
		"artifact_id": origArtifactID,
		"max_chars":   10,
	})

	truncData, isErr, _ := decodeStructuredToolResult(t, truncResp)
	if isErr || truncData["truncated"] != true || len([]rune(truncData["text"].(string))) != 10 {
		t.Fatalf("expected truncated=true len=10, got %+v", truncData)
	}

	// Unsafe zip-slip artifact stored for Alice is rejected by workit_docx_inspect before docx.Open.
	var slipBuf bytes.Buffer
	slipZW := zip.NewWriter(&slipBuf)
	slipEntry, _ := slipZW.Create("word/../../evil.xml")
	_, _ = slipEntry.Write([]byte("<bad/>"))
	_ = slipZW.Close()

	slipMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "evil.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(slipBuf.Bytes()))
	if err != nil {
		t.Fatalf("Put zip-slip artifact: %v", err)
	}

	slipInspect := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_inspect", map[string]any{
		"artifact_id": slipMeta.ID,
	})

	_, slipIsErr, slipErrText := decodeStructuredToolResult(t, slipInspect)
	if !slipIsErr || !strings.Contains(slipErrText, "unsafe docx archive") {
		t.Fatalf("expected unsafe docx archive error for zip-slip, got isErr=%v text=%q", slipIsErr, slipErrText)
	}

	// 7. TrackReplace strict expected_count enforcement: missing/<=0 rejected; mismatch aborts without output.
	badCountResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_track_replace", map[string]any{
		"artifact_id": origArtifactID,
		"edits": []map[string]any{
			{"old": "Net 30 days", "new": "Net 60 days", "expected_count": 0},
		},
	})

	_, isErr, badCountText := decodeStructuredToolResult(t, badCountResp)
	if !isErr || !strings.Contains(badCountText, "expected_count") {
		t.Fatalf("expected invalid expected_count error, got isErr=%v text=%q", isErr, badCountText)
	}

	mismatchResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_track_replace", map[string]any{
		"artifact_id": origArtifactID,
		"edits": []map[string]any{
			{"old": "Net 30 days", "new": "Net 60 days", "expected_count": 2},
		},
	})

	_, isErr, mismatchText := decodeStructuredToolResult(t, mismatchResp)
	if !isErr || !strings.Contains(mismatchText, `"expected_count":2`) || !strings.Contains(mismatchText, `"actual_count":1`) {
		t.Fatalf("expected structured expected_count/actual_count mismatch error, got isErr=%v text=%q", isErr, mismatchText)
	}

	// 8. TrackReplace exact match across SPLIT RUNS ("Net 30 days") and TABLE CELL ("12 months of fees")!
	replaceResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_track_replace", map[string]any{
		"artifact_id": origArtifactID,
		"author":      "Legal Reviewer",
		"edits": []map[string]any{
			{"old": "Net 30 days", "new": "Net 45 days", "expected_count": 1},
			{"old": "12 months of fees", "new": "6 months of fees", "expected_count": 1},
		},
	})

	replaceData, isErr, replaceText := decodeStructuredToolResult(t, replaceResp)
	if isErr {
		t.Fatalf("workit_docx_track_replace failed: %s", replaceText)
	}

	if strings.Contains(replaceText, contractB64Std[:40]) {
		t.Fatalf("base64 leaked in track_replace response")
	}

	derivedArtifactID, _ := replaceData["output_artifact_id"].(string)
	if !isValidArtifactID(derivedArtifactID) || derivedArtifactID == origArtifactID {
		t.Fatalf("expected distinct derived output_artifact_id, got %q (orig=%q)", derivedArtifactID, origArtifactID)
	}

	if replaceData["derived_from"] != origArtifactID {
		t.Fatalf("expected derived_from=%q, got %v", origArtifactID, replaceData["derived_from"])
	}

	if replaceData["limitation_note"] != docxTrackReplaceLimitationNote {
		t.Fatalf("unexpected limitation_note: %v", replaceData["limitation_note"])
	}

	derivedSHA, _ := replaceData["output_sha256"].(string)
	if derivedSHA == "" || derivedSHA == contractSHA {
		t.Fatalf("expected new output_sha256 different from original, got %q", derivedSHA)
	}

	// Verify IMMUTABILITY of original artifact (SHA-256 and text unchanged!).
	origMetaAfter, origFileAfter, relOrig, err := srv.artifacts.OpenVerified(aliceTenant, origArtifactID)
	if err != nil {
		t.Fatalf("OpenVerified original after track_replace: %v", err)
	}

	if origMetaAfter.SHA256 != contractSHA {
		relOrig()
		t.Fatalf("original artifact SHA256 changed!")
	}

	origBytesAfter, _ := io.ReadAll(io.LimitReader(origFileAfter, origMetaAfter.SizeBytes))

	relOrig()

	if !bytes.Equal(origBytesAfter, contractBytes) {
		t.Fatalf("original artifact bytes were mutated!")
	}

	// Verify derived DOCX directly with docx.AcceptChanges and docx.RejectChanges!
	derivedMeta, derivedFile, relDerived, err := srv.artifacts.OpenVerified(aliceTenant, derivedArtifactID)
	if err != nil {
		t.Fatalf("OpenVerified derived: %v", err)
	}

	accSess, err := docx.OpenReaderAt(derivedFile, derivedMeta.SizeBytes)
	if err != nil {
		relDerived()
		t.Fatalf("open acceptWork: %v", err)
	}

	if accErr := docx.AcceptChanges(accSess); accErr != nil {
		_ = accSess.Close()

		relDerived()
		t.Fatalf("AcceptChanges: %v", accErr)
	}

	accMD, err := docx.ReadAsMarkdown(accSess)
	_ = accSess.Close()

	if err != nil {
		relDerived()
		t.Fatalf("ReadAsMarkdown accepted: %v", err)
	}

	if !strings.Contains(accMD, "Net 45 days") || !strings.Contains(accMD, "6 months of fees") {
		relDerived()
		t.Fatalf("accepted docx missing replacements: %q", accMD)
	}

	if strings.Contains(accMD, "Net 30 days") || strings.Contains(accMD, "12 months of fees") {
		relDerived()
		t.Fatalf("accepted docx still contains old text: %q", accMD)
	}

	rejSess, err := docx.OpenReaderAt(derivedFile, derivedMeta.SizeBytes)
	if err != nil {
		relDerived()
		t.Fatalf("open rejectWork: %v", err)
	}

	if rejErr := docx.RejectChanges(rejSess); rejErr != nil {
		_ = rejSess.Close()

		relDerived()
		t.Fatalf("RejectChanges: %v", rejErr)
	}

	rejMD, err := docx.ReadAsMarkdown(rejSess)
	_ = rejSess.Close()

	relDerived()

	if err != nil {
		t.Fatalf("ReadAsMarkdown rejected: %v", err)
	}

	if !strings.Contains(rejMD, "Net 30 days") || !strings.Contains(rejMD, "12 months of fees") {
		t.Fatalf("rejected docx did not recover original text: %q", rejMD)
	}

	// 9. Cross-tenant isolation over MCP: Bob cannot inspect, redline, or upload Alice's artifact!
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"workit_docx_inspect", map[string]any{"artifact_id": origArtifactID}},
		{"workit_docx_track_replace", map[string]any{
			"artifact_id": origArtifactID,
			"edits":       []map[string]any{{"old": "Net 30 days", "new": "Net 99 days", "expected_count": 1}},
		}},
		{"workit_artifact_upload", map[string]any{"artifact_id": derivedArtifactID}},
	} {
		bobResp := callMCPTool(t, srv, tokBobWrite, sessBobWrite, tc.tool, tc.args)

		_, bobIsErr, bobText := decodeStructuredToolResult(t, bobResp)
		if !bobIsErr || !strings.Contains(bobText, "artifact not found") {
			t.Fatalf("expected artifact not found for Bob calling %s, got isErr=%v text=%q", tc.tool, bobIsErr, bobText)
		}
	}

	// 10. Upload enforcement:
	// (a) Rejected with workit:read token.
	upReadResp := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_artifact_upload", map[string]any{
		"artifact_id": derivedArtifactID,
	})
	if upReadResp.Error == nil || upReadResp.Error.Code != -32003 || !strings.Contains(upReadResp.Error.Message, "insufficient scope") {
		t.Fatalf("expected insufficient scope error for upload with read token, got %+v", upReadResp)
	}

	// (b) Rejected in --read-only server EVEN with workit:write token!
	srvRO := makeServer(true)
	sessRO := initializeTestSession(t, srvRO, tokAliceWrite)

	upROResp := callMCPTool(t, srvRO, tokAliceWrite, sessRO, "workit_artifact_upload", map[string]any{
		"artifact_id": derivedArtifactID,
	})
	if upROResp.Error == nil || upROResp.Error.Code != -32003 || !strings.Contains(upROResp.Error.Message, "read-only") {
		t.Fatalf("expected read-only rejection for upload, got %+v", upROResp)
	}

	// (c) Rejected when connected Drive account only has drive.readonly scope (zero upstream Drive calls).
	driveBeforeUpload := driveCalls.Load()
	upScopeResp := callMCPTool(t, srv, tokAliceWrite, sessAliceWrite, "workit_artifact_upload", map[string]any{
		"account":     "alice-ro@example.com",
		"artifact_id": derivedArtifactID,
	})

	_, isErr, upScopeText := decodeStructuredToolResult(t, upScopeResp)
	if !isErr || !strings.Contains(upScopeText, "drive write scope required") {
		t.Fatalf("expected drive write scope error, got isErr=%v text=%q", isErr, upScopeText)
	}

	if driveCalls.Load() != driveBeforeUpload {
		t.Fatalf("expected zero Drive calls on upload scope preflight failure")
	}

	// (d) Succeeds with workit:write + drive.file scope, creating a NEW Drive file!
	upResp := callMCPTool(t, srv, tokAliceWrite, sessAliceWrite, "workit_artifact_upload", map[string]any{
		"artifact_id":      derivedArtifactID,
		"name":             "../../redlines/MSA-v1-redlined.docx",
		"parent_folder_id": "folder-legal-1",
	})

	upData, isErr, upText := decodeStructuredToolResult(t, upResp)
	if isErr {
		t.Fatalf("workit_artifact_upload failed: %s", upText)
	}

	if upData["file_id"] != "drv-new-999" || upData["source_artifact_id"] != derivedArtifactID || upData["sha256"] != derivedSHA {
		t.Fatalf("unexpected upload response: %+v", upData)
	}

	mu.Lock()
	gotUploadMethod := uploadMethod
	gotUploadPath := uploadRequestPath
	gotUploadMeta := uploadedMeta

	gotUploadBody := append([]byte(nil), uploadedBody...)

	mu.Unlock()

	if gotUploadMethod != http.MethodPost || !strings.Contains(gotUploadPath, "/files") {
		t.Fatalf("expected POST new file upload, got %s %s", gotUploadMethod, gotUploadPath)
	}

	if gotUploadMeta["name"] != "MSA-v1-redlined.docx" {
		t.Fatalf("expected sanitized upload name MSA-v1-redlined.docx, got %v", gotUploadMeta["name"])
	}

	parents, _ := gotUploadMeta["parents"].([]any)
	if len(parents) != 1 || parents[0] != "folder-legal-1" {
		t.Fatalf("expected parent_folder_id folder-legal-1, got %+v", gotUploadMeta["parents"])
	}

	gotUpSum := sha256.Sum256(gotUploadBody)
	if hex.EncodeToString(gotUpSum[:]) != derivedSHA {
		t.Fatalf("uploaded bytes SHA256 did not match derived artifact SHA256")
	}

	// 11. Disconnect purge: DELETE /connections/google/alice@example.com purges Alice's original & derived artifacts!
	delReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice@example.com", nil)
	delReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	delRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delRec, delReq)

	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE connection expected 204, got %d: %s", delRec.Code, delRec.Body.String())
	}

	for _, id := range []string{origArtifactID, derivedArtifactID} {
		afterDel := callMCPTool(t, srv, tokAliceRead, sessAliceRead, "workit_docx_inspect", map[string]any{
			"artifact_id": id,
		})

		_, afterIsErr, afterText := decodeStructuredToolResult(t, afterDel)
		if !afterIsErr || !strings.Contains(afterText, "artifact not found") {
			t.Fatalf("expected artifact %s to be purged after disconnect, got isErr=%v text=%q", id, afterIsErr, afterText)
		}
	}
}

func TestDOCXTools_CoreProfileRemainsStrictlyFourTools(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        "https://workit.automagik.si",
		ResourceURL:    "https://workit.automagik.si",
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      testMasterKey(t),
		TokenStore:     store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	tok := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")

	initReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	initReq.Header.Set("Authorization", "Bearer "+tok)
	initReq.Header.Set(headerMCPProfile, mcpProfileCore)
	initRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(initRec, initReq)

	if initRec.Code != http.StatusOK {
		t.Fatalf("core initialize failed: %d", initRec.Code)
	}

	sessID := initRec.Header().Get(headerMCPSessionID)

	callResp := callMCPTool(t, srv, tok, sessID, "workit_artifact_fetch", map[string]any{"source": "drive", "file_id": "x"})
	if callResp.Error == nil || callResp.Error.Code != -32601 {
		t.Fatalf("expected -32601 for workit_artifact_fetch in core profile, got %+v", callResp)
	}
}

func buildCustomDOCXBytes(t *testing.T, documentXML string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	parts := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`,
		"word/document.xml": documentXML,
	}

	for name, content := range parts {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}

		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}

	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	return buf.Bytes()
}

func TestDOCXTrackReplace_SingleRunMultiMatchRevisionBoundariesAndBudget(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        "https://workit.automagik.si",
		ResourceURL:    "https://workit.automagik.si",
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      testMasterKey(t),
		TokenStore:     store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	sessAlice := initializeTestSession(t, srv, tokAliceRead)

	// 1. Single-run repeated occurrences ("er" twice in "Master Services Agreement") -> both exact & mismatch, zero panics.
	singleRunDOCX := buildCustomDOCXBytes(t, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Master Services Agreement</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	singleMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "msa.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(singleRunDOCX))
	if err != nil {
		t.Fatalf("Put singleRunDOCX: %v", err)
	}

	// Mismatch (expected_count: 1 when actual is 2) returns structured mismatch without panic.
	mmResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": singleMeta.ID,
		"edits": []map[string]any{
			{"old": "er", "new": "ER", "expected_count": 1},
		},
	})

	_, isErr, mmText := decodeStructuredToolResult(t, mmResp)
	if !isErr || !strings.Contains(mmText, `"expected_count":1`) || !strings.Contains(mmText, `"actual_count":2`) {
		t.Fatalf("expected mismatch 1 vs 2 without panic, got isErr=%v text=%q", isErr, mmText)
	}

	// Exact match (expected_count: 2) succeeds and passes exact round-trip verification.
	okResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": singleMeta.ID,
		"edits": []map[string]any{
			{"old": "er", "new": "ER", "expected_count": 2},
		},
	})

	okData, isErr, okText := decodeStructuredToolResult(t, okResp)
	if isErr {
		t.Fatalf("single-run expected_count=2 failed: %s", okText)
	}

	if okData["output_artifact_id"] == "" {
		t.Fatalf("missing output_artifact_id: %+v", okData)
	}

	// 2. Existing <w:ins>B</w:ins> between plain A and plain C MUST act as a hard boundary.
	boundaryDOCX := buildCustomDOCXBytes(t, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>A</w:t></w:r>
      <w:ins w:id="1" w:author="Prior" w:date="2026-12-01T00:00:00Z">
        <w:r><w:t>B</w:t></w:r>
      </w:ins>
      <w:r><w:t>C</w:t></w:r>
    </w:p>
  </w:body>
</w:document>`)

	boundaryMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "boundary.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(boundaryDOCX))
	if err != nil {
		t.Fatalf("Put boundaryDOCX: %v", err)
	}

	crossResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": boundaryMeta.ID,
		"edits": []map[string]any{
			{"old": "AC", "new": "XYZ", "expected_count": 1},
		},
	})

	_, isErr, crossText := decodeStructuredToolResult(t, crossResp)
	if !isErr || !strings.Contains(crossText, `"actual_count":0`) {
		t.Fatalf("expected actual_count:0 when matching across <w:ins>, got isErr=%v text=%q", isErr, crossText)
	}

	// Editing plain text adjacent to <w:ins>B</w:ins> preserves B and passes exact accepted verification.
	adjResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": boundaryMeta.ID,
		"edits": []map[string]any{
			{"old": "C", "new": "D", "expected_count": 1},
		},
	})

	adjData, isErr, adjText := decodeStructuredToolResult(t, adjResp)
	if isErr {
		t.Fatalf("edit adjacent to prior <w:ins> failed: %s", adjText)
	}

	// Confirm accepted output is literally "ABD".
	adjOutID, _ := adjData["output_artifact_id"].(string)

	adjMeta, adjOutFile, relAdj, err := srv.artifacts.OpenVerified(aliceTenant, adjOutID)
	if err != nil {
		t.Fatalf("OpenVerified adjOutID: %v", err)
	}

	accSess, err := docx.OpenReaderAt(adjOutFile, adjMeta.SizeBytes)
	if err != nil {
		relAdj()
		t.Fatalf("docx.OpenReaderAt adjOutFile: %v", err)
	}

	if accErr := docx.AcceptChanges(accSess); accErr != nil {
		_ = accSess.Close()

		relAdj()

		t.Fatalf("AcceptChanges: %v", accErr)
	}

	accMD, err := docx.ReadAsMarkdown(accSess)
	_ = accSess.Close()

	relAdj()

	if err != nil {
		t.Fatalf("ReadAsMarkdown: %v", err)
	}

	if strings.TrimSpace(accMD) != "ABD" {
		t.Fatalf("expected exact accepted text 'ABD', got %q", strings.TrimSpace(accMD))
	}

	// 3. Pre-mutation expansion budget rejection: cumulative expected_count * len(new) > 16 MiB rejected BEFORE mutation.
	bigNew := strings.Repeat("X", 512*1024) // 512 KiB per match * 40 matches = 20 MiB > 16 MiB budget
	budgetResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": singleMeta.ID,
		"edits": []map[string]any{
			{"old": "Master", "new": bigNew, "expected_count": 40},
		},
	})

	_, isErr, budgetText := decodeStructuredToolResult(t, budgetResp)
	if !isErr || !strings.Contains(budgetText, "docx_edit_budget_exceeded") {
		t.Fatalf("expected docx_edit_budget_exceeded before mutation, got isErr=%v text=%q", isErr, budgetText)
	}

	// Total match count budget rejection (> maxTotalDOCXMatches).
	matchCapResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": singleMeta.ID,
		"edits": []map[string]any{
			{"old": "a", "new": "b", "expected_count": maxTotalDOCXMatches + 1},
		},
	})

	_, isErr, matchCapText := decodeStructuredToolResult(t, matchCapResp)
	if !isErr || !strings.Contains(matchCapText, "docx_edit_budget_exceeded") {
		t.Fatalf("expected docx_edit_budget_exceeded for match cap, got isErr=%v text=%q", isErr, matchCapText)
	}
}

func TestDOCXArtifacts_InFlightFetchAndTrackReplaceRaceAgainstDisconnect(t *testing.T) {
	t.Parallel()

	contractBytes := buildTestContractDOCXBytes(t)
	downloadEntered := make(chan struct{})
	downloadRelease := make(chan struct{})

	var downloadOnce sync.Once

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "g-test-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case (r.URL.Path == "/files/drv-slow" || r.URL.Path == "/drive/v3/files/drv-slow") && r.URL.Query().Get("alt") == "media":
			downloadOnce.Do(func() {
				close(downloadEntered)
				<-downloadRelease
			})
			w.Header().Set("Content-Type", docxMimeType)
			_, _ = w.Write(contractBytes)
		case r.URL.Path == "/files/drv-slow" || r.URL.Path == "/drive/v3/files/drv-slow":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "drv-slow",
				"name":     "Slow.docx",
				"mimeType": docxMimeType,
				"size":     strconv.Itoa(len(contractBytes)),
			})
		case r.URL.Path == "/files/gdoc-pdf" || r.URL.Path == "/drive/v3/files/gdoc-pdf":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "gdoc-pdf",
				"name":     "Deck",
				"mimeType": googleDocMimeType,
			})
		case r.URL.Path == "/files/gdoc-pdf/export" || r.URL.Path == "/drive/v3/files/gdoc-pdf/export":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	_ = store.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive.readonly"},
		RefreshToken: "alice-rt",
	})

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "cid",
		GoogleClientSecret: "csec",
		GoogleTokenURL:     googleSrv.URL + "/token",
		GoogleAPIEndpoint:  googleSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	tokAliceWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sessAlice := initializeTestSession(t, srv, tokAliceRead)

	// Verify non-DOCX workspace export does NOT attach the DOCX-specific derivative note.
	pdfResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_artifact_fetch", map[string]any{
		"account":          "alice@example.com",
		"source":           "drive",
		"file_id":          "gdoc-pdf",
		"export_mime_type": "application/pdf",
	})

	pdfData, isErr, pdfText := decodeStructuredToolResult(t, pdfResp)
	if isErr {
		t.Fatalf("non-DOCX export failed: %s", pdfText)
	}

	if pdfData["is_derivative_export"] != true {
		t.Fatalf("expected is_derivative_export=true for PDF export, got %+v", pdfData)
	}

	if _, hasNote := pdfData["note"]; hasNote {
		t.Fatalf("expected no DOCX-specific note on PDF export, got %v", pdfData["note"])
	}

	// Pre-seed a source DOCX artifact and hold an OpenVerified ref to simulate an in-flight track_replace.
	srcMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "inflight.docx",
		MimeType: docxMimeType,
	}, srv.artifacts.CaptureGeneration(aliceTenant, ProviderGoogle, "alice@example.com"), bytes.NewReader(contractBytes))
	if err != nil {
		t.Fatalf("Put srcMeta: %v", err)
	}

	openedMeta, _, releaseSrc, err := srv.artifacts.OpenVerified(aliceTenant, srcMeta.ID)
	if err != nil {
		t.Fatalf("OpenVerified srcMeta: %v", err)
	}
	defer releaseSrc()

	// Start slow Drive fetch in background goroutine.
	fetchDone := make(chan jsonRPCResponse, 1)

	go func() {
		fetchDone <- callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_artifact_fetch", map[string]any{
			"account": "alice@example.com",
			"source":  "drive",
			"file_id": "drv-slow",
		})
	}()

	<-downloadEntered

	// Execute DELETE /connections/google/alice@example.com while BOTH fetch and track_replace are in-flight!
	delReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice@example.com", nil)
	delReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	delRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delRec, delReq)

	if delRec.Code != http.StatusNoContent {
		close(downloadRelease)
		t.Fatalf("DELETE expected 204, got %d: %s", delRec.Code, delRec.Body.String())
	}

	// Unblock slow Drive fetch -> MUST fail with revoked error and NOT publish any readable artifact!
	close(downloadRelease)

	fetchResp := <-fetchDone

	_, fetchIsErr, fetchErrText := decodeStructuredToolResult(t, fetchResp)
	if !fetchIsErr || !strings.Contains(fetchErrText, "artifact account revoked") {
		t.Fatalf("expected revoked error for in-flight fetch racing DELETE, got isErr=%v text=%q", fetchIsErr, fetchErrText)
	}

	// In-flight track_replace finishing after DELETE 204 with captured openedMeta.accountGen MUST ALSO be rejected!
	if _, derivedErr := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:       openedMeta.Account,
		Provider:      openedMeta.Provider,
		SourceOp:      "workit_docx_track_replace",
		Filename:      "inflight-redlined.docx",
		MimeType:      docxMimeType,
		DerivedFromID: openedMeta.ID,
	}, openedMeta.accountGen, bytes.NewReader(contractBytes)); !errors.Is(derivedErr, errArtifactAccountRevoked) {
		t.Fatalf("expected errArtifactAccountRevoked for in-flight track_replace racing DELETE, got %v", derivedErr)
	}

	// Confirm ZERO artifacts for alice@example.com remain readable after 204.
	srv.artifacts.mu.Lock()
	remaining := len(srv.artifacts.items)
	srv.artifacts.mu.Unlock()

	if remaining != 0 {
		t.Fatalf("expected 0 artifacts remaining after disconnect purge, got %d", remaining)
	}
}

func TestDOCXInspect_BoundsAuthorsAndMetadata(t *testing.T) {
	t.Parallel()

	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	sb.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p>`)

	longAuthorSuffix := strings.Repeat("A", 300)

	for i := 0; i < maxTrackedChangeAuthors+20; i++ {
		sb.WriteString(`<w:ins w:id="`)
		sb.WriteString(strconv.Itoa(i + 1))
		sb.WriteString(`" w:author="author-`)
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(`-`)
		sb.WriteString(longAuthorSuffix)
		sb.WriteString(`" w:date="2026-12-01T00:00:00Z"><w:r><w:t>x</w:t></w:r></w:ins>`)
	}

	sb.WriteString(`</w:p></w:body></w:document>`)

	docxBytes := buildCustomDOCXBytes(t, sb.String())

	tmpPath := filepath.Join(t.TempDir(), "many-authors.docx")
	if err := os.WriteFile(tmpPath, docxBytes, 0o600); err != nil {
		t.Fatalf("write docx: %v", err)
	}

	sess, err := docx.Open(tmpPath)
	if err != nil {
		t.Fatalf("docx.Open: %v", err)
	}
	defer sess.Close()

	summary, err := summarizeTrackedChanges(sess)
	if err != nil {
		t.Fatalf("summarizeTrackedChanges: %v", err)
	}

	if summary.Total != maxTrackedChangeAuthors+20 {
		t.Fatalf("total = %d, want %d", summary.Total, maxTrackedChangeAuthors+20)
	}

	if len(summary.Authors) > maxTrackedChangeAuthors {
		t.Fatalf("authors count = %d exceeds cap %d", len(summary.Authors), maxTrackedChangeAuthors)
	}

	for _, a := range summary.Authors {
		if len([]rune(a)) > maxTrackedChangeMetaRunes {
			t.Fatalf("author rune len = %d exceeds cap %d", len([]rune(a)), maxTrackedChangeMetaRunes)
		}
	}

	if len(summary.Items) > maxTrackedChangePreviewItems {
		t.Fatalf("items count = %d exceeds cap %d", len(summary.Items), maxTrackedChangePreviewItems)
	}
}

type hookableTokenStore struct {
	ProviderTokenStore
	oauthStateStore
	onList func()
}

func (h *hookableTokenStore) List(ctx context.Context, tenant TenantKey) ([]StoredCredential, error) {
	creds, err := h.ProviderTokenStore.List(ctx, tenant)
	if h.onList != nil {
		h.onList()
	}

	if err != nil {
		return nil, fmt.Errorf("hookable list: %w", err)
	}

	return creds, nil
}

func TestDOCXArtifacts_FetchRaceDeleteAndReconnectCalendarOnlyRejected(t *testing.T) {
	t.Parallel()

	contractBytes := buildTestContractDOCXBytes(t)
	driveEntered := make(chan struct{})
	driveRelease := make(chan struct{})

	var (
		driveOnce  sync.Once
		driveCalls atomic.Int32
	)

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "g-test-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case (r.URL.Path == "/files/drv-race" || r.URL.Path == "/drive/v3/files/drv-race") && r.URL.Query().Get("alt") == "media":
			driveCalls.Add(1)
			w.Header().Set("Content-Type", docxMimeType)
			_, _ = w.Write(contractBytes)
		case r.URL.Path == "/files/drv-race" || r.URL.Path == "/drive/v3/files/drv-race":
			driveCalls.Add(1)
			driveOnce.Do(func() {
				close(driveEntered)
				<-driveRelease
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "drv-race",
				"name":     "Race.docx",
				"mimeType": docxMimeType,
				"size":     strconv.Itoa(len(contractBytes)),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	memStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	_ = memStore.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive.readonly"},
		RefreshToken: "alice-drive-rt",
	})

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "cid",
		GoogleClientSecret: "csec",
		GoogleTokenURL:     googleSrv.URL + "/token",
		GoogleAPIEndpoint:  googleSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         memStore,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	tokAliceWrite := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read workit:write")
	sessAlice := initializeTestSession(t, srv, tokAliceRead)

	// 1. Pause after initial atomic credential+generation snapshot -> DELETE (204) ->
	// reconnect SAME account with calendar-only scope -> resume fetch -> MUST reject with errArtifactAccountRevoked.
	fetchDone := make(chan jsonRPCResponse, 1)

	go func() {
		fetchDone <- callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_artifact_fetch", map[string]any{
			"account": "alice@example.com",
			"source":  "drive",
			"file_id": "drv-race",
		})
	}()

	<-driveEntered

	delReq := httptest.NewRequest(http.MethodDelete, "/connections/google/alice@example.com", nil)
	delReq.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	delRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delRec, delReq)

	if delRec.Code != http.StatusNoContent {
		close(driveRelease)
		t.Fatalf("DELETE expected 204, got %d: %s", delRec.Code, delRec.Body.String())
	}

	// Reconnect same account with calendar-only scope under credentialLock (mirroring handleCallback).
	lock := srv.tools.providers.credentialLock(aliceTenant, ProviderGoogle, "alice@example.com")
	lock.Lock()
	putErr := memStore.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
		RefreshToken: "alice-calendar-rt",
	})

	lock.Unlock()

	if putErr != nil {
		close(driveRelease)
		t.Fatalf("reconnect calendar-only Put: %v", putErr)
	}

	close(driveRelease)

	fetchResp := <-fetchDone

	_, isErr, errText := decodeStructuredToolResult(t, fetchResp)
	if !isErr || !strings.Contains(errText, errArtifactAccountRevoked.Error()) {
		t.Fatalf("expected errArtifactAccountRevoked after DELETE+reconnect calendar-only, got isErr=%v text=%q", isErr, errText)
	}

	srv.artifacts.mu.Lock()
	storedCount := len(srv.artifacts.items)
	srv.artifacts.mu.Unlock()

	if storedCount != 0 {
		t.Fatalf("expected 0 stored artifacts after revoked fetch, got %d", storedCount)
	}

	// 2. Blank account resolution racing DELETE+reconnect calendar-only before credentialLock re-verifies inside lock!
	memStore2, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore 2: %v", err)
	}

	_ = memStore2.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive.readonly"},
		RefreshToken: "alice-drive-rt",
	})

	listEntered := make(chan struct{})
	listRelease := make(chan struct{})

	var listOnce sync.Once

	hookStore := &hookableTokenStore{
		ProviderTokenStore: memStore2,
		oauthStateStore:    memStore2,
		onList: func() {
			listOnce.Do(func() {
				close(listEntered)
				<-listRelease
			})
		},
	}

	srv2, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "cid",
		GoogleClientSecret: "csec",
		GoogleTokenURL:     googleSrv.URL + "/token",
		GoogleAPIEndpoint:  googleSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         hookStore,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}

	t.Cleanup(func() { _ = srv2.Close() })

	sessAlice2 := initializeTestSession(t, srv2, tokAliceRead)
	callsBefore := driveCalls.Load()
	blankDone := make(chan jsonRPCResponse, 1)

	go func() {
		blankDone <- callMCPTool(t, srv2, tokAliceRead, sessAlice2, "workit_artifact_fetch", map[string]any{
			"source":  "drive",
			"file_id": "drv-race",
		})
	}()

	<-listEntered

	delReq2 := httptest.NewRequest(http.MethodDelete, "/connections/google/alice@example.com", nil)
	delReq2.Header.Set("Authorization", "Bearer "+tokAliceWrite)
	delRec2 := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(delRec2, delReq2)

	if delRec2.Code != http.StatusNoContent {
		close(listRelease)
		t.Fatalf("DELETE 2 expected 204, got %d", delRec2.Code)
	}

	lock2 := srv2.tools.providers.credentialLock(aliceTenant, ProviderGoogle, "alice@example.com")
	lock2.Lock()
	_ = memStore2.Put(context.Background(), StoredCredential{
		Tenant:       aliceTenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
		RefreshToken: "alice-calendar-rt-2",
	})

	lock2.Unlock()

	close(listRelease)

	blankResp := <-blankDone

	_, blankIsErr, blankErrText := decodeStructuredToolResult(t, blankResp)
	if !blankIsErr || !strings.Contains(blankErrText, "drive read scope required") {
		t.Fatalf("expected drive read scope error after blank-account re-verify, got isErr=%v text=%q", blankIsErr, blankErrText)
	}

	if driveCalls.Load() != callsBefore {
		t.Fatalf("expected 0 upstream Drive calls after re-verified calendar-only scope, got %d", driveCalls.Load()-callsBefore)
	}
}

func TestDOCXTrackReplace_MixedRunsWhitespaceBudgetAndPointerNew(t *testing.T) {
	t.Parallel()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	store, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	srv, err := NewServer(Config{
		BaseURL:        "https://workit.automagik.si",
		ResourceURL:    "https://workit.automagik.si",
		UpstreamIssuer: DefaultUpstreamIssuer,
		MasterKey:      testMasterKey(t),
		TokenStore:     store,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	aliceTenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "alice"}
	tokAliceRead := mintTestDirectToken(t, priv, "alice", DefaultResourceURL, "workit:read")
	sessAlice := initializeTestSession(t, srv, tokAliceRead)

	// 1. Mixed runs with <w:tab/> and <w:br/>: reject matching across structural children,
	// preserve <w:tab/> and <w:br/> in exact order on adjacent edits.
	mixedDOCX := buildCustomDOCXBytes(t, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Prefix </w:t></w:r>
      <w:r><w:t>A</w:t><w:tab/><w:t>C</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>A</w:t><w:br/><w:t>C</w:t></w:r>
      <w:r><w:t> Suffix</w:t></w:r>
    </w:p>
  </w:body>
</w:document>`)

	mixedMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "mixed.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(mixedDOCX))
	if err != nil {
		t.Fatalf("Put mixedDOCX: %v", err)
	}

	for _, needle := range []string{"AC", "A"} {
		resp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
			"artifact_id": mixedMeta.ID,
			"edits": []map[string]any{
				{"old": needle, "new": "X", "expected_count": 1},
			},
		})

		_, isErr, errText := decodeStructuredToolResult(t, resp)
		if !isErr || !strings.Contains(errText, `"actual_count":0`) {
			t.Fatalf("expected actual_count:0 for %q in mixed run, got isErr=%v text=%q", needle, isErr, errText)
		}
	}

	// Adjacent plain runs still edit cleanly and pass ordered tab/br round-trip verification!
	adjMixedResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": mixedMeta.ID,
		"edits": []map[string]any{
			{"old": "Prefix", "new": "Start", "expected_count": 1},
			{"old": "Suffix", "new": "End", "expected_count": 1},
		},
	})

	adjMixedData, isErr, adjMixedText := decodeStructuredToolResult(t, adjMixedResp)
	if isErr {
		t.Fatalf("adjacent edit around mixed runs failed: %s", adjMixedText)
	}

	outID, _ := adjMixedData["output_artifact_id"].(string)

	outMeta, outFile, relOut, err := srv.artifacts.OpenVerified(aliceTenant, outID)
	if err != nil {
		t.Fatalf("OpenVerified mixed output: %v", err)
	}

	outSess, err := docx.OpenReaderAt(outFile, outMeta.SizeBytes)
	if err != nil {
		relOut()
		t.Fatalf("docx.OpenReaderAt mixed output: %v", err)
	}

	rawXML, err := outSess.RawPart("word/document.xml")
	_ = outSess.Close()

	relOut()

	if err != nil {
		t.Fatalf("RawPart mixed output: %v", err)
	}

	if !strings.Contains(string(rawXML), "<w:t>A</w:t><w:tab/><w:t>C</w:t>") || !strings.Contains(string(rawXML), "<w:t>A</w:t><w:br/><w:t>C</w:t>") {
		t.Fatalf("expected mixed <w:tab/> and <w:br/> runs preserved verbatim, got:\n%s", string(rawXML))
	}

	// 2. Preserved whitespace-only leaves: "foo foo" -> "bar bar", untouched space, prior deleted space.
	wsDOCX := buildCustomDOCXBytes(t, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>foo foo</w:t></w:r></w:p>
    <w:p><w:r><w:t>keep</w:t></w:r><w:r><w:t xml:space="preserve"> </w:t></w:r><w:r><w:t>space</w:t></w:r></w:p>
    <w:p><w:r><w:t>before</w:t></w:r><w:del w:id="1" w:author="Prior" w:date="2026-12-01T00:00:00Z"><w:r><w:delText xml:space="preserve"> </w:delText></w:r></w:del><w:r><w:t>after</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	wsMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "ws.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(wsDOCX))
	if err != nil {
		t.Fatalf("Put wsDOCX: %v", err)
	}

	wsResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": wsMeta.ID,
		"edits": []map[string]any{
			{"old": "foo", "new": "bar", "expected_count": 2},
		},
	})

	_, isErr, wsText := decodeStructuredToolResult(t, wsResp)
	if isErr {
		t.Fatalf("whitespace-preserving track_replace failed: %s", wsText)
	}

	// 3. Omitted `new` and `"new": null` MUST fail with errInvalidToolArgs; explicit `"new": ""` MUST succeed.
	omittedResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": wsMeta.ID,
		"edits": []map[string]any{
			{"old": "foo", "expected_count": 2},
		},
	})

	_, isErr, omittedText := decodeStructuredToolResult(t, omittedResp)
	if !isErr || !strings.Contains(omittedText, "edits[0].new is required") {
		t.Fatalf("expected error for omitted new, got isErr=%v text=%q", isErr, omittedText)
	}

	nullNewResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": wsMeta.ID,
		"edits": []map[string]any{
			{"old": "foo", "new": nil, "expected_count": 2},
		},
	})

	_, isErr, nullNewText := decodeStructuredToolResult(t, nullNewResp)
	if !isErr || !strings.Contains(nullNewText, "edits[0].new is required") {
		t.Fatalf("expected error for null new, got isErr=%v text=%q", isErr, nullNewText)
	}

	emptyNewResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": wsMeta.ID,
		"edits": []map[string]any{
			{"old": "foo", "new": "", "expected_count": 2},
		},
	})

	_, isErr, emptyNewText := decodeStructuredToolResult(t, emptyNewResp)
	if isErr {
		t.Fatalf("expected explicit empty string new to succeed for deletion, got: %s", emptyNewText)
	}

	// 4. XML escaping budget (6x for &/<>/"/') rejects 128 KiB of '\'' * 25 matches (3.2 MiB raw -> 19.2 MiB XML > 16 MiB).
	aposNew := strings.Repeat("'", 128*1024)
	escBudgetResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": wsMeta.ID,
		"edits": []map[string]any{
			{"old": "foo", "new": aposNew, "expected_count": 25},
		},
	})

	_, isErr, escBudgetText := decodeStructuredToolResult(t, escBudgetResp)
	if !isErr || !strings.Contains(escBudgetText, "docx_edit_budget_exceeded") {
		t.Fatalf("expected docx_edit_budget_exceeded for XML-escaping expansion, got isErr=%v text=%q", isErr, escBudgetText)
	}

	// 5. Copied <w:rPr> budget (including 3rd copy on split unmatched runs) rejects ~128 KiB <w:rPr>
	// across 50 matches (~19.5 MiB > 16 MiB) before mutation with 0 new artifacts published.
	hugeRPrDOCX := buildCustomDOCXBytes(t, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:rPr><w:rFonts w:ascii="`+strings.Repeat("F", 128*1024)+`"/></w:rPr>
        <w:t>`+strings.Repeat("x ", 50)+`</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:document>`)

	hugeRPrMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "huge-rpr.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(hugeRPrDOCX))
	if err != nil {
		t.Fatalf("Put hugeRPrDOCX: %v", err)
	}

	srv.artifacts.mu.Lock()
	artifactsBefore := len(srv.artifacts.items)
	srv.artifacts.mu.Unlock()

	rprBudgetResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": hugeRPrMeta.ID,
		"edits": []map[string]any{
			{"old": "x", "new": "y", "expected_count": 50},
		},
	})

	_, isErr, rprBudgetText := decodeStructuredToolResult(t, rprBudgetResp)
	if !isErr || !strings.Contains(rprBudgetText, "docx_edit_budget_exceeded") {
		t.Fatalf("expected docx_edit_budget_exceeded for large <w:rPr> cloning, got isErr=%v text=%q", isErr, rprBudgetText)
	}

	srv.artifacts.mu.Lock()
	artifactsAfter := len(srv.artifacts.items)
	srv.artifacts.mu.Unlock()

	if artifactsAfter != artifactsBefore {
		t.Fatalf("expected 0 artifacts published on budget rejection, before=%d after=%d", artifactsBefore, artifactsAfter)
	}

	// 6. 256 KiB paragraph with 262,144 matches of "a" rejects cleanly before mutation when expected_count is 1.
	largeParaDOCX := buildCustomDOCXBytes(t, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>`+strings.Repeat("a", 256*1024)+`</w:t></w:r></w:p>
  </w:body>
</w:document>`)

	largeParaMeta, err := srv.artifacts.Put(aliceTenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		Filename: "large-256k.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(largeParaDOCX))
	if err != nil {
		t.Fatalf("Put largeParaDOCX: %v", err)
	}

	largeMismatchResp := callMCPTool(t, srv, tokAliceRead, sessAlice, "workit_docx_track_replace", map[string]any{
		"artifact_id": largeParaMeta.ID,
		"edits": []map[string]any{
			{"old": "a", "new": "b", "expected_count": 1},
		},
	})

	_, isErr, largeMismatchText := decodeStructuredToolResult(t, largeMismatchResp)
	if !isErr || !strings.Contains(largeMismatchText, `"actual_count":262144`) {
		t.Fatalf("expected actual_count:262144 preflight rejection, got isErr=%v text=%q", isErr, largeMismatchText)
	}
}

func TestArtifactStore_RelocatedDirEndToEndDOCXAndUpload(t *testing.T) {
	t.Parallel()

	contractBytes := buildTestContractDOCXBytes(t)

	var (
		mu           sync.Mutex
		uploadedBody []byte
	)

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.reloc-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/upload/drive/v3/files"):
			mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
				http.Error(w, "expected multipart upload", http.StatusBadRequest)
				return
			}

			mr := multipart.NewReader(r.Body, params["boundary"])

			var (
				meta map[string]any
				body []byte
			)

			for {
				part, partErr := mr.NextPart()
				if errors.Is(partErr, io.EOF) {
					break
				}

				if partErr != nil {
					http.Error(w, partErr.Error(), http.StatusBadRequest)
					return
				}

				data, _ := io.ReadAll(part)
				if strings.HasPrefix(part.Header.Get("Content-Type"), "application/json") {
					_ = json.Unmarshal(data, &meta)
				} else {
					body = data
				}
			}

			mu.Lock()
			uploadedBody = body

			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "drv-relocated-1",
				"name":        meta["name"],
				"mimeType":    meta["mimeType"],
				"webViewLink": "https://drive.google.com/file/d/drv-relocated-1/view",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer googleSrv.Close()

	pub, priv, _ := generateTestEdDSAKey(t, "test-k1")

	tokenStore, err := NewMemoryTokenStore(nil)
	if err != nil {
		t.Fatalf("NewMemoryTokenStore: %v", err)
	}

	tenant := TenantKey{Issuer: DefaultUpstreamIssuer, Subject: "reloc-alice"}
	_ = tokenStore.Put(context.Background(), StoredCredential{
		Tenant:       tenant,
		Provider:     ProviderGoogle,
		Account:      "alice@example.com",
		Scopes:       []string{"https://www.googleapis.com/auth/drive.file"},
		RefreshToken: "alice-reloc-rt",
	})

	parentDir := t.TempDir()
	origArtDir := filepath.Join(parentDir, "artifacts-original")
	relocatedArtDir := filepath.Join(parentDir, "artifacts-relocated")

	srv, err := NewServer(Config{
		BaseURL:            "https://workit.automagik.si",
		ResourceURL:        "https://workit.automagik.si",
		UpstreamIssuer:     DefaultUpstreamIssuer,
		GoogleClientID:     "cid",
		GoogleClientSecret: "csec",
		GoogleTokenURL:     googleSrv.URL + "/token",
		GoogleAPIEndpoint:  googleSrv.URL,
		MasterKey:          testMasterKey(t),
		TokenStore:         tokenStore,
		ArtifactDir:        origArtDir,
		UpstreamJWKS: NewEdDSAJWKSValidator(EdDSAJWKSConfig{
			StaticKeys: map[string]ed25519.PublicKey{"test-k1": pub},
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	meta, err := srv.artifacts.Put(tenant, artifactPutParams{
		Account:  "alice@example.com",
		Provider: ProviderGoogle,
		SourceOp: "test_seed",
		Filename: "contract.docx",
		MimeType: docxMimeType,
	}, 0, bytes.NewReader(contractBytes))
	if err != nil {
		t.Fatalf("artifacts.Put: %v", err)
	}

	// Relocate the artifact directory on disk while the store's *os.Root handle stays open.
	if renameErr := os.Rename(origArtDir, relocatedArtDir); renameErr != nil {
		t.Skipf("os.Rename of open artifact directory unsupported on this OS: %v", renameErr)
	}

	if _, statErr := os.Stat(origArtDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected original path %s to no longer exist after rename, statErr=%v", origArtDir, statErr)
	}

	// 1. OpenVerified returns the verified, rewound *os.File through the retained *os.Root.
	gotMeta, gotFile, release, err := srv.artifacts.OpenVerified(tenant, meta.ID)
	if err != nil {
		t.Fatalf("OpenVerified after directory relocation: %v", err)
	}

	gotBytes, readErr := io.ReadAll(io.LimitReader(gotFile, gotMeta.SizeBytes))

	release()

	if readErr != nil || !bytes.Equal(gotBytes, contractBytes) {
		t.Fatalf("OpenVerified read after relocation failed: err=%v len=%d want=%d", readErr, len(gotBytes), len(contractBytes))
	}

	tok := mintTestDirectToken(t, priv, tenant.Subject, DefaultResourceURL, scopeRead+" "+scopeWrite)
	sess := initializeTestSession(t, srv, tok)

	// 2. workit_docx_inspect succeeds via the verified *os.File handle.
	inspectResp := callMCPTool(t, srv, tok, sess, "workit_docx_inspect", map[string]any{
		"artifact_id": meta.ID,
	})

	inspectData, isErr, inspectText := decodeStructuredToolResult(t, inspectResp)
	if isErr {
		t.Fatalf("workit_docx_inspect after relocation failed: %s", inspectText)
	}

	if inspectData["valid"] != true || inspectData["paragraphs_count"] != float64(2) {
		t.Fatalf("unexpected inspect output after relocation: %+v", inspectData)
	}

	// 3. workit_docx_track_replace succeeds end-to-end via *os.Root without host pathnames.
	trackResp := callMCPTool(t, srv, tok, sess, "workit_docx_track_replace", map[string]any{
		"artifact_id": meta.ID,
		"author":      "Relocation Counsel",
		"edits": []map[string]any{
			{"old": "Net 30 days", "new": "Net 45 days", "expected_count": 1},
		},
	})

	trackData, isErr, trackText := decodeStructuredToolResult(t, trackResp)
	if isErr {
		t.Fatalf("workit_docx_track_replace after relocation failed: %s", trackText)
	}

	derivedID, _ := trackData["output_artifact_id"].(string)
	if derivedID == "" {
		t.Fatalf("missing output_artifact_id after relocation: %+v", trackData)
	}

	// Read expected derived bytes via OpenVerified for upload comparison.
	derivedMeta, derivedFile, relDerived, err := srv.artifacts.OpenVerified(tenant, derivedID)
	if err != nil {
		t.Fatalf("OpenVerified derived after relocation: %v", err)
	}

	derivedBytes, err := io.ReadAll(io.LimitReader(derivedFile, derivedMeta.SizeBytes))

	relDerived()

	if err != nil {
		t.Fatalf("read derived bytes: %v", err)
	}

	// 4. workit_artifact_upload streams directly from the verified *os.File handle.
	uploadResp := callMCPTool(t, srv, tok, sess, "workit_artifact_upload", map[string]any{
		"artifact_id": derivedID,
		"name":        "contract-relocated-redlined.docx",
	})

	uploadData, isErr, uploadText := decodeStructuredToolResult(t, uploadResp)
	if isErr {
		t.Fatalf("workit_artifact_upload after relocation failed: %s", uploadText)
	}

	if uploadData["file_id"] != "drv-relocated-1" {
		t.Fatalf("unexpected upload response: %+v", uploadData)
	}

	mu.Lock()

	gotUploaded := append([]byte(nil), uploadedBody...)

	mu.Unlock()

	if !bytes.Equal(gotUploaded, derivedBytes) {
		t.Fatalf("uploaded bytes mismatch after relocation: got %d bytes, want %d bytes", len(gotUploaded), len(derivedBytes))
	}

	// Close cleans up all committed artifacts inside the relocated directory via *os.Root.
	if closeErr := srv.Close(); closeErr != nil {
		t.Fatalf("srv.Close after relocation: %v", closeErr)
	}

	assertNoLeftoverTempOrWorkEntries(t, relocatedArtDir)
}
