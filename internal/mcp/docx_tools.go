package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/beevik/etree"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/gmail/v1"
	gapi "google.golang.org/api/googleapi"

	"github.com/automagik-si/workit/internal/docx"
)

const (
	docxMimeType                   = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	googleDocMimeType              = "application/vnd.google-apps.document"
	docxTagIns                     = "ins"
	docxTagDel                     = "del"
	artifactSourceDrive            = "drive"
	artifactSourceGmailAttachment  = "gmail_attachment"
	maxGmailAttachmentHTTPBytes    = 24 << 20 // 24 MiB JSON envelope for up to 16 MiB base64url attachment
	maxDOCXInspectBytes            = 256 * 1024
	maxTrackReplaceEdits           = 100
	maxTotalDOCXMatches            = 500
	maxTrackReplaceTextBytes       = 1 << 20 // 1 MiB per edit old/new text
	maxTrackReplaceAuthorBytes     = 256
	maxDOCXEditExpansionBytes      = 16 << 20 // 16 MiB cumulative projected XML expansion
	trackReplaceXMLOverheadBytes   = 320      // conservative per-match <w:del>/<w:ins>/split-<w:r> wrapper overhead
	trackReplaceRunWrapperBytes    = 64       // conservative trailing unmatched <w:r><w:t> wrapper overhead
	maxTrackedChangePreviewItems   = 50
	maxTrackedChangePreviewRunes   = 200
	maxTrackedChangeAuthors        = 50
	maxTrackedChangeMetaRunes      = 128
	maxInspectWarnings             = 100
	maxInspectWarningRunes         = 512
	defaultTrackReplaceAuthor      = "Workit"
	docxTrackReplaceLimitationNote = "TrackReplace covers document body paragraphs and tables; headers/footers/footnotes are not modified."
	derivativeExportNote           = "Exported from Google Docs as a derivative DOCX copy. Applying OOXML track changes produces a DOCX file and does NOT become native Google Docs Suggestions on re-import."
)

var (
	errMissingProviderScope      = errors.New("mcp: connected account lacks required Google scope")
	errArtifactStoreUnavailable  = errors.New("mcp: artifact store is not configured")
	errTrackReplaceCountMismatch = errors.New("mcp: expected_count mismatch")
	errDOCXEditBudgetExceeded    = errors.New("mcp: docx_edit_budget_exceeded")
	errDOCXValidationFailed      = errors.New("mcp: docx validation failed")
	errDOCXRoundTripFailed       = errors.New("mcp: docx accept/reject round-trip verification failed")

	driveReadScopes = []string{
		"https://www.googleapis.com/auth/drive",
		"https://www.googleapis.com/auth/drive.readonly",
		"https://www.googleapis.com/auth/drive.file",
	}
	driveWriteScopes = []string{
		"https://www.googleapis.com/auth/drive",
		"https://www.googleapis.com/auth/drive.file",
	}
	gmailReadScopes = []string{
		"https://www.googleapis.com/auth/gmail.readonly",
		"https://www.googleapis.com/auth/gmail.modify",
		"https://mail.google.com/",
	}
)

func (r *toolRegistry) registerArtifactTools(artifacts *artifactStore) {
	r.artifacts = artifacts

	r.defs = append(r.defs,
		mcpToolDefinition{
			Name:        "workit_artifact_fetch",
			Description: "Fetch a Google Drive file (or Workspace Doc exported as DOCX) or a Gmail attachment into the ephemeral tenant-bound artifact store by reference without returning raw bytes.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"source": map[string]any{
					"type":        paramTypeString,
					"enum":        []string{artifactSourceDrive, artifactSourceGmailAttachment},
					"description": "Origin of the file to stage: \"drive\" for a Google Drive file or Workspace Doc, or \"gmail_attachment\" for a Gmail attachment.",
				},
				"file_id": map[string]any{
					"type":        paramTypeString,
					"description": "Google Drive file ID (required when source is \"drive\", for example \"1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms\").",
				},
				"message_id": map[string]any{
					"type":        paramTypeString,
					"description": "Gmail message ID (required when source is \"gmail_attachment\", for example \"18f4a2b3c4d5e6f7\").",
				},
				"attachment_id": map[string]any{
					"type":        paramTypeString,
					"description": "Gmail attachment ID from the message payload (required when source is \"gmail_attachment\").",
				},
				"export_mime_type": map[string]any{
					"type":        paramTypeString,
					"description": "Optional export MIME type when fetching a Google Workspace file from Drive (for example \"application/vnd.openxmlformats-officedocument.wordprocessingml.document\" or \"application/pdf\"). Google Docs default to DOCX when omitted.",
				},
				"export_docx": map[string]any{
					"type":        paramTypeBoolean,
					"description": "Optional boolean; when true and export_mime_type is omitted, exports a Google Workspace file as DOCX. Defaults to false (Google Docs still export as DOCX automatically).",
				},
			}, "source"),
			Annotations: toolAnnotations(false, false, false, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		mcpToolDefinition{
			Name:        "workit_docx_inspect",
			Description: "Inspect a stored DOCX artifact for structured text, paragraph/table counts, comments count, existing tracked changes, and structural validation diagnostics.",
			InputSchema: objectSchema(map[string]any{
				"artifact_id": map[string]any{
					"type":        paramTypeString,
					"description": "Artifact ID of a staged DOCX file returned by workit_artifact_fetch or workit_docx_track_replace.",
				},
				"max_chars": map[string]any{
					"type":        paramTypeInteger,
					"minimum":     1,
					"maximum":     maxDOCXInspectBytes,
					"description": "Optional maximum number of Markdown characters to return in text (1 to 262144; defaults to the 256 KiB byte cap).",
				},
			}, "artifact_id"),
			Annotations: toolAnnotations(true, false, true, false),
			Requires:    scopeRead,
		},
		mcpToolDefinition{
			Name:        "workit_docx_track_replace",
			Description: "Apply validated OOXML tracked-change replacements to a private copy of a stored DOCX artifact, creating a new derived artifact while keeping the original immutable.",
			InputSchema: objectSchema(map[string]any{
				"artifact_id": map[string]any{
					"type":        paramTypeString,
					"description": "Artifact ID of the source DOCX artifact to copy and redline (the original artifact remains immutable).",
				},
				"author": map[string]any{
					"type":        paramTypeString,
					"description": "Optional OOXML tracked-change author name (for example \"Legal Reviewer\"). Defaults to the source artifact's connected account email or \"Workit\".",
				},
				"filename": map[string]any{
					"type":        paramTypeString,
					"description": "Optional output filename for the new derived DOCX artifact (for example \"contract-redlined.docx\"). Defaults to a derived name based on the source filename.",
				},
				"edits": map[string]any{
					"type":        "array",
					"minItems":    1,
					"maxItems":    maxTrackReplaceEdits,
					"description": "Ordered list of 1 to 100 tracked-change replacement edits to apply sequentially to body paragraphs and tables.",
					"items": objectSchema(map[string]any{
						"old": map[string]any{
							"type":        paramTypeString,
							"description": "Exact existing text to replace in the document body (case-sensitive).",
						},
						"new": map[string]any{
							"type":        paramTypeString,
							"description": "Replacement text to insert as an OOXML tracked insertion (may be empty string \"\" for a pure deletion).",
						},
						"expected_count": map[string]any{
							"type":        paramTypeInteger,
							"minimum":     1,
							"description": "Exact number of occurrences of \"old\" expected to match; the call fails safely without modifying anything if the actual count differs.",
						},
					}, "old", "new", "expected_count"),
				},
			}, "artifact_id", "edits"),
			Annotations: toolAnnotations(false, false, false, false),
			Requires:    scopeRead,
		},
		mcpToolDefinition{
			Name:        "workit_artifact_upload",
			Description: "Upload a stored artifact to Google Drive as a NEW file without overwriting any existing file (requires workit:write and non-read-only server).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": "Optional connected Google account email (for example \"user@example.com\"). Defaults to the artifact's source Google account or the sole connected Google account.",
				},
				"artifact_id": map[string]any{
					"type":        paramTypeString,
					"description": "Artifact ID of the staged file to upload to Google Drive as a brand-new file.",
				},
				"name": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Drive filename for the newly created file (for example \"contract-redlined.docx\"). Defaults to the stored artifact's filename.",
				},
				"parent_folder_id": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Google Drive folder ID to place the new file into. Defaults to the root of My Drive when omitted.",
				},
			}, "artifact_id"),
			Annotations: toolAnnotations(false, false, false, true),
			Requires:    scopeWrite,
			IsWrite:     true,
			Provider:    ProviderGoogle,
		},
	)

	r.handlers["workit_artifact_fetch"] = r.toolArtifactFetch
	r.handlers["workit_docx_inspect"] = r.toolDOCXInspect
	r.handlers["workit_docx_track_replace"] = r.toolDOCXTrackReplace
	r.handlers["workit_artifact_upload"] = r.toolArtifactUpload
}

func (r *toolRegistry) toolArtifactFetch(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.artifacts == nil {
		return nil, errArtifactStoreUnavailable
	}

	args, err := decodeToolArgs[struct {
		Account        string `json:"account"`
		Source         string `json:"source"`
		FileID         string `json:"file_id"`
		MessageID      string `json:"message_id"`
		AttachmentID   string `json:"attachment_id"`
		ExportMimeType string `json:"export_mime_type"`
		ExportDOCX     bool   `json:"export_docx"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(args.Source)) {
	case artifactSourceDrive:
		return r.fetchDriveArtifact(ctx, claims.TenantKey(), args.Account, args.FileID, args.ExportMimeType, args.ExportDOCX)
	case artifactSourceGmailAttachment:
		return r.fetchGmailAttachmentArtifact(ctx, claims.TenantKey(), args.Account, args.MessageID, args.AttachmentID)
	default:
		return nil, fmt.Errorf("%w: source must be %q or %q", errInvalidToolArgs, artifactSourceDrive, artifactSourceGmailAttachment)
	}
}

func (r *toolRegistry) fetchDriveArtifact(
	ctx context.Context,
	tenant TenantKey,
	account string,
	rawFileID string,
	rawExportMime string,
	exportDOCX bool,
) (any, error) {
	fileID := strings.TrimSpace(rawFileID)
	if fileID == "" {
		return nil, fmt.Errorf("%w: file_id is required when source is drive", errInvalidToolArgs)
	}

	cred, expectedGen, err := r.providers.snapshotGoogleCredential(
		ctx,
		tenant,
		account,
		func(acct string) uint64 {
			return r.artifacts.CaptureGeneration(tenant, ProviderGoogle, acct)
		},
	)
	if err != nil {
		return nil, err
	}

	if !hasAnyGoogleScope(cred.Scopes, driveReadScopes) {
		return nil, fmt.Errorf("%w: drive read scope required (drive, drive.readonly, or drive.file)", errMissingProviderScope)
	}

	svc, err := r.providers.driveServiceFromCredential(ctx, cred)
	if err != nil {
		return nil, err
	}

	meta, err := svc.Files.Get(fileID).
		Fields("id, name, mimeType, size, version, headRevisionId, modifiedTime").
		SupportsAllDrives(true).
		Context(ctx).
		Do()
	if err != nil {
		return nil, fmt.Errorf("drive artifact metadata: %w", err)
	}

	sourceRevision := strings.TrimSpace(meta.HeadRevisionId)
	if sourceRevision == "" && meta.Version > 0 {
		sourceRevision = strconv.FormatInt(meta.Version, 10)
	}

	if sourceRevision == "" {
		sourceRevision = strings.TrimSpace(meta.ModifiedTime)
	}

	isWorkspaceDoc := strings.HasPrefix(meta.MimeType, "application/vnd.google-apps.")
	mimeType := meta.MimeType
	filename := meta.Name
	isDerivativeExport := false

	var stored artifactMeta

	if isWorkspaceDoc {
		exportMime := strings.TrimSpace(rawExportMime)
		if exportMime == "" {
			if meta.MimeType == googleDocMimeType || exportDOCX {
				exportMime = docxMimeType
			} else {
				return nil, fmt.Errorf(
					"%w: export_mime_type is required to export workspace file type %q",
					errInvalidToolArgs,
					meta.MimeType,
				)
			}
		}

		resp, exportErr := svc.Files.Export(fileID, exportMime).Context(ctx).Download()
		if exportErr != nil {
			return nil, fmt.Errorf("drive export artifact: %w", exportErr)
		}

		defer resp.Body.Close()

		mimeType = exportMime
		isDerivativeExport = true

		if exportMime == docxMimeType && !strings.HasSuffix(strings.ToLower(filename), ".docx") {
			if strings.TrimSpace(filename) == "" {
				filename = "document.docx"
			} else {
				filename += ".docx"
			}
		}

		stored, err = r.artifacts.Put(tenant, artifactPutParams{
			Account:            cred.Account,
			Provider:           ProviderGoogle,
			SourceOp:           "workit_artifact_fetch:drive",
			SourceID:           meta.Id,
			SourceRevision:     sourceRevision,
			Filename:           filename,
			MimeType:           mimeType,
			IsDerivativeExport: isDerivativeExport,
		}, expectedGen, resp.Body)
	} else {
		if meta.Size > r.artifacts.maxArtifactBytes {
			return nil, fmt.Errorf(
				"%w: drive file size %d exceeds %d byte limit",
				errArtifactTooLarge,
				meta.Size,
				r.artifacts.maxArtifactBytes,
			)
		}

		resp, dlErr := svc.Files.Get(fileID).SupportsAllDrives(true).Context(ctx).Download()
		if dlErr != nil {
			return nil, fmt.Errorf("drive download artifact: %w", dlErr)
		}

		defer resp.Body.Close()

		stored, err = r.artifacts.Put(tenant, artifactPutParams{
			Account:            cred.Account,
			Provider:           ProviderGoogle,
			SourceOp:           "workit_artifact_fetch:drive",
			SourceID:           meta.Id,
			SourceRevision:     sourceRevision,
			Filename:           filename,
			MimeType:           mimeType,
			IsDerivativeExport: isDerivativeExport,
		}, expectedGen, resp.Body)
	}

	if err != nil {
		return nil, err
	}

	out := map[string]any{
		"artifact_id":     stored.ID,
		"account":         stored.Account,
		"sha256":          stored.SHA256,
		"size_bytes":      stored.SizeBytes,
		"mime_type":       stored.MimeType,
		"filename":        stored.Filename,
		"source":          artifactSourceDrive,
		"source_id":       stored.SourceID,
		"source_revision": stored.SourceRevision,
		"expires_at":      stored.ExpiresAt.Format(time.RFC3339),
	}

	if stored.IsDerivativeExport {
		out["is_derivative_export"] = true
		if stored.MimeType == docxMimeType {
			out["note"] = derivativeExportNote
		}
	}

	return out, nil
}

func (r *toolRegistry) fetchGmailAttachmentArtifact(
	ctx context.Context,
	tenant TenantKey,
	account string,
	rawMessageID string,
	rawAttachmentID string,
) (any, error) {
	messageID := strings.TrimSpace(rawMessageID)
	attachmentID := strings.TrimSpace(rawAttachmentID)

	if messageID == "" || attachmentID == "" {
		return nil, fmt.Errorf("%w: message_id and attachment_id are required when source is gmail_attachment", errInvalidToolArgs)
	}

	cred, expectedGen, err := r.providers.snapshotGoogleCredential(
		ctx,
		tenant,
		account,
		func(acct string) uint64 {
			return r.artifacts.CaptureGeneration(tenant, ProviderGoogle, acct)
		},
	)
	if err != nil {
		return nil, err
	}

	if !hasAnyGoogleScope(cred.Scopes, gmailReadScopes) {
		return nil, fmt.Errorf("%w: gmail read scope required (gmail.readonly or gmail.modify)", errMissingProviderScope)
	}

	svc, err := r.providers.gmailServiceFromCredentialWithLimit(ctx, cred, maxGmailAttachmentHTTPBytes)
	if err != nil {
		return nil, err
	}

	filename, mimeType := lookupGmailAttachmentMeta(ctx, svc, messageID, attachmentID)

	att, err := svc.Users.Messages.Attachments.Get("me", messageID, attachmentID).Context(ctx).Do()
	if err != nil {
		var capErr *responseCapExceededError
		if errors.As(err, &capErr) {
			return nil, fmt.Errorf("%w: gmail attachment response exceeded size limit", errArtifactTooLarge)
		}

		return nil, fmt.Errorf("gmail attachment get: %w", err)
	}

	if att.Size > r.artifacts.maxArtifactBytes {
		return nil, fmt.Errorf(
			"%w: gmail attachment size %d exceeds %d byte limit",
			errArtifactTooLarge,
			att.Size,
			r.artifacts.maxArtifactBytes,
		)
	}

	cleanedB64 := cleanBase64URL(att.Data)
	decoder := base64.NewDecoder(base64.RawURLEncoding, strings.NewReader(cleanedB64))

	if mimeType == "" && strings.HasSuffix(strings.ToLower(filename), ".docx") {
		mimeType = docxMimeType
	}

	stored, err := r.artifacts.Put(tenant, artifactPutParams{
		Account:        cred.Account,
		Provider:       ProviderGoogle,
		SourceOp:       "workit_artifact_fetch:gmail_attachment",
		SourceID:       messageID + "/" + attachmentID,
		SourceRevision: messageID,
		Filename:       filename,
		MimeType:       mimeType,
	}, expectedGen, decoder)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"artifact_id":     stored.ID,
		"account":         stored.Account,
		"sha256":          stored.SHA256,
		"size_bytes":      stored.SizeBytes,
		"mime_type":       stored.MimeType,
		"filename":        stored.Filename,
		"source":          artifactSourceGmailAttachment,
		"source_id":       stored.SourceID,
		"source_revision": stored.SourceRevision,
		"expires_at":      stored.ExpiresAt.Format(time.RFC3339),
	}, nil
}

func lookupGmailAttachmentMeta(ctx context.Context, svc *gmail.Service, messageID, attachmentID string) (string, string) {
	msg, err := svc.Users.Messages.Get("me", messageID).
		Format("full").
		Fields("id,payload(filename,mimeType,body/attachmentId,parts)").
		Context(ctx).
		Do()
	if err != nil || msg == nil || msg.Payload == nil {
		return "", ""
	}

	return findGmailAttachmentPart(msg.Payload, attachmentID)
}

func findGmailAttachmentPart(part *gmail.MessagePart, attachmentID string) (string, string) {
	if part == nil {
		return "", ""
	}

	if part.Body != nil && part.Body.AttachmentId == attachmentID {
		return strings.TrimSpace(part.Filename), strings.TrimSpace(part.MimeType)
	}

	for _, child := range part.Parts {
		if fn, mt := findGmailAttachmentPart(child, attachmentID); fn != "" || mt != "" {
			return fn, mt
		}
	}

	return "", ""
}

func cleanBase64URL(raw string) string {
	var sb strings.Builder
	sb.Grow(len(raw))

	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case ' ', '\t', '\r', '\n', '=':
			continue
		case '+':
			sb.WriteByte('-')
		case '/':
			sb.WriteByte('_')
		default:
			sb.WriteByte(raw[i])
		}
	}

	return sb.String()
}

type trackedChangeEntry struct {
	ID     string `json:"id,omitempty"`
	Type   string `json:"type"`
	Author string `json:"author,omitempty"`
	Date   string `json:"date,omitempty"`
	Text   string `json:"text"`
}

type trackedChangeSummary struct {
	Insertions int                  `json:"insertions"`
	Deletions  int                  `json:"deletions"`
	Total      int                  `json:"total"`
	Authors    []string             `json:"authors,omitempty"`
	Items      []trackedChangeEntry `json:"items,omitempty"`
}

func (r *toolRegistry) toolDOCXInspect(_ context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.artifacts == nil {
		return nil, errArtifactStoreUnavailable
	}

	args, err := decodeToolArgs[struct {
		ArtifactID string `json:"artifact_id"`
		MaxChars   int    `json:"max_chars"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	artifactID := strings.TrimSpace(args.ArtifactID)
	if artifactID == "" {
		return nil, fmt.Errorf("%w: artifact_id is required", errInvalidToolArgs)
	}

	if args.MaxChars < 0 {
		return nil, fmt.Errorf("%w: max_chars must be positive", errInvalidToolArgs)
	}

	meta, origFile, release, err := r.artifacts.OpenVerified(claims.TenantKey(), artifactID)
	if err != nil {
		return nil, err
	}
	defer release()

	if zipErr := validateDOCXZipSafety(origFile, meta.SizeBytes); zipErr != nil {
		return nil, zipErr
	}

	valRes, err := docx.ValidateReaderAt(origFile, meta.SizeBytes)
	if err != nil {
		return nil, fmt.Errorf("validate docx: %w", err)
	}

	session, err := docx.OpenReaderAt(origFile, meta.SizeBytes)
	if err != nil {
		return nil, fmt.Errorf("open docx: %w", err)
	}
	defer session.Close()

	structure, err := docx.ReadStructure(session)
	if err != nil {
		return nil, fmt.Errorf("read docx structure: %w", err)
	}

	mdText, err := docx.ReadAsMarkdown(session)
	if err != nil {
		return nil, fmt.Errorf("read docx markdown: %w", err)
	}

	comments, err := docx.ListComments(session)
	if err != nil {
		return nil, fmt.Errorf("list docx comments: %w", err)
	}

	tracked, err := summarizeTrackedChanges(session)
	if err != nil {
		return nil, fmt.Errorf("inspect tracked changes: %w", err)
	}

	boundedText, truncated := truncateInspectText(mdText, args.MaxChars, maxDOCXInspectBytes)

	warnings := boundInspectWarnings(valRes.Warnings, valRes.Errors)

	return map[string]any{
		"artifact_id":              meta.ID,
		"filename":                 meta.Filename,
		"sha256":                   meta.SHA256,
		"text":                     boundedText,
		"truncated":                truncated,
		"paragraphs_count":         len(structure.Paragraphs),
		"tables_count":             len(structure.Tables),
		"comments_count":           len(comments),
		"existing_tracked_changes": tracked,
		"valid":                    valRes.Valid,
		"warnings":                 warnings,
	}, nil
}

type trackReplaceEditArg struct {
	Old           string  `json:"old"`
	New           *string `json:"new"`
	ExpectedCount int     `json:"expected_count"`
}

func (e trackReplaceEditArg) newText() string {
	if e.New == nil {
		return ""
	}

	return *e.New
}

type trackReplaceAppliedEdit struct {
	Old   string `json:"old"`
	New   string `json:"new"`
	Count int    `json:"count"`
}

func (r *toolRegistry) toolDOCXTrackReplace(_ context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.artifacts == nil {
		return nil, errArtifactStoreUnavailable
	}

	args, err := decodeToolArgs[struct {
		ArtifactID string                `json:"artifact_id"`
		Author     string                `json:"author"`
		Filename   string                `json:"filename"`
		Edits      []trackReplaceEditArg `json:"edits"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	artifactID := strings.TrimSpace(args.ArtifactID)
	if artifactID == "" {
		return nil, fmt.Errorf("%w: artifact_id is required", errInvalidToolArgs)
	}

	if budgetErr := validateTrackReplaceBudget(args.Edits, args.Author, 0, 0); budgetErr != nil {
		return nil, budgetErr
	}

	tenant := claims.TenantKey()

	inputMeta, origFile, release, err := r.artifacts.OpenVerified(tenant, artifactID)
	if err != nil {
		return nil, err
	}
	defer release()

	author := resolveTrackReplaceAuthor(args.Author, inputMeta.Account)
	if budgetErr := validateTrackReplaceBudget(args.Edits, author, 0, 0); budgetErr != nil {
		return nil, budgetErr
	}

	if zipErr := validateDOCXZipSafety(origFile, inputMeta.SizeBytes); zipErr != nil {
		return nil, zipErr
	}

	workDirName, cleanupWorkDir, err := r.artifacts.createWorkDir()
	if err != nil {
		return nil, err
	}
	defer cleanupWorkDir()

	origRejected, err := extractRejectedSnapshot(
		r.artifacts,
		tenant,
		origFile,
		inputMeta.SizeBytes,
		workDirName,
		"orig-reject-out.docx",
	)
	if err != nil {
		return nil, fmt.Errorf("capture baseline text: %w", err)
	}

	session, err := docx.OpenReaderAt(origFile, inputMeta.SizeBytes)
	if err != nil {
		return nil, fmt.Errorf("open working docx: %w", err)
	}

	sessionClosed := false

	defer func() {
		if !sessionClosed {
			_ = session.Close()
		}
	}()

	workDoc, err := session.Part("word/document.xml")
	if err != nil {
		return nil, fmt.Errorf("read working word/document.xml: %w", err)
	}

	origDocBytes, err := workDoc.WriteTo(io.Discard)
	if err != nil {
		return nil, fmt.Errorf("measure working word/document.xml: %w", err)
	}

	if budgetErr := validateTrackReplaceBudget(args.Edits, author, maxBodyRunRPrBytes(workDoc), origDocBytes); budgetErr != nil {
		return nil, budgetErr
	}

	acceptedBaseline, err := captureAcceptedBaseline(workDoc)
	if err != nil {
		return nil, fmt.Errorf("capture accepted baseline: %w", err)
	}

	// Preflight full-batch match counts against the untouched baseline before
	// constructing any <w:del>/<w:ins> XML nodes.
	expectedAcceptedBlocks, err := computeExpectedAcceptedBlocks(acceptedBaseline, args.Edits)
	if err != nil {
		return nil, err
	}

	beforeIDs, err := collectTrackedChangeIDs(session)
	if err != nil {
		return nil, fmt.Errorf("collect existing tracked changes: %w", err)
	}

	editsApplied := make([]trackReplaceAppliedEdit, 0, len(args.Edits))

	for i, edit := range args.Edits {
		// Pre-count matches before building any XML revision nodes so a count
		// mismatch can never allocate unbounded <w:del>/<w:ins> elements.
		preCount, countErr := docx.CountTrackReplaceMatches(session, edit.Old)
		if countErr != nil {
			return nil, fmt.Errorf("count track replace edit[%d]: %w", i, countErr)
		}

		if preCount != edit.ExpectedCount {
			return nil, newTrackReplaceCountMismatchError(i, edit.Old, edit.ExpectedCount, preCount)
		}

		newText := edit.newText()

		actualCount, replaceErr := docx.TrackReplace(session, edit.Old, newText, author)
		if replaceErr != nil {
			return nil, fmt.Errorf("track replace edit[%d]: %w", i, replaceErr)
		}

		if actualCount != edit.ExpectedCount {
			return nil, newTrackReplaceCountMismatchError(i, edit.Old, edit.ExpectedCount, actualCount)
		}

		editsApplied = append(editsApplied, trackReplaceAppliedEdit{
			Old:   edit.Old,
			New:   newText,
			Count: actualCount,
		})
	}

	editedDocBytes, err := workDoc.WriteTo(io.Discard)
	if err != nil {
		return nil, fmt.Errorf("measure edited word/document.xml: %w", err)
	}

	if growth := editedDocBytes - origDocBytes; growth > maxDOCXEditExpansionBytes {
		return nil, fmt.Errorf(
			"%w: serialized word/document.xml growth %d exceeds %d byte budget",
			errDOCXEditBudgetExceeded,
			growth,
			maxDOCXEditExpansionBytes,
		)
	}

	editedRel := filepath.Join(workDirName, "edited.docx")

	editedRes, err := r.artifacts.reserveUpTo(tenant, r.artifacts.maxArtifactBytes)
	if err != nil {
		return nil, err
	}

	editedRemoved := false

	removeEdited := func() {
		if editedRemoved {
			return
		}

		editedRemoved = true
		_ = r.artifacts.removeScratchFile(editedRel, editedRes)
	}
	defer removeEdited()

	editedSize, saveErr := saveDOCXSessionInRoot(r.artifacts, session, editedRel, editedRes)
	if saveErr != nil {
		if errors.Is(saveErr, docx.ErrOutputTooLarge) {
			return nil, fmt.Errorf("%w: %w", editedRes.limitErr, saveErr)
		}

		return nil, fmt.Errorf("save redlined docx: %w", saveErr)
	}

	_ = session.Close()
	sessionClosed = true

	editedFile, err := r.artifacts.openInRoot(editedRel)
	if err != nil {
		return nil, fmt.Errorf("open redlined docx: %w", err)
	}
	defer editedFile.Close()

	if zipErr := validateDOCXZipSafety(editedFile, editedSize); zipErr != nil {
		return nil, zipErr
	}

	diffVal, err := docx.ValidateDiffReaderAt(origFile, inputMeta.SizeBytes, editedFile, editedSize)
	if err != nil {
		return nil, fmt.Errorf("validate docx diff: %w", err)
	}

	if !diffVal.Valid {
		return nil, fmt.Errorf("%w: %s", errDOCXValidationFailed, strings.Join(diffVal.Errors, "; "))
	}

	if rtErr := verifyAcceptRejectRoundTrip(
		r.artifacts,
		tenant,
		editedFile,
		editedSize,
		workDirName,
		origRejected,
		expectedAcceptedBlocks,
	); rtErr != nil {
		return nil, rtErr
	}

	changedSpans, err := extractNewTrackedSpans(editedFile, editedSize, beforeIDs)
	if err != nil {
		return nil, fmt.Errorf("extract changed spans: %w", err)
	}

	// Only edited.docx remains in workDirName during final publication into the
	// store; editedRes remains charged for editedSize until edited.docx is removed.
	if _, seekErr := editedFile.Seek(0, io.SeekStart); seekErr != nil {
		return nil, fmt.Errorf("rewind redlined docx: %w", seekErr)
	}

	outFilename := deriveRedlinedFilename(inputMeta.Filename, args.Filename)

	outMeta, err := r.artifacts.Put(tenant, artifactPutParams{
		Account:        inputMeta.Account,
		Provider:       inputMeta.Provider,
		SourceOp:       "workit_docx_track_replace",
		SourceID:       inputMeta.SourceID,
		SourceRevision: inputMeta.SourceRevision,
		Filename:       outFilename,
		MimeType:       docxMimeType,
		DerivedFromID:  inputMeta.ID,
	}, inputMeta.accountGen, io.LimitReader(editedFile, editedSize))
	if err != nil {
		return nil, err
	}

	warnings := diffVal.Warnings
	if warnings == nil {
		warnings = []string{}
	}

	return map[string]any{
		"input_artifact_id":   inputMeta.ID,
		"output_artifact_id":  outMeta.ID,
		"derived_from":        outMeta.DerivedFromID,
		"output_sha256":       outMeta.SHA256,
		"output_size_bytes":   outMeta.SizeBytes,
		"filename":            outMeta.Filename,
		"author":              author,
		"edits_applied":       editsApplied,
		"changed_spans":       changedSpans,
		"validation_warnings": warnings,
		"limitation_note":     docxTrackReplaceLimitationNote,
		"expires_at":          outMeta.ExpiresAt.Format(time.RFC3339),
	}, nil
}

func (r *toolRegistry) toolArtifactUpload(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.artifacts == nil {
		return nil, errArtifactStoreUnavailable
	}

	args, err := decodeToolArgs[struct {
		Account        string `json:"account"`
		ArtifactID     string `json:"artifact_id"`
		Name           string `json:"name"`
		ParentFolderID string `json:"parent_folder_id"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	artifactID := strings.TrimSpace(args.ArtifactID)
	if artifactID == "" {
		return nil, fmt.Errorf("%w: artifact_id is required", errInvalidToolArgs)
	}

	parentFolderID := strings.TrimSpace(args.ParentFolderID)
	if parentFolderID != "" && !isSafeDriveID(parentFolderID) {
		return nil, fmt.Errorf("%w: invalid parent_folder_id", errInvalidToolArgs)
	}

	meta, artifactFile, release, err := r.artifacts.OpenVerified(claims.TenantKey(), artifactID)
	if err != nil {
		return nil, err
	}
	defer release()

	targetAccount := strings.TrimSpace(args.Account)
	if targetAccount == "" && meta.Provider == ProviderGoogle && meta.Account != "" {
		targetAccount = meta.Account
	}

	svc, cred, err := r.providers.driveService(ctx, claims.TenantKey(), targetAccount)
	if err != nil {
		return nil, err
	}

	if !hasAnyGoogleScope(cred.Scopes, driveWriteScopes) {
		return nil, fmt.Errorf("%w: drive write scope required (drive or drive.file)", errMissingProviderScope)
	}

	uploadName := sanitizeArtifactFilename(args.Name, "")
	if uploadName == "" {
		uploadName = sanitizeArtifactFilename(meta.Filename, "artifact.bin")
	}

	mimeType := strings.TrimSpace(meta.MimeType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	driveMeta := &drive.File{
		Name:     uploadName,
		MimeType: mimeType,
	}
	if parentFolderID != "" {
		driveMeta.Parents = []string{parentFolderID}
	}

	// Always create a NEW Drive file so existing Drive files are never overwritten.
	created, err := svc.Files.Create(driveMeta).
		Media(io.LimitReader(artifactFile, meta.SizeBytes), gapi.ContentType(mimeType)).
		Fields("id, name, mimeType, webViewLink").
		SupportsAllDrives(true).
		Context(ctx).
		Do()
	if err != nil {
		return nil, fmt.Errorf("drive upload artifact: %w", err)
	}

	return map[string]any{
		"account":            cred.Account,
		"file_id":            created.Id,
		"name":               created.Name,
		"mime_type":          created.MimeType,
		"web_view_link":      created.WebViewLink,
		"source_artifact_id": meta.ID,
		"sha256":             meta.SHA256,
	}, nil
}

func isSafeDriveID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}

	for _, r := range id {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '/' || r == '\\' {
			return false
		}
	}

	return true
}

func resolveTrackReplaceAuthor(explicitAuthor, account string) string {
	clean := func(s string) string {
		var sb strings.Builder

		for _, r := range strings.TrimSpace(s) {
			if !unicode.IsControl(r) {
				sb.WriteRune(r)
			}
		}

		return strings.TrimSpace(sb.String())
	}

	if a := clean(explicitAuthor); a != "" {
		return a
	}

	if a := clean(account); a != "" {
		return a
	}

	return defaultTrackReplaceAuthor
}

func deriveRedlinedFilename(inputFilename, explicitFilename string) string {
	if custom := sanitizeArtifactFilename(explicitFilename, ""); custom != "" {
		if !strings.HasSuffix(strings.ToLower(custom), ".docx") {
			custom += ".docx"
		}

		return custom
	}

	base := sanitizeArtifactFilename(inputFilename, "document.docx")
	ext := filepath.Ext(base)

	if strings.EqualFold(ext, ".docx") {
		stem := strings.TrimSuffix(base, ext)
		if stem == "" {
			stem = "document"
		}

		return stem + "-redlined.docx"
	}

	return base + "-redlined.docx"
}

func truncateInspectText(text string, maxChars, maxBytes int) (string, bool) {
	truncated := false
	out := text

	if maxChars > 0 {
		runeCount := 0
		for idx := range out {
			if runeCount == maxChars {
				out = out[:idx]
				truncated = true

				break
			}

			runeCount++
		}
	}

	if len(out) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}

		out = out[:cut]
		truncated = true
	}

	return out, truncated
}

func xmlEscapedByteLen(s string) int64 {
	var total int64

	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&', '<', '>', '"', '\'', '\r', '\n', '\t':
			total += 6
		default:
			total++
		}
	}

	return total
}

type xmlByteCounter int64

func (c *xmlByteCounter) Write(p []byte) (int, error) {
	*c += xmlByteCounter(len(p))

	return len(p), nil
}

func (c *xmlByteCounter) WriteString(s string) (int, error) {
	*c += xmlByteCounter(len(s))

	return len(s), nil
}

func (c *xmlByteCounter) WriteByte(_ byte) error {
	*c++

	return nil
}

func serializedElementXMLBytes(el *etree.Element, settings *etree.WriteSettings) int64 {
	if el == nil {
		return 0
	}

	var count xmlByteCounter
	el.WriteTo(&count, settings)

	return int64(count)
}

func maxBodyRunRPrBytes(doc *etree.Document) int64 {
	body := findDocumentBody(doc)
	if body == nil {
		return 0
	}

	var maxBytes int64

	walkBodyParagraphs(body, func(p *etree.Element) {
		for _, child := range p.ChildElements() {
			if child.Tag != "r" {
				continue
			}

			var runBytes int64
			for _, attr := range child.Attr {
				runBytes += int64(len(attr.Key)) + xmlEscapedByteLen(attr.Value) + 4
				if attr.Space != "" {
					runBytes += int64(len(attr.Space)) + 1
				}
			}

			for _, rc := range child.ChildElements() {
				if rc.Tag == "rPr" {
					runBytes += serializedElementXMLBytes(rc, &doc.WriteSettings)
				}
			}

			if runBytes > maxBytes {
				maxBytes = runBytes
			}
		}
	})

	return maxBytes
}

func validateTrackReplaceBudget(edits []trackReplaceEditArg, author string, maxRPrBytes, origDocBytes int64) error {
	if len(edits) == 0 || len(edits) > maxTrackReplaceEdits {
		return fmt.Errorf("%w: edits must contain between 1 and %d items", errInvalidToolArgs, maxTrackReplaceEdits)
	}

	if len(author) > maxTrackReplaceAuthorBytes {
		return fmt.Errorf("%w: author exceeds %d byte limit", errDOCXEditBudgetExceeded, maxTrackReplaceAuthorBytes)
	}

	var (
		totalExpected      int64
		projectedExpansion int64
	)

	authorBytes := xmlEscapedByteLen(author)
	clampedRPr := max(maxRPrBytes, 0)

	if clampedRPr > maxDOCXEditExpansionBytes/3 {
		return fmt.Errorf(
			"%w: run properties size %d exceeds %d byte budget",
			errDOCXEditBudgetExceeded,
			clampedRPr,
			maxDOCXEditExpansionBytes,
		)
	}

	// Each match can clone <w:rPr> three times: <w:del>, <w:ins>, and a split unmatched run fragment.
	rPrOverhead := 3 * clampedRPr

	for i, edit := range edits {
		if edit.Old == "" {
			return fmt.Errorf("%w: edits[%d].old must be non-empty", errInvalidToolArgs, i)
		}

		if edit.New == nil {
			return fmt.Errorf("%w: edits[%d].new is required", errInvalidToolArgs, i)
		}

		newText := *edit.New

		if edit.ExpectedCount <= 0 {
			return fmt.Errorf("%w: edits[%d].expected_count must be > 0", errInvalidToolArgs, i)
		}

		if len(edit.Old) > maxTrackReplaceTextBytes {
			return fmt.Errorf("%w: edits[%d].old exceeds %d byte limit", errDOCXEditBudgetExceeded, i, maxTrackReplaceTextBytes)
		}

		if len(newText) > maxTrackReplaceTextBytes {
			return fmt.Errorf("%w: edits[%d].new exceeds %d byte limit", errDOCXEditBudgetExceeded, i, maxTrackReplaceTextBytes)
		}

		if int64(edit.ExpectedCount) > maxTotalDOCXMatches-totalExpected {
			return fmt.Errorf(
				"%w: total expected_count exceeds limit of %d matches",
				errDOCXEditBudgetExceeded,
				maxTotalDOCXMatches,
			)
		}

		totalExpected += int64(edit.ExpectedCount)

		// Account for the trailing split unmatched run fragment per edit.
		editBaseline := clampedRPr + trackReplaceRunWrapperBytes
		if editBaseline > maxDOCXEditExpansionBytes-projectedExpansion {
			return fmt.Errorf(
				"%w: projected XML expansion exceeds %d byte budget",
				errDOCXEditBudgetExceeded,
				maxDOCXEditExpansionBytes,
			)
		}

		projectedExpansion += editBaseline

		perMatch := xmlEscapedByteLen(edit.Old) + xmlEscapedByteLen(newText) + 3*authorBytes + trackReplaceXMLOverheadBytes + rPrOverhead
		remaining := maxDOCXEditExpansionBytes - projectedExpansion

		if perMatch > 0 && int64(edit.ExpectedCount) > remaining/perMatch {
			return fmt.Errorf(
				"%w: projected XML expansion exceeds %d byte budget",
				errDOCXEditBudgetExceeded,
				maxDOCXEditExpansionBytes,
			)
		}

		projectedExpansion += int64(edit.ExpectedCount) * perMatch

		if projectedExpansion > maxDOCXEditExpansionBytes {
			return fmt.Errorf(
				"%w: projected XML expansion %d exceeds %d byte budget",
				errDOCXEditBudgetExceeded,
				projectedExpansion,
				maxDOCXEditExpansionBytes,
			)
		}
	}

	if origDocBytes > 0 && (origDocBytes > maxDOCXUncompressedBytes || projectedExpansion > maxDOCXUncompressedBytes-origDocBytes) {
		return fmt.Errorf(
			"%w: projected document.xml size exceeds %d byte uncompressed budget",
			errDOCXEditBudgetExceeded,
			maxDOCXUncompressedBytes,
		)
	}

	return nil
}

func newTrackReplaceCountMismatchError(editIndex int, old string, expected, actual int) error {
	detail, _ := json.Marshal(map[string]any{
		"error":          "expected_count_mismatch",
		"edit_index":     editIndex,
		"old":            old,
		"expected_count": expected,
		"actual_count":   actual,
	})

	return fmt.Errorf("%w: %s", errTrackReplaceCountMismatch, string(detail))
}

func boundInspectWarnings(groups ...[]string) []string {
	out := make([]string, 0)

	for _, group := range groups {
		for _, w := range group {
			if len(out) >= maxInspectWarnings {
				return out
			}

			bounded, _ := truncateInspectText(w, maxInspectWarningRunes, maxInspectWarningRunes*4)
			out = append(out, bounded)
		}
	}

	return out
}

func summarizeTrackedChanges(session *docx.EditSession) (trackedChangeSummary, error) {
	doc, err := session.Part("word/document.xml")
	if err != nil {
		return trackedChangeSummary{}, fmt.Errorf("read word/document.xml: %w", err)
	}

	authorSet := make(map[string]struct{})
	summary := trackedChangeSummary{}

	walkTrackedChanges(doc.Root(), func(entry trackedChangeEntry) {
		switch entry.Type {
		case docxTagIns:
			summary.Insertions++
		case docxTagDel:
			summary.Deletions++
		}

		summary.Total++

		if entry.Author != "" && len(authorSet) < maxTrackedChangeAuthors {
			authorSet[entry.Author] = struct{}{}
		}

		if len(summary.Items) < maxTrackedChangePreviewItems {
			summary.Items = append(summary.Items, entry)
		}
	})

	if len(authorSet) > 0 {
		summary.Authors = make([]string, 0, len(authorSet))
		for a := range authorSet {
			summary.Authors = append(summary.Authors, a)
		}

		sort.Strings(summary.Authors)
	}

	return summary, nil
}

func collectTrackedChangeIDs(session *docx.EditSession) (map[string]struct{}, error) {
	doc, err := session.Part("word/document.xml")
	if err != nil {
		return nil, fmt.Errorf("read word/document.xml: %w", err)
	}

	ids := make(map[string]struct{})

	walkTrackedChanges(doc.Root(), func(e trackedChangeEntry) {
		if e.ID != "" {
			ids[e.Type+":"+e.ID] = struct{}{}
		}
	})

	return ids, nil
}

func extractNewTrackedSpans(edited io.ReaderAt, editedSize int64, beforeIDs map[string]struct{}) ([]trackedChangeEntry, error) {
	session, err := docx.OpenReaderAt(edited, editedSize)
	if err != nil {
		return nil, fmt.Errorf("open edited docx for spans: %w", err)
	}
	defer session.Close()

	doc, err := session.Part("word/document.xml")
	if err != nil {
		return nil, fmt.Errorf("read edited word/document.xml: %w", err)
	}

	added := make([]trackedChangeEntry, 0, maxTrackedChangePreviewItems)

	walkTrackedChanges(doc.Root(), func(e trackedChangeEntry) {
		if e.ID != "" {
			if _, existed := beforeIDs[e.Type+":"+e.ID]; existed {
				return
			}
		}

		if len(added) < maxTrackedChangePreviewItems {
			added = append(added, e)
		}
	})

	return added, nil
}

func walkTrackedChanges(root *etree.Element, visit func(trackedChangeEntry)) {
	if root == nil {
		return
	}

	var walk func(el *etree.Element)
	walk = func(el *etree.Element) {
		for _, child := range el.ChildElements() {
			if child.Tag == docxTagIns || child.Tag == docxTagDel {
				textTag := "t"
				if child.Tag == docxTagDel {
					textTag = "delText"
				}

				idVal, _ := truncateInspectText(xmlAttr(child, "w:id", "id"), maxTrackedChangeMetaRunes, maxTrackedChangeMetaRunes*4)
				authorVal, _ := truncateInspectText(xmlAttr(child, "w:author", "author"), maxTrackedChangeMetaRunes, maxTrackedChangeMetaRunes*4)
				dateVal, _ := truncateInspectText(xmlAttr(child, "w:date", "date"), maxTrackedChangeMetaRunes, maxTrackedChangeMetaRunes*4)
				preview, _ := truncateInspectText(collectElementText(child, textTag), maxTrackedChangePreviewRunes, maxTrackedChangePreviewRunes*4)

				visit(trackedChangeEntry{
					ID:     idVal,
					Type:   child.Tag,
					Author: authorVal,
					Date:   dateVal,
					Text:   preview,
				})
			}

			walk(child)
		}
	}

	walk(root)
}

func collectElementText(el *etree.Element, targetTag string) string {
	var sb strings.Builder

	var walk func(node *etree.Element)
	walk = func(node *etree.Element) {
		for _, child := range node.ChildElements() {
			if child.Tag == targetTag {
				sb.WriteString(child.Text())
			}

			walk(child)
		}
	}

	walk(el)

	return sb.String()
}

func xmlAttr(el *etree.Element, names ...string) string {
	for _, name := range names {
		if a := el.SelectAttr(name); a != nil {
			return a.Value
		}
	}

	return ""
}

type docxTextSnapshot struct {
	blocks   []string
	markdown string
}

type docParaSegment struct {
	editable bool
	text     string
}

func findDocumentBody(doc *etree.Document) *etree.Element {
	if doc == nil || doc.Root() == nil {
		return nil
	}

	for _, child := range doc.Root().ChildElements() {
		if child.Tag == "body" {
			return child
		}
	}

	return nil
}

func walkBodyParagraphs(body *etree.Element, visit func(p *etree.Element)) {
	for _, child := range body.ChildElements() {
		switch child.Tag {
		case "p":
			visit(child)
		case "tbl":
			for _, tr := range child.ChildElements() {
				if tr.Tag != "tr" {
					continue
				}

				for _, tc := range tr.ChildElements() {
					if tc.Tag != "tc" {
						continue
					}

					for _, p := range tc.ChildElements() {
						if p.Tag == "p" {
							visit(p)
						}
					}
				}
			}
		}
	}
}

func isDOCXRevisionBoundaryTag(tag string) bool {
	switch tag {
	case docxTagDel, docxTagIns, "moveFrom", "moveTo", "hyperlink", "fldSimple", "sdt", "smartTag":
		return true
	default:
		return false
	}
}

func extractPlainTrackRunText(r *etree.Element) (string, bool) {
	var (
		text   string
		tCount int
	)

	for _, child := range r.ChildElements() {
		switch child.Tag {
		case "rPr":
			if tCount > 0 {
				return "", false
			}
		case "t":
			tCount++
			if tCount > 1 {
				return "", false
			}

			text = child.Text()
		default:
			return "", false
		}
	}

	return text, true
}

func directRunOrderedText(r *etree.Element) string {
	var sb strings.Builder

	for _, child := range r.ChildElements() {
		switch child.Tag {
		case "t":
			sb.WriteString(child.Text())
		case "tab":
			sb.WriteByte('\t')
		case "br", "cr":
			sb.WriteByte('\n')
		}
	}

	return sb.String()
}

func collectAcceptedElementText(el *etree.Element) string {
	var sb strings.Builder

	for _, child := range el.ChildElements() {
		switch child.Tag {
		case docxTagDel:
			// Removed when changes are accepted.
		case docxTagIns:
			sb.WriteString(collectAcceptedElementText(child))
		case "r":
			sb.WriteString(directRunOrderedText(child))
		}
	}

	return sb.String()
}

// captureAcceptedBaseline captures each body/table paragraph as an ordered
// sequence of editable plain-run segments and immutable existing-<w:ins>
// segments, mirroring TrackReplace boundary semantics and AcceptChanges output.
func captureAcceptedBaseline(doc *etree.Document) ([][]docParaSegment, error) {
	body := findDocumentBody(doc)
	if body == nil {
		return nil, fmt.Errorf("%w: document has no body", errDOCXRoundTripFailed)
	}

	var baseline [][]docParaSegment

	walkBodyParagraphs(body, func(p *etree.Element) {
		var (
			segs []docParaSegment
			cur  strings.Builder
		)

		flushPlain := func() {
			if cur.Len() > 0 {
				segs = append(segs, docParaSegment{editable: true, text: cur.String()})
				cur.Reset()
			}
		}

		for _, child := range p.ChildElements() {
			if child.Tag == docxTagIns {
				flushPlain()

				if insText := collectAcceptedElementText(child); insText != "" {
					segs = append(segs, docParaSegment{editable: false, text: insText})
				}

				continue
			}

			if isDOCXRevisionBoundaryTag(child.Tag) {
				flushPlain()

				continue
			}

			if child.Tag != "r" {
				continue
			}

			plainText, isPlain := extractPlainTrackRunText(child)
			if !isPlain {
				flushPlain()

				if orderedText := directRunOrderedText(child); orderedText != "" {
					segs = append(segs, docParaSegment{editable: false, text: orderedText})
				}

				continue
			}

			if plainText == "" {
				continue
			}

			cur.WriteString(plainText)
		}

		flushPlain()

		baseline = append(baseline, segs)
	})

	return baseline, nil
}

// computeExpectedAcceptedBlocks applies each sequential edit only to editable
// plain-run segments (turning inserted replacements into immutable segments,
// matching <w:ins> semantics) and returns the exact expected accepted text of
// every paragraph/table cell.
func computeExpectedAcceptedBlocks(baseline [][]docParaSegment, edits []trackReplaceEditArg) ([]string, error) {
	state := make([][]docParaSegment, len(baseline))
	for i, segs := range baseline {
		copied := make([]docParaSegment, len(segs))
		copy(copied, segs)
		state[i] = copied
	}

	for editIdx, edit := range edits {
		preCount := 0

		for _, segs := range state {
			for _, seg := range segs {
				if seg.editable {
					preCount += strings.Count(seg.text, edit.Old)
				}
			}
		}

		if preCount != edit.ExpectedCount {
			return nil, newTrackReplaceCountMismatchError(editIdx, edit.Old, edit.ExpectedCount, preCount)
		}

		newText := edit.newText()
		applied := 0

		for pIdx, segs := range state {
			var next []docParaSegment

			for _, seg := range segs {
				if !seg.editable || !strings.Contains(seg.text, edit.Old) {
					next = append(next, seg)

					continue
				}

				rem := seg.text
				for {
					pos := strings.Index(rem, edit.Old)
					if pos < 0 {
						if rem != "" {
							next = append(next, docParaSegment{editable: true, text: rem})
						}

						break
					}

					if pos > 0 {
						next = append(next, docParaSegment{editable: true, text: rem[:pos]})
					}

					if newText != "" {
						next = append(next, docParaSegment{editable: false, text: newText})
					}

					applied++
					rem = rem[pos+len(edit.Old):]
				}
			}

			state[pIdx] = next
		}

		if applied != edit.ExpectedCount {
			return nil, newTrackReplaceCountMismatchError(editIdx, edit.Old, edit.ExpectedCount, applied)
		}
	}

	blocks := make([]string, len(state))

	for i, segs := range state {
		var sb strings.Builder
		for _, seg := range segs {
			sb.WriteString(seg.text)
		}

		blocks[i] = sb.String()
	}

	return blocks, nil
}

func extractPlainDocumentBlocks(session *docx.EditSession) ([]string, error) {
	doc, err := session.Part("word/document.xml")
	if err != nil {
		return nil, fmt.Errorf("read word/document.xml: %w", err)
	}

	body := findDocumentBody(doc)
	if body == nil {
		return nil, fmt.Errorf("%w: document has no body", errDOCXRoundTripFailed)
	}

	var blocks []string

	walkBodyParagraphs(body, func(p *etree.Element) {
		var sb strings.Builder

		for _, child := range p.ChildElements() {
			if child.Tag == "r" {
				sb.WriteString(directRunOrderedText(child))
			}
		}

		blocks = append(blocks, sb.String())
	})

	return blocks, nil
}

func saveDOCXSessionInRoot(
	store *artifactStore,
	session *docx.EditSession,
	relPath string,
	res *artifactByteReservation,
) (int64, error) {
	dst, err := store.openFileInRoot(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create docx scratch file: %w", err)
	}

	written, saveErr := session.SaveToWriterBounded(dst, res.reserved(), maxDOCXUncompressedBytes)
	if saveErr != nil {
		_ = dst.Close()

		if info, statErr := store.statInRoot(relPath); statErr == nil {
			res.shrinkTo(info.Size())
		} else if written >= 0 {
			res.shrinkTo(written)
		}

		return written, fmt.Errorf("write bounded docx: %w", saveErr)
	}

	syncErr := dst.Sync()
	closeErr := dst.Close()

	if syncErr != nil {
		if info, statErr := store.statInRoot(relPath); statErr == nil {
			res.shrinkTo(info.Size())
		}

		return written, fmt.Errorf("sync docx scratch file: %w", syncErr)
	}

	if closeErr != nil {
		if info, statErr := store.statInRoot(relPath); statErr == nil {
			res.shrinkTo(info.Size())
		}

		return written, fmt.Errorf("close docx scratch file: %w", closeErr)
	}

	info, err := store.statInRoot(relPath)
	if err != nil {
		return written, fmt.Errorf("stat docx scratch file: %w", err)
	}

	size := info.Size()
	res.shrinkTo(size)

	return size, nil
}

func extractRejectedSnapshot(
	store *artifactStore,
	tenant TenantKey,
	src io.ReaderAt,
	srcSize int64,
	workDirName string,
	outName string,
) (docxTextSnapshot, error) {
	outRel := filepath.Join(workDirName, outName)

	session, err := docx.OpenReaderAt(src, srcSize)
	if err != nil {
		return docxTextSnapshot{}, fmt.Errorf("open docx for reject check: %w", err)
	}

	sessionClosed := false

	defer func() {
		if !sessionClosed {
			_ = session.Close()
		}
	}()

	if rejErr := docx.RejectChanges(session); rejErr != nil {
		return docxTextSnapshot{}, fmt.Errorf("reject changes: %w", rejErr)
	}

	outRes, err := store.reserveUpTo(tenant, store.maxArtifactBytes)
	if err != nil {
		return docxTextSnapshot{}, err
	}

	outRemoved := false

	removeOut := func() {
		if outRemoved {
			return
		}

		outRemoved = true
		_ = store.removeScratchFile(outRel, outRes)
	}
	defer removeOut()

	outSize, saveErr := saveDOCXSessionInRoot(store, session, outRel, outRes)
	if saveErr != nil {
		if errors.Is(saveErr, docx.ErrOutputTooLarge) {
			return docxTextSnapshot{}, fmt.Errorf("%w: save rejected docx: %w", outRes.limitErr, saveErr)
		}

		return docxTextSnapshot{}, fmt.Errorf("save rejected docx: %w", saveErr)
	}

	_ = session.Close()
	sessionClosed = true

	outFile, err := store.openInRoot(outRel)
	if err != nil {
		return docxTextSnapshot{}, fmt.Errorf("open rejected docx: %w", err)
	}

	outFileClosed := false

	defer func() {
		if !outFileClosed {
			_ = outFile.Close()
		}
	}()

	valRes, err := docx.ValidateReaderAt(outFile, outSize)
	if err != nil {
		return docxTextSnapshot{}, fmt.Errorf("validate rejected docx: %w", err)
	}

	if !valRes.Valid {
		return docxTextSnapshot{}, fmt.Errorf("%w: rejected docx invalid: %s", errDOCXRoundTripFailed, strings.Join(valRes.Errors, "; "))
	}

	verifySession, err := docx.OpenReaderAt(outFile, outSize)
	if err != nil {
		return docxTextSnapshot{}, fmt.Errorf("reopen rejected docx: %w", err)
	}

	verifyClosed := false

	defer func() {
		if !verifyClosed {
			_ = verifySession.Close()
		}
	}()

	blocks, err := extractPlainDocumentBlocks(verifySession)
	if err != nil {
		return docxTextSnapshot{}, fmt.Errorf("read rejected docx paragraphs: %w", err)
	}

	md, err := docx.ReadAsMarkdown(verifySession)
	if err != nil {
		return docxTextSnapshot{}, fmt.Errorf("read rejected docx text: %w", err)
	}

	_ = verifySession.Close()
	verifyClosed = true

	_ = outFile.Close()
	outFileClosed = true

	removeOut()

	return docxTextSnapshot{blocks: blocks, markdown: md}, nil
}

func verifyAcceptRejectRoundTrip(
	store *artifactStore,
	tenant TenantKey,
	edited io.ReaderAt,
	editedSize int64,
	workDirName string,
	origRejected docxTextSnapshot,
	expectedAcceptedBlocks []string,
) error {
	// 1. Verify RejectChanges recovers exact original rejected baseline text.
	editedRejected, err := extractRejectedSnapshot(
		store,
		tenant,
		edited,
		editedSize,
		workDirName,
		"edited-reject-out.docx",
	)
	if err != nil {
		if errors.Is(err, errArtifactStoreFull) || errors.Is(err, errArtifactQuotaExceeded) || errors.Is(err, errArtifactTooLarge) {
			return err
		}

		return fmt.Errorf("%w: reject check: %w", errDOCXRoundTripFailed, err)
	}

	if !slices.Equal(editedRejected.blocks, origRejected.blocks) || editedRejected.markdown != origRejected.markdown {
		return fmt.Errorf("%w: rejecting tracked changes did not recover exact original text", errDOCXRoundTripFailed)
	}

	// 2. Verify AcceptChanges produces structurally valid DOCX matching exact expected accepted text.
	acceptOutRel := filepath.Join(workDirName, "edited-accept-out.docx")

	acceptSession, err := docx.OpenReaderAt(edited, editedSize)
	if err != nil {
		return fmt.Errorf("%w: open for accept check: %w", errDOCXRoundTripFailed, err)
	}

	acceptSessionClosed := false

	defer func() {
		if !acceptSessionClosed {
			_ = acceptSession.Close()
		}
	}()

	if accErr := docx.AcceptChanges(acceptSession); accErr != nil {
		return fmt.Errorf("%w: accept changes: %w", errDOCXRoundTripFailed, accErr)
	}

	acceptOutRes, err := store.reserveUpTo(tenant, store.maxArtifactBytes)
	if err != nil {
		return err
	}

	acceptOutRemoved := false

	removeAcceptOut := func() {
		if acceptOutRemoved {
			return
		}

		acceptOutRemoved = true
		_ = store.removeScratchFile(acceptOutRel, acceptOutRes)
	}
	defer removeAcceptOut()

	acceptOutSize, saveErr := saveDOCXSessionInRoot(store, acceptSession, acceptOutRel, acceptOutRes)
	if saveErr != nil {
		if errors.Is(saveErr, docx.ErrOutputTooLarge) {
			return fmt.Errorf("%w: save accepted docx: %w", acceptOutRes.limitErr, saveErr)
		}

		return fmt.Errorf("%w: save accepted docx: %w", errDOCXRoundTripFailed, saveErr)
	}

	_ = acceptSession.Close()
	acceptSessionClosed = true

	acceptOutFile, err := store.openInRoot(acceptOutRel)
	if err != nil {
		return fmt.Errorf("%w: open accepted docx: %w", errDOCXRoundTripFailed, err)
	}

	acceptOutClosed := false

	defer func() {
		if !acceptOutClosed {
			_ = acceptOutFile.Close()
		}
	}()

	valRes, err := docx.ValidateReaderAt(acceptOutFile, acceptOutSize)
	if err != nil {
		return fmt.Errorf("%w: validate accepted docx: %w", errDOCXRoundTripFailed, err)
	}

	if !valRes.Valid {
		return fmt.Errorf("%w: accepted docx invalid: %s", errDOCXRoundTripFailed, strings.Join(valRes.Errors, "; "))
	}

	verifySession, err := docx.OpenReaderAt(acceptOutFile, acceptOutSize)
	if err != nil {
		return fmt.Errorf("%w: reopen accepted docx: %w", errDOCXRoundTripFailed, err)
	}

	verifyClosed := false

	defer func() {
		if !verifyClosed {
			_ = verifySession.Close()
		}
	}()

	actualAcceptedBlocks, err := extractPlainDocumentBlocks(verifySession)
	if err != nil {
		return fmt.Errorf("%w: read accepted docx paragraphs: %w", errDOCXRoundTripFailed, err)
	}

	if _, err := docx.ReadAsMarkdown(verifySession); err != nil {
		return fmt.Errorf("%w: read accepted docx text: %w", errDOCXRoundTripFailed, err)
	}

	_ = verifySession.Close()
	verifyClosed = true

	_ = acceptOutFile.Close()
	acceptOutClosed = true

	removeAcceptOut()

	if !slices.Equal(actualAcceptedBlocks, expectedAcceptedBlocks) {
		return fmt.Errorf("%w: accepted docx text did not match exact expected text", errDOCXRoundTripFailed)
	}

	return nil
}
