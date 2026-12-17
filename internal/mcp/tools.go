package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/api/calendar/v3"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/gmail/v1"
	gapi "google.golang.org/api/googleapi"
	"google.golang.org/api/option"

	"github.com/automagik-si/workit/internal/gmailmime"
	"github.com/automagik-si/workit/internal/googleapi"
	"github.com/automagik-si/workit/internal/msgraph"
)

const (
	maxDriveReadBytes            = 1 << 20
	maxGmailGetHTTPBytes         = 1 << 20
	defaultToolListLimit         = 10
	maxToolListLimit             = 100
	maxGmailSearchResults        = 25
	gmailSearchMetadataWorkers   = 4
	doctorProbeTimeout           = 10 * time.Second
	defaultGoogleExportDoc       = "text/plain"
	defaultGoogleExportCSV       = "text/csv"
	descGoogleAccount            = "Optional connected Google account email (for example \"user@example.com\"). Required only when more than one Google account is connected; defaults to the sole connected Google account."
	descM365Account              = "Optional connected Microsoft 365 account email (for example \"user@contoso.com\"). Required only when more than one Microsoft 365 account is connected; defaults to the sole connected Microsoft 365 account."
	doctorStatusOK               = "ok"
	doctorStatusMissingScope     = "missing_scope"
	doctorStatusAuthError        = "auth_error"
	doctorStatusRateLimited      = "rate_limited"
	doctorStatusUnavailable      = "unavailable"
	doctorStatusNotConnected     = "not_connected"
	doctorStatusAmbiguousAccount = "ambiguous_account"
	doctorStatusLocked           = "locked"
	doctorWritesDisabledReadOnly = "disabled_readonly_server"
	doctorWritesMissingScope     = "missing_write_scope"
	doctorWritesAllowedUntested  = "allowed, not tested"
	schemaKeyEnum                = "enum"
)

var (
	googleDoctorGmailScopes = []string{
		"https://www.googleapis.com/auth/gmail.readonly",
		"https://www.googleapis.com/auth/gmail.modify",
		"https://www.googleapis.com/auth/gmail.metadata",
		"https://www.googleapis.com/auth/gmail.compose",
		"https://mail.google.com/",
	}
	googleDoctorDriveScopes = []string{
		"https://www.googleapis.com/auth/drive",
		"https://www.googleapis.com/auth/drive.readonly",
		"https://www.googleapis.com/auth/drive.file",
		"https://www.googleapis.com/auth/drive.metadata.readonly",
		"https://www.googleapis.com/auth/drive.metadata",
	}
	googleDoctorCalendarScopes = []string{
		"https://www.googleapis.com/auth/calendar",
		"https://www.googleapis.com/auth/calendar.readonly",
		"https://www.googleapis.com/auth/calendar.calendarlist.readonly",
	}
)

type mcpProfileContextKey struct{}

func withMCPProfile(ctx context.Context, profile string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, mcpProfileContextKey{}, profile)
}

func mcpProfileFromContext(ctx context.Context) string {
	if ctx == nil {
		return mcpProfileFull
	}

	if profile, ok := ctx.Value(mcpProfileContextKey{}).(string); ok && strings.TrimSpace(profile) != "" {
		return profile
	}

	return mcpProfileFull
}

var (
	errInsufficientScope = errors.New("mcp: insufficient scope")
	errServerReadOnly    = errors.New("mcp: server is running in read-only mode")
	errUnknownTool       = errors.New("mcp: unknown tool")
	errInvalidToolArgs   = errors.New("mcp: invalid tool arguments")
)

type mcpToolAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint,omitempty"`    //nolint:tagliatelle // MCP 2025-03-26 schema.
	DestructiveHint *bool `json:"destructiveHint,omitempty"` //nolint:tagliatelle // MCP 2025-03-26 schema.
	IdempotentHint  *bool `json:"idempotentHint,omitempty"`  //nolint:tagliatelle // MCP 2025-03-26 schema.
	OpenWorldHint   *bool `json:"openWorldHint,omitempty"`   //nolint:tagliatelle // MCP 2025-03-26 schema.
}

func toolAnnotations(readOnly, destructive, idempotent, openWorld bool) *mcpToolAnnotations {
	return &mcpToolAnnotations{
		ReadOnlyHint:    &readOnly,
		DestructiveHint: &destructive,
		IdempotentHint:  &idempotent,
		OpenWorldHint:   &openWorld,
	}
}

type mcpToolDefinition struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	InputSchema map[string]any      `json:"inputSchema"` //nolint:tagliatelle // MCP 2025-03-26 schema.
	Annotations *mcpToolAnnotations `json:"annotations,omitempty"`
	Requires    string              `json:"-"`
	IsWrite     bool                `json:"-"`
	Core        bool                `json:"-"`
	Provider    Provider            `json:"-"`
}

type mcpToolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content           []mcpToolContent `json:"content"`
	StructuredContent any              `json:"structuredContent,omitempty"` //nolint:tagliatelle // MCP 2025-03-26 schema.
	IsError           bool             `json:"isError,omitempty"`           //nolint:tagliatelle // MCP 2025-03-26 schema.
}

type toolRegistry struct {
	readOnly      bool
	connections   *connectionManager
	providers     *providerFactory
	catalog       *googleReadCatalog
	writeCatalog  *googleWriteCatalog
	cursors       *cursorCodec
	artifacts     *artifactStore
	leases        *leaseManager
	leaseBaseURL  string
	nowFn         func() time.Time
	doctorTimeout time.Duration
	applyTimeout  time.Duration
	defs          []mcpToolDefinition
	handlers      map[string]func(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error)
}

func (r *toolRegistry) doctorProbeTimeout() time.Duration {
	if r != nil && r.doctorTimeout > 0 {
		return r.doctorTimeout
	}

	return doctorProbeTimeout
}

func newToolRegistry(
	readOnly bool,
	masterKey []byte,
	nowFn func() time.Time,
	conns *connectionManager,
	providers *providerFactory,
) (*toolRegistry, error) {
	cat, err := loadGoogleReadCatalog()
	if err != nil {
		return nil, err
	}

	writeCat, err := loadGoogleWriteCatalog()
	if err != nil {
		return nil, err
	}

	cursors, err := newCursorCodec(masterKey)
	if err != nil {
		return nil, err
	}

	if nowFn == nil {
		nowFn = time.Now
	}

	reg := &toolRegistry{
		readOnly:     readOnly,
		connections:  conns,
		providers:    providers,
		catalog:      cat,
		writeCatalog: writeCat,
		cursors:      cursors,
		nowFn:        nowFn,
	}

	googleEnabled := reg.providerConfigured(ProviderGoogle)
	m365Enabled := reg.providerConfigured(ProviderM365)

	connectProviderSchema := map[string]any{
		"type":        paramTypeString,
		"description": "Workspace provider to connect (accepted values depend on server configuration, for example \"google\" or \"m365\").",
	}
	configuredProviders := make([]string, 0, 2)

	if googleEnabled {
		configuredProviders = append(configuredProviders, string(ProviderGoogle))
	}

	if m365Enabled {
		configuredProviders = append(configuredProviders, string(ProviderM365))
	}

	if len(configuredProviders) > 0 {
		connectProviderSchema["enum"] = configuredProviders
	}

	reg.defs = []mcpToolDefinition{
		{
			Name:        "workit_connection_status",
			Description: connectionStatusToolDescription(googleEnabled, m365Enabled),
			InputSchema: objectSchema(map[string]any{
				"check": map[string]any{
					"type":        paramTypeBoolean,
					"description": "Optional boolean (default false). When true, runs one lightweight, metadata-only, zero-user-content health probe per configured and linked service to verify end-to-end setup in a single call.",
				},
				"account": map[string]any{
					"type":        paramTypeString,
					"description": "Optional connected account email to target when check is true and multiple accounts are linked for a provider (for example \"user@example.com\").",
				},
			}),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Core:        true,
		},
		{
			Name:        "workit_connect_provider",
			Description: connectProviderToolDescription(googleEnabled, m365Enabled),
			InputSchema: objectSchema(map[string]any{
				"provider": connectProviderSchema,
				"services": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": paramTypeString},
					"description": "Optional list of Google service names to authorize (for example [\"gmail\", \"drive\", \"calendar\"] or [\"drive_file\"]). Defaults to [\"drive_file\"] (write-capable drive.file scope) for Google when omitted, which conflicts with explicit readonly=true; for read-only Google access pass read-only services such as {\"provider\":\"google\",\"services\":[\"drive\"],\"readonly\":true}. Ignored for read-only Microsoft 365.",
				},
				"readonly": map[string]any{
					"type":        paramTypeBoolean,
					"description": "Controls Google OAuth scope mode. When omitted, standard Google services (such as \"drive\", \"gmail\", \"calendar\") use read-only scopes, while omitted services or \"drive_file\" request the write-capable drive.file scope. When explicitly true, enforces strictly read-only scopes and rejects \"drive_file\" (including omitted services); for example {\"provider\":\"google\",\"services\":[\"drive\"],\"readonly\":true}. Set false for Google read-write scopes (rejected for m365).",
				},
				"custody_mode": map[string]any{
					"type":        paramTypeString,
					schemaKeyEnum: []string{string(CustodyShared), string(CustodyClient), string(CustodyVault)},
					"description": "Optional credential custody mode override (\"shared\", \"client\", or \"vault\"). When the server default custody mode is \"client\" or \"vault\" without sealed-only enabled, ordinary shared connection starts fail closed unless \"shared\" is passed explicitly; sealed custody flows must use /custody/v1/grants/start or /vault.",
				},
			}, "provider"),
			Annotations: toolAnnotations(false, false, false, true),
			// Same scope as POST /connections/{provider}/start, which this tool mirrors.
			Requires: scopeWrite,
			Core:     true,
		},
		workitDescribeToolDefinition(true),
		{
			Name:        "workit_read",
			Description: workitReadDescription,
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"calls": map[string]any{
					"type":        "array",
					"minItems":    1,
					"maxItems":    maxWorkitReadCalls,
					"description": "Ordered list of 1 to 8 read-only Google Workspace API calls to execute in parallel.",
					"items": objectSchema(map[string]any{
						"id": map[string]any{
							"type":        paramTypeString,
							"description": "Caller-chosen unique identifier for this call within the batch (for example \"m1\"), echoed on the matching result.",
						},
						"op": map[string]any{
							"type":        paramTypeString,
							"description": "Canonical read-only Google Workspace operation ID (for example \"gmail.users.messages.list\" or \"drive.files.get\"). Use workit_describe to discover valid ops.",
						},
						"args": map[string]any{
							"type":        "object",
							"description": "Operation-specific path and query parameters as key-value pairs (for example {\"q\": \"newer_than:7d\", \"maxResults\": 10}). Optional when the operation has no required parameters.",
						},
						"fields": map[string]any{
							"type":        paramTypeString,
							"description": "Google API partial-response field selector (for example \"messages(id,threadId)\"). Optional for most ops, but required for some ops (check workit_describe.requires_fields). Pagination cursors are injected and returned automatically in next_cursor without requesting nextPageToken; follow-up calls using cursor must reuse the same args and fields projection.",
						},
						"cursor": map[string]any{
							"type":        paramTypeString,
							"description": "Optional opaque next_cursor returned by a previous page of the same call; do not supply both cursor and raw pageToken.",
						},
						"decode": map[string]any{
							"type":        paramTypeBoolean,
							"description": "When true (default), decodes Gmail message/thread MIME payloads into structured headers, body text/HTML, and attachments on gmail.users.messages.get and gmail.users.threads.get. Set false to return raw API data only.",
						},
					}, "id", "op"),
				},
			}, "calls"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Core:        true,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "workit_apply",
			Description: workitApplyDescription,
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"op": map[string]any{
					"type":        paramTypeString,
					"description": "Canonical compiled Google Workspace write operation ID (for example \"slides.presentations.batchUpdate\", \"docs.documents.create\", \"sheets.spreadsheets.values.update\", or \"tasks.tasks.insert\"). Discover available ops via workit_describe with kind=\"write\".",
				},
				"args": map[string]any{
					"type":        "object",
					"description": "Optional operation-specific path and query parameters as exact string key-value pairs (for example {\"presentationId\": \"deck123\"} or {\"spreadsheetId\": \"sheet123\", \"range\": \"Sheet1!A1:B2\", \"valueInputOption\": \"RAW\"}). Defaults to {} when omitted.",
				},
				"body": map[string]any{
					"type":        "object",
					"description": "Strict JSON request body matching the operation's closed D1 schema (for example {\"title\": \"Q4 Plan\"} or {\"requests\": [...]}). Unknown keys, nulls, and duplicate JSON keys are rejected.",
				},
				"dry_run": map[string]any{
					"type":        paramTypeBoolean,
					"description": "Required explicit boolean. Set true to validate locally and preview the write with zero Google API requests; set false only after user confirmation to execute one non-retried mutation.",
				},
			}, "op", "body", "dry_run"),
			Annotations: toolAnnotations(false, true, false, true),
			Requires:    scopeWrite,
			IsWrite:     true,
			Core:        true,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "drive_list",
			Description: "List files from the caller's connected Google Drive.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"query": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Google Drive search query syntax (for example \"mimeType = 'application/pdf' and trashed = false\"). Defaults to \"trashed = false\".",
				},
				"page_size": map[string]any{
					"type":        paramTypeInteger,
					"description": "Optional maximum number of files to return per page (1 to 100; defaults to 10).",
				},
				"page_token": map[string]any{
					"type":        paramTypeString,
					"description": "Optional next_page_token returned by a prior drive_list call to fetch the next page.",
				},
			}),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "drive_search",
			Description: "Search files in the caller's connected Google Drive.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"query": map[string]any{
					"type":        paramTypeString,
					"description": "Search text matched against file names (for example \"Q4 Roadmap\"), or raw Drive query syntax containing fullText, name, or trashed clauses (for example \"fullText contains 'budget'\").",
				},
				"page_size": map[string]any{
					"type":        paramTypeInteger,
					"description": "Optional maximum number of matching files to return (1 to 100; defaults to 10).",
				},
			}, "query"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "drive_get",
			Description: "Fetch Google Drive file metadata by file_id.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"file_id": map[string]any{
					"type":        paramTypeString,
					"description": "Google Drive file ID (for example \"1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms\").",
				},
			}, "file_id"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "drive_read",
			Description: "Read or export file content from Google Drive (bounded to 1 MiB).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"file_id": map[string]any{
					"type":        paramTypeString,
					"description": "Google Drive file ID to read or export (for example \"1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms\").",
				},
				"mime_type": map[string]any{
					"type":        paramTypeString,
					"description": "Optional export MIME type for Google Workspace files (for example \"text/plain\", \"text/csv\", or \"application/pdf\"). Defaults to \"text/csv\" for Spreadsheets and \"text/plain\" for other Workspace files; ignored for binary files.",
				},
			}, "file_id"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "gmail_search",
			Description: "Search Gmail messages in the caller's connected Google account, returning message IDs enriched with From, Subject, Date, and snippet (when returned by Gmail) metadata by default.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"query": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Gmail search query using standard Gmail operators (for example \"from:billing@example.com is:unread newer_than:7d\"). Lists recent messages when omitted.",
				},
				"max_results": map[string]any{
					"type":        paramTypeInteger,
					"minimum":     1,
					"maximum":     maxToolListLimit,
					"description": "Optional maximum number of messages to return (defaults to 10). Capped at 25 when include_metadata is true and 100 when include_metadata is false; use workit_read for larger paginated searches.",
				},
				"include_metadata": map[string]any{
					"type":        paramTypeBoolean,
					"description": "When true (default), fetches From, Subject, and Date headers (plus snippet when returned by Gmail) for each matched message and caps max_results at 25. Set false to return only id and thread_id with max_results up to 100.",
				},
			}),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "gmail_get",
			Description: "Get a Gmail message by message_id.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"message_id": map[string]any{
					"type":        paramTypeString,
					"description": "Gmail message ID returned by gmail_search or workit_read (for example \"18f4a2b3c4d5e6f7\").",
				},
				"format": map[string]any{
					"type":        paramTypeString,
					"enum":        []string{"minimal", "metadata", "full", "raw"},
					"description": "Optional Gmail message format: \"minimal\", \"metadata\", \"full\", or \"raw\". Defaults to \"metadata\"; use \"full\" or \"raw\" to include decoded body_text, body_html, and attachments.",
				},
			}, "message_id"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "calendar_list_events",
			Description: "List Google Calendar events.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"calendar_id": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Google Calendar ID (for example \"primary\" or a calendar email address). Defaults to \"primary\".",
				},
				"time_min": map[string]any{
					"type":        paramTypeString,
					"description": "Optional exclusive lower bound for event end time in RFC 3339 format with timezone offset (for example \"2026-12-09T00:00:00Z\"); events ending at or before time_min are excluded.",
				},
				"time_max": map[string]any{
					"type":        paramTypeString,
					"description": "Optional exclusive upper bound for event start time in RFC 3339 format with timezone offset (for example \"2026-12-16T00:00:00Z\").",
				},
				"max_results": map[string]any{
					"type":        paramTypeInteger,
					"description": "Optional maximum number of events to return (1 to 100; defaults to 10).",
				},
			}),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "m365_outlook_search",
			Description: "Search Outlook messages via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descM365Account,
				},
				"query": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Outlook search string (for example \"quarterly report\" or \"from:finance@contoso.com\"). Returns recent messages when omitted.",
				},
				"top": map[string]any{
					"type":        paramTypeInteger,
					"description": "Optional maximum number of messages to return (defaults to 10 when omitted or <= 0).",
				},
			}),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderM365,
		},
		{
			Name:        "m365_outlook_get",
			Description: "Get a single Outlook message by id via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descM365Account,
				},
				"message_id": map[string]any{
					"type":        paramTypeString,
					"description": "Microsoft Graph Outlook message ID returned by m365_outlook_search (for example \"AAMkAGI2...\").",
				},
			}, "message_id"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderM365,
		},
		{
			Name:        "m365_calendar_events",
			Description: "List Microsoft 365 calendar events via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descM365Account,
				},
				"from": map[string]any{
					"type":        paramTypeString,
					"description": "Optional range start timestamp in ISO 8601 / RFC 3339 format (for example \"2026-12-09T00:00:00Z\"). Must be provided together with \"to\" to query a calendar view.",
				},
				"to": map[string]any{
					"type":        paramTypeString,
					"description": "Optional range end timestamp in ISO 8601 / RFC 3339 format (for example \"2026-12-16T00:00:00Z\"). Must be provided together with \"from\" to query a calendar view.",
				},
				"top": map[string]any{
					"type":        paramTypeInteger,
					"description": "Optional maximum number of events to return (defaults to 10 when omitted or <= 0).",
				},
			}),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderM365,
		},
		{
			Name:        "m365_calendar_freebusy",
			Description: "Query Microsoft 365 free/busy availability via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descM365Account,
				},
				"users": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": paramTypeString},
					"description": "Non-empty list of Microsoft 365 user email addresses or UPNs to check (for example [\"ops@contoso.com\", \"team@contoso.com\"]).",
				},
				"from": map[string]any{
					"type":        paramTypeString,
					"description": "Start of the availability window in ISO 8601 / RFC 3339 format (for example \"2026-12-09T09:00:00Z\").",
				},
				"to": map[string]any{
					"type":        paramTypeString,
					"description": "End of the availability window in ISO 8601 / RFC 3339 format (for example \"2026-12-09T17:00:00Z\").",
				},
			}, "users", "from", "to"),
			Annotations: toolAnnotations(true, false, true, true),
			Requires:    scopeRead,
			Provider:    ProviderM365,
		},
		{
			Name:        "gmail_send",
			Description: "Send an email via Gmail (requires workit:write and non-read-only server).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"to": map[string]any{
					"type":        paramTypeString,
					"description": "Recipient email address or RFC 5322 comma-separated list (for example \"team@example.com\" or \"Operations Team <ops@example.com>\").",
				},
				"cc": map[string]any{
					"type":        paramTypeString,
					"description": "Optional CC recipient email address or RFC 5322 comma-separated list (for example \"finance@example.com\").",
				},
				"subject": map[string]any{
					"type":        paramTypeString,
					"description": "Email subject line (for example \"Q4 Roadmap Follow-up\"). Must not contain CR/LF or NUL characters.",
				},
				"body": map[string]any{
					"type":        paramTypeString,
					"description": "Plain-text email body content (non-empty).",
				},
				"thread_id": map[string]any{
					"type":        paramTypeString,
					"description": "Optional Gmail thread ID to attach this reply to an existing conversation (for example \"18f4a2b3c4d5e6f7\").",
				},
				"in_reply_to": map[string]any{
					"type":        paramTypeString,
					"description": "Optional RFC 5322 Message-ID of the message being replied to (for example \"<msg-123@example.com>\").",
				},
				"references": map[string]any{
					"type":        paramTypeString,
					"description": "Optional space-separated RFC 5322 Message-IDs for email threading (for example \"<root@example.com> <parent@example.com>\").",
				},
			}, "to", "subject", "body"),
			Annotations: toolAnnotations(false, true, false, true),
			Requires:    scopeWrite,
			IsWrite:     true,
			Provider:    ProviderGoogle,
		},
		{
			Name:        "calendar_create_event",
			Description: "Create a Google Calendar event (requires workit:write and non-read-only server).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{
					"type":        paramTypeString,
					"description": descGoogleAccount,
				},
				"calendar_id": map[string]any{
					"type":        paramTypeString,
					"description": "Optional target Google Calendar ID (for example \"primary\"). Defaults to \"primary\".",
				},
				"summary": map[string]any{
					"type":        paramTypeString,
					"description": "Event title or summary (for example \"Product Sync\").",
				},
				"description": map[string]any{
					"type":        paramTypeString,
					"description": "Optional detailed event description or agenda notes.",
				},
				"location": map[string]any{
					"type":        paramTypeString,
					"description": "Optional event location or meeting room (for example \"Conference Room B\" or a meeting URL).",
				},
				"start": map[string]any{
					"type":        paramTypeString,
					"description": "Event start timestamp in RFC 3339 format with timezone offset (for example \"2026-12-10T10:00:00Z\").",
				},
				"end": map[string]any{
					"type":        paramTypeString,
					"description": "Event end timestamp in RFC 3339 format with timezone offset (for example \"2026-12-10T11:00:00Z\").",
				},
				"attendees": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": paramTypeString},
					"description": "Optional list of attendee email addresses to invite (for example [\"team@example.com\"]).",
				},
			}, "summary", "start", "end"),
			Annotations: toolAnnotations(false, true, false, true),
			Requires:    scopeWrite,
			IsWrite:     true,
			Provider:    ProviderGoogle,
		},
	}

	reg.handlers = map[string]func(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error){
		"workit_connection_status": reg.toolConnectionStatus,
		"workit_connect_provider":  reg.toolConnectProvider,
		"workit_describe":          reg.toolWorkitDescribe,
		"workit_read":              reg.toolWorkitRead,
		"workit_apply":             reg.toolWorkitApply,
		"drive_list":               reg.toolDriveList,
		"drive_search":             reg.toolDriveSearch,
		"drive_get":                reg.toolDriveGet,
		"drive_read":               reg.toolDriveRead,
		"gmail_search":             reg.toolGmailSearch,
		"gmail_get":                reg.toolGmailGet,
		"calendar_list_events":     reg.toolCalendarListEvents,
		"m365_outlook_search":      reg.toolM365OutlookSearch,
		"m365_outlook_get":         reg.toolM365OutlookGet,
		"m365_calendar_events":     reg.toolM365CalendarEvents,
		"m365_calendar_freebusy":   reg.toolM365CalendarFreeBusy,
		"gmail_send":               reg.toolGmailSend,
		"calendar_create_event":    reg.toolCalendarCreateEvent,
	}

	return reg, nil
}

func connectionStatusToolDescription(googleEnabled, m365Enabled bool) string {
	switch {
	case googleEnabled && m365Enabled:
		return "List connected Google Workspace and Microsoft 365 accounts and provider availability for the authenticated user (redacted). Set check=true to run lightweight metadata-only health probes across linked services."
	case googleEnabled:
		return "List connected Google Workspace accounts and provider availability for the authenticated user (redacted). Set check=true to run lightweight metadata-only health probes across linked services."
	case m365Enabled:
		return "List connected Microsoft 365 accounts and provider availability for the authenticated user (redacted). Set check=true to run lightweight metadata-only health probes across linked services."
	default:
		return "List connected workspace accounts and provider availability for the authenticated user (redacted). Set check=true to run lightweight metadata-only health probes across linked services."
	}
}

func connectProviderToolDescription(googleEnabled, m365Enabled bool) string {
	switch {
	case googleEnabled && m365Enabled:
		return "Start a per-user OAuth connection flow for Google Workspace or Microsoft 365. Requires workit:write."
	case googleEnabled:
		return "Start a per-user OAuth connection flow for Google Workspace. Requires workit:write."
	case m365Enabled:
		return "Start a per-user OAuth connection flow for Microsoft 365. Requires workit:write."
	default:
		return "Start a per-user OAuth connection flow for a configured workspace provider. Requires workit:write."
	}
}

func workitDescribeToolDefinition(includeWrites bool) mcpToolDefinition {
	props := map[string]any{
		"account": map[string]any{
			"type":        paramTypeString,
			"description": descGoogleAccount,
		},
		"query": map[string]any{
			"type":        paramTypeString,
			"description": "Optional keyword search across compiled operation IDs, descriptions, and aliases (for example \"messages\" or \"spreadsheet\"). Ignored when op is set.",
		},
		"op": map[string]any{
			"type":        paramTypeString,
			"description": "Optional exact canonical Google Workspace operation ID to inspect in full (for example \"gmail.users.messages.list\" or \"drive.files.get\").",
		},
		"service": map[string]any{
			"type":        paramTypeString,
			"description": "Optional Google Workspace service filter (accepted values: \"gmail\", \"drive\", \"calendar\", \"docs\", \"sheets\", \"slides\", \"tasks\", \"people\").",
		},
		"limit": map[string]any{
			"type":        paramTypeInteger,
			"minimum":     1,
			"maximum":     maxDescribeLimit,
			"description": "Optional maximum number of matching operations to return when searching (1 to 10; defaults to 5).",
		},
	}

	desc := "Search or inspect compiled read-only Google Workspace API operations with parameter schemas and live per-caller grant status."
	if includeWrites {
		desc = "Search or inspect compiled Google Workspace API operations (51 read-only ops for workit_read and 10 write ops for workit_apply) with parameter schemas and live per-caller grant status."
		props["kind"] = map[string]any{
			"type":        paramTypeString,
			"enum":        []string{"read", "write"},
			"description": "Optional catalog kind filter (\"read\" or \"write\"). Defaults to \"read\" when searching; when op is set without kind, searches both read and write catalogs.",
		}
	}

	return mcpToolDefinition{
		Name:        "workit_describe",
		Description: desc,
		InputSchema: objectSchema(props),
		Annotations: toolAnnotations(true, false, true, false),
		Requires:    scopeRead,
		Core:        true,
		Provider:    ProviderGoogle,
	}
}

func (r *toolRegistry) providerConfigured(provider Provider) bool {
	return r.connections != nil && r.connections.providerConfigured(provider)
}

func (r *toolRegistry) canAccessWriteCatalog(claims TokenClaims) bool {
	return r.writeCatalog != nil &&
		!r.readOnly &&
		r.providerConfigured(ProviderGoogle) &&
		claims.HasScope(scopeWrite)
}

func (r *toolRegistry) list(profile string) []mcpToolDefinition {
	includeWrites := r.writeCatalog != nil && !r.readOnly && r.providerConfigured(ProviderGoogle)
	includeLeaseWrites := r.leases != nil && r.leases.writesEnabled() && !r.readOnly
	out := make([]mcpToolDefinition, 0, len(r.defs))

	for _, def := range r.defs {
		if profile == mcpProfileCore && !def.Core {
			continue
		}

		if def.Provider != "" && !r.providerConfigured(def.Provider) {
			continue
		}

		if def.IsWrite && r.readOnly {
			continue
		}

		switch def.Name {
		case toolNameWorkitDescribe:
			def = workitDescribeToolDefinition(includeWrites)
		case toolNameWorkitLeaseRequest:
			def = workitLeaseRequestToolDefinition(includeLeaseWrites)
		}

		out = append(out, def)
	}

	return out
}

func (r *toolRegistry) listForClaims(profile string, claims TokenClaims) []mcpToolDefinition {
	canWrite := claims.HasScope(scopeWrite)
	includeWrites := r.canAccessWriteCatalog(claims)
	includeLeaseWrites := r.leases != nil && r.leases.writesEnabled() && !r.readOnly && canWrite
	out := make([]mcpToolDefinition, 0, len(r.defs))

	for _, def := range r.defs {
		if profile == mcpProfileCore && !def.Core {
			continue
		}

		if def.Provider != "" && !r.providerConfigured(def.Provider) {
			continue
		}

		if def.IsWrite && (r.readOnly || !canWrite) {
			continue
		}

		switch def.Name {
		case toolNameWorkitDescribe:
			def = workitDescribeToolDefinition(includeWrites)
		case toolNameWorkitLeaseRequest:
			def = workitLeaseRequestToolDefinition(includeLeaseWrites)
		}

		out = append(out, def)
	}

	return out
}

func workitLeaseRequestToolDefinition(includeWrites bool) mcpToolDefinition {
	props := map[string]any{
		"provider": map[string]any{
			"type":        paramTypeString,
			"enum":        []string{string(ProviderGoogle), string(ProviderM365)},
			"description": "Workspace provider for the delegated read-only lease (\"google\" or \"m365\"). Explicit single-write leases allow \"google\" only.",
		},
		"account": map[string]any{
			"type":        paramTypeString,
			"description": "Single connected workspace account email to scope the lease to.",
		},
		"allowed_ops": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": paramTypeString},
			"description": "Allowlisted read-only compiled catalog op IDs or dedicated read tools permitted by this lease (or the single matching compiled Google write op ID when write_request is set).",
		},
		"resource_constraints": map[string]any{
			"type":                 "object",
			"additionalProperties": map[string]any{"type": paramTypeString},
			"description":          "Optional closed-schema resource constraints (label, folder, query, calendar_id, target, max_limit for read-only leases; omitted or provider/account only for single-write leases).",
		},
		"duration_s": map[string]any{
			"type":        paramTypeInteger,
			"description": "Requested lease duration in seconds (1..3600, default 3600).",
		},
		"max_calls": map[string]any{
			"type":        paramTypeInteger,
			"description": "Maximum upstream provider read calls allowed on this lease (1..100, default 100; must be omitted or 1 for single-write leases).",
		},
	}

	desc := "Request a short-lived (<=1h) read-only delegated lease pairing reference for human approval at /unlock. Metadata-only: returns a pairing reference, never tokens or workspace data."
	if includeWrites {
		desc = "Request a short-lived (<=1h) delegated lease pairing reference for human approval at /unlock. Defaults to read-only leases; explicit single-write Google approvals require workit:write, provider=\"google\", max_calls=1, and a compiled write_request bound to exact target and body hashes. Metadata-only: returns a pairing reference, never tokens or workspace data."
		props["write_request"] = objectSchema(map[string]any{
			"op": map[string]any{
				"type":        paramTypeString,
				"description": "Exact canonical compiled Google Workspace write operation ID (must match allowed_ops[0]).",
			},
			"args": map[string]any{
				"type":        "object",
				"description": "Optional operation-specific path and query parameters as exact string key-value pairs.",
			},
			"body": map[string]any{
				"type":        "object",
				"description": "Strict JSON request body matching the operation's closed write schema.",
			},
		}, "op", "body")
	}

	return mcpToolDefinition{
		Name:        toolNameWorkitLeaseRequest,
		Description: desc,
		InputSchema: objectSchema(props, "provider", "account", "allowed_ops"),
		Annotations: toolAnnotations(true, false, false, false),
		Requires:    scopeRead,
		Core:        true,
	}
}

func (r *toolRegistry) registerLeaseTools(leases *leaseManager, baseURL string) {
	if r == nil || leases == nil {
		return
	}

	r.leases = leases
	r.leaseBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	leases.setToolRegistry(r)

	r.defs = append(r.defs, workitLeaseRequestToolDefinition(leases.writesEnabled() && !r.readOnly))

	r.handlers[toolNameWorkitLeaseRequest] = r.toolLeaseRequest
}

func (r *toolRegistry) toolLeaseRequest(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.leases == nil {
		return nil, errDelegatedLeasesDisabled
	}

	args, err := decodeStrictLeaseProposalCreateRequest(rawArgs)
	if err != nil {
		return nil, &safeToolError{
			payload: map[string]any{
				leaseFieldError:   errCodeLeaseProposalInvalid,
				leaseFieldMessage: err.Error(),
			},
		}
	}

	prop, pairingRef, propErr := r.leases.CreateProposal(ctx, claims, leaseProposalInput{
		Provider:            args.Provider,
		Account:             args.Account,
		AllowedOps:          args.AllowedOps,
		ResourceConstraints: args.ResourceConstraints,
		DurationSec:         args.DurationS,
		MaxCalls:            args.MaxCalls,
		WriteRequest:        args.WriteRequest,
	})
	if propErr != nil {
		code := errCodeLeaseProposalInvalid

		switch {
		case errors.Is(propErr, errLeaseProposalConflict):
			code = errCodeLeaseConflict
		case errors.Is(propErr, errLeaseBrokerRequired):
			code = errCodeLeaseBrokerRequired
		case errors.Is(propErr, errLeaseFamilyInactive):
			code = errCodeLeaseFamilyInactive
		case errors.Is(propErr, errInsufficientScope):
			code = errCodeInsufficientScope
		case errors.Is(propErr, errLeaseWriteDisabled):
			code = errCodeLeaseWritesDisabled
		case errors.Is(propErr, errLeaseReadOnly):
			code = errCodeLeaseReadOnly
		}

		return nil, &safeToolError{
			payload: map[string]any{
				leaseFieldError:   code,
				leaseFieldMessage: propErr.Error(),
			},
		}
	}

	unlockURL := vaultUnlockReturnPath
	if r.leaseBaseURL != "" {
		unlockURL = r.leaseBaseURL + vaultUnlockReturnPath
	}

	return leaseProposalCreateHTTPResponse{
		PairingRef:          pairingRef,
		ProposalDigest:      encodeCanonicalBase64URL(prop.proposalDigest[:]),
		UnlockURL:           unlockURL,
		ExpiresAt:           prop.expiresAt,
		ClientID:            prop.clientID,
		Provider:            prop.provider,
		Account:             prop.account,
		AllowedOps:          cloneStringSlice(prop.allowedOps),
		ResourceConstraints: cloneStringMap(prop.resourceConstraints),
		RequestedDurationS:  int64(prop.requestedDuration / time.Second),
		MaxCalls:            prop.maxCalls,
		DisclosureSummary:   prop.disclosureSummary,
		WritePreview:        prop.writePreviewHTTP(),
	}, nil
}

func (r *toolRegistry) listForLeaseBoundFamily(
	profile string,
	claims TokenClaims,
	allowedTools map[string]struct{},
	allowLeaseRequest bool,
) []mcpToolDefinition {
	all := r.listForClaims(profile, claims)
	out := make([]mcpToolDefinition, 0, len(allowedTools)+1)

	for _, def := range all {
		if def.Name == toolNameWorkitLeaseRequest {
			if allowLeaseRequest {
				out = append(out, def)
			}

			continue
		}

		if def.Name == toolNameWorkitApply {
			if _, ok := allowedTools[toolNameWorkitApply]; ok &&
				!r.readOnly &&
				claims.HasScope(scopeWrite) &&
				r.leases != nil &&
				r.leases.writesEnabled() {
				out = append(out, def)
			}

			continue
		}

		if def.IsWrite {
			continue
		}

		if isForbiddenLeaseTool(def.Name) && def.Name != toolNameWorkitRead {
			continue
		}

		if _, ok := allowedTools[def.Name]; ok {
			out = append(out, def)
		}
	}

	return out
}

func (r *toolRegistry) call(
	ctx context.Context,
	claims TokenClaims,
	profile string,
	name string,
	rawArgs json.RawMessage,
) (mcpToolResult, int, error) {
	var def *mcpToolDefinition

	for i := range r.defs {
		if r.defs[i].Name == name {
			def = &r.defs[i]
			break
		}
	}

	if def == nil || (profile == mcpProfileCore && !def.Core) {
		return mcpToolResult{}, -32601, fmt.Errorf("%w: %s", errUnknownTool, name)
	}

	// IsWrite marks tools that mutate workspace data and is what --read-only
	// blocks; Requires is the bearer scope, which can be workit:write for a
	// tool that is not a workspace write (linking an account).
	if def.IsWrite && r.readOnly {
		return mcpToolResult{}, -32003, errServerReadOnly
	}

	if exec, hasGrant := resolvedGrantFromContext(ctx); hasGrant {
		if def.IsWrite {
			return mcpToolResult{}, -32003, errCustodyUnsupportedWriteOp
		}

		if !exec.allowsToolName(name) {
			return mcpToolResult{}, -32003, fmt.Errorf("%w: %s", errCustodyOperationDenied, name)
		}
	}

	if def.IsWrite || def.Requires == scopeWrite {
		if !claims.HasScope(scopeWrite) {
			return mcpToolResult{}, -32003, fmt.Errorf("%w: %s requires %s", errInsufficientScope, name, scopeWrite)
		}
	} else if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		return mcpToolResult{}, -32003, fmt.Errorf("%w: %s requires %s", errInsufficientScope, name, scopeRead)
	}

	if def.Provider != "" && !r.providerConfigured(def.Provider) {
		if def.Name == toolNameWorkitApply {
			return marshalSafeToolError(applyProviderNotConfiguredError())
		}

		return mcpToolResult{
			Content: []mcpToolContent{{Type: "text", Text: providerNotConfiguredErr(def.Provider).Error()}},
			IsError: true,
		}, 0, nil
	}

	handler, ok := r.handlers[name]
	if !ok {
		return mcpToolResult{}, -32601, fmt.Errorf("%w: %s", errUnknownTool, name)
	}

	out, err := handler(withMCPProfile(ctx, profile), claims, rawArgs)
	if err != nil {
		if errors.Is(err, errLeaseFamilyInactive) {
			return mcpToolResult{}, -32001, err
		}

		var safeErr *safeToolError
		if errors.As(err, &safeErr) {
			return marshalSafeToolError(safeErr)
		}

		return mcpToolResult{ //nolint:nilerr // Tool failures are returned as MCP IsError results.
			Content: []mcpToolContent{{Type: "text", Text: err.Error()}},
			IsError: true,
		}, 0, nil
	}

	encoded, err := json.Marshal(out)
	if err != nil {
		return mcpToolResult{}, -32603, fmt.Errorf("marshal tool result: %w", err)
	}

	return mcpToolResult{
		Content:           []mcpToolContent{{Type: "text", Text: string(encoded)}},
		StructuredContent: out,
	}, 0, nil
}

func marshalSafeToolError(safeErr *safeToolError) (mcpToolResult, int, error) {
	encodedErr, marshalErr := json.Marshal(safeErr.payload)
	if marshalErr != nil {
		return mcpToolResult{}, -32603, fmt.Errorf("marshal safe tool error: %w", marshalErr)
	}

	return mcpToolResult{
		Content:           []mcpToolContent{{Type: "text", Text: string(encodedErr)}},
		StructuredContent: safeErr.payload,
		IsError:           true,
	}, 0, nil
}

func decodeToolArgs[T any](raw json.RawMessage) (T, error) {
	var dst T
	if len(strings.TrimSpace(string(raw))) == 0 {
		return dst, nil
	}

	if err := json.Unmarshal(raw, &dst); err != nil {
		return dst, fmt.Errorf("%w: %w", errInvalidToolArgs, err)
	}

	return dst, nil
}

func clampLimit(val int64) int64 {
	if val <= 0 {
		return defaultToolListLimit
	}

	if val > maxToolListLimit {
		return maxToolListLimit
	}

	return val
}

func (r *toolRegistry) toolConnectionStatus(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Check   bool   `json:"check"`
		Account string `json:"account"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	list, err := r.connections.listConnections(ctx, claims.TenantKey())
	if err != nil {
		return nil, err
	}

	out := map[string]any{
		"tenant":      claims.TenantKey(),
		"connections": list,
		"providers":   r.connections.providerAvailability(),
	}

	sealedHeads, sealedErr := r.connections.listGrantHeads(ctx, claims.TenantKey())
	if sealedErr != nil {
		return nil, sealedErr
	}

	if sealedGrants := redactSealedGrantHeads(sealedHeads); len(sealedGrants) > 0 {
		out["sealed_grants"] = sealedGrants
	}

	if !args.Check {
		return out, nil
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("connection status check: %w", ctxErr)
	}

	var (
		googleResult any = providerStatusUnavailable
		m365Result   any = providerStatusUnavailable
		googleErr    error
		m365Err      error
		wg           sync.WaitGroup
	)

	if r.providerConfigured(ProviderGoogle) {
		targetAccount, status, resolveErr := r.resolveDoctorAccount(
			ctx,
			claims.TenantKey(),
			list,
			sealedHeads,
			ProviderGoogle,
			args.Account,
		)
		if resolveErr != nil {
			return nil, resolveErr
		}

		if status != "" {
			googleResult = status
		} else {
			wg.Add(1)

			go func() {
				defer wg.Done()

				googleResult, googleErr = r.probeGoogleDoctor(ctx, claims.TenantKey(), targetAccount)
			}()
		}
	}

	if r.providerConfigured(ProviderM365) {
		targetAccount, status, resolveErr := r.resolveDoctorAccount(
			ctx,
			claims.TenantKey(),
			list,
			sealedHeads,
			ProviderM365,
			args.Account,
		)
		if resolveErr != nil {
			return nil, resolveErr
		}

		if status != "" {
			m365Result = status
		} else {
			wg.Add(1)

			go func() {
				defer wg.Done()

				m365Result, m365Err = r.probeM365Doctor(ctx, claims.TenantKey(), targetAccount)
			}()
		}
	}

	wg.Wait()

	if googleErr != nil {
		return nil, googleErr
	}

	if m365Err != nil {
		return nil, m365Err
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("connection status check: %w", ctxErr)
	}

	writes := doctorWritesAllowedUntested

	switch {
	case r.readOnly:
		writes = doctorWritesDisabledReadOnly
	case !claims.HasScope(scopeWrite):
		writes = doctorWritesMissingScope
	}

	out["google"] = googleResult
	out["m365"] = m365Result
	out["writes"] = writes
	out["next"] = doctorNextStep(googleResult, m365Result, claims.HasScope(scopeWrite), r.readOnly, mcpProfileFromContext(ctx))

	return out, nil
}

func (r *toolRegistry) resolveDoctorAccount(
	ctx context.Context,
	tenant TenantKey,
	connections []redactedConnection,
	sealedHeads []GrantHead,
	provider Provider,
	requested string,
) (string, string, error) {
	reqTrimmed := strings.TrimSpace(requested)

	var (
		providerShared      []redactedConnection
		providerSealedCount int
		otherSealedProvs    = make(map[Provider]struct{})
		otherProviderMatch  bool
	)

	for _, conn := range connections {
		if conn.Provider == provider {
			providerShared = append(providerShared, conn)
			continue
		}

		if reqTrimmed != "" && strings.EqualFold(strings.TrimSpace(conn.Account), reqTrimmed) {
			otherProviderMatch = true
		}
	}

	for _, head := range sealedHeads {
		if head.Provider == provider {
			providerSealedCount++
			continue
		}

		otherSealedProvs[head.Provider] = struct{}{}
	}

	if reqTrimmed != "" && providerSealedCount > 0 {
		matchedSealed, err := r.connections.hasSealedGrantForAccount(ctx, tenant, provider, reqTrimmed)
		if err != nil {
			return "", "", err
		}

		if matchedSealed {
			return "", doctorStatusLocked, nil
		}
	}

	if reqTrimmed != "" {
		for _, conn := range providerShared {
			if strings.EqualFold(strings.TrimSpace(conn.Account), reqTrimmed) {
				return conn.Account, "", nil
			}
		}

		if !otherProviderMatch {
			for otherProv := range otherSealedProvs {
				matchedOther, err := r.connections.hasSealedGrantForAccount(ctx, tenant, otherProv, reqTrimmed)
				if err != nil {
					return "", "", err
				}

				if matchedOther {
					otherProviderMatch = true
					break
				}
			}
		}

		if !otherProviderMatch {
			if len(providerShared) == 0 && providerSealedCount > 0 {
				return "", doctorStatusLocked, nil
			}

			return "", doctorStatusNotConnected, nil
		}
	}

	if providerSealedCount > 0 {
		if len(providerShared) > 0 {
			return "", doctorStatusAmbiguousAccount, nil
		}

		return "", doctorStatusLocked, nil
	}

	if len(providerShared) == 0 {
		return "", doctorStatusNotConnected, nil
	}

	if len(providerShared) > 1 {
		return "", doctorStatusAmbiguousAccount, nil
	}

	return providerShared[0].Account, "", nil
}

func (r *toolRegistry) probeGoogleDoctor(ctx context.Context, tenant TenantKey, account string) (any, error) {
	providerCtx, cancel := context.WithTimeout(ctx, r.doctorProbeTimeout())
	defer cancel()

	cred, err := r.providers.snapshotGoogleDoctorCredential(providerCtx, tenant, account)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("connection status check: %w", ctx.Err())
		}

		switch {
		case errors.Is(err, errSealedGrantUnlockRequired):
			return doctorStatusLocked, nil
		case errors.Is(err, errNoConnectedAccount), errors.Is(err, ErrCredentialNotFound), errors.Is(err, errSharedCustodyDisabled):
			return doctorStatusNotConnected, nil
		case errors.Is(err, errMultipleConnectedAccounts):
			return doctorStatusAmbiguousAccount, nil
		default:
			return map[string]string{
				"gmail":    doctorStatusUnavailable,
				"drive":    doctorStatusUnavailable,
				"calendar": doctorStatusUnavailable,
			}, nil
		}
	}

	effectiveScopes := cred.ConfirmedScopes
	if len(effectiveScopes) == 0 {
		effectiveScopes = cred.Scopes
	}

	canGmail := hasAnyGoogleScope(effectiveScopes, googleDoctorGmailScopes)
	canDrive := hasAnyGoogleScope(effectiveScopes, googleDoctorDriveScopes)
	canCalendar := hasAnyGoogleScope(effectiveScopes, googleDoctorCalendarScopes)

	res := map[string]string{
		"gmail":    doctorStatusMissingScope,
		"drive":    doctorStatusMissingScope,
		"calendar": doctorStatusMissingScope,
	}

	if !canGmail && !canDrive && !canCalendar {
		return res, nil
	}

	hc, err := r.providers.googleDoctorHTTPClient(providerCtx, cred)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("connection status check: %w", ctx.Err())
		}

		status := classifyDoctorError(err)
		if canGmail {
			res["gmail"] = status
		}

		if canDrive {
			res["drive"] = status
		}

		if canCalendar {
			res["calendar"] = status
		}

		return res, nil
	}

	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if r.providers.googleAPIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(r.providers.googleAPIEndpoint))
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	runProbe := func(service string, fn func(probeCtx context.Context) error) {
		wg.Add(1)

		go func() {
			defer wg.Done()

			status := classifyDoctorError(fn(providerCtx))

			mu.Lock()
			res[service] = status

			mu.Unlock()
		}()
	}

	if canGmail {
		runProbe("gmail", func(probeCtx context.Context) error {
			svc, svcErr := gmail.NewService(probeCtx, opts...)
			if svcErr != nil {
				return fmt.Errorf("create gmail probe service: %w", svcErr)
			}

			if _, callErr := svc.Users.GetProfile("me").Fields("emailAddress").Context(probeCtx).Do(); callErr != nil {
				return fmt.Errorf("probe gmail profile: %w", callErr)
			}

			return nil
		})
	}

	if canDrive {
		runProbe("drive", func(probeCtx context.Context) error {
			svc, svcErr := drive.NewService(probeCtx, opts...)
			if svcErr != nil {
				return fmt.Errorf("create drive probe service: %w", svcErr)
			}

			if _, callErr := svc.Files.List().PageSize(1).Fields("files(id)").Context(probeCtx).Do(); callErr != nil {
				return fmt.Errorf("probe drive files: %w", callErr)
			}

			return nil
		})
	}

	if canCalendar {
		runProbe("calendar", func(probeCtx context.Context) error {
			svc, svcErr := calendar.NewService(probeCtx, opts...)
			if svcErr != nil {
				return fmt.Errorf("create calendar probe service: %w", svcErr)
			}

			if _, callErr := svc.CalendarList.List().MaxResults(1).Fields("items(id)").Context(probeCtx).Do(); callErr != nil {
				return fmt.Errorf("probe calendar list: %w", callErr)
			}

			return nil
		})
	}

	wg.Wait()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("connection status check: %w", ctxErr)
	}

	return res, nil
}

func (r *toolRegistry) probeM365Doctor(ctx context.Context, tenant TenantKey, account string) (any, error) {
	providerCtx, cancel := context.WithTimeout(ctx, r.doctorProbeTimeout())
	defer cancel()

	session, err := r.providers.m365DoctorClient(providerCtx, tenant, account)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("connection status check: %w", ctx.Err())
		}

		switch {
		case errors.Is(err, errSealedGrantUnlockRequired):
			return doctorStatusLocked, nil
		case errors.Is(err, errNoConnectedAccount), errors.Is(err, ErrCredentialNotFound), errors.Is(err, errSharedCustodyDisabled):
			return doctorStatusNotConnected, nil
		case errors.Is(err, errMultipleConnectedAccounts):
			return doctorStatusAmbiguousAccount, nil
		default:
			if !session.hasScopes {
				return map[string]string{
					"outlook":  doctorStatusUnavailable,
					"calendar": doctorStatusUnavailable,
				}, nil
			}

			status := classifyDoctorError(err)
			res := map[string]string{
				"outlook":  doctorStatusMissingScope,
				"calendar": doctorStatusMissingScope,
			}

			if session.canOutlook {
				res["outlook"] = status
			}

			if session.canCalendar {
				res["calendar"] = status
			}

			return res, nil
		}
	}

	res := map[string]string{
		"outlook":  doctorStatusMissingScope,
		"calendar": doctorStatusMissingScope,
	}

	if !session.canOutlook && !session.canCalendar {
		return res, nil
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	runProbe := func(service string, fn func(probeCtx context.Context) error) {
		wg.Add(1)

		go func() {
			defer wg.Done()

			status := classifyDoctorError(fn(providerCtx))

			mu.Lock()
			res[service] = status

			mu.Unlock()
		}()
	}

	if session.canOutlook {
		runProbe("outlook", session.client.ProbeMail)
	}

	if session.canCalendar {
		runProbe("calendar", session.client.ProbeCalendar)
	}

	wg.Wait()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("connection status check: %w", ctxErr)
	}

	return res, nil
}

func hasAnyM365Scope(granted []string, required ...string) bool {
	if len(required) == 0 {
		return true
	}

	for _, raw := range granted {
		norm := strings.TrimSpace(raw)
		norm = strings.TrimPrefix(norm, "https://graph.microsoft.com/")

		for _, req := range required {
			if strings.EqualFold(norm, req) {
				return true
			}
		}
	}

	return false
}

func classifyGoogleForbiddenError(apiErr *gapi.Error) string {
	reasons := make([]string, 0, len(apiErr.Errors)+len(apiErr.Details))

	for _, item := range apiErr.Errors {
		if r := strings.TrimSpace(item.Reason); r != "" {
			reasons = append(reasons, r)
		}
	}

	for _, detail := range apiErr.Details {
		if obj, ok := detail.(map[string]any); ok {
			if r, ok := obj["reason"].(string); ok && strings.TrimSpace(r) != "" {
				reasons = append(reasons, strings.TrimSpace(r))
			}
		}
	}

	for _, reason := range reasons {
		switch strings.ToLower(reason) {
		case "ratelimitexceeded", "userratelimitexceeded", "quotaexceeded", "dailylimitexceeded", "rate_limit_exceeded":
			return doctorStatusRateLimited
		}
	}

	for _, reason := range reasons {
		switch strings.ToLower(reason) {
		case "accessnotconfigured", "service_disabled", "apinotenabled":
			return doctorStatusUnavailable
		}
	}

	if googleapi.IsAPINotEnabledError(apiErr) {
		return doctorStatusUnavailable
	}

	for _, reason := range reasons {
		switch strings.ToLower(reason) {
		case "autherror", "invalid_grant", "unauthorized", "unauthenticated":
			return doctorStatusAuthError
		}
	}

	if len(reasons) == 0 {
		return doctorStatusMissingScope
	}

	for _, reason := range reasons {
		switch strings.ToLower(reason) {
		case "insufficientpermissions", "insufficientscopes", "forbidden", "permission_denied", "access_token_scope_insufficient":
			return doctorStatusMissingScope
		}
	}

	return doctorStatusUnavailable
}

func classifyDoctorError(err error) string {
	if err == nil {
		return doctorStatusOK
	}

	var apiErr *gapi.Error
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case http.StatusUnauthorized:
			return doctorStatusAuthError
		case http.StatusForbidden:
			return classifyGoogleForbiddenError(apiErr)
		case http.StatusTooManyRequests:
			return doctorStatusRateLimited
		default:
			return doctorStatusUnavailable
		}
	}

	var graphErr *msgraph.GraphError
	if errors.As(err, &graphErr) {
		switch graphErr.Status {
		case http.StatusUnauthorized:
			return doctorStatusAuthError
		case http.StatusForbidden:
			return doctorStatusMissingScope
		case http.StatusTooManyRequests:
			return doctorStatusRateLimited
		default:
			return doctorStatusUnavailable
		}
	}

	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		if retrieveErr.Response != nil {
			switch retrieveErr.Response.StatusCode {
			case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
				return doctorStatusAuthError
			case http.StatusTooManyRequests:
				return doctorStatusRateLimited
			default:
				return doctorStatusUnavailable
			}
		}

		return doctorStatusAuthError
	}

	if errors.Is(err, errConnExchangeFailed) {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "HTTP 429"):
			return doctorStatusRateLimited
		case strings.Contains(msg, "HTTP 400"), strings.Contains(msg, "HTTP 401"), strings.Contains(msg, "HTTP 403"):
			return doctorStatusAuthError
		default:
			return doctorStatusUnavailable
		}
	}

	return doctorStatusUnavailable
}

func doctorNextStep(googleResult, m365Result any, canWriteScope, readOnly bool, profile string) string {
	isCore := profile == mcpProfileCore

	if gMap, ok := googleResult.(map[string]string); ok {
		switch {
		case gMap["calendar"] == doctorStatusOK:
			return "Try: what's on my calendar tomorrow?"
		case gMap["gmail"] == doctorStatusOK:
			return "Try: what's new in my inbox?"
		case gMap["drive"] == doctorStatusOK:
			return "Try: list my recent Drive files."
		case gMap["gmail"] == doctorStatusAuthError || gMap["drive"] == doctorStatusAuthError || gMap["calendar"] == doctorStatusAuthError:
			if !canWriteScope {
				return "Re-authorize with workit:write scope (or reconnect Google Workspace via the Workit web UI or wk CLI) to refresh expired or revoked credentials."
			}

			return "Reconnect Google Workspace via workit_connect_provider to refresh expired or revoked credentials."
		case gMap["gmail"] == doctorStatusMissingScope || gMap["drive"] == doctorStatusMissingScope || gMap["calendar"] == doctorStatusMissingScope:
			if !canWriteScope {
				return "Re-authorize with workit:write scope (or reconnect Google Workspace via the Workit web UI or wk CLI) to grant the services you want to access."
			}

			return "Reconnect Google Workspace via workit_connect_provider with the services you want to access."
		}
	}

	if gStatus, ok := googleResult.(string); ok {
		switch gStatus {
		case doctorStatusNotConnected:
			if !canWriteScope {
				return "Re-authorize with workit:write scope (or link a Google Workspace account via the Workit web UI or wk CLI) before linking a provider."
			}

			if readOnly {
				return "Call workit_connect_provider with readonly=true and read-only services to link a Google Workspace account."
			}

			return "Call workit_connect_provider to link a Google Workspace account."
		case doctorStatusLocked:
			return "Unlock the sealed Google Workspace connection before calling workspace tools."
		case doctorStatusAmbiguousAccount:
			return "Specify account in workit_connection_status to test a specific linked account."
		}
	}

	if mMap, ok := m365Result.(map[string]string); ok {
		switch {
		case mMap["calendar"] == doctorStatusOK:
			if isCore {
				return "Microsoft 365 is healthy, but Microsoft 365 tools require the default full MCP profile (remove ?profile=core to use them)."
			}

			return "Try: what's on my Microsoft 365 calendar tomorrow?"
		case mMap["outlook"] == doctorStatusOK:
			if isCore {
				return "Microsoft 365 is healthy, but Microsoft 365 tools require the default full MCP profile (remove ?profile=core to use them)."
			}

			return "Try: what's new in my Outlook inbox?"
		case mMap["outlook"] == doctorStatusAuthError || mMap["calendar"] == doctorStatusAuthError:
			if !canWriteScope {
				return "Re-authorize with workit:write scope (or reconnect Microsoft 365 via the Workit web UI or wk CLI) to refresh expired or revoked credentials."
			}

			return "Reconnect Microsoft 365 via workit_connect_provider to refresh expired or revoked credentials."
		case mMap["outlook"] == doctorStatusMissingScope || mMap["calendar"] == doctorStatusMissingScope:
			if !canWriteScope {
				return "Re-authorize with workit:write scope (or reconnect Microsoft 365 via the Workit web UI or wk CLI) to grant Mail.Read and Calendars.Read."
			}

			return "Reconnect Microsoft 365 via workit_connect_provider to grant Mail.Read and Calendars.Read."
		}
	}

	if mStatus, ok := m365Result.(string); ok {
		switch mStatus {
		case doctorStatusNotConnected:
			if !canWriteScope {
				if isCore {
					return "Re-authorize with workit:write scope (or link a Microsoft 365 account via the Workit web UI or wk CLI); Microsoft 365 tools also require the default full MCP profile (remove ?profile=core)."
				}

				return "Re-authorize with workit:write scope (or link a Microsoft 365 account via the Workit web UI or wk CLI) before linking a provider."
			}

			if isCore {
				return "Call workit_connect_provider to link a Microsoft 365 account (note: Microsoft 365 tools require the default full MCP profile, without ?profile=core)."
			}

			return "Call workit_connect_provider to link a Microsoft 365 account."
		case doctorStatusLocked:
			return "Unlock the sealed Microsoft 365 connection before calling workspace tools."
		case doctorStatusAmbiguousAccount:
			return "Specify account in workit_connection_status to test a specific linked account."
		}
	}

	if googleResult == providerStatusUnavailable && m365Result == providerStatusUnavailable {
		return "No workspace providers are configured on this server; contact the server operator."
	}

	return "Retry workit_connection_status with check=true shortly; upstream services were temporarily unavailable."
}

func (r *toolRegistry) toolConnectProvider(_ context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Provider    string   `json:"provider"`
		Services    []string `json:"services"`
		Readonly    *bool    `json:"readonly"`
		CustodyMode string   `json:"custody_mode"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	provider := Provider(strings.ToLower(strings.TrimSpace(args.Provider)))

	return r.connections.startConnection(claims.TenantKey(), provider, startConnectionRequest{
		Services:    args.Services,
		Readonly:    args.Readonly,
		CustodyMode: CustodyMode(args.CustodyMode),
	})
}

type driveFilesListRequest struct {
	Account   string
	Query     string
	PageSize  int64
	PageToken string
	Fields    string
}

type driveFilesListResult struct {
	Account       string
	NextPageToken string
	Files         []*drive.File
}

func (r *toolRegistry) listDriveFiles(
	ctx context.Context,
	tenant TenantKey,
	req driveFilesListRequest,
) (driveFilesListResult, error) {
	svc, cred, err := r.providers.driveService(ctx, tenant, req.Account)
	if err != nil {
		return driveFilesListResult{}, err
	}

	call := svc.Files.List().
		Q(req.Query).
		PageSize(clampLimit(req.PageSize)).
		Fields(gapi.Field(req.Fields)).
		Context(ctx)

	if tok := strings.TrimSpace(req.PageToken); tok != "" {
		call = call.PageToken(tok)
	}

	res, err := call.Do()
	if err != nil {
		return driveFilesListResult{}, fmt.Errorf("drive files list: %w", err)
	}

	return driveFilesListResult{
		Account:       cred.Account,
		NextPageToken: res.NextPageToken,
		Files:         res.Files,
	}, nil
}

type toolDriveListArgs struct {
	Account   string `json:"account"`
	Query     string `json:"query"`
	PageSize  int64  `json:"page_size"`
	PageToken string `json:"page_token"`
}

type toolDriveSearchArgs struct {
	Account  string `json:"account"`
	Query    string `json:"query"`
	PageSize int64  `json:"page_size"`
}

type toolDriveGetArgs struct {
	Account string `json:"account"`
	FileID  string `json:"file_id"`
}

type toolGmailSearchArgs struct {
	Account         string `json:"account"`
	Query           string `json:"query"`
	MaxResults      int64  `json:"max_results"`
	IncludeMetadata *bool  `json:"include_metadata"`
}

type toolGmailGetArgs struct {
	Account   string `json:"account"`
	MessageID string `json:"message_id"`
	Format    string `json:"format"`
}

type toolCalendarListEventsArgs struct {
	Account    string `json:"account"`
	CalendarID string `json:"calendar_id"`
	TimeMin    string `json:"time_min"`
	TimeMax    string `json:"time_max"`
	MaxResults int64  `json:"max_results"`
}

type toolM365OutlookSearchArgs struct {
	Account string `json:"account"`
	Query   string `json:"query"`
	Top     int    `json:"top"`
}

type toolM365OutlookGetArgs struct {
	Account   string `json:"account"`
	MessageID string `json:"message_id"`
}

type toolM365CalendarEventsArgs struct {
	Account string `json:"account"`
	From    string `json:"from"`
	To      string `json:"to"`
	Top     int    `json:"top"`
}

type toolM365CalendarFreeBusyArgs struct {
	Account string   `json:"account"`
	Users   []string `json:"users"`
	From    string   `json:"from"`
	To      string   `json:"to"`
}

func canonicalDriveSearchQuery(rawQuery string) string {
	q := strings.TrimSpace(rawQuery)
	if q == "" {
		return ""
	}

	if !strings.Contains(q, "fullText") && !strings.Contains(q, "name ") && !strings.Contains(q, "trashed") && !strings.Contains(q, " in parents") {
		escaped := strings.ReplaceAll(q, `'`, `\'`)
		return fmt.Sprintf("name contains '%s' and trashed = false", escaped)
	}

	return q
}

func (r *toolRegistry) toolDriveList(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolDriveListArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	driveQuery := strings.TrimSpace(args.Query)
	if driveQuery == "" {
		driveQuery = "trashed = false"
	}

	res, err := r.listDriveFiles(ctx, claims.TenantKey(), driveFilesListRequest{
		Account:   args.Account,
		Query:     driveQuery,
		PageSize:  args.PageSize,
		PageToken: args.PageToken,
		Fields:    "nextPageToken, files(id, name, mimeType, size, modifiedTime, webViewLink)",
	})
	if err != nil {
		return nil, fmt.Errorf("drive list: %w", err)
	}

	return map[string]any{
		"account":         res.Account,
		"next_page_token": res.NextPageToken,
		"files":           summarizeDriveFiles(res.Files),
	}, nil
}

func (r *toolRegistry) toolDriveSearch(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolDriveSearchArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	q := strings.TrimSpace(args.Query)
	if q == "" {
		return nil, fmt.Errorf("%w: query is required", errInvalidToolArgs)
	}

	driveQuery := canonicalDriveSearchQuery(q)

	res, err := r.listDriveFiles(ctx, claims.TenantKey(), driveFilesListRequest{
		Account:  args.Account,
		Query:    driveQuery,
		PageSize: args.PageSize,
		Fields:   "files(id, name, mimeType, size, modifiedTime, webViewLink)",
	})
	if err != nil {
		return nil, fmt.Errorf("drive search: %w", err)
	}

	return map[string]any{
		"account": res.Account,
		"files":   summarizeDriveFiles(res.Files),
	}, nil
}

func (r *toolRegistry) toolDriveGet(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolDriveGetArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	fileID := strings.TrimSpace(args.FileID)
	if fileID == "" {
		return nil, fmt.Errorf("%w: file_id is required", errInvalidToolArgs)
	}

	svc, cred, err := r.providers.driveService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	f, err := svc.Files.Get(fileID).
		Fields("id, name, mimeType, size, modifiedTime, webViewLink, parents, owners(emailAddress,displayName)").
		Context(ctx).
		Do()
	if err != nil {
		return nil, fmt.Errorf("drive get: %w", err)
	}

	return map[string]any{
		"account":       cred.Account,
		"id":            f.Id,
		"name":          f.Name,
		"mime_type":     f.MimeType,
		"size":          f.Size,
		"modified_time": f.ModifiedTime,
		"web_view_link": f.WebViewLink,
	}, nil
}

func (r *toolRegistry) toolDriveRead(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account  string `json:"account"`
		FileID   string `json:"file_id"`
		MimeType string `json:"mime_type"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	fileID := strings.TrimSpace(args.FileID)
	if fileID == "" {
		return nil, fmt.Errorf("%w: file_id is required", errInvalidToolArgs)
	}

	svc, cred, err := r.providers.driveService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	meta, err := svc.Files.Get(fileID).Fields("id, name, mimeType").Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("drive read metadata: %w", err)
	}

	exportMime := strings.TrimSpace(args.MimeType)
	isWorkspaceDoc := strings.HasPrefix(meta.MimeType, "application/vnd.google-apps.")

	var bodyBytes []byte

	if isWorkspaceDoc {
		if exportMime == "" {
			if meta.MimeType == "application/vnd.google-apps.spreadsheet" {
				exportMime = defaultGoogleExportCSV
			} else {
				exportMime = defaultGoogleExportDoc
			}
		}

		resp, exportErr := svc.Files.Export(fileID, exportMime).Context(ctx).Download()
		if exportErr != nil {
			return nil, fmt.Errorf("drive export: %w", exportErr)
		}

		defer func() { _ = resp.Body.Close() }()

		bodyBytes, err = io.ReadAll(io.LimitReader(resp.Body, maxDriveReadBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read drive export body: %w", err)
		}
	} else {
		exportMime = meta.MimeType

		resp, dlErr := svc.Files.Get(fileID).Context(ctx).Download()
		if dlErr != nil {
			return nil, fmt.Errorf("drive download: %w", dlErr)
		}

		defer func() { _ = resp.Body.Close() }()

		bodyBytes, err = io.ReadAll(io.LimitReader(resp.Body, maxDriveReadBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read drive file body: %w", err)
		}
	}

	truncated := len(bodyBytes) > maxDriveReadBytes
	sizeRead := len(bodyBytes)
	capped := bodyBytes

	if truncated {
		capped = bodyBytes[:maxDriveReadBytes]
	}

	out := map[string]any{
		"account":   cred.Account,
		"file_id":   meta.Id,
		"name":      meta.Name,
		"mime_type": exportMime,
		"content":   string(capped),
	}

	if truncated {
		sum := sha256.Sum256(bodyBytes)
		out["truncated"] = true
		out["size_bytes"] = len(capped)
		out["artifact_ref"] = artifactRef{
			Schema:            artifactRefSchema,
			SHA256:            hex.EncodeToString(sum[:]),
			SizeBytesRead:     sizeRead,
			ExceededCapBytes:  maxDriveReadBytes,
			MimeType:          exportMime,
			SourceOp:          "drive_read",
			SourceArgsSummary: "file_id=" + meta.Id,
		}
	}

	return out, nil
}

type gmailSearchMessage struct {
	ID            string `json:"id"`
	ThreadID      string `json:"thread_id"`
	From          string `json:"from,omitempty"`
	Subject       string `json:"subject,omitempty"`
	Date          string `json:"date,omitempty"`
	Snippet       string `json:"snippet,omitempty"`
	MetadataError string `json:"metadata_error,omitempty"`
}

func clampGmailSearchLimit(val int64, includeMetadata bool) int64 {
	if !includeMetadata {
		return clampLimit(val)
	}

	if val <= 0 {
		return defaultToolListLimit
	}

	if val > maxGmailSearchResults {
		return maxGmailSearchResults
	}

	return val
}

func (r *toolRegistry) toolGmailSearch(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolGmailSearchArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	includeMetadata := args.IncludeMetadata == nil || *args.IncludeMetadata
	if exec, hasExec := resolvedGrantFromContext(ctx); hasExec && exec.isDelegatedLease {
		if args.IncludeMetadata != nil && *args.IncludeMetadata {
			return nil, fmt.Errorf("%w: include_metadata=true is not permitted on delegated leases", errLeaseOperationDenied)
		}

		includeMetadata = false
	}

	svc, cred, err := r.providers.gmailService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	call := svc.Users.Messages.List("me").MaxResults(clampGmailSearchLimit(args.MaxResults, includeMetadata)).Context(ctx)
	if q := strings.TrimSpace(args.Query); q != "" {
		call = call.Q(q)
	}

	res, err := call.Do()
	if err != nil {
		return nil, fmt.Errorf("gmail search: %w", err)
	}

	messages := make([]gmailSearchMessage, 0, len(res.Messages))
	for _, m := range res.Messages {
		if m == nil {
			continue
		}

		messages = append(messages, gmailSearchMessage{
			ID:       m.Id,
			ThreadID: m.ThreadId,
		})
	}

	if includeMetadata && len(messages) > 0 {
		if metaErr := fetchGmailSearchMetadata(ctx, svc, messages); metaErr != nil {
			return nil, metaErr
		}
	}

	out := map[string]any{
		"account":  cred.Account,
		"messages": messages,
	}

	if res.NextPageToken != "" {
		out["next_page_token"] = res.NextPageToken
	}

	if res.ResultSizeEstimate > 0 {
		out["result_size_estimate"] = res.ResultSizeEstimate
	}

	return out, nil
}

func fetchGmailSearchMetadata(ctx context.Context, svc *gmail.Service, messages []gmailSearchMessage) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("gmail search metadata: %w", err)
	}

	workerCount := gmailSearchMetadataWorkers
	if len(messages) < workerCount {
		workerCount = len(messages)
	}

	jobs := make(chan int, len(messages))
	for i := range messages {
		jobs <- i
	}

	close(jobs)

	var wg sync.WaitGroup

	for range workerCount {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}

				msgID := strings.TrimSpace(messages[idx].ID)
				if msgID == "" {
					continue
				}

				meta, metaErr := svc.Users.Messages.Get("me", msgID).
					Format("metadata").
					MetadataHeaders("From", "Subject", "Date").
					Fields("id,threadId,snippet,payload/headers").
					Context(ctx).
					Do()
				if metaErr != nil {
					if ctx.Err() != nil {
						return
					}

					messages[idx].MetadataError = classifyGmailMetadataError(metaErr)

					continue
				}

				applyGmailSearchMetadata(&messages[idx], meta)
			}
		}()
	}

	wg.Wait()

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("gmail search metadata: %w", err)
	}

	return nil
}

func classifyGmailMetadataError(err error) string {
	var apiErr *gapi.Error
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case http.StatusNotFound:
			return "not_found"
		case http.StatusForbidden:
			return "permission_denied"
		case http.StatusTooManyRequests:
			return "rate_limited"
		}
	}

	return "metadata_unavailable"
}

func applyGmailSearchMetadata(dst *gmailSearchMessage, meta *gmail.Message) {
	if meta == nil {
		return
	}

	dst.Snippet = meta.Snippet
	if dst.ThreadID == "" && meta.ThreadId != "" {
		dst.ThreadID = meta.ThreadId
	}

	if meta.Payload == nil {
		return
	}

	for _, h := range meta.Payload.Headers {
		if h == nil {
			continue
		}

		switch strings.ToLower(h.Name) {
		case "from":
			if dst.From == "" {
				dst.From = h.Value
			}
		case "subject":
			if dst.Subject == "" {
				dst.Subject = h.Value
			}
		case "date":
			if dst.Date == "" {
				dst.Date = h.Value
			}
		}
	}
}

func (r *toolRegistry) toolGmailGet(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolGmailGetArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	msgID := strings.TrimSpace(args.MessageID)
	if msgID == "" {
		return nil, fmt.Errorf("%w: message_id is required", errInvalidToolArgs)
	}

	svc, cred, err := r.providers.gmailServiceWithLimit(ctx, claims.TenantKey(), args.Account, maxGmailGetHTTPBytes)
	if err != nil {
		return nil, err
	}

	format := strings.TrimSpace(args.Format)
	if format == "" {
		format = "metadata"
	}

	msg, err := svc.Users.Messages.Get("me", msgID).Format(format).Context(ctx).Do()
	if err != nil {
		var capErr *responseCapExceededError
		if errors.As(err, &capErr) {
			return map[string]any{
				"account":   cred.Account,
				"id":        msgID,
				"complete":  false,
				"truncated": true,
				"artifact_ref": artifactRef{
					Schema:            artifactRefSchema,
					SHA256:            capErr.sha256Hex,
					SizeBytesRead:     capErr.sizeBytesRead,
					ExceededCapBytes:  capErr.exceededCapBytes,
					MimeType:          capErr.mimeType,
					SourceOp:          "gmail_get",
					SourceArgsSummary: fmt.Sprintf("format=%s&message_id=%s", format, msgID),
				},
				"hint": "gmail response exceeded 1 MiB cap; retry with format=metadata or narrower workit_read fields projection",
			}, nil
		}

		return nil, fmt.Errorf("gmail get: %w", err)
	}

	headers := make(map[string]string)

	if msg.Payload != nil {
		for _, h := range msg.Payload.Headers {
			switch strings.ToLower(h.Name) {
			case "from", "to", "cc", "subject", "date":
				headers[strings.ToLower(h.Name)] = h.Value
			}
		}
	}

	out := map[string]any{
		"account":   cred.Account,
		"id":        msg.Id,
		"thread_id": msg.ThreadId,
		"snippet":   msg.Snippet,
		"headers":   headers,
	}

	if strings.EqualFold(format, "full") || strings.EqualFold(format, "raw") {
		decoded := decodeGmailSDKMessage(msg)

		if len(headers) == 0 {
			for _, key := range []string{"from", "to", "cc", "subject", "date"} {
				if val, ok := decoded.Headers[key]; ok {
					headers[key] = val
				}
			}
		}

		out["body_text"] = decoded.TextPlain
		out["body_html"] = decoded.TextHTML
		out["attachments"] = decoded.Attachments

		if len(decoded.Warnings) > 0 {
			out["warnings"] = decoded.Warnings
		}

		if decoded.Truncated {
			out["complete"] = false
			out["truncated"] = true
			out["artifact_ref"] = buildGmailDecodedArtifactRef(
				decoded,
				"gmail_get",
				fmt.Sprintf("format=%s&message_id=%s", format, msgID),
			)
		}
	}

	return out, nil
}

func (r *toolRegistry) toolCalendarListEvents(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolCalendarListEventsArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	svc, cred, err := r.providers.calendarService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	calID := strings.TrimSpace(args.CalendarID)
	if calID == "" {
		calID = "primary"
	}

	call := svc.Events.List(calID).SingleEvents(true).MaxResults(clampLimit(args.MaxResults)).Context(ctx)
	if tmin := strings.TrimSpace(args.TimeMin); tmin != "" {
		call = call.TimeMin(tmin)
	}

	if tmax := strings.TrimSpace(args.TimeMax); tmax != "" {
		call = call.TimeMax(tmax)
	}

	res, err := call.Do()
	if err != nil {
		return nil, fmt.Errorf("calendar list events: %w", err)
	}

	events := make([]map[string]any, 0, len(res.Items))
	for _, ev := range res.Items {
		events = append(events, summarizeCalendarEvent(ev))
	}

	return map[string]any{
		"account":     cred.Account,
		"calendar_id": calID,
		"events":      events,
	}, nil
}

func (r *toolRegistry) toolM365OutlookSearch(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolM365OutlookSearchArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	client, cred, err := r.providers.m365Client(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	msgs, err := client.SearchMessages(ctx, args.Query, args.Top)
	if err != nil {
		return nil, fmt.Errorf("m365 outlook search: %w", err)
	}

	return map[string]any{
		"account":  cred.Account,
		"messages": msgs,
	}, nil
}

func (r *toolRegistry) toolM365OutlookGet(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolM365OutlookGetArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	client, cred, err := r.providers.m365Client(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	msg, err := client.GetMessage(ctx, args.MessageID)
	if err != nil {
		return nil, fmt.Errorf("m365 outlook get: %w", err)
	}

	return map[string]any{
		"account": cred.Account,
		"message": msg,
	}, nil
}

func (r *toolRegistry) toolM365CalendarEvents(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolM365CalendarEventsArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	client, cred, err := r.providers.m365Client(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	events, err := client.ListCalendarEvents(ctx, args.From, args.To, args.Top)
	if err != nil {
		return nil, fmt.Errorf("m365 calendar events: %w", err)
	}

	return map[string]any{
		"account": cred.Account,
		"events":  events,
	}, nil
}

func (r *toolRegistry) toolM365CalendarFreeBusy(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[toolM365CalendarFreeBusyArgs](rawArgs)
	if err != nil {
		return nil, err
	}

	if exec, hasExec := resolvedGrantFromContext(ctx); hasExec && exec.isDelegatedLease {
		cleaned := make([]string, 0, len(args.Users))
		for _, u := range args.Users {
			if trimmed := strings.TrimSpace(u); trimmed != "" {
				cleaned = append(cleaned, trimmed)
			}
		}

		if len(cleaned) == 0 || len(cleaned) > leaseMaxFreeBusySchedules {
			return nil, fmt.Errorf("%w: m365_calendar_freebusy users must contain between 1 and %d schedules on delegated leases", errLeaseOperationDenied, leaseMaxFreeBusySchedules)
		}
	}

	client, cred, err := r.providers.m365Client(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	schedules, err := client.GetFreeBusy(ctx, args.Users, args.From, args.To)
	if err != nil {
		return nil, fmt.Errorf("m365 calendar freebusy: %w", err)
	}

	return map[string]any{
		"account":   cred.Account,
		"schedules": schedules,
	}, nil
}

func (r *toolRegistry) toolGmailSend(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account    string `json:"account"`
		To         string `json:"to"`
		Cc         string `json:"cc"`
		Subject    string `json:"subject"`
		Body       string `json:"body"`
		ThreadID   string `json:"thread_id"`
		InReplyTo  string `json:"in_reply_to"`
		References string `json:"references"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	for _, hdr := range []string{args.To, args.Cc, args.Subject, args.InReplyTo, args.References} {
		if valErr := gmailmime.ValidateHeaderValue(hdr); valErr != nil {
			return nil, fmt.Errorf("%w: invalid header value: %w", errInvalidToolArgs, valErr)
		}
	}

	to := strings.TrimSpace(args.To)
	cc := strings.TrimSpace(args.Cc)
	subject := strings.TrimSpace(args.Subject)
	body := args.Body
	inReplyTo := strings.TrimSpace(args.InReplyTo)
	references := strings.TrimSpace(args.References)

	if to == "" || subject == "" || strings.TrimSpace(body) == "" {
		return nil, fmt.Errorf("%w: to, subject, and body are required", errInvalidToolArgs)
	}

	if _, parseErr := mail.ParseAddressList(to); parseErr != nil {
		return nil, fmt.Errorf("%w: invalid to address: %w", errInvalidToolArgs, parseErr)
	}

	var ccList []string

	if cc != "" {
		if _, parseErr := mail.ParseAddressList(cc); parseErr != nil {
			return nil, fmt.Errorf("%w: invalid cc address: %w", errInvalidToolArgs, parseErr)
		}

		ccList = []string{cc}
	}

	svc, cred, err := r.providers.gmailService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	raw, err := gmailmime.BuildRFC822(gmailmime.Options{
		From:       cred.Account,
		To:         []string{to},
		Cc:         ccList,
		Subject:    subject,
		Body:       body,
		InReplyTo:  inReplyTo,
		References: references,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build rfc822 message: %w", errInvalidToolArgs, err)
	}

	msg := &gmail.Message{
		Raw:      base64.RawURLEncoding.EncodeToString(raw),
		ThreadId: strings.TrimSpace(args.ThreadID),
	}

	sent, err := svc.Users.Messages.Send("me", msg).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("gmail send: %w", err)
	}

	return map[string]any{
		"account":    cred.Account,
		"message_id": sent.Id,
		"thread_id":  sent.ThreadId,
	}, nil
}

func (r *toolRegistry) toolCalendarCreateEvent(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account     string   `json:"account"`
		CalendarID  string   `json:"calendar_id"`
		Summary     string   `json:"summary"`
		Description string   `json:"description"`
		Location    string   `json:"location"`
		Start       string   `json:"start"`
		End         string   `json:"end"`
		Attendees   []string `json:"attendees"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	summary := strings.TrimSpace(args.Summary)
	start := strings.TrimSpace(args.Start)
	end := strings.TrimSpace(args.End)

	if summary == "" || start == "" || end == "" {
		return nil, fmt.Errorf("%w: summary, start, and end are required", errInvalidToolArgs)
	}

	svc, cred, err := r.providers.calendarService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	calID := strings.TrimSpace(args.CalendarID)
	if calID == "" {
		calID = "primary"
	}

	event := &calendar.Event{
		Summary:     summary,
		Description: args.Description,
		Location:    args.Location,
		Start:       &calendar.EventDateTime{DateTime: start},
		End:         &calendar.EventDateTime{DateTime: end},
	}

	for _, email := range args.Attendees {
		if trimmed := strings.TrimSpace(email); trimmed != "" {
			event.Attendees = append(event.Attendees, &calendar.EventAttendee{Email: trimmed})
		}
	}

	created, err := svc.Events.Insert(calID, event).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("calendar create event: %w", err)
	}

	return map[string]any{
		"account":     cred.Account,
		"calendar_id": calID,
		"event":       summarizeCalendarEvent(created),
	}, nil
}

func summarizeDriveFiles(files []*drive.File) []map[string]any {
	out := make([]map[string]any, 0, len(files))
	for _, f := range files {
		if f == nil {
			continue
		}

		out = append(out, map[string]any{
			"id":            f.Id,
			"name":          f.Name,
			"mime_type":     f.MimeType,
			"size":          f.Size,
			"modified_time": f.ModifiedTime,
			"web_view_link": f.WebViewLink,
		})
	}

	return out
}

func summarizeCalendarEvent(ev *calendar.Event) map[string]any {
	if ev == nil {
		return nil
	}

	out := map[string]any{
		"id":        ev.Id,
		"summary":   ev.Summary,
		"location":  ev.Location,
		"html_link": ev.HtmlLink,
	}

	if ev.Start != nil {
		if ev.Start.DateTime != "" {
			out["start"] = ev.Start.DateTime
		} else {
			out["start"] = ev.Start.Date
		}
	}

	if ev.End != nil {
		if ev.End.DateTime != "" {
			out["end"] = ev.End.DateTime
		} else {
			out["end"] = ev.End.Date
		}
	}

	return out
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}

	if len(required) > 0 {
		schema["required"] = required
	}

	return schema
}
