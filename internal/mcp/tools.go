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
	"net/mail"
	"strings"
	"time"

	"google.golang.org/api/calendar/v3"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/gmail/v1"
	gapi "google.golang.org/api/googleapi"

	"github.com/automagik-si/workit/internal/gmailmime"
)

const (
	maxDriveReadBytes      = 1 << 20
	maxGmailGetHTTPBytes   = 1 << 20
	defaultToolListLimit   = 10
	maxToolListLimit       = 100
	defaultGoogleExportDoc = "text/plain"
	defaultGoogleExportCSV = "text/csv"
)

var (
	errInsufficientScope = errors.New("mcp: insufficient scope")
	errServerReadOnly    = errors.New("mcp: server is running in read-only mode")
	errUnknownTool       = errors.New("mcp: unknown tool")
	errInvalidToolArgs   = errors.New("mcp: invalid tool arguments")
)

type mcpToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"` //nolint:tagliatelle // MCP 2025-03-26 schema.
	Requires    string         `json:"-"`
	IsWrite     bool           `json:"-"`
	Core        bool           `json:"-"`
	Provider    Provider       `json:"-"`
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
	readOnly    bool
	connections *connectionManager
	providers   *providerFactory
	catalog     *googleReadCatalog
	cursors     *cursorCodec
	artifacts   *artifactStore
	nowFn       func() time.Time
	defs        []mcpToolDefinition
	handlers    map[string]func(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error)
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

	cursors, err := newCursorCodec(masterKey)
	if err != nil {
		return nil, err
	}

	if nowFn == nil {
		nowFn = time.Now
	}

	reg := &toolRegistry{
		readOnly:    readOnly,
		connections: conns,
		providers:   providers,
		catalog:     cat,
		cursors:     cursors,
		nowFn:       nowFn,
	}

	googleEnabled := reg.providerConfigured(ProviderGoogle)
	m365Enabled := reg.providerConfigured(ProviderM365)

	connectProviderSchema := map[string]any{"type": "string"}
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
			InputSchema: emptyObjectSchema(),
			Requires:    scopeRead,
			Core:        true,
		},
		{
			Name:        "workit_connect_provider",
			Description: connectProviderToolDescription(googleEnabled, m365Enabled),
			InputSchema: objectSchema(map[string]any{
				"provider": connectProviderSchema,
				"services": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"readonly": map[string]any{"type": "boolean"},
			}, "provider"),
			// Same scope as POST /connections/{provider}/start, which this tool mirrors.
			Requires: scopeWrite,
			Core:     true,
		},
		{
			Name:        "workit_describe",
			Description: "Search or inspect compiled read-only Google Workspace API operations with parameter schemas and live per-caller grant status.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{"type": paramTypeString},
				"query":   map[string]any{"type": paramTypeString},
				"op":      map[string]any{"type": paramTypeString},
				"service": map[string]any{"type": paramTypeString},
				"limit":   map[string]any{"type": paramTypeInteger, "minimum": 1, "maximum": maxDescribeLimit},
			}),
			Requires: scopeRead,
			Core:     true,
			Provider: ProviderGoogle,
		},
		{
			Name:        "workit_read",
			Description: workitReadDescription,
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{"type": paramTypeString},
				"calls": map[string]any{
					"type":     "array",
					"minItems": 1,
					"maxItems": maxWorkitReadCalls,
					"items": objectSchema(map[string]any{
						"id":     map[string]any{"type": paramTypeString},
						"op":     map[string]any{"type": paramTypeString},
						"args":   map[string]any{"type": "object"},
						"fields": map[string]any{"type": paramTypeString},
						"cursor": map[string]any{"type": paramTypeString},
						"decode": map[string]any{"type": paramTypeBoolean},
					}, "id", "op"),
				},
			}, "calls"),
			Requires: scopeRead,
			Core:     true,
			Provider: ProviderGoogle,
		},
		{
			Name:        "drive_list",
			Description: "List files from the caller's connected Google Drive.",
			InputSchema: objectSchema(map[string]any{
				"account":    map[string]any{"type": "string"},
				"query":      map[string]any{"type": "string"},
				"page_size":  map[string]any{"type": "integer"},
				"page_token": map[string]any{"type": "string"},
			}),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "drive_search",
			Description: "Search files in the caller's connected Google Drive.",
			InputSchema: objectSchema(map[string]any{
				"account":   map[string]any{"type": "string"},
				"query":     map[string]any{"type": "string"},
				"page_size": map[string]any{"type": "integer"},
			}, "query"),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "drive_get",
			Description: "Fetch Google Drive file metadata by file_id.",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{"type": "string"},
				"file_id": map[string]any{"type": "string"},
			}, "file_id"),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "drive_read",
			Description: "Read or export file content from Google Drive (bounded to 1 MiB).",
			InputSchema: objectSchema(map[string]any{
				"account":   map[string]any{"type": "string"},
				"file_id":   map[string]any{"type": "string"},
				"mime_type": map[string]any{"type": "string"},
			}, "file_id"),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "gmail_search",
			Description: "Search Gmail messages in the caller's connected Google account.",
			InputSchema: objectSchema(map[string]any{
				"account":     map[string]any{"type": "string"},
				"query":       map[string]any{"type": "string"},
				"max_results": map[string]any{"type": "integer"},
			}),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "gmail_get",
			Description: "Get a Gmail message by message_id.",
			InputSchema: objectSchema(map[string]any{
				"account":    map[string]any{"type": "string"},
				"message_id": map[string]any{"type": "string"},
				"format":     map[string]any{"type": "string"},
			}, "message_id"),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "calendar_list_events",
			Description: "List Google Calendar events.",
			InputSchema: objectSchema(map[string]any{
				"account":     map[string]any{"type": "string"},
				"calendar_id": map[string]any{"type": "string"},
				"time_min":    map[string]any{"type": "string"},
				"time_max":    map[string]any{"type": "string"},
				"max_results": map[string]any{"type": "integer"},
			}),
			Requires: scopeRead,
			Provider: ProviderGoogle,
		},
		{
			Name:        "m365_outlook_search",
			Description: "Search Outlook messages via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{"type": "string"},
				"query":   map[string]any{"type": "string"},
				"top":     map[string]any{"type": "integer"},
			}),
			Requires: scopeRead,
			Provider: ProviderM365,
		},
		{
			Name:        "m365_outlook_get",
			Description: "Get a single Outlook message by id via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account":    map[string]any{"type": "string"},
				"message_id": map[string]any{"type": "string"},
			}, "message_id"),
			Requires: scopeRead,
			Provider: ProviderM365,
		},
		{
			Name:        "m365_calendar_events",
			Description: "List Microsoft 365 calendar events via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{"type": "string"},
				"from":    map[string]any{"type": "string"},
				"to":      map[string]any{"type": "string"},
				"top":     map[string]any{"type": "integer"},
			}),
			Requires: scopeRead,
			Provider: ProviderM365,
		},
		{
			Name:        "m365_calendar_freebusy",
			Description: "Query Microsoft 365 free/busy availability via Microsoft Graph (read-only).",
			InputSchema: objectSchema(map[string]any{
				"account": map[string]any{"type": "string"},
				"users":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"from":    map[string]any{"type": "string"},
				"to":      map[string]any{"type": "string"},
			}, "users", "from", "to"),
			Requires: scopeRead,
			Provider: ProviderM365,
		},
		{
			Name:        "gmail_send",
			Description: "Send an email via Gmail (requires workit:write and non-read-only server).",
			InputSchema: objectSchema(map[string]any{
				"account":     map[string]any{"type": "string"},
				"to":          map[string]any{"type": "string"},
				"cc":          map[string]any{"type": "string"},
				"subject":     map[string]any{"type": "string"},
				"body":        map[string]any{"type": "string"},
				"thread_id":   map[string]any{"type": "string"},
				"in_reply_to": map[string]any{"type": "string"},
				"references":  map[string]any{"type": "string"},
			}, "to", "subject", "body"),
			Requires: scopeWrite,
			IsWrite:  true,
			Provider: ProviderGoogle,
		},
		{
			Name:        "calendar_create_event",
			Description: "Create a Google Calendar event (requires workit:write and non-read-only server).",
			InputSchema: objectSchema(map[string]any{
				"account":     map[string]any{"type": "string"},
				"calendar_id": map[string]any{"type": "string"},
				"summary":     map[string]any{"type": "string"},
				"description": map[string]any{"type": "string"},
				"location":    map[string]any{"type": "string"},
				"start":       map[string]any{"type": "string"},
				"end":         map[string]any{"type": "string"},
				"attendees":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}, "summary", "start", "end"),
			Requires: scopeWrite,
			IsWrite:  true,
			Provider: ProviderGoogle,
		},
	}

	reg.handlers = map[string]func(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error){
		"workit_connection_status": reg.toolConnectionStatus,
		"workit_connect_provider":  reg.toolConnectProvider,
		"workit_describe":          reg.toolWorkitDescribe,
		"workit_read":              reg.toolWorkitRead,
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
		return "List connected Google Workspace and Microsoft 365 accounts and provider availability for the authenticated user (redacted)."
	case googleEnabled:
		return "List connected Google Workspace accounts and provider availability for the authenticated user (redacted)."
	case m365Enabled:
		return "List connected Microsoft 365 accounts and provider availability for the authenticated user (redacted)."
	default:
		return "List connected workspace accounts and provider availability for the authenticated user (redacted)."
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

func (r *toolRegistry) providerConfigured(provider Provider) bool {
	return r.connections != nil && r.connections.providerConfigured(provider)
}

func (r *toolRegistry) list(profile string) []mcpToolDefinition {
	out := make([]mcpToolDefinition, 0, len(r.defs))
	for _, def := range r.defs {
		if profile == mcpProfileCore && !def.Core {
			continue
		}

		if def.Provider != "" && !r.providerConfigured(def.Provider) {
			continue
		}

		out = append(out, def)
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

	if def.IsWrite || def.Requires == scopeWrite {
		if !claims.HasScope(scopeWrite) {
			return mcpToolResult{}, -32003, fmt.Errorf("%w: %s requires %s", errInsufficientScope, name, scopeWrite)
		}
	} else if !claims.HasScope(scopeRead) && !claims.HasScope(scopeWrite) {
		return mcpToolResult{}, -32003, fmt.Errorf("%w: %s requires %s", errInsufficientScope, name, scopeRead)
	}

	if def.Provider != "" && !r.providerConfigured(def.Provider) {
		return mcpToolResult{
			Content: []mcpToolContent{{Type: "text", Text: providerNotConfiguredErr(def.Provider).Error()}},
			IsError: true,
		}, 0, nil
	}

	handler, ok := r.handlers[name]
	if !ok {
		return mcpToolResult{}, -32601, fmt.Errorf("%w: %s", errUnknownTool, name)
	}

	out, err := handler(ctx, claims, rawArgs)
	if err != nil {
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

func (r *toolRegistry) toolConnectionStatus(ctx context.Context, claims TokenClaims, _ json.RawMessage) (any, error) {
	list, err := r.connections.listConnections(ctx, claims.TenantKey())
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"tenant":      claims.TenantKey(),
		"connections": list,
		"providers":   r.connections.providerAvailability(),
	}, nil
}

func (r *toolRegistry) toolConnectProvider(_ context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Provider string   `json:"provider"`
		Services []string `json:"services"`
		Readonly *bool    `json:"readonly"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	provider := Provider(strings.ToLower(strings.TrimSpace(args.Provider)))

	return r.connections.startConnection(claims.TenantKey(), provider, startConnectionRequest{
		Services: args.Services,
		Readonly: args.Readonly,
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

func (r *toolRegistry) toolDriveList(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account   string `json:"account"`
		Query     string `json:"query"`
		PageSize  int64  `json:"page_size"`
		PageToken string `json:"page_token"`
	}](rawArgs)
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
	args, err := decodeToolArgs[struct {
		Account  string `json:"account"`
		Query    string `json:"query"`
		PageSize int64  `json:"page_size"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	q := strings.TrimSpace(args.Query)
	if q == "" {
		return nil, fmt.Errorf("%w: query is required", errInvalidToolArgs)
	}

	driveQuery := q
	if !strings.Contains(q, "fullText") && !strings.Contains(q, "name ") && !strings.Contains(q, "trashed") {
		escaped := strings.ReplaceAll(q, `'`, `\'`)
		driveQuery = fmt.Sprintf("name contains '%s' and trashed = false", escaped)
	}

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
	args, err := decodeToolArgs[struct {
		Account string `json:"account"`
		FileID  string `json:"file_id"`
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

func (r *toolRegistry) toolGmailSearch(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account    string `json:"account"`
		Query      string `json:"query"`
		MaxResults int64  `json:"max_results"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	svc, cred, err := r.providers.gmailService(ctx, claims.TenantKey(), args.Account)
	if err != nil {
		return nil, err
	}

	call := svc.Users.Messages.List("me").MaxResults(clampLimit(args.MaxResults)).Context(ctx)
	if q := strings.TrimSpace(args.Query); q != "" {
		call = call.Q(q)
	}

	res, err := call.Do()
	if err != nil {
		return nil, fmt.Errorf("gmail search: %w", err)
	}

	messages := make([]map[string]any, 0, len(res.Messages))
	for _, m := range res.Messages {
		messages = append(messages, map[string]any{
			"id":        m.Id,
			"thread_id": m.ThreadId,
		})
	}

	return map[string]any{
		"account":  cred.Account,
		"messages": messages,
	}, nil
}

func (r *toolRegistry) toolGmailGet(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account   string `json:"account"`
		MessageID string `json:"message_id"`
		Format    string `json:"format"`
	}](rawArgs)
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
	args, err := decodeToolArgs[struct {
		Account    string `json:"account"`
		CalendarID string `json:"calendar_id"`
		TimeMin    string `json:"time_min"`
		TimeMax    string `json:"time_max"`
		MaxResults int64  `json:"max_results"`
	}](rawArgs)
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
	args, err := decodeToolArgs[struct {
		Account string `json:"account"`
		Query   string `json:"query"`
		Top     int    `json:"top"`
	}](rawArgs)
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
	args, err := decodeToolArgs[struct {
		Account   string `json:"account"`
		MessageID string `json:"message_id"`
	}](rawArgs)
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
	args, err := decodeToolArgs[struct {
		Account string `json:"account"`
		From    string `json:"from"`
		To      string `json:"to"`
		Top     int    `json:"top"`
	}](rawArgs)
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
	args, err := decodeToolArgs[struct {
		Account string   `json:"account"`
		Users   []string `json:"users"`
		From    string   `json:"from"`
		To      string   `json:"to"`
	}](rawArgs)
	if err != nil {
		return nil, err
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

func emptyObjectSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{},
		"additionalProperties": false,
	}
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
