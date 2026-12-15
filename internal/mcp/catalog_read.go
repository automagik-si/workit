package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxWorkitReadCalls            = 8
	maxConcurrentReads            = 4
	maxReadResponseBytes          = 512 * 1024 // 512 KiB
	maxRepeatedParamValues        = 100
	cursorDomainLabel             = "workit-mcp-cursor-v1"
	cursorVersion                 = 1
	cursorTTL                     = 30 * time.Minute
	artifactRefSchema             = "workit.artifact_ref.v1"
	maxRedirectHops               = 3
	maxErrorHintLen               = 240
	maxArgsSummaryLen             = 160
	workitReadToolDescLimit       = 30
	maxDedicatedToolSuggestions   = 5
	workitDescribeCatalogCoverage = "workit_describe searches the 51 compiled read-only Google Workspace API operations across gmail, drive, calendar, docs, sheets, slides, tasks, and people."
	m365NotConfiguredDescribeNote = "Microsoft 365 is not configured on this server."
	errCodeInvalidArguments       = "invalid_arguments"
	errCodeMissingRequiredParam   = "missing_required_param"
	errCodeInvalidCursor          = "invalid_cursor"
	paramLocPath                  = "path"
	paramLocQuery                 = "query"
	paramTypeString               = "string"
	paramTypeInteger              = "integer"
	paramTypeNumber               = "number"
	paramTypeBoolean              = "boolean"
	catalogKindRead               = "read"
	catalogKindWrite              = "write"
	toolNameWorkitRead            = "workit_read"
	toolNameWorkitApply           = "workit_apply"
	toolNameWorkitDescribe        = "workit_describe"
)

var (
	errUnknownOperation    = errors.New("mcp: unknown operation")
	errInvalidReadEnvelope = errors.New("mcp: invalid workit_read request")
	errInvalidCursor       = errors.New("mcp: invalid or expired cursor")
	errDisallowedRedirect  = errors.New("mcp: upstream redirect to unapproved host rejected")
	errTooManyRedirects    = errors.New("mcp: upstream exceeded maximum redirect hops")
	errInvalidPathParam    = errors.New("mcp: invalid path parameter")
)

const workitReadDescription = `Execute 1 to 8 read-only Google Workspace API calls in one bounded parallel batch.
Use canonical op IDs below or call workit_describe for full parameter schemas and live grant status.

Canonical read ops across all 8 services:
- Gmail (userId="me" auto-injected): gmail.users.messages.list, gmail.users.messages.get, gmail.users.threads.list, gmail.users.threads.get, gmail.users.labels.list, gmail.users.drafts.list
- Drive: drive.files.list, drive.files.get, drive.drives.list, drive.comments.list, drive.permissions.list
- Calendar: calendar.calendarList.list, calendar.events.list, calendar.events.get
- Docs: docs.documents.get
- Sheets: sheets.spreadsheets.get, sheets.spreadsheets.values.get, sheets.spreadsheets.values.batchGet
- Slides: slides.presentations.get, slides.presentations.pages.get
- Tasks: tasks.tasklists.list, tasks.tasks.list
- People: people.people.connections.list, people.people.searchContacts, people.people.get

Options per call: fields (Google partial response projection; pagination cursors are returned automatically in next_cursor without requesting nextPageToken), cursor (sealed next_cursor for paging), decode (default true on Gmail get ops for decoded headers/body/attachments).
Example: {"calls":[{"id":"m1","op":"gmail.users.messages.list","args":{"q":"newer_than:7d","maxResults":10},"fields":"messages(id,threadId)"}]}`

type artifactRef struct {
	Schema            string `json:"schema"`
	SHA256            string `json:"sha256"`
	SizeBytesRead     int    `json:"size_bytes_read"`
	ExceededCapBytes  int    `json:"exceeded_cap_bytes"`
	MimeType          string `json:"mime_type"`
	SourceOp          string `json:"source_op"`
	SourceArgsSummary string `json:"source_args_summary,omitempty"`
}

type readCallSource struct {
	Provider string `json:"provider"`
	Service  string `json:"service"`
	Version  string `json:"version"`
}

type readCallError struct {
	Code          string   `json:"code"`
	Status        int      `json:"status,omitempty"`
	Retryable     bool     `json:"retryable"`
	RetryAfterSec *int     `json:"retry_after_sec,omitempty"`
	MissingScopes []string `json:"missing_scopes,omitempty"`
	Hint          string   `json:"hint,omitempty"`
}

type readCallResult struct {
	ID          string          `json:"id"`
	Op          string          `json:"op"`
	Data        any             `json:"data,omitempty"`
	Decoded     any             `json:"decoded,omitempty"`
	NextCursor  string          `json:"next_cursor,omitempty"`
	Complete    bool            `json:"complete"`
	Truncated   bool            `json:"truncated,omitempty"`
	ArtifactRef *artifactRef    `json:"artifact_ref,omitempty"`
	Hint        string          `json:"hint,omitempty"`
	Source      *readCallSource `json:"source,omitempty"`
	Error       *readCallError  `json:"error,omitempty"`
}

type readEnvelopeRequest struct {
	Account string            `json:"account"`
	Calls   []readCallRequest `json:"calls"`
}

type readCallRequest struct {
	ID     string         `json:"id"`
	Op     string         `json:"op"`
	Args   map[string]any `json:"args"`
	Fields string         `json:"fields"`
	Cursor string         `json:"cursor"`
	Decode *bool          `json:"decode"`
}

type readEnvelopeResponse struct {
	Account     string           `json:"account"`
	CatalogHash string           `json:"catalog_hash"`
	Results     []readCallResult `json:"results"`
}

type sealedCursorPayload struct {
	V           int    `json:"v"`
	Iss         string `json:"iss"`
	Sub         string `json:"sub"`
	Acct        string `json:"acct"`
	Op          string `json:"op"`
	ArgsHash    string `json:"args_hash"`
	Fields      string `json:"fields"`
	CatalogHash string `json:"catalog_hash"`
	Tok         string `json:"tok"`
	Exp         int64  `json:"exp"`
}

type cursorCodec struct {
	key []byte
}

func newCursorCodec(masterKey []byte) (*cursorCodec, error) {
	subkey, err := deriveSubkey(masterKey, cursorDomainLabel)
	if err != nil {
		return nil, err
	}

	return &cursorCodec{key: subkey}, nil
}

func (c *cursorCodec) seal(payload sealedCursorPayload) (string, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal cursor payload: %w", err)
	}

	encodedPayload := base64.RawURLEncoding.EncodeToString(rawPayload)
	sig := c.sign(encodedPayload)

	return encodedPayload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *cursorCodec) open(raw string) (sealedCursorPayload, error) {
	trimmed := strings.TrimSpace(raw)
	dot := strings.IndexByte(trimmed, '.')

	if dot <= 0 || dot >= len(trimmed)-1 || strings.IndexByte(trimmed[dot+1:], '.') >= 0 {
		return sealedCursorPayload{}, errInvalidCursor
	}

	encodedPayload := trimmed[:dot]
	encodedSig := trimmed[dot+1:]

	gotSig, err := base64.RawURLEncoding.Strict().DecodeString(encodedSig)
	if err != nil {
		return sealedCursorPayload{}, errInvalidCursor
	}

	wantSig := c.sign(encodedPayload)
	if subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return sealedCursorPayload{}, errInvalidCursor
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(encodedPayload)
	if err != nil {
		return sealedCursorPayload{}, errInvalidCursor
	}

	var payload sealedCursorPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return sealedCursorPayload{}, errInvalidCursor
	}

	if payload.V != cursorVersion || payload.Tok == "" {
		return sealedCursorPayload{}, errInvalidCursor
	}

	return payload, nil
}

func (c *cursorCodec) sign(encodedPayload string) []byte {
	mac := hmac.New(sha256.New, c.key)
	_, _ = mac.Write([]byte(encodedPayload))

	return mac.Sum(nil)
}

type googleGrantStatus struct {
	connected       bool
	account         string
	scopes          []string
	confirmedScopes []string
	reason          string
}

func (r *toolRegistry) resolveGoogleGrantStatus(
	ctx context.Context,
	tenant TenantKey,
	account string,
) googleGrantStatus {
	if r.providers == nil {
		return googleGrantStatus{connected: false, reason: "no_connected_account"}
	}

	cred, err := r.providers.resolveCredential(ctx, tenant, ProviderGoogle, account)
	if err != nil {
		switch {
		case errors.Is(err, errSealedGrantUnlockRequired):
			return googleGrantStatus{connected: false, reason: "unlock_required"}
		case errors.Is(err, errSharedCustodyDisabled):
			return googleGrantStatus{connected: false, reason: "shared_custody_disabled"}
		case errors.Is(err, errMultipleConnectedAccounts):
			return googleGrantStatus{connected: false, reason: "multiple_connected_accounts"}
		default:
			return googleGrantStatus{connected: false, reason: "no_connected_account"}
		}
	}

	return googleGrantStatus{
		connected:       true,
		account:         cred.Account,
		scopes:          cred.Scopes,
		confirmedScopes: cred.ConfirmedScopes,
	}
}

func evalOpGrant(op *catalogOp, status googleGrantStatus) (authorized bool, missing []string) {
	if !status.connected {
		return false, append([]string(nil), op.Scopes...)
	}

	if hasAnyGoogleScope(status.scopes, op.Scopes) {
		return true, nil
	}

	return false, append([]string(nil), op.Scopes...)
}

func evalWriteOpGrant(op *writeOp, status googleGrantStatus) (authorized bool, missing []string) {
	if !status.connected {
		return false, append([]string(nil), op.Scopes...)
	}

	if hasConfirmedGoogleScope(status.confirmedScopes, op.Scopes) {
		return true, nil
	}

	return false, append([]string(nil), op.Scopes...)
}

func hasAnyGoogleScope(granted, required []string) bool {
	if len(required) == 0 {
		return true
	}

	if len(granted) == 0 {
		return false
	}

	grantedSet := make(map[string]struct{}, len(granted)+2)

	for _, raw := range granted {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}

		grantedSet[s] = struct{}{}

		switch s {
		case "email":
			grantedSet["https://www.googleapis.com/auth/userinfo.email"] = struct{}{}
		case "profile":
			grantedSet["https://www.googleapis.com/auth/userinfo.profile"] = struct{}{}
		}
	}

	for _, req := range required {
		if _, ok := grantedSet[strings.TrimSpace(req)]; ok {
			return true
		}
	}

	return false
}

func (r *toolRegistry) toolWorkitDescribe(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	args, err := decodeToolArgs[struct {
		Account string `json:"account"`
		Query   string `json:"query"`
		Op      string `json:"op"`
		Service string `json:"service"`
		Kind    string `json:"kind"`
		Limit   int    `json:"limit"`
	}](rawArgs)
	if err != nil {
		return nil, err
	}

	if r.catalog == nil {
		return nil, fmt.Errorf("%w: catalog unavailable", errUnknownOperation)
	}

	kind := strings.ToLower(strings.TrimSpace(args.Kind))
	if kind != "" && kind != catalogKindRead && kind != catalogKindWrite {
		return nil, fmt.Errorf("%w: kind must be \"read\" or \"write\"", errInvalidToolArgs)
	}

	canWriteCatalog := r.canAccessWriteCatalog(claims)
	grant := r.resolveGoogleGrantStatus(ctx, claims.TenantKey(), args.Account)

	if opID := strings.TrimSpace(args.Op); opID != "" {
		return r.describeExactOp(opID, kind, canWriteCatalog, grant)
	}

	if kind == catalogKindWrite {
		return r.describeWriteSearch(args.Query, args.Service, args.Limit, canWriteCatalog, grant), nil
	}

	return r.describeReadSearch(ctx, claims, args.Query, args.Service, args.Limit, grant), nil
}

func (r *toolRegistry) describeExactOp(
	opID string,
	kind string,
	canWriteCatalog bool,
	grant googleGrantStatus,
) (any, error) {
	if kind == "" || kind == catalogKindRead {
		if op, ok := r.catalog.lookup(opID); ok {
			return formatReadOpDetail(op, r.catalog.CatalogHash, grant), nil
		}
	}

	if (kind == "" || kind == catalogKindWrite) && canWriteCatalog {
		if wop, ok := r.writeCatalog.lookup(opID); ok {
			return formatWriteOpDetail(wop, r.writeCatalog.CatalogHash, grant), nil
		}
	}

	var suggestions []string

	switch {
	case kind == catalogKindWrite && canWriteCatalog:
		suggestions = r.writeCatalog.closestOps(opID, defaultDescribeLimit)
	case kind == "" && canWriteCatalog:
		suggestions = r.catalog.closestOps(opID, defaultDescribeLimit)
		if len(suggestions) < defaultDescribeLimit {
			suggestions = append(suggestions, r.writeCatalog.closestOps(opID, defaultDescribeLimit-len(suggestions))...)
		}
	default:
		suggestions = r.catalog.closestOps(opID, defaultDescribeLimit)
	}

	return nil, fmt.Errorf("%w: %s (closest permitted ops: %s)", errUnknownOperation, opID, strings.Join(suggestions, ", "))
}

func formatReadOpDetail(op *catalogOp, catalogHash string, grant googleGrantStatus) map[string]any {
	authorized, missing := evalOpGrant(op, grant)

	paging := map[string]any{
		"supported": op.isPaginated(),
	}
	if op.isPaginated() {
		paging["page_token_param"] = op.PageTokenParam
		if op.PageSizeParam != "" {
			paging["page_size_param"] = op.PageSizeParam
		}

		paging["next_page_token_field"] = op.NextPageTokenField
	}

	resp := map[string]any{
		"kind":            catalogKindRead,
		"tool":            toolNameWorkitRead,
		"op":              op.ID,
		"service":         op.Service,
		"version":         op.Version,
		"catalog_hash":    catalogHash,
		"description":     op.Description,
		"http_method":     op.HTTPMethod,
		"params":          op.Params,
		"required_params": op.requiredParamNames(),
		"scopes":          op.Scopes,
		"paging":          paging,
		"supports_fields": op.SupportsFields,
		"example":         op.Example,
		"authorized":      authorized,
	}
	if len(op.RequiredAnyOf) > 0 {
		resp["required_any_of"] = op.RequiredAnyOf
	}

	if op.RequiresFields {
		resp["requires_fields"] = true
	}

	if grant.connected {
		resp["account"] = grant.account
		if !authorized {
			resp["missing_scopes"] = missing
		}
	} else {
		resp["reason"] = grant.reason
		resp["missing_scopes"] = missing
	}

	return resp
}

func formatWriteOpDetail(op *writeOp, catalogHash string, grant googleGrantStatus) map[string]any {
	authorized, missing := evalWriteOpGrant(op, grant)

	resp := map[string]any{
		"kind":            catalogKindWrite,
		"tool":            toolNameWorkitApply,
		"op":              op.ID,
		"service":         op.Service,
		"version":         op.Version,
		"catalog_hash":    catalogHash,
		"description":     op.Description,
		"http_method":     op.HTTPMethod,
		"url_template":    op.urlTemplate(),
		"params":          op.Params,
		"required_params": op.requiredParamNames(),
		"request_ref":     op.RequestRef,
		"response_ref":    op.ResponseRef,
		"body_schema":     op.BodySchema,
		"scopes":          op.Scopes,
		"example":         op.Example,
		"authorized":      authorized,
	}

	if grant.connected {
		resp["account"] = grant.account
		if !authorized {
			resp["missing_scopes"] = missing
			resp["remediation"] = writeScopeRemediationHint(op.Service)
		}
	} else {
		resp["reason"] = grant.reason
		resp["missing_scopes"] = missing
		resp["remediation"] = writeScopeRemediationHint(op.Service)
	}

	return resp
}

func (r *toolRegistry) describeReadSearch(
	ctx context.Context,
	claims TokenClaims,
	query string,
	service string,
	limit int,
	grant googleGrantStatus,
) map[string]any {
	matches, total := r.catalog.search(query, service, limit)
	items := make([]map[string]any, 0, len(matches))

	for _, op := range matches {
		authorized, missing := evalOpGrant(op, grant)

		item := map[string]any{
			"kind":            catalogKindRead,
			"tool":            toolNameWorkitRead,
			"op":              op.ID,
			"service":         op.Service,
			"description":     op.Description,
			"required_params": op.requiredParamNames(),
			"supports_fields": op.SupportsFields,
			"paginated":       op.isPaginated(),
			"authorized":      authorized,
		}
		if len(op.RequiredAnyOf) > 0 {
			item["required_any_of"] = op.RequiredAnyOf
		}

		if op.RequiresFields {
			item["requires_fields"] = true
		}

		if !authorized {
			item["missing_scopes"] = missing
		}

		items = append(items, item)
	}

	out := map[string]any{
		"kind":          catalogKindRead,
		"catalog_hash":  r.catalog.CatalogHash,
		"services":      r.catalog.services,
		"total_matches": total,
		"operations":    items,
	}

	if strings.TrimSpace(query) != "" {
		if dedicated := r.suggestDedicatedTools(mcpProfileFromContext(ctx), claims, query, service); len(dedicated) > 0 {
			out["dedicated_tools"] = dedicated
		}
	}

	if len(items) == 0 {
		out["catalog_coverage"] = workitDescribeCatalogCoverage
		if !r.providerConfigured(ProviderM365) && queryMentionsM365(query) {
			out["note"] = m365NotConfiguredDescribeNote
		}
	}

	if grant.connected {
		out["account"] = grant.account
	} else {
		out["reason"] = grant.reason
	}

	return out
}

func (r *toolRegistry) describeWriteSearch(
	query string,
	service string,
	limit int,
	canWriteCatalog bool,
	grant googleGrantStatus,
) map[string]any {
	if !canWriteCatalog {
		return map[string]any{
			"kind":          catalogKindWrite,
			"total_matches": 0,
			"operations":    []map[string]any{},
		}
	}

	matches, total := r.writeCatalog.search(query, service, limit)
	items := make([]map[string]any, 0, len(matches))

	for _, op := range matches {
		authorized, missing := evalWriteOpGrant(op, grant)

		item := map[string]any{
			"kind":            catalogKindWrite,
			"tool":            toolNameWorkitApply,
			"op":              op.ID,
			"service":         op.Service,
			"description":     op.Description,
			"http_method":     op.HTTPMethod,
			"url_template":    op.urlTemplate(),
			"required_params": op.requiredParamNames(),
			"authorized":      authorized,
		}
		if !authorized {
			item["missing_scopes"] = missing
			item["remediation"] = writeScopeRemediationHint(op.Service)
		}

		items = append(items, item)
	}

	out := map[string]any{
		"kind":          catalogKindWrite,
		"catalog_hash":  r.writeCatalog.CatalogHash,
		"services":      r.writeCatalog.services,
		"total_matches": total,
		"operations":    items,
	}

	if grant.connected {
		out["account"] = grant.account
	} else {
		out["reason"] = grant.reason
	}

	return out
}

type describedDedicatedTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

var dedicatedToolKeywords = map[string][]string{
	"gmail_send":                {"send", "email", "mail", "compose", "reply", "message", "gmail"},
	"calendar_create_event":     {"create", "event", "schedule", "meeting", "invite", "calendar", "book"},
	"workit_docx_inspect":       {"docx", "word", "document", "tracked", "changes", "redline", "inspect", "comments", "revisions"},
	"workit_docx_track_replace": {"docx", "word", "tracked", "changes", "redline", "replace", "edit", "revisions"},
	"workit_artifact_fetch":     {"artifact", "stage", "fetch", "download", "attachment", "docx", "file"},
	"workit_artifact_upload":    {"upload", "artifact", "stage", "save", "drive", "docx", "export"},
	"workit_connection_status":  {"connect", "connection", "link", "status", "doctor", "health", "check", "account", "accounts", "provider", "providers"},
	"workit_connect_provider":   {"connect", "link", "authorize", "oauth", "account", "provider", "login", "setup"},
	"m365_outlook_search":       {"outlook", "m365", "microsoft", "email", "mail", "inbox", "messages", "search"},
	"m365_outlook_get":          {"outlook", "m365", "microsoft", "email", "mail", "message", "get", "read"},
	"m365_calendar_events":      {"outlook", "m365", "microsoft", "calendar", "events", "schedule", "meetings"},
	"m365_calendar_freebusy":    {"outlook", "m365", "microsoft", "calendar", "freebusy", "availability", "free", "busy", "schedule"},
	"gmail_search":              {"gmail", "email", "mail", "inbox", "search", "messages"},
	"gmail_get":                 {"gmail", "email", "mail", "message", "get", "read"},
	"drive_list":                {"drive", "files", "list", "folder"},
	"drive_search":              {"drive", "files", "search", "find"},
	"drive_get":                 {"drive", "file", "metadata", "get"},
	"drive_read":                {"drive", "file", "read", "export", "download", "content"},
	"calendar_list_events":      {"calendar", "events", "list", "schedule", "meetings"},
}

func (r *toolRegistry) suggestDedicatedTools(
	profile string,
	claims TokenClaims,
	query string,
	serviceFilter string,
) []describedDedicatedTool {
	tokens := tokenizeDescribeQuery(query)
	if len(tokens) == 0 {
		return nil
	}

	normQuery := strings.ToLower(strings.TrimSpace(query))
	normService := strings.ToLower(strings.TrimSpace(serviceFilter))

	type scoredTool struct {
		def           mcpToolDefinition
		matchedTokens int
		score         int
	}

	var scored []scoredTool

	maxMatched := 0

	for _, def := range r.defs {
		if def.Name == toolNameWorkitDescribe || def.Name == toolNameWorkitRead || def.Name == toolNameWorkitApply {
			continue
		}

		if profile == mcpProfileCore && !def.Core {
			continue
		}

		if def.Provider != "" && !r.providerConfigured(def.Provider) {
			continue
		}

		if def.IsWrite && r.readOnly {
			continue
		}

		if (def.IsWrite || def.Requires == scopeWrite) && !claims.HasScope(scopeWrite) {
			continue
		}

		if normService != "" && !dedicatedToolMatchesService(def.Name, normService) {
			continue
		}

		matched, score := scoreDedicatedTool(def, normQuery, tokens)
		if matched == 0 || score <= 0 {
			continue
		}

		if matched > maxMatched {
			maxMatched = matched
		}

		scored = append(scored, scoredTool{
			def:           def,
			matchedTokens: matched,
			score:         score,
		})
	}

	if len(scored) == 0 {
		return nil
	}

	minMatched := 1
	if len(tokens) >= 2 && maxMatched >= 2 {
		minMatched = 2
	}

	filtered := make([]scoredTool, 0, len(scored))
	for _, item := range scored {
		if item.matchedTokens >= minMatched {
			filtered = append(filtered, item)
		}
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].matchedTokens != filtered[j].matchedTokens {
			return filtered[i].matchedTokens > filtered[j].matchedTokens
		}

		if filtered[i].score != filtered[j].score {
			return filtered[i].score > filtered[j].score
		}

		return filtered[i].def.Name < filtered[j].def.Name
	})

	if len(filtered) > maxDedicatedToolSuggestions {
		filtered = filtered[:maxDedicatedToolSuggestions]
	}

	out := make([]describedDedicatedTool, 0, len(filtered))
	for _, item := range filtered {
		out = append(out, describedDedicatedTool{
			Name:        item.def.Name,
			Description: item.def.Description,
		})
	}

	return out
}

func scoreDedicatedTool(def mcpToolDefinition, normQuery string, tokens []string) (int, int) {
	nameLower := strings.ToLower(def.Name)
	nameParts := strings.Split(nameLower, "_")
	descLower := strings.ToLower(def.Description)
	descWords := tokenizeRawWords(descLower)
	keywords := dedicatedToolKeywords[def.Name]

	matchedTokens := 0
	score := 0

	if normQuery != "" && (strings.Contains(nameLower, normQuery) || strings.Contains(descLower, normQuery)) {
		score += 5
	}

	for _, tok := range tokens {
		tokenScore := 0

		for _, part := range nameParts {
			if part == tok {
				tokenScore = max(tokenScore, 6)
			} else if len(tok) >= 4 && strings.HasPrefix(part, tok) {
				tokenScore = max(tokenScore, 3)
			}
		}

		for _, kw := range keywords {
			if kw == tok {
				tokenScore = max(tokenScore, 4)
			} else if len(tok) >= 4 && strings.HasPrefix(kw, tok) {
				tokenScore = max(tokenScore, 2)
			}
		}

		if tokenScore == 0 {
			for _, w := range descWords {
				if w == tok {
					tokenScore = 2
					break
				}
			}
		}

		if tokenScore > 0 {
			matchedTokens++
			score += tokenScore
		}
	}

	return matchedTokens, score
}

func dedicatedToolMatchesService(toolName, service string) bool {
	switch service {
	case "gmail":
		return strings.HasPrefix(toolName, "gmail_") || toolName == "workit_artifact_fetch"
	case "drive":
		return strings.HasPrefix(toolName, "drive_") || toolName == "workit_artifact_fetch" || toolName == "workit_artifact_upload"
	case "calendar":
		return strings.HasPrefix(toolName, "calendar_")
	default:
		return strings.HasPrefix(toolName, service+"_")
	}
}

func queryMentionsM365(query string) bool {
	lower := strings.ToLower(strings.TrimSpace(query))
	if lower == "" {
		return false
	}

	if strings.Contains(lower, "microsoft 365") || strings.Contains(lower, "office 365") {
		return true
	}

	for _, tok := range tokenizeRawWords(lower) {
		switch tok {
		case "outlook", "m365", "microsoft", "office365", "o365":
			return true
		}
	}

	return false
}

func tokenizeDescribeQuery(query string) []string {
	raw := tokenizeRawWords(strings.ToLower(query))
	if len(raw) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(raw))
	filtered := make([]string, 0, len(raw))

	for _, tok := range raw {
		if _, dup := seen[tok]; dup {
			continue
		}

		seen[tok] = struct{}{}

		switch tok {
		case "a", "an", "the", "to", "for", "of", "in", "on", "my", "with", "and", "or", "is", "by":
			continue
		default:
			filtered = append(filtered, tok)
		}
	}

	if len(filtered) == 0 {
		return raw
	}

	return filtered
}

func tokenizeRawWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

type preparedReadCall struct {
	index             int
	req               readCallRequest
	op                *catalogOp
	finalURL          string
	argsHash          string
	normFields        string
	explicitPageToken bool
	argsSummary       string
	cursorToken       string
	decodeGmail       bool
	allowedHost       string
	allowedProto      string
}

type preparedWorkitReadContextKey struct{}

type preparedWorkitReadPlan struct {
	account      string
	catalogHash  string
	results      []readCallResult
	dispatchList []preparedReadCall
	envelopeErr  error
}

func withPreparedWorkitRead(ctx context.Context, plan *preparedWorkitReadPlan) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, preparedWorkitReadContextKey{}, plan)
}

func preparedWorkitReadFromContext(ctx context.Context) (*preparedWorkitReadPlan, bool) {
	if ctx == nil {
		return nil, false
	}

	plan, ok := ctx.Value(preparedWorkitReadContextKey{}).(*preparedWorkitReadPlan)

	return plan, ok && plan != nil
}

func (r *toolRegistry) prepareReadBatch(
	calls []readCallRequest,
	tenant TenantKey,
	cred StoredCredential,
	now time.Time,
) ([]readCallResult, []preparedReadCall) {
	results := make([]readCallResult, len(calls))
	dispatchList := make([]preparedReadCall, 0, len(calls))

	for i, call := range calls {
		prep, itemErr := r.prepareReadCall(i, call, tenant, cred, now)
		if itemErr != nil {
			res := readCallResult{
				ID:       call.ID,
				Op:       call.Op,
				Complete: false,
				Error:    itemErr,
			}
			if op, ok := r.catalog.lookup(call.Op); ok {
				res.Source = &readCallSource{Provider: string(ProviderGoogle), Service: op.Service, Version: op.Version}
			}

			results[i] = res

			continue
		}

		dispatchList = append(dispatchList, prep)
	}

	return results, dispatchList
}

func (r *toolRegistry) executePreparedReadBatch(
	ctx context.Context,
	httpClient *http.Client,
	tenant TenantKey,
	account string,
	results []readCallResult,
	dispatchList []preparedReadCall,
) {
	sem := make(chan struct{}, maxConcurrentReads)
	var wg sync.WaitGroup

	for _, prep := range dispatchList {
		wg.Add(1)

		go func(p preparedReadCall) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[p.index] = cancelledReadResult(p)
				return
			}

			results[p.index] = r.executeReadCall(ctx, httpClient, tenant, account, p)
		}(prep)
	}

	wg.Wait()
}

func (r *toolRegistry) toolWorkitRead(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.catalog == nil || r.cursors == nil {
		return nil, fmt.Errorf("%w: read catalog unavailable", errInvalidReadEnvelope)
	}

	tenant := claims.TenantKey().normalized()

	if plan, hasPlan := preparedWorkitReadFromContext(ctx); hasPlan {
		if plan.envelopeErr != nil {
			return nil, plan.envelopeErr
		}

		if len(plan.dispatchList) == 0 {
			return readEnvelopeResponse{
				Account:     plan.account,
				CatalogHash: plan.catalogHash,
				Results:     plan.results,
			}, nil
		}

		exec, hasSealedGrant := resolvedGrantFromContext(ctx)
		if !hasSealedGrant {
			return nil, fmt.Errorf("%w: missing prepared grant execution context", errCustodyOperationDenied)
		}

		for _, prep := range plan.dispatchList {
			if !exec.allowsOperation(prep.req.Op) {
				return nil, fmt.Errorf("%w: %q", errCustodyOperationDenied, prep.req.Op)
			}
		}

		useRes, useErr := r.providers.useGrant(ctx, GrantUseRequest{
			Tenant:        claims.TenantKey(),
			Provider:      ProviderGoogle,
			Account:       plan.account,
			OperationID:   plan.dispatchList[0].req.Op,
			ReadOnly:      true,
			CheckRedirect: r.checkReadRedirect,
		})
		if useErr != nil {
			return nil, useErr
		}

		r.executePreparedReadBatch(ctx, useRes.HTTPClient, tenant, useRes.Account, plan.results, plan.dispatchList)

		return readEnvelopeResponse{
			Account:     useRes.Account,
			CatalogHash: plan.catalogHash,
			Results:     plan.results,
		}, nil
	}

	var env readEnvelopeRequest

	if len(strings.TrimSpace(string(rawArgs))) == 0 {
		return nil, fmt.Errorf("%w: calls is required", errInvalidReadEnvelope)
	}

	if err := json.Unmarshal(rawArgs, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidReadEnvelope, err)
	}

	if len(env.Calls) == 0 || len(env.Calls) > maxWorkitReadCalls {
		return nil, fmt.Errorf("%w: calls must contain between 1 and %d items", errInvalidReadEnvelope, maxWorkitReadCalls)
	}

	seenIDs := make(map[string]struct{}, len(env.Calls))
	for i := range env.Calls {
		env.Calls[i].ID = strings.TrimSpace(env.Calls[i].ID)
		env.Calls[i].Op = strings.TrimSpace(env.Calls[i].Op)

		if env.Calls[i].ID == "" {
			return nil, fmt.Errorf("%w: call at index %d requires non-empty id", errInvalidReadEnvelope, i)
		}

		if _, dup := seenIDs[env.Calls[i].ID]; dup {
			return nil, fmt.Errorf("%w: duplicate call id %q", errInvalidReadEnvelope, env.Calls[i].ID)
		}

		seenIDs[env.Calls[i].ID] = struct{}{}

		if env.Calls[i].Op == "" {
			return nil, fmt.Errorf("%w: call %q requires non-empty op", errInvalidReadEnvelope, env.Calls[i].ID)
		}
	}

	// Resolve caller's Google connection ONCE per envelope (or use consumed sealed grant).
	var (
		cred             StoredCredential
		sealedHTTPClient *http.Client
	)

	if exec, hasSealedGrant := resolvedGrantFromContext(ctx); hasSealedGrant {
		for _, call := range env.Calls {
			if !exec.allowsOperation(call.Op) {
				return nil, fmt.Errorf("%w: %q", errCustodyOperationDenied, call.Op)
			}
		}

		useRes, useErr := r.providers.useGrant(ctx, GrantUseRequest{
			Tenant:        claims.TenantKey(),
			Provider:      ProviderGoogle,
			Account:       env.Account,
			OperationID:   env.Calls[0].Op,
			ReadOnly:      true,
			CheckRedirect: r.checkReadRedirect,
		})
		if useErr != nil {
			return nil, useErr
		}

		sealedHTTPClient = useRes.HTTPClient
		cred = StoredCredential{
			Tenant:          tenant,
			Provider:        ProviderGoogle,
			Account:         useRes.Account,
			Scopes:          cloneStringSlice(useRes.Scopes),
			ConfirmedScopes: cloneStringSlice(exec.confirmedScopes),
		}
	} else {
		var err error

		cred, err = r.providers.resolveCredential(ctx, claims.TenantKey(), ProviderGoogle, env.Account)
		if err != nil {
			return nil, err
		}
	}

	now := r.nowFn().UTC()
	results, dispatchList := r.prepareReadBatch(env.Calls, tenant, cred, now)

	if len(dispatchList) > 0 {
		httpClient := sealedHTTPClient
		if httpClient == nil {
			var clientErr error

			httpClient, clientErr = r.providers.googleReadHTTPClient(ctx, cred, r.checkReadRedirect)
			if clientErr != nil {
				return nil, clientErr
			}
		}

		r.executePreparedReadBatch(ctx, httpClient, tenant, cred.Account, results, dispatchList)
	}

	return readEnvelopeResponse{
		Account:     cred.Account,
		CatalogHash: r.catalog.CatalogHash,
		Results:     results,
	}, nil
}

func (r *toolRegistry) prepareReadCall(
	idx int,
	call readCallRequest,
	tenant TenantKey,
	cred StoredCredential,
	now time.Time,
) (preparedReadCall, *readCallError) {
	op, ok := r.catalog.lookup(call.Op)
	if !ok {
		suggestions := r.catalog.closestOps(call.Op, 5)

		return preparedReadCall{}, &readCallError{
			Code:      "unknown_operation",
			Retryable: false,
			Hint:      "closest permitted ops: " + strings.Join(suggestions, ", "),
		}
	}

	if !hasAnyGoogleScope(cred.Scopes, op.Scopes) {
		return preparedReadCall{}, &readCallError{
			Code:          "insufficient_grant",
			Retryable:     false,
			MissingScopes: append([]string(nil), op.Scopes...),
			Hint:          "connected Google account lacks required scope; connect with workit_connect_provider",
		}
	}

	normFields := strings.TrimSpace(call.Fields)
	effectiveFields := normFields
	explicitPageToken := false

	if normFields == "" && op.RequiresFields {
		return preparedReadCall{}, &readCallError{
			Code:      errCodeMissingRequiredParam,
			Retryable: false,
			Hint:      "missing required top-level \"fields\" projection (for example fields: \"*\" or specific fields)",
		}
	}

	if normFields != "" {
		if !op.SupportsFields {
			return preparedReadCall{}, &readCallError{
				Code:      "field_unavailable",
				Retryable: false,
				Hint:      "operation does not support fields projection",
			}
		}

		if !isValidFieldsSpec(normFields) {
			return preparedReadCall{}, &readCallError{
				Code:      errCodeInvalidArguments,
				Retryable: false,
				Hint:      "fields contains invalid characters or unbalanced parentheses",
			}
		}

		if op.isPaginated() && op.NextPageTokenField != "" {
			explicitPageToken = hasTopLevelField(normFields, op.NextPageTokenField)
			effectiveFields = ensureNextPageTokenField(normFields, op.NextPageTokenField)
		}
	}

	// Validate arguments against catalog schema.
	pathValues, queryValues, canonicalArgs, argErr := validateAndCollectArgs(op, call.Args)
	if argErr != nil {
		return preparedReadCall{}, argErr
	}

	argsHash, hashErr := hashCanonicalArgs(canonicalArgs)
	if hashErr != nil {
		return preparedReadCall{}, &readCallError{
			Code:      errCodeInvalidArguments,
			Retryable: false,
			Hint:      "failed to canonicalize arguments",
		}
	}

	// Validate sealed cursor if provided.
	cursorToken := ""

	if trimmedCursor := strings.TrimSpace(call.Cursor); trimmedCursor != "" {
		if !op.isPaginated() {
			return preparedReadCall{}, &readCallError{
				Code:      errCodeInvalidCursor,
				Retryable: false,
				Hint:      "operation does not support cursor pagination",
			}
		}

		if _, hasRawPT := call.Args[op.PageTokenParam]; hasRawPT {
			return preparedReadCall{}, &readCallError{
				Code:      errCodeInvalidCursor,
				Retryable: false,
				Hint:      "do not supply both cursor and " + op.PageTokenParam,
			}
		}

		sealed, openErr := r.cursors.open(trimmedCursor)
		if openErr != nil {
			return preparedReadCall{}, &readCallError{
				Code:      errCodeInvalidCursor,
				Retryable: false,
				Hint:      "cursor signature or format is invalid",
			}
		}

		if now.Unix() > sealed.Exp {
			return preparedReadCall{}, &readCallError{
				Code:      errCodeInvalidCursor,
				Retryable: false,
				Hint:      "cursor has expired; restart the query from page 1",
			}
		}

		if sealed.Iss != tenant.Issuer || sealed.Sub != tenant.Subject ||
			!strings.EqualFold(sealed.Acct, cred.Account) ||
			sealed.Op != op.ID ||
			sealed.CatalogHash != r.catalog.CatalogHash ||
			sealed.Fields != normFields ||
			sealed.ArgsHash != argsHash {
			return preparedReadCall{}, &readCallError{
				Code:      errCodeInvalidCursor,
				Retryable: false,
				Hint:      "cursor does not match caller, account, operation, args, fields, or catalog version",
			}
		}

		cursorToken = sealed.Tok
		queryValues.Set(op.PageTokenParam, cursorToken)
	}

	if effectiveFields != "" {
		queryValues.Set("fields", effectiveFields)
	}

	finalURL, parsedHost, parsedScheme, buildErr := buildCatalogRequestURL(op, r.providers.googleAPIEndpoint, pathValues, queryValues)
	if buildErr != nil {
		return preparedReadCall{}, &readCallError{
			Code:      errCodeInvalidArguments,
			Retryable: false,
			Hint:      buildErr.Error(),
		}
	}

	decodeGmail := call.Decode == nil || *call.Decode

	return preparedReadCall{
		index:             idx,
		req:               call,
		op:                op,
		finalURL:          finalURL,
		argsHash:          argsHash,
		normFields:        normFields,
		explicitPageToken: explicitPageToken,
		argsSummary:       summarizeArgs(canonicalArgs),
		cursorToken:       cursorToken,
		decodeGmail:       decodeGmail,
		allowedHost:       parsedHost,
		allowedProto:      parsedScheme,
	}, nil
}

func (r *toolRegistry) checkReadRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirectHops {
		return errTooManyRedirects
	}

	if len(via) == 0 || via[0] == nil || via[0].URL == nil || req == nil || req.URL == nil {
		return errDisallowedRedirect
	}

	orig := via[0].URL
	if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Host, orig.Host) {
		return errDisallowedRedirect
	}

	if !isApprovedGoogleHost(req.URL.Host, r.providers.googleAPIEndpoint) {
		return errDisallowedRedirect
	}

	return nil
}

func isApprovedGoogleHost(host, testEndpoint string) bool {
	if strings.TrimSpace(testEndpoint) != "" {
		if u, err := url.Parse(strings.TrimSpace(testEndpoint)); err == nil && u.Host != "" {
			if strings.EqualFold(host, u.Host) {
				return true
			}
		}
	}

	lower := strings.ToLower(strings.TrimSpace(host))

	return lower == "googleapis.com" || strings.HasSuffix(lower, ".googleapis.com")
}

func cancelledReadResult(p preparedReadCall) readCallResult {
	return readCallResult{
		ID:       p.req.ID,
		Op:       p.op.ID,
		Complete: false,
		Source:   &readCallSource{Provider: string(ProviderGoogle), Service: p.op.Service, Version: p.op.Version},
		Error: &readCallError{
			Code:      "cancelled",
			Retryable: true,
			Hint:      "request context cancelled before completion",
		},
	}
}

func (r *toolRegistry) executeReadCall(
	ctx context.Context,
	httpClient *http.Client,
	tenant TenantKey,
	account string,
	p preparedReadCall,
) readCallResult {
	src := &readCallSource{
		Provider: string(ProviderGoogle),
		Service:  p.op.Service,
		Version:  p.op.Version,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.finalURL, nil)
	if err != nil {
		return readCallResult{
			ID:       p.req.ID,
			Op:       p.op.ID,
			Complete: false,
			Source:   src,
			Error: &readCallError{
				Code:      "request_build_error",
				Retryable: false,
				Hint:      "failed to build upstream request",
			},
		}
	}

	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return readCallResult{
			ID:       p.req.ID,
			Op:       p.op.ID,
			Complete: false,
			Source:   src,
			Error:    classifyTransportError(err),
		}
	}

	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReadResponseBytes+1))
	if readErr != nil {
		return readCallResult{
			ID:       p.req.ID,
			Op:       p.op.ID,
			Complete: false,
			Source:   src,
			Error: &readCallError{
				Code:      "upstream_read_error",
				Retryable: true,
				Hint:      "failed to read upstream response body",
			},
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readCallResult{
			ID:       p.req.ID,
			Op:       p.op.ID,
			Complete: false,
			Source:   src,
			Error:    classifyHTTPStatusError(resp.StatusCode, resp.Header, body),
		}
	}

	if len(body) > maxReadResponseBytes {
		sum := sha256.Sum256(body)
		mimeType := normalizeMediaType(resp.Header.Get("Content-Type"))

		if mimeType == "" {
			mimeType = "application/json"
		}

		return readCallResult{
			ID:        p.req.ID,
			Op:        p.op.ID,
			Complete:  false,
			Truncated: true,
			ArtifactRef: &artifactRef{
				Schema:            artifactRefSchema,
				SHA256:            hex.EncodeToString(sum[:]),
				SizeBytesRead:     len(body),
				ExceededCapBytes:  maxReadResponseBytes,
				MimeType:          mimeType,
				SourceOp:          p.op.ID,
				SourceArgsSummary: p.argsSummary,
			},
			Hint:   "response exceeded 512 KiB cap; retry with narrower fields projection or smaller pageSize/maxResults/ranges",
			Source: src,
		}
	}

	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return readCallResult{
			ID:       p.req.ID,
			Op:       p.op.ID,
			Complete: false,
			Source:   src,
			Error: &readCallError{
				Code:      "invalid_upstream_json",
				Retryable: false,
				Hint:      "upstream response was not valid JSON",
			},
		}
	}

	res := readCallResult{
		ID:       p.req.ID,
		Op:       p.op.ID,
		Data:     parsed,
		Complete: true,
		Source:   src,
	}

	dataMap, isObj := parsed.(map[string]any)
	if isObj && p.op.isPaginated() && p.op.NextPageTokenField != "" {
		if rawNext, ok := dataMap[p.op.NextPageTokenField].(string); ok && strings.TrimSpace(rawNext) != "" {
			nextTok := strings.TrimSpace(rawNext)
			if p.cursorToken != "" && nextTok == p.cursorToken {
				res.Complete = false
				res.Error = &readCallError{
					Code:      "cursor_loop",
					Retryable: false,
					Hint:      "upstream returned the same pageToken as the previous page",
				}

				return res
			}

			sealed, sealErr := r.cursors.seal(sealedCursorPayload{
				V:           cursorVersion,
				Iss:         tenant.Issuer,
				Sub:         tenant.Subject,
				Acct:        account,
				Op:          p.op.ID,
				ArgsHash:    p.argsHash,
				Fields:      p.normFields,
				CatalogHash: r.catalog.CatalogHash,
				Tok:         nextTok,
				Exp:         r.nowFn().UTC().Add(cursorTTL).Unix(),
			})
			if sealErr == nil {
				res.NextCursor = sealed
				res.Complete = false

				if !p.explicitPageToken {
					delete(dataMap, p.op.NextPageTokenField)
				}
			}
		}
	}

	if isObj && p.decodeGmail {
		switch p.op.ID {
		case "gmail.users.messages.get":
			if decoded, ok := decodeGmailMapMessage(dataMap); ok {
				res.Decoded = decoded
				if decoded.Truncated {
					res.Truncated = true
					res.Complete = false
					ref := buildGmailDecodedArtifactRef(*decoded, p.op.ID, p.argsSummary)
					res.ArtifactRef = &ref
					res.Hint = gmailDecodeIncompleteHint("message", decoded.Warnings)
				}
			}
		case "gmail.users.threads.get":
			if decoded, ok := decodeGmailMapThread(dataMap); ok {
				res.Decoded = decoded
				if decoded.Truncated {
					res.Truncated = true
					res.Complete = false
					ref := buildGmailThreadArtifactRef(*decoded, p.op.ID, p.argsSummary)
					res.ArtifactRef = &ref
					res.Hint = gmailDecodeIncompleteHint("thread", decoded.Warnings)
				}
			}
		}
	}

	return res
}

func validateAndCollectArgs(
	op *catalogOp,
	rawArgs map[string]any,
) (map[string]string, url.Values, map[string]any, *readCallError) {
	pathVals := make(map[string]string)
	queryVals := url.Values{}
	canonical := make(map[string]any)

	var unknown []string

	for name := range rawArgs {
		if _, ok := op.paramsByName[name]; !ok {
			unknown = append(unknown, name)
		}
	}

	if len(unknown) > 0 {
		sort.Strings(unknown)

		return nil, nil, nil, &readCallError{
			Code:      errCodeInvalidArguments,
			Retryable: false,
			Hint: fmt.Sprintf(
				"unknown parameter(s): %s; valid params: %s",
				strings.Join(unknown, ", "),
				strings.Join(op.validParamNames(), ", "),
			),
		}
	}

	var missing []string
	providedFormatted := make(map[string][]string, len(rawArgs))

	for _, param := range op.Params {
		val, provided := rawArgs[param.Name]

		if param.ServerInjected != "" {
			if provided {
				strVal, ok := val.(string)
				if !ok || strings.TrimSpace(strVal) != param.ServerInjected {
					return nil, nil, nil, &readCallError{
						Code:      errCodeInvalidArguments,
						Retryable: false,
						Hint:      fmt.Sprintf("parameter %q is server-injected as %q and cannot be overridden", param.Name, param.ServerInjected),
					}
				}
			}

			pathVals[param.Name] = param.ServerInjected

			continue
		}

		if !provided {
			if param.Required {
				missing = append(missing, param.Name)
			}

			continue
		}

		formatted, normVal, errHint := coerceParamValues(param, val)
		if errHint != "" {
			return nil, nil, nil, &readCallError{
				Code:      errCodeInvalidArguments,
				Retryable: false,
				Hint:      errHint,
			}
		}

		if param.Required && !param.AllowEmpty && !isNonEmptyParamValue(formatted) {
			missing = append(missing, param.Name)
			continue
		}

		providedFormatted[param.Name] = formatted

		switch param.Location {
		case paramLocPath:
			if len(formatted) != 1 {
				return nil, nil, nil, &readCallError{
					Code:      errCodeInvalidArguments,
					Retryable: false,
					Hint:      fmt.Sprintf("path parameter %q must be a single value", param.Name),
				}
			}

			pathVals[param.Name] = formatted[0]
		case paramLocQuery:
			for _, item := range formatted {
				queryVals.Add(param.Name, item)
			}
		}

		if param.Name != op.PageTokenParam {
			canonical[param.Name] = normVal
		}
	}

	var missingGroups [][]string

	for _, group := range op.RequiredAnyOf {
		satisfied := false

		for _, name := range group {
			if vals, ok := providedFormatted[name]; ok && isNonEmptyParamValue(vals) {
				satisfied = true
				break
			}
		}

		if !satisfied {
			missingGroups = append(missingGroups, group)
		}
	}

	if len(missing) > 0 || len(missingGroups) > 0 {
		return nil, nil, nil, missingRequiredParamError(missing, missingGroups)
	}

	return pathVals, queryVals, canonical, nil
}

func isNonEmptyParamValue(formatted []string) bool {
	if len(formatted) == 0 {
		return false
	}

	for _, v := range formatted {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}

	return false
}

func missingRequiredParamError(missing []string, missingGroups [][]string) *readCallError {
	parts := make([]string, 0, 2)

	if len(missing) > 0 {
		sort.Strings(missing)
		parts = append(parts, "missing required parameter(s): "+strings.Join(missing, ", "))
	}

	if len(missingGroups) > 0 {
		groupHints := make([]string, 0, len(missingGroups))

		for _, group := range missingGroups {
			switch len(group) {
			case 0:
				continue
			case 1:
				groupHints = append(groupHints, group[0])
			default:
				groupHints = append(groupHints, fmt.Sprintf(
					"at least one of [%s] (preferred: %s; alternatives: %s)",
					strings.Join(group, ", "),
					group[0],
					strings.Join(group[1:], ", "),
				))
			}
		}

		parts = append(parts, "missing required parameter group(s): "+strings.Join(groupHints, "; "))
	}

	return &readCallError{
		Code:      errCodeMissingRequiredParam,
		Retryable: false,
		Hint:      strings.Join(parts, "; "),
	}
}

func coerceParamValues(param catalogParam, raw any) ([]string, any, string) {
	if param.Repeated {
		if arr, ok := raw.([]any); ok {
			if len(arr) > maxRepeatedParamValues {
				return nil, nil, fmt.Sprintf("parameter %q exceeds max %d values", param.Name, maxRepeatedParamValues)
			}

			out := make([]string, 0, len(arr))
			for _, elem := range arr {
				s, errHint := formatScalarParam(param, elem)
				if errHint != "" {
					return nil, nil, errHint
				}

				out = append(out, s)
			}

			return out, out, ""
		}

		s, errHint := formatScalarParam(param, raw)
		if errHint != "" {
			return nil, nil, errHint
		}

		return []string{s}, []string{s}, ""
	}

	if _, isArr := raw.([]any); isArr {
		return nil, nil, fmt.Sprintf("parameter %q does not accept an array", param.Name)
	}

	s, errHint := formatScalarParam(param, raw)
	if errHint != "" {
		return nil, nil, errHint
	}

	return []string{s}, s, ""
}

func formatScalarParam(param catalogParam, raw any) (string, string) {
	switch param.Type {
	case paramTypeString:
		s, ok := raw.(string)
		if !ok {
			return "", fmt.Sprintf("parameter %q must be a string", param.Name)
		}

		if len(param.Enum) > 0 && !containsString(param.Enum, s) {
			return "", fmt.Sprintf("parameter %q must be one of: %s", param.Name, strings.Join(param.Enum, ", "))
		}

		return s, ""
	case paramTypeInteger:
		f, ok := raw.(float64)
		if !ok || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
			return "", fmt.Sprintf("parameter %q must be an integer", param.Name)
		}

		return strconv.FormatInt(int64(f), 10), ""
	case paramTypeNumber:
		f, ok := raw.(float64)
		if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
			return "", fmt.Sprintf("parameter %q must be a number", param.Name)
		}

		return strconv.FormatFloat(f, 'f', -1, 64), ""
	case paramTypeBoolean:
		b, ok := raw.(bool)
		if !ok {
			return "", fmt.Sprintf("parameter %q must be a boolean", param.Name)
		}

		return strconv.FormatBool(b), ""
	default:
		s, ok := raw.(string)
		if !ok {
			return "", fmt.Sprintf("parameter %q must be a string", param.Name)
		}

		return s, ""
	}
}

func buildCatalogRequestURL(
	op *catalogOp,
	endpointOverride string,
	pathVals map[string]string,
	queryVals url.Values,
) (string, string, string, error) {
	baseRaw := strings.TrimSpace(op.RootURL)
	if override := strings.TrimSpace(endpointOverride); override != "" {
		baseRaw = override
	}

	baseURL, err := url.Parse(baseRaw)
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" {
		return "", "", "", fmt.Errorf("%w: invalid catalog root_url", errInvalidPathParam)
	}

	expandedPath, err := expandCatalogPath(op, pathVals)
	if err != nil {
		return "", "", "", err
	}

	basePath := strings.TrimRight(baseURL.Path, "/")
	servicePath := strings.Trim(op.ServicePath, "/")
	relPath := strings.TrimLeft(expandedPath, "/")

	var fullEscaped strings.Builder
	if basePath != "" {
		fullEscaped.WriteString(basePath)
	}

	if servicePath != "" {
		fullEscaped.WriteByte('/')
		fullEscaped.WriteString(servicePath)
	}

	fullEscaped.WriteByte('/')
	fullEscaped.WriteString(relPath)

	rawURL := baseURL.Scheme + "://" + baseURL.Host + fullEscaped.String()
	if encoded := queryVals.Encode(); encoded != "" {
		rawURL += "?" + encoded
	}

	return rawURL, baseURL.Host, baseURL.Scheme, nil
}

func expandCatalogPath(op *catalogOp, pathVals map[string]string) (string, error) {
	tmpl := op.Path
	var out strings.Builder

	for len(tmpl) > 0 {
		openIdx := strings.IndexByte(tmpl, '{')
		if openIdx < 0 {
			out.WriteString(tmpl)
			break
		}

		out.WriteString(tmpl[:openIdx])
		tmpl = tmpl[openIdx+1:]

		closeIdx := strings.IndexByte(tmpl, '}')
		if closeIdx < 0 {
			return "", fmt.Errorf("%w: malformed path template", errInvalidPathParam)
		}

		expr := tmpl[:closeIdx]
		tmpl = tmpl[closeIdx+1:]

		reserved := false
		paramName := expr

		if strings.HasPrefix(expr, "+") {
			reserved = true
			paramName = expr[1:]
		}

		val, ok := pathVals[paramName]
		if !ok {
			return "", fmt.Errorf("%w: missing path parameter %q", errInvalidPathParam, paramName)
		}

		escaped, err := escapePathParamValue(op, paramName, val, reserved)
		if err != nil {
			return "", err
		}

		out.WriteString(escaped)
	}

	return out.String(), nil
}

func escapePathParamValue(op *catalogOp, paramName, val string, reserved bool) (string, error) {
	if val == "" {
		return "", fmt.Errorf("%w: path parameter %q cannot be empty", errInvalidPathParam, paramName)
	}

	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: path parameter %q contains control characters", errInvalidPathParam, paramName)
		}
	}

	lower := strings.ToLower(val)
	if strings.Contains(val, "..") ||
		strings.ContainsAny(val, `\?#`) ||
		strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00") {
		return "", fmt.Errorf("%w: path parameter %q contains disallowed path traversal or escape sequence", errInvalidPathParam, paramName)
	}

	if re, hasPattern := op.patternCache[paramName]; hasPattern {
		if !re.MatchString(val) {
			return "", fmt.Errorf("%w: path parameter %q does not match required pattern", errInvalidPathParam, paramName)
		}
	}

	if !reserved {
		if strings.ContainsRune(val, '/') {
			return "", fmt.Errorf("%w: path parameter %q must not contain '/'", errInvalidPathParam, paramName)
		}

		return url.PathEscape(val), nil
	}

	segments := strings.Split(val, "/")
	escapedSegs := make([]string, 0, len(segments))

	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: path parameter %q contains invalid path segment", errInvalidPathParam, paramName)
		}

		escapedSegs = append(escapedSegs, url.PathEscape(seg))
	}

	return strings.Join(escapedSegs, "/"), nil
}

func isValidFieldsSpec(spec string) bool {
	if spec == "" {
		return false
	}

	depth := 0

	for _, r := range spec {
		if r < 0x20 || r == 0x7f {
			return false
		}

		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
		case r == '_' || r == '.' || r == ',' || r == '/' || r == '*' || r == '-' || r == ':' || r == ' ':
		case r == '(':
			depth++
		case r == ')':
			depth--
			if depth < 0 {
				return false
			}
		default:
			return false
		}
	}

	return depth == 0
}

func hasTopLevelField(fields, target string) bool {
	if fields == "" || target == "" {
		return false
	}

	depth := 0
	start := 0

	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				if strings.TrimSpace(fields[start:i]) == target {
					return true
				}

				start = i + 1
			}
		}
	}

	return strings.TrimSpace(fields[start:]) == target
}

func ensureNextPageTokenField(fields, tokenField string) string {
	if hasTopLevelField(fields, tokenField) || hasTopLevelField(fields, "*") {
		return fields
	}

	return tokenField + "," + fields
}

func hashCanonicalArgs(canonical map[string]any) (string, error) {
	if canonical == nil {
		canonical = map[string]any{}
	}

	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("marshal canonical args: %w", err)
	}

	sum := sha256.Sum256(encoded)

	return hex.EncodeToString(sum[:]), nil
}

func summarizeArgs(canonical map[string]any) string {
	if len(canonical) == 0 {
		return ""
	}

	keys := make([]string, 0, len(canonical))
	for k := range canonical {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		switch v := canonical[k].(type) {
		case string:
			parts = append(parts, k+"="+v)
		case []string:
			parts = append(parts, k+"=["+strings.Join(v, ",")+"]")
		default:
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}

	joined := strings.Join(parts, "&")
	if len(joined) > maxArgsSummaryLen {
		joined = joined[:maxArgsSummaryLen-3] + "..."
	}

	return joined
}

func classifyTransportError(err error) *readCallError {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &readCallError{
			Code:      "cancelled",
			Retryable: true,
			Hint:      "request cancelled or timed out",
		}
	}

	if errors.Is(err, errDisallowedRedirect) || errors.Is(err, errTooManyRedirects) {
		return &readCallError{
			Code:      "disallowed_redirect",
			Retryable: false,
			Hint:      err.Error(),
		}
	}

	return &readCallError{
		Code:      "upstream_network_error",
		Retryable: true,
		Hint:      "upstream request failed",
	}
}

func classifyHTTPStatusError(status int, header http.Header, body []byte) *readCallError {
	retryAfter := parseRetryAfterSeconds(header.Get("Retry-After"))
	msg := extractGoogleErrorMessage(body)

	switch {
	case status == http.StatusTooManyRequests:
		if msg == "" {
			msg = "upstream rate limited; retry after backoff"
		}

		return &readCallError{
			Code:          "rate_limited",
			Status:        status,
			Retryable:     true,
			RetryAfterSec: retryAfter,
			Hint:          msg,
		}
	case status >= 500:
		if msg == "" {
			msg = "upstream Google API temporary server error"
		}

		return &readCallError{
			Code:          "upstream_error",
			Status:        status,
			Retryable:     true,
			RetryAfterSec: retryAfter,
			Hint:          msg,
		}
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		if msg == "" {
			msg = "upstream Google API denied authorization"
		}

		return &readCallError{
			Code:      "upstream_auth_error",
			Status:    status,
			Retryable: false,
			Hint:      msg,
		}
	case status == http.StatusNotFound:
		if msg == "" {
			msg = "requested resource was not found"
		}

		return &readCallError{
			Code:      "not_found",
			Status:    status,
			Retryable: false,
			Hint:      msg,
		}
	default:
		if msg == "" {
			msg = fmt.Sprintf("upstream returned HTTP %d", status)
		}

		return &readCallError{
			Code:      "upstream_client_error",
			Status:    status,
			Retryable: false,
			Hint:      msg,
		}
	}
}

func parseRetryAfterSeconds(raw string) *int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs < 0 {
			secs = 0
		}

		return &secs
	}

	if t, err := http.ParseTime(trimmed); err == nil {
		secs := int(math.Ceil(time.Until(t).Seconds()))
		if secs < 0 {
			secs = 0
		}

		return &secs
	}

	return nil
}

func extractGoogleErrorMessage(body []byte) string {
	var envelope struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}

	if err := json.Unmarshal(body, &envelope); err == nil {
		msg := strings.TrimSpace(envelope.Error.Message)
		if msg != "" {
			if len(msg) > maxErrorHintLen {
				msg = strings.TrimSpace(msg[:maxErrorHintLen-3]) + "..."
			}

			return msg
		}
	}

	return ""
}
