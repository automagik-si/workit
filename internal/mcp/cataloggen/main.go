// Command cataloggen compiles the embedded Google Workspace read-only catalog
// from the pinned google.golang.org/api Discovery JSON documents.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	catalogSchemaVersion = "workit.google_read_catalog.v1"
	sdkModulePath        = "google.golang.org/api"

	svcDrive      = "drive"
	svcGmail      = "gmail"
	svcCalendar   = "calendar"
	svcDocs       = "docs"
	svcSheets     = "sheets"
	svcSlides     = "slides"
	svcTasks      = "tasks"
	svcPeople     = "people"
	kwGet         = "get"
	kwList        = "list"
	kwSearch      = "search"
	kwRead        = "read"
	kwMail        = "mail"
	kwACL         = "acl"
	kwContacts    = "contacts"
	kwTasklist    = "tasklist"
	keyFields     = "fields"
	keyPageSize   = "pageSize"
	keyMaxResults = "maxResults"
	keyCalendarID = "calendarId"
	keyQuery      = "query"
	keyArgs       = "args"
	keyFileID     = "fileId"
	keyReadMask   = "readMask"
	kwSharing     = "sharing"
	exPrimary     = "primary"
	exFileID      = "FILE_ID"
	exPersonMask  = "names,emailAddresses"
)

var (
	errMissingAPIDir        = errors.New("cataloggen: could not locate google.golang.org/api module directory")
	errMissingMethod        = errors.New("cataloggen: approved operation missing from discovery doc")
	errNonGETMethod         = errors.New("cataloggen: approved operation is not HTTP GET")
	errNoApprovedScopes     = errors.New("cataloggen: approved operation has no scopes within Workit allowlist")
	errExcludedOperation    = errors.New("cataloggen: operation matches explicit exclusion policy")
	errUnsupportedParamIn   = errors.New("cataloggen: unsupported parameter location")
	errMissingRequiredParam = errors.New("cataloggen: required param overlay references unknown discovery parameter")
	errInvalidRequiredAnyOf = errors.New("cataloggen: invalid required_any_of overlay")
	errInvalidExample       = errors.New("cataloggen: operation example violates compiled parameter contract")
	errInvalidRequiresField = errors.New("cataloggen: requires_fields set on operation that does not support fields")
	errInvalidCatalogKind   = errors.New("cataloggen: unsupported -kind flag (expected read or write)")
)

type serviceSpec struct {
	Service string
	Version string
	RelPath string
}

var coreServices = []serviceSpec{
	{Service: svcDrive, Version: "v3", RelPath: "drive/v3/drive-api.json"},
	{Service: svcGmail, Version: "v1", RelPath: "gmail/v1/gmail-api.json"},
	{Service: svcCalendar, Version: "v3", RelPath: "calendar/v3/calendar-api.json"},
	{Service: svcDocs, Version: "v1", RelPath: "docs/v1/docs-api.json"},
	{Service: svcSheets, Version: "v4", RelPath: "sheets/v4/sheets-api.json"},
	{Service: svcSlides, Version: "v1", RelPath: "slides/v1/slides-api.json"},
	{Service: svcTasks, Version: "v1", RelPath: "tasks/v1/tasks-api.json"},
	{Service: svcPeople, Version: "v1", RelPath: "people/v1/people-api.json"},
}

// approvedScopes lists Workit's declared Google OAuth scopes for the 8 core
// Workspace services (matching internal/googleauth/service.go and readonly_scopes.go).
var approvedScopes = map[string]struct{}{
	"https://www.googleapis.com/auth/drive":                   {},
	"https://www.googleapis.com/auth/drive.readonly":          {},
	"https://www.googleapis.com/auth/drive.file":              {},
	"https://www.googleapis.com/auth/gmail.modify":            {},
	"https://www.googleapis.com/auth/gmail.readonly":          {},
	"https://www.googleapis.com/auth/calendar":                {},
	"https://www.googleapis.com/auth/calendar.readonly":       {},
	"https://www.googleapis.com/auth/documents":               {},
	"https://www.googleapis.com/auth/documents.readonly":      {},
	"https://www.googleapis.com/auth/spreadsheets":            {},
	"https://www.googleapis.com/auth/spreadsheets.readonly":   {},
	"https://www.googleapis.com/auth/presentations":           {},
	"https://www.googleapis.com/auth/presentations.readonly":  {},
	"https://www.googleapis.com/auth/tasks":                   {},
	"https://www.googleapis.com/auth/tasks.readonly":          {},
	"https://www.googleapis.com/auth/contacts":                {},
	"https://www.googleapis.com/auth/contacts.readonly":       {},
	"https://www.googleapis.com/auth/contacts.other.readonly": {},
	"https://www.googleapis.com/auth/directory.readonly":      {},
	"https://www.googleapis.com/auth/userinfo.email":          {},
	"https://www.googleapis.com/auth/userinfo.profile":        {},
}

type opPolicy struct {
	Aliases []string
	Example map[string]any
}

// approvedOps is the explicit, fail-closed allowlist of read-only GET operations
// admitted from the 8 core Workspace Discovery documents.
var approvedOps = map[string]opPolicy{
	// Drive v3
	"drive.about.get": {
		Aliases: []string{svcDrive, "about", "quota", "storage", "user"},
		Example: map[string]any{"op": "drive.about.get", keyFields: "user,storageQuota"},
	},
	"drive.comments.get": {
		Aliases: []string{svcDrive, "comment", "comments", kwGet},
		Example: map[string]any{"op": "drive.comments.get", keyArgs: map[string]any{keyFileID: exFileID, "commentId": "COMMENT_ID"}, keyFields: "id,content,author"},
	},
	"drive.comments.list": {
		Aliases: []string{svcDrive, "comment", "comments", kwList},
		Example: map[string]any{"op": "drive.comments.list", keyArgs: map[string]any{keyFileID: exFileID, keyPageSize: 20}, keyFields: "nextPageToken,comments(id,content,author)"},
	},
	"drive.drives.get": {
		Aliases: []string{svcDrive, "shared drive", "team drive", "drives", kwGet},
		Example: map[string]any{"op": "drive.drives.get", keyArgs: map[string]any{"driveId": "DRIVE_ID"}},
	},
	"drive.drives.list": {
		Aliases: []string{svcDrive, "shared drives", "team drives", "drives", kwList},
		Example: map[string]any{"op": "drive.drives.list", keyArgs: map[string]any{keyPageSize: 20}, keyFields: "nextPageToken,drives(id,name)"},
	},
	"drive.files.get": {
		Aliases: []string{svcDrive, "file", "metadata", kwGet, "drive_get"},
		Example: map[string]any{"op": "drive.files.get", keyArgs: map[string]any{keyFileID: exFileID}, keyFields: "id,name,mimeType,modifiedTime,webViewLink"},
	},
	"drive.files.list": {
		Aliases: []string{svcDrive, "files", kwSearch, kwList, "ls", "drive_list", "drive_search"},
		Example: map[string]any{"op": "drive.files.list", keyArgs: map[string]any{"q": "trashed = false", keyPageSize: 20}, keyFields: "nextPageToken,files(id,name,mimeType,modifiedTime)"},
	},
	"drive.permissions.get": {
		Aliases: []string{svcDrive, "permission", kwSharing, kwACL, kwGet},
		Example: map[string]any{"op": "drive.permissions.get", keyArgs: map[string]any{keyFileID: exFileID, "permissionId": "PERM_ID"}},
	},
	"drive.permissions.list": {
		Aliases: []string{svcDrive, "permissions", kwSharing, kwACL, kwList},
		Example: map[string]any{"op": "drive.permissions.list", keyArgs: map[string]any{keyFileID: exFileID}, keyFields: "nextPageToken,permissions(id,role,type,emailAddress)"},
	},
	"drive.replies.get": {
		Aliases: []string{svcDrive, "reply", "comment reply", kwGet},
		Example: map[string]any{"op": "drive.replies.get", keyArgs: map[string]any{keyFileID: exFileID, "commentId": "COMMENT_ID", "replyId": "REPLY_ID"}, keyFields: "id,content,author"},
	},
	"drive.replies.list": {
		Aliases: []string{svcDrive, "replies", "comment replies", kwList},
		Example: map[string]any{"op": "drive.replies.list", keyArgs: map[string]any{keyFileID: exFileID, "commentId": "COMMENT_ID"}, keyFields: "nextPageToken,replies(id,content,author)"},
	},
	"drive.revisions.get": {
		Aliases: []string{svcDrive, "revision", "version", "history", kwGet},
		Example: map[string]any{"op": "drive.revisions.get", keyArgs: map[string]any{keyFileID: exFileID, "revisionId": "REV_ID"}},
	},
	"drive.revisions.list": {
		Aliases: []string{svcDrive, "revisions", "versions", "history", kwList},
		Example: map[string]any{"op": "drive.revisions.list", keyArgs: map[string]any{keyFileID: exFileID}, keyFields: "nextPageToken,revisions(id,modifiedTime,mimeType)"},
	},

	// Gmail v1
	"gmail.users.drafts.get": {
		Aliases: []string{svcGmail, kwMail, "draft", kwGet},
		Example: map[string]any{"op": "gmail.users.drafts.get", keyArgs: map[string]any{"id": "DRAFT_ID", "format": "full"}},
	},
	"gmail.users.drafts.list": {
		Aliases: []string{svcGmail, kwMail, "drafts", kwList},
		Example: map[string]any{"op": "gmail.users.drafts.list", keyArgs: map[string]any{keyMaxResults: 10}},
	},
	"gmail.users.getProfile": {
		Aliases: []string{svcGmail, kwMail, "profile", "account", "email"},
		Example: map[string]any{"op": "gmail.users.getProfile"},
	},
	"gmail.users.history.list": {
		Aliases: []string{svcGmail, kwMail, "history", "changes", "sync"},
		Example: map[string]any{"op": "gmail.users.history.list", keyArgs: map[string]any{"startHistoryId": "12345", keyMaxResults: 20}},
	},
	"gmail.users.labels.get": {
		Aliases: []string{svcGmail, kwMail, "label", "folder", kwGet},
		Example: map[string]any{"op": "gmail.users.labels.get", keyArgs: map[string]any{"id": "INBOX"}},
	},
	"gmail.users.labels.list": {
		Aliases: []string{svcGmail, kwMail, "labels", "folders", kwList},
		Example: map[string]any{"op": "gmail.users.labels.list"},
	},
	"gmail.users.messages.attachments.get": {
		Aliases: []string{svcGmail, kwMail, "attachment", kwGet},
		Example: map[string]any{"op": "gmail.users.messages.attachments.get", keyArgs: map[string]any{"messageId": "MSG_ID", "id": "ATTACHMENT_ID"}},
	},
	"gmail.users.messages.get": {
		Aliases: []string{svcGmail, kwMail, "message", "email", kwRead, kwGet, "gmail_get"},
		Example: map[string]any{"op": "gmail.users.messages.get", keyArgs: map[string]any{"id": "MSG_ID", "format": "full"}, "decode": true},
	},
	"gmail.users.messages.list": {
		Aliases: []string{svcGmail, kwMail, "messages", "emails", kwSearch, "inbox", kwList, "gmail_search"},
		Example: map[string]any{"op": "gmail.users.messages.list", keyArgs: map[string]any{"q": "newer_than:7d", keyMaxResults: 10}, keyFields: "nextPageToken,messages(id,threadId)"},
	},
	"gmail.users.threads.get": {
		Aliases: []string{svcGmail, kwMail, "thread", "conversation", kwGet},
		Example: map[string]any{"op": "gmail.users.threads.get", keyArgs: map[string]any{"id": "THREAD_ID", "format": "full"}, "decode": true},
	},
	"gmail.users.threads.list": {
		Aliases: []string{svcGmail, kwMail, "threads", "conversations", kwSearch, kwList},
		Example: map[string]any{"op": "gmail.users.threads.list", keyArgs: map[string]any{"q": "in:inbox", keyMaxResults: 10}},
	},

	// Calendar v3
	"calendar.acl.get": {
		Aliases: []string{svcCalendar, kwACL, "permission", kwSharing, kwGet},
		Example: map[string]any{"op": "calendar.acl.get", keyArgs: map[string]any{keyCalendarID: exPrimary, "ruleId": "RULE_ID"}},
	},
	"calendar.acl.list": {
		Aliases: []string{svcCalendar, kwACL, "permissions", kwSharing, kwList},
		Example: map[string]any{"op": "calendar.acl.list", keyArgs: map[string]any{keyCalendarID: exPrimary}},
	},
	"calendar.calendarList.get": {
		Aliases: []string{svcCalendar, "calendarList", kwGet},
		Example: map[string]any{"op": "calendar.calendarList.get", keyArgs: map[string]any{keyCalendarID: exPrimary}},
	},
	"calendar.calendarList.list": {
		Aliases: []string{svcCalendar, "calendars", "calendarList", kwList},
		Example: map[string]any{"op": "calendar.calendarList.list", keyFields: "nextPageToken,items(id,summary,primary,timeZone)"},
	},
	"calendar.calendars.get": {
		Aliases: []string{svcCalendar, "metadata", kwGet},
		Example: map[string]any{"op": "calendar.calendars.get", keyArgs: map[string]any{keyCalendarID: exPrimary}},
	},
	"calendar.events.get": {
		Aliases: []string{svcCalendar, "event", "meeting", kwGet},
		Example: map[string]any{"op": "calendar.events.get", keyArgs: map[string]any{keyCalendarID: exPrimary, "eventId": "EVENT_ID"}},
	},
	"calendar.events.instances": {
		Aliases: []string{svcCalendar, "event", "recurring", "instances", kwList},
		Example: map[string]any{"op": "calendar.events.instances", keyArgs: map[string]any{keyCalendarID: exPrimary, "eventId": "EVENT_ID", keyMaxResults: 10}},
	},
	"calendar.events.list": {
		Aliases: []string{svcCalendar, "events", "meetings", "schedule", "agenda", kwList, "calendar_list_events"},
		Example: map[string]any{"op": "calendar.events.list", keyArgs: map[string]any{keyCalendarID: exPrimary, "singleEvents": true, keyMaxResults: 10}, keyFields: "nextPageToken,items(id,summary,start,end)"},
	},

	// Docs v1
	"docs.documents.get": {
		Aliases: []string{svcDocs, "doc", "document", "google doc", kwRead, kwGet},
		Example: map[string]any{"op": "docs.documents.get", keyArgs: map[string]any{"documentId": "DOC_ID"}, keyFields: "documentId,title,body/content"},
	},

	// Sheets v4
	"sheets.spreadsheets.get": {
		Aliases: []string{svcSheets, "spreadsheet", "workbook", "tabs", "metadata", kwGet},
		Example: map[string]any{"op": "sheets.spreadsheets.get", keyArgs: map[string]any{"spreadsheetId": "SHEET_ID"}, keyFields: "spreadsheetId,properties/title,sheets/properties"},
	},
	"sheets.spreadsheets.values.batchGet": {
		Aliases: []string{svcSheets, "spreadsheet", "values", "ranges", "batch", "cells", kwRead},
		Example: map[string]any{"op": "sheets.spreadsheets.values.batchGet", keyArgs: map[string]any{"spreadsheetId": "SHEET_ID", "ranges": []string{"Sheet1!A1:D10"}}},
	},
	"sheets.spreadsheets.values.get": {
		Aliases: []string{svcSheets, "spreadsheet", "values", "range", "cells", kwRead, kwGet},
		Example: map[string]any{"op": "sheets.spreadsheets.values.get", keyArgs: map[string]any{"spreadsheetId": "SHEET_ID", "range": "Sheet1!A1:D10"}},
	},

	// Slides v1
	"slides.presentations.get": {
		Aliases: []string{svcSlides, "presentation", "deck", kwRead, kwGet},
		Example: map[string]any{"op": "slides.presentations.get", keyArgs: map[string]any{"presentationId": "PRESENTATION_ID"}, keyFields: "presentationId,title,slides(objectId)"},
	},
	"slides.presentations.pages.get": {
		Aliases: []string{svcSlides, "slide", "page", kwGet},
		Example: map[string]any{"op": "slides.presentations.pages.get", keyArgs: map[string]any{"presentationId": "PRESENTATION_ID", "pageObjectId": "PAGE_ID"}},
	},

	// Tasks v1
	"tasks.tasklists.get": {
		Aliases: []string{svcTasks, kwTasklist, "todo list", kwGet},
		Example: map[string]any{"op": "tasks.tasklists.get", keyArgs: map[string]any{kwTasklist: "@default"}},
	},
	"tasks.tasklists.list": {
		Aliases: []string{svcTasks, "tasklists", "todo lists", kwList},
		Example: map[string]any{"op": "tasks.tasklists.list", keyArgs: map[string]any{keyMaxResults: 20}},
	},
	"tasks.tasks.get": {
		Aliases: []string{svcTasks, "task", "todo", kwGet},
		Example: map[string]any{"op": "tasks.tasks.get", keyArgs: map[string]any{kwTasklist: "@default", "task": "TASK_ID"}},
	},
	"tasks.tasks.list": {
		Aliases: []string{svcTasks, "task", "todo", "todos", kwList},
		Example: map[string]any{"op": "tasks.tasks.list", keyArgs: map[string]any{kwTasklist: "@default", keyMaxResults: 20}},
	},

	// People v1
	"people.contactGroups.get": {
		Aliases: []string{svcPeople, kwContacts, "group", "contact group", kwGet},
		Example: map[string]any{"op": "people.contactGroups.get", keyArgs: map[string]any{"resourceName": "contactGroups/myContacts"}},
	},
	"people.contactGroups.list": {
		Aliases: []string{svcPeople, kwContacts, "groups", "contact groups", kwList},
		Example: map[string]any{"op": "people.contactGroups.list", keyArgs: map[string]any{keyPageSize: 20}},
	},
	"people.otherContacts.list": {
		Aliases: []string{svcPeople, "other contacts", kwContacts, kwList},
		Example: map[string]any{"op": "people.otherContacts.list", keyArgs: map[string]any{keyReadMask: exPersonMask, keyPageSize: 20}},
	},
	"people.otherContacts.search": {
		Aliases: []string{svcPeople, "other contacts", kwContacts, kwSearch},
		Example: map[string]any{"op": "people.otherContacts.search", keyArgs: map[string]any{keyQuery: "alice", keyReadMask: exPersonMask}},
	},
	"people.people.connections.list": {
		Aliases: []string{svcPeople, kwContacts, "connections", "address book", kwList},
		Example: map[string]any{"op": "people.people.connections.list", keyArgs: map[string]any{"resourceName": "people/me", "personFields": exPersonMask, keyPageSize: 20}},
	},
	"people.people.get": {
		Aliases: []string{svcPeople, "person", "contact", "profile", kwGet},
		Example: map[string]any{"op": "people.people.get", keyArgs: map[string]any{"resourceName": "people/me", "personFields": exPersonMask}},
	},
	"people.people.listDirectoryPeople": {
		Aliases: []string{svcPeople, "directory", "org", "employees", kwList},
		Example: map[string]any{"op": "people.people.listDirectoryPeople", keyArgs: map[string]any{keyReadMask: exPersonMask, "sources": []string{"DIRECTORY_SOURCE_TYPE_DOMAIN_PROFILE"}, keyPageSize: 20}},
	},
	"people.people.searchContacts": {
		Aliases: []string{svcPeople, kwContacts, kwSearch, "find"},
		Example: map[string]any{"op": "people.people.searchContacts", keyArgs: map[string]any{keyQuery: "alice", keyReadMask: exPersonMask, keyPageSize: 10}},
	},
	"people.people.searchDirectoryPeople": {
		Aliases: []string{svcPeople, "directory", "org", "employees", kwSearch},
		Example: map[string]any{"op": "people.people.searchDirectoryPeople", keyArgs: map[string]any{keyQuery: "alice", keyReadMask: exPersonMask, "sources": []string{"DIRECTORY_SOURCE_TYPE_DOMAIN_PROFILE"}}},
	},
}

// opRequiredParams marks query parameters that Google's Discovery JSON
// describes as required at runtime while omitting `"required": true`.
var opRequiredParams = map[string]map[string]struct{}{
	"gmail.users.history.list": {
		"startHistoryId": {},
	},
	"people.otherContacts.list": {
		keyReadMask: {},
	},
	"people.otherContacts.search": {
		keyQuery:    {},
		keyReadMask: {},
	},
	"people.people.listDirectoryPeople": {
		keyReadMask: {},
		"sources":   {},
	},
	"people.people.searchContacts": {
		keyQuery:    {},
		keyReadMask: {},
	},
	"people.people.searchDirectoryPeople": {
		keyQuery:    {},
		keyReadMask: {},
		"sources":   {},
	},
	"sheets.spreadsheets.values.batchGet": {
		"ranges": {},
	},
}

// opRequiredAnyOf declares parameter groups where at least one parameter must
// be supplied and non-empty at runtime. Within each group, the preferred
// non-deprecated parameter is listed first.
var opRequiredAnyOf = map[string][][]string{
	"people.people.connections.list": {
		{"personFields", "requestMask.includeField"},
	},
	"people.people.get": {
		{"personFields", "requestMask.includeField"},
	},
}

// opRequiresFields marks operations where Google's API rejects HTTP 400 when
// the top-level `fields` partial-response parameter is omitted at runtime.
var opRequiresFields = map[string]bool{
	"drive.about.get":     true,
	"drive.comments.get":  true,
	"drive.comments.list": true,
	"drive.replies.get":   true,
	"drive.replies.list":  true,
}

// opAllowEmptyParams marks required string query parameters where an explicit
// empty string is valid per Google API documentation (for example People API
// cache warmup requests with query="").
var opAllowEmptyParams = map[string]map[string]struct{}{
	"people.otherContacts.search":  {keyQuery: {}},
	"people.people.searchContacts": {keyQuery: {}},
}

// Discovery document JSON structs (Google Discovery format uses camelCase keys).
type discoveryDoc struct {
	Name        string                       `json:"name"`
	Version     string                       `json:"version"`
	RootURL     string                       `json:"rootUrl"`     //nolint:tagliatelle // Google Discovery schema.
	ServicePath string                       `json:"servicePath"` //nolint:tagliatelle // Google Discovery schema.
	Parameters  map[string]discoveryParam    `json:"parameters"`
	Resources   map[string]discoveryResource `json:"resources"`
	Methods     map[string]discoveryMethod   `json:"methods"`
	Schemas     map[string]discoverySchema   `json:"schemas"`
}

type discoveryResource struct {
	Resources map[string]discoveryResource `json:"resources"`
	Methods   map[string]discoveryMethod   `json:"methods"`
}

type discoveryMethod struct {
	ID                  string                    `json:"id"`
	Path                string                    `json:"path"`
	HTTPMethod          string                    `json:"httpMethod"` //nolint:tagliatelle // Google Discovery schema.
	Description         string                    `json:"description"`
	Parameters          map[string]discoveryParam `json:"parameters"`
	Scopes              []string                  `json:"scopes"`
	SupportsMediaUpload bool                      `json:"supportsMediaUpload"` //nolint:tagliatelle // Google Discovery schema.
	Request             *discoverySchemaRef       `json:"request"`
	Response            *discoverySchemaRef       `json:"response"`
}

type discoverySchemaRef struct {
	Ref string `json:"$ref"`
}

type discoverySchema struct {
	Properties map[string]json.RawMessage `json:"properties"`
}

type discoveryParam struct {
	Location    string   `json:"location"`
	Type        string   `json:"type"`
	Required    bool     `json:"required"`
	Repeated    bool     `json:"repeated"`
	Enum        []string `json:"enum"`
	Default     string   `json:"default"`
	Pattern     string   `json:"pattern"`
	Description string   `json:"description"`
}

// Compiled catalog output structs (strict snake_case JSON).
type compiledCatalog struct {
	SchemaVersion string              `json:"schema_version"`
	SDKModule     string              `json:"sdk_module"`
	SDKVersion    string              `json:"sdk_version"`
	CatalogHash   string              `json:"catalog_hash"`
	Operations    []compiledOperation `json:"operations"`
}

type compiledOperation struct {
	ID                 string          `json:"id"`
	Service            string          `json:"service"`
	Version            string          `json:"version"`
	Description        string          `json:"description"`
	RootURL            string          `json:"root_url"`
	ServicePath        string          `json:"service_path"`
	Path               string          `json:"path"`
	HTTPMethod         string          `json:"http_method"`
	Params             []compiledParam `json:"params"`
	RequiredAnyOf      [][]string      `json:"required_any_of,omitempty"`
	Scopes             []string        `json:"scopes"`
	PageTokenParam     string          `json:"page_token_param,omitempty"`
	PageSizeParam      string          `json:"page_size_param,omitempty"`
	NextPageTokenField string          `json:"next_page_token_field,omitempty"`
	SupportsFields     bool            `json:"supports_fields"`
	RequiresFields     bool            `json:"requires_fields,omitempty"`
	Aliases            []string        `json:"aliases,omitempty"`
	Example            map[string]any  `json:"example,omitempty"`
}

type compiledParam struct {
	Name           string   `json:"name"`
	Location       string   `json:"location"`
	Type           string   `json:"type"`
	Required       bool     `json:"required,omitempty"`
	AllowEmpty     bool     `json:"allow_empty,omitempty"`
	Repeated       bool     `json:"repeated,omitempty"`
	Enum           []string `json:"enum,omitempty"`
	Default        string   `json:"default,omitempty"`
	Pattern        string   `json:"pattern,omitempty"`
	Description    string   `json:"description,omitempty"`
	ServerInjected string   `json:"server_injected,omitempty"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("cataloggen", flag.ContinueOnError)
	kind := fs.String("kind", kwRead, "catalog kind to compile (read or write)")
	outPath := fs.String("out", "catalog_google.json", "output JSON file path")
	apiDir := fs.String("api-dir", "", "optional override path to google.golang.org/api module directory")
	sdkVersion := fs.String("sdk-version", "", "optional override for google.golang.org/api module version")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	resolvedKind := strings.ToLower(strings.TrimSpace(*kind))
	if resolvedKind != kwRead && resolvedKind != "write" {
		return fmt.Errorf("%w: %q", errInvalidCatalogKind, *kind)
	}

	resolvedDir := strings.TrimSpace(*apiDir)
	resolvedVer := strings.TrimSpace(*sdkVersion)

	if resolvedDir == "" || resolvedVer == "" {
		modDir, modVer, err := resolveSDKModule(context.Background())
		if err != nil {
			return err
		}

		if resolvedDir == "" {
			resolvedDir = modDir
		}

		if resolvedVer == "" {
			resolvedVer = modVer
		}
	}

	var (
		raw []byte
		err error
	)

	if resolvedKind == "write" {
		raw, err = generateWriteCatalog(resolvedDir, resolvedVer)
	} else {
		raw, err = generateCatalog(resolvedDir, resolvedVer)
	}

	if err != nil {
		return err
	}

	if err := os.WriteFile(*outPath, raw, 0o644); err != nil { //nolint:gosec // Generated non-secret embedded catalog file.
		return fmt.Errorf("write catalog %s: %w", *outPath, err)
	}

	return nil
}

func resolveSDKModule(ctx context.Context) (string, string, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}\n{{.Version}}", sdkModulePath)

	out, err := cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", errMissingAPIDir, err)
	}

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) == "" {
		return "", "", errMissingAPIDir
	}

	return strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1]), nil
}

type discoveredMethodEntry struct {
	spec   serviceSpec
	doc    discoveryDoc
	method discoveryMethod
}

func loadDiscoveryMethods(apiDir string) (map[string]discoveredMethodEntry, error) {
	discovered := make(map[string]discoveredMethodEntry)

	for _, spec := range coreServices {
		fullPath := filepath.Join(apiDir, filepath.FromSlash(spec.RelPath))

		rawDoc, err := os.ReadFile(fullPath) //nolint:gosec // Reads pinned Discovery JSON from module cache at build time.
		if err != nil {
			return nil, fmt.Errorf("read discovery %s: %w", spec.RelPath, err)
		}

		var doc discoveryDoc
		if err := json.Unmarshal(rawDoc, &doc); err != nil {
			return nil, fmt.Errorf("decode discovery %s: %w", spec.RelPath, err)
		}

		methods := collectMethods(doc.Methods, doc.Resources)
		for _, m := range methods {
			discovered[m.ID] = discoveredMethodEntry{spec: spec, doc: doc, method: m}
		}
	}

	return discovered, nil
}

func generateCatalog(apiDir, sdkVersion string) ([]byte, error) {
	discovered, err := loadDiscoveryMethods(apiDir)
	if err != nil {
		return nil, err
	}

	opIDs := make([]string, 0, len(approvedOps))
	for id := range approvedOps {
		opIDs = append(opIDs, id)
	}

	sort.Strings(opIDs)

	ops := make([]compiledOperation, 0, len(opIDs))

	for _, id := range opIDs {
		if isExplicitlyExcluded(id) {
			return nil, fmt.Errorf("%w: %s", errExcludedOperation, id)
		}

		entry, ok := discovered[id]
		if !ok {
			return nil, fmt.Errorf("%w: %s", errMissingMethod, id)
		}

		op, err := compileOperation(entry.spec, entry.doc, entry.method, approvedOps[id])
		if err != nil {
			return nil, err
		}

		ops = append(ops, op)
	}

	cat := compiledCatalog{
		SchemaVersion: catalogSchemaVersion,
		SDKModule:     sdkModulePath,
		SDKVersion:    sdkVersion,
		Operations:    ops,
	}

	hash, err := computeCanonicalHash(cat)
	if err != nil {
		return nil, err
	}

	cat.CatalogHash = hash

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(cat); err != nil {
		return nil, fmt.Errorf("encode catalog: %w", err)
	}

	return buf.Bytes(), nil
}

func isExplicitlyExcluded(opID string) bool {
	if strings.HasPrefix(opID, "gmail.users.settings.") {
		return true
	}

	if strings.HasSuffix(opID, ".watch") || strings.HasSuffix(opID, ".stop") {
		return true
	}

	return false
}

func collectMethods(methods map[string]discoveryMethod, resources map[string]discoveryResource) []discoveryMethod {
	out := make([]discoveryMethod, 0, len(methods))
	for _, m := range methods {
		out = append(out, m)
	}

	for _, res := range resources {
		out = append(out, collectMethods(res.Methods, res.Resources)...)
	}

	return out
}

func compileOperation(
	spec serviceSpec,
	doc discoveryDoc,
	m discoveryMethod,
	policy opPolicy,
) (compiledOperation, error) {
	if !strings.EqualFold(strings.TrimSpace(m.HTTPMethod), "GET") {
		return compiledOperation{}, fmt.Errorf("%w: %s (%s)", errNonGETMethod, m.ID, m.HTTPMethod)
	}

	if m.SupportsMediaUpload {
		return compiledOperation{}, fmt.Errorf("%w: %s supports media upload", errExcludedOperation, m.ID)
	}

	scopes := filterApprovedScopes(m.Scopes)
	if len(scopes) == 0 {
		return compiledOperation{}, fmt.Errorf("%w: %s", errNoApprovedScopes, m.ID)
	}

	params, err := compileParams(spec.Service, m.ID, m.Parameters)
	if err != nil {
		return compiledOperation{}, fmt.Errorf("compile params for %s: %w", m.ID, err)
	}

	pageTokenParam := ""
	pageSizeParam := ""
	nextPageTokenField := ""

	if _, hasPT := m.Parameters["pageToken"]; hasPT {
		pageTokenParam = "pageToken"
		nextPageTokenField = "nextPageToken"
	}

	if _, hasPS := m.Parameters[keyPageSize]; hasPS {
		pageSizeParam = keyPageSize
	} else if _, hasMR := m.Parameters[keyMaxResults]; hasMR {
		pageSizeParam = keyMaxResults
	}

	_, supportsFields := doc.Parameters[keyFields]
	requiresFields := opRequiresFields[m.ID]

	if requiresFields && !supportsFields {
		return compiledOperation{}, fmt.Errorf("%w: %s", errInvalidRequiresField, m.ID)
	}

	requiredAnyOf, err := compileRequiredAnyOf(m.ID, params)
	if err != nil {
		return compiledOperation{}, err
	}

	aliases := append([]string(nil), policy.Aliases...)
	sort.Strings(aliases)

	compiled := compiledOperation{
		ID:                 m.ID,
		Service:            spec.Service,
		Version:            spec.Version,
		Description:        compactDescription(m.Description),
		RootURL:            doc.RootURL,
		ServicePath:        doc.ServicePath,
		Path:               m.Path,
		HTTPMethod:         "GET",
		Params:             params,
		RequiredAnyOf:      requiredAnyOf,
		Scopes:             scopes,
		PageTokenParam:     pageTokenParam,
		PageSizeParam:      pageSizeParam,
		NextPageTokenField: nextPageTokenField,
		SupportsFields:     supportsFields,
		RequiresFields:     requiresFields,
		Aliases:            aliases,
		Example:            policy.Example,
	}

	if err := validateCompiledExample(compiled); err != nil {
		return compiledOperation{}, err
	}

	return compiled, nil
}

func filterApprovedScopes(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))

	for _, s := range raw {
		s = strings.TrimSpace(s)
		if _, ok := approvedScopes[s]; !ok {
			continue
		}

		if _, dup := seen[s]; dup {
			continue
		}

		seen[s] = struct{}{}
		out = append(out, s)
	}

	sort.Strings(out)

	return out
}

func compileParams(service, opID string, raw map[string]discoveryParam) ([]compiledParam, error) {
	requiredOverlay := opRequiredParams[opID]
	for reqName := range requiredOverlay {
		if _, exists := raw[reqName]; !exists {
			return nil, fmt.Errorf("%w: %s.%s", errMissingRequiredParam, opID, reqName)
		}
	}

	allowEmptyOverlay := opAllowEmptyParams[opID]
	for emptyName := range allowEmptyOverlay {
		if _, exists := raw[emptyName]; !exists {
			return nil, fmt.Errorf("%w: %s.%s", errMissingRequiredParam, opID, emptyName)
		}
	}

	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}

	sort.Strings(names)

	out := make([]compiledParam, 0, len(names))

	for _, name := range names {
		p := raw[name]
		loc := strings.ToLower(strings.TrimSpace(p.Location))

		if loc != "path" && loc != "query" {
			return nil, fmt.Errorf("%w: %s (%q)", errUnsupportedParamIn, name, p.Location)
		}

		paramType := strings.ToLower(strings.TrimSpace(p.Type))
		if paramType == "" {
			paramType = "string"
		}

		required := p.Required
		if _, forced := requiredOverlay[name]; forced {
			required = true
		}

		_, allowEmpty := allowEmptyOverlay[name]

		cp := compiledParam{
			Name:        name,
			Location:    loc,
			Type:        paramType,
			Required:    required,
			AllowEmpty:  allowEmpty,
			Repeated:    p.Repeated,
			Enum:        append([]string(nil), p.Enum...),
			Default:     strings.TrimSpace(p.Default),
			Pattern:     strings.TrimSpace(p.Pattern),
			Description: compactDescription(p.Description),
		}

		if service == svcGmail && name == "userId" && loc == "path" {
			cp.ServerInjected = "me"
			cp.Required = false
		}

		out = append(out, cp)
	}

	return out, nil
}

func compileRequiredAnyOf(opID string, params []compiledParam) ([][]string, error) {
	rawGroups := opRequiredAnyOf[opID]
	if len(rawGroups) == 0 {
		return nil, nil
	}

	byName := make(map[string]compiledParam, len(params))
	for _, p := range params {
		byName[p.Name] = p
	}

	out := make([][]string, 0, len(rawGroups))

	for _, rawGroup := range rawGroups {
		if len(rawGroup) == 0 {
			return nil, fmt.Errorf("%w: empty group on %s", errInvalidRequiredAnyOf, opID)
		}

		seen := make(map[string]struct{}, len(rawGroup))
		group := make([]string, 0, len(rawGroup))

		for _, rawName := range rawGroup {
			name := strings.TrimSpace(rawName)

			param, exists := byName[name]
			if !exists {
				return nil, fmt.Errorf("%w: unknown parameter %s.%s", errInvalidRequiredAnyOf, opID, name)
			}

			if param.ServerInjected != "" || param.Required {
				return nil, fmt.Errorf("%w: parameter %s.%s is already required or server-injected", errInvalidRequiredAnyOf, opID, name)
			}

			if _, dup := seen[name]; dup {
				continue
			}

			seen[name] = struct{}{}
			group = append(group, name)
		}

		out = append(out, group)
	}

	// Sort groups deterministically while preserving preferred-first parameter
	// ordering inside each group.
	sort.Slice(out, func(i, j int) bool {
		return strings.Join(out[i], "\x00") < strings.Join(out[j], "\x00")
	})

	return out, nil
}

func validateCompiledExample(op compiledOperation) error {
	if len(op.Example) == 0 {
		return fmt.Errorf("%w: %s missing example", errInvalidExample, op.ID)
	}

	if gotOp, _ := op.Example["op"].(string); gotOp != op.ID {
		return fmt.Errorf("%w: %s example op=%q", errInvalidExample, op.ID, gotOp)
	}

	if op.RequiresFields {
		if fields, _ := op.Example[keyFields].(string); strings.TrimSpace(fields) == "" {
			return fmt.Errorf("%w: %s requires top-level fields in example", errInvalidExample, op.ID)
		}
	}

	argsMap, _ := op.Example[keyArgs].(map[string]any)
	byName := make(map[string]compiledParam, len(op.Params))

	for _, p := range op.Params {
		byName[p.Name] = p
	}

	for name := range argsMap {
		if _, exists := byName[name]; !exists {
			return fmt.Errorf("%w: %s example references unknown param %q", errInvalidExample, op.ID, name)
		}
	}

	for _, p := range op.Params {
		if !p.Required || p.ServerInjected != "" {
			continue
		}

		val, ok := argsMap[p.Name]
		if !ok || (!p.AllowEmpty && !exampleValueNonEmpty(val)) {
			return fmt.Errorf("%w: %s example missing required param %q", errInvalidExample, op.ID, p.Name)
		}
	}

	for _, group := range op.RequiredAnyOf {
		satisfied := false

		for _, name := range group {
			if val, ok := argsMap[name]; ok && exampleValueNonEmpty(val) {
				satisfied = true
				break
			}
		}

		if !satisfied {
			return fmt.Errorf("%w: %s example must satisfy required_any_of group %v", errInvalidExample, op.ID, group)
		}
	}

	return nil
}

func exampleValueNonEmpty(val any) bool {
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []string:
		for _, item := range v {
			if strings.TrimSpace(item) != "" {
				return true
			}
		}

		return false
	case []any:
		for _, item := range v {
			if exampleValueNonEmpty(item) {
				return true
			}
		}

		return false
	default:
		return val != nil
	}
}

func compactDescription(raw string) string {
	fields := strings.Fields(strings.TrimSpace(raw))
	joined := strings.Join(fields, " ")

	const maxLen = 280
	if len(joined) > maxLen {
		joined = strings.TrimSpace(joined[:maxLen-3]) + "..."
	}

	return joined
}

func computeCanonicalHash(cat compiledCatalog) (string, error) {
	cat.CatalogHash = ""

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(cat); err != nil {
		return "", fmt.Errorf("encode catalog for hash: %w", err)
	}

	sum := sha256.Sum256(buf.Bytes())

	return hex.EncodeToString(sum[:]), nil
}
