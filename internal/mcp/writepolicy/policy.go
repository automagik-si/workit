// Package writepolicy defines the shared, fail-closed policy table for the
// compiled Google Workspace write catalog used by both cataloggen and the MCP
// server startup integrity validator.
package writepolicy

import (
	"slices"
	"sort"
)

const (
	// SchemaVersion is the schema identifier embedded in catalog_google_write.json.
	SchemaVersion = "workit.google_write_catalog.v1"

	// ScopeDrive is full Google Drive access.
	ScopeDrive = "https://www.googleapis.com/auth/drive"
	// ScopeDriveFile is per-file Google Drive access.
	ScopeDriveFile = "https://www.googleapis.com/auth/drive.file"
	// ScopePresentations is Google Slides read-write access.
	ScopePresentations = "https://www.googleapis.com/auth/presentations"
	// ScopeDocuments is Google Docs read-write access.
	ScopeDocuments = "https://www.googleapis.com/auth/documents"
	// ScopeSpreadsheets is Google Sheets read-write access.
	ScopeSpreadsheets = "https://www.googleapis.com/auth/spreadsheets"
	// ScopeTasks is Google Tasks read-write access.
	ScopeTasks = "https://www.googleapis.com/auth/tasks"

	// BodyValidatorSlidesCreate validates slides.presentations.create bodies.
	BodyValidatorSlidesCreate = "slides_presentations_create"
	// BodyValidatorSlidesBatchUpdate validates slides.presentations.batchUpdate bodies.
	BodyValidatorSlidesBatchUpdate = "slides_presentations_batch_update"
	// BodyValidatorDocsCreate validates docs.documents.create bodies.
	BodyValidatorDocsCreate = "docs_documents_create"
	// BodyValidatorDocsBatchUpdate validates docs.documents.batchUpdate bodies.
	BodyValidatorDocsBatchUpdate = "docs_documents_batch_update"
	// BodyValidatorSheetsCreate validates sheets.spreadsheets.create bodies.
	BodyValidatorSheetsCreate = "sheets_spreadsheets_create"
	// BodyValidatorSheetsValues validates sheets.spreadsheets.values.{update,append} bodies.
	BodyValidatorSheetsValues = "sheets_spreadsheets_values"
	// BodyValidatorSheetsBatchUpdate validates sheets.spreadsheets.batchUpdate bodies.
	BodyValidatorSheetsBatchUpdate = "sheets_spreadsheets_batch_update"
	// BodyValidatorTasksInsert validates tasks.tasks.insert bodies.
	BodyValidatorTasksInsert = "tasks_tasks_insert"
	// BodyValidatorTasksPatch validates tasks.tasks.patch bodies.
	BodyValidatorTasksPatch = "tasks_tasks_patch"

	paramLocPath    = "path"
	paramLocQuery   = "query"
	paramTypeString = "string"
	httpMethodPost  = "POST"
	httpMethodPut   = "PUT"
	httpMethodPatch = "PATCH"
	svcDocs         = "docs"
	svcSheets       = "sheets"
	svcSlides       = "slides"
	svcTasks        = "tasks"
	verV1           = "v1"
	verV4           = "v4"
	originDocs      = "https://docs.googleapis.com"
	originSheets    = "https://sheets.googleapis.com"
	originSlides    = "https://slides.googleapis.com"
	originTasks     = "https://tasks.googleapis.com"
)

// ParamPolicy defines an allowlisted path or query parameter for a compiled write op.
type ParamPolicy struct {
	Name        string
	Location    string
	Type        string
	Required    bool
	Enum        []string
	Description string
}

// OpPolicy defines the complete, fail-closed policy contract for one D1 write operation.
type OpPolicy struct {
	ID            string
	Service       string
	Version       string
	Description   string
	Origin        string
	Host          string
	RootURL       string
	ServicePath   string
	HTTPMethod    string
	Path          string
	RequestRef    string
	ResponseRef   string
	Params        []ParamPolicy
	Scopes        []string
	BodyValidator string
	BodySchema    map[string]any
	Aliases       []string
	Example       map[string]any
}

var knownBodyValidators = map[string]struct{}{
	BodyValidatorSlidesCreate:      {},
	BodyValidatorSlidesBatchUpdate: {},
	BodyValidatorDocsCreate:        {},
	BodyValidatorDocsBatchUpdate:   {},
	BodyValidatorSheetsCreate:      {},
	BodyValidatorSheetsValues:      {},
	BodyValidatorSheetsBatchUpdate: {},
	BodyValidatorTasksInsert:       {},
	BodyValidatorTasksPatch:        {},
}

// IsKnownBodyValidator reports whether validator is a registered D1 closed-body validator.
func IsKnownBodyValidator(validator string) bool {
	_, ok := knownBodyValidators[validator]
	return ok
}

// Operations returns a freshly copied, deterministically sorted slice of all
// approved D1 Google Workspace write operations.
func Operations() []OpPolicy {
	ops := buildOperations()
	sort.Slice(ops, func(i, j int) bool {
		return ops[i].ID < ops[j].ID
	})

	return ops
}

// Lookup returns a fresh copy of the approved D1 policy for opID, if present.
func Lookup(opID string) (OpPolicy, bool) {
	for _, op := range buildOperations() {
		if op.ID == opID {
			return op, true
		}
	}

	return OpPolicy{}, false
}

func sheetsValuesBodySchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"values"},
		"properties": map[string]any{
			"values": map[string]any{
				"type":        "array",
				"minItems":    1,
				"description": "Non-empty list of non-empty rows containing strings, finite numbers, or booleans.",
			},
			"majorDimension": map[string]any{
				"type": "string",
				"enum": []string{"ROWS", "COLUMNS"},
			},
		},
	}
}

func taskBodySchema(requireTitle bool) map[string]any {
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"title": map[string]any{
				"type":        "string",
				"description": "Non-blank task title.",
			},
			"notes": map[string]any{
				"type":        "string",
				"description": "Optional task notes string.",
			},
			"due": map[string]any{
				"type":        "string",
				"format":      "date-time",
				"description": "Optional due timestamp in RFC 3339 format (date retained by Google Tasks).",
			},
			"status": map[string]any{
				"type": "string",
				"enum": []string{"needsAction", "completed"},
			},
		},
	}
	if requireTitle {
		schema["required"] = []string{"title"}
	} else {
		schema["minProperties"] = 1
	}

	return schema
}

func buildOperations() []OpPolicy {
	docsScopes := []string{ScopeDocuments, ScopeDrive, ScopeDriveFile}
	sheetsScopes := []string{ScopeDrive, ScopeDriveFile, ScopeSpreadsheets}
	slidesScopes := []string{ScopeDrive, ScopeDriveFile, ScopePresentations}
	tasksScopes := []string{ScopeTasks}

	return []OpPolicy{
		{
			ID:          "docs.documents.batchUpdate",
			Service:     svcDocs,
			Version:     verV1,
			Description: "Applies 1 to 100 atomic replaceAllText or insertText requests to a Google Doc. Pass writeControl.requiredRevisionId from a prior docs.documents.get read when updating existing content to guard against concurrent edits.",
			Origin:      originDocs,
			Host:        "docs.googleapis.com",
			RootURL:     originDocs + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPost,
			Path:        "v1/documents/{documentId}:batchUpdate",
			RequestRef:  "BatchUpdateDocumentRequest",
			ResponseRef: "BatchUpdateDocumentResponse",
			Params: []ParamPolicy{
				{Name: "documentId", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "The ID of the Google Doc to update."},
			},
			Scopes:        slices.Clone(docsScopes),
			BodyValidator: BodyValidatorDocsBatchUpdate,
			BodySchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"requests"},
				"properties": map[string]any{
					"requests": map[string]any{
						"type":        "array",
						"minItems":    1,
						"maxItems":    100,
						"description": "1 to 100 ordered requests, each containing exactly one allowed variant: replaceAllText ({containsText:{text,matchCase}, replaceText}) or insertText ({text, location:{index>=1}}).",
					},
					"writeControl": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"required":             []string{"requiredRevisionId"},
						"properties": map[string]any{
							"requiredRevisionId": map[string]any{
								"type":        "string",
								"description": "Non-empty revision ID from a prior docs.documents.get read.",
							},
						},
					},
				},
			},
			Aliases: []string{"batchUpdate", "doc", svcDocs, "document", "edit", "insert", "replace", "update", "write"},
			Example: map[string]any{
				"op":   "docs.documents.batchUpdate",
				"args": map[string]any{"documentId": "DOC_ID"},
				"body": map[string]any{
					"requests": []any{
						map[string]any{
							"replaceAllText": map[string]any{
								"containsText": map[string]any{"text": "DRAFT", "matchCase": true},
								"replaceText":  "FINAL",
							},
						},
					},
					"writeControl": map[string]any{"requiredRevisionId": "REVISION_ID"},
				},
				"dry_run": true,
			},
		},
		{
			ID:            "docs.documents.create",
			Service:       svcDocs,
			Version:       verV1,
			Description:   "Creates a new blank Google Doc. Request body accepts only a non-blank title; additional fields are rejected locally. Returns the created documentId and revisionId.",
			Origin:        originDocs,
			Host:          "docs.googleapis.com",
			RootURL:       originDocs + "/",
			ServicePath:   "",
			HTTPMethod:    httpMethodPost,
			Path:          "v1/documents",
			RequestRef:    "Document",
			ResponseRef:   "Document",
			Params:        []ParamPolicy{},
			Scopes:        slices.Clone(docsScopes),
			BodyValidator: BodyValidatorDocsCreate,
			BodySchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"title"},
				"properties": map[string]any{
					"title": map[string]any{
						"type":        "string",
						"description": "Non-blank Google Doc title.",
					},
				},
			},
			Aliases: []string{"create", "doc", svcDocs, "document", "new", "write"},
			Example: map[string]any{
				"op":      "docs.documents.create",
				"body":    map[string]any{"title": "Q4 Launch Plan"},
				"dry_run": true,
			},
		},
		{
			ID:          "sheets.spreadsheets.batchUpdate",
			Service:     svcSheets,
			Version:     verV4,
			Description: "Applies 1 to 100 atomic addSheet requests to add new tabs to a Google Spreadsheet. Only addSheet({properties:{title}}) is permitted; returns spreadsheetId and created sheetId replies.",
			Origin:      originSheets,
			Host:        "sheets.googleapis.com",
			RootURL:     originSheets + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPost,
			Path:        "v4/spreadsheets/{spreadsheetId}:batchUpdate",
			RequestRef:  "BatchUpdateSpreadsheetRequest",
			ResponseRef: "BatchUpdateSpreadsheetResponse",
			Params: []ParamPolicy{
				{Name: "spreadsheetId", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "The ID of the spreadsheet to update."},
			},
			Scopes:        slices.Clone(sheetsScopes),
			BodyValidator: BodyValidatorSheetsBatchUpdate,
			BodySchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"requests"},
				"properties": map[string]any{
					"requests": map[string]any{
						"type":        "array",
						"minItems":    1,
						"maxItems":    100,
						"description": "1 to 100 ordered requests, each containing exactly one allowed variant: addSheet ({properties:{title}}).",
					},
				},
			},
			Aliases: []string{"addSheet", "batchUpdate", "sheet", svcSheets, "spreadsheet", "tab", "write"},
			Example: map[string]any{
				"op":   "sheets.spreadsheets.batchUpdate",
				"args": map[string]any{"spreadsheetId": "SHEET_ID"},
				"body": map[string]any{
					"requests": []any{
						map[string]any{
							"addSheet": map[string]any{
								"properties": map[string]any{"title": "Q4 Summary"},
							},
						},
					},
				},
				"dry_run": true,
			},
		},
		{
			ID:            "sheets.spreadsheets.create",
			Service:       svcSheets,
			Version:       verV4,
			Description:   "Creates a new Google Spreadsheet. Request body accepts only properties.title; additional fields are rejected locally. Returns the created spreadsheetId.",
			Origin:        originSheets,
			Host:          "sheets.googleapis.com",
			RootURL:       originSheets + "/",
			ServicePath:   "",
			HTTPMethod:    httpMethodPost,
			Path:          "v4/spreadsheets",
			RequestRef:    "Spreadsheet",
			ResponseRef:   "Spreadsheet",
			Params:        []ParamPolicy{},
			Scopes:        slices.Clone(sheetsScopes),
			BodyValidator: BodyValidatorSheetsCreate,
			BodySchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"properties"},
				"properties": map[string]any{
					"properties": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"required":             []string{"title"},
						"properties": map[string]any{
							"title": map[string]any{
								"type":        "string",
								"description": "Non-blank Google Spreadsheet title.",
							},
						},
					},
				},
			},
			Aliases: []string{"create", "new", "sheet", svcSheets, "spreadsheet", "workbook", "write"},
			Example: map[string]any{
				"op": "sheets.spreadsheets.create",
				"body": map[string]any{
					"properties": map[string]any{"title": "Q4 Budget"},
				},
				"dry_run": true,
			},
		},
		{
			ID:          "sheets.spreadsheets.values.append",
			Service:     svcSheets,
			Version:     verV4,
			Description: "Appends rows after the last row of a table found in the specified A1 range. Prefer valueInputOption=\"RAW\" for literal data; \"USER_ENTERED\" interprets formulas and formatting.",
			Origin:      originSheets,
			Host:        "sheets.googleapis.com",
			RootURL:     originSheets + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPost,
			Path:        "v4/spreadsheets/{spreadsheetId}/values/{range}:append",
			RequestRef:  "ValueRange",
			ResponseRef: "AppendValuesResponse",
			Params: []ParamPolicy{
				{Name: "insertDataOption", Location: paramLocQuery, Type: paramTypeString, Required: false, Enum: []string{"INSERT_ROWS", "OVERWRITE"}, Description: "Optional insert mode: INSERT_ROWS inserts new rows for appended values; OVERWRITE writes over existing cells below the table."},
				{Name: "range", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "A1 notation range used to locate the table to append to (for example Sheet1!A1:B1 or 'Q4 Summary'!A1:B1)."},
				{Name: "spreadsheetId", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "The ID of the spreadsheet to update."},
				{Name: "valueInputOption", Location: paramLocQuery, Type: paramTypeString, Required: true, Enum: []string{"RAW", "USER_ENTERED"}, Description: "Required input interpretation: prefer RAW for literal data; USER_ENTERED interprets formulas and number/date formatting."},
			},
			Scopes:        slices.Clone(sheetsScopes),
			BodyValidator: BodyValidatorSheetsValues,
			BodySchema:    sheetsValuesBodySchema(),
			Aliases:       []string{"append", "cells", "rows", "sheet", svcSheets, "spreadsheet", "values", "write"},
			Example: map[string]any{
				"op": "sheets.spreadsheets.values.append",
				"args": map[string]any{
					"spreadsheetId":    "SHEET_ID",
					"range":            "Sheet1!A1:B1",
					"valueInputOption": "RAW",
					"insertDataOption": "INSERT_ROWS",
				},
				"body": map[string]any{
					"values":         []any{[]any{"Item", 42}},
					"majorDimension": "ROWS",
				},
				"dry_run": true,
			},
		},
		{
			ID:          "sheets.spreadsheets.values.update",
			Service:     svcSheets,
			Version:     verV4,
			Description: "Writes cell values to an explicit A1 range in a Google Spreadsheet. Prefer valueInputOption=\"RAW\" for literal data; \"USER_ENTERED\" interprets formulas and formatting.",
			Origin:      originSheets,
			Host:        "sheets.googleapis.com",
			RootURL:     originSheets + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPut,
			Path:        "v4/spreadsheets/{spreadsheetId}/values/{range}",
			RequestRef:  "ValueRange",
			ResponseRef: "UpdateValuesResponse",
			Params: []ParamPolicy{
				{Name: "range", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "A1 notation range of cells to overwrite (for example Sheet1!A1:B2 or 'Q4 Summary'!A1:B2)."},
				{Name: "spreadsheetId", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "The ID of the spreadsheet to update."},
				{Name: "valueInputOption", Location: paramLocQuery, Type: paramTypeString, Required: true, Enum: []string{"RAW", "USER_ENTERED"}, Description: "Required input interpretation: prefer RAW for literal data; USER_ENTERED interprets formulas and number/date formatting."},
			},
			Scopes:        slices.Clone(sheetsScopes),
			BodyValidator: BodyValidatorSheetsValues,
			BodySchema:    sheetsValuesBodySchema(),
			Aliases:       []string{"cells", "edit", "range", "sheet", svcSheets, "spreadsheet", "update", "values", "write"},
			Example: map[string]any{
				"op": "sheets.spreadsheets.values.update",
				"args": map[string]any{
					"spreadsheetId":    "SHEET_ID",
					"range":            "Sheet1!A1:B2",
					"valueInputOption": "RAW",
				},
				"body": map[string]any{
					"values":         []any{[]any{"Metric", "Value"}, []any{"Users", 120}},
					"majorDimension": "ROWS",
				},
				"dry_run": true,
			},
		},
		{
			ID:          "slides.presentations.batchUpdate",
			Service:     svcSlides,
			Version:     verV1,
			Description: "Applies 1 to 100 atomic replaceAllText or insertText requests to a Google Slides presentation. Pass writeControl.requiredRevisionId from a prior slides.presentations.get read when updating existing content to guard against concurrent edits.",
			Origin:      originSlides,
			Host:        "slides.googleapis.com",
			RootURL:     originSlides + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPost,
			Path:        "v1/presentations/{presentationId}:batchUpdate",
			RequestRef:  "BatchUpdatePresentationRequest",
			ResponseRef: "BatchUpdatePresentationResponse",
			Params: []ParamPolicy{
				{Name: "presentationId", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "The ID of the Google Slides presentation to update."},
			},
			Scopes:        slices.Clone(slidesScopes),
			BodyValidator: BodyValidatorSlidesBatchUpdate,
			BodySchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"requests"},
				"properties": map[string]any{
					"requests": map[string]any{
						"type":        "array",
						"minItems":    1,
						"maxItems":    100,
						"description": "1 to 100 ordered requests, each containing exactly one allowed variant: replaceAllText ({containsText:{text,matchCase}, replaceText, optional pageObjectIds}) or insertText ({objectId, insertionIndex>=0, text}).",
					},
					"writeControl": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"required":             []string{"requiredRevisionId"},
						"properties": map[string]any{
							"requiredRevisionId": map[string]any{
								"type":        "string",
								"description": "Non-empty revision ID from a prior slides.presentations.get read.",
							},
						},
					},
				},
			},
			Aliases: []string{"batchUpdate", "deck", "edit", "insert", "presentation", "replace", "slide", svcSlides, "update", "write"},
			Example: map[string]any{
				"op":   "slides.presentations.batchUpdate",
				"args": map[string]any{"presentationId": "PRESENTATION_ID"},
				"body": map[string]any{
					"requests": []any{
						map[string]any{
							"replaceAllText": map[string]any{
								"containsText":  map[string]any{"text": "Q3", "matchCase": true},
								"replaceText":   "Q4",
								"pageObjectIds": []string{"slide01"},
							},
						},
					},
					"writeControl": map[string]any{"requiredRevisionId": "REVISION_ID"},
				},
				"dry_run": true,
			},
		},
		{
			ID:            "slides.presentations.create",
			Service:       svcSlides,
			Version:       verV1,
			Description:   "Creates a new blank Google Slides presentation. Request body accepts only a non-blank title; additional fields are rejected locally. Returns the created presentationId and revisionId.",
			Origin:        originSlides,
			Host:          "slides.googleapis.com",
			RootURL:       originSlides + "/",
			ServicePath:   "",
			HTTPMethod:    httpMethodPost,
			Path:          "v1/presentations",
			RequestRef:    "Presentation",
			ResponseRef:   "Presentation",
			Params:        []ParamPolicy{},
			Scopes:        slices.Clone(slidesScopes),
			BodyValidator: BodyValidatorSlidesCreate,
			BodySchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"title"},
				"properties": map[string]any{
					"title": map[string]any{
						"type":        "string",
						"description": "Non-blank Google Slides presentation title.",
					},
				},
			},
			Aliases: []string{"create", "deck", "new", "presentation", "slide", svcSlides, "write"},
			Example: map[string]any{
				"op":      "slides.presentations.create",
				"body":    map[string]any{"title": "Q4 Board Deck"},
				"dry_run": true,
			},
		},
		{
			ID:          "tasks.tasks.insert",
			Service:     svcTasks,
			Version:     verV1,
			Description: "Creates a new Google Task in the specified task list. Request body requires a non-blank title and optionally accepts notes, due (strict RFC 3339 timestamp), and status (needsAction or completed).",
			Origin:      originTasks,
			Host:        "tasks.googleapis.com",
			RootURL:     originTasks + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPost,
			Path:        "tasks/v1/lists/{tasklist}/tasks",
			RequestRef:  "Task",
			ResponseRef: "Task",
			Params: []ParamPolicy{
				{Name: "parent", Location: paramLocQuery, Type: paramTypeString, Required: false, Description: "Optional parent task ID to create a subtask; omit for a top-level task."},
				{Name: "previous", Location: paramLocQuery, Type: paramTypeString, Required: false, Description: "Optional previous sibling task ID for ordering; omit to insert at the first position."},
				{Name: "tasklist", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "Task list identifier (for example \"@default\")."},
			},
			Scopes:        slices.Clone(tasksScopes),
			BodyValidator: BodyValidatorTasksInsert,
			BodySchema:    taskBodySchema(true),
			Aliases:       []string{"add", "create", "insert", "task", svcTasks, "todo", "write"},
			Example: map[string]any{
				"op":   "tasks.tasks.insert",
				"args": map[string]any{"tasklist": "@default"},
				"body": map[string]any{
					"title":  "Review Q4 deck",
					"notes":  "Check final slides",
					"due":    "2026-12-20T00:00:00Z",
					"status": "needsAction",
				},
				"dry_run": true,
			},
		},
		{
			ID:          "tasks.tasks.patch",
			Service:     svcTasks,
			Version:     verV1,
			Description: "Updates one or more fields on an existing Google Task using patch semantics. Request body requires at least one of title, notes, due (strict RFC 3339 timestamp), or status (needsAction or completed).",
			Origin:      originTasks,
			Host:        "tasks.googleapis.com",
			RootURL:     originTasks + "/",
			ServicePath: "",
			HTTPMethod:  httpMethodPatch,
			Path:        "tasks/v1/lists/{tasklist}/tasks/{task}",
			RequestRef:  "Task",
			ResponseRef: "Task",
			Params: []ParamPolicy{
				{Name: "task", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "Task identifier to update."},
				{Name: "tasklist", Location: paramLocPath, Type: paramTypeString, Required: true, Description: "Task list identifier (for example \"@default\")."},
			},
			Scopes:        slices.Clone(tasksScopes),
			BodyValidator: BodyValidatorTasksPatch,
			BodySchema:    taskBodySchema(false),
			Aliases:       []string{"complete", "edit", "patch", "task", svcTasks, "todo", "update", "write"},
			Example: map[string]any{
				"op":   "tasks.tasks.patch",
				"args": map[string]any{"tasklist": "@default", "task": "TASK_ID"},
				"body": map[string]any{
					"status": "completed",
				},
				"dry_run": true,
			},
		},
	}
}

// EqualParamSlices reports whether two ParamPolicy slices match exactly.
func EqualParamSlices(a, b []ParamPolicy) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i].Name != b[i].Name ||
			a[i].Location != b[i].Location ||
			a[i].Type != b[i].Type ||
			a[i].Required != b[i].Required ||
			!slices.Equal(a[i].Enum, b[i].Enum) {
			return false
		}
	}

	return true
}
