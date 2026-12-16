package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/automagik-si/workit/internal/googleapi"
	"github.com/automagik-si/workit/internal/mcp/writepolicy"
)

const (
	maxApplyBodyBytes        = 1 << 20    // 1 MiB
	maxApplyResponseBytes    = 512 * 1024 // 512 KiB
	maxApplyBatchRequests    = 100
	maxApplyJSONDepth        = 32
	defaultApplyLiveTimeout  = 30 * time.Second
	outcomeNotSent           = "not_sent"
	outcomeRejected          = "rejected"
	outcomeUnknown           = "unknown"
	outcomeApplied           = "applied"
	applyErrUnknownOp        = "unknown_operation"
	applyErrBodyTooLarge     = "body_too_large"
	applyErrMissingScope     = "missing_scope"
	applyErrNoAccount        = "no_connected_account"
	applyErrMultipleAccounts = "multiple_connected_accounts"
	applyErrGrantChanged     = "grant_changed"
	applyErrAuthRefresh      = "auth_refresh_failed"
	applyErrRedirectBlocked  = "redirect_not_allowed"
	applyErrCancelled        = "cancelled"
	applyErrTimeout          = "timeout"
	applyErrTransport        = "transport_error"
	applyErrResponseTooLarge = "response_too_large"
	applyErrInvalidResponse  = "invalid_response"
	applyErrRateLimited      = "rate_limited"
	applyErrPermissionDenied = "permission_denied"
	applyErrUnauthenticated  = "unauthenticated"
	applyErrNotFound         = "not_found"
	applyErrConflict         = "conflict"
	applyErrUpstreamClient   = "upstream_client_error"
	applyErrUpstreamError    = "upstream_error"
	applyErrUpstreamTimeout  = "upstream_timeout"
	applyErrConfigError      = "provider_not_configured"
	applyErrAccountError     = "account_unavailable"
	applyErrPolicyDenied     = "policy_denied"
	applyErrCallCapExceeded  = "call_cap_exceeded"
	reconcileReadGuidance    = "Outcome is uncertain; reconcile via workit_read before considering another write."
	reconcileAppliedGuidance = "Mutation succeeded upstream, but the response could not be read safely; reconcile via workit_read before considering another write."
)

type leaseBoundFamilyContextKey struct{}

func withLeaseBoundFamily(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	return context.WithValue(ctx, leaseBoundFamilyContextKey{}, true)
}

func isLeaseBoundFamilyFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}

	bound, _ := ctx.Value(leaseBoundFamilyContextKey{}).(bool)

	return bound
}

type preparedCompiledWrite struct {
	op            *writeOp
	finalURL      string
	validatedArgs map[string]string
	compactedBody []byte
}

func prepareCompiledWrite(
	writeCatalog *googleWriteCatalog,
	opStr string,
	argsObj map[string]any,
	bodyObj map[string]any,
	dryRun *bool,
) (*preparedCompiledWrite, *safeToolError) {
	if writeCatalog == nil {
		return nil, newApplyFailure("", dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    applyErrConfigError,
			Message: "Write catalog is unavailable.",
		})
	}

	op, ok := writeCatalog.lookup(opStr)
	if !ok || opStr != op.ID {
		return nil, newApplyFailure("", dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    applyErrUnknownOp,
			Message: "Unknown compiled write operation; inspect available operations with workit_describe (kind=\"write\").",
		})
	}

	if _, polOK := writepolicy.Lookup(op.ID); !polOK {
		return nil, newApplyFailure("", dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    applyErrUnknownOp,
			Message: "Unknown compiled write operation; inspect available operations with workit_describe (kind=\"write\").",
		})
	}

	if argsObj == nil {
		argsObj = map[string]any{}
	}

	pathVals, queryVals, validatedParams, paramErr := validateApplyArgs(op, argsObj)
	if paramErr != nil {
		return nil, newApplyFailure(op.ID, dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: paramErr.Error(),
		})
	}

	finalURL, urlErr := buildWriteRequestURL(op, pathVals, queryVals)
	if urlErr != nil {
		return nil, newApplyFailure(op.ID, dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: urlErr.Error(),
		})
	}

	if bodyErr := validateWriteBody(op.BodyValidator, bodyObj); bodyErr != nil {
		return nil, newApplyFailure(op.ID, dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: bodyErr.Error(),
		})
	}

	compactedBody, compactErr := compactStrictJSON(bodyObj)
	if compactErr != nil {
		return nil, newApplyFailure(op.ID, dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Failed to encode validated request body.",
		})
	}

	if len(compactedBody) > maxApplyBodyBytes {
		return nil, newApplyFailure(op.ID, dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    applyErrBodyTooLarge,
			Message: "Compacted request body exceeds the 1 MiB limit.",
		})
	}

	return &preparedCompiledWrite{
		op:            op,
		finalURL:      finalURL,
		validatedArgs: validatedParams,
		compactedBody: compactedBody,
	}, nil
}

const workitApplyDescription = `Preview (dry_run: true) or execute (dry_run: false) one compiled Google Workspace write operation across Slides, Docs, Sheets, and Tasks.
Requires workit:write, a non-read-only server, and a confirmed Google OAuth write grant.
Always inspect the operation via workit_describe (kind="write"), preview with dry_run=true, confirm with the user, and only then execute with dry_run=false. Never automatically replays mutations.`

var (
	errStrictJSONInvalid      = errors.New("mcp: invalid strict json")
	errStrictJSONDuplicateKey = errors.New("mcp: duplicate json key")
	errStrictJSONTrailing     = errors.New("mcp: trailing json input")
	errStrictJSONDepth        = errors.New("mcp: json nesting depth exceeded")
	errApplyInvalidBody       = errors.New("mcp: invalid write body")
	errApplyInvalidParam      = errors.New("mcp: invalid write parameter")
	errApplyInvalidResponse   = errors.New("mcp: invalid write response")
	strictRFC3339Regexp       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)
)

var allowedGoogleErrorStatuses = map[string]struct{}{
	"INVALID_ARGUMENT":    {},
	"FAILED_PRECONDITION": {},
	"OUT_OF_RANGE":        {},
	"UNAUTHENTICATED":     {},
	"PERMISSION_DENIED":   {},
	"NOT_FOUND":           {},
	"ABORTED":             {},
	"ALREADY_EXISTS":      {},
	"RESOURCE_EXHAUSTED":  {},
	"CANCELLED":           {},
	"UNKNOWN":             {},
	"INTERNAL":            {},
	"UNIMPLEMENTED":       {},
	"UNAVAILABLE":         {},
	"DEADLINE_EXCEEDED":   {},
}

// safeToolError carries a fully sanitized structured failure payload that
// toolRegistry.call serializes identically into both content[0].text and
// structuredContent with isError=true.
type safeToolError struct {
	payload any
}

func (e *safeToolError) Error() string {
	return "safe tool error"
}

type applyErrorDetail struct {
	Code         string `json:"code"`
	Message      string `json:"message"`
	Retryable    bool   `json:"retryable"`
	HTTPStatus   int    `json:"http_status,omitempty"`
	GoogleCode   int    `json:"google_code,omitempty"`
	GoogleStatus string `json:"google_status,omitempty"`
	Hint         string `json:"hint,omitempty"`
}

type applyPreviewResponse struct {
	DryRun         bool              `json:"dry_run"`
	Op             string            `json:"op"`
	HTTPMethod     string            `json:"http_method"`
	URLTemplate    string            `json:"url_template"`
	RequiredScopes []string          `json:"required_scopes"`
	Authorized     bool              `json:"authorized"`
	BodyBytes      int               `json:"body_bytes"`
	Params         map[string]string `json:"params"`
}

type applyPreviewErrorResponse struct {
	DryRun         bool              `json:"dry_run"`
	Op             string            `json:"op"`
	HTTPMethod     string            `json:"http_method"`
	URLTemplate    string            `json:"url_template"`
	RequiredScopes []string          `json:"required_scopes"`
	Authorized     bool              `json:"authorized"`
	BodyBytes      int               `json:"body_bytes"`
	Params         map[string]string `json:"params"`
	Outcome        string            `json:"outcome"`
	Error          applyErrorDetail  `json:"error"`
}

type applyLiveResponse struct {
	Op         string         `json:"op"`
	DryRun     bool           `json:"dry_run"`
	HTTPStatus int            `json:"http_status"`
	Outcome    string         `json:"outcome"`
	Result     map[string]any `json:"result"`
}

type applyFailureResponse struct {
	Op         string           `json:"op,omitempty"`
	DryRun     *bool            `json:"dry_run,omitempty"`
	HTTPStatus int              `json:"http_status,omitempty"`
	Outcome    string           `json:"outcome"`
	Error      applyErrorDetail `json:"error"`
}

func newApplyFailure(op string, dryRun *bool, httpStatus int, outcome string, detail applyErrorDetail) *safeToolError {
	detail.Retryable = false

	return &safeToolError{
		payload: applyFailureResponse{
			Op:         op,
			DryRun:     dryRun,
			HTTPStatus: httpStatus,
			Outcome:    outcome,
			Error:      detail,
		},
	}
}

func (r *toolRegistry) liveApplyTimeout() time.Duration {
	if r != nil && r.applyTimeout > 0 {
		return r.applyTimeout
	}

	return defaultApplyLiveTimeout
}

// hasConfirmedGoogleScope evaluates an exact, case-sensitive any-of scope
// intersection over non-empty confirmed grants and non-empty required scopes.
func hasConfirmedGoogleScope(confirmed, required []string) bool {
	if len(confirmed) == 0 || len(required) == 0 {
		return false
	}

	confirmedSet := make(map[string]struct{}, len(confirmed))
	for _, raw := range confirmed {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			confirmedSet[trimmed] = struct{}{}
		}
	}

	if len(confirmedSet) == 0 {
		return false
	}

	for _, req := range required {
		trimmed := strings.TrimSpace(req)
		if trimmed == "" {
			continue
		}

		if _, ok := confirmedSet[trimmed]; ok {
			return true
		}
	}

	return false
}

func intersectExactScopes(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}

	setB := make(map[string]struct{}, len(b))
	for _, raw := range b {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			setB[trimmed] = struct{}{}
		}
	}

	out := make([]string, 0, len(a))
	seen := make(map[string]struct{}, len(a))

	for _, raw := range a {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}

		if _, ok := setB[trimmed]; !ok {
			continue
		}

		if _, dup := seen[trimmed]; dup {
			continue
		}

		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}

	return out
}

func writeScopeRemediationHint(service string) string {
	switch service {
	case "slides", "docs", "sheets":
		return fmt.Sprintf(
			`Reconnect with workit_connect_provider({"provider":"google","services":["drive_file"],"readonly":false}) for app-created or app-authorized files, or workit_connect_provider({"provider":"google","services":[%q],"readonly":false}) for existing files (which also requests broader Google Drive access).`,
			service,
		)
	case "tasks":
		return `Reconnect with workit_connect_provider({"provider":"google","services":["tasks"],"readonly":false}).`
	default:
		return `Reconnect with workit_connect_provider({"provider":"google","services":["drive_file"],"readonly":false}).`
	}
}

func applyProviderNotConfiguredError() *safeToolError {
	return newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
		Code:    applyErrConfigError,
		Message: "Google Workspace provider is not configured on this server.",
	})
}

func (r *toolRegistry) toolWorkitApply(ctx context.Context, claims TokenClaims, rawArgs json.RawMessage) (any, error) {
	if r.readOnly {
		return nil, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeLeaseReadOnly,
			Message: "Server is running in read-only mode; writes are disabled.",
		})
	}

	if !claims.HasScope(scopeWrite) {
		return nil, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInsufficientScope,
			Message: "workit:write scope is required for write operations.",
		})
	}

	if r.writeCatalog == nil {
		return nil, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    applyErrConfigError,
			Message: "Write catalog is unavailable.",
		})
	}

	if r.providers == nil || !r.providers.providerConfigured(ProviderGoogle) {
		return nil, applyProviderNotConfiguredError()
	}

	env, err := decodeStrictApplyEnvelope(rawArgs)
	if err != nil {
		return nil, err
	}

	dryRun := env.dryRun

	prepared, prepErr := prepareCompiledWrite(r.writeCatalog, env.op, env.args, env.body, &dryRun)
	if prepErr != nil {
		return nil, prepErr
	}

	if isLeaseBoundFamilyFromContext(ctx) {
		return r.executeLeaseBoundWorkitApply(ctx, claims, env, prepared)
	}

	op := prepared.op
	validatedParams := prepared.validatedArgs
	compactedBody := prepared.compactedBody

	// Snapshot credential once and verify ConfirmedScopes BEFORE any OAuth refresh or Google call.
	cred, _, credErr := r.providers.snapshotGoogleCredential(ctx, claims.TenantKey(), env.account, nil)
	if credErr != nil {
		detail := classifySnapshotCredentialError(credErr, op.Service)
		if dryRun {
			return nil, newPreviewFailure(op, len(compactedBody), validatedParams, detail)
		}

		return nil, newApplyFailure(op.ID, &dryRun, 0, outcomeNotSent, detail)
	}

	if !hasConfirmedGoogleScope(cred.ConfirmedScopes, op.Scopes) {
		detail := applyErrorDetail{
			Code:    applyErrMissingScope,
			Message: "Connected Google account lacks a confirmed write scope for this operation.",
			Hint:    writeScopeRemediationHint(op.Service),
		}
		if dryRun {
			return nil, newPreviewFailure(op, len(compactedBody), validatedParams, detail)
		}

		return nil, newApplyFailure(op.ID, &dryRun, 0, outcomeNotSent, detail)
	}

	if dryRun {
		return applyPreviewResponse{
			DryRun:         true,
			Op:             op.ID,
			HTTPMethod:     op.HTTPMethod,
			URLTemplate:    op.urlTemplate(),
			RequiredScopes: slices.Clone(op.Scopes),
			Authorized:     true,
			BodyBytes:      len(compactedBody),
			Params:         validatedParams,
		}, nil
	}

	return r.executeLiveWrite(ctx, op, cred, prepared.finalURL, compactedBody)
}

func (r *toolRegistry) executeLeaseBoundWorkitApply(
	ctx context.Context,
	claims TokenClaims,
	env applyEnvelope,
	prepared *preparedCompiledWrite,
) (any, error) {
	op := prepared.op
	dryRun := env.dryRun

	if r.leases == nil || !r.leases.writesEnabled() {
		detail := applyErrorDetail{
			Code:    applyErrPolicyDenied,
			Message: "Delegated lease writes are disabled on this server.",
		}
		if dryRun {
			return nil, newPreviewFailure(op, len(prepared.compactedBody), prepared.validatedArgs, detail)
		}

		return nil, newApplyFailure(op.ID, &dryRun, 0, outcomeNotSent, detail)
	}

	if dryRun {
		if authErr := r.leases.AuthorizeLeaseWriteDryRun(ctx, claims, env.account, prepared); authErr != nil {
			if errors.Is(authErr, errLeaseFamilyInactive) {
				return nil, errLeaseFamilyInactive
			}

			return nil, newPreviewFailure(op, len(prepared.compactedBody), prepared.validatedArgs, classifyLeaseWriteAuthError(authErr, op.Service))
		}

		return applyPreviewResponse{
			DryRun:         true,
			Op:             op.ID,
			HTTPMethod:     op.HTTPMethod,
			URLTemplate:    op.urlTemplate(),
			RequiredScopes: slices.Clone(op.Scopes),
			Authorized:     true,
			BodyBytes:      len(prepared.compactedBody),
			Params:         prepared.validatedArgs,
		}, nil
	}

	leaseCtx, exec, releaseLease, authErr := r.leases.AuthorizeLeaseWriteDispatch(ctx, claims, env.account, prepared)
	if authErr != nil {
		if errors.Is(authErr, errLeaseFamilyInactive) {
			return nil, errLeaseFamilyInactive
		}

		return nil, newApplyFailure(op.ID, &dryRun, 0, outcomeNotSent, classifyLeaseWriteAuthError(authErr, op.Service))
	}

	defer releaseLease()

	writeCtx, cancel := context.WithTimeout(leaseCtx, r.liveApplyTimeout())
	defer cancel()

	httpClient, hcErr := r.providers.googleWriteAccessTokenHTTPClient(exec.accessToken, 1, exec.onUnauthorized)
	if hcErr != nil {
		return nil, newApplyFailure(op.ID, &dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    applyErrUnauthenticated,
			Message: "Delegated lease access token is unavailable; write was not sent.",
		})
	}

	return r.executeLiveWriteWithHTTPClient(writeCtx, op, prepared.finalURL, prepared.compactedBody, httpClient)
}

func classifyLeaseWriteAuthError(err error, service string) applyErrorDetail {
	switch {
	case errors.Is(err, errLeaseReadOnly):
		return applyErrorDetail{
			Code:    errCodeLeaseReadOnly,
			Message: "Server is running in read-only mode; writes are disabled.",
		}
	case errors.Is(err, errLeaseWriteDisabled):
		return applyErrorDetail{
			Code:    applyErrPolicyDenied,
			Message: "Delegated lease writes are disabled on this server.",
		}
	case errors.Is(err, errInsufficientScope):
		return applyErrorDetail{
			Code:    errCodeInsufficientScope,
			Message: "workit:write scope is required for delegated lease writes.",
		}
	case errors.Is(err, errLeaseUnlockRequired):
		return applyErrorDetail{
			Code:    errCodeLeaseUnlockRequired,
			Message: "Active single-write delegated lease required; approve a write lease at /unlock.",
		}
	case errors.Is(err, errLeaseCallCapExceeded):
		return applyErrorDetail{
			Code:    applyErrCallCapExceeded,
			Message: "Delegated write lease call limit exceeded.",
		}
	case errors.Is(err, errLeaseWriteMissingScope):
		return applyErrorDetail{
			Code:    applyErrMissingScope,
			Message: "Approved Google vault grant lacks a confirmed write scope for this operation.",
			Hint:    writeScopeRemediationHint(service),
		}
	case errors.Is(err, errLeaseOperationDenied):
		return applyErrorDetail{
			Code:    applyErrPolicyDenied,
			Message: "Write request does not match the approved single-write delegated lease binding.",
		}
	case errors.Is(err, errLeaseAuditRequired):
		return applyErrorDetail{
			Code:    errCodeLeaseAuditUnavailable,
			Message: "Required delegated lease audit persistence failed; write was not sent.",
		}
	default:
		return applyErrorDetail{
			Code:    "temporarily_unavailable",
			Message: "Delegated lease authorization unavailable; write was not sent.",
		}
	}
}

func newPreviewFailure(op *writeOp, bodyBytes int, params map[string]string, detail applyErrorDetail) *safeToolError {
	detail.Retryable = false

	return &safeToolError{
		payload: applyPreviewErrorResponse{
			DryRun:         true,
			Op:             op.ID,
			HTTPMethod:     op.HTTPMethod,
			URLTemplate:    op.urlTemplate(),
			RequiredScopes: slices.Clone(op.Scopes),
			Authorized:     false,
			BodyBytes:      bodyBytes,
			Params:         params,
			Outcome:        outcomeNotSent,
			Error:          detail,
		},
	}
}

func classifySnapshotCredentialError(err error, service string) applyErrorDetail {
	switch {
	case errors.Is(err, context.Canceled):
		return applyErrorDetail{
			Code:    applyErrCancelled,
			Message: "Request was cancelled before write dispatch; write was not sent.",
		}
	case errors.Is(err, context.DeadlineExceeded):
		return applyErrorDetail{
			Code:    applyErrTimeout,
			Message: "Request timed out before write dispatch; write was not sent.",
		}
	case errors.Is(err, errSealedGrantUnlockRequired):
		return applyErrorDetail{
			Code:    "unlock_required",
			Message: "Connected Google account uses sealed custody and requires unlock before execution.",
		}
	case errors.Is(err, errSharedCustodyDisabled):
		return applyErrorDetail{
			Code:    applyErrNoAccount,
			Message: "Shared custody is disabled on this server; connect or unlock a sealed Google account.",
		}
	case errors.Is(err, errMultipleConnectedAccounts):
		return applyErrorDetail{
			Code:    applyErrMultipleAccounts,
			Message: "Multiple Google accounts are connected; specify the account parameter.",
		}
	case errors.Is(err, errNoConnectedAccount), errors.Is(err, ErrCredentialNotFound):
		return applyErrorDetail{
			Code:    applyErrNoAccount,
			Message: "No matching connected Google account found.",
			Hint:    writeScopeRemediationHint(service),
		}
	case errors.Is(err, errProviderNotConfigured):
		return applyErrorDetail{
			Code:    applyErrConfigError,
			Message: "Google Workspace provider is not configured on this server.",
		}
	default:
		return applyErrorDetail{
			Code:    applyErrAccountError,
			Message: "Unable to load connected Google account.",
		}
	}
}

func (r *toolRegistry) executeLiveWrite(
	ctx context.Context,
	op *writeOp,
	cred StoredCredential,
	finalURL string,
	compactedBody []byte,
) (any, error) {
	dryRunFalse := false

	writeCtx, cancel := context.WithTimeout(ctx, r.liveApplyTimeout())
	defer cancel()

	tok, refreshErr := r.providers.googleWriteRefreshToken(writeCtx, cred)
	if refreshErr != nil {
		return nil, newApplyFailure(op.ID, &dryRunFalse, 0, outcomeNotSent, classifyRefreshError(writeCtx, refreshErr))
	}

	if rawScope := tok.Extra("scope"); rawScope != nil {
		scopeStr, ok := rawScope.(string)
		if !ok {
			return nil, newApplyFailure(op.ID, &dryRunFalse, 0, outcomeNotSent, applyErrorDetail{
				Code:    applyErrGrantChanged,
				Message: "OAuth refresh response returned an invalid scope claim; write was not sent.",
				Hint:    writeScopeRemediationHint(op.Service),
			})
		}

		refreshed := strings.Fields(scopeStr)
		stillConfirmed := intersectExactScopes(cred.ConfirmedScopes, refreshed)

		if !hasConfirmedGoogleScope(stillConfirmed, op.Scopes) {
			return nil, newApplyFailure(op.ID, &dryRunFalse, 0, outcomeNotSent, applyErrorDetail{
				Code:    applyErrGrantChanged,
				Message: "Google OAuth refresh narrowed the granted scopes below what this write requires; write was not sent.",
				Hint:    writeScopeRemediationHint(op.Service),
			})
		}
	}

	httpClient := r.providers.googleWriteHTTPClient(tok)

	return r.executeLiveWriteWithHTTPClient(writeCtx, op, finalURL, compactedBody, httpClient)
}

func (r *toolRegistry) executeLiveWriteWithHTTPClient(
	writeCtx context.Context,
	op *writeOp,
	finalURL string,
	compactedBody []byte,
	httpClient *http.Client,
) (any, error) {
	dryRunFalse := false

	req, err := http.NewRequestWithContext(writeCtx, op.HTTPMethod, finalURL, bytes.NewReader(compactedBody))
	if err != nil {
		return nil, newApplyFailure(op.ID, &dryRunFalse, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Failed to construct upstream write request.",
		})
	}

	// Non-replayable body: explicitly clear GetBody while preserving ContentLength.
	req.GetBody = nil
	req.ContentLength = int64(len(compactedBody))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, doErr := httpClient.Do(req)
	if doErr != nil {
		status := 0

		if resp != nil {
			status = resp.StatusCode
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
		}

		return nil, newApplyFailure(op.ID, &dryRunFalse, status, outcomeUnknown, classifyDispatchError(writeCtx, doErr, status))
	}

	defer func() { _ = resp.Body.Close() }()

	status := resp.StatusCode

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxApplyResponseBytes+1))
	if readErr != nil {
		if status >= 200 && status < 300 {
			return nil, newApplyFailure(op.ID, &dryRunFalse, status, outcomeApplied, applyErrorDetail{
				Code:       applyErrInvalidResponse,
				Message:    reconcileAppliedGuidance,
				HTTPStatus: status,
			})
		}

		if status >= 400 && status < 500 && status != http.StatusRequestTimeout {
			code, msg := classifyApply4xx(status)

			return nil, newApplyFailure(op.ID, &dryRunFalse, status, outcomeRejected, applyErrorDetail{
				Code:       code,
				Message:    msg,
				HTTPStatus: status,
			})
		}

		return nil, newApplyFailure(op.ID, &dryRunFalse, status, outcomeUnknown, applyErrorDetail{
			Code:       applyErrUpstreamError,
			Message:    reconcileReadGuidance,
			HTTPStatus: status,
		})
	}

	if status < 200 || status >= 300 {
		return nil, classifyApplyHTTPError(op, status, body)
	}

	if len(body) > maxApplyResponseBytes {
		return nil, newApplyFailure(op.ID, &dryRunFalse, status, outcomeApplied, applyErrorDetail{
			Code:       applyErrResponseTooLarge,
			Message:    reconcileAppliedGuidance,
			HTTPStatus: status,
		})
	}

	projected, projErr := projectWriteResult(op.ID, body)
	if projErr != nil {
		return nil, newApplyFailure(op.ID, &dryRunFalse, status, outcomeApplied, applyErrorDetail{
			Code:       applyErrInvalidResponse,
			Message:    reconcileAppliedGuidance,
			HTTPStatus: status,
		})
	}

	return applyLiveResponse{
		Op:         op.ID,
		DryRun:     false,
		HTTPStatus: status,
		Outcome:    outcomeApplied,
		Result:     projected,
	}, nil
}

func classifyRefreshError(ctx context.Context, err error) applyErrorDetail {
	switch {
	case errors.Is(err, googleapi.ErrRedirectNotAllowed):
		return applyErrorDetail{
			Code:    applyErrRedirectBlocked,
			Message: "OAuth token refresh attempted a disallowed redirect; write was not sent.",
		}
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
		return applyErrorDetail{
			Code:    applyErrTimeout,
			Message: "OAuth token refresh timed out; write was not sent.",
		}
	case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
		return applyErrorDetail{
			Code:    applyErrCancelled,
			Message: "Request was cancelled during OAuth token refresh; write was not sent.",
		}
	default:
		return applyErrorDetail{
			Code:    applyErrAuthRefresh,
			Message: "Failed to refresh Google OAuth access token; write was not sent.",
		}
	}
}

func classifyDispatchError(ctx context.Context, err error, status int) applyErrorDetail {
	detail := applyErrorDetail{HTTPStatus: status}

	switch {
	case errors.Is(err, googleapi.ErrRedirectNotAllowed):
		detail.Code = applyErrRedirectBlocked
		detail.Message = "Upstream API returned a disallowed redirect. " + reconcileReadGuidance
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
		detail.Code = applyErrTimeout
		detail.Message = "Upstream write timed out after dispatch. " + reconcileReadGuidance
	case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
		detail.Code = applyErrCancelled
		detail.Message = "Request was cancelled after write dispatch. " + reconcileReadGuidance
	default:
		detail.Code = applyErrTransport
		detail.Message = "Upstream transport failed after write dispatch. " + reconcileReadGuidance
	}

	return detail
}

func classifyApplyHTTPError(op *writeOp, status int, body []byte) *safeToolError {
	dryRunFalse := false

	var googleCode int
	var googleStatus string

	if len(body) <= maxApplyResponseBytes {
		googleCode, googleStatus = extractSafeGoogleErrorFields(status, body)
	}

	detail := applyErrorDetail{
		HTTPStatus:   status,
		GoogleCode:   googleCode,
		GoogleStatus: googleStatus,
	}

	switch {
	case status >= 300 && status < 400:
		detail.Code = applyErrRedirectBlocked
		detail.Message = "Upstream API returned a disallowed redirect. " + reconcileReadGuidance

		return newApplyFailure(op.ID, &dryRunFalse, status, outcomeUnknown, detail)
	case status == http.StatusRequestTimeout:
		detail.Code = applyErrUpstreamTimeout
		detail.Message = "Upstream API timed out (HTTP 408). " + reconcileReadGuidance

		return newApplyFailure(op.ID, &dryRunFalse, status, outcomeUnknown, detail)
	case status >= 400 && status < 500:
		detail.Code, detail.Message = classifyApply4xx(status)
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			detail.Hint = writeScopeRemediationHint(op.Service)
		}

		return newApplyFailure(op.ID, &dryRunFalse, status, outcomeRejected, detail)
	default:
		detail.Code = applyErrUpstreamError
		detail.Message = "Upstream API returned a server error. " + reconcileReadGuidance

		return newApplyFailure(op.ID, &dryRunFalse, status, outcomeUnknown, detail)
	}
}

func classifyApply4xx(status int) (code, msg string) {
	switch status {
	case http.StatusBadRequest:
		return errCodeInvalidArguments, "Upstream Google API rejected the write request as invalid."
	case http.StatusUnauthorized:
		return applyErrUnauthenticated, "Upstream Google API rejected authentication for this write."
	case http.StatusForbidden:
		return applyErrPermissionDenied, "Upstream Google API denied permission for this write."
	case http.StatusNotFound:
		return applyErrNotFound, "Target resource was not found by the upstream Google API."
	case http.StatusConflict, http.StatusPreconditionFailed:
		return applyErrConflict, "Upstream Google API rejected the write due to a revision or precondition conflict."
	case http.StatusTooManyRequests:
		return applyErrRateLimited, "Upstream Google API rate-limited this write request."
	default:
		return applyErrUpstreamClient, "Upstream Google API rejected the write request."
	}
}

func extractSafeGoogleErrorFields(httpStatus int, body []byte) (int, string) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return 0, ""
	}

	var envelope struct {
		Error *struct {
			Code   int    `json:"code"`
			Status string `json:"status"`
		} `json:"error"`
	}

	if err := json.Unmarshal(trimmed, &envelope); err != nil || envelope.Error == nil {
		return 0, ""
	}

	var gCode int
	if envelope.Error.Code == httpStatus && envelope.Error.Code > 0 {
		gCode = envelope.Error.Code
	}

	var gStatus string
	if _, ok := allowedGoogleErrorStatuses[envelope.Error.Status]; ok {
		gStatus = envelope.Error.Status
	}

	return gCode, gStatus
}

// --- Strict JSON decoder (rejects duplicate keys, trailing data, coercion) ---

type applyEnvelope struct {
	op      string
	dryRun  bool
	account string
	args    map[string]any
	body    map[string]any
}

func decodeStrictApplyEnvelope(raw json.RawMessage) (applyEnvelope, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return applyEnvelope{}, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Request arguments must be a JSON object.",
		})
	}

	val, err := parseStrictJSONValue(trimmed)
	if err != nil {
		msg := "Request arguments must be a valid JSON object without duplicate keys or trailing input."
		if errors.Is(err, errStrictJSONDuplicateKey) {
			msg = "Duplicate JSON keys are not allowed."
		}

		return applyEnvelope{}, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: msg,
		})
	}

	obj, ok := val.(map[string]any)
	if !ok {
		return applyEnvelope{}, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Request arguments must be a JSON object.",
		})
	}

	for key := range obj {
		switch key {
		case "op", "body", "args", "account", "dry_run":
		default:
			return applyEnvelope{}, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
				Code:    errCodeInvalidArguments,
				Message: "Request contains an unsupported top-level field.",
			})
		}
	}

	rawDryRun, hasDryRun := obj["dry_run"]
	dryRun, isBool := rawDryRun.(bool)

	if !hasDryRun || !isBool {
		return applyEnvelope{}, newApplyFailure("", nil, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Boolean field dry_run is required (true to preview, false to execute).",
		})
	}

	rawOp, hasOp := obj["op"]
	opStr, isStr := rawOp.(string)

	if !hasOp || !isStr || strings.TrimSpace(opStr) == "" || opStr != strings.TrimSpace(opStr) {
		return applyEnvelope{}, newApplyFailure("", &dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Canonical string field op is required.",
		})
	}

	rawBody, hasBody := obj["body"]
	bodyObj, isBodyObj := rawBody.(map[string]any)

	if !hasBody || !isBodyObj {
		return applyEnvelope{}, newApplyFailure("", &dryRun, 0, outcomeNotSent, applyErrorDetail{
			Code:    errCodeInvalidArguments,
			Message: "Object field body is required.",
		})
	}

	argsObj := map[string]any{}

	if rawArgsVal, hasArgs := obj["args"]; hasArgs {
		parsedArgs, isArgsObj := rawArgsVal.(map[string]any)
		if !isArgsObj {
			return applyEnvelope{}, newApplyFailure("", &dryRun, 0, outcomeNotSent, applyErrorDetail{
				Code:    errCodeInvalidArguments,
				Message: "Optional field args must be a JSON object when provided.",
			})
		}

		argsObj = parsedArgs
	}

	account := ""

	if rawAccount, hasAccount := obj["account"]; hasAccount {
		accStr, isAccStr := rawAccount.(string)
		if !isAccStr || strings.TrimSpace(accStr) == "" {
			return applyEnvelope{}, newApplyFailure("", &dryRun, 0, outcomeNotSent, applyErrorDetail{
				Code:    errCodeInvalidArguments,
				Message: "Optional field account must be a non-blank string when provided.",
			})
		}

		account = strings.TrimSpace(accStr)
	}

	return applyEnvelope{
		op:      opStr,
		dryRun:  dryRun,
		account: account,
		args:    argsObj,
		body:    bodyObj,
	}, nil
}

func parseStrictJSONValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrictTokenValue(dec, 0)
	if err != nil {
		return nil, err
	}

	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return nil, errStrictJSONTrailing
	}

	return val, nil
}

func decodeStrictTokenValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxApplyJSONDepth {
		return nil, errStrictJSONDepth
	}

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errStrictJSONInvalid, err)
	}

	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}

	switch delim {
	case '{':
		obj := make(map[string]any)

		for dec.More() {
			keyTok, keyErr := dec.Token()
			if keyErr != nil {
				return nil, fmt.Errorf("%w: %w", errStrictJSONInvalid, keyErr)
			}

			key, ok := keyTok.(string)
			if !ok {
				return nil, errStrictJSONInvalid
			}

			if _, dup := obj[key]; dup {
				return nil, errStrictJSONDuplicateKey
			}

			val, valErr := decodeStrictTokenValue(dec, depth+1)
			if valErr != nil {
				return nil, valErr
			}

			obj[key] = val
		}

		endTok, endErr := dec.Token()
		if endErr != nil || endTok != json.Delim('}') {
			return nil, errStrictJSONInvalid
		}

		return obj, nil
	case '[':
		arr := make([]any, 0)

		for dec.More() {
			elem, elemErr := decodeStrictTokenValue(dec, depth+1)
			if elemErr != nil {
				return nil, elemErr
			}

			arr = append(arr, elem)
		}

		endTok, endErr := dec.Token()
		if endErr != nil || endTok != json.Delim(']') {
			return nil, errStrictJSONInvalid
		}

		return arr, nil
	default:
		return nil, errStrictJSONInvalid
	}
}

func compactStrictJSON(val map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(val); err != nil {
		return nil, fmt.Errorf("encode compacted body: %w", err)
	}

	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// --- Path & query binding with exact host pin ---

func validateApplyArgs(op *writeOp, rawArgs map[string]any) (map[string]string, url.Values, map[string]string, error) {
	pathVals := make(map[string]string)
	queryVals := url.Values{}
	validated := make(map[string]string, len(rawArgs))

	for name := range rawArgs {
		if _, ok := op.paramsByName[name]; !ok {
			return nil, nil, nil, fmt.Errorf("%w: unsupported parameter in args", errApplyInvalidParam)
		}
	}

	for _, p := range op.Params {
		rawVal, provided := rawArgs[p.Name]
		if !provided {
			if p.Required {
				return nil, nil, nil, fmt.Errorf("%w: missing required parameter %q", errApplyInvalidParam, p.Name)
			}

			continue
		}

		strVal, ok := rawVal.(string)
		if !ok || strings.TrimSpace(strVal) == "" {
			return nil, nil, nil, fmt.Errorf("%w: parameter %q must be a non-blank string", errApplyInvalidParam, p.Name)
		}

		if len(p.Enum) > 0 && !slices.Contains(p.Enum, strVal) {
			return nil, nil, nil, fmt.Errorf("%w: parameter %q has disallowed value", errApplyInvalidParam, p.Name)
		}

		if containsControlRune(strVal) {
			return nil, nil, nil, fmt.Errorf("%w: parameter %q contains control characters", errApplyInvalidParam, p.Name)
		}

		validated[p.Name] = strVal

		switch p.Location {
		case paramLocPath:
			pathVals[p.Name] = strVal
		case paramLocQuery:
			queryVals.Set(p.Name, strVal)
		default:
			return nil, nil, nil, fmt.Errorf("%w: unsupported parameter location", errApplyInvalidParam)
		}
	}

	return pathVals, queryVals, validated, nil
}

func buildWriteRequestURL(op *writeOp, pathVals map[string]string, queryVals url.Values) (string, error) {
	expandedPath, err := expandWritePath(op, pathVals)
	if err != nil {
		return "", err
	}

	rawURL := op.Origin + "/" + strings.TrimLeft(expandedPath, "/")
	if encoded := queryVals.Encode(); encoded != "" {
		rawURL += "?" + encoded
	}

	parsed, parseErr := url.Parse(rawURL)
	if parseErr != nil ||
		parsed.Scheme != httpsScheme ||
		parsed.Host != op.host ||
		parsed.Port() != "" ||
		parsed.User != nil ||
		parsed.Fragment != "" {
		return "", fmt.Errorf("%w: final request URL failed exact host pin", errApplyInvalidParam)
	}

	return rawURL, nil
}

func expandWritePath(op *writeOp, pathVals map[string]string) (string, error) {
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
			return "", fmt.Errorf("%w: malformed path template", errApplyInvalidParam)
		}

		paramName := tmpl[:closeIdx]
		tmpl = tmpl[closeIdx+1:]

		val, ok := pathVals[paramName]
		if !ok {
			return "", fmt.Errorf("%w: missing path parameter %q", errApplyInvalidParam, paramName)
		}

		escaped, err := escapeWritePathSegment(op, paramName, val)
		if err != nil {
			return "", err
		}

		out.WriteString(escaped)
	}

	return out.String(), nil
}

func escapeWritePathSegment(op *writeOp, paramName, val string) (string, error) {
	if strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("%w: path parameter %q cannot be empty", errApplyInvalidParam, paramName)
	}

	if containsControlRune(val) {
		return "", fmt.Errorf("%w: path parameter %q contains control characters", errApplyInvalidParam, paramName)
	}

	if val == "." || val == ".." {
		return "", fmt.Errorf("%w: path parameter %q contains disallowed dot segment", errApplyInvalidParam, paramName)
	}

	if strings.ContainsAny(val, `/\?#`) {
		return "", fmt.Errorf("%w: path parameter %q contains disallowed URL delimiter", errApplyInvalidParam, paramName)
	}

	if containsPercentEscape(val) {
		return "", fmt.Errorf("%w: path parameter %q contains pre-escaped percent sequence", errApplyInvalidParam, paramName)
	}

	if re, hasPattern := op.patternCache[paramName]; hasPattern {
		if !re.MatchString(val) {
			return "", fmt.Errorf("%w: path parameter %q does not match required pattern", errApplyInvalidParam, paramName)
		}
	}

	return url.PathEscape(val), nil
}

func containsControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}

	return false
}

func containsPercentEscape(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			return true
		}
	}

	return false
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// --- Closed D1 body validators (recursively exact keys & types, zero passthrough) ---

func validateWriteBody(validator string, body map[string]any) error {
	switch validator {
	case writepolicy.BodyValidatorSlidesCreate, writepolicy.BodyValidatorDocsCreate:
		return validateTitleOnlyBody(body)
	case writepolicy.BodyValidatorSlidesBatchUpdate:
		return validateSlidesBatchUpdateBody(body)
	case writepolicy.BodyValidatorDocsBatchUpdate:
		return validateDocsBatchUpdateBody(body)
	case writepolicy.BodyValidatorSheetsCreate:
		return validateSheetsCreateBody(body)
	case writepolicy.BodyValidatorSheetsValues:
		return validateSheetsValuesBody(body)
	case writepolicy.BodyValidatorSheetsBatchUpdate:
		return validateSheetsBatchUpdateBody(body)
	case writepolicy.BodyValidatorTasksInsert:
		return validateTaskBody(body, true)
	case writepolicy.BodyValidatorTasksPatch:
		return validateTaskBody(body, false)
	default:
		return fmt.Errorf("%w: unknown body validator", errApplyInvalidBody)
	}
}

func requireAllowedKeys(obj map[string]any, allowed ...string) error {
	for k := range obj {
		if !slices.Contains(allowed, k) {
			return fmt.Errorf("%w: disallowed field in request body", errApplyInvalidBody)
		}
	}

	return nil
}

func requireNonBlankString(val any, field string) error {
	s, ok := val.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return fmt.Errorf("%w: %s must be a non-blank string", errApplyInvalidBody, field)
	}

	return nil
}

func requireNonEmptyString(val any, field string) error {
	s, ok := val.(string)
	if !ok || s == "" {
		return fmt.Errorf("%w: %s must be a non-empty string", errApplyInvalidBody, field)
	}

	return nil
}

func requireIntInRange(val any, field string, minVal, maxVal int64) error {
	num, ok := val.(json.Number)
	if !ok {
		return fmt.Errorf("%w: %s must be an integer", errApplyInvalidBody, field)
	}

	parsed, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil || parsed < minVal || parsed > maxVal {
		return fmt.Errorf("%w: %s must be an integer between %d and %d", errApplyInvalidBody, field, minVal, maxVal)
	}

	return nil
}

func validateTitleOnlyBody(body map[string]any) error {
	if err := requireAllowedKeys(body, "title"); err != nil {
		return err
	}

	return requireNonBlankString(body["title"], "title")
}

func validateWriteControl(raw any) error {
	wc, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: writeControl must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(wc, "requiredRevisionId"); err != nil {
		return err
	}

	return requireNonBlankString(wc["requiredRevisionId"], "writeControl.requiredRevisionId")
}

func validateContainsText(raw any) error {
	ct, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: containsText must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(ct, "text", "matchCase"); err != nil {
		return err
	}

	if err := requireNonEmptyString(ct["text"], "containsText.text"); err != nil {
		return err
	}

	if _, ok := ct["matchCase"].(bool); !ok {
		return fmt.Errorf("%w: containsText.matchCase must be a boolean", errApplyInvalidBody)
	}

	return nil
}

func validateBatchRequestsArray(raw any) ([]map[string]any, error) {
	arr, ok := raw.([]any)
	if !ok || len(arr) < 1 || len(arr) > maxApplyBatchRequests {
		return nil, fmt.Errorf("%w: requests must be an array of 1 to %d objects", errApplyInvalidBody, maxApplyBatchRequests)
	}

	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		obj, isObj := item.(map[string]any)
		if !isObj || len(obj) != 1 {
			return nil, fmt.Errorf("%w: each request item must be an object with exactly one allowed variant", errApplyInvalidBody)
		}

		out = append(out, obj)
	}

	return out, nil
}

func validateSlidesBatchUpdateBody(body map[string]any) error {
	if err := requireAllowedKeys(body, "requests", "writeControl"); err != nil {
		return err
	}

	reqs, err := validateBatchRequestsArray(body["requests"])
	if err != nil {
		return err
	}

	for _, item := range reqs {
		if rawReplace, ok := item["replaceAllText"]; ok {
			if err := validateSlidesReplaceAllText(rawReplace); err != nil {
				return err
			}

			continue
		}

		if rawInsert, ok := item["insertText"]; ok {
			if err := validateSlidesInsertText(rawInsert); err != nil {
				return err
			}

			continue
		}

		return fmt.Errorf("%w: disallowed Slides batchUpdate request variant", errApplyInvalidBody)
	}

	if rawWC, hasWC := body["writeControl"]; hasWC {
		return validateWriteControl(rawWC)
	}

	return nil
}

func validateSlidesReplaceAllText(raw any) error {
	obj, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: replaceAllText must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(obj, "containsText", "replaceText", "pageObjectIds"); err != nil {
		return err
	}

	if err := validateContainsText(obj["containsText"]); err != nil {
		return err
	}

	if _, ok := obj["replaceText"].(string); !ok {
		return fmt.Errorf("%w: replaceAllText.replaceText must be a string", errApplyInvalidBody)
	}

	if rawPages, hasPages := obj["pageObjectIds"]; hasPages {
		pages, isArr := rawPages.([]any)
		if !isArr || len(pages) == 0 {
			return fmt.Errorf("%w: replaceAllText.pageObjectIds must be a non-empty string array", errApplyInvalidBody)
		}

		for _, p := range pages {
			if err := requireNonBlankString(p, "replaceAllText.pageObjectIds[]"); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateSlidesInsertText(raw any) error {
	obj, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: insertText must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(obj, "objectId", "insertionIndex", "text"); err != nil {
		return err
	}

	if err := requireNonBlankString(obj["objectId"], "insertText.objectId"); err != nil {
		return err
	}

	if err := requireIntInRange(obj["insertionIndex"], "insertText.insertionIndex", 0, math.MaxInt32); err != nil {
		return err
	}

	return requireNonEmptyString(obj["text"], "insertText.text")
}

func validateDocsBatchUpdateBody(body map[string]any) error {
	if err := requireAllowedKeys(body, "requests", "writeControl"); err != nil {
		return err
	}

	reqs, err := validateBatchRequestsArray(body["requests"])
	if err != nil {
		return err
	}

	for _, item := range reqs {
		if rawReplace, ok := item["replaceAllText"]; ok {
			if err := validateDocsReplaceAllText(rawReplace); err != nil {
				return err
			}

			continue
		}

		if rawInsert, ok := item["insertText"]; ok {
			if err := validateDocsInsertText(rawInsert); err != nil {
				return err
			}

			continue
		}

		return fmt.Errorf("%w: disallowed Docs batchUpdate request variant", errApplyInvalidBody)
	}

	if rawWC, hasWC := body["writeControl"]; hasWC {
		return validateWriteControl(rawWC)
	}

	return nil
}

func validateDocsReplaceAllText(raw any) error {
	obj, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: replaceAllText must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(obj, "containsText", "replaceText"); err != nil {
		return err
	}

	if err := validateContainsText(obj["containsText"]); err != nil {
		return err
	}

	if _, ok := obj["replaceText"].(string); !ok {
		return fmt.Errorf("%w: replaceAllText.replaceText must be a string", errApplyInvalidBody)
	}

	return nil
}

func validateDocsInsertText(raw any) error {
	obj, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: insertText must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(obj, "text", "location"); err != nil {
		return err
	}

	if err := requireNonEmptyString(obj["text"], "insertText.text"); err != nil {
		return err
	}

	loc, ok := obj["location"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: insertText.location must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(loc, "index"); err != nil {
		return err
	}

	return requireIntInRange(loc["index"], "insertText.location.index", 1, math.MaxInt32)
}

func validateSheetsCreateBody(body map[string]any) error {
	if err := requireAllowedKeys(body, "properties"); err != nil {
		return err
	}

	props, ok := body["properties"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: properties must be an object", errApplyInvalidBody)
	}

	if err := requireAllowedKeys(props, "title"); err != nil {
		return err
	}

	return requireNonBlankString(props["title"], "properties.title")
}

func validateSheetsValuesBody(body map[string]any) error {
	if err := requireAllowedKeys(body, "values", "majorDimension"); err != nil {
		return err
	}

	rows, ok := body["values"].([]any)
	if !ok || len(rows) == 0 {
		return fmt.Errorf("%w: values must be a non-empty array of non-empty rows", errApplyInvalidBody)
	}

	for _, rawRow := range rows {
		row, isRow := rawRow.([]any)
		if !isRow || len(row) == 0 {
			return fmt.Errorf("%w: each row in values must be a non-empty array", errApplyInvalidBody)
		}

		for _, cell := range row {
			switch v := cell.(type) {
			case string, bool:
			case json.Number:
				f, err := v.Float64()
				if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
					return fmt.Errorf("%w: numeric cell must be finite", errApplyInvalidBody)
				}
			default:
				return fmt.Errorf("%w: cell values must be strings, finite numbers, or booleans", errApplyInvalidBody)
			}
		}
	}

	if rawDim, hasDim := body["majorDimension"]; hasDim {
		dim, ok := rawDim.(string)
		if !ok || (dim != "ROWS" && dim != "COLUMNS") {
			return fmt.Errorf("%w: majorDimension must be ROWS or COLUMNS", errApplyInvalidBody)
		}
	}

	return nil
}

func validateSheetsBatchUpdateBody(body map[string]any) error {
	if err := requireAllowedKeys(body, "requests"); err != nil {
		return err
	}

	reqs, err := validateBatchRequestsArray(body["requests"])
	if err != nil {
		return err
	}

	for _, item := range reqs {
		rawAddSheet, ok := item["addSheet"]
		if !ok {
			return fmt.Errorf("%w: disallowed Sheets batchUpdate request variant", errApplyInvalidBody)
		}

		addObj, isObj := rawAddSheet.(map[string]any)
		if !isObj {
			return fmt.Errorf("%w: addSheet must be an object", errApplyInvalidBody)
		}

		if err := requireAllowedKeys(addObj, "properties"); err != nil {
			return err
		}

		props, isProps := addObj["properties"].(map[string]any)
		if !isProps {
			return fmt.Errorf("%w: addSheet.properties must be an object", errApplyInvalidBody)
		}

		if err := requireAllowedKeys(props, "title"); err != nil {
			return err
		}

		if err := requireNonBlankString(props["title"], "addSheet.properties.title"); err != nil {
			return err
		}
	}

	return nil
}

func validateTaskBody(body map[string]any, requireTitle bool) error {
	if err := requireAllowedKeys(body, "title", "notes", "due", "status"); err != nil {
		return err
	}

	if requireTitle {
		if err := requireNonBlankString(body["title"], "title"); err != nil {
			return err
		}
	} else {
		if len(body) == 0 {
			return fmt.Errorf("%w: patch body must include at least one allowed task field", errApplyInvalidBody)
		}

		if rawTitle, hasTitle := body["title"]; hasTitle {
			if err := requireNonBlankString(rawTitle, "title"); err != nil {
				return err
			}
		}
	}

	if rawNotes, hasNotes := body["notes"]; hasNotes {
		if _, ok := rawNotes.(string); !ok {
			return fmt.Errorf("%w: notes must be a string", errApplyInvalidBody)
		}
	}

	if rawDue, hasDue := body["due"]; hasDue {
		dueStr, ok := rawDue.(string)
		if !ok || strings.TrimSpace(dueStr) == "" {
			return fmt.Errorf("%w: due must be an RFC 3339 timestamp string", errApplyInvalidBody)
		}

		if !strictRFC3339Regexp.MatchString(dueStr) {
			return fmt.Errorf("%w: due must be a valid RFC 3339 timestamp", errApplyInvalidBody)
		}

		if _, parseErr := time.Parse(time.RFC3339Nano, dueStr); parseErr != nil {
			return fmt.Errorf("%w: due must be a valid RFC 3339 timestamp", errApplyInvalidBody)
		}
	}

	if rawStatus, hasStatus := body["status"]; hasStatus {
		statusStr, ok := rawStatus.(string)
		if !ok || (statusStr != "needsAction" && statusStr != "completed") {
			return fmt.Errorf("%w: status must be needsAction or completed", errApplyInvalidBody)
		}
	}

	return nil
}

// --- Safe metadata-only response projection ---

type batchWriteControlResponse struct {
	RequiredRevisionID string `json:"requiredRevisionId"` //nolint:tagliatelle // Google API schema.
}

type replaceAllTextReply struct {
	OccurrencesChanged *int64 `json:"occurrencesChanged"` //nolint:tagliatelle // Google API schema.
}

type textBatchReply struct {
	ReplaceAllText *replaceAllTextReply `json:"replaceAllText"` //nolint:tagliatelle // Google API schema.
}

type sheetsValuesUpdateMetadata struct {
	UpdatedRange   string `json:"updatedRange"`   //nolint:tagliatelle // Google API schema.
	UpdatedRows    *int64 `json:"updatedRows"`    //nolint:tagliatelle // Google API schema.
	UpdatedColumns *int64 `json:"updatedColumns"` //nolint:tagliatelle // Google API schema.
	UpdatedCells   *int64 `json:"updatedCells"`   //nolint:tagliatelle // Google API schema.
}

func projectWriteResult(opID string, body []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errApplyInvalidResponse
	}

	switch opID {
	case "slides.presentations.create":
		var resp struct {
			PresentationID string `json:"presentationId"` //nolint:tagliatelle // Google API schema.
			RevisionID     string `json:"revisionId"`     //nolint:tagliatelle // Google API schema.
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.PresentationID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := map[string]any{"presentationId": resp.PresentationID}
		if resp.RevisionID != "" {
			out["revisionId"] = resp.RevisionID
		}

		return out, nil

	case "slides.presentations.batchUpdate":
		var resp struct {
			PresentationID string                     `json:"presentationId"` //nolint:tagliatelle // Google API schema.
			WriteControl   *batchWriteControlResponse `json:"writeControl"`   //nolint:tagliatelle // Google API schema.
			Replies        []textBatchReply           `json:"replies"`
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.PresentationID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := map[string]any{"presentationId": resp.PresentationID}
		if resp.WriteControl != nil && resp.WriteControl.RequiredRevisionID != "" {
			out["revisionId"] = resp.WriteControl.RequiredRevisionID
		}

		if len(resp.Replies) > 0 {
			out["replies"] = projectTextBatchReplies(resp.Replies)
		}

		return out, nil

	case "docs.documents.create":
		var resp struct {
			DocumentID string `json:"documentId"` //nolint:tagliatelle // Google API schema.
			RevisionID string `json:"revisionId"` //nolint:tagliatelle // Google API schema.
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.DocumentID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := map[string]any{"documentId": resp.DocumentID}
		if resp.RevisionID != "" {
			out["revisionId"] = resp.RevisionID
		}

		return out, nil

	case "docs.documents.batchUpdate":
		var resp struct {
			DocumentID   string                     `json:"documentId"`   //nolint:tagliatelle // Google API schema.
			WriteControl *batchWriteControlResponse `json:"writeControl"` //nolint:tagliatelle // Google API schema.
			Replies      []textBatchReply           `json:"replies"`
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.DocumentID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := map[string]any{"documentId": resp.DocumentID}
		if resp.WriteControl != nil && resp.WriteControl.RequiredRevisionID != "" {
			out["revisionId"] = resp.WriteControl.RequiredRevisionID
		}

		if len(resp.Replies) > 0 {
			out["replies"] = projectTextBatchReplies(resp.Replies)
		}

		return out, nil

	case "sheets.spreadsheets.create":
		var resp struct {
			SpreadsheetID string `json:"spreadsheetId"` //nolint:tagliatelle // Google API schema.
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.SpreadsheetID) == "" {
			return nil, errApplyInvalidResponse
		}

		return map[string]any{"spreadsheetId": resp.SpreadsheetID}, nil

	case "sheets.spreadsheets.values.update":
		var resp struct {
			SpreadsheetID string `json:"spreadsheetId"` //nolint:tagliatelle // Google API schema.
			sheetsValuesUpdateMetadata
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.SpreadsheetID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := projectValuesUpdateMeta(resp.sheetsValuesUpdateMetadata)
		out["spreadsheetId"] = resp.SpreadsheetID

		return out, nil

	case "sheets.spreadsheets.values.append":
		var resp struct {
			SpreadsheetID string                      `json:"spreadsheetId"` //nolint:tagliatelle // Google API schema.
			Updates       *sheetsValuesUpdateMetadata `json:"updates"`
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.SpreadsheetID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := map[string]any{"spreadsheetId": resp.SpreadsheetID}
		if resp.Updates != nil {
			out["updates"] = projectValuesUpdateMeta(*resp.Updates)
		}

		return out, nil

	case "sheets.spreadsheets.batchUpdate":
		var resp struct {
			SpreadsheetID string `json:"spreadsheetId"` //nolint:tagliatelle // Google API schema.
			Replies       []struct {
				AddSheet *struct {
					Properties *struct {
						SheetID *int64 `json:"sheetId"` //nolint:tagliatelle // Google API schema.
					} `json:"properties"`
				} `json:"addSheet"` //nolint:tagliatelle // Google API schema.
			} `json:"replies"`
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.SpreadsheetID) == "" {
			return nil, errApplyInvalidResponse
		}

		out := map[string]any{"spreadsheetId": resp.SpreadsheetID}

		if len(resp.Replies) > 0 {
			projectedReplies := make([]map[string]any, 0, len(resp.Replies))
			for _, rep := range resp.Replies {
				if rep.AddSheet != nil && rep.AddSheet.Properties != nil && rep.AddSheet.Properties.SheetID != nil {
					projectedReplies = append(projectedReplies, map[string]any{
						"addSheet": map[string]any{
							"sheetId": *rep.AddSheet.Properties.SheetID,
						},
					})
				} else {
					projectedReplies = append(projectedReplies, map[string]any{})
				}
			}

			out["replies"] = projectedReplies
		}

		return out, nil

	case "tasks.tasks.insert", "tasks.tasks.patch":
		var resp struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil || strings.TrimSpace(resp.ID) == "" {
			return nil, errApplyInvalidResponse
		}

		return map[string]any{"id": resp.ID}, nil

	default:
		return nil, errApplyInvalidResponse
	}
}

func projectTextBatchReplies(replies []textBatchReply) []map[string]any {
	out := make([]map[string]any, 0, len(replies))
	for _, rep := range replies {
		if rep.ReplaceAllText != nil {
			var count int64
			if rep.ReplaceAllText.OccurrencesChanged != nil {
				count = *rep.ReplaceAllText.OccurrencesChanged
			}

			out = append(out, map[string]any{
				"replaceAllText": map[string]any{
					"occurrencesChanged": count,
				},
			})
		} else {
			out = append(out, map[string]any{})
		}
	}

	return out
}

func projectValuesUpdateMeta(meta sheetsValuesUpdateMetadata) map[string]any {
	out := make(map[string]any, 5)
	if meta.UpdatedRange != "" {
		out["updatedRange"] = meta.UpdatedRange
	}

	if meta.UpdatedRows != nil {
		out["updatedRows"] = *meta.UpdatedRows
	}

	if meta.UpdatedColumns != nil {
		out["updatedColumns"] = *meta.UpdatedColumns
	}

	if meta.UpdatedCells != nil {
		out["updatedCells"] = *meta.UpdatedCells
	}

	return out
}
