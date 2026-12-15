import {
  asArray,
  asObject,
  expandWorkitToolNames,
  extractSafePreviewEntries,
  firstString,
  formatSafeError,
  isPlainObject,
  isSensitiveKey,
  normalizeToolName,
  parseToolPayload,
  readArgField,
  sanitizeScopeToken,
  truncateText,
} from '../payload.js'
import { ActionButton, Card, ErrorBanner, h, styles, WarningBanner } from '../ui.js'

export const WRITE_APPROVAL_BARE_TOOLS = [
  'workit_apply',
  'gmail_send',
  'calendar_create_event',
]

export const WRITE_APPROVAL_TOOLS = expandWorkitToolNames(WRITE_APPROVAL_BARE_TOOLS)

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/

const WRITE_ARG_KEYS = [
  'op',
  'dry_run',
  'args',
  'params',
  'body',
  'account',
  'to',
  'cc',
  'subject',
  'calendar_id',
  'summary',
  'description',
  'location',
  'start',
  'end',
  'attendees',
]

function normalizeSessionId(rawSessionId) {
  if (typeof rawSessionId !== 'string' || CONTROL_CHAR_RE.test(rawSessionId)) {
    return ''
  }
  return rawSessionId.trim()
}

function isRosterEntryWritable(entry) {
  if (!isPlainObject(entry)) {
    return true
  }
  if (entry.writable === false || entry.canSend === false || entry.can_send === false) {
    return false
  }
  if (
    Boolean(entry.readOnly) ||
    Boolean(entry.readonly) ||
    Boolean(entry.read_only) ||
    Boolean(entry.disabled)
  ) {
    return false
  }
  const status = firstString(entry.status, entry.state).toLowerCase()
  if (
    status === 'archived' ||
    status === 'closed' ||
    status === 'ended' ||
    status === 'readonly' ||
    status === 'read_only' ||
    status === 'deleted'
  ) {
    return false
  }
  const mode = firstString(entry.mode, entry.role).toLowerCase()
  if (mode === 'readonly' || mode === 'read_only' || mode === 'observer' || mode === 'viewer') {
    return false
  }
  return true
}

function isRosterWritable(roster, sessionId) {
  if (roster === undefined || roster === null) {
    return true
  }
  if (typeof roster === 'boolean') {
    return roster
  }
  if (Array.isArray(roster)) {
    const matched = roster.find(
      (item) =>
        isPlainObject(item) &&
        (item.sessionId === sessionId || item.session_id === sessionId || item.id === sessionId),
    )
    if (matched) {
      return isRosterEntryWritable(matched)
    }
    const hasSessionEntries = roster.some(
      (item) =>
        isPlainObject(item) &&
        (typeof item.sessionId === 'string' || typeof item.session_id === 'string' || typeof item.id === 'string'),
    )
    return !hasSessionEntries
  }
  if (isPlainObject(roster)) {
    if (!isRosterEntryWritable(roster)) {
      return false
    }
    if (Array.isArray(roster.sessions)) {
      return isRosterWritable(roster.sessions, sessionId)
    }
    if (Array.isArray(roster.members)) {
      return isRosterWritable(roster.members, sessionId)
    }
  }
  return true
}

function sanitizeForDigest(value, depth = 0) {
  if (depth > 4 || value === undefined || value === null) {
    return null
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return value
  }
  if (Array.isArray(value)) {
    return value.slice(0, 24).map((item) => sanitizeForDigest(item, depth + 1))
  }
  if (isPlainObject(value)) {
    const out = {}
    const keys = Object.keys(value).sort().slice(0, 24)
    for (const key of keys) {
      if (isSensitiveKey(key)) {
        continue
      }
      out[key] = sanitizeForDigest(value[key], depth + 1)
    }
    return out
  }
  return null
}

function fnv1aHex(input) {
  let hash = 0x811c9dc5
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return (hash >>> 0).toString(16).padStart(8, '0')
}

function computePreviewFingerprint(opId, obj, args, callId) {
  const payload = {
    callId: callId || '',
    op: opId || '',
    method: firstString(obj.http_method),
    url: firstString(obj.url_template),
    bodyBytes: Number.isFinite(Number(obj.body_bytes)) ? Number(obj.body_bytes) : null,
    params: sanitizeForDigest(obj.params),
    args: sanitizeForDigest(isPlainObject(args.args) ? args.args : args.params),
    body: sanitizeForDigest(isPlainObject(obj.body) ? obj.body : args.body),
  }
  return fnv1aHex(JSON.stringify(payload))
}

const NEGATIVE_WRITE_OUTCOMES = new Set([
  'rejected',
  'failed',
  'error',
  'not_sent',
  'not_applied',
  'not_created',
  'cancelled',
  'canceled',
  'denied',
  'aborted',
])

const ACTIVE_APPROVAL_STATUSES = new Set([
  'pending',
  'waiting',
  'open',
])

function isAllowedApprovalStatus(raw) {
  if (raw === undefined || raw === null || raw === '') {
    return true
  }
  if (typeof raw !== 'string') {
    return false
  }
  const normalized = raw.trim().toLowerCase()
  return normalized === '' || ACTIVE_APPROVAL_STATUSES.has(normalized)
}

function resolveWriteOutcome(toolName, data, args, done, isError) {
  const rawOutcome = data.outcome
  const outcome = firstString(rawOutcome).toLowerCase()
  const hasRawOutcome = rawOutcome !== undefined && rawOutcome !== null && rawOutcome !== ''
  const hasStructuredError = Boolean(data.error)
  const requestDryRun = args.dry_run
  const isRequestPreview = requestDryRun === true || requestDryRun === 'true'

  // Precedence 1: definitive `applied` outcome (never invert to Failed even if response read failed).
  if (rawOutcome === 'applied') {
    if (isError || hasStructuredError) {
      return {
        key: 'applied_verify',
        label: 'Applied (Verify)',
        tone: 'warning',
        isDryRun: false,
        needsReconcile: true,
      }
    }
    if (!done) {
      return {
        key: 'running',
        label: 'Running',
        tone: 'info',
        isDryRun: false,
        needsReconcile: false,
      }
    }
    if (toolName === 'workit_apply' && data.dry_run === false && requestDryRun === false) {
      return {
        key: 'executed',
        label: 'Executed',
        tone: 'success',
        isDryRun: false,
        needsReconcile: false,
      }
    }
    return {
      key: 'unverified',
      label: 'Unverified',
      tone: 'neutral',
      isDryRun: false,
      needsReconcile: false,
    }
  }

  // Precedence 2: uncertain/unknown outcome (warn against blind retry / duplicate writes).
  if (outcome === 'unknown' || outcome === 'uncertain') {
    return {
      key: 'uncertain',
      label: 'Uncertain',
      tone: 'warning',
      isDryRun: false,
      needsReconcile: true,
    }
  }

  // Precedence 3: explicit error or negative/failed write outcome.
  if (isError || hasStructuredError || NEGATIVE_WRITE_OUTCOMES.has(outcome)) {
    return {
      key: 'failed',
      label: 'Failed',
      tone: 'danger',
      isDryRun: false,
      needsReconcile: false,
    }
  }

  // Precedence 4: workit_apply dry-run preview (only workit_apply supports dry_run).
  if (toolName === 'workit_apply' && (data.dry_run === true || (!done && isRequestPreview))) {
    return {
      key: 'dry_run',
      label: 'Dry Run',
      tone: 'warning',
      isDryRun: true,
      needsReconcile: false,
    }
  }

  if (!done) {
    return {
      key: 'running',
      label: 'Running',
      tone: 'info',
      isDryRun: false,
      needsReconcile: false,
    }
  }

  // Precedence 5: affirmative tool-specific success evidence (done && !isError).
  // Reject any unrecognized non-empty outcome before checking IDs.
  if (outcome || hasRawOutcome) {
    return {
      key: 'unverified',
      label: 'Unverified',
      tone: 'neutral',
      isDryRun: false,
      needsReconcile: false,
    }
  }
  if (toolName === 'gmail_send' && Boolean(firstString(data.message_id, data.id))) {
    return {
      key: 'executed',
      label: 'Executed',
      tone: 'success',
      isDryRun: false,
      needsReconcile: false,
    }
  }
  if (
    toolName === 'calendar_create_event' &&
    Boolean(firstString(isPlainObject(data.event) ? data.event.id : '', data.id))
  ) {
    return {
      key: 'executed',
      label: 'Executed',
      tone: 'success',
      isDryRun: false,
      needsReconcile: false,
    }
  }

  return {
    key: 'unverified',
    label: 'Unverified',
    tone: 'neutral',
    isDryRun: false,
    needsReconcile: false,
  }
}

function buildTargetSummary(toolName, data, args) {
  const targetParts = []
  const responseParams = isPlainObject(data.params) ? data.params : {}
  const inputArgs = isPlainObject(args.args)
    ? args.args
    : isPlainObject(args.params)
      ? args.params
      : {}

  const to = firstString(args.to, data.to)
  const subject = firstString(args.subject, data.subject)
  const calendarId = firstString(args.calendar_id, data.calendar_id)
  const summary = firstString(args.summary, data.summary, data.event && data.event.summary)
  const targetId = firstString(
    responseParams.documentId,
    inputArgs.documentId,
    responseParams.spreadsheetId,
    inputArgs.spreadsheetId,
    responseParams.presentationId,
    inputArgs.presentationId,
    responseParams.tasklist,
    inputArgs.tasklist,
    responseParams.task,
    inputArgs.task,
    responseParams.fileId,
    inputArgs.fileId,
    responseParams.eventId,
    inputArgs.eventId,
    data.message_id,
    data.event && data.event.id,
  )

  if (to) targetParts.push(`To: ${truncateText(to, 80)}`)
  if (subject) targetParts.push(`Subject: ${truncateText(subject, 80)}`)
  if (calendarId) targetParts.push(`Calendar: ${calendarId}`)
  if (summary) targetParts.push(`Event: ${truncateText(summary, 80)}`)
  if (targetId) targetParts.push(`Target: ${truncateText(targetId, 48)}`)

  if (targetParts.length === 0 && data.http_method && data.url_template) {
    targetParts.push(`${data.http_method} ${truncateText(data.url_template, 96)}`)
  }
  if (targetParts.length === 0 && toolName) {
    targetParts.push(toolName)
  }
  return targetParts
}

function buildConfirmExecuteMessage(opId, targets, previewId) {
  const summaryParts = [...targets]
  if (previewId) {
    summaryParts.push(`preview #${previewId}`)
  }
  const detailText = summaryParts.length > 0 ? ` (${summaryParts.join(', ')})` : ''
  return `Confirm executing workit_apply for ${opId}${detailText} with dry_run: false.`
}

function resolveAnswerableApproval(safeProps, sessionId, callId) {
  if (!sessionId || !callId) {
    return ''
  }
  const candidates = [
    safeProps.approval,
    safeProps.pendingApproval,
    isPlainObject(safeProps.call) ? safeProps.call.approval : null,
  ]
  for (const candidate of candidates) {
    if (!isPlainObject(candidate)) {
      continue
    }
    const id = firstString(candidate.id, candidate.approvalId, candidate.requestId)
    if (!id) {
      continue
    }
    if (
      candidate.answerable !== true ||
      Boolean(candidate.resolved) ||
      Boolean(candidate.answered) ||
      Boolean(candidate.expired)
    ) {
      continue
    }
    if (!isAllowedApprovalStatus(candidate.status) || !isAllowedApprovalStatus(candidate.state)) {
      continue
    }
    const apprCallId = firstString(
      candidate.callId,
      candidate.call_id,
      candidate.toolCallId,
      candidate.tool_call_id,
    )
    const apprSessionId = normalizeSessionId(
      firstString(candidate.sessionId, candidate.session_id),
    )
    if (apprCallId === callId && apprSessionId === sessionId) {
      return id
    }
  }
  return ''
}

export function phraseWriteTool(arg) {
  try {
    const op = firstString(readArgField(arg, 'op'))
    const rawDryRun = readArgField(arg, 'dry_run')
    const isDryRun = rawDryRun === true || rawDryRun === 'true'
    const isLiveRun = rawDryRun === false || rawDryRun === 'false'
    if (op) {
      return {
        label: isDryRun
          ? `Previewing ${op} (dry run)`
          : isLiveRun
            ? `Executing ${op}`
            : `Running ${op}`,
        state: 'running',
      }
    }
    if (firstString(readArgField(arg, 'to'))) {
      return {
        label: 'Sending email',
        state: 'running',
      }
    }
    if (firstString(readArgField(arg, 'summary'))) {
      return {
        label: 'Creating calendar event',
        state: 'running',
      }
    }
    return {
      label: isDryRun
        ? 'Previewing write operation'
        : isLiveRun
          ? 'Executing write operation'
          : 'Running write operation',
      state: 'running',
    }
  } catch {
    return { label: 'Running write operation', state: 'running' }
  }
}

export function createWriteApprovalCard() {
  return {
    names: WRITE_APPROVAL_TOOLS,
    phrase: phraseWriteTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const done = Boolean(safeProps.done)
        const sessionId = normalizeSessionId(safeProps.sessionId)
        const callId = firstString(
          isPlainObject(safeProps.call) ? safeProps.call.callId : '',
          isPlainObject(safeProps.call) ? safeProps.call.id : '',
        )
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_apply'),
        )
        const { data, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: WRITE_ARG_KEYS,
        })
        const obj = asObject(data)
        const outcome = resolveWriteOutcome(toolName, obj, args, done, isError)
        const opId = firstString(obj.op, args.op, toolName)
        const targets = buildTargetSummary(toolName, obj, args)

        let payloadSource = null
        if (isPlainObject(obj.body)) {
          payloadSource = obj.body
        } else if (isPlainObject(args.body)) {
          payloadSource = args.body
        } else if (isPlainObject(obj.params)) {
          payloadSource = obj.params
        } else if (isPlainObject(args.args)) {
          payloadSource = args.args
        } else if (isPlainObject(args.params)) {
          payloadSource = args.params
        } else if (toolName === 'gmail_send') {
          payloadSource = {
            to: args.to,
            cc: args.cc,
            subject: args.subject,
          }
        } else if (toolName === 'calendar_create_event') {
          payloadSource = {
            calendar_id: args.calendar_id,
            summary: args.summary,
            start: args.start,
            end: args.end,
            location: args.location,
            attendees: args.attendees,
          }
        }
        const previewEntries = extractSafePreviewEntries(payloadSource, 6)
        const scopes = asArray(obj.required_scopes).map(sanitizeScopeToken).filter(Boolean)

        const actions = isPlainObject(safeProps.actions) ? safeProps.actions : null
        const pendingApprovalId = !done ? resolveAnswerableApproval(safeProps, sessionId, callId) : ''
        const canAnswerApproval = Boolean(
          pendingApprovalId && actions && typeof actions.answerApproval === 'function',
        )
        const canConfirmDryRun = Boolean(
          toolName === 'workit_apply' &&
          done &&
          outcome.key === 'dry_run' &&
          obj.dry_run === true &&
          !isError &&
          sessionId &&
          isRosterWritable(safeProps.roster, sessionId) &&
          actions &&
          typeof actions.send === 'function',
        )
        const previewId = canConfirmDryRun ? computePreviewFingerprint(opId, obj, args, callId) : ''

        const titleByTool = {
          workit_apply: `Write Operation: ${opId}`,
          gmail_send: 'Send Email',
          calendar_create_event: 'Create Calendar Event',
        }

        const reconcileMessage = outcome.key === 'applied_verify'
          ? formatSafeError(
              'Mutation succeeded upstream, but the response could not be read safely. Reconcile via workit_read before considering another write; do not blindly retry.',
              errorCode,
            )
          : outcome.key === 'uncertain'
            ? formatSafeError(
                'Outcome is uncertain. Reconcile state via workit_read before considering another write; do not blindly retry.',
                errorCode,
              )
            : ''

        return h(
          Card,
          {
            testId: 'write-approval',
            title: titleByTool[toolName] || `Write Operation: ${opId}`,
            badge: outcome.label,
            badgeTone: outcome.tone,
            subtitle: opId !== toolName ? toolName : undefined,
          },
          outcome.needsReconcile
            ? h(WarningBanner, { message: reconcileMessage })
            : outcome.key === 'failed'
              ? h(ErrorBanner, { message: formatSafeError('Write operation failed.', errorCode) })
              : null,
          targets.length > 0
            ? h('div', { style: styles.muted }, targets.join(' · '))
            : null,
          previewEntries.length > 0
            ? h(
                'div',
                { style: styles.rowList, 'data-workit-write-preview': outcome.key },
                previewEntries.map((entry) =>
                  h(
                    'div',
                    { key: entry.key, style: styles.rowTop },
                    h('code', { style: styles.code }, entry.key),
                    h('span', { style: styles.muted }, entry.value),
                  ),
                ),
              )
            : null,
          scopes.length > 0
            ? h('div', { style: styles.muted }, `Scopes: ${truncateText(scopes.join(', '), 160)}`)
            : null,
          canAnswerApproval
            ? h(
                'div',
                { style: styles.actionsRow },
                h(ActionButton, {
                  label: 'Allow',
                  primary: true,
                  testId: 'approve-write',
                  onClick: () => {
                    try {
                      Promise.resolve(actions.answerApproval(pendingApprovalId, 'allow')).catch(() => {})
                    } catch {
                      // Best-effort host action invocation.
                    }
                  },
                }),
                h(ActionButton, {
                  label: 'Reject',
                  danger: true,
                  testId: 'reject-write',
                  onClick: () => {
                    try {
                      Promise.resolve(actions.answerApproval(pendingApprovalId, 'reject')).catch(() => {})
                    } catch {
                      // Best-effort host action invocation.
                    }
                  },
                }),
              )
            : canConfirmDryRun
              ? h(
                  'div',
                  { style: styles.actionsRow },
                  h(ActionButton, {
                    label: 'Confirm & Execute',
                    primary: true,
                    testId: 'confirm-execute-write',
                    onClick: () => {
                      try {
                        Promise.resolve(
                          actions.send(sessionId, buildConfirmExecuteMessage(opId, targets, previewId)),
                        ).catch(() => {})
                      } catch {
                        // Best-effort host action invocation.
                      }
                    },
                  }),
                )
              : null,
        )
      } catch {
        return null
      }
    },
  }
}
