import {
  asArray,
  asObject,
  expandWorkitToolNames,
  extractSafePreviewEntries,
  firstString,
  isPlainObject,
  normalizeToolName,
  parseToolPayload,
  readArgField,
  truncateText,
} from '../payload.js'
import { ActionButton, Card, ErrorBanner, h, styles, WarningBanner } from '../ui.js'

export const WRITE_APPROVAL_BARE_TOOLS = [
  'workit_apply',
  'gmail_send',
  'calendar_create_event',
]

export const WRITE_APPROVAL_TOOLS = expandWorkitToolNames(WRITE_APPROVAL_BARE_TOOLS)

const WRITE_ARG_KEYS = [
  'op',
  'dry_run',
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

function resolveWriteOutcome(toolName, data, args, done, isError) {
  const outcome = firstString(data.outcome).toLowerCase()
  const hasStructuredError = Boolean(data.error)

  // Precedence 1: definitive `applied` outcome (never invert to Failed even if response read failed).
  if (outcome === 'applied') {
    if (isError || hasStructuredError) {
      return {
        key: 'applied_verify',
        label: 'Applied (Verify)',
        tone: 'warning',
        isDryRun: false,
        needsReconcile: true,
      }
    }
    return {
      key: 'executed',
      label: 'Executed',
      tone: 'success',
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

  // Precedence 3: explicit error or rejected/failed write.
  if (
    isError ||
    hasStructuredError ||
    outcome === 'rejected' ||
    outcome === 'failed' ||
    outcome === 'error' ||
    (outcome === 'not_sent' && hasStructuredError)
  ) {
    return {
      key: 'failed',
      label: 'Failed',
      tone: 'danger',
      isDryRun: false,
      needsReconcile: false,
    }
  }

  // Precedence 4: workit_apply dry-run preview (only workit_apply supports dry_run).
  if (toolName === 'workit_apply' && (data.dry_run === true || (!done && args.dry_run === true))) {
    return {
      key: 'dry_run',
      label: 'Dry Run',
      tone: 'warning',
      isDryRun: true,
      needsReconcile: false,
    }
  }

  // Precedence 5: affirmative success requires done && !isError && non-error outcome.
  if (
    done &&
    !isError &&
    outcome !== 'failed' &&
    outcome !== 'error' &&
    outcome !== 'rejected' &&
    outcome !== 'not_sent' &&
    outcome !== 'unknown' &&
    outcome !== 'uncertain'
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
    key: 'running',
    label: 'Running',
    tone: 'info',
    isDryRun: false,
    needsReconcile: false,
  }
}

function buildTargetSummary(toolName, data, args) {
  const targetParts = []
  const params = isPlainObject(data.params) ? data.params : isPlainObject(args.params) ? args.params : {}

  const to = firstString(args.to, data.to)
  const subject = firstString(args.subject, data.subject)
  const calendarId = firstString(args.calendar_id, data.calendar_id)
  const summary = firstString(args.summary, data.summary, data.event && data.event.summary)
  const targetId = firstString(
    params.documentId,
    params.spreadsheetId,
    params.presentationId,
    params.tasklist,
    params.fileId,
    params.eventId,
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

function buildConfirmExecuteMessage(opId, targets) {
  const targetText = targets.length > 0 ? ` (${targets.join(', ')})` : ''
  return `Confirm executing workit_apply for ${opId}${targetText} with dry_run: false.`
}

function resolvePendingApprovalId(safeProps) {
  return firstString(
    safeProps.approvalId,
    isPlainObject(safeProps.approval) ? safeProps.approval.id : '',
    isPlainObject(safeProps.call) ? safeProps.call.approvalId : '',
    isPlainObject(safeProps.call) && isPlainObject(safeProps.call.approval)
      ? safeProps.call.approval.id
      : '',
  )
}

export function phraseWriteTool(arg) {
  try {
    const op = firstString(readArgField(arg, 'op'))
    const rawDryRun = readArgField(arg, 'dry_run')
    const dryRun = rawDryRun === true || rawDryRun === 'true'
    if (op) {
      return {
        label: dryRun ? `Previewing ${op} (dry run)` : `Executing ${op}`,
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
      label: dryRun ? 'Previewing write operation' : 'Executing write operation',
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
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_apply'),
        )
        const { data, args, isError, errorMessage } = parseToolPayload(safeProps.content, safeProps.argValue, {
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
        const scopes = asArray(obj.required_scopes).filter((s) => typeof s === 'string' && s.trim())
        const guidance = firstString(
          obj.guidance,
          obj.hint,
          isPlainObject(obj.error) ? obj.error.message : '',
          isPlainObject(obj.error) ? obj.error.hint : '',
        )

        const actions = isPlainObject(safeProps.actions) ? safeProps.actions : null
        const pendingApprovalId = !done ? resolvePendingApprovalId(safeProps) : ''
        const canAnswerApproval = Boolean(
          pendingApprovalId && actions && typeof actions.answerApproval === 'function',
        )
        const canConfirmDryRun = Boolean(
          toolName === 'workit_apply' &&
          done &&
          outcome.key === 'dry_run' &&
          !isError &&
          actions &&
          typeof actions.send === 'function',
        )

        const titleByTool = {
          workit_apply: `Write Operation: ${opId}`,
          gmail_send: 'Send Email',
          calendar_create_event: 'Create Calendar Event',
        }

        const reconcileMessage = outcome.key === 'applied_verify'
          ? guidance ||
            'Mutation succeeded upstream, but the response could not be read safely. Reconcile via workit_read before considering another write; do not blindly retry.'
          : outcome.key === 'uncertain'
            ? guidance ||
              'Outcome is uncertain. Reconcile state via workit_read before considering another write; do not blindly retry.'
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
              ? h(ErrorBanner, { message: errorMessage || 'Write operation failed.' })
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
                  label: 'Approve',
                  primary: true,
                  testId: 'approve-write',
                  onClick: () => {
                    try {
                      actions.answerApproval(pendingApprovalId, 'allow')
                    } catch {
                      // Best-effort host action invocation.
                    }
                  },
                }),
                h(ActionButton, {
                  label: 'Deny',
                  danger: true,
                  testId: 'deny-write',
                  onClick: () => {
                    try {
                      actions.answerApproval(pendingApprovalId, 'deny')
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
                        actions.send(buildConfirmExecuteMessage(opId, targets))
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
