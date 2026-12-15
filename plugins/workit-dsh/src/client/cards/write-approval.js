import {
  asArray,
  asObject,
  extractSafePreviewEntries,
  firstString,
  isPlainObject,
  parseToolPayload,
  truncateText,
} from '../payload.js'
import { ActionButton, Badge, Card, ErrorBanner, h, styles } from '../ui.js'

export const WRITE_APPROVAL_TOOLS = [
  'workit_apply',
  'gmail_send',
  'gmail_draft_create',
  'calendar_create_event',
  'calendar_update_event',
  'calendar_delete_event',
]

function resolveWriteOutcome(data, args, done, isError) {
  const outcome = firstString(data.outcome).toLowerCase()
  const isDryRun = data.dry_run === true || (args.dry_run === true && !outcome && !done)

  if (outcome === 'unknown' || outcome === 'uncertain') {
    return { key: 'uncertain', label: 'Uncertain', tone: 'warning', isDryRun: false }
  }
  if (isError || outcome === 'rejected' || outcome === 'failed' || (outcome === 'not_sent' && data.error)) {
    return { key: 'failed', label: 'Failed', tone: 'danger', isDryRun: false }
  }
  if (isDryRun || data.dry_run === true) {
    return { key: 'dry_run', label: 'Dry Run', tone: 'warning', isDryRun: true }
  }
  if (outcome === 'applied' || outcome === 'executed' || done) {
    return { key: 'executed', label: 'Executed', tone: 'success', isDryRun: false }
  }
  return { key: 'dry_run', label: 'Preview', tone: 'info', isDryRun: true }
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
    args.event_id,
    args.draft_id,
    data.message_id,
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

function invokeActionCallback(actions, names, payload) {
  if (!isPlainObject(actions)) {
    return false
  }
  for (const name of names) {
    if (typeof actions[name] === 'function') {
      try {
        actions[name](payload)
        return true
      } catch {
        return false
      }
    }
  }
  return false
}

function hasActionCallback(actions, names) {
  if (!isPlainObject(actions)) {
    return false
  }
  return names.some((name) => typeof actions[name] === 'function')
}

export function phraseWriteTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {}
    const op = firstString(parsed.op)
    const dryRun = parsed.dry_run === true
    if (op) {
      return {
        label: dryRun ? `Previewing ${op} (dry run)` : `Executing ${op}`,
        state: 'running',
      }
    }
    if (parsed.to) {
      return {
        label: dryRun ? 'Previewing email send' : 'Sending email',
        state: 'running',
      }
    }
    if (parsed.summary) {
      return {
        label: dryRun ? 'Previewing calendar update' : 'Updating calendar',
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
    asks: true,
    phrase: phraseWriteTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_apply')
        const { data, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg,
        )
        const obj = asObject(data)
        const outcome = resolveWriteOutcome(obj, args, Boolean(safeProps.done), isError)
        const opId = firstString(obj.op, args.op, toolName)
        const targets = buildTargetSummary(toolName, obj, args)
        const payloadSource = isPlainObject(obj.body)
          ? obj.body
          : isPlainObject(args.body)
            ? args.body
            : isPlainObject(obj.params)
              ? obj.params
              : args
        const previewEntries = extractSafePreviewEntries(payloadSource, 6)
        const scopes = asArray(obj.required_scopes).filter((s) => typeof s === 'string' && s.trim())
        const guidance = firstString(obj.guidance, obj.hint, obj.error && obj.error.hint)

        const actions = isPlainObject(safeProps.actions) ? safeProps.actions : null
        const canApprove =
          outcome.isDryRun && hasActionCallback(actions, ['approve', 'confirm', 'allow', 'respond'])
        const canCancel =
          outcome.isDryRun && hasActionCallback(actions, ['cancel', 'reject', 'deny', 'respond'])

        const titleByTool = {
          workit_apply: `Write Operation: ${opId}`,
          gmail_send: 'Send Email',
          gmail_draft_create: 'Create Email Draft',
          calendar_create_event: 'Create Calendar Event',
          calendar_update_event: 'Update Calendar Event',
          calendar_delete_event: 'Delete Calendar Event',
        }

        return h(
          Card,
          {
            testId: 'write-approval',
            title: titleByTool[toolName] || `Write Operation: ${opId}`,
            badge: outcome.label,
            badgeTone: outcome.tone,
            subtitle: opId !== toolName ? toolName : undefined,
          },
          isError ? h(ErrorBanner, { message: errorMessage || 'Write operation failed.' }) : null,
          outcome.key === 'uncertain'
            ? h(
                'div',
                { style: styles.muted },
                guidance || 'Outcome is uncertain; verify state with a read tool before retrying.',
              )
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
            : !isError && text
              ? h('div', { style: styles.muted }, truncateText(text, 200))
              : null,
          scopes.length > 0
            ? h('div', { style: styles.muted }, `Scopes: ${truncateText(scopes.join(', '), 160)}`)
            : null,
          canApprove || canCancel
            ? h(
                'div',
                { style: styles.actionsRow },
                canApprove
                  ? h(ActionButton, {
                      label: 'Approve & Execute',
                      primary: true,
                      testId: 'approve-write',
                      onClick: () =>
                        invokeActionCallback(actions, ['approve', 'confirm', 'allow', 'respond'], {
                          approved: true,
                          decision: 'approve',
                          op: opId,
                          tool: toolName,
                        }),
                    })
                  : null,
                canCancel
                  ? h(ActionButton, {
                      label: 'Cancel',
                      danger: true,
                      testId: 'cancel-write',
                      onClick: () =>
                        invokeActionCallback(actions, ['cancel', 'reject', 'deny', 'respond'], {
                          approved: false,
                          decision: 'cancel',
                          op: opId,
                          tool: toolName,
                        }),
                    })
                  : null,
              )
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
