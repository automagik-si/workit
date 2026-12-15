import {
  asArray,
  asObject,
  expandWorkitToolNames,
  firstString,
  formatSafeError,
  formatShortDate,
  isPlainObject,
  normalizeToolName,
  parseToolPayload,
  readArgField,
  sanitizeErrorCode,
  truncateText,
} from '../payload.js'
import { Badge, Card, ErrorBanner, h, styles } from '../ui.js'

export const MAIL_BARE_TOOLS = [
  'gmail_search',
  'gmail_get',
  'm365_outlook_search',
  'm365_outlook_get',
]

export const MAIL_TOOLS = expandWorkitToolNames(MAIL_BARE_TOOLS)

const MAIL_ARG_KEYS = ['account', 'query', 'q', 'message_id', 'format']

function formatEmailAddress(rawFrom) {
  if (typeof rawFrom === 'string') {
    return rawFrom.trim()
  }
  if (!isPlainObject(rawFrom)) {
    return ''
  }
  const addrObj = isPlainObject(rawFrom.emailAddress) ? rawFrom.emailAddress : rawFrom
  const name = firstString(addrObj.name)
  const address = firstString(addrObj.address, addrObj.email)
  if (name && address && name.toLowerCase() !== address.toLowerCase()) {
    return `${name} <${address}>`
  }
  return name || address
}

function normalizeMessage(raw) {
  if (!isPlainObject(raw)) {
    return null
  }
  const headers = isPlainObject(raw.headers) ? raw.headers : {}
  const sender = firstString(
    formatEmailAddress(raw.from),
    headers.from,
    headers.From,
    raw.sender,
  )
  const subject = firstString(raw.subject, headers.subject, headers.Subject, '(No subject)')
  const date = formatShortDate(
    firstString(
      raw.date,
      headers.date,
      headers.Date,
      raw.received_date_time,
      raw.receivedDateTime,
      raw.received_at,
    ),
  )
  const snippet = truncateText(
    firstString(raw.snippet, raw.body_preview, raw.bodyPreview, raw.body_text, raw.body),
    160,
  )
  const labels = asArray(raw.label_ids || raw.labelIds)
  const unread =
    raw.unread === true ||
    raw.is_unread === true ||
    raw.is_read === false ||
    raw.isRead === false ||
    labels.includes('UNREAD')
  const messageCount = Number.isFinite(Number(raw.message_count))
    ? Number(raw.message_count)
    : Array.isArray(raw.messages)
      ? raw.messages.length
      : null
  const metadataErrorCode = sanitizeErrorCode(firstString(raw.metadata_error))
  const hasMetadataError = Boolean(firstString(raw.metadata_error))
  const truncated = raw.truncated === true || raw.complete === false

  return {
    id: firstString(raw.id, raw.message_id, raw.thread_id),
    subject: truncateText(subject, 120),
    sender: truncateText(sender, 80),
    date,
    snippet,
    unread,
    messageCount,
    hasMetadataError,
    metadataErrorCode,
    truncated,
  }
}

export function phraseMailTool(arg) {
  try {
    const query = firstString(readArgField(arg, 'query'), readArgField(arg, 'q'))
    if (query) {
      return { label: `Searching mail for "${truncateText(query, 48)}"`, state: 'running' }
    }
    return { label: 'Reading mailbox', state: 'running' }
  } catch {
    return { label: 'Reading mailbox', state: 'running' }
  }
}

export function createMailCard() {
  return {
    names: MAIL_TOOLS,
    phrase: phraseMailTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const done = Boolean(safeProps.done)
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'gmail_search'),
        )
        const { data, list, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: MAIL_ARG_KEYS,
        })
        const obj = asObject(data)
        const isM365 = toolName.startsWith('m365_')
        const providerLabel = isM365 ? 'Outlook Mail' : 'Gmail'

        let rawItems = asArray(obj.messages || obj.threads || obj.value || obj.items || list)
        if (rawItems.length === 0 && isPlainObject(obj.message)) {
          rawItems = [obj.message]
        } else if (
          rawItems.length === 0 &&
          (obj.subject ||
            obj.from ||
            obj.snippet ||
            obj.body ||
            obj.body_text ||
            obj.body_preview ||
            isPlainObject(obj.headers) ||
            obj.id)
        ) {
          rawItems = [obj]
        }
        const items = rawItems.map(normalizeMessage).filter(Boolean).slice(0, 10)
        const hasMore = Boolean(
          firstString(obj.next_page_token, obj.nextPageToken, obj.next_link, obj['@odata.nextLink']) ||
            obj.has_more === true,
        )
        const account = firstString(obj.account, args.account)
        const truncated = obj.truncated === true || obj.complete === false

        return h(
          Card,
          {
            testId: 'mail',
            title: providerLabel,
            badge: isError
              ? 'Failed'
              : !done && items.length === 0
                ? 'Running'
                : `${items.length} message${items.length === 1 ? '' : 's'}`,
            badgeTone: isError ? 'danger' : 'info',
            subtitle: account || undefined,
          },
          isError ? h(ErrorBanner, { message: formatSafeError('Unable to load mail.', errorCode) }) : null,
          items.length > 0
            ? h(
                'div',
                { style: styles.rowList },
                items.map((item, idx) =>
                  h(
                    'div',
                    { key: item.id || `msg-${idx}`, style: styles.row },
                    h(
                      'div',
                      { style: styles.rowTop },
                      h(
                        'div',
                        { style: styles.titleGroup },
                        h('span', { style: styles.title }, item.subject),
                        item.unread ? h(Badge, { label: 'Unread', tone: 'info' }) : null,
                        item.truncated ? h(Badge, { label: 'Truncated', tone: 'warning' }) : null,
                        item.messageCount && item.messageCount > 1
                          ? h(Badge, { label: `${item.messageCount}`, tone: 'neutral' })
                          : null,
                      ),
                      item.date ? h('span', { style: styles.muted }, item.date) : null,
                    ),
                    item.sender ? h('div', { style: styles.muted }, item.sender) : null,
                    item.snippet ? h('div', { style: styles.muted }, item.snippet) : null,
                    item.hasMetadataError
                      ? h('div', { style: styles.muted }, formatSafeError('Metadata unavailable.', item.metadataErrorCode))
                      : null,
                  ),
                ),
              )
            : !isError
              ? h('div', { style: styles.muted }, done ? 'No messages found.' : 'Loading messages…')
              : null,
          done && !isError && truncated && !hasMore
            ? h('div', { style: styles.muted }, 'More results available')
            : null,
          done && !isError && hasMore
            ? h('div', { style: styles.muted }, 'More results available (paginated)')
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
