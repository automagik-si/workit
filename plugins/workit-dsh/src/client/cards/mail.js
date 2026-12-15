import {
  asArray,
  asObject,
  firstString,
  formatShortDate,
  isPlainObject,
  parseToolPayload,
  truncateText,
} from '../payload.js'
import { Badge, Card, ErrorBanner, h, styles } from '../ui.js'

export const MAIL_TOOLS = [
  'gmail_search',
  'gmail_read',
  'gmail_get',
  'm365_mail_search',
  'm365_mail_read',
  'm365_outlook_search',
  'm365_outlook_get',
]

function normalizeMessage(raw) {
  if (!isPlainObject(raw)) {
    return null
  }
  const headers = isPlainObject(raw.headers) ? raw.headers : {}
  const fromObj = isPlainObject(raw.from) && isPlainObject(raw.from.emailAddress)
    ? raw.from.emailAddress
    : null
  const sender = firstString(
    typeof raw.from === 'string' ? raw.from : '',
    fromObj && (fromObj.name || fromObj.address),
    headers.from,
    headers.From,
    raw.sender,
  )
  const subject = firstString(raw.subject, headers.subject, headers.Subject, '(No subject)')
  const date = formatShortDate(
    firstString(raw.date, headers.date, headers.Date, raw.receivedDateTime, raw.received_at),
  )
  const snippet = truncateText(
    firstString(raw.snippet, raw.bodyPreview, raw.body_preview, raw.body_text, raw.body),
    160,
  )
  const labels = asArray(raw.label_ids || raw.labelIds)
  const unread =
    raw.unread === true ||
    raw.is_unread === true ||
    raw.isRead === false ||
    labels.includes('UNREAD')
  const messageCount = Number.isFinite(Number(raw.message_count))
    ? Number(raw.message_count)
    : Array.isArray(raw.messages)
      ? raw.messages.length
      : null

  return {
    id: firstString(raw.id, raw.message_id, raw.thread_id),
    subject: truncateText(subject, 120),
    sender: truncateText(sender, 80),
    date,
    snippet,
    unread,
    messageCount,
  }
}

export function phraseMailTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {}
    const query = firstString(parsed.query, parsed.q)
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
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'gmail_search')
        const { data, list, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg,
        )
        const obj = asObject(data)
        const isM365 = toolName.startsWith('m365_')
        const providerLabel = isM365 ? 'Outlook Mail' : 'Gmail'

        let rawItems = asArray(obj.messages || obj.threads || obj.value || obj.items || list)
        if (rawItems.length === 0 && (obj.subject || obj.from || obj.snippet || obj.body || obj.body_text || obj.id)) {
          rawItems = [obj]
        }
        const items = rawItems.map(normalizeMessage).filter(Boolean).slice(0, 10)
        const hasMore = Boolean(
          firstString(obj.next_page_token, obj.nextPageToken, obj.next_link, obj['@odata.nextLink']) ||
            obj.has_more === true,
        )
        const account = firstString(obj.account, args.account)

        return h(
          Card,
          {
            testId: 'mail',
            title: providerLabel,
            badge: isError ? 'Failed' : `${items.length} message${items.length === 1 ? '' : 's'}`,
            badgeTone: isError ? 'danger' : 'info',
            subtitle: account || undefined,
          },
          isError ? h(ErrorBanner, { message: errorMessage || 'Unable to load mail.' }) : null,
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
                        item.messageCount && item.messageCount > 1
                          ? h(Badge, { label: `${item.messageCount}`, tone: 'neutral' })
                          : null,
                      ),
                      item.date ? h('span', { style: styles.muted }, item.date) : null,
                    ),
                    item.sender ? h('div', { style: styles.muted }, item.sender) : null,
                    item.snippet ? h('div', { style: styles.muted }, item.snippet) : null,
                  ),
                ),
              )
            : !isError
              ? h('div', { style: styles.muted }, text ? truncateText(text, 200) : 'No messages found.')
              : null,
          hasMore
            ? h('div', { style: styles.muted }, 'More results available (paginated)')
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
