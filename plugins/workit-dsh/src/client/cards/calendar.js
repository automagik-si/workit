import {
  asArray,
  asObject,
  firstString,
  formatShortDate,
  isPlainObject,
  parseToolPayload,
  truncateText,
} from '../payload.js'
import { validateHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, SafeExternalLink, styles } from '../ui.js'

export const CALENDAR_TOOLS = [
  'calendar_list_events',
  'm365_calendar_events',
  'm365_calendar_freebusy',
]

function extractTimeValue(val) {
  if (typeof val === 'string') {
    return formatShortDate(val)
  }
  if (isPlainObject(val)) {
    return formatShortDate(firstString(val.dateTime, val.date_time, val.date))
  }
  return ''
}

function normalizeEvent(raw) {
  if (!isPlainObject(raw)) {
    return null
  }
  const start = extractTimeValue(raw.start)
  const end = extractTimeValue(raw.end)
  const timeRange = start && end ? `${start} → ${end}` : start || end || ''
  const title = truncateText(firstString(raw.summary, raw.subject, raw.title, '(Untitled event)'), 120)
  const location = truncateText(
    firstString(
      typeof raw.location === 'string' ? raw.location : '',
      isPlainObject(raw.location) ? raw.location.displayName : '',
    ),
    96,
  )
  const meetingUrl = validateHttpsUrl(
    firstString(
      raw.meet_link,
      raw.hangout_link,
      raw.hangoutLink,
      raw.online_meeting_url,
      isPlainObject(raw.onlineMeeting) ? raw.onlineMeeting.joinUrl : '',
      raw.html_link,
      raw.htmlLink,
      raw.web_link,
      raw.webLink,
    ),
  )
  const attendees = asArray(raw.attendees)
  const attendeeCount = Number.isFinite(Number(raw.attendee_count))
    ? Number(raw.attendee_count)
    : attendees.length
  const status = firstString(raw.status, raw.showAs, raw.response_status).toLowerCase()

  return {
    id: firstString(raw.id, raw.event_id),
    title,
    timeRange,
    location,
    meetingUrl,
    attendeeCount,
    status,
  }
}

function toneForEventStatus(status) {
  if (status === 'cancelled' || status === 'declined') return 'danger'
  if (status === 'tentative') return 'warning'
  if (status === 'confirmed' || status === 'accepted' || status === 'busy') return 'success'
  return 'neutral'
}

export function phraseCalendarTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {}
    const cal = firstString(parsed.calendar_id)
    return {
      label: cal ? `Loading calendar (${truncateText(cal, 32)})` : 'Loading calendar events',
      state: 'running',
    }
  } catch {
    return { label: 'Loading calendar', state: 'running' }
  }
}

export function createCalendarCard() {
  return {
    names: CALENDAR_TOOLS,
    phrase: phraseCalendarTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'calendar_list_events')
        const { data, list, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg,
        )
        const obj = asObject(data)
        const isM365 = toolName.startsWith('m365_')
        const rawEvents = asArray(obj.events || obj.items || obj.value || obj.busy || list)
        const events = rawEvents.map(normalizeEvent).filter(Boolean).slice(0, 12)
        const account = firstString(obj.account, args.account)
        const calendarId = firstString(obj.calendar_id, args.calendar_id)
        const subtitle = [account, calendarId && calendarId !== account ? calendarId : ''].filter(Boolean).join(' · ')

        return h(
          Card,
          {
            testId: 'calendar',
            title: isM365 ? 'Microsoft 365 Calendar' : 'Google Calendar',
            badge: isError ? 'Failed' : `${events.length} event${events.length === 1 ? '' : 's'}`,
            badgeTone: isError ? 'danger' : 'info',
            subtitle: subtitle || undefined,
          },
          isError ? h(ErrorBanner, { message: errorMessage || 'Unable to load calendar events.' }) : null,
          events.length > 0
            ? h(
                'div',
                { style: styles.rowList },
                events.map((ev, idx) =>
                  h(
                    'div',
                    { key: ev.id || `ev-${idx}`, style: styles.row },
                    h(
                      'div',
                      { style: styles.rowTop },
                      h(
                        'div',
                        { style: styles.titleGroup },
                        h('span', { style: styles.title }, ev.title),
                        ev.status ? h(Badge, { label: ev.status, tone: toneForEventStatus(ev.status) }) : null,
                      ),
                      ev.meetingUrl
                        ? h(SafeExternalLink, {
                            href: ev.meetingUrl,
                            label: 'Join / Open',
                            testId: 'calendar-link',
                          })
                        : null,
                    ),
                    ev.timeRange ? h('div', { style: styles.muted }, ev.timeRange) : null,
                    ev.location || ev.attendeeCount > 0
                      ? h(
                          'div',
                          { style: styles.muted },
                          [
                            ev.location,
                            ev.attendeeCount > 0
                              ? `${ev.attendeeCount} attendee${ev.attendeeCount === 1 ? '' : 's'}`
                              : '',
                          ]
                            .filter(Boolean)
                            .join(' · '),
                        )
                      : null,
                  ),
                ),
              )
            : !isError
              ? h('div', { style: styles.muted }, text ? truncateText(text, 200) : 'No upcoming events.')
              : null,
        )
      } catch {
        return null
      }
    },
  }
}
