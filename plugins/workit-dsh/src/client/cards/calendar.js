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
import { firstValidHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, SafeExternalLink, styles } from '../ui.js'

export const CALENDAR_BARE_TOOLS = [
  'calendar_list_events',
  'm365_calendar_events',
  'm365_calendar_freebusy',
]

export const CALENDAR_TOOLS = expandWorkitToolNames(CALENDAR_BARE_TOOLS)

const CALENDAR_ARG_KEYS = ['account', 'calendar_id', 'from', 'to', 'time_min', 'time_max', 'users']

function extractTimeValue(val) {
  if (typeof val === 'string') {
    return formatShortDate(val)
  }
  if (isPlainObject(val)) {
    const dt = firstString(val.dateTime, val.date_time, val.date)
    const tz = firstString(val.timeZone, val.time_zone)
    return formatShortDate(dt, tz)
  }
  return ''
}

function normalizeEvent(raw, scheduleId = '') {
  if (!isPlainObject(raw)) {
    return null
  }
  const start = extractTimeValue(raw.start)
  const end = extractTimeValue(raw.end)
  const timeRange = start && end ? `${start} → ${end}` : start || end || ''
  const status = firstString(raw.status, raw.showAs, raw.response_status).toLowerCase()
  const fallbackTitle = scheduleId
    ? status
      ? `${status.charAt(0).toUpperCase()}${status.slice(1)}`
      : 'Busy'
    : '(Untitled event)'
  const title = truncateText(firstString(raw.summary, raw.subject, raw.title, fallbackTitle), 120)
  const location = truncateText(
    firstString(
      typeof raw.location === 'string' ? raw.location : '',
      isPlainObject(raw.location) ? raw.location.displayName : '',
      scheduleId,
    ),
    96,
  )
  const meetingUrl = firstValidHttpsUrl([
    raw.meet_link,
    raw.hangout_link,
    raw.hangoutLink,
    raw.online_meeting_url,
    isPlainObject(raw.onlineMeeting) ? raw.onlineMeeting.joinUrl : null,
    raw.html_link,
    raw.htmlLink,
    raw.web_link,
    raw.webLink,
  ])
  const attendees = asArray(raw.attendees)
  const attendeeCount = Number.isFinite(Number(raw.attendee_count))
    ? Number(raw.attendee_count)
    : attendees.length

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

function normalizeSchedules(rawSchedules) {
  const intervals = []
  const scheduleErrors = []
  for (const schedule of rawSchedules) {
    if (!isPlainObject(schedule)) {
      continue
    }
    const scheduleId = firstString(schedule.schedule_id, schedule.scheduleId)
    const hasSchedError =
      (typeof schedule.error === 'string' && schedule.error.trim().length > 0) ||
      isPlainObject(schedule.error)
    if (hasSchedError) {
      const schedErrorCode = isPlainObject(schedule.error) ? sanitizeErrorCode(schedule.error.code) : ''
      scheduleErrors.push({
        scheduleId: scheduleId || 'Schedule',
        errorCode: schedErrorCode,
      })
    }
    const items = asArray(schedule.schedule_items || schedule.scheduleItems)
    for (const item of items) {
      const normalized = normalizeEvent(item, scheduleId)
      if (normalized) {
        intervals.push(normalized)
      }
    }
  }
  return { intervals, scheduleErrors }
}

function toneForEventStatus(status) {
  if (status === 'cancelled' || status === 'declined') return 'danger'
  if (status === 'tentative' || status === 'oof' || status === 'workingelsewhere') return 'warning'
  if (status === 'confirmed' || status === 'accepted' || status === 'busy') return 'success'
  return 'neutral'
}

export function phraseCalendarTool(arg) {
  try {
    const cal = firstString(readArgField(arg, 'calendar_id'))
    if (cal) {
      return {
        label: `Loading calendar (${truncateText(cal, 32)})`,
        state: 'running',
      }
    }
    const users = readArgField(arg, 'users')
    if (Array.isArray(users) && users.length > 0) {
      return { label: 'Checking calendar availability', state: 'running' }
    }
    return { label: 'Loading calendar events', state: 'running' }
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
        const done = Boolean(safeProps.done)
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'calendar_list_events'),
        )
        const { data, list, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: CALENDAR_ARG_KEYS,
        })
        const obj = asObject(data)
        const isM365 = toolName.startsWith('m365_')
        const isFreeBusy = toolName === 'm365_calendar_freebusy' || Array.isArray(obj.schedules)
        const rawSchedules = asArray(obj.schedules).filter(isPlainObject)

        let events = []
        let scheduleErrors = []
        if (rawSchedules.length > 0) {
          const parsed = normalizeSchedules(rawSchedules)
          events = parsed.intervals.slice(0, 12)
          scheduleErrors = parsed.scheduleErrors
        } else {
          const rawEvents = asArray(obj.events || obj.items || obj.value || obj.busy || list)
          events = rawEvents.map((ev) => normalizeEvent(ev)).filter(Boolean).slice(0, 12)
        }

        const account = firstString(obj.account, args.account)
        const calendarId = firstString(obj.calendar_id, args.calendar_id)
        const subtitle = [account, calendarId && calendarId !== account ? calendarId : ''].filter(Boolean).join(' · ')

        let badge = isFreeBusy
          ? `${events.length} interval${events.length === 1 ? '' : 's'}`
          : `${events.length} event${events.length === 1 ? '' : 's'}`
        let badgeTone = 'info'
        if (isError) {
          badge = 'Failed'
          badgeTone = 'danger'
        } else if (scheduleErrors.length > 0 && events.length === 0) {
          badge = 'Error'
          badgeTone = 'danger'
        } else if (!done && events.length === 0) {
          badge = 'Running'
          badgeTone = 'info'
        }

        const title = isFreeBusy
          ? 'Microsoft 365 Availability'
          : isM365
            ? 'Microsoft 365 Calendar'
            : 'Google Calendar'

        return h(
          Card,
          {
            testId: 'calendar',
            title,
            badge,
            badgeTone,
            subtitle: subtitle || undefined,
          },
          isError ? h(ErrorBanner, { message: formatSafeError('Unable to load calendar events.', errorCode) }) : null,
          scheduleErrors.length > 0
            ? h(
                'div',
                { style: styles.rowList },
                scheduleErrors.map((item, idx) =>
                  h(ErrorBanner, {
                    key: `sched-err-${idx}`,
                    message: formatSafeError(`${item.scheduleId}: Availability lookup failed.`, item.errorCode),
                  }),
                ),
              )
            : null,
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
            : !isError && scheduleErrors.length === 0
              ? h(
                  'div',
                  { style: styles.muted },
                  done
                    ? isFreeBusy
                      ? 'No busy intervals found.'
                      : 'No upcoming events.'
                    : 'Loading calendar…',
                )
              : null,
        )
      } catch {
        return null
      }
    },
  }
}
