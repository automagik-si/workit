import {
  asArray,
  asObject,
  expandWorkitToolNames,
  firstString,
  formatSafeError,
  isPlainObject,
  normalizeToolName,
  parseToolPayload,
  readArgField,
  sanitizeErrorCode,
  truncateText,
} from '../payload.js'
import { firstValidHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, SafeExternalLink, styles } from '../ui.js'

export const CONNECTION_BARE_TOOLS = [
  'workit_connection_status',
  'workit_connect_provider',
]

export const CONNECTION_TOOLS = expandWorkitToolNames(CONNECTION_BARE_TOOLS)

const CONNECTION_ARG_KEYS = ['provider', 'account', 'check', 'readonly']

const GOOGLE_SCOPE_PREFIX_RE = /^https:\/\/www\.googleapis\.com\/auth\//i

const DOCTOR_SERVICE_KEYS = [
  'gmail',
  'drive',
  'calendar',
  'outlook',
  'onedrive',
  'tasks',
  'docs',
  'sheets',
  'slides',
  'contacts',
  'people',
]

const HEALTHY_STATUSES = new Set(['ok', 'connected', 'healthy'])
const WARNING_STATUSES = new Set([
  'missing_scope',
  'not_connected',
  'unconfigured',
  'ambiguous_account',
  'locked',
  'degraded',
])
const DANGER_STATUSES = new Set([
  'auth_error',
  'expired',
  'unavailable',
  'rate_limited',
  'error',
  'failed',
])

const SERVER_WRITE_RESTRICTION_VALUES = new Set([
  'disabled_readonly_server',
  'missing_write_scope',
])

const KNOWN_WRITE_SCOPES = new Set([
  // Google Workspace write scopes
  'gmail.send',
  'gmail.compose',
  'gmail.modify',
  'gmail.insert',
  'gmail.labels',
  'gmail.settings.basic',
  'gmail.settings.sharing',
  'mail.google.com',
  'calendar',
  'calendar.events',
  'calendar.events.owned',
  'calendar.acls',
  'calendar.calendarlist',
  'drive',
  'drive.file',
  'drive.appdata',
  'drive.scripts',
  'documents',
  'spreadsheets',
  'presentations',
  'tasks',
  'contacts',
  'chat.messages',
  'chat.messages.create',
  'forms.body',
  'classroom.courses',
  // Microsoft 365 write scopes
  'mail.send',
  'mail.readwrite',
  'mail.readwrite.shared',
  'calendars.readwrite',
  'calendars.readwrite.shared',
  'files.readwrite',
  'files.readwrite.all',
  'tasks.readwrite',
  'contacts.readwrite',
])

const KNOWN_READONLY_SCOPES = new Set([
  'gmail.readonly',
  'gmail.metadata',
  'drive.readonly',
  'drive.metadata',
  'drive.metadata.readonly',
  'calendar.readonly',
  'calendar.events.readonly',
  'calendar.calendarlist.readonly',
  'documents.readonly',
  'spreadsheets.readonly',
  'presentations.readonly',
  'tasks.readonly',
  'contacts.readonly',
  'mail.read',
  'mail.readbasic',
  'calendars.read',
  'files.read',
  'files.read.all',
  'tasks.read',
  'contacts.read',
  'user.read',
])

const IDENTITY_OR_SESSION_SCOPES = new Set([
  'openid',
  'email',
  'profile',
  'offline_access',
  'userinfo.email',
  'userinfo.profile',
])

function normalizeScopeName(rawScope) {
  if (typeof rawScope !== 'string') {
    return ''
  }
  let normalized = rawScope.trim().toLowerCase()
  if (!normalized) {
    return ''
  }
  normalized = normalized.replace(GOOGLE_SCOPE_PREFIX_RE, '')
  if (normalized === 'https://mail.google.com/' || normalized === 'https://mail.google.com') {
    return 'mail.google.com'
  }
  return normalized
}

function isKnownReadOnlyScope(normScope) {
  return (
    KNOWN_READONLY_SCOPES.has(normScope) ||
    normScope.endsWith('.readonly') ||
    normScope.endsWith('.read') ||
    normScope.endsWith('.read.all') ||
    normScope.endsWith('.metadata')
  )
}

function inferReadWriteBadge(conn, topLevelObj) {
  if (!isPlainObject(conn)) {
    return null
  }
  const topWrites = firstString(topLevelObj && topLevelObj.writes).toLowerCase()
  const connWrites = firstString(conn.writes).toLowerCase()
  const serverReadOnly =
    SERVER_WRITE_RESTRICTION_VALUES.has(topWrites) ||
    SERVER_WRITE_RESTRICTION_VALUES.has(connWrites) ||
    (topLevelObj && (topLevelObj.readonly === true || topLevelObj.read_only === true))

  // Server write restrictions and explicit read-only flags always take precedence over provider scopes.
  if (serverReadOnly || conn.readonly === true || conn.read_only === true) {
    return { label: 'Read-Only', tone: 'neutral' }
  }

  // Never infer a positive Read-Write grant solely from readonly: false; require explicit write scopes.
  const scopes = asArray(conn.confirmed_scopes || conn.scopes)
    .filter((s) => typeof s === 'string')
    .map(normalizeScopeName)
    .filter(Boolean)

  if (scopes.length === 0) {
    return null
  }

  if (scopes.some((scope) => KNOWN_WRITE_SCOPES.has(scope))) {
    return { label: 'Read-Write', tone: 'info' }
  }

  let hasKnownReadOnly = false
  for (const scope of scopes) {
    if (IDENTITY_OR_SESSION_SCOPES.has(scope)) {
      continue
    }
    if (isKnownReadOnlyScope(scope)) {
      hasKnownReadOnly = true
      continue
    }
    // Unrecognized scope: cannot safely infer Read-Only or Read-Write.
    return null
  }

  if (hasKnownReadOnly) {
    return { label: 'Read-Only', tone: 'neutral' }
  }

  // Only identity/session scopes present: effective access cannot be determined.
  return null
}

function toneForHealth(status) {
  const s = (status || '').toLowerCase()
  if (HEALTHY_STATUSES.has(s)) return 'success'
  if (WARNING_STATUSES.has(s)) return 'warning'
  if (DANGER_STATUSES.has(s)) return 'danger'
  return 'neutral'
}

function sanitizeHealthStatus(raw) {
  const code = sanitizeErrorCode(raw)
  return code ? code.toLowerCase() : ''
}

function aggregateServiceStatuses(services) {
  if (services.length === 0) {
    return 'unknown'
  }
  const statuses = services.map((s) => s.status)
  if (statuses.every((s) => HEALTHY_STATUSES.has(s))) {
    return 'ok'
  }
  const unique = new Set(statuses)
  if (unique.size === 1) {
    return statuses[0]
  }
  const firstDanger = statuses.find((s) => DANGER_STATUSES.has(s))
  if (firstDanger) {
    return firstDanger
  }
  const firstWarning = statuses.find((s) => WARNING_STATUSES.has(s))
  if (firstWarning) {
    return firstWarning
  }
  const firstUnknown = statuses.find((s) => !HEALTHY_STATUSES.has(s))
  return firstUnknown || 'unknown'
}

function parseDoctorProviderCheck(providerKey, val) {
  if (typeof val === 'string' && val.trim()) {
    const status = sanitizeHealthStatus(val) || 'unknown'
    return { provider: providerKey, status, detail: '', services: [] }
  }
  if (!isPlainObject(val)) {
    return null
  }
  const services = []
  for (const svcKey of DOCTOR_SERVICE_KEYS) {
    if (typeof val[svcKey] === 'string' && val[svcKey].trim()) {
      services.push({
        service: svcKey,
        status: sanitizeHealthStatus(val[svcKey]) || 'unknown',
      })
    }
  }
  let status = ''
  if (services.length > 0) {
    status = aggregateServiceStatuses(services)
  } else {
    const explicit = firstString(val.status, val.overall, val.health)
    status = explicit ? sanitizeHealthStatus(explicit) || 'unknown' : 'unknown'
  }
  const detail = firstString(val.account)
  return { provider: providerKey, status, detail, services }
}

export function phraseConnectionTool(arg) {
  try {
    const provider = firstString(readArgField(arg, 'provider'))
    if (provider) {
      return { label: `Checking ${provider} connection`, state: 'running' }
    }
    return { label: 'Checking workspace connections', state: 'running' }
  } catch {
    return { label: 'Checking connections', state: 'running' }
  }
}

export function createConnectionCard() {
  return {
    names: CONNECTION_TOOLS,
    phrase: phraseConnectionTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const done = Boolean(safeProps.done)
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_connection_status'),
        )
        const { data, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: CONNECTION_ARG_KEYS,
        })
        const obj = asObject(data)
        const connections = asArray(obj.connections).filter(isPlainObject)
        const providers = isPlainObject(obj.providers)
          ? ['google', 'm365']
              .filter((k) => k in obj.providers && (typeof obj.providers[k] === 'boolean' || typeof obj.providers[k] === 'string'))
              .map((k) => [k, obj.providers[k]])
          : []
        const authorizeUrl = firstValidHttpsUrl([
          obj.authorize_url,
          obj.auth_url,
          obj.consent_url,
          obj.verification_uri_complete,
        ])
        const doctorChecks = []
        for (const providerKey of ['google', 'm365']) {
          const val = obj[providerKey] !== undefined
            ? obj[providerKey]
            : isPlainObject(obj.checks)
              ? obj.checks[providerKey]
              : null
          const parsed = parseDoctorProviderCheck(providerKey, val)
          if (parsed) {
            doctorChecks.push(parsed)
          }
        }

        const titleByTool = {
          workit_connection_status: 'Workit Connections',
          workit_connect_provider: 'Connect Workspace Provider',
        }

        let badge = done ? 'Checked' : 'Running'
        let badgeTone = done ? 'neutral' : 'info'
        if (isError) {
          badge = 'Error'
          badgeTone = 'danger'
        } else if (authorizeUrl) {
          badge = 'Action Required'
          badgeTone = 'warning'
        } else if (doctorChecks.length > 0) {
          const hasDanger = doctorChecks.some((c) => DANGER_STATUSES.has(c.status))
          const hasWarning = doctorChecks.some((c) => WARNING_STATUSES.has(c.status))
          const allOk = doctorChecks.every((c) => HEALTHY_STATUSES.has(c.status))
          if (hasDanger) {
            badge = 'Attention'
            badgeTone = 'danger'
          } else if (hasWarning) {
            badge = 'Attention'
            badgeTone = 'warning'
          } else if (allOk) {
            badge = connections.length > 0 ? `${connections.length} connected` : 'Healthy'
            badgeTone = 'success'
          } else {
            badge = 'Unknown'
            badgeTone = 'neutral'
          }
        } else if (connections.length > 0) {
          badge = `${connections.length} connected`
          badgeTone = 'success'
        }

        const hasDisplayContent =
          connections.length > 0 ||
          doctorChecks.length > 0 ||
          providers.length > 0 ||
          Boolean(authorizeUrl)

        return h(
          Card,
          {
            testId: 'connection',
            title: titleByTool[toolName] || 'Workit Connection',
            badge,
            badgeTone,
            subtitle: firstString(obj.provider, args.provider) || undefined,
          },
          isError ? h(ErrorBanner, { message: formatSafeError('Connection request failed.', errorCode) }) : null,
          connections.length > 0
            ? h(
                'div',
                { style: styles.rowList },
                connections.map((conn, idx) => {
                  const provider = firstString(conn.provider, 'workspace')
                  const account = firstString(conn.account, conn.email, 'Connected account')
                  const modeBadge = inferReadWriteBadge(conn, obj)
                  const scopeCount = asArray(conn.confirmed_scopes || conn.scopes).length
                  return h(
                    'div',
                    { key: `${provider}-${account}-${idx}`, style: styles.row },
                    h(
                      'div',
                      { style: styles.rowTop },
                      h(
                        'div',
                        { style: styles.titleGroup },
                        h(Badge, {
                          label: provider.toLowerCase() === 'm365' ? 'Microsoft 365' : 'Google',
                          tone: 'info',
                        }),
                        h('span', { style: styles.title }, account),
                      ),
                      modeBadge ? h(Badge, { label: modeBadge.label, tone: modeBadge.tone }) : null,
                    ),
                    scopeCount > 0
                      ? h('div', { style: styles.muted }, `${scopeCount} confirmed scope${scopeCount === 1 ? '' : 's'}`)
                      : null,
                  )
                }),
              )
            : null,
          doctorChecks.length > 0
            ? h(
                'div',
                { style: styles.rowList },
                doctorChecks.map((check) =>
                  h(
                    'div',
                    { key: check.provider, style: styles.row },
                    h(
                      'div',
                      { style: styles.rowTop },
                      h('span', { style: styles.title }, check.provider === 'm365' ? 'Microsoft 365' : 'Google Workspace'),
                      h(
                        'div',
                        { style: styles.titleGroup },
                        check.detail ? h('span', { style: styles.muted }, truncateText(check.detail, 60)) : null,
                        h(Badge, { label: check.status, tone: toneForHealth(check.status) }),
                      ),
                    ),
                    check.services.length > 0
                      ? h(
                          'div',
                          { style: styles.muted },
                          check.services.map((svc) => `${svc.service}: ${svc.status}`).join(' · '),
                        )
                      : null,
                  ),
                ),
              )
            : null,
          providers.length > 0 && connections.length === 0 && doctorChecks.length === 0
            ? h(
                'div',
                { style: styles.muted },
                `Available providers: ${providers
                  .map(([k, v]) => `${k}: ${String(v)}`)
                  .join(', ')}`,
              )
            : null,
          authorizeUrl
            ? h(
                'div',
                { style: styles.actionsRow },
                h(SafeExternalLink, {
                  href: authorizeUrl,
                  label: 'Authorize Connection',
                  primary: true,
                  testId: 'authorize-provider',
                }),
              )
            : null,
          !hasDisplayContent && !isError
            ? h('div', { style: styles.muted }, done ? 'No connected accounts returned.' : 'Checking connections…')
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
