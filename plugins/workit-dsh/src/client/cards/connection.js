import {
  asArray,
  asObject,
  expandWorkitToolNames,
  firstString,
  isPlainObject,
  normalizeToolName,
  parseToolPayload,
  readArgField,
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
  const serverWrites = firstString(topLevelObj && topLevelObj.writes).toLowerCase()
  const serverReadOnly =
    serverWrites === 'disabled_readonly' ||
    serverWrites === 'missing_scope' ||
    (topLevelObj && (topLevelObj.readonly === true || topLevelObj.read_only === true))

  if (serverReadOnly || conn.readonly === true || conn.read_only === true) {
    return { label: 'Read-Only', tone: 'neutral' }
  }
  if (conn.readonly === false || conn.read_only === false) {
    return { label: 'Read-Write', tone: 'info' }
  }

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
  if (s === 'ok' || s === 'connected' || s === 'healthy') return 'success'
  if (s === 'missing_scope' || s === 'not_connected' || s === 'ambiguous_account' || s === 'locked') return 'warning'
  if (s === 'auth_error' || s === 'unavailable' || s === 'rate_limited' || s === 'error') return 'danger'
  return 'neutral'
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
        const { data, args, isError, errorMessage } = parseToolPayload(safeProps.content, safeProps.argValue, {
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
          const val = obj[providerKey] || (isPlainObject(obj.checks) ? obj.checks[providerKey] : null)
          if (typeof val === 'string' && val.trim()) {
            doctorChecks.push({ provider: providerKey, status: val.trim(), detail: '' })
          } else if (isPlainObject(val)) {
            const status = firstString(val.status, val.overall, val.health, 'ok')
            const detail = firstString(val.account, val.writes, val.message)
            doctorChecks.push({ provider: providerKey, status, detail })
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
        } else if (connections.length > 0) {
          badge = `${connections.length} connected`
          badgeTone = 'success'
        } else if (doctorChecks.length > 0) {
          const allOk = doctorChecks.every((c) => c.status.toLowerCase() === 'ok')
          badge = allOk ? 'Healthy' : 'Attention'
          badgeTone = allOk ? 'success' : 'warning'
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
          isError ? h(ErrorBanner, { message: errorMessage || 'Connection request failed.' }) : null,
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
                    { key: check.provider, style: styles.rowTop },
                    h('span', { style: styles.title }, check.provider === 'm365' ? 'Microsoft 365' : 'Google Workspace'),
                    h(
                      'div',
                      { style: styles.titleGroup },
                      check.detail ? h('span', { style: styles.muted }, truncateText(check.detail, 60)) : null,
                      h(Badge, { label: check.status, tone: toneForHealth(check.status) }),
                    ),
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
