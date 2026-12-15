import {
  asArray,
  asObject,
  firstString,
  isPlainObject,
  parseToolPayload,
  truncateText,
} from '../payload.js'
import { validateHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, SafeExternalLink, styles } from '../ui.js'

export const CONNECTION_TOOLS = [
  'workit_connection_status',
  'workit_connect_provider',
  'workit_doctor',
  'workit_disconnect_provider',
]

function inferReadWriteBadge(conn) {
  if (!isPlainObject(conn)) {
    return null
  }
  if (conn.readonly === true || conn.read_only === true) {
    return { label: 'Read-Only', tone: 'neutral' }
  }
  if (conn.readonly === false || conn.read_only === false) {
    return { label: 'Read-Write', tone: 'info' }
  }
  const scopes = asArray(conn.scopes || conn.confirmed_scopes).filter((s) => typeof s === 'string')
  if (scopes.length > 0) {
    const hasWrite = scopes.some((s) => {
      const lower = s.toLowerCase()
      return !lower.includes('readonly') && !lower.endsWith('.read') && !lower.includes('metadata')
    })
    return hasWrite
      ? { label: 'Read-Write', tone: 'info' }
      : { label: 'Read-Only', tone: 'neutral' }
  }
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
    const parsed = isPlainObject(arg) ? arg : {}
    const provider = firstString(parsed.provider)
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
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_connection_status')
        const { data, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg,
        )
        const obj = asObject(data)
        const connections = asArray(obj.connections).filter(isPlainObject)
        const providers = isPlainObject(obj.providers) ? obj.providers : null
        const authorizeUrl = validateHttpsUrl(
          firstString(obj.authorize_url, obj.auth_url, obj.consent_url, obj.verification_uri_complete),
        )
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
          workit_doctor: 'Workit Health Check',
          workit_disconnect_provider: 'Disconnect Provider',
        }

        let badge = 'Checked'
        let badgeTone = 'neutral'
        if (isError) {
          badge = 'Error'
          badgeTone = 'danger'
        } else if (authorizeUrl) {
          badge = 'Action Required'
          badgeTone = 'warning'
        } else if (toolName === 'workit_disconnect_provider' && safeProps.done) {
          badge = 'Disconnected'
          badgeTone = 'neutral'
        } else if (connections.length > 0) {
          badge = `${connections.length} connected`
          badgeTone = 'success'
        } else if (doctorChecks.length > 0) {
          const allOk = doctorChecks.every((c) => c.status.toLowerCase() === 'ok')
          badge = allOk ? 'Healthy' : 'Attention'
          badgeTone = allOk ? 'success' : 'warning'
        }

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
                  const modeBadge = inferReadWriteBadge(conn)
                  const scopeCount = asArray(conn.scopes || conn.confirmed_scopes).length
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
          providers && connections.length === 0 && doctorChecks.length === 0
            ? h(
                'div',
                { style: styles.muted },
                `Available providers: ${Object.entries(providers)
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
          connections.length === 0 && doctorChecks.length === 0 && !authorizeUrl && !isError && text
            ? h('div', { style: styles.muted }, truncateText(text, 200))
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
