export const WORKIT_MCP_PREFIX = 'mcp__workit__'

const SENSITIVE_KEY_RE =
  /(?:^|[_-])(token|access_token|refresh_token|id_token|secret|client_secret|password|passwd|authorization|auth_header|bearer|cookie|credential|credentials|private_key|api_key|apikey|client_key|master_key)(?:$|[_-])/i

const SENSITIVE_SUBSTR_RE = /token|secret|password|passwd|credential|cookie|bearer|private_key|api_key/i

export function normalizeToolName(rawName) {
  if (typeof rawName !== 'string') {
    return ''
  }
  const trimmed = rawName.trim()
  if (trimmed.startsWith(WORKIT_MCP_PREFIX)) {
    return trimmed.slice(WORKIT_MCP_PREFIX.length)
  }
  return trimmed
}

export function expandWorkitToolNames(bareNames) {
  const out = []
  const seen = new Set()
  for (const name of bareNames) {
    if (typeof name !== 'string' || !name.trim()) {
      continue
    }
    const bare = normalizeToolName(name)
    const mounted = `${WORKIT_MCP_PREFIX}${bare}`
    if (!seen.has(mounted)) {
      seen.add(mounted)
      out.push(mounted)
    }
    if (!seen.has(bare)) {
      seen.add(bare)
      out.push(bare)
    }
  }
  return out
}

export function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

export function asObject(value) {
  return isPlainObject(value) ? value : {}
}

export function asArray(value) {
  return Array.isArray(value) ? value : []
}

/**
 * Returns the first non-empty string, trimming only outer ASCII spaces while
 * leaving control characters intact so downstream URL/path validators reject them.
 */
export function firstString(...values) {
  for (const val of values) {
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.replace(/^ +| +$/g, '')
    }
  }
  return ''
}

export function truncateText(raw, maxLen = 180) {
  if (typeof raw !== 'string') {
    return ''
  }
  const clean = raw.replace(/\s+/g, ' ').trim()
  if (clean.length <= maxLen) {
    return clean
  }
  return clean.slice(0, Math.max(0, maxLen - 1)).trimEnd() + '…'
}

export function formatBytes(bytes) {
  const num = Number(bytes)
  if (!Number.isFinite(num) || num < 0) {
    return ''
  }
  if (num < 1024) {
    return `${Math.round(num)} B`
  }
  if (num < 1024 * 1024) {
    return `${(num / 1024).toFixed(1)} KB`
  }
  return `${(num / (1024 * 1024)).toFixed(1)} MB`
}

const SAFE_ERROR_CODE_RE = /^[a-zA-Z0-9_.-]{1,48}$/
const SAFE_SCOPE_TOKEN_RE = /^[a-zA-Z0-9_.:/-]{1,160}$/
const ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/i
const UTC_ZONES = new Set(['utc', 'etc/utc', 'gmt', 'etc/gmt', 'z'])

export function sanitizeErrorCode(raw) {
  if (typeof raw !== 'string') {
    return ''
  }
  const trimmed = raw.trim()
  if (!SAFE_ERROR_CODE_RE.test(trimmed)) {
    return ''
  }
  return trimmed
}

export function formatSafeError(defaultMessage, errorCode = '') {
  const code = sanitizeErrorCode(errorCode)
  if (code) {
    return `${defaultMessage} (${code})`
  }
  return defaultMessage
}

export function sanitizeScopeToken(raw) {
  if (typeof raw !== 'string') {
    return ''
  }
  const trimmed = raw.trim()
  if (!SAFE_SCOPE_TOKEN_RE.test(trimmed)) {
    return ''
  }
  return trimmed
}

export function formatShortDate(raw, timeZone = '') {
  if (typeof raw !== 'string' || !raw.trim()) {
    return ''
  }
  const trimmed = raw.trim()
  const tz = typeof timeZone === 'string' ? timeZone.replace(/\s+/g, ' ').trim() : ''

  const dateOnly = ISO_DATE_ONLY_RE.exec(trimmed)
  if (dateOnly) {
    return `${dateOnly[1]}-${dateOnly[2]}-${dateOnly[3]}`
  }

  const isoMatch = ISO_DATETIME_RE.exec(trimmed)
  if (isoMatch) {
    const [, yyyy, mm, dd, hh, min, , offset] = isoMatch
    if (offset) {
      const normOffset =
        offset.length === 5 && (offset[0] === '+' || offset[0] === '-')
          ? `${offset.slice(0, 3)}:${offset.slice(3)}`
          : offset
      const parseTarget = offset === normOffset ? trimmed : `${trimmed.slice(0, -offset.length)}${normOffset}`
      const ms = Date.parse(parseTarget)
      if (Number.isFinite(ms)) {
        const d = new Date(ms)
        const uY = d.getUTCFullYear()
        const uM = String(d.getUTCMonth() + 1).padStart(2, '0')
        const uD = String(d.getUTCDate()).padStart(2, '0')
        const uH = String(d.getUTCHours()).padStart(2, '0')
        const uMin = String(d.getUTCMinutes()).padStart(2, '0')
        return `${uY}-${uM}-${uD} ${uH}:${uMin} UTC`
      }
      return `${yyyy}-${mm}-${dd} ${hh}:${min}`
    }

    if (tz) {
      if (UTC_ZONES.has(tz.toLowerCase())) {
        return `${yyyy}-${mm}-${dd} ${hh}:${min} UTC`
      }
      return `${yyyy}-${mm}-${dd} ${hh}:${min} ${truncateText(tz, 32)}`
    }

    return `${yyyy}-${mm}-${dd} ${hh}:${min}`
  }

  const ms = Date.parse(trimmed)
  if (!Number.isFinite(ms)) {
    return truncateText(trimmed, 32)
  }
  const d = new Date(ms)
  const yyyy = d.getUTCFullYear()
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0')
  const dd = String(d.getUTCDate()).padStart(2, '0')
  const hh = String(d.getUTCHours()).padStart(2, '0')
  const min = String(d.getUTCMinutes()).padStart(2, '0')
  if (trimmed.length <= 10) {
    return `${yyyy}-${mm}-${dd}`
  }
  return `${yyyy}-${mm}-${dd} ${hh}:${min} UTC`
}

export function isSensitiveKey(key) {
  if (typeof key !== 'string') {
    return false
  }
  return SENSITIVE_KEY_RE.test(key) || SENSITIVE_SUBSTR_RE.test(key)
}

function tryParseJsonString(raw) {
  if (typeof raw !== 'string') {
    return { parsed: null, ok: false }
  }
  const trimmed = raw.trim()
  if (!trimmed) {
    return { parsed: null, ok: false }
  }
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
    return { parsed: null, ok: false }
  }
  try {
    return { parsed: JSON.parse(trimmed), ok: true }
  } catch {
    return { parsed: null, ok: false }
  }
}

/**
 * Reads a single argument field from either a DSH getter function (`arg(key)` /
 * `argValue(key)`) or a plain object fallback. Never throws.
 *
 * @param {unknown} argSource
 * @param {string} key
 * @returns {unknown}
 */
export function readArgField(argSource, key) {
  if (!argSource || typeof key !== 'string' || !key) {
    return undefined
  }
  if (typeof argSource === 'function') {
    try {
      return argSource(key)
    } catch {
      return undefined
    }
  }
  if (isPlainObject(argSource)) {
    return argSource[key]
  }
  return undefined
}

function coerceStructuredArgValue(key, rawValue) {
  if (rawValue === undefined || rawValue === null) {
    return undefined
  }
  if (typeof rawValue !== 'string') {
    return rawValue
  }
  const trimmed = rawValue.trim()
  if (key === 'dry_run' || key === 'check' || key === 'readonly' || key === 'export_docx') {
    if (trimmed === 'true') return true
    if (trimmed === 'false') return false
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const res = tryParseJsonString(trimmed)
    if (res.ok) {
      return res.parsed
    }
  }
  return rawValue
}

/**
 * Extracts known argument keys from DSH `argValue` / `arg` getter functions
 * (or plain objects / JSON strings). Never throws.
 *
 * @param {unknown} argValue
 * @param {unknown} arg
 * @param {string[]} [knownKeys]
 * @returns {Record<string, unknown>}
 */
export function extractToolArgs(argValue, arg = null, knownKeys = []) {
  const out = {}

  const seedFrom = (source) => {
    if (isPlainObject(source)) {
      Object.assign(out, source)
    } else if (typeof source === 'string') {
      const res = tryParseJsonString(source)
      if (res.ok && isPlainObject(res.parsed)) {
        Object.assign(out, res.parsed)
      }
    }
  }

  seedFrom(arg)
  seedFrom(argValue)

  if (Array.isArray(knownKeys)) {
    for (const key of knownKeys) {
      const fromVal = readArgField(argValue, key)
      if (fromVal !== undefined) {
        out[key] = coerceStructuredArgValue(key, fromVal)
        continue
      }
      const fromArg = readArgField(arg, key)
      if (fromArg !== undefined) {
        out[key] = coerceStructuredArgValue(key, fromArg)
      }
    }
  }

  return out
}

/**
 * Returns a shallow sanitized copy of an object with sensitive fields omitted
 * and values converted to safe short strings for display.
 *
 * @param {unknown} obj
 * @param {number} [maxEntries=8]
 * @returns {Array<{ key: string, value: string }>}
 */
export function extractSafePreviewEntries(obj, maxEntries = 8) {
  if (!isPlainObject(obj)) {
    return []
  }
  const entries = []
  for (const [key, val] of Object.entries(obj)) {
    if (entries.length >= maxEntries) {
      break
    }
    if (isSensitiveKey(key) || val === undefined || val === null || val === '') {
      continue
    }
    let formatted = ''
    if (typeof val === 'string') {
      formatted = truncateText(val, 120)
    } else if (typeof val === 'number' || typeof val === 'boolean') {
      formatted = String(val)
    } else if (Array.isArray(val)) {
      const simple = val
        .filter((item) => typeof item === 'string' || typeof item === 'number')
        .slice(0, 4)
      formatted = simple.length > 0
        ? truncateText(simple.join(', '), 120)
        : `${val.length} item${val.length === 1 ? '' : 's'}`
    } else if (isPlainObject(val)) {
      const subKeys = Object.keys(val).filter((k) => !isSensitiveKey(k))
      formatted = subKeys.length > 0
        ? `{${subKeys.slice(0, 4).join(', ')}${subKeys.length > 4 ? ', …' : ''}}`
        : '{}'
    }
    if (formatted) {
      entries.push({ key, value: formatted })
    }
  }
  return entries
}

/**
 * Safely parses tool output content, DSH `argValue`/`arg` getters, and `call.isError`.
 * Never exposes raw text fallback for display or unfiltered error text on JSON payloads.
 * Never throws regardless of malformed JSON, null, partial strings, or error shapes.
 *
 * @param {unknown} content
 * @param {unknown} [argValue]
 * @param {{ arg?: unknown, call?: unknown, argKeys?: string[] }} [options]
 * @returns {{
 *   data: Record<string, unknown> | null,
 *   list: unknown[] | null,
 *   args: Record<string, unknown>,
 *   isError: boolean,
 *   errorMessage: string,
 *   parseFailed: boolean,
 * }}
 */
export function parseToolPayload(content, argValue = null, options = {}) {
  const safeOpts = isPlainObject(options) ? options : {}
  const args = extractToolArgs(argValue, safeOpts.arg || null, safeOpts.argKeys || [])
  const callObj = isPlainObject(safeOpts.call) ? safeOpts.call : null

  let data = null
  let list = null
  let parseFailed = false
  let isError = Boolean(callObj && (callObj.isError === true || callObj.is_error === true))

  const inspectStructured = (obj) => {
    if (!isPlainObject(obj)) {
      return
    }
    if (obj.isError === true || obj.is_error === true || obj.ok === false) {
      isError = true
    }
    if (obj.structuredContent && isPlainObject(obj.structuredContent)) {
      data = obj.structuredContent
      return
    }
    if (Array.isArray(obj.content)) {
      const texts = []
      for (const item of obj.content) {
        if (isPlainObject(item) && typeof item.text === 'string') {
          texts.push(item.text)
        } else if (typeof item === 'string') {
          texts.push(item)
        }
      }
      const joined = texts.join('\n').trim()
      if (joined) {
        const res = tryParseJsonString(joined)
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            data = res.parsed
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed
          }
        } else if (joined.startsWith('{') || joined.startsWith('[')) {
          parseFailed = true
        }
      }
      return
    }
    data = obj
  }

  try {
    if (typeof content === 'string') {
      const trimmed = content.trim()
      const res = tryParseJsonString(trimmed)
      if (res.ok) {
        if (isPlainObject(res.parsed)) {
          inspectStructured(res.parsed)
        } else if (Array.isArray(res.parsed)) {
          list = res.parsed
        }
      } else if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        parseFailed = true
      }
    } else if (Array.isArray(content)) {
      const texts = []
      for (const item of content) {
        if (isPlainObject(item) && typeof item.text === 'string') {
          texts.push(item.text)
        } else if (typeof item === 'string') {
          texts.push(item)
        }
      }
      if (texts.length > 0) {
        const joined = texts.join('\n').trim()
        const res = tryParseJsonString(joined)
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            inspectStructured(res.parsed)
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed
          }
        } else if (joined.startsWith('{') || joined.startsWith('[')) {
          parseFailed = true
        }
      } else {
        list = content
      }
    } else if (isPlainObject(content)) {
      inspectStructured(content)
    }
  } catch {
    parseFailed = true
  }

  let errorCode = ''
  if (data) {
    if (typeof data.error === 'string' && data.error.trim()) {
      isError = true
    } else if (isPlainObject(data.error)) {
      isError = true
      errorCode = sanitizeErrorCode(data.error.code)
    } else if (data.outcome === 'rejected' || data.outcome === 'failed' || data.outcome === 'error') {
      isError = true
    }
  }

  const errorMessage = errorCode ? formatSafeError('Operation failed.', errorCode) : ''

  return {
    data,
    list,
    args,
    isError,
    errorCode,
    errorMessage,
    parseFailed,
  }
}
