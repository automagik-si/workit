const SENSITIVE_KEY_RE =
  /(?:^|[_-])(token|access_token|refresh_token|id_token|password|passwd|authorization|auth_header|bearer|cookie|credential|credentials|private_key|api_key|apikey|client_key|master_key)(?:$|[_-])/i

const SENSITIVE_SUBSTR_RE = /token|password|passwd|credential|cookie|bearer|private_key|api_key/i

export function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

export function asObject(value) {
  return isPlainObject(value) ? value : {}
}

export function asArray(value) {
  return Array.isArray(value) ? value : []
}

export function firstString(...values) {
  for (const val of values) {
    if (typeof val === 'string' && val.trim()) {
      return val.trim()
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

export function formatShortDate(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return ''
  }
  const trimmed = raw.trim()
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
 * Safely parses tool output content and argValue into a normalized object.
 * Never throws regardless of malformed JSON, null, partial strings, or error shapes.
 *
 * @param {unknown} content
 * @param {unknown} [argValue]
 * @returns {{
 *   data: Record<string, unknown> | null,
 *   list: unknown[] | null,
 *   args: Record<string, unknown>,
 *   text: string,
 *   isError: boolean,
 *   errorMessage: string,
 *   parseFailed: boolean,
 * }}
 */
export function parseToolPayload(content, argValue = null) {
  const args = (() => {
    if (isPlainObject(argValue)) {
      return argValue
    }
    if (typeof argValue === 'string') {
      const res = tryParseJsonString(argValue)
      if (res.ok && isPlainObject(res.parsed)) {
        return res.parsed
      }
    }
    return {}
  })()

  let rawText = ''
  let data = null
  let list = null
  let parseFailed = false
  let isError = false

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
      rawText = texts.join('\n').trim()
      if (rawText) {
        const res = tryParseJsonString(rawText)
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            data = res.parsed
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed
          }
        } else if (rawText.startsWith('{') || rawText.startsWith('[')) {
          parseFailed = true
        }
      }
      return
    }
    data = obj
  }

  try {
    if (typeof content === 'string') {
      rawText = content.trim()
      const res = tryParseJsonString(rawText)
      if (res.ok) {
        if (isPlainObject(res.parsed)) {
          inspectStructured(res.parsed)
        } else if (Array.isArray(res.parsed)) {
          list = res.parsed
        }
      } else if (rawText.startsWith('{') || rawText.startsWith('[')) {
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
        rawText = texts.join('\n').trim()
        const res = tryParseJsonString(rawText)
        if (res.ok) {
          if (isPlainObject(res.parsed)) {
            inspectStructured(res.parsed)
          } else if (Array.isArray(res.parsed)) {
            list = res.parsed
          }
        } else if (rawText.startsWith('{') || rawText.startsWith('[')) {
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

  let errorMessage = ''
  if (data) {
    if (typeof data.error === 'string' && data.error.trim()) {
      isError = true
      errorMessage = data.error.trim()
    } else if (isPlainObject(data.error)) {
      isError = true
      errorMessage = firstString(data.error.message, data.error.code, data.error.hint)
    } else if (data.outcome === 'rejected' || data.outcome === 'failed') {
      isError = true
      errorMessage = firstString(data.message, data.reason)
    }
  }
  if (!errorMessage && isError && rawText) {
    errorMessage = truncateText(rawText, 240)
  }

  return {
    data,
    list,
    args,
    text: rawText,
    isError,
    errorMessage,
    parseFailed,
  }
}
