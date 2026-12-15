const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/

const GOOGLE_DOCS_ALLOWED_HOSTS = new Set([
  'docs.google.com',
  'drive.google.com',
])

/**
 * Validates an external link strictly as HTTPS with no embedded credentials
 * and no control characters. Optionally restricts the hostname to an allowlist.
 *
 * @param {unknown} rawUrl
 * @param {Set<string> | string[] | null} [allowedHosts]
 * @returns {string | null}
 */
export function validateHttpsUrl(rawUrl, allowedHosts = null) {
  if (typeof rawUrl !== 'string') {
    return null
  }
  const trimmed = rawUrl.trim()
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    return null
  }
  let parsed
  try {
    parsed = new URL(trimmed)
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:') {
    return null
  }
  if (parsed.username || parsed.password) {
    return null
  }
  if (!parsed.hostname) {
    return null
  }
  if (allowedHosts) {
    const allowedSet = allowedHosts instanceof Set
      ? allowedHosts
      : new Set(Array.from(allowedHosts, (h) => String(h).toLowerCase()))
    if (!allowedSet.has(parsed.hostname.toLowerCase())) {
      return null
    }
  }
  return parsed.toString()
}

/**
 * Validates a Google Docs or Google Drive HTTPS URL strictly.
 *
 * @param {unknown} rawUrl
 * @returns {string | null}
 */
export function validateGoogleDocsUrl(rawUrl) {
  return validateHttpsUrl(rawUrl, GOOGLE_DOCS_ALLOWED_HOSTS)
}
