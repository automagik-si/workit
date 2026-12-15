import { validateGoogleDocsUrl } from './safe-url.js'
import { normalizeWorkitRelPath } from './workspace-path.js'

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
const MAX_DOC_META_ENTRIES = 128

const docMetaMap = new Map()

function normalizeSessionId(rawSessionId) {
  if (typeof rawSessionId !== 'string' || CONTROL_CHAR_RE.test(rawSessionId)) {
    return null
  }
  const trimmed = rawSessionId.trim()
  return trimmed || null
}

function makeKey(sessionId, relPath) {
  return `${JSON.stringify(sessionId)}::${relPath}`
}

function cleanField(value) {
  if (typeof value !== 'string' || CONTROL_CHAR_RE.test(value)) {
    return ''
  }
  return value.trim()
}

function isSameDocumentIdentity(existing, incoming) {
  if (!existing) {
    return false
  }
  const hasArtifactMatch = Boolean(incoming.artifactId && existing.artifactId && incoming.artifactId === existing.artifactId)
  const hasFileMatch = Boolean(incoming.fileId && existing.fileId && incoming.fileId === existing.fileId)
  if (!hasArtifactMatch && !hasFileMatch) {
    return false
  }
  if (incoming.artifactId && existing.artifactId && incoming.artifactId !== existing.artifactId) {
    return false
  }
  if (incoming.fileId && existing.fileId && incoming.fileId !== existing.fileId) {
    return false
  }
  if (incoming.account && existing.account && incoming.account !== existing.account) {
    return false
  }
  return true
}

/**
 * Records non-sensitive metadata for a workspace-mirrored `.workit/docs/...`
 * file keyed strictly by `(sessionId, relPath)`.
 * Replaces stale fields whenever document/artifact identity changes.
 * Strictly stored in-memory only (zero web storage) and cleared on unload.
 *
 * @param {string} rawSessionId
 * @param {string} rawRelPath
 * @param {{
 *   artifactId?: string,
 *   fileId?: string,
 *   googleUrl?: string,
 *   account?: string,
 *   filename?: string,
 * }} info
 */
export function recordDocMeta(rawSessionId, rawRelPath, info) {
  const sessionId = normalizeSessionId(rawSessionId)
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!sessionId || !relPath || !info || typeof info !== 'object') {
    return
  }

  const key = makeKey(sessionId, relPath)
  const existing = docMetaMap.get(key) || null

  const incoming = {
    filename: cleanField(info.filename),
    artifactId: cleanField(info.artifactId),
    fileId: cleanField(info.fileId),
    account: cleanField(info.account),
    googleUrl: validateGoogleDocsUrl(info.googleUrl) || null,
  }

  const base = isSameDocumentIdentity(existing, incoming) ? existing : {}

  const next = {
    sessionId,
    relPath,
    filename: incoming.filename || base.filename || relPath.split('/').pop() || '',
    artifactId: incoming.artifactId || base.artifactId || '',
    fileId: incoming.fileId || base.fileId || '',
    account: incoming.account || base.account || '',
    googleUrl: incoming.googleUrl || base.googleUrl || null,
  }

  docMetaMap.delete(key)
  docMetaMap.set(key, next)

  if (docMetaMap.size > MAX_DOC_META_ENTRIES) {
    const oldestKey = docMetaMap.keys().next().value
    if (oldestKey !== undefined) {
      docMetaMap.delete(oldestKey)
    }
  }
}

/**
 * Looks up metadata strictly by `(sessionId, relPath)`.
 *
 * @param {string} rawSessionId
 * @param {string} rawRelPath
 */
export function getDocMeta(rawSessionId, rawRelPath) {
  const sessionId = normalizeSessionId(rawSessionId)
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!sessionId || !relPath) {
    return null
  }
  return docMetaMap.get(makeKey(sessionId, relPath)) || null
}

/**
 * Resolves metadata for a `.workit/docs/...` path when only `relPath` is known
 * (such as the DSH `sidebar.right.tab.document.actions` slot receiving only
 * `{ absolutePath }`). Returns the record ONLY when exactly one session has
 * recorded metadata for `relPath`; returns `null` when absent or ambiguous
 * across multiple sessions.
 *
 * @param {string} rawRelPath
 */
export function resolveUnambiguousDocMeta(rawRelPath) {
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!relPath) {
    return null
  }
  let match = null
  for (const entry of docMetaMap.values()) {
    if (entry.relPath !== relPath) {
      continue
    }
    if (match !== null) {
      // Ambiguous across multiple sessions: omit actions rather than mixing sessions.
      return null
    }
    match = entry
  }
  return match
}

export function clearDocMeta() {
  docMetaMap.clear()
}
