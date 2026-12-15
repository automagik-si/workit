import { validateGoogleDocsUrl } from './safe-url.js'
import {
  buildVerifiedAbsolutePath,
  extractWorkitDocFromAbsolutePath,
  normalizeVerifiedAbsolutePath,
  normalizeWorkitRelPath,
} from './workspace-path.js'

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

function resolveIncomingAbsolutePath(info, relPath) {
  if (typeof info.absolutePath === 'string' && info.absolutePath.trim()) {
    const abs = normalizeVerifiedAbsolutePath(info.absolutePath)
    const extracted = abs ? extractWorkitDocFromAbsolutePath(abs) : null
    if (abs && extracted && extracted.relPath === relPath) {
      return abs
    }
    return null
  }
  if (typeof info.workspaceRoot === 'string' && info.workspaceRoot.trim()) {
    return buildVerifiedAbsolutePath(info.workspaceRoot, relPath)
  }
  return null
}

/**
 * Records non-sensitive metadata for a workspace-mirrored `.workit/docs/...`
 * file keyed strictly by `(sessionId, relPath)`.
 * Replaces stale fields whenever document/artifact identity changes.
 * Only binds an `absolutePath` when explicitly verified from host context.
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
 *   absolutePath?: string,
 *   workspaceRoot?: string,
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
    absolutePath: resolveIncomingAbsolutePath(info, relPath),
  }

  const base = isSameDocumentIdentity(existing, incoming) ? existing : {}

  const next = {
    sessionId,
    relPath,
    absolutePath: incoming.absolutePath || base.absolutePath || null,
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
 * When both the stored record and caller provide an absolute path, verifies they match.
 *
 * @param {string} rawSessionId
 * @param {string} rawRelPath
 * @param {string | null} [rawAbsolutePath]
 */
export function getDocMeta(rawSessionId, rawRelPath, rawAbsolutePath = null) {
  const sessionId = normalizeSessionId(rawSessionId)
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!sessionId || !relPath) {
    return null
  }
  const entry = docMetaMap.get(makeKey(sessionId, relPath)) || null
  if (!entry) {
    return null
  }
  if (entry.absolutePath && rawAbsolutePath) {
    const targetAbs = normalizeVerifiedAbsolutePath(rawAbsolutePath)
    if (!targetAbs || entry.absolutePath !== targetAbs) {
      return null
    }
  }
  return entry
}

/**
 * Resolves metadata for a `.workit/docs/...` document when only `absolutePath`
 * is provided (no `sessionId`). Matches ONLY entries with a verified exact
 * `absolutePath` binding; relative-only entries never match across roots, and
 * multiple conflicting sessions for the same exact path return `null`.
 *
 * @param {string} rawAbsolutePath
 */
export function resolveVerifiedAbsoluteDocMeta(rawAbsolutePath) {
  const targetAbs = normalizeVerifiedAbsolutePath(rawAbsolutePath)
  if (!targetAbs) {
    return null
  }
  let match = null
  for (const entry of docMetaMap.values()) {
    if (!entry.absolutePath || entry.absolutePath !== targetAbs) {
      continue
    }
    if (match !== null) {
      // Ambiguous across multiple sessions for the same absolute path.
      return null
    }
    match = entry
  }
  return match
}

export function clearDocMeta() {
  docMetaMap.clear()
}
