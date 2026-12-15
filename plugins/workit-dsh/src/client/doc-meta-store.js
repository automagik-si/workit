import { validateGoogleDocsUrl } from './safe-url.js'
import { normalizeWorkitRelPath } from './workspace-path.js'

const MAX_DOC_META_ENTRIES = 128

const docMetaMap = new Map()

/**
 * Records non-sensitive metadata for a mirrored `.workit/docs/...` file so
 * document preview header actions can offer Drive upload & Google Docs links.
 * Strictly stored in-memory only (zero web storage) and cleared on unload.
 *
 * @param {string} rawRelPath
 * @param {{
 *   artifactId?: string,
 *   fileId?: string,
 *   googleUrl?: string,
 *   account?: string,
 *   filename?: string,
 * }} info
 */
export function recordDocMeta(rawRelPath, info) {
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!relPath || !info || typeof info !== 'object') {
    return
  }
  const existing = docMetaMap.get(relPath) || {}
  const validatedGoogleUrl = validateGoogleDocsUrl(info.googleUrl) || existing.googleUrl || null
  const next = {
    relPath,
    filename: typeof info.filename === 'string' && info.filename.trim()
      ? info.filename.trim()
      : existing.filename || relPath.split('/').pop() || '',
    artifactId: typeof info.artifactId === 'string' && info.artifactId.trim()
      ? info.artifactId.trim()
      : existing.artifactId || '',
    fileId: typeof info.fileId === 'string' && info.fileId.trim()
      ? info.fileId.trim()
      : existing.fileId || '',
    account: typeof info.account === 'string' && info.account.trim()
      ? info.account.trim()
      : existing.account || '',
    googleUrl: validatedGoogleUrl,
  }
  docMetaMap.delete(relPath)
  docMetaMap.set(relPath, next)

  if (docMetaMap.size > MAX_DOC_META_ENTRIES) {
    const oldestKey = docMetaMap.keys().next().value
    if (oldestKey !== undefined) {
      docMetaMap.delete(oldestKey)
    }
  }
}

/**
 * @param {string} rawRelPath
 */
export function getDocMeta(rawRelPath) {
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!relPath) {
    return null
  }
  return docMetaMap.get(relPath) || null
}

export function clearDocMeta() {
  docMetaMap.clear()
}
