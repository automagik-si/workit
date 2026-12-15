const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/
const SAFE_FILENAME_CHARS_RE = /[^A-Za-z0-9._\- ()[\]+]/g

const PREVIEWABLE_EXTENSIONS = new Set([
  '.docx',
  '.pptx',
  '.xlsx',
  '.pdf',
  '.doc',
  '.ppt',
  '.xls',
  '.csv',
  '.md',
  '.txt',
])

/**
 * Sanitizes a display filename while keeping its extension readable.
 * Rejects control characters before trimming.
 *
 * @param {unknown} rawName
 * @returns {string}
 */
export function sanitizeFilename(rawName) {
  if (typeof rawName !== 'string' || CONTROL_CHAR_RE.test(rawName)) {
    return ''
  }
  const trimmed = rawName.trim()
  if (!trimmed) {
    return ''
  }
  const base = trimmed.replace(/\\/g, '/').split('/').pop() || ''
  if (!base || base === '.' || base === '..') {
    return ''
  }
  return base.replace(SAFE_FILENAME_CHARS_RE, '_').slice(0, 180)
}

function validateWorkitSubsegments(tailSegments) {
  if (!Array.isArray(tailSegments) || tailSegments.length === 0) {
    return null
  }
  const cleaned = []
  for (const rawSeg of tailSegments) {
    if (!rawSeg || rawSeg === '.' || rawSeg === '..') {
      return null
    }
    if (CONTROL_CHAR_RE.test(rawSeg) || WINDOWS_DRIVE_RE.test(rawSeg)) {
      return null
    }
    // Reject hidden segments (including .meta) inside .workit/docs/
    if (rawSeg.startsWith('.')) {
      return null
    }
    cleaned.push(rawSeg)
  }
  const filename = cleaned[cleaned.length - 1]
  if (!filename || filename.length > 255) {
    return null
  }
  return cleaned
}

/**
 * Validates and normalizes a workspace-relative `.workit/docs/...` path for
 * `omni.openWorkspaceFile(sessionId, relPath)`.
 * Strictly rejects control chars (before trimming), leading `/`, Windows drive
 * prefixes, `..` traversal, hidden/meta segments inside `.workit/docs/`, and
 * non-`.workit/docs/` or absolute paths.
 *
 * @param {unknown} rawPath
 * @returns {string | null}
 */
export function normalizeWorkitRelPath(rawPath) {
  if (typeof rawPath !== 'string' || CONTROL_CHAR_RE.test(rawPath)) {
    return null
  }
  const trimmed = rawPath.trim()
  if (!trimmed) {
    return null
  }
  if (trimmed.startsWith('/') || trimmed.startsWith('\\')) {
    return null
  }
  if (WINDOWS_DRIVE_RE.test(trimmed)) {
    return null
  }
  const normalized = trimmed.replace(/\\/g, '/')
  const rawSegments = normalized.split('/')
  const segments = []
  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') {
      continue
    }
    if (seg === '..') {
      return null
    }
    segments.push(seg)
  }
  if (segments.length < 3) {
    return null
  }
  if (WINDOWS_DRIVE_RE.test(segments[0])) {
    return null
  }
  if (segments[0] !== '.workit' || segments[1] !== 'docs') {
    return null
  }
  const tail = validateWorkitSubsegments(segments.slice(2))
  if (!tail) {
    return null
  }
  return ['.workit', 'docs', ...tail].join('/')
}

/**
 * Reserved strictly for the `sidebar.right.tab.document.actions` slot.
 * Inspects an absolute document path and extracts normalized `.workit/docs/...`
 * metadata ONLY if the path contains a single unambiguous `/.workit/docs/<file>`
 * marker, with no control characters (checked before trimming), no traversal,
 * no `.meta` ancestor or child segments, and no duplicate markers.
 *
 * @param {unknown} absolutePath
 * @returns {{ relPath: string, filename: string, extension: string } | null}
 */
export function extractWorkitDocFromAbsolutePath(absolutePath) {
  if (typeof absolutePath !== 'string' || CONTROL_CHAR_RE.test(absolutePath)) {
    return null
  }
  const trimmed = absolutePath.trim()
  if (!trimmed) {
    return null
  }
  const normalized = trimmed.replace(/\\/g, '/')
  const parts = normalized.split('/')
  // Reject any traversal segment anywhere in the path.
  for (const part of parts) {
    if (part === '..') {
      return null
    }
  }
  const markerIndices = []
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (parts[i] === '.workit' && parts[i + 1] === 'docs') {
      markerIndices.push(i)
    }
  }
  // Require a single unambiguous `.workit/docs` marker.
  if (markerIndices.length !== 1) {
    return null
  }
  const markerIndex = markerIndices[0]
  // Reject paths nested below any `.meta` directory.
  for (let i = 0; i < markerIndex; i += 1) {
    if (parts[i] === '.meta') {
      return null
    }
  }
  const rawTail = parts.slice(markerIndex + 2)
  const tail = validateWorkitSubsegments(rawTail)
  if (!tail) {
    return null
  }
  const relPath = ['.workit', 'docs', ...tail].join('/')
  const filename = tail[tail.length - 1]
  const dotIdx = filename.lastIndexOf('.')
  const extension = dotIdx > 0 ? filename.slice(dotIdx).toLowerCase() : ''
  return { relPath, filename, extension }
}

/**
 * Normalizes a verified absolute path pointing to a `.workit/docs/<file>` document.
 * Requires a true POSIX (`/`) or Windows drive (`X:/`) absolute path, no control
 * characters, no traversal, no `.meta`, and a single unambiguous `.workit/docs/` marker.
 *
 * @param {unknown} rawAbsolutePath
 * @returns {string | null}
 */
export function normalizeVerifiedAbsolutePath(rawAbsolutePath) {
  const doc = extractWorkitDocFromAbsolutePath(rawAbsolutePath)
  if (!doc) {
    return null
  }
  const trimmed = rawAbsolutePath.trim()
  const isPosixAbs = trimmed.startsWith('/')
  const isWinAbs = /^[A-Za-z]:[/\\]/.test(trimmed)
  if (!isPosixAbs && !isWinAbs) {
    return null
  }
  const normalized = trimmed.replace(/\\/g, '/')
  const parts = normalized.split('/')
  const cleaned = []
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i]
    if (!seg || seg === '.') {
      continue
    }
    if (seg === '..') {
      return null
    }
    cleaned.push(seg)
  }
  if (cleaned.length < 3) {
    return null
  }
  if (isWinAbs) {
    cleaned[0] = cleaned[0].toUpperCase()
    return cleaned.join('/')
  }
  return `/${cleaned.join('/')}`
}

/**
 * Joins a host-supplied absolute `workspaceRoot` with a validated relative
 * `.workit/docs/...` path into a canonical verified absolute path.
 *
 * @param {unknown} rawWorkspaceRoot
 * @param {unknown} rawRelPath
 * @returns {string | null}
 */
export function buildVerifiedAbsolutePath(rawWorkspaceRoot, rawRelPath) {
  if (typeof rawWorkspaceRoot !== 'string' || CONTROL_CHAR_RE.test(rawWorkspaceRoot)) {
    return null
  }
  const root = rawWorkspaceRoot.trim().replace(/\\/g, '/').replace(/\/+$/, '')
  if (!root) {
    return null
  }
  if (!root.startsWith('/') && !/^[A-Za-z]:/.test(root)) {
    return null
  }
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!relPath) {
    return null
  }
  return normalizeVerifiedAbsolutePath(`${root}/${relPath}`)
}

/**
 * Returns true if the filename/path has an extension supported by DSH native preview.
 *
 * @param {unknown} relPath
 * @returns {boolean}
 */
export function isPreviewableDocPath(relPath) {
  if (typeof relPath !== 'string') {
    return false
  }
  const dotIdx = relPath.lastIndexOf('.')
  if (dotIdx <= 0) {
    return false
  }
  return PREVIEWABLE_EXTENSIONS.has(relPath.slice(dotIdx).toLowerCase())
}

/**
 * Extracts a strictly validated workspace-relative `.workit/docs/...` path from
 * tool payload or args. Uses ONLY `normalizeWorkitRelPath` and never falls back
 * to absolute-path extraction.
 *
 * @param {Record<string, unknown> | null} payload
 * @param {Record<string, unknown> | null} [argValue]
 * @returns {string | null}
 */
export function extractMirrorPathFromPayload(payload, argValue = null) {
  const candidates = []
  const collect = (obj) => {
    if (!obj || typeof obj !== 'object') {
      return
    }
    const keys = [
      'workspace_path',
      'mirror_path',
      'local_path',
      'rel_path',
      'workit_doc_path',
      'file_path',
      'output_path',
      'path',
    ]
    for (const key of keys) {
      if (typeof obj[key] === 'string') {
        candidates.push(obj[key])
      }
    }
    if (obj.mirror && typeof obj.mirror === 'object') {
      if (typeof obj.mirror.path === 'string') candidates.push(obj.mirror.path)
      if (typeof obj.mirror.rel_path === 'string') candidates.push(obj.mirror.rel_path)
    }
    if (obj.file && typeof obj.file === 'object') {
      if (typeof obj.file.workspace_path === 'string') candidates.push(obj.file.workspace_path)
      if (typeof obj.file.path === 'string') candidates.push(obj.file.path)
    }
  }

  collect(payload)
  collect(argValue)

  for (const candidate of candidates) {
    const rel = normalizeWorkitRelPath(candidate)
    if (rel) {
      return rel
    }
  }
  return null
}

/**
 * Safely calls `omni.openWorkspaceFile(sessionId, relPath, options)`.
 * Validates both `sessionId` and `.workit/docs/...` relative path before calling.
 * Never throws.
 *
 * @param {any} omni
 * @param {unknown} sessionId
 * @param {unknown} rawRelPath
 * @param {Record<string, unknown>} [options]
 * @returns {boolean}
 */
export function openWorkitPreview(omni, sessionId, rawRelPath, options) {
  if (!omni || typeof omni.openWorkspaceFile !== 'function') {
    return false
  }
  if (typeof sessionId !== 'string' || CONTROL_CHAR_RE.test(sessionId) || !sessionId.trim()) {
    return false
  }
  const relPath = normalizeWorkitRelPath(rawRelPath)
  if (!relPath) {
    return false
  }
  try {
    return Boolean(omni.openWorkspaceFile(sessionId.trim(), relPath, options))
  } catch {
    return false
  }
}
