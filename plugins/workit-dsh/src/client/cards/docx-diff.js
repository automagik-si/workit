import React from 'react'
import { recordDocMeta } from '../doc-meta-store.js'
import {
  asArray,
  asObject,
  expandWorkitToolNames,
  firstString,
  formatBytes,
  formatSafeError,
  isPlainObject,
  normalizeToolName,
  parseToolPayload,
  readArgField,
  truncateText,
} from '../payload.js'
import { firstValidGoogleDocsUrl, GOOGLE_DOCS_ALLOWED_HOSTS } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, PreviewButton, SafeExternalLink, styles } from '../ui.js'
import {
  extractMirrorPathFromPayload,
  isPreviewableDocPath,
  openWorkitPreview,
  sanitizeFilename,
} from '../workspace-path.js'

export const DOCX_DIFF_BARE_TOOLS = [
  'workit_docx_track_replace',
  'workit_docx_inspect',
  'workit_artifact_fetch',
  'workit_artifact_upload',
]

export const DOCX_DIFF_TOOLS = expandWorkitToolNames(DOCX_DIFF_BARE_TOOLS)

const DOCX_ARG_KEYS = [
  'filename',
  'output_filename',
  'name',
  'artifact_id',
  'file_id',
  'author',
  'account',
  'edits',
  'workspace_path',
  'mirror_path',
  'local_path',
  'rel_path',
  'workit_doc_path',
  'file_path',
  'output_path',
  'path',
]

const MAX_AUTO_OPENED_KEYS = 256
const autoOpenedKeys = new Set()

export function resetAutoOpenHistory() {
  autoOpenedKeys.clear()
}

function trackAutoOpen(omni, key, sessionId, relPath) {
  if (!key || autoOpenedKeys.has(key)) {
    return
  }
  if (!isPreviewableDocPath(relPath)) {
    return
  }
  const opened = openWorkitPreview(omni, sessionId, relPath)
  if (opened) {
    if (autoOpenedKeys.size >= MAX_AUTO_OPENED_KEYS) {
      const oldest = autoOpenedKeys.values().next().value
      if (oldest !== undefined) {
        autoOpenedKeys.delete(oldest)
      }
    }
    autoOpenedKeys.add(key)
  }
}

function normalizeDiffItems(data, args) {
  const items = []

  const applied = asArray(data && (data.edits_applied || data.changes || data.diff || data.replacements))
  for (const entry of applied) {
    if (!isPlainObject(entry)) {
      continue
    }
    const oldText = typeof entry.old === 'string'
      ? entry.old
      : typeof entry.old_text === 'string'
        ? entry.old_text
        : typeof entry.before === 'string'
          ? entry.before
          : ''
    const newText = typeof entry.new === 'string'
      ? entry.new
      : typeof entry.new_text === 'string'
        ? entry.new_text
        : typeof entry.after === 'string'
          ? entry.after
          : ''
    const count = Number.isFinite(Number(entry.count)) ? Number(entry.count) : null
    if (oldText || newText) {
      items.push({ kind: 'replace', oldText, newText, count })
    }
  }

  if (items.length === 0 && data && Array.isArray(data.changed_spans)) {
    for (const entry of data.changed_spans) {
      if (!isPlainObject(entry)) {
        continue
      }
      const text = typeof entry.text === 'string' ? entry.text : ''
      if (!text) {
        continue
      }
      const kind = entry.type === 'del' || entry.type === 'deletion' ? 'del' : 'ins'
      items.push({
        kind,
        oldText: kind === 'del' ? text : '',
        newText: kind === 'ins' ? text : '',
        author: firstString(entry.author),
        count: null,
      })
    }
  }

  if (items.length === 0 && data && isPlainObject(data.existing_tracked_changes)) {
    const trackedItems = asArray(data.existing_tracked_changes.items)
    for (const entry of trackedItems) {
      if (!isPlainObject(entry)) {
        continue
      }
      const text = typeof entry.text === 'string' ? entry.text : ''
      if (!text) {
        continue
      }
      const kind = entry.type === 'del' || entry.type === 'deletion' ? 'del' : 'ins'
      items.push({
        kind,
        oldText: kind === 'del' ? text : '',
        newText: kind === 'ins' ? text : '',
        author: firstString(entry.author),
        count: null,
      })
    }
  }

  if (items.length === 0 && isPlainObject(args)) {
    const argEdits = asArray(args.edits)
    for (const entry of argEdits) {
      if (!isPlainObject(entry)) {
        continue
      }
      const oldText = typeof entry.old === 'string' ? entry.old : typeof entry.old_text === 'string' ? entry.old_text : ''
      const newText = typeof entry.new === 'string' ? entry.new : typeof entry.new_text === 'string' ? entry.new_text : ''
      if (oldText || newText) {
        items.push({ kind: 'replace', oldText, newText, count: null })
      }
    }
  }

  return items.slice(0, 12)
}

function hasEditsArg(rawEdits) {
  if (Array.isArray(rawEdits)) {
    return rawEdits.length > 0
  }
  if (typeof rawEdits === 'string') {
    const trimmed = rawEdits.trim()
    return trimmed.startsWith('[') && trimmed.length > 2
  }
  return false
}

export function phraseDocxTool(arg) {
  try {
    const rawFilename = firstString(
      readArgField(arg, 'output_filename'),
      readArgField(arg, 'filename'),
      readArgField(arg, 'name'),
    )
    const filename = sanitizeFilename(rawFilename)
    const suffix = filename ? ` (${filename})` : ''
    const rawEdits = readArgField(arg, 'edits')
    if (hasEditsArg(rawEdits)) {
      return { label: `Applying tracked changes${suffix}`, state: 'running' }
    }
    const artifactId = firstString(readArgField(arg, 'artifact_id'))
    const fileId = firstString(readArgField(arg, 'file_id'))
    if (artifactId && !fileId) {
      return { label: `Processing document artifact${suffix}`, state: 'running' }
    }
    return { label: `Preparing Office document${suffix}`, state: 'running' }
  } catch {
    return { label: 'Working on document', state: 'running' }
  }
}

function extractAppliedEditCount(rawEditsApplied) {
  if (typeof rawEditsApplied === 'number' && Number.isFinite(rawEditsApplied) && rawEditsApplied >= 0) {
    return rawEditsApplied
  }
  if (Array.isArray(rawEditsApplied) && rawEditsApplied.length > 0) {
    let sum = 0
    let hasCounts = false
    for (const item of rawEditsApplied) {
      if (isPlainObject(item) && typeof item.count === 'number' && Number.isFinite(item.count) && item.count >= 0) {
        sum += item.count
        hasCounts = true
      }
    }
    return hasCounts ? sum : rawEditsApplied.length
  }
  return null
}

function DocxDiffCard({ omni, cardProps }) {
  let state = null
  try {
    const safeProps = isPlainObject(cardProps) ? cardProps : {}
    const toolName = normalizeToolName(
      firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_docx_track_replace'),
    )
    const { data, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
      arg: safeProps.arg,
      call: safeProps.call,
      argKeys: DOCX_ARG_KEYS,
    })
    const obj = asObject(data)
    const relPath = extractMirrorPathFromPayload(obj, args)
    const filename = sanitizeFilename(
      firstString(
        obj.filename,
        obj.name,
        args.output_filename,
        args.filename,
        args.name,
        relPath ? relPath.split('/').pop() : '',
      ),
    )
    const artifactId = firstString(
      obj.output_artifact_id,
      obj.artifact_id,
      obj.source_artifact_id,
      args.artifact_id,
    )
    const fileId = firstString(obj.file_id, obj.source_id, args.file_id)
    const account = firstString(obj.account, args.account)
    const author = firstString(obj.author, args.author)
    const editsAppliedCount = extractAppliedEditCount(obj.edits_applied)
    const changedSpansPreviewCount = Array.isArray(obj.changed_spans) ? obj.changed_spans.length : null
    const trackedSummary = isPlainObject(obj.existing_tracked_changes) ? obj.existing_tracked_changes : null
    const googleDocsLink = firstValidGoogleDocsUrl([
      obj.google_docs_url,
      obj.web_view_link,
      obj.webViewLink,
    ])
    const sizeLabel = formatBytes(obj.output_size_bytes || obj.size_bytes || obj.size)
    const sessionId = typeof safeProps.sessionId === 'string' ? safeProps.sessionId : ''
    const workspaceRoot = firstString(safeProps.workspaceRoot, safeProps.workspaceDir)
    const callId = firstString(
      safeProps.call && safeProps.call.callId,
      safeProps.call && safeProps.call.id,
    )
    const autoOpenKey = sessionId && callId
      ? `${sessionId}::${callId}`
      : sessionId && artifactId && relPath
        ? `${sessionId}::${toolName}:${artifactId}:${relPath}`
        : sessionId && relPath
          ? `${sessionId}::${toolName}:${relPath}`
          : ''

    state = {
      done: Boolean(safeProps.done),
      toolName,
      obj,
      args,
      isError,
      errorCode,
      relPath,
      filename,
      artifactId,
      fileId,
      account,
      author,
      editsAppliedCount,
      changedSpansPreviewCount,
      trackedSummary,
      googleDocsLink,
      sizeLabel,
      sessionId,
      workspaceRoot,
      autoOpenKey,
    }
  } catch {
    state = null
  }

  const effDone = Boolean(state && state.done)
  const effError = Boolean(state && state.isError)
  const effSessionId = state ? state.sessionId : ''
  const effWorkspaceRoot = state ? state.workspaceRoot : ''
  const effRelPath = state ? state.relPath : null
  const effFilename = state ? state.filename : ''
  const effArtifactId = state ? state.artifactId : ''
  const effFileId = state ? state.fileId : ''
  const effGoogleUrl = state ? state.googleDocsLink : null
  const effAccount = state ? state.account : ''
  const effAutoOpenKey = state ? state.autoOpenKey : ''

  React.useEffect(() => {
    if (!effDone || effError || !effSessionId || !effRelPath) {
      return
    }
    recordDocMeta(effSessionId, effRelPath, {
      filename: effFilename || effRelPath.split('/').pop(),
      artifactId: effArtifactId,
      fileId: effFileId,
      googleUrl: effGoogleUrl || undefined,
      account: effAccount,
      workspaceRoot: effWorkspaceRoot || undefined,
    })
    if (effAutoOpenKey) {
      trackAutoOpen(omni, effAutoOpenKey, effSessionId, effRelPath)
    }
  }, [
    effDone,
    effError,
    effSessionId,
    effWorkspaceRoot,
    effRelPath,
    effFilename,
    effArtifactId,
    effFileId,
    effGoogleUrl,
    effAccount,
    effAutoOpenKey,
    omni,
  ])

  if (!state) {
    return null
  }

  const {
    done,
    toolName,
    obj,
    args,
    isError,
    errorCode,
    relPath,
    filename,
    artifactId,
    author,
    editsAppliedCount,
    changedSpansPreviewCount,
    trackedSummary,
    googleDocsLink,
    sizeLabel,
    sessionId,
  } = state

  const diffs = normalizeDiffItems(obj, args)
  const validationWarningsCount = asArray(obj.validation_warnings).filter(
    (w) => typeof w === 'string' && w.trim(),
  ).length
  const warningsCount = asArray(obj.warnings).filter((w) => typeof w === 'string' && w.trim()).length

  const uploadSucceeded = Boolean(done && !isError && firstString(obj.file_id, obj.id))
  const fetchSucceeded = Boolean(done && !isError && firstString(obj.artifact_id))

  const titleByTool = {
    workit_docx_track_replace: 'Tracked Changes',
    workit_docx_inspect: 'DOCX Inspection',
    workit_artifact_fetch: fetchSucceeded ? 'Document Staged' : 'Artifact Fetch',
    workit_artifact_upload: uploadSucceeded ? 'Uploaded to Drive' : 'Drive Upload',
  }
  const title = filename
    ? `${titleByTool[toolName] || 'Workit Document'}: ${filename}`
    : titleByTool[toolName] || 'Workit Document'

  let badge = done ? 'Ready' : 'Running'
  let badgeTone = done ? 'success' : 'info'
  if (isError) {
    badge = 'Failed'
    badgeTone = 'danger'
  } else if (!done) {
    badge = 'Running'
    badgeTone = 'info'
  } else if (toolName === 'workit_artifact_upload' && !uploadSucceeded) {
    badge = 'Unverified'
    badgeTone = 'neutral'
  } else if (toolName === 'workit_artifact_fetch' && !fetchSucceeded) {
    badge = 'Unverified'
    badgeTone = 'neutral'
  } else if (toolName === 'workit_docx_track_replace' && editsAppliedCount !== null) {
    badge = `${editsAppliedCount} edit${editsAppliedCount === 1 ? '' : 's'} applied`
    badgeTone = 'info'
  } else if (toolName === 'workit_docx_track_replace' && changedSpansPreviewCount !== null) {
    badge = `${changedSpansPreviewCount} preview span${changedSpansPreviewCount === 1 ? '' : 's'}`
    badgeTone = 'info'
  } else if (trackedSummary && Number.isFinite(Number(trackedSummary.total))) {
    const total = Number(trackedSummary.total)
    badge = `${total} tracked change${total === 1 ? '' : 's'}`
    badgeTone = total > 0 ? 'info' : 'neutral'
  }

  const metaParts = []
  if (author) metaParts.push(`Author: ${author}`)
  if (artifactId) metaParts.push(`Artifact: ${truncateText(artifactId, 28)}`)
  if (changedSpansPreviewCount !== null) {
    metaParts.push(`Preview spans: ${changedSpansPreviewCount}`)
  }
  if (sizeLabel) metaParts.push(sizeLabel)
  if (Number.isFinite(Number(obj.paragraphs_count))) {
    metaParts.push(`${Number(obj.paragraphs_count)} paragraphs`)
  }
  if (Number.isFinite(Number(obj.tables_count))) {
    metaParts.push(`${Number(obj.tables_count)} tables`)
  }
  if (Number.isFinite(Number(obj.comments_count)) && Number(obj.comments_count) > 0) {
    metaParts.push(`${Number(obj.comments_count)} comments`)
  }

  const hasContent =
    metaParts.length > 0 ||
    diffs.length > 0 ||
    Boolean(relPath) ||
    Boolean(googleDocsLink) ||
    (!isError && (validationWarningsCount > 0 || warningsCount > 0))

  return h(
    Card,
    {
      testId: 'docx-diff',
      title,
      badge,
      badgeTone,
      subtitle: relPath || undefined,
    },
    isError ? h(ErrorBanner, { message: formatSafeError('Document operation failed.', errorCode) }) : null,
    metaParts.length > 0
      ? h('div', { style: styles.muted }, metaParts.join(' · '))
      : null,
    diffs.length > 0
      ? h(
          'div',
          { style: styles.rowList, 'data-workit-diff-list': 'true' },
          diffs.map((item, idx) =>
            h(
              'div',
              { key: `diff-${idx}`, style: styles.row },
              item.oldText
                ? h('div', { style: styles.delText }, `- ${truncateText(item.oldText, 160)}`)
                : null,
              item.newText
                ? h('div', { style: styles.insText }, `+ ${truncateText(item.newText, 160)}`)
                : null,
              item.count !== null || item.author
                ? h(
                    'div',
                    { style: styles.muted },
                    [
                      item.count !== null ? `${item.count} match${item.count === 1 ? '' : 'es'}` : '',
                      item.author ? `by ${item.author}` : '',
                    ]
                      .filter(Boolean)
                      .join(' · '),
                  )
                : null,
            ),
          ),
        )
      : !isError && !hasContent
        ? h('div', { style: styles.muted }, done ? 'No document details returned.' : 'Working on document…')
        : null,
    !isError && (validationWarningsCount > 0 || warningsCount > 0)
      ? h(
          'div',
          { style: styles.actionsRow },
          validationWarningsCount > 0
            ? h(Badge, {
                label: `${validationWarningsCount} validation warning${validationWarningsCount === 1 ? '' : 's'}`,
                tone: 'warning',
              })
            : null,
          warningsCount > 0
            ? h(Badge, {
                label: `${warningsCount} warning${warningsCount === 1 ? '' : 's'}`,
                tone: 'warning',
              })
            : null,
        )
      : null,
    relPath || googleDocsLink
      ? h(
          'div',
          { style: styles.actionsRow },
          relPath
            ? h(PreviewButton, {
                omni,
                sessionId,
                relPath,
                label: 'Open Live Preview',
              })
            : null,
          googleDocsLink
            ? h(SafeExternalLink, {
                href: googleDocsLink,
                allowedHosts: GOOGLE_DOCS_ALLOWED_HOSTS,
                label: 'Open in Google Docs',
                testId: 'open-drive-link',
              })
            : null,
        )
      : null,
  )
}

export function createDocxDiffCard(omni) {
  return {
    names: DOCX_DIFF_TOOLS,
    phrase: phraseDocxTool,
    render(props) {
      return h(DocxDiffCard, { omni, cardProps: props })
    },
  }
}
