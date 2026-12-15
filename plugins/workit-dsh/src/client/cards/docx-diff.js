import React from 'react'
import { recordDocMeta } from '../doc-meta-store.js'
import {
  asArray,
  asObject,
  firstString,
  formatBytes,
  isPlainObject,
  parseToolPayload,
  truncateText,
} from '../payload.js'
import { validateGoogleDocsUrl, validateHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, PreviewButton, SafeExternalLink, styles } from '../ui.js'
import {
  extractMirrorPathFromPayload,
  isPreviewableDocPath,
  openWorkitPreview,
  sanitizeFilename,
} from '../workspace-path.js'

export const DOCX_DIFF_TOOLS = [
  'workit_docx_track_replace',
  'workit_docx_inspect',
  'workit_artifact_download',
  'workit_artifact_fetch',
  'workit_artifact_upload',
  'drive_download',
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

export function phraseDocxTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {}
    const filename = sanitizeFilename(firstString(parsed.filename, parsed.name))
    const suffix = filename ? ` (${filename})` : ''
    if (Array.isArray(parsed.edits)) {
      return { label: `Applying tracked changes${suffix}`, state: 'running' }
    }
    if (typeof parsed.artifact_id === 'string' && !parsed.file_id) {
      return { label: `Processing document artifact${suffix}`, state: 'running' }
    }
    return { label: `Preparing Office document${suffix}`, state: 'running' }
  } catch {
    return { label: 'Working on document', state: 'running' }
  }
}

export function createDocxDiffCard(omni) {
  return {
    names: DOCX_DIFF_TOOLS,
    phrase: phraseDocxTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'workit_docx')
        const { data, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg,
        )
        const obj = asObject(data)
        const relPath = extractMirrorPathFromPayload(obj, args)
        const filename = sanitizeFilename(
          firstString(
            obj.filename,
            obj.name,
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
        const author = firstString(obj.author, args.author)
        const changedSpans = Number.isFinite(Number(obj.changed_spans)) ? Number(obj.changed_spans) : null
        const trackedSummary = isPlainObject(obj.existing_tracked_changes) ? obj.existing_tracked_changes : null
        const webViewLink = validateHttpsUrl(firstString(obj.web_view_link, obj.webViewLink, obj.google_docs_url))
        const googleDocsLink = validateGoogleDocsUrl(firstString(obj.google_docs_url, obj.web_view_link, obj.webViewLink))
        const sizeLabel = formatBytes(obj.output_size_bytes || obj.size_bytes || obj.size)

        if (relPath) {
          recordDocMeta(relPath, {
            filename: filename || relPath.split('/').pop(),
            artifactId,
            fileId: firstString(obj.file_id, args.file_id),
            googleUrl: googleDocsLink || undefined,
            account: firstString(obj.account, args.account),
          })
        }

        const callKey = firstString(
          safeProps.call && safeProps.call.id,
          artifactId && relPath ? `${toolName}:${artifactId}:${relPath}` : '',
        )
        if (typeof React.useEffect === 'function') {
          try {
            React.useEffect(() => {
              if (safeProps.done && !isError && relPath && safeProps.sessionId) {
                trackAutoOpen(omni, callKey || `${toolName}:${relPath}`, safeProps.sessionId, relPath)
              }
            }, [safeProps.done, isError, relPath, safeProps.sessionId, callKey, toolName])
          } catch {
            // Safe fallback when invoked directly outside a React render tree.
          }
        }

        const diffs = normalizeDiffItems(obj, args)
        const warnings = asArray(obj.validation_warnings || obj.warnings).filter((w) => typeof w === 'string' && w.trim())

        const titleByTool = {
          workit_docx_track_replace: 'Tracked Changes',
          workit_docx_inspect: 'DOCX Inspection',
          workit_artifact_download: 'Document Mirrored',
          workit_artifact_fetch: 'Document Staged',
          workit_artifact_upload: 'Uploaded to Drive',
          drive_download: 'Drive Download',
        }
        const title = filename
          ? `${titleByTool[toolName] || 'Workit Document'}: ${filename}`
          : titleByTool[toolName] || 'Workit Document'

        let badge = safeProps.done ? 'Ready' : 'Running'
        let badgeTone = safeProps.done ? 'success' : 'info'
        if (isError) {
          badge = 'Failed'
          badgeTone = 'danger'
        } else if (toolName === 'workit_docx_track_replace' && changedSpans !== null) {
          badge = `${changedSpans} change${changedSpans === 1 ? '' : 's'}`
          badgeTone = 'info'
        } else if (trackedSummary && Number.isFinite(Number(trackedSummary.total))) {
          const total = Number(trackedSummary.total)
          badge = `${total} tracked change${total === 1 ? '' : 's'}`
          badgeTone = total > 0 ? 'info' : 'neutral'
        }

        const metaParts = []
        if (author) metaParts.push(`Author: ${author}`)
        if (artifactId) metaParts.push(`Artifact: ${truncateText(artifactId, 28)}`)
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

        return h(
          Card,
          {
            testId: 'docx-diff',
            title,
            badge,
            badgeTone,
            subtitle: relPath || undefined,
          },
          isError ? h(ErrorBanner, { message: errorMessage || 'Document operation failed.' }) : null,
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
            : !isError && !relPath && text
              ? h('div', { style: styles.muted }, truncateText(text, 220))
              : null,
          warnings.length > 0
            ? h(
                'div',
                { style: styles.muted },
                `Warnings: ${truncateText(warnings.slice(0, 2).join('; '), 180)}`,
              )
            : null,
          relPath || webViewLink
            ? h(
                'div',
                { style: styles.actionsRow },
                relPath
                  ? h(PreviewButton, {
                      omni,
                      sessionId: safeProps.sessionId,
                      relPath,
                      label: 'Open Live Preview',
                    })
                  : null,
                webViewLink
                  ? h(SafeExternalLink, {
                      href: webViewLink,
                      label: googleDocsLink ? 'Open in Google Docs' : 'Open in Drive',
                      testId: 'open-drive-link',
                    })
                  : null,
              )
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
