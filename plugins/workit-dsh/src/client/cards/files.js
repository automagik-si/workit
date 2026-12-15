import {
  asArray,
  asObject,
  extractSafePreviewEntries,
  firstString,
  formatBytes,
  formatShortDate,
  isPlainObject,
  parseToolPayload,
  truncateText,
} from '../payload.js'
import { validateHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, PreviewButton, SafeExternalLink, styles } from '../ui.js'
import { extractMirrorPathFromPayload, sanitizeFilename } from '../workspace-path.js'

export const FILES_AND_READ_TOOLS = [
  'drive_list',
  'drive_search',
  'drive_get',
  'drive_read',
  'm365_files_list',
  'workit_read',
]

function detectFileTypeBadge(name, mimeType) {
  const mime = (mimeType || '').toLowerCase()
  const lower = (name || '').toLowerCase()

  if (mime === 'application/vnd.google-apps.folder' || mime === 'folder') {
    return { label: 'Folder', tone: 'neutral' }
  }
  if (mime.includes('wordprocessingml') || lower.endsWith('.docx') || lower.endsWith('.doc')) {
    return { label: 'DOCX', tone: 'info' }
  }
  if (mime.includes('spreadsheetml') || lower.endsWith('.xlsx') || lower.endsWith('.xls') || lower.endsWith('.csv')) {
    return { label: 'XLSX', tone: 'success' }
  }
  if (mime.includes('presentationml') || lower.endsWith('.pptx') || lower.endsWith('.ppt')) {
    return { label: 'PPTX', tone: 'warning' }
  }
  if (mime === 'application/pdf' || lower.endsWith('.pdf')) {
    return { label: 'PDF', tone: 'danger' }
  }
  if (mime === 'application/vnd.google-apps.document') {
    return { label: 'GDOC', tone: 'info' }
  }
  if (mime === 'application/vnd.google-apps.spreadsheet') {
    return { label: 'GSHEET', tone: 'success' }
  }
  if (mime === 'application/vnd.google-apps.presentation') {
    return { label: 'GSLIDE', tone: 'warning' }
  }
  return { label: 'File', tone: 'neutral' }
}

function normalizeFileItem(raw) {
  if (!isPlainObject(raw)) {
    return null
  }
  const name = sanitizeFilename(firstString(raw.name, raw.filename, raw.title)) || firstString(raw.name, raw.id, 'Untitled')
  const mimeType = firstString(raw.mime_type, raw.mimeType, raw.folder ? 'folder' : '')
  const typeBadge = detectFileTypeBadge(name, mimeType)
  const modified = formatShortDate(firstString(raw.modified_time, raw.modifiedTime, raw.lastModifiedDateTime))
  const size = formatBytes(raw.size)
  const url = validateHttpsUrl(firstString(raw.web_view_link, raw.webViewLink, raw.webUrl, raw.url))
  const mirrorPath = extractMirrorPathFromPayload(raw, null)

  return {
    id: firstString(raw.id, raw.file_id),
    name: truncateText(name, 120),
    typeBadge,
    modified,
    size,
    url,
    mirrorPath,
  }
}

export function phraseFilesTool(arg) {
  try {
    const parsed = isPlainObject(arg) ? arg : {}
    const op = firstString(parsed.op)
    if (op) {
      return { label: `Reading ${truncateText(op, 48)}`, state: 'running' }
    }
    const q = firstString(parsed.query, parsed.q)
    if (q) {
      return { label: `Searching files for "${truncateText(q, 40)}"`, state: 'running' }
    }
    return { label: 'Browsing workspace files', state: 'running' }
  } catch {
    return { label: 'Reading workspace data', state: 'running' }
  }
}

export function createFilesCard(omni) {
  return {
    names: FILES_AND_READ_TOOLS,
    phrase: phraseFilesTool,
    render(props) {
      try {
        const safeProps = isPlainObject(props) ? props : {}
        const toolName = firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'drive_list')
        const { data, list, args, text, isError, errorMessage } = parseToolPayload(
          safeProps.content,
          safeProps.argValue || safeProps.arg,
        )
        const obj = asObject(data)
        const op = firstString(obj.op, args.op)
        const account = firstString(obj.account, args.account)
        const topMirrorPath = extractMirrorPathFromPayload(obj, args)

        const nestedData = isPlainObject(obj.data) ? obj.data : obj
        let rawFiles = asArray(nestedData.files || nestedData.value || obj.files || list)
        if (
          rawFiles.length === 0 &&
          toolName !== 'workit_read' &&
          (obj.name || obj.mime_type || obj.mimeType || obj.web_view_link)
        ) {
          rawFiles = [obj]
        }

        const isFileShape =
          toolName !== 'workit_read' ||
          rawFiles.some((item) => isPlainObject(item) && (item.mime_type || item.mimeType || item.web_view_link || item.webViewLink || item.folder))

        if (isFileShape && rawFiles.length > 0) {
          const files = rawFiles.map(normalizeFileItem).filter(Boolean).slice(0, 12)
          const hasMore = Boolean(firstString(obj.next_page_token, obj.nextPageToken, nestedData.nextPageToken))
          const title = toolName === 'm365_files_list'
            ? 'OneDrive Files'
            : op
              ? `Workit Read: ${op}`
              : 'Google Drive'

          return h(
            Card,
            {
              testId: 'files',
              title,
              badge: isError ? 'Failed' : `${files.length} file${files.length === 1 ? '' : 's'}`,
              badgeTone: isError ? 'danger' : 'info',
              subtitle: account || undefined,
            },
            isError ? h(ErrorBanner, { message: errorMessage || 'Unable to list files.' }) : null,
            h(
              'div',
              { style: styles.rowList },
              files.map((file, idx) =>
                h(
                  'div',
                  { key: file.id || `file-${idx}`, style: styles.row },
                  h(
                    'div',
                    { style: styles.rowTop },
                    h(
                      'div',
                      { style: styles.titleGroup },
                      h(Badge, { label: file.typeBadge.label, tone: file.typeBadge.tone }),
                      h('span', { style: styles.title }, file.name),
                    ),
                    h(
                      'div',
                      { style: styles.actionsRow },
                      file.mirrorPath
                        ? h(PreviewButton, {
                            omni,
                            sessionId: safeProps.sessionId,
                            relPath: file.mirrorPath,
                            label: 'Preview',
                          })
                        : null,
                      file.url
                        ? h(SafeExternalLink, {
                            href: file.url,
                            label: 'Open',
                            testId: 'file-open-link',
                          })
                        : null,
                    ),
                  ),
                  file.modified || file.size
                    ? h(
                        'div',
                        { style: styles.muted },
                        [file.modified ? `Modified ${file.modified}` : '', file.size].filter(Boolean).join(' · '),
                      )
                    : null,
                ),
              ),
            ),
            topMirrorPath
              ? h(
                  'div',
                  { style: styles.actionsRow },
                  h(PreviewButton, {
                    omni,
                    sessionId: safeProps.sessionId,
                    relPath: topMirrorPath,
                    label: 'Open Live Preview',
                  }),
                )
              : null,
            hasMore ? h('div', { style: styles.muted }, 'More files available (paginated)') : null,
          )
        }

        // Generic clean summary for workit_read catalog reads or empty Drive lists
        const summaryEntries = extractSafePreviewEntries(nestedData, 8)
        const title = toolName === 'workit_read'
          ? op
            ? `Workit Read: ${op}`
            : 'Workit Catalog Read'
          : toolName === 'm365_files_list'
            ? 'OneDrive Files'
            : 'Google Drive'

        return h(
          Card,
          {
            testId: toolName === 'workit_read' ? 'workit-read' : 'files',
            title,
            badge: isError ? 'Failed' : safeProps.done ? 'Complete' : 'Running',
            badgeTone: isError ? 'danger' : safeProps.done ? 'success' : 'info',
            subtitle: account || undefined,
          },
          isError ? h(ErrorBanner, { message: errorMessage || 'Read operation failed.' }) : null,
          summaryEntries.length > 0
            ? h(
                'div',
                { style: styles.rowList },
                summaryEntries.map((entry) =>
                  h(
                    'div',
                    { key: entry.key, style: styles.rowTop },
                    h('code', { style: styles.code }, entry.key),
                    h('span', { style: styles.muted }, entry.value),
                  ),
                ),
              )
            : !isError
              ? h('div', { style: styles.muted }, text ? truncateText(text, 220) : 'No items returned.')
              : null,
          topMirrorPath
            ? h(
                'div',
                { style: styles.actionsRow },
                h(PreviewButton, {
                  omni,
                  sessionId: safeProps.sessionId,
                  relPath: topMirrorPath,
                  label: 'Open Live Preview',
                }),
              )
            : null,
        )
      } catch {
        return null
      }
    },
  }
}
