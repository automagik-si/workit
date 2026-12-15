import {
  asArray,
  asObject,
  expandWorkitToolNames,
  firstString,
  formatBytes,
  formatSafeError,
  formatShortDate,
  isPlainObject,
  normalizeToolName,
  parseToolPayload,
  readArgField,
  sanitizeErrorCode,
  sanitizeScopeToken,
  truncateText,
} from '../payload.js'
import { firstValidHttpsUrl } from '../safe-url.js'
import { Badge, Card, ErrorBanner, h, PreviewButton, SafeExternalLink, styles } from '../ui.js'
import { extractMirrorPathFromPayload, sanitizeFilename } from '../workspace-path.js'

export const FILES_AND_READ_BARE_TOOLS = [
  'drive_list',
  'drive_search',
  'drive_get',
  'drive_read',
  'workit_read',
  'workit_describe',
]

export const FILES_AND_READ_TOOLS = expandWorkitToolNames(FILES_AND_READ_BARE_TOOLS)

const FILES_ARG_KEYS = [
  'account',
  'query',
  'q',
  'file_id',
  'mime_type',
  'op',
  'service',
  'kind',
  'limit',
  'calls',
  'workspace_path',
  'mirror_path',
  'rel_path',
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
  const name = sanitizeFilename(firstString(raw.name, raw.filename, raw.title)) || firstString(raw.name, raw.id, raw.file_id, 'Untitled')
  const mimeType = firstString(raw.mime_type, raw.mimeType, raw.folder ? 'folder' : '')
  const typeBadge = detectFileTypeBadge(name, mimeType)
  const modified = formatShortDate(firstString(raw.modified_time, raw.modifiedTime, raw.lastModifiedDateTime))
  const size = formatBytes(raw.size_bytes !== undefined ? raw.size_bytes : raw.size)
  const url = firstValidHttpsUrl([raw.web_view_link, raw.webViewLink, raw.webUrl, raw.url])
  const mirrorPath = extractMirrorPathFromPayload(raw, null)
  const truncated = raw.truncated === true

  return {
    id: firstString(raw.id, raw.file_id),
    name: truncateText(name, 120),
    typeBadge,
    modified,
    size,
    url,
    mirrorPath,
    truncated,
  }
}

function summarizeReadDataCount(data) {
  if (Array.isArray(data)) {
    return `${data.length} item${data.length === 1 ? '' : 's'}`
  }
  if (!isPlainObject(data)) {
    return ''
  }
  const arrayFields = ['files', 'items', 'messages', 'events', 'values', 'threads', 'tasks', 'lists', 'sheets']
  for (const field of arrayFields) {
    if (Array.isArray(data[field])) {
      const n = data[field].length
      return `${n} ${field}`
    }
  }
  if (Number.isFinite(Number(data.items_count))) {
    const n = Number(data.items_count)
    return `${n} item${n === 1 ? '' : 's'}`
  }
  const title = firstString(data.name, data.title, data.summary)
  if (title) {
    return truncateText(title, 80)
  }
  return ''
}

function normalizeReadCallResult(raw, idx) {
  if (!isPlainObject(raw)) {
    return null
  }
  const id = firstString(raw.id)
  const op = firstString(raw.op) || id || `Operation ${idx + 1}`
  const errObj = isPlainObject(raw.error) ? raw.error : null
  const errStr = typeof raw.error === 'string' && raw.error.trim() ? raw.error.trim() : ''
  const hasError = Boolean(errObj || errStr)
  const errorCode = errObj ? sanitizeErrorCode(errObj.code) : ''
  const errorStatus = errObj && Number.isFinite(Number(errObj.status)) ? Number(errObj.status) : null
  const missingScopes = errObj
    ? asArray(errObj.missing_scopes).map(sanitizeScopeToken).filter(Boolean)
    : []
  const truncated = raw.truncated === true || (!hasError && raw.complete === false)
  const hasNextCursor = Boolean(firstString(raw.next_cursor))
  const dataSummary = !hasError ? summarizeReadDataCount(raw.data) : ''

  return {
    key: id || `${op}-${idx}`,
    id,
    op,
    hasError,
    errorCode,
    errorStatus,
    missingScopes,
    truncated,
    hasNextCursor,
    dataSummary,
  }
}

export function phraseFilesTool(arg) {
  try {
    const op = firstString(readArgField(arg, 'op'))
    if (op) {
      return { label: `Reading ${truncateText(op, 48)}`, state: 'running' }
    }
    const calls = readArgField(arg, 'calls')
    if (Array.isArray(calls) && calls.length > 0 && isPlainObject(calls[0]) && typeof calls[0].op === 'string') {
      const firstOp = calls[0].op.trim()
      const suffix = calls.length > 1 ? ` (+${calls.length - 1})` : ''
      return { label: `Reading ${truncateText(firstOp, 40)}${suffix}`, state: 'running' }
    }
    const q = firstString(readArgField(arg, 'query'), readArgField(arg, 'q'))
    if (q) {
      return { label: `Searching files for "${truncateText(q, 40)}"`, state: 'running' }
    }
    const service = firstString(readArgField(arg, 'service'))
    const kind = firstString(readArgField(arg, 'kind'))
    if (service || kind) {
      return { label: `Inspecting ${truncateText(service || kind, 32)} operations`, state: 'running' }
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
        const done = Boolean(safeProps.done)
        const toolName = normalizeToolName(
          firstString(safeProps.tool, safeProps.call && safeProps.call.name, 'drive_list'),
        )
        const { data, list, args, isError, errorCode } = parseToolPayload(safeProps.content, safeProps.argValue, {
          arg: safeProps.arg,
          call: safeProps.call,
          argKeys: FILES_ARG_KEYS,
        })
        const obj = asObject(data)
        const account = firstString(obj.account, args.account)
        const topMirrorPath = extractMirrorPathFromPayload(obj, args)

        // Workit catalog operation inspection/search (`workit_describe`).
        if (toolName === 'workit_describe') {
          const exactOp = firstString(obj.op)
          const rawOps = asArray(obj.operations).filter(isPlainObject).slice(0, 10)
          const totalMatches = Number.isFinite(Number(obj.total_matches)) ? Number(obj.total_matches) : rawOps.length
          const kind = firstString(obj.kind, args.kind)
          const service = firstString(obj.service, args.service)
          const requiredParams = asArray(obj.required_params).map(sanitizeErrorCode).filter(Boolean)
          const scopes = asArray(obj.scopes).map(sanitizeScopeToken).filter(Boolean)
          const missingScopes = asArray(obj.missing_scopes).map(sanitizeScopeToken).filter(Boolean)
          const title = exactOp
            ? `Workit Describe: ${exactOp}`
            : 'Workit Catalog Operations'

          let badge = done ? '0 ops' : 'Running'
          let badgeTone = done ? 'neutral' : 'info'
          if (isError) {
            badge = 'Failed'
            badgeTone = 'danger'
          } else if (!done) {
            badge = 'Running'
            badgeTone = 'info'
          } else if (exactOp) {
            if (obj.authorized === true) {
              badge = 'Authorized'
              badgeTone = 'success'
            } else if (obj.authorized === false) {
              badge = 'Scope Needed'
              badgeTone = 'warning'
            } else {
              badge = 'Schema'
              badgeTone = 'info'
            }
          } else if (rawOps.length > 0) {
            badge = `${rawOps.length} op${rawOps.length === 1 ? '' : 's'}`
            badgeTone = 'info'
          }

          const subtitle = [account, service || kind].filter(Boolean).join(' · ')

          return h(
            Card,
            {
              testId: 'workit-describe',
              title,
              badge,
              badgeTone,
              subtitle: subtitle || undefined,
            },
            isError ? h(ErrorBanner, { message: formatSafeError('Unable to describe catalog operations.', errorCode) }) : null,
            exactOp
              ? h(
                  'div',
                  { style: styles.rowList },
                  firstString(obj.description)
                    ? h('div', { style: styles.muted }, truncateText(firstString(obj.description), 200))
                    : null,
                  h(
                    'div',
                    { style: styles.muted },
                    [
                      kind ? `Kind: ${kind}` : '',
                      firstString(obj.http_method) ? firstString(obj.http_method) : '',
                      firstString(obj.tool) ? `Tool: ${firstString(obj.tool)}` : '',
                    ]
                      .filter(Boolean)
                      .join(' · '),
                  ),
                  requiredParams.length > 0
                    ? h('div', { style: styles.muted }, `Required params: ${requiredParams.join(', ')}`)
                    : null,
                  missingScopes.length > 0
                    ? h('div', { style: styles.muted }, `Missing scopes: ${truncateText(missingScopes.join(', '), 160)}`)
                    : scopes.length > 0
                      ? h('div', { style: styles.muted }, `Scopes: ${truncateText(scopes.join(', '), 160)}`)
                      : null,
                )
              : rawOps.length > 0
                ? h(
                    'div',
                    { style: styles.rowList },
                    rawOps.map((item, idx) => {
                      const itemOp = firstString(item.op) || `op-${idx + 1}`
                      const itemKind = firstString(item.kind)
                      const itemDesc = truncateText(firstString(item.description), 120)
                      const itemReq = asArray(item.required_params).map(sanitizeErrorCode).filter(Boolean)
                      const authBadge = item.authorized === true
                        ? { label: 'Authorized', tone: 'success' }
                        : item.authorized === false
                          ? { label: 'Scope Needed', tone: 'warning' }
                          : null
                      return h(
                        'div',
                        { key: itemOp, style: styles.row },
                        h(
                          'div',
                          { style: styles.rowTop },
                          h('code', { style: styles.code }, itemOp),
                          h(
                            'div',
                            { style: styles.titleGroup },
                            itemKind ? h(Badge, { label: itemKind, tone: 'neutral' }) : null,
                            authBadge ? h(Badge, { label: authBadge.label, tone: authBadge.tone }) : null,
                          ),
                        ),
                        itemDesc ? h('div', { style: styles.muted }, itemDesc) : null,
                        itemReq.length > 0
                          ? h('div', { style: styles.muted }, `Required: ${itemReq.join(', ')}`)
                          : null,
                      )
                    }),
                  )
                : !isError
                  ? h('div', { style: styles.muted }, done ? 'No matching operations found.' : 'Inspecting workspace catalog…')
                  : null,
            !exactOp && totalMatches > rawOps.length
              ? h('div', { style: styles.muted }, `Showing ${rawOps.length} of ${totalMatches} matching operations`)
              : null,
          )
        }

        // Workit catalog read (`workit_read`) with real `results[]` envelope.
        if (toolName === 'workit_read' || Array.isArray(obj.results)) {
          const rawResults = asArray(obj.results).filter(isPlainObject)
          const results = rawResults.map(normalizeReadCallResult).filter(Boolean).slice(0, 12)
          const failedCount = results.filter((r) => r.hasError).length
          const truncatedCount = results.filter((r) => r.truncated).length
          const singleOp = firstString(
            obj.op,
            args.op,
            results.length === 1 ? results[0].op : '',
          )
          const title = singleOp ? `Workit Read: ${singleOp}` : 'Workit Catalog Read'

          let badge = done ? 'Complete' : 'Running'
          let badgeTone = done ? 'success' : 'info'
          if (isError || (results.length > 0 && failedCount === results.length)) {
            badge = 'Failed'
            badgeTone = 'danger'
          } else if (failedCount > 0) {
            badge = `${failedCount} failed`
            badgeTone = 'warning'
          } else if (truncatedCount > 0) {
            badge = 'Truncated'
            badgeTone = 'warning'
          } else if (done && results.length === 0) {
            const legacySummary = summarizeReadDataCount(obj.data)
            if (!legacySummary) {
              badge = 'Empty'
              badgeTone = 'neutral'
            }
          }

          const legacySummary = results.length === 0 ? summarizeReadDataCount(obj.data) : ''

          return h(
            Card,
            {
              testId: 'workit-read',
              title,
              badge,
              badgeTone,
              subtitle: account || undefined,
            },
            isError ? h(ErrorBanner, { message: formatSafeError('Read operation failed.', errorCode) }) : null,
            results.length > 0
              ? h(
                  'div',
                  { style: styles.rowList },
                  results.map((res) => {
                    const detailParts = []
                    if (res.hasError) {
                      if (res.errorCode) detailParts.push(res.errorCode)
                      if (res.errorStatus) detailParts.push(`HTTP ${res.errorStatus}`)
                      if (detailParts.length === 0) detailParts.push('Operation failed')
                      if (res.missingScopes.length > 0) {
                        detailParts.push(`Missing scopes: ${truncateText(res.missingScopes.join(', '), 100)}`)
                      }
                    } else {
                      if (res.dataSummary) detailParts.push(res.dataSummary)
                      if (res.hasNextCursor) detailParts.push('More pages available')
                    }
                    const opBadge = res.hasError
                      ? { label: 'Failed', tone: 'danger' }
                      : res.truncated
                        ? { label: 'Truncated', tone: 'warning' }
                        : { label: 'OK', tone: 'success' }
                    return h(
                      'div',
                      { key: res.key, style: styles.row },
                      h(
                        'div',
                        { style: styles.rowTop },
                        h('code', { style: styles.code }, res.op),
                        h(Badge, { label: opBadge.label, tone: opBadge.tone }),
                      ),
                      detailParts.length > 0
                        ? h('div', { style: styles.muted }, detailParts.join(' · '))
                        : null,
                    )
                  }),
                )
              : legacySummary
                ? h('div', { style: styles.muted }, legacySummary)
                : !isError
                  ? h('div', { style: styles.muted }, done ? 'No items returned.' : 'Reading workspace data…')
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
        }

        // Google Drive tools (`drive_list`, `drive_search`, `drive_get`, `drive_read`).
        const nestedData = isPlainObject(obj.data) ? obj.data : obj
        let rawFiles = asArray(nestedData.files || nestedData.value || obj.files || list)
        if (
          rawFiles.length === 0 &&
          (obj.name || obj.mime_type || obj.mimeType || obj.web_view_link || obj.file_id)
        ) {
          rawFiles = [obj]
        }

        const files = rawFiles.map(normalizeFileItem).filter(Boolean).slice(0, 12)
        const hasMore = Boolean(firstString(obj.next_page_token, obj.nextPageToken, nestedData.nextPageToken))
        const hasTruncatedFile = files.some((f) => f.truncated)

        let badge = `${files.length} file${files.length === 1 ? '' : 's'}`
        let badgeTone = 'info'
        if (isError) {
          badge = 'Failed'
          badgeTone = 'danger'
        } else if (hasTruncatedFile) {
          badge = 'Truncated'
          badgeTone = 'warning'
        } else if (!done && files.length === 0) {
          badge = 'Running'
          badgeTone = 'info'
        }

        return h(
          Card,
          {
            testId: 'files',
            title: 'Google Drive',
            badge,
            badgeTone,
            subtitle: account || undefined,
          },
          isError ? h(ErrorBanner, { message: formatSafeError('Unable to load files.', errorCode) }) : null,
          files.length > 0
            ? h(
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
                        file.truncated ? h(Badge, { label: 'Truncated', tone: 'warning' }) : null,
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
              )
            : !isError
              ? h('div', { style: styles.muted }, done ? 'No files found.' : 'Loading files…')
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
          hasMore ? h('div', { style: styles.muted }, 'More files available (paginated)') : null,
        )
      } catch {
        return null
      }
    },
  }
}
