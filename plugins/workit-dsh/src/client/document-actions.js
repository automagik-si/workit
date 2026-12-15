import { getDocMeta, resolveVerifiedAbsoluteDocMeta } from './doc-meta-store.js'
import { isPlainObject } from './payload.js'
import { firstValidGoogleDocsUrl, GOOGLE_DOCS_ALLOWED_HOSTS } from './safe-url.js'
import { h, SafeExternalLink, styles } from './ui.js'
import { extractWorkitDocFromAbsolutePath } from './workspace-path.js'

export function createDocumentActionsComponent() {
  return function WorkitDocumentActions(props) {
    try {
      const safeProps = isPlainObject(props) ? props : {}
      const doc = extractWorkitDocFromAbsolutePath(safeProps.absolutePath)
      if (!doc) {
        return null
      }

      const explicitMeta = isPlainObject(safeProps.metadata)
        ? safeProps.metadata
        : isPlainObject(safeProps.docMeta)
          ? safeProps.docMeta
          : null

      const hasSessionId = typeof safeProps.sessionId === 'string' && safeProps.sessionId.trim().length > 0
      const storedMeta = hasSessionId
        ? getDocMeta(safeProps.sessionId, doc.relPath, safeProps.absolutePath)
        : resolveVerifiedAbsoluteDocMeta(safeProps.absolutePath)

      const googleUrl = firstValidGoogleDocsUrl([
        explicitMeta && explicitMeta.googleUrl,
        explicitMeta && explicitMeta.google_docs_url,
        explicitMeta && explicitMeta.web_view_link,
        explicitMeta && explicitMeta.webViewLink,
        explicitMeta && explicitMeta.url,
        storedMeta && storedMeta.googleUrl,
      ])

      if (!googleUrl) {
        return null
      }

      return h(
        'div',
        {
          style: styles.actionsRow,
          'data-workit-doc-actions': doc.relPath,
        },
        h(SafeExternalLink, {
          href: googleUrl,
          allowedHosts: GOOGLE_DOCS_ALLOWED_HOSTS,
          label: 'Open in Google Docs',
          testId: 'open-in-google-docs',
        }),
      )
    } catch {
      return null
    }
  }
}
