import { getDocMeta } from './doc-meta-store.js'
import { firstString, isPlainObject } from './payload.js'
import { validateGoogleDocsUrl } from './safe-url.js'
import { ActionButton, h, SafeExternalLink, styles } from './ui.js'
import { extractWorkitDocFromAbsolutePath } from './workspace-path.js'

const GOOGLE_DOCS_HOSTS = new Set(['docs.google.com', 'drive.google.com'])

function buildUploadPrompt(doc, meta) {
  if (meta && meta.artifactId) {
    return `Upload mirrored document "${doc.relPath}" (artifact_id: ${meta.artifactId}) back to Google Drive using workit_artifact_upload.`
  }
  return `Upload mirrored document "${doc.relPath}" back to Google Drive using workit_artifact_upload.`
}

function triggerDriveUpload(omni, doc, meta, props) {
  const toolArgs = {
    name: doc.filename,
    ...(meta && meta.artifactId ? { artifact_id: meta.artifactId } : {}),
    ...(meta && meta.account ? { account: meta.account } : {}),
    workspace_path: doc.relPath,
  }
  const prompt = buildUploadPrompt(doc, meta)

  try {
    if (props && isPlainObject(props.actions)) {
      if (typeof props.actions.runTool === 'function') {
        props.actions.runTool('workit_artifact_upload', toolArgs)
        return true
      }
      if (typeof props.actions.invokeTool === 'function') {
        props.actions.invokeTool('workit_artifact_upload', toolArgs)
        return true
      }
      if (typeof props.actions.sendMessage === 'function') {
        props.actions.sendMessage(prompt)
        return true
      }
    }
    if (props && typeof props.onUpload === 'function') {
      props.onUpload(toolArgs)
      return true
    }
    if (props && typeof props.onAction === 'function') {
      props.onAction({ type: 'workit_artifact_upload', ...toolArgs, prompt })
      return true
    }
    if (omni && typeof omni.sendPrompt === 'function') {
      omni.sendPrompt(prompt, props && props.sessionId ? { sessionId: props.sessionId } : undefined)
      return true
    }
  } catch {
    return false
  }
  return false
}

export function createDocumentActionsComponent(omni) {
  return function WorkitDocumentActions(props) {
    try {
      const safeProps = isPlainObject(props) ? props : {}
      const doc = extractWorkitDocFromAbsolutePath(safeProps.absolutePath)
      if (!doc) {
        return null
      }

      const storedMeta = getDocMeta(doc.relPath)
      const explicitMeta = isPlainObject(safeProps.metadata)
        ? safeProps.metadata
        : isPlainObject(safeProps.docMeta)
          ? safeProps.docMeta
          : null

      const mergedMeta = {
        ...(storedMeta || {}),
        ...(explicitMeta || {}),
      }

      const rawGoogleUrl = firstString(
        explicitMeta && explicitMeta.googleUrl,
        explicitMeta && explicitMeta.google_docs_url,
        explicitMeta && explicitMeta.web_view_link,
        explicitMeta && explicitMeta.webViewLink,
        explicitMeta && explicitMeta.url,
        storedMeta && storedMeta.googleUrl,
      )
      const googleUrl = validateGoogleDocsUrl(rawGoogleUrl)

      return h(
        'div',
        {
          style: styles.actionsRow,
          'data-workit-doc-actions': doc.relPath,
        },
        h(ActionButton, {
          label: 'Upload back to Drive',
          primary: true,
          testId: 'upload-back-to-drive',
          onClick: () => triggerDriveUpload(omni, doc, mergedMeta, safeProps),
        }),
        googleUrl
          ? h(SafeExternalLink, {
              href: googleUrl,
              allowedHosts: GOOGLE_DOCS_HOSTS,
              label: 'Open in Google Docs',
              testId: 'open-in-google-docs',
            })
          : null,
      )
    } catch {
      return null
    }
  }
}
