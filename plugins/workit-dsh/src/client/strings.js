export const WORKIT_STRINGS = {
  en: {
    'workit.plugin.title': 'Workit Workspace & Office',
    'workit.action.openPreview': 'Open Live Preview',
    'workit.action.uploadToDrive': 'Upload back to Drive',
    'workit.action.uploadingToDrive': 'Upload requested',
    'workit.action.openInGoogleDocs': 'Open in Google Docs',
    'workit.action.approve': 'Approve & Execute',
    'workit.action.cancel': 'Cancel',
    'workit.action.authorize': 'Authorize Connection',
    'workit.action.openExternal': 'Open',
    'workit.badge.dryRun': 'Dry Run',
    'workit.badge.executed': 'Executed',
    'workit.badge.uncertain': 'Uncertain',
    'workit.badge.failed': 'Failed',
    'workit.badge.readOnly': 'Read-Only',
    'workit.badge.readWrite': 'Read-Write',
    'workit.badge.unread': 'Unread',
    'workit.empty.noItems': 'No items returned.',
    'workit.empty.parseFallback': 'Raw tool output',
  },
  'pt-BR': {
    'workit.plugin.title': 'Workit Workspace & Office',
    'workit.action.openPreview': 'Abrir Prévia ao Vivo',
    'workit.action.uploadToDrive': 'Enviar de volta ao Drive',
    'workit.action.uploadingToDrive': 'Envio solicitado',
    'workit.action.openInGoogleDocs': 'Abrir no Google Docs',
    'workit.action.approve': 'Aprovar e Executar',
    'workit.action.cancel': 'Cancelar',
    'workit.action.authorize': 'Autorizar Conexão',
    'workit.action.openExternal': 'Abrir',
    'workit.badge.dryRun': 'Simulação',
    'workit.badge.executed': 'Executado',
    'workit.badge.uncertain': 'Incerto',
    'workit.badge.failed': 'Falhou',
    'workit.badge.readOnly': 'Somente leitura',
    'workit.badge.readWrite': 'Leitura e escrita',
    'workit.badge.unread': 'Não lida',
    'workit.empty.noItems': 'Nenhum item retornado.',
    'workit.empty.parseFallback': 'Saída bruta da ferramenta',
  },
}

export function registerWorkitStrings(omni) {
  if (!omni || typeof omni.addStrings !== 'function') {
    return () => {}
  }
  const disposers = []
  for (const [locale, table] of Object.entries(WORKIT_STRINGS)) {
    try {
      const maybeDisposer = omni.addStrings(locale, table)
      if (typeof maybeDisposer === 'function') {
        disposers.push(maybeDisposer)
      }
    } catch {
      // Ignore host localization hooks that only accept single-object form.
    }
  }
  return () => {
    for (const dispose of disposers) {
      try {
        dispose()
      } catch {
        // Best-effort cleanup.
      }
    }
  }
}
