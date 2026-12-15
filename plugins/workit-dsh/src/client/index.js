import { omni } from '@automagik/bots-dsh/client'
import { createCalendarCard } from './cards/calendar.js'
import { createConnectionCard } from './cards/connection.js'
import { createDocxDiffCard, resetAutoOpenHistory } from './cards/docx-diff.js'
import { createFilesCard } from './cards/files.js'
import { createMailCard } from './cards/mail.js'
import { createWriteApprovalCard } from './cards/write-approval.js'
import { clearDocMeta } from './doc-meta-store.js'
import { createDocumentActionsComponent } from './document-actions.js'
import { registerWorkitStrings } from './strings.js'

function registerCard(card) {
  if (!omni || !omni.toolCards || typeof omni.toolCards.register !== 'function') {
    return () => {}
  }
  const options = { phrase: card.phrase }
  if (card.asks === true) {
    options.asks = true
  }
  const disposer = omni.toolCards.register(card.names, card.render, options)
  return typeof disposer === 'function' ? disposer : () => {}
}

export function apply(ctx) {
  const cards = [
    createDocxDiffCard(omni),
    createWriteApprovalCard(),
    createMailCard(),
    createCalendarCard(),
    createFilesCard(omni),
    createConnectionCard(),
  ]

  if (ctx && typeof ctx.effect === 'function') {
    ctx.effect(() => {
      const disposeStrings = registerWorkitStrings(omni)
      const disposers = cards.map(registerCard)
      return () => {
        for (const dispose of disposers) {
          try {
            dispose()
          } catch {
            // Best-effort cleanup on plugin unload.
          }
        }
        disposeStrings()
        clearDocMeta()
        resetAutoOpenHistory()
      }
    }, 'workit-dsh-cards')
  }

  const WorkitDocumentActions = createDocumentActionsComponent(omni)

  if (ctx && typeof ctx.inject === 'function') {
    ctx.inject(['slots'], (scope) => {
      if (!scope || typeof scope.effect !== 'function' || !scope.slots || typeof scope.slots.register !== 'function') {
        return
      }
      scope.effect(
        () =>
          scope.slots.register('sidebar.right.tab.document.actions', {
            id: 'workit-doc-actions',
            order: 20,
            component: WorkitDocumentActions,
          }),
        'workit-doc-actions',
      )
    })
  }
}
