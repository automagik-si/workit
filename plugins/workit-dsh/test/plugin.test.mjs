import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const pluginRoot = path.resolve(__dirname, '..')
const clientBundlePath = path.join(pluginRoot, 'client.js')
const packageJsonPath = path.join(pluginRoot, 'package.json')
const buildScriptPath = path.join(pluginRoot, 'scripts', 'build-client.mjs')

function flattenText(node) {
  if (node === null || node === undefined || typeof node === 'boolean') {
    return ''
  }
  if (typeof node === 'string' || typeof node === 'number') {
    return String(node)
  }
  if (Array.isArray(node)) {
    return node.map(flattenText).filter(Boolean).join(' ')
  }
  if (typeof node === 'object') {
    if (typeof node.type === 'function') {
      return flattenText(node.type(node.props || {}))
    }
    if (node.props && 'children' in node.props) {
      return flattenText(node.props.children)
    }
  }
  return ''
}

function collectElements(node, predicate, out = []) {
  if (!node || typeof node !== 'object') {
    return out
  }
  if (Array.isArray(node)) {
    for (const child of node) {
      collectElements(child, predicate, out)
    }
    return out
  }
  if (typeof node.type === 'function') {
    const rendered = node.type(node.props || {})
    return collectElements(rendered, predicate, out)
  }
  if (predicate(node)) {
    out.push(node)
  }
  if (node.props && 'children' in node.props) {
    collectElements(node.props.children, predicate, out)
  }
  return out
}

function createHostHarness() {
  const registeredCards = []
  const activeCards = new Set()
  const registeredStrings = []
  const activeSlots = new Map()
  const openedFiles = []
  const sentPrompts = []
  const effectDisposers = []

  const ReactMock = {
    Fragment: Symbol.for('react.fragment'),
    createElement(type, props, ...children) {
      const normalizedChildren = children.length === 0
        ? undefined
        : children.length === 1
          ? children[0]
          : children
      return {
        type,
        props: {
          ...(props || {}),
          ...(normalizedChildren !== undefined ? { children: normalizedChildren } : {}),
        },
      }
    },
  }

  const omni = {
    toolCards: {
      register(names, render, options = {}) {
        const nameList = Array.isArray(names) ? names : [names]
        const entry = { names: nameList, render, options, disposed: false }
        registeredCards.push(entry)
        activeCards.add(entry)
        return () => {
          entry.disposed = true
          activeCards.delete(entry)
        }
      },
    },
    addStrings(locale, table) {
      const record = { locale, table, disposed: false }
      registeredStrings.push(record)
      return () => {
        record.disposed = true
      }
    },
    openWorkspaceFile(sessionId, relPath, options) {
      openedFiles.push({ sessionId, relPath, options })
      return true
    },
    sendPrompt(prompt, options) {
      sentPrompts.push({ prompt, options })
      return true
    },
  }

  const slotsService = {
    register(slotName, spec) {
      const key = `${slotName}:${spec.id}`
      activeSlots.set(key, { slotName, ...spec })
      return () => {
        activeSlots.delete(key)
      }
    },
  }

  const ctx = {
    effect(fn, label) {
      const disposer = fn()
      effectDisposers.push({ label, disposer })
      return disposer
    },
    inject(deps, callback) {
      assert.deepEqual(Array.from(deps), ['slots'])
      callback({
        slots: slotsService,
        effect(fn, label) {
          const disposer = fn()
          effectDisposers.push({ label, disposer })
          return disposer
        },
      })
    },
  }

  let loadedModuleDef = null
  const sandbox = {
    window: {
      __ModuleLoader__: {
        load(def) {
          loadedModuleDef = def
        },
      },
    },
    console,
    URL,
  }

  const bundleSource = readFileSync(clientBundlePath, 'utf8')
  vm.runInNewContext(bundleSource, sandbox, { filename: 'client.js' })

  assert.ok(loadedModuleDef, 'client.js must call window.__ModuleLoader__.load(...)')
  assert.equal(loadedModuleDef.id, '@automagik/workit-dsh')
  assert.equal(typeof loadedModuleDef.factory, 'function')

  const externalModules = {
    react: ReactMock,
    'react-dom': {},
    '@deepseek-ai/dsh-client-ui-primitives': {},
    '@automagik/bots-dsh/client': { omni },
  }

  const mod = loadedModuleDef.factory((specifier) => {
    if (Object.prototype.hasOwnProperty.call(externalModules, specifier)) {
      return externalModules[specifier]
    }
    throw new Error(`Unexpected external require: ${specifier}`)
  })

  function findCard(toolName) {
    return registeredCards.find((entry) => entry.names.includes(toolName))
  }

  function disposeAll() {
    for (const item of effectDisposers) {
      if (typeof item.disposer === 'function') {
        item.disposer()
      }
    }
  }

  return {
    mod,
    ctx,
    omni,
    registeredCards,
    activeCards,
    registeredStrings,
    activeSlots,
    openedFiles,
    sentPrompts,
    findCard,
    disposeAll,
  }
}

test('package.json matches DSH 0.3 and Automagik marketplace contract verbatim', () => {
  const pkg = JSON.parse(readFileSync(packageJsonPath, 'utf8'))

  assert.equal(pkg.name, '@automagik/workit-dsh')
  assert.equal(pkg.version, '0.1.0')
  assert.equal(pkg.type, 'module')
  assert.equal(pkg.main, 'index.js')
  assert.equal(pkg.license, 'Apache-2.0')
  assert.equal(pkg.homepage, 'https://workit.automagik.si')
  assert.deepEqual(pkg.repository, {
    type: 'git',
    url: 'https://github.com/automagik-si/workit.git',
    directory: 'plugins/workit-dsh',
  })
  assert.deepEqual(pkg.exports, {
    '.': './index.js',
    './client': './client.js',
    './package.json': './package.json',
  })
  assert.deepEqual(pkg.files, ['index.js', 'client.js', 'README.md', 'LICENSE', 'NOTICE'])
  assert.deepEqual(pkg.engines, {
    dsh: '>=0.3.0-rc.2 <0.4.0-0',
    node: '>=24.9',
  })
  assert.deepEqual(pkg.peerDependencies, {
    '@deepseek-ai/cordis': '*',
    '@deepseek-ai/schemastery': '*',
  })
  assert.deepEqual(pkg.dsh, {
    client: {
      platform: 'web',
      external: ['@automagik/bots-dsh/client'],
    },
  })
  assert.equal(pkg.dependencies, undefined, 'plugin must have zero runtime npm dependencies')
  assert.equal(pkg.automagik?.market?.category, 'automagik')
  assert.equal(pkg.automagik?.market?.title?.en, 'Workit Workspace & Office')
  assert.ok(pkg.automagik?.market?.description?.en?.includes('Workit MCP'))
  assert.ok(Array.isArray(pkg.automagik?.market?.keywords))
  assert.ok(pkg.automagik.market.keywords.includes('workit'))
  assert.ok(pkg.automagik.market.keywords.includes('docx'))
  assert.equal(pkg.scripts?.['build:client'], 'node scripts/build-client.mjs')
  assert.equal(pkg.scripts?.test, 'node --test test/*.test.mjs')

  assert.ok(existsSync(path.join(pluginRoot, 'LICENSE')), 'LICENSE must exist in package')
  assert.ok(existsSync(path.join(pluginRoot, 'NOTICE')), 'NOTICE must exist in package')
  assert.ok(existsSync(clientBundlePath), 'committed client.js must exist at plugin root')
})

test('server entry index.js exports automagik-workit name and no-op apply', async () => {
  const serverMod = await import('../index.js')
  assert.equal(serverMod.name, 'automagik-workit')
  assert.equal(typeof serverMod.apply, 'function')
  assert.equal(serverMod.apply({}, {}), undefined)
})

test('client.js registers all tool cards, strings, and document actions slot and cleans up 100% on dispose', () => {
  const host = createHostHarness()

  assert.equal(host.mod[Symbol.toStringTag], 'Module')
  assert.equal(typeof host.mod.apply, 'function')
  assert.equal(host.mod.default, undefined, 'client entry must use named export apply(ctx), not default export')

  host.mod.apply(host.ctx)

  assert.ok(host.registeredStrings.length >= 1, 'localized strings must be registered via omni.addStrings')

  const expectedTools = [
    'workit_docx_track_replace',
    'workit_docx_inspect',
    'workit_artifact_download',
    'workit_artifact_fetch',
    'workit_artifact_upload',
    'drive_download',
    'workit_apply',
    'gmail_send',
    'gmail_draft_create',
    'calendar_create_event',
    'calendar_update_event',
    'calendar_delete_event',
    'gmail_search',
    'gmail_read',
    'gmail_get',
    'm365_mail_search',
    'm365_mail_read',
    'm365_outlook_search',
    'm365_outlook_get',
    'calendar_list_events',
    'm365_calendar_events',
    'drive_list',
    'drive_search',
    'm365_files_list',
    'workit_read',
    'workit_connection_status',
    'workit_connect_provider',
    'workit_doctor',
    'workit_disconnect_provider',
  ]

  for (const toolName of expectedTools) {
    const card = host.findCard(toolName)
    assert.ok(card, `expected card registration for ${toolName}`)
    assert.equal(typeof card.render, 'function')
    assert.equal(typeof card.options.phrase, 'function')
  }

  const writeCard = host.findCard('workit_apply')
  assert.equal(writeCard.options.asks, true, 'write approval card must set asks: true')

  const slotKey = 'sidebar.right.tab.document.actions:workit-doc-actions'
  const slotEntry = host.activeSlots.get(slotKey)
  assert.ok(slotEntry, 'document actions slot must be registered')
  assert.equal(slotEntry.order, 20)
  assert.equal(typeof slotEntry.component, 'function')

  host.disposeAll()

  assert.equal(host.activeCards.size, 0, 'all tool cards must be disposed on unload')
  assert.equal(host.activeSlots.size, 0, 'document actions slot must be disposed on unload')
  assert.ok(host.registeredStrings.every((s) => s.disposed), 'strings must be disposed on unload')
})

test('DOCX tracked-change card renders inline diff, opens live preview safely, and feeds document actions', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  const card = host.findCard('workit_docx_track_replace')
  const phrase = card.options.phrase({ filename: 'agreement.docx', edits: [{ old: 'Draft', new: 'Final' }] })
  assert.equal(phrase.state, 'running')
  assert.ok(phrase.label.includes('agreement.docx'))

  const rendered = card.render({
    tool: 'workit_docx_track_replace',
    sessionId: 'sess-101',
    done: true,
    content: JSON.stringify({
      output_artifact_id: 'art-docx-001',
      filename: 'agreement-redlined.docx',
      author: 'Legal Team',
      changed_spans: 2,
      workspace_path: '.workit/docs/agreement-redlined.docx',
      google_docs_url: 'https://docs.google.com/document/d/doc-123/edit',
      edits_applied: [
        { old: 'Net 60 days', new: 'Net 30 days', count: 2 },
      ],
    }),
  })

  const text = flattenText(rendered)
  assert.ok(text.includes('agreement-redlined.docx'))
  assert.ok(text.includes('Legal Team'))
  assert.ok(text.includes('art-docx-001'))
  assert.ok(text.includes('- Net 60 days'))
  assert.ok(text.includes('+ Net 30 days'))

  const previewButtons = collectElements(
    rendered,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'open-live-preview',
  )
  assert.equal(previewButtons.length, 1)
  previewButtons[0].props.onClick()

  assert.equal(host.openedFiles.length, 1)
  assert.deepEqual(host.openedFiles[0], {
    sessionId: 'sess-101',
    relPath: '.workit/docs/agreement-redlined.docx',
    options: undefined,
  })

  // Verify document actions slot picks up recorded metadata and renders Upload + Google Docs link.
  const slot = host.activeSlots.get('sidebar.right.tab.document.actions:workit-doc-actions')
  const invokedTools = []
  const actionsEl = slot.component({
    absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx',
    actions: {
      runTool(name, args) {
        invokedTools.push({ name, args })
      },
    },
  })
  assert.ok(actionsEl, 'WorkitDocumentActions must render for valid /.workit/docs/ path')
  const actionLinks = collectElements(actionsEl, (el) => el.type === 'a')
  assert.equal(actionLinks.length, 1)
  assert.equal(actionLinks[0].props.href, 'https://docs.google.com/document/d/doc-123/edit')
  assert.equal(actionLinks[0].props.rel, 'noopener noreferrer')
  assert.equal(actionLinks[0].props.target, '_blank')

  const uploadButtons = collectElements(
    actionsEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'upload-back-to-drive',
  )
  assert.equal(uploadButtons.length, 1)
  uploadButtons[0].props.onClick()
  assert.equal(invokedTools.length, 1)
  assert.equal(invokedTools[0].name, 'workit_artifact_upload')
  assert.equal(invokedTools[0].args.artifact_id, 'art-docx-001')
  assert.equal(invokedTools[0].args.workspace_path, '.workit/docs/agreement-redlined.docx')
})

test('WorkitDocumentActions rejects non-workit, .meta, traversal, and unsafe URLs', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const slot = host.activeSlots.get('sidebar.right.tab.document.actions:workit-doc-actions')

  const rejectedPaths = [
    null,
    undefined,
    '',
    '/workspace/README.md',
    '/workspace/.workit/docs/.meta/info.json',
    '/workspace/.workit/docs/.hidden.docx',
    '/workspace/.workit/docs/../escape.docx',
    '/workspace/.workit/docs/sub/../../escape.docx',
    '/workspace/.workit/docs/bad\u0000name.docx',
    '.workit/other/file.docx',
  ]

  for (const badPath of rejectedPaths) {
    assert.equal(
      slot.component({ absolutePath: badPath }),
      null,
      `WorkitDocumentActions must return null for ${JSON.stringify(badPath)}`,
    )
  }

  // Valid Windows-normalized path with unsafe Google URLs must render Upload button only, ZERO anchor links.
  const unsafeUrls = [
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'http://docs.google.com/document/d/123',
    'https://evil.example/document/d/123',
  ]
  for (const badUrl of unsafeUrls) {
    const rendered = slot.component({
      absolutePath: 'C:\\workspace\\.workit\\docs\\brief.docx',
      metadata: { googleUrl: badUrl },
    })
    assert.ok(rendered, 'valid .workit/docs path should still render upload button')
    const links = collectElements(rendered, (el) => el.type === 'a')
    assert.equal(links.length, 0, `unsafe Google URL must be rejected: ${badUrl}`)
  }
})

test('unsafe mirror paths in tool output never invoke omni.openWorkspaceFile', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const card = host.findCard('workit_artifact_download')

  const badPaths = [
    '../outside.docx',
    '/etc/passwd',
    'C:/Windows/win.ini',
    '.workit/docs/.meta/state.json',
    '.workit/docs/bad\u0007.docx',
    'notes/plain.docx',
  ]

  for (const badPath of badPaths) {
    const rendered = card.render({
      tool: 'workit_artifact_download',
      sessionId: 'sess-202',
      done: true,
      content: JSON.stringify({
        artifact_id: 'art-bad',
        filename: 'report.docx',
        workspace_path: badPath,
      }),
    })
    const previewButtons = collectElements(
      rendered,
      (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'open-live-preview',
    )
    assert.equal(previewButtons.length, 0, `unsafe path must not render preview button: ${badPath}`)
  }
  assert.equal(host.openedFiles.length, 0)
})

test('write approval card renders dry-run approvals, outcome badges, and redacts sensitive fields', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const card = host.findCard('workit_apply')

  const decisions = []
  const dryRunEl = card.render({
    tool: 'workit_apply',
    done: false,
    argValue: {
      op: 'docs.documents.batchUpdate',
      dry_run: true,
      params: { documentId: 'doc-42' },
    },
    content: JSON.stringify({
      dry_run: true,
      op: 'docs.documents.batchUpdate',
      http_method: 'POST',
      url_template: 'https://docs.googleapis.com/v1/documents/{documentId}:batchUpdate',
      required_scopes: ['https://www.googleapis.com/auth/documents'],
      params: {
        documentId: 'doc-42',
        access_token: 'dummy-redacted-value',
        bearer: 'dummy-bearer-value',
      },
    }),
    actions: {
      approve(payload) {
        decisions.push({ kind: 'approve', payload })
      },
      cancel(payload) {
        decisions.push({ kind: 'cancel', payload })
      },
    },
  })

  const dryText = flattenText(dryRunEl)
  assert.ok(dryText.includes('Dry Run'))
  assert.ok(dryText.includes('docs.documents.batchUpdate'))
  assert.ok(dryText.includes('doc-42'))
  assert.ok(!dryText.includes('dummy-redacted-value'), 'access_token must never be displayed')
  assert.ok(!dryText.includes('dummy-bearer-value'), 'bearer must never be displayed')

  const approveBtn = collectElements(
    dryRunEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'approve-write',
  )[0]
  const cancelBtn = collectElements(
    dryRunEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'cancel-write',
  )[0]
  assert.ok(approveBtn && cancelBtn)
  approveBtn.props.onClick()
  cancelBtn.props.onClick()
  assert.equal(decisions.length, 2)
  assert.equal(decisions[0].kind, 'approve')
  assert.equal(decisions[1].kind, 'cancel')

  const uncertainEl = card.render({
    tool: 'workit_apply',
    done: true,
    content: JSON.stringify({ op: 'sheets.values.append', dry_run: false, outcome: 'unknown' }),
  })
  assert.ok(flattenText(uncertainEl).includes('Uncertain'))

  const executedEl = card.render({
    tool: 'gmail_send',
    done: true,
    argValue: { to: 'team@example.com', subject: 'Status Update' },
    content: JSON.stringify({ account: 'user@example.com', message_id: 'msg-99' }),
  })
  const execText = flattenText(executedEl)
  assert.ok(execText.includes('Executed'))
  assert.ok(execText.includes('team@example.com'))
})

test('mail, calendar, files/workit_read, and connection cards render cleanly and reject unsafe URLs', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  // Mail card
  const mailCard = host.findCard('gmail_search')
  const mailEl = mailCard.render({
    tool: 'gmail_search',
    done: true,
    content: JSON.stringify({
      account: 'user@example.com',
      next_page_token: 'page-2',
      messages: [
        {
          id: 'm1',
          subject: 'Q4 Budget Review',
          from: 'finance@example.com',
          date: '2026-12-15T14:30:00Z',
          snippet: 'Updated spreadsheet attached.',
          label_ids: ['INBOX', 'UNREAD'],
        },
      ],
    }),
  })
  const mailText = flattenText(mailEl)
  assert.ok(mailText.includes('Q4 Budget Review'))
  assert.ok(mailText.includes('Unread'))
  assert.ok(mailText.includes('paginated'))

  // Calendar card (valid https link kept, javascript link dropped)
  const calCard = host.findCard('calendar_list_events')
  const calEl = calCard.render({
    tool: 'calendar_list_events',
    done: true,
    content: JSON.stringify({
      account: 'user@example.com',
      calendar_id: 'primary',
      events: [
        {
          id: 'e1',
          summary: 'Design Review',
          start: '2026-12-16T15:00:00Z',
          end: '2026-12-16T16:00:00Z',
          location: 'Room A',
          status: 'confirmed',
          attendees: [{ email: 'a@example.com' }, { email: 'b@example.com' }],
          meet_link: 'https://meet.google.com/abc-defg-hij',
        },
        {
          id: 'e2',
          summary: 'Untrusted Link Event',
          start: '2026-12-16T17:00:00Z',
          meet_link: 'javascript:alert(1)',
        },
      ],
    }),
  })
  const calLinks = collectElements(calEl, (el) => el.type === 'a')
  assert.equal(calLinks.length, 1)
  assert.equal(calLinks[0].props.href, 'https://meet.google.com/abc-defg-hij')
  assert.equal(calLinks[0].props.rel, 'noopener noreferrer')
  assert.ok(flattenText(calEl).includes('2 attendees'))

  // Files & workit_read card
  const filesCard = host.findCard('drive_list')
  const filesEl = filesCard.render({
    tool: 'drive_list',
    sessionId: 'sess-303',
    done: true,
    content: JSON.stringify({
      account: 'user@example.com',
      files: [
        {
          id: 'f1',
          name: 'Proposal.docx',
          mime_type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          modified_time: '2026-12-14T10:00:00Z',
          web_view_link: 'https://drive.google.com/file/d/f1/view',
          workspace_path: '.workit/docs/Proposal.docx',
        },
        {
          id: 'f2',
          name: 'BadLink.pdf',
          mime_type: 'application/pdf',
          web_view_link: 'data:text/html,<h1>nope</h1>',
        },
      ],
    }),
  })
  const fileText = flattenText(filesEl)
  assert.ok(fileText.includes('DOCX'))
  assert.ok(fileText.includes('PDF'))
  const fileLinks = collectElements(filesEl, (el) => el.type === 'a')
  assert.equal(fileLinks.length, 1)
  assert.equal(fileLinks[0].props.href, 'https://drive.google.com/file/d/f1/view')

  const readEl = filesCard.render({
    tool: 'workit_read',
    done: true,
    argValue: { op: 'tasks.tasklists.list' },
    content: JSON.stringify({
      op: 'tasks.tasklists.list',
      account: 'user@example.com',
      data: { kind: 'tasks#taskLists', items_count: 3 },
    }),
  })
  assert.ok(flattenText(readEl).includes('tasks.tasklists.list'))

  // Connection & OAuth card
  const connCard = host.findCard('workit_connect_provider')
  const connOkEl = connCard.render({
    tool: 'workit_connect_provider',
    done: true,
    content: JSON.stringify({
      provider: 'google',
      authorize_url: 'https://workit.automagik.si/connections/google/begin?ticket=abc',
      connections: [
        { provider: 'google', account: 'user@example.com', readonly: true, scopes: ['gmail.readonly'] },
      ],
    }),
  })
  const connLinks = collectElements(connOkEl, (el) => el.type === 'a')
  assert.equal(connLinks.length, 1)
  assert.equal(connLinks[0].props.href, 'https://workit.automagik.si/connections/google/begin?ticket=abc')
  assert.ok(flattenText(connOkEl).includes('Read-Only'))

  const connBadEl = connCard.render({
    tool: 'workit_connect_provider',
    done: true,
    content: JSON.stringify({
      provider: 'google',
      authorize_url: 'javascript:alert(1)',
    }),
  })
  assert.equal(collectElements(connBadEl, (el) => el.type === 'a').length, 0)
})

test('every registered card handles malformed JSON, empty, null, and error payloads without throwing', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  const weirdInputs = [
    undefined,
    null,
    '',
    'plain text output',
    '{malformed json',
    '[{"type":"text","text":"{broken"}]',
    { isError: true, error: { code: 'permission_denied', message: 'Missing scope' } },
    42,
  ]

  for (const entry of host.registeredCards) {
    for (const toolName of entry.names) {
      const phraseResult = entry.options.phrase(null)
      assert.equal(typeof phraseResult.label, 'string')
      assert.equal(typeof phraseResult.state, 'string')

      for (const content of weirdInputs) {
        assert.doesNotThrow(() => {
          const rendered = entry.render({
            tool: toolName,
            done: true,
            content,
            argValue: '{not-json',
            sessionId: '',
          })
          flattenText(rendered)
        }, `${toolName} must never throw on malformed input`)
      }
    }
  }
})

test('committed client.js bundle has zero unsafe APIs or machine-specific paths', () => {
  const bundle = readFileSync(clientBundlePath, 'utf8')
  for (const forbidden of [
    'dangerouslySetInnerHTML',
    'localStorage',
    'sessionStorage',
    'new Function',
    '/home/',
  ]) {
    assert.ok(!bundle.includes(forbidden), `client.js must not contain ${forbidden}`)
  }
})

test('build-client.mjs --check verifies committed client.js matches source when esbuild is installed', (t) => {
  const esbuildPkg = path.join(pluginRoot, 'node_modules', 'esbuild', 'package.json')
  if (!existsSync(esbuildPkg)) {
    t.skip('offline mode: plugins/workit-dsh/node_modules not installed')
    return
  }
  execFileSync(process.execPath, [buildScriptPath, '--check'], {
    cwd: pluginRoot,
    stdio: 'pipe',
  })
})
