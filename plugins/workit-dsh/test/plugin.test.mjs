import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const pluginRoot = path.resolve(__dirname, '..')
const repoRoot = path.resolve(pluginRoot, '..', '..')
const clientBundlePath = path.join(pluginRoot, 'client.js')
const packageJsonPath = path.join(pluginRoot, 'package.json')
const buildScriptPath = path.join(pluginRoot, 'scripts', 'build-client.mjs')

const WORKIT_MCP_PREFIX = 'mcp__workit__'

function extractRealGoMcpTools() {
  const toolsGo = readFileSync(path.join(repoRoot, 'internal', 'mcp', 'tools.go'), 'utf8')
  const docxGo = readFileSync(path.join(repoRoot, 'internal', 'mcp', 'docx_tools.go'), 'utf8')
  const names = new Set()

  const mapMatch = toolsGo.match(/reg\.handlers\s*=\s*map\[string\][^{]+\{([\s\S]*?)\n\t\}/)
  assert.ok(mapMatch, 'must locate reg.handlers map in internal/mcp/tools.go')
  for (const m of mapMatch[1].matchAll(/"([a-z0-9_]+)"\s*:/g)) {
    names.add(m[1])
  }
  for (const m of docxGo.matchAll(/r\.handlers\["([a-z0-9_]+)"\]\s*=/g)) {
    names.add(m[1])
  }
  return names
}

function makeGetter(map) {
  return (key) => (Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined)
}

function createHostHarness() {
  const registeredCards = []
  const activeCards = new Set()
  const addStringsCalls = []
  const activeSlots = new Map()
  const openedFiles = []
  const effectDisposers = []

  // Hook-tracking React renderer that enforces Rules of Hooks:
  // - Throws if useEffect is called outside an active mounted component render.
  // - Verifies identical hook count across mount and rerenders for each instance.
  // - Runs effect callbacks when dependencies change and cleanups on unmount.
  let activeInstance = null

  function depsChanged(prev, next) {
    if (!prev || !next || prev.length !== next.length) {
      return true
    }
    for (let i = 0; i < prev.length; i += 1) {
      if (!Object.is(prev[i], next[i])) {
        return true
      }
    }
    return false
  }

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
    useEffect(fn, deps) {
      if (!activeInstance) {
        throw new Error('Invalid hook call: React.useEffect called outside a React component render')
      }
      const idx = activeInstance.hookIndex
      activeInstance.hookIndex += 1
      activeInstance.pendingEffects.push({ idx, fn, deps })
    },
  }

  function createComponentHost() {
    const instance = {
      mounted: false,
      hookCount: 0,
      hookIndex: 0,
      effects: [],
      pendingEffects: [],
    }

    function renderNode(node) {
      if (!node || typeof node !== 'object' || Array.isArray(node)) {
        return node
      }
      if (typeof node.type === 'function') {
        instance.hookIndex = 0
        instance.pendingEffects = []
        const prevActive = activeInstance
        activeInstance = instance
        let output
        try {
          output = node.type(node.props || {})
        } finally {
          activeInstance = prevActive
        }
        if (instance.mounted) {
          assert.equal(
            instance.hookIndex,
            instance.hookCount,
            `React Rules of Hooks violation: expected ${instance.hookCount} hooks, got ${instance.hookIndex}`,
          )
        } else {
          instance.mounted = true
          instance.hookCount = instance.hookIndex
        }
        for (const pending of instance.pendingEffects) {
          const prev = instance.effects[pending.idx]
          if (!prev || depsChanged(prev.deps, pending.deps)) {
            if (prev && typeof prev.cleanup === 'function') {
              prev.cleanup()
            }
            const cleanup = pending.fn()
            instance.effects[pending.idx] = {
              deps: pending.deps,
              cleanup: typeof cleanup === 'function' ? cleanup : null,
            }
          }
        }
        return output
      }
      return node
    }

    function unmount() {
      for (const eff of instance.effects) {
        if (eff && typeof eff.cleanup === 'function') {
          eff.cleanup()
        }
      }
      instance.effects = []
      instance.mounted = false
      instance.hookCount = 0
    }

    return { renderNode, unmount, instance }
  }

  function renderTree(node) {
    if (node === null || node === undefined || typeof node !== 'object') {
      return node
    }
    if (Array.isArray(node)) {
      return node.map(renderTree)
    }
    if (typeof node.type === 'function') {
      const host = createComponentHost()
      const rendered = host.renderNode(node)
      return renderTree(rendered)
    }
    if (node.props && 'children' in node.props) {
      return {
        ...node,
        props: {
          ...node.props,
          children: renderTree(node.props.children),
        },
      }
    }
    return node
  }

  function flattenText(node) {
    const resolved = renderTree(node)
    return flattenResolvedText(resolved)
  }

  function flattenResolvedText(node) {
    if (node === null || node === undefined || typeof node === 'boolean') {
      return ''
    }
    if (typeof node === 'string' || typeof node === 'number') {
      return String(node)
    }
    if (Array.isArray(node)) {
      return node.map(flattenResolvedText).filter(Boolean).join(' ')
    }
    if (typeof node === 'object' && node.props && 'children' in node.props) {
      return flattenResolvedText(node.props.children)
    }
    return ''
  }

  function collectElements(node, predicate, out = []) {
    const resolved = renderTree(node)
    return collectResolvedElements(resolved, predicate, out)
  }

  function collectResolvedElements(node, predicate, out = []) {
    if (!node || typeof node !== 'object') {
      return out
    }
    if (Array.isArray(node)) {
      for (const child of node) {
        collectResolvedElements(child, predicate, out)
      }
      return out
    }
    if (predicate(node)) {
      out.push(node)
    }
    if (node.props && 'children' in node.props) {
      collectResolvedElements(node.props.children, predicate, out)
    }
    return out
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
    addStrings(...args) {
      addStringsCalls.push(args)
      return () => {}
    },
    openWorkspaceFile(sessionId, relPath, options) {
      openedFiles.push({ sessionId, relPath, options })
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
    addStringsCalls,
    activeSlots,
    openedFiles,
    findCard,
    disposeAll,
    createComponentHost,
    renderTree,
    flattenText,
    collectElements,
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

test('client.js registers mounted mcp__workit__* + bare aliases ONLY for Workit 21 real Go MCP tools and cleans up cleanly', () => {
  const realGoTools = extractRealGoMcpTools()
  const host = createHostHarness()

  assert.equal(host.mod[Symbol.toStringTag], 'Module')
  assert.equal(typeof host.mod.apply, 'function')
  assert.equal(host.mod.default, undefined, 'client entry must use named export apply(ctx), not default export')

  host.mod.apply(host.ctx)

  // Finding 12: omni.addStrings must NOT be invoked with broken 2-arg signature.
  assert.equal(host.addStringsCalls.length, 0, 'omni.addStrings must not be called with 2-arg locale table')

  const expectedRealBareTools = [
    'workit_docx_track_replace',
    'workit_docx_inspect',
    'workit_artifact_fetch',
    'workit_artifact_upload',
    'workit_apply',
    'gmail_send',
    'calendar_create_event',
    'gmail_search',
    'gmail_get',
    'm365_outlook_search',
    'm365_outlook_get',
    'calendar_list_events',
    'm365_calendar_events',
    'm365_calendar_freebusy',
    'drive_list',
    'drive_search',
    'drive_get',
    'drive_read',
    'workit_read',
    'workit_connection_status',
    'workit_connect_provider',
  ]
  assert.equal(expectedRealBareTools.length, 21)

  // Every expected bare tool must exist in Workit's actual Go handler registry.
  for (const bare of expectedRealBareTools) {
    assert.ok(realGoTools.has(bare), `expected tool ${bare} must exist in Go registry`)
  }

  // Every registered tool must have BOTH mcp__workit__<name> AND bare <name>,
  // and ZERO nonexistent tools may be registered.
  const allRegisteredNames = new Set()
  for (const entry of host.registeredCards) {
    for (const name of entry.names) {
      allRegisteredNames.add(name)
      const bare = name.startsWith(WORKIT_MCP_PREFIX) ? name.slice(WORKIT_MCP_PREFIX.length) : name
      assert.ok(realGoTools.has(bare), `registered tool ${name} does not exist in Workit Go registry`)
    }
  }

  assert.equal(allRegisteredNames.size, 42, 'must register exactly 21 mounted + 21 bare tool names')
  for (const bare of expectedRealBareTools) {
    const mounted = `${WORKIT_MCP_PREFIX}${bare}`
    const mountedCard = host.findCard(mounted)
    const bareCard = host.findCard(bare)
    assert.ok(mountedCard, `missing mounted registration for ${mounted}`)
    assert.ok(bareCard, `missing bare alias registration for ${bare}`)
    assert.equal(mountedCard, bareCard, `${mounted} and ${bare} must map to the same card`)
    assert.equal(typeof mountedCard.render, 'function')
    assert.equal(typeof mountedCard.options.phrase, 'function')
  }

  const removedNonexistentTools = [
    'workit_artifact_download',
    'drive_download',
    'gmail_draft_create',
    'calendar_update_event',
    'calendar_delete_event',
    'gmail_read',
    'm365_mail_search',
    'm365_mail_read',
    'm365_files_list',
    'workit_doctor',
    'workit_disconnect_provider',
  ]
  for (const bogus of removedNonexistentTools) {
    assert.equal(host.findCard(bogus), undefined, `nonexistent tool ${bogus} must not be registered`)
    assert.equal(host.findCard(`${WORKIT_MCP_PREFIX}${bogus}`), undefined, `nonexistent mounted tool ${bogus} must not be registered`)
  }

  // Finding 4: static asks: true must NOT be unconditionally set on write card.
  const writeCard = host.findCard('mcp__workit__workit_apply')
  assert.notEqual(writeCard.options.asks, true, 'write card must not blindly set asks: true')

  const slotKey = 'sidebar.right.tab.document.actions:workit-doc-actions'
  const slotEntry = host.activeSlots.get(slotKey)
  assert.ok(slotEntry, 'document actions slot must be registered')
  assert.equal(slotEntry.order, 20)
  assert.equal(typeof slotEntry.component, 'function')

  host.disposeAll()

  assert.equal(host.activeCards.size, 0, 'all tool cards must be disposed on unload')
  assert.equal(host.activeSlots.size, 0, 'document actions slot must be disposed on unload')
})

test('all 6 card families never leak sensitive JSON fields on fallback (access_token and client_secret)', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  const probeTools = [
    'mcp__workit__workit_docx_track_replace',
    'mcp__workit__workit_apply',
    'mcp__workit__gmail_search',
    'mcp__workit__calendar_list_events',
    'mcp__workit__drive_list',
    'mcp__workit__workit_read',
    'mcp__workit__workit_connection_status',
  ]

  const probeCases = [
    { payload: JSON.stringify({ access_token: 'tok-leak-probe' }), marker: 'tok-leak-probe' },
    { payload: JSON.stringify({ client_secret: 'sec-leak-probe' }), marker: 'sec-leak-probe' },
    {
      payload: JSON.stringify({
        params: { access_token: 'tok-leak-probe', client_secret: 'sec-leak-probe' },
      }),
      marker: 'tok-leak-probe',
    },
    {
      payload: JSON.stringify({
        params: { access_token: 'tok-leak-probe', client_secret: 'sec-leak-probe' },
      }),
      marker: 'sec-leak-probe',
    },
  ]

  for (const toolName of probeTools) {
    const card = host.findCard(toolName)
    assert.ok(card, `card must exist for ${toolName}`)

    for (const { payload, marker } of probeCases) {
      for (const callIsError of [false, true]) {
        const rendered = card.render({
          tool: toolName,
          call: { name: toolName, callId: `probe-${toolName}-${callIsError}`, isError: callIsError },
          sessionId: 'sess-leak-test',
          done: true,
          content: payload,
          arg: makeGetter({}),
          argValue: makeGetter({}),
        })
        const flattened = host.flattenText(rendered)
        assert.ok(
          !flattened.includes(marker),
          `${toolName} (isError=${callIsError}) leaked sensitive marker "${marker}" in: ${flattened}`,
        )
      }
    }
  }
})

test('write card honors call.isError, applied/uncertain precedence, DSH getter functions, and actions.send / answerApproval', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const card = host.findCard('mcp__workit__workit_apply')

  // Real DSH getter function in phrase(arg)
  const dryPhrase = card.options.phrase(
    makeGetter({ op: 'docs.documents.batchUpdate', dry_run: 'true' }),
  )
  assert.equal(dryPhrase.state, 'running')
  assert.equal(dryPhrase.label, 'Previewing docs.documents.batchUpdate (dry run)')

  const mailPhrase = card.options.phrase(makeGetter({ to: 'team@example.com', subject: 'Hello' }))
  assert.equal(mailPhrase.label, 'Sending email')

  // Completed workit_apply dry-run with real DSH getters and actions.send
  const sentMessages = []
  const dryRunEl = card.render({
    tool: 'mcp__workit__workit_apply',
    call: { name: 'mcp__workit__workit_apply', callId: 'call-dry-1', isError: false },
    done: true,
    arg: makeGetter({ op: 'docs.documents.batchUpdate', dry_run: 'true' }),
    argValue: makeGetter({
      op: 'docs.documents.batchUpdate',
      dry_run: true,
      params: { documentId: 'doc-42' },
    }),
    content: JSON.stringify({
      dry_run: true,
      op: 'docs.documents.batchUpdate',
      http_method: 'POST',
      url_template: 'https://docs.googleapis.com/v1/documents/{documentId}:batchUpdate',
      required_scopes: ['https://www.googleapis.com/auth/documents'],
      authorized: true,
      params: {
        documentId: 'doc-42',
        access_token: 'dummy-redacted-token',
        client_secret: 'dummy-redacted-val',
      },
    }),
    actions: {
      send(text) {
        sentMessages.push(text)
      },
    },
  })

  const dryText = host.flattenText(dryRunEl)
  assert.ok(dryText.includes('Dry Run'))
  assert.ok(dryText.includes('docs.documents.batchUpdate'))
  assert.ok(dryText.includes('doc-42'))
  assert.ok(!dryText.includes('dummy-redacted-token'))
  assert.ok(!dryText.includes('dummy-redacted-val'))

  const confirmBtn = host.collectElements(
    dryRunEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write',
  )[0]
  assert.ok(confirmBtn, 'completed workit_apply dry_run with actions.send must offer Confirm & Execute')
  confirmBtn.props.onClick()
  assert.equal(sentMessages.length, 1)
  assert.ok(sentMessages[0].includes('docs.documents.batchUpdate'))
  assert.ok(sentMessages[0].includes('dry_run: false'))

  // Pending host approval bound to real approvalId + actions.answerApproval
  const approvalAnswers = []
  const pendingEl = card.render({
    tool: 'mcp__workit__gmail_send',
    call: { name: 'mcp__workit__gmail_send', callId: 'call-appr-1', approvalId: 'appr-77' },
    done: false,
    arg: makeGetter({ to: 'ops@example.com', subject: 'Release Notice' }),
    argValue: makeGetter({ to: 'ops@example.com', subject: 'Release Notice' }),
    actions: {
      answerApproval(id, choice) {
        approvalAnswers.push({ id, choice })
      },
    },
  })
  const approveBtn = host.collectElements(
    pendingEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'approve-write',
  )[0]
  const denyBtn = host.collectElements(
    pendingEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'deny-write',
  )[0]
  assert.ok(approveBtn && denyBtn, 'pending host approval must render Approve and Deny buttons')
  approveBtn.props.onClick()
  denyBtn.props.onClick()
  assert.deepEqual(approvalAnswers, [
    { id: 'appr-77', choice: 'allow' },
    { id: 'appr-77', choice: 'deny' },
  ])

  // Finding 3a: gmail_send with call.isError: true + plain text error must NOT render "Executed"
  const gmailFailEl = card.render({
    tool: 'mcp__workit__gmail_send',
    call: { name: 'mcp__workit__gmail_send', callId: 'call-fail-1', isError: true },
    done: true,
    argValue: makeGetter({ to: 'team@example.com', subject: 'Report' }),
    content: 'gmail send: insufficient permissions',
  })
  const gmailFailText = host.flattenText(gmailFailEl)
  assert.ok(gmailFailText.includes('Failed'), 'call.isError must render Failed')
  assert.ok(!gmailFailText.includes('Executed'), 'call.isError must NEVER render Executed')

  // Finding 3b: workit_apply with outcome: "applied" + parse error must NOT render "Failed"
  const appliedErrEl = card.render({
    tool: 'mcp__workit__workit_apply',
    call: { name: 'mcp__workit__workit_apply', callId: 'call-applied-1', isError: true },
    done: true,
    content: JSON.stringify({
      op: 'docs.documents.batchUpdate',
      dry_run: false,
      http_status: 200,
      outcome: 'applied',
      error: {
        code: 'invalid_response',
        message: 'Mutation succeeded upstream, but the response could not be read safely; reconcile via workit_read before considering another write.',
      },
    }),
  })
  const appliedErrText = host.flattenText(appliedErrEl)
  assert.ok(appliedErrText.includes('Applied (Verify)'), 'outcome=applied + error must render Applied (Verify)')
  assert.ok(appliedErrText.includes('workit_read'), 'must display reconciliation guidance')
  assert.ok(!appliedErrText.includes('Failed'), 'outcome=applied must NEVER render Failed')

  // Finding 3c: uncertain outcome with call.isError: true takes precedence over Failed
  const uncertainEl = card.render({
    tool: 'mcp__workit__workit_apply',
    call: { name: 'mcp__workit__workit_apply', callId: 'call-uncertain-1', isError: true },
    done: true,
    content: JSON.stringify({
      op: 'sheets.values.append',
      dry_run: false,
      outcome: 'unknown',
      error: {
        code: 'timeout',
        message: 'Outcome is uncertain; reconcile via workit_read before considering another write.',
      },
    }),
  })
  const uncertainText = host.flattenText(uncertainEl)
  assert.ok(uncertainText.includes('Uncertain'))
  assert.ok(!uncertainText.includes('Failed'))
  assert.ok(!uncertainText.includes('Executed'))

  // Affirmative success on gmail_send without error renders Executed
  const gmailOkEl = card.render({
    tool: 'mcp__workit__gmail_send',
    call: { name: 'mcp__workit__gmail_send', callId: 'call-ok-1', isError: false },
    done: true,
    argValue: makeGetter({ to: 'team@example.com', subject: 'Status Update' }),
    content: JSON.stringify({ account: 'user@example.com', message_id: 'msg-99' }),
  })
  const gmailOkText = host.flattenText(gmailOkEl)
  assert.ok(gmailOkText.includes('Executed'))
  assert.ok(gmailOkText.includes('team@example.com'))
})

test('DOCX card uses dedicated React component with unconditional hooks, deduplicated auto-open, Google-host link parity, and session-scoped metadata', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  const card = host.findCard('mcp__workit__workit_docx_track_replace')
  const phrase = card.options.phrase(
    makeGetter({ filename: 'agreement.docx', edits: [{ old: 'Draft', new: 'Final' }] }),
  )
  assert.equal(phrase.state, 'running')
  assert.ok(phrase.label.includes('agreement.docx'))

  // Finding 9: card.render() must NOT call React.useEffect directly; it returns a dedicated component element.
  const element1 = card.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-docx-1', isError: false },
    sessionId: 'sess-A',
    done: true,
    content: JSON.stringify({
      output_artifact_id: 'art-docx-A',
      filename: 'agreement-redlined.docx',
      author: 'Legal Team',
      changed_spans: 2,
      workspace_path: '.workit/docs/agreement-redlined.docx',
      google_docs_url: 'https://docs.google.com/document/d/doc-A/edit',
      web_view_link: 'https://evil.example/hijack',
      account: 'alice@example.com',
      edits_applied: [{ old: 'Net 60 days', new: 'Net 30 days', count: 2 }],
    }),
  })
  assert.equal(typeof element1.type, 'function', 'DOCX card must return a dedicated React component')

  // Mount + rerender via hook-tracking React host (verifies consistent hook count + deduped auto-open).
  const compHost = host.createComponentHost()
  const mountedTree = compHost.renderNode(element1)
  assert.equal(compHost.instance.hookCount, 1, 'DocxDiffCard must call useEffect unconditionally once')
  assert.equal(host.openedFiles.length, 1, 'auto-open must trigger once on completed previewable file')
  assert.deepEqual(host.openedFiles[0], {
    sessionId: 'sess-A',
    relPath: '.workit/docs/agreement-redlined.docx',
    options: undefined,
  })

  // Rerender same callId -> hook count identical, auto-open deduplicated (still 1).
  compHost.renderNode(element1)
  assert.equal(host.openedFiles.length, 1, 'same (sessionId, callId) must not auto-open twice')

  // Rerender with malformed/error props on same mounted instance -> hook count MUST remain 1!
  const errEl = card.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-docx-err', isError: true },
    sessionId: 'sess-A',
    done: true,
    content: '{broken',
  })
  compHost.renderNode(errEl)
  assert.equal(compHost.instance.hookCount, 1, 'hook count must stay constant even on malformed/error rerender')

  // Finding 7: href and "Open in Google Docs" label MUST use the same Google-host-validated URL (never evil.example).
  const text = host.flattenText(mountedTree)
  assert.ok(text.includes('agreement-redlined.docx'))
  assert.ok(text.includes('Legal Team'))
  assert.ok(text.includes('- Net 60 days'))
  assert.ok(text.includes('+ Net 30 days'))

  const links = host.collectElements(mountedTree, (el) => el.type === 'a')
  assert.equal(links.length, 1)
  assert.equal(links[0].props.href, 'https://docs.google.com/document/d/doc-A/edit')
  assert.equal(links[0].props.target, '_blank')
  assert.equal(links[0].props.rel, 'noopener noreferrer')
  assert.equal(host.flattenText(links[0]), 'Open in Google Docs')

  // Non-Google web_view_link alone must NOT render a link on DOCX card.
  const nonGoogleEl = card.render({
    tool: 'mcp__workit__workit_artifact_upload',
    call: { name: 'mcp__workit__workit_artifact_upload', callId: 'call-ng-1', isError: false },
    sessionId: 'sess-A',
    done: true,
    content: JSON.stringify({
      name: 'other.docx',
      web_view_link: 'https://evil.example/document/d/123',
    }),
  })
  assert.equal(host.collectElements(nonGoogleEl, (el) => el.type === 'a').length, 0)

  // Finding 5 & 6: Document actions renders ONLY "Open in Google Docs" (no broken Upload button)
  // when a single session has unambiguously recorded verified metadata.
  const slot = host.activeSlots.get('sidebar.right.tab.document.actions:workit-doc-actions')
  const singleSessionActions = slot.component({
    absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx',
  })
  assert.ok(singleSessionActions, 'unambiguous single-session Google Docs link must render')
  const slotButtons = host.collectElements(singleSessionActions, (el) => el.type === 'button')
  assert.equal(slotButtons.length, 0, 'broken Upload back to Drive button must not exist')
  const slotLinks = host.collectElements(singleSessionActions, (el) => el.type === 'a')
  assert.equal(slotLinks.length, 1)
  assert.equal(slotLinks[0].props.href, 'https://docs.google.com/document/d/doc-A/edit')

  // Unfinished or failed renders in Session B must NOT record metadata or pollute Session A.
  host.renderTree(
    card.render({
      tool: 'mcp__workit__workit_docx_track_replace',
      call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-B-err', isError: true },
      sessionId: 'sess-B',
      done: true,
      content: JSON.stringify({
        output_artifact_id: 'art-docx-B-err',
        workspace_path: '.workit/docs/agreement-redlined.docx',
        google_docs_url: 'https://docs.google.com/document/d/doc-B-err/edit',
      }),
    }),
  )
  const stillSingle = slot.component({
    absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx',
  })
  assert.ok(stillSingle, 'failed render in Session B must not create ambiguous entry')

  // Successful render of the SAME filename in Session B (no Google URL):
  // - Must NOT inherit Session A's Google URL.
  // - Slot with ONLY { absolutePath } must return null (ambiguous across sessions A & B).
  host.renderTree(
    card.render({
      tool: 'mcp__workit__workit_docx_track_replace',
      call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-B-ok', isError: false },
      sessionId: 'sess-B',
      done: true,
      content: JSON.stringify({
        output_artifact_id: 'art-docx-B',
        account: 'bob@example.com',
        workspace_path: '.workit/docs/agreement-redlined.docx',
      }),
    }),
  )
  assert.equal(
    slot.component({ absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx' }),
    null,
    'ambiguous same filename across sessions A and B must return null when only absolutePath is given',
  )
  // Explicit sessionId disambiguates cleanly: A has link A, B has NO link (not A's link!).
  const actionsA = slot.component({
    sessionId: 'sess-A',
    absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx',
  })
  assert.equal(host.collectElements(actionsA, (el) => el.type === 'a')[0].props.href, 'https://docs.google.com/document/d/doc-A/edit')
  assert.equal(
    slot.component({
      sessionId: 'sess-B',
      absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx',
    }),
    null,
    'Session B must never inherit Session A Google link',
  )

  // Updating Session A with a NEW artifact_id without Google URL must wipe stale Google URL!
  host.renderTree(
    card.render({
      tool: 'mcp__workit__workit_docx_track_replace',
      call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-A-new', isError: false },
      sessionId: 'sess-A',
      done: true,
      content: JSON.stringify({
        output_artifact_id: 'art-docx-A-v2',
        account: 'alice@example.com',
        workspace_path: '.workit/docs/agreement-redlined.docx',
      }),
    }),
  )
  assert.equal(
    slot.component({
      sessionId: 'sess-A',
      absolutePath: '/workspace/project/.workit/docs/agreement-redlined.docx',
    }),
    null,
    'new artifact identity must replace stale Google URL',
  )

  // Unmount and unload plugin -> clears metadata and auto-open history cleanly.
  compHost.unmount()
  host.disposeAll()
})

test('strict relative-only tool path validator, strict slot marker validator, and strict untrimmed https:// URL checks', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const card = host.findCard('mcp__workit__workit_artifact_fetch')
  const slot = host.activeSlots.get('sidebar.right.tab.document.actions:workit-doc-actions')

  // Finding 8a: tool inputs MUST reject absolute paths, drive prefixes, traversal, .meta, and trailing controls.
  const badToolPaths = [
    '../outside.docx',
    '/etc/passwd',
    '/workspace/project/.workit/docs/test.docx',
    'C:/workspace/.workit/docs/test.docx',
    'C:\\workspace\\.workit\\docs\\test.docx',
    '.workit/docs/.meta/state.json',
    '.workit/docs/.meta/.workit/docs/test.docx',
    '.workit/docs/test.docx\n',
    '\t.workit/docs/test.docx',
    '.workit/docs/bad\u0007.docx',
    'notes/plain.docx',
  ]

  for (const badPath of badToolPaths) {
    const rendered = card.render({
      tool: 'mcp__workit__workit_artifact_fetch',
      call: { name: 'mcp__workit__workit_artifact_fetch', callId: `bad-${badPath}`, isError: false },
      sessionId: 'sess-202',
      done: true,
      content: JSON.stringify({
        artifact_id: 'art-bad',
        filename: 'report.docx',
        workspace_path: badPath,
      }),
    })
    const previewButtons = host.collectElements(
      rendered,
      (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'open-live-preview',
    )
    assert.equal(previewButtons.length, 0, `unsafe/non-relative tool path must be rejected: ${JSON.stringify(badPath)}`)
  }
  assert.equal(host.openedFiles.length, 0)

  // Finding 8b: document actions slot rejects duplicate markers, nested .meta, traversal, trailing controls, and unsafe URLs.
  const badSlotPaths = [
    null,
    undefined,
    '',
    '/workspace/README.md',
    '/workspace/.workit/docs/.meta/info.json',
    '/workspace/.workit/docs/.hidden.docx',
    '/workspace/.meta/.workit/docs/file.docx',
    '/workspace/.workit/docs/a/.workit/docs/b.docx',
    '/workspace/.workit/docs/../escape.docx',
    '/workspace/.workit/docs/sub/../../escape.docx',
    '/workspace/.workit/docs/bad\u0000name.docx',
    '/workspace/.workit/docs/trail.docx\n',
    '.workit/other/file.docx',
  ]
  for (const badPath of badSlotPaths) {
    assert.equal(
      slot.component({
        absolutePath: badPath,
        metadata: { googleUrl: 'https://docs.google.com/document/d/valid/edit' },
      }),
      null,
      `WorkitDocumentActions must reject ${JSON.stringify(badPath)}`,
    )
  }

  // Finding 7: untrimmed control chars and missing `https://` prefix must be rejected.
  const unsafeUrls = [
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'http://docs.google.com/document/d/123',
    'https:docs.google.com/document/d/123',
    'https://docs.google.com/document/d/123\n',
    '\thttps://docs.google.com/document/d/123',
    'https://user:pass@docs.google.com/document/d/123',
    'https://evil.example/document/d/123',
  ]
  for (const badUrl of unsafeUrls) {
    assert.equal(
      slot.component({
        absolutePath: 'C:\\workspace\\.workit\\docs\\brief.docx',
        metadata: { googleUrl: badUrl },
      }),
      null,
      `unsafe Google URL must be rejected: ${JSON.stringify(badUrl)}`,
    )
  }
})

test('mail, calendar, and files cards parse real serialized Workit Go response shapes with prefixed mcp__workit__* dispatch', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  // Finding 10a: m365_outlook_get real Go envelope { account, message: msgraph.MailMessage }
  const mailCard = host.findCard('mcp__workit__m365_outlook_get')
  const outlookGetEl = mailCard.render({
    tool: 'mcp__workit__m365_outlook_get',
    call: { name: 'mcp__workit__m365_outlook_get', callId: 'm365-msg-1', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'alice@contoso.example',
      message: {
        id: 'AAMk123',
        subject: 'Q4 Operating Plan',
        from: { name: 'Bob Jones', address: 'bob@contoso.example' },
        received_date_time: '2026-12-15T14:30:00Z',
        body_preview: 'Please review the attached quarterly operating plan.',
        is_read: false,
      },
    }),
  })
  const outlookText = host.flattenText(outlookGetEl)
  assert.ok(outlookText.includes('Outlook Mail'), 'prefixed m365_ tool must identify Outlook Mail')
  assert.ok(outlookText.includes('1 message'), 'message wrapper must render 1 message, not 0')
  assert.ok(outlookText.includes('Q4 Operating Plan'))
  assert.ok(outlookText.includes('Bob Jones <bob@contoso.example>'))
  assert.ok(outlookText.includes('2026-12-15 14:30 UTC'))
  assert.ok(outlookText.includes('Unread'), 'is_read: false must render Unread badge')

  // Finding 10b: m365_calendar_freebusy real Go envelope { account, schedules: [{ schedule_id, schedule_items }] }
  const calCard = host.findCard('mcp__workit__m365_calendar_freebusy')
  const freeBusyEl = calCard.render({
    tool: 'mcp__workit__m365_calendar_freebusy',
    call: { name: 'mcp__workit__m365_calendar_freebusy', callId: 'fb-1', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'alice@contoso.example',
      schedules: [
        {
          schedule_id: 'bob@contoso.example',
          availability_view: '002200',
          schedule_items: [
            {
              status: 'busy',
              subject: 'Architecture Sync',
              start: { date_time: '2026-12-16T10:00:00Z', time_zone: 'UTC' },
              end: { date_time: '2026-12-16T11:00:00Z', time_zone: 'UTC' },
            },
          ],
        },
      ],
    }),
  })
  const fbText = host.flattenText(freeBusyEl)
  assert.ok(fbText.includes('Microsoft 365 Availability'))
  assert.ok(fbText.includes('1 interval'), 'schedules[].schedule_items must render busy intervals, not 0 events')
  assert.ok(fbText.includes('Architecture Sync'))
  assert.ok(fbText.includes('busy'))
  assert.ok(fbText.includes('bob@contoso.example'))

  // Finding 10c: workit_read real Go envelope { account, catalog_hash, results: [...] } with failed operation
  const filesCard = host.findCard('mcp__workit__workit_read')
  const readFailEl = filesCard.render({
    tool: 'mcp__workit__workit_read',
    call: { name: 'mcp__workit__workit_read', callId: 'wr-1', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'user@example.com',
      catalog_hash: 'hash-abc',
      results: [
        {
          id: 'r1',
          op: 'drive.files.list',
          complete: false,
          error: {
            code: 'permission_denied',
            status: 403,
            retryable: false,
            missing_scopes: ['https://www.googleapis.com/auth/drive.readonly'],
            hint: 'Reconnect Google Workspace with Drive scope',
          },
        },
      ],
    }),
  })
  const readFailText = host.flattenText(readFailEl)
  assert.ok(readFailText.includes('Failed'), 'all-failed workit_read results[] must show Failed')
  assert.ok(!readFailText.includes('Complete'), 'workit_read with failed op must NEVER show Complete')
  assert.ok(readFailText.includes('drive.files.list'))
  assert.ok(readFailText.includes('permission_denied'))
  assert.ok(readFailText.includes('HTTP 403'))

  // workit_read with truncated operation shows Truncated (not Complete)
  const readTruncEl = filesCard.render({
    tool: 'mcp__workit__workit_read',
    call: { name: 'mcp__workit__workit_read', callId: 'wr-2', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'user@example.com',
      catalog_hash: 'hash-abc',
      results: [
        {
          id: 'r1',
          op: 'gmail.messages.list',
          complete: false,
          truncated: true,
          next_cursor: 'cursor-2',
          data: { messages: [{ id: 'm1' }, { id: 'm2' }] },
        },
      ],
    }),
  })
  const readTruncText = host.flattenText(readTruncEl)
  assert.ok(readTruncText.includes('Truncated'))
  assert.ok(readTruncText.includes('2 messages'))
  assert.ok(readTruncText.includes('More pages available'))

  // drive_read renders file metadata + truncated badge without dumping raw content
  const driveReadEl = filesCard.render({
    tool: 'mcp__workit__drive_read',
    call: { name: 'mcp__workit__drive_read', callId: 'dr-1', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'user@example.com',
      file_id: 'f-99',
      name: 'Notes.docx',
      mime_type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      content: 'RAW-BODY-SHOULD-NOT-DUMP',
      truncated: true,
      size_bytes: 2048,
    }),
  })
  const driveReadText = host.flattenText(driveReadEl)
  assert.ok(driveReadText.includes('Notes.docx'))
  assert.ok(driveReadText.includes('Truncated'))
  assert.ok(!driveReadText.includes('RAW-BODY-SHOULD-NOT-DUMP'))
})

test('connection card uses explicit write-scope allowlist, respects server restrictions, and omits unknown badges', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const connCard = host.findCard('mcp__workit__workit_connection_status')

  // Finding 11a: openid + email + gmail.readonly -> Read-Only (NEVER Read-Write!)
  const roEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-ro', isError: false },
    done: true,
    content: JSON.stringify({
      connections: [
        {
          provider: 'google',
          account: 'readonly@example.com',
          scopes: ['openid', 'email', 'https://www.googleapis.com/auth/gmail.readonly'],
        },
      ],
    }),
  })
  const roText = host.flattenText(roEl)
  assert.ok(roText.includes('Read-Only'), 'openid + email + gmail.readonly must be labeled Read-Only')
  assert.ok(!roText.includes('Read-Write'), 'identity + readonly scopes must NEVER be labeled Read-Write')

  // Finding 11b: M365 offline_access + Mail.Read + Calendars.Read -> Read-Only
  const m365RoEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-m365-ro', isError: false },
    done: true,
    content: JSON.stringify({
      connections: [
        {
          provider: 'm365',
          account: 'user@contoso.example',
          scopes: ['offline_access', 'Mail.Read', 'Calendars.Read'],
        },
      ],
    }),
  })
  const m365RoText = host.flattenText(m365RoEl)
  assert.ok(m365RoText.includes('Read-Only'))
  assert.ok(!m365RoText.includes('Read-Write'))

  // Finding 11c: identity-only or unrecognized scopes -> omit access badge completely
  const unknownEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-unk', isError: false },
    done: true,
    content: JSON.stringify({
      connections: [
        { provider: 'google', account: 'id-only@example.com', scopes: ['openid', 'email', 'profile'] },
        { provider: 'google', account: 'custom@example.com', scopes: ['openid', 'https://example.com/custom.scope'] },
      ],
    }),
  })
  const unknownText = host.flattenText(unknownEl)
  assert.ok(!unknownText.includes('Read-Write'), 'unknown/identity scopes must never be labeled Read-Write')
  assert.ok(!unknownText.includes('Read-Only'), 'unknown/identity scopes must omit access badge')

  // Finding 11d: explicit write scope -> Read-Write, unless server restricts writes
  const rwEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-rw', isError: false },
    done: true,
    content: JSON.stringify({
      connections: [
        {
          provider: 'google',
          account: 'writer@example.com',
          scopes: ['openid', 'email', 'https://www.googleapis.com/auth/gmail.send'],
        },
      ],
    }),
  })
  assert.ok(host.flattenText(rwEl).includes('Read-Write'))

  const serverRoEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-srv-ro', isError: false },
    done: true,
    content: JSON.stringify({
      writes: 'disabled_readonly',
      connections: [
        {
          provider: 'google',
          account: 'writer@example.com',
          scopes: ['openid', 'https://www.googleapis.com/auth/drive.file'],
        },
      ],
    }),
  })
  const serverRoText = host.flattenText(serverRoEl)
  assert.ok(serverRoText.includes('Read-Only'), 'server disabled_readonly must override write scopes to Read-Only')
  assert.ok(!serverRoText.includes('Read-Write'))

  // Valid vs unsafe authorize URLs
  const connectCard = host.findCard('mcp__workit__workit_connect_provider')
  const okAuthEl = connectCard.render({
    tool: 'mcp__workit__workit_connect_provider',
    call: { name: 'mcp__workit__workit_connect_provider', callId: 'auth-ok', isError: false },
    done: true,
    content: JSON.stringify({
      provider: 'google',
      auth_url: 'https://workit.automagik.si/connections/google/begin?ticket=abc',
    }),
  })
  const authLinks = host.collectElements(okAuthEl, (el) => el.type === 'a')
  assert.equal(authLinks.length, 1)
  assert.equal(authLinks[0].props.href, 'https://workit.automagik.si/connections/google/begin?ticket=abc')

  const badAuthEl = connectCard.render({
    tool: 'mcp__workit__workit_connect_provider',
    call: { name: 'mcp__workit__workit_connect_provider', callId: 'auth-bad', isError: false },
    done: true,
    content: JSON.stringify({
      provider: 'google',
      auth_url: 'https:workit.automagik.si/connections/google/begin\n',
    }),
  })
  assert.equal(host.collectElements(badAuthEl, (el) => el.type === 'a').length, 0)
})

test('every registered card handles malformed JSON, empty, null, call.isError, and throwing getters without throwing', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  const throwingGetter = () => {
    throw new Error('getter failure')
  }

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
      const phraseResult = entry.options.phrase(throwingGetter)
      assert.equal(typeof phraseResult.label, 'string')
      assert.equal(typeof phraseResult.state, 'string')

      for (const content of weirdInputs) {
        assert.doesNotThrow(() => {
          const rendered = entry.render({
            tool: toolName,
            call: { name: toolName, callId: `weird-${toolName}`, isError: true },
            done: true,
            content,
            arg: throwingGetter,
            argValue: throwingGetter,
            sessionId: '',
          })
          host.flattenText(rendered)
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
