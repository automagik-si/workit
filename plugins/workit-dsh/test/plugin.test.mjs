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

function makeStringOnlyGetter(map) {
  return (key) => {
    if (!Object.prototype.hasOwnProperty.call(map, key)) {
      return undefined
    }
    return typeof map[key] === 'string' ? map[key] : undefined
  }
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

test('client.js registers mounted mcp__workit__* + bare aliases for ALL 22 real Go MCP tools with exact bidirectional equality and cleans up cleanly', () => {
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
    'workit_describe',
    'workit_connection_status',
    'workit_connect_provider',
  ]
  assert.equal(expectedRealBareTools.length, 22)
  assert.equal(realGoTools.size, 22, 'Workit Go registry must have 22 handlers')

  // Every registered tool must have BOTH mcp__workit__<name> AND bare <name>,
  // and the registered bare set must equal the Go handler set bidirectionally.
  const allRegisteredNames = new Set()
  const registeredBareTools = new Set()
  for (const entry of host.registeredCards) {
    for (const name of entry.names) {
      allRegisteredNames.add(name)
      const bare = name.startsWith(WORKIT_MCP_PREFIX) ? name.slice(WORKIT_MCP_PREFIX.length) : name
      registeredBareTools.add(bare)
      assert.ok(realGoTools.has(bare), `registered tool ${name} does not exist in Workit Go registry`)
    }
  }

  assert.deepEqual(
    Array.from(registeredBareTools).sort(),
    Array.from(realGoTools).sort(),
    'registered bare plugin tool set must match Go MCP handler set bidirectionally (22/22)',
  )
  assert.deepEqual(
    Array.from(registeredBareTools).sort(),
    Array.from(expectedRealBareTools).sort(),
  )
  assert.equal(allRegisteredNames.size, 44, 'must register exactly 22 mounted + 22 bare tool names')
  for (const bare of realGoTools) {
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

test('all 6 card families never leak sensitive JSON fields or free-form error text (including prefixed/embedded secrets)', () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)

  const probeTools = [
    'mcp__workit__workit_docx_track_replace',
    'mcp__workit__workit_apply',
    'mcp__workit__gmail_search',
    'mcp__workit__calendar_list_events',
    'mcp__workit__m365_calendar_freebusy',
    'mcp__workit__drive_list',
    'mcp__workit__workit_read',
    'mcp__workit__workit_describe',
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
    {
      payload: JSON.stringify({
        error: {
          code: 'provider_error',
          message: 'Provider returned {"client_secret":"sec-leak-probe"}',
          hint: 'Check {"access_token":"tok-leak-probe"}',
        },
      }),
      marker: 'sec-leak-probe',
    },
    {
      payload: JSON.stringify({
        error: 'Provider returned {"access_token":"tok-leak-probe"}',
      }),
      marker: 'tok-leak-probe',
    },
    {
      payload: JSON.stringify({
        op: 'docs.documents.batchUpdate',
        outcome: 'unknown',
        error: {
          code: 'timeout',
          message: '{"client_secret":"sec-leak-probe"}',
        },
      }),
      marker: 'sec-leak-probe',
    },
    {
      payload: JSON.stringify({
        schedules: [
          {
            schedule_id: 'ops@contoso.example',
            error: 'Graph rejected {"access_token":"tok-leak-probe"}',
            schedule_items: [],
          },
        ],
      }),
      marker: 'tok-leak-probe',
    },
    {
      payload: JSON.stringify({
        results: [
          {
            id: 'r1',
            op: 'drive.files.list',
            complete: false,
            error: 'Provider returned {"client_secret":"sec-leak-probe"}',
          },
        ],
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
          arg: makeStringOnlyGetter({}),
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

  // R3-3: Mail hint and DOCX warnings/validation_warnings must NEVER print free-form text (success OR failure),
  // and must suppress summaries completely on failure while showing fixed safe summaries on success.
  const syntheticR3Diagnostic = 'Provider returned {"client_secret":"SYNTHETIC_R3"}'
  const mailSearchCard = host.findCard('mcp__workit__gmail_search')
  const docxInspectCard = host.findCard('mcp__workit__workit_docx_inspect')
  const docxReplaceCard = host.findCard('mcp__workit__workit_docx_track_replace')

  const failedMailHintEl = mailSearchCard.render({
    tool: 'mcp__workit__gmail_search',
    call: { name: 'mcp__workit__gmail_search', callId: 'r3-mail-err', isError: true },
    sessionId: 'sess-r3',
    done: true,
    content: JSON.stringify({
      truncated: true,
      hint: syntheticR3Diagnostic,
      error: { code: 'provider_error', message: syntheticR3Diagnostic },
    }),
  })
  const failedMailHintText = host.flattenText(failedMailHintEl)
  assert.ok(!failedMailHintText.includes('SYNTHETIC_R3'), `failed gmail_search must never render hint: ${failedMailHintText}`)
  assert.ok(!failedMailHintText.includes('More results available'), 'failed gmail_search must suppress truncation summary')
  assert.ok(failedMailHintText.includes('provider_error'))

  const okMailHintEl = mailSearchCard.render({
    tool: 'mcp__workit__gmail_search',
    call: { name: 'mcp__workit__gmail_search', callId: 'r3-mail-ok', isError: false },
    sessionId: 'sess-r3',
    done: true,
    content: JSON.stringify({
      truncated: true,
      hint: syntheticR3Diagnostic,
      messages: [{ id: 'm1', subject: 'Hello', from: 'ops@example.com' }],
    }),
  })
  const okMailHintText = host.flattenText(okMailHintEl)
  assert.ok(!okMailHintText.includes('SYNTHETIC_R3'), `gmail_search must never render free-form hint: ${okMailHintText}`)
  assert.ok(okMailHintText.includes('More results available'), 'truncated gmail_search must render fixed safe summary')

  // R4-3: Running (done: false) mail and DOCX cards must suppress post-completion summaries.
  const runningMailTruncEl = mailSearchCard.render({
    tool: 'mcp__workit__gmail_search',
    call: { name: 'mcp__workit__gmail_search', callId: 'r4-mail-run-trunc', isError: false },
    sessionId: 'sess-r4',
    done: false,
    content: JSON.stringify({
      truncated: true,
      has_more: true,
      hint: syntheticR3Diagnostic,
    }),
  })
  const runningMailTruncText = host.flattenText(runningMailTruncEl)
  assert.ok(runningMailTruncText.includes('Running'), 'in-flight mail search must show Running')
  assert.ok(!runningMailTruncText.includes('More results available'), 'running mail search must suppress truncation/pagination summaries')
  assert.ok(!runningMailTruncText.includes('SYNTHETIC_R3'))

  const failedInspectWarnEl = docxInspectCard.render({
    tool: 'mcp__workit__workit_docx_inspect',
    call: { name: 'mcp__workit__workit_docx_inspect', callId: 'r3-inspect-err', isError: true },
    sessionId: 'sess-r3',
    done: true,
    content: JSON.stringify({
      filename: 'contract.docx',
      warnings: [syntheticR3Diagnostic],
      error: { code: 'provider_error', message: syntheticR3Diagnostic },
    }),
  })
  const failedInspectWarnText = host.flattenText(failedInspectWarnEl)
  assert.ok(!failedInspectWarnText.includes('SYNTHETIC_R3'), `failed workit_docx_inspect must never render warnings: ${failedInspectWarnText}`)
  assert.ok(!failedInspectWarnText.includes('warning'), 'failed workit_docx_inspect must suppress warning badge')
  assert.ok(failedInspectWarnText.includes('provider_error'))

  const okInspectWarnEl = docxInspectCard.render({
    tool: 'mcp__workit__workit_docx_inspect',
    call: { name: 'mcp__workit__workit_docx_inspect', callId: 'r3-inspect-ok', isError: false },
    sessionId: 'sess-r3',
    done: true,
    content: JSON.stringify({
      filename: 'contract.docx',
      warnings: [syntheticR3Diagnostic],
    }),
  })
  const okInspectWarnText = host.flattenText(okInspectWarnEl)
  assert.ok(!okInspectWarnText.includes('SYNTHETIC_R3'), `workit_docx_inspect must never render free-form warning text: ${okInspectWarnText}`)
  assert.ok(okInspectWarnText.includes('1 warning'), `workit_docx_inspect must render safe warning count badge: ${okInspectWarnText}`)

  const failedReplaceWarnEl = docxReplaceCard.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'r3-replace-err', isError: true },
    sessionId: 'sess-r3',
    done: true,
    content: JSON.stringify({
      filename: 'contract.docx',
      validation_warnings: [syntheticR3Diagnostic],
      error: { code: 'provider_error', message: syntheticR3Diagnostic },
    }),
  })
  const failedReplaceWarnText = host.flattenText(failedReplaceWarnEl)
  assert.ok(!failedReplaceWarnText.includes('SYNTHETIC_R3'), `failed workit_docx_track_replace must never render validation_warnings: ${failedReplaceWarnText}`)
  assert.ok(!failedReplaceWarnText.includes('warning'), 'failed workit_docx_track_replace must suppress warning badge')
  assert.ok(failedReplaceWarnText.includes('provider_error'))

  const okReplaceWarnEl = docxReplaceCard.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'r3-replace-ok', isError: false },
    sessionId: 'sess-r3',
    done: true,
    content: JSON.stringify({
      filename: 'contract.docx',
      validation_warnings: [syntheticR3Diagnostic, 'second warning'],
    }),
  })
  const okReplaceWarnText = host.flattenText(okReplaceWarnEl)
  assert.ok(!okReplaceWarnText.includes('SYNTHETIC_R3'), `workit_docx_track_replace must never render free-form validation_warnings: ${okReplaceWarnText}`)
  assert.ok(okReplaceWarnText.includes('2 validation warnings'), `workit_docx_track_replace must render safe validation warning count badge: ${okReplaceWarnText}`)

  const runningInspectWarnEl = docxInspectCard.render({
    tool: 'mcp__workit__workit_docx_inspect',
    call: { name: 'mcp__workit__workit_docx_inspect', callId: 'r4-inspect-run', isError: false },
    sessionId: 'sess-r4',
    done: false,
    content: JSON.stringify({
      warnings: [syntheticR3Diagnostic],
    }),
  })
  const runningInspectWarnText = host.flattenText(runningInspectWarnEl)
  assert.ok(runningInspectWarnText.includes('Running'), 'running workit_docx_inspect must show Running')
  assert.ok(runningInspectWarnText.includes('Working on document…'), 'running workit_docx_inspect without non-warning content must keep loading state')
  assert.ok(!runningInspectWarnText.includes('warning'), 'running workit_docx_inspect must suppress warning count badge')
  assert.ok(!runningInspectWarnText.includes('SYNTHETIC_R3'))

  const runningReplaceWarnEl = docxReplaceCard.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'r4-replace-run', isError: false },
    sessionId: 'sess-r4',
    done: false,
    content: JSON.stringify({
      validation_warnings: [syntheticR3Diagnostic, 'second warning'],
    }),
  })
  const runningReplaceWarnText = host.flattenText(runningReplaceWarnEl)
  assert.ok(runningReplaceWarnText.includes('Running'), 'running workit_docx_track_replace must show Running')
  assert.ok(!runningReplaceWarnText.includes('warning'), 'running workit_docx_track_replace must suppress validation warning badge')
  assert.ok(!runningReplaceWarnText.includes('SYNTHETIC_R3'))
})

test('write card honors 2-arg actions.send, reject on answerApproval, affirmative success evidence, and real DSH getters', async () => {
  const host = createHostHarness()
  host.mod.apply(host.ctx)
  const card = host.findCard('mcp__workit__workit_apply')

  // Real DSH string-only arg getter returns undefined for boolean dry_run:
  // phrase(arg) must use neutral wording (never falsely "Executing" on a dry-run preview!).
  const neutralPhrase = card.options.phrase(
    makeStringOnlyGetter({ op: 'docs.documents.batchUpdate', dry_run: true }),
  )
  assert.equal(neutralPhrase.state, 'running')
  assert.equal(neutralPhrase.label, 'Running docs.documents.batchUpdate')
  assert.ok(!neutralPhrase.label.includes('Executing'))

  const explicitDryPhrase = card.options.phrase(
    makeGetter({ op: 'docs.documents.batchUpdate', dry_run: true }),
  )
  assert.equal(explicitDryPhrase.label, 'Previewing docs.documents.batchUpdate (dry run)')

  const mailPhrase = card.options.phrase(makeStringOnlyGetter({ to: 'team@example.com', subject: 'Hello' }))
  assert.equal(mailPhrase.label, 'Sending email')

  // Running workit_apply preview reads args.documentId via argValue (typed getter) while arg is string-only.
  const runningPreviewEl = card.render({
    tool: 'mcp__workit__workit_apply',
    call: { name: 'mcp__workit__workit_apply', callId: 'call-run-1', isError: false },
    sessionId: 'sess-A',
    done: false,
    arg: makeStringOnlyGetter({ op: 'docs.documents.batchUpdate', dry_run: true, args: { documentId: 'doc-1' } }),
    argValue: makeGetter({
      op: 'docs.documents.batchUpdate',
      dry_run: true,
      args: { documentId: 'doc-1' },
    }),
    content: '',
  })
  const runningPreviewText = host.flattenText(runningPreviewEl)
  assert.ok(runningPreviewText.includes('Dry Run'))
  assert.ok(runningPreviewText.includes('doc-1'), 'running preview must extract args.documentId via argValue')
  assert.ok(!runningPreviewText.includes('Executed'))

  // Completed workit_apply dry-run with real DSH getters, sessionId, writable roster, and 2-arg actions.send(sessionId, text)
  const sentCalls = []
  const buildDryRunRender = (callId, bodyText, extraProps = {}) =>
    card.render({
      tool: 'mcp__workit__workit_apply',
      call: { name: 'mcp__workit__workit_apply', callId, isError: false },
      sessionId: 'sess-A',
      roster: [{ sessionId: 'sess-A', writable: true }],
      done: true,
      arg: makeStringOnlyGetter({ op: 'docs.documents.batchUpdate', dry_run: true }),
      argValue: makeGetter({
        op: 'docs.documents.batchUpdate',
        dry_run: true,
        args: { documentId: 'doc-42' },
        body: { requests: [{ insertText: { text: bodyText } }] },
      }),
      content: JSON.stringify({
        dry_run: true,
        op: 'docs.documents.batchUpdate',
        http_method: 'POST',
        url_template: 'https://docs.googleapis.com/v1/documents/{documentId}:batchUpdate',
        required_scopes: ['https://www.googleapis.com/auth/documents'],
        authorized: true,
        body_bytes: bodyText.length,
        params: {
          documentId: 'doc-42',
          access_token: 'dummy-redacted-token',
          client_secret: 'dummy-redacted-val',
        },
      }),
      actions: {
        send(sid, text) {
          sentCalls.push({ sid, text })
          return Promise.reject(new Error('simulated transient send rejection'))
        },
      },
      ...extraProps,
    })

  const dryRunEl1 = buildDryRunRender('call-dry-1', 'Alpha change')
  const dryRunEl2 = buildDryRunRender('call-dry-2', 'Beta change')

  const dryText = host.flattenText(dryRunEl1)
  assert.ok(dryText.includes('Dry Run'))
  assert.ok(dryText.includes('docs.documents.batchUpdate'))
  assert.ok(dryText.includes('doc-42'))
  assert.ok(!dryText.includes('dummy-redacted-token'))
  assert.ok(!dryText.includes('dummy-redacted-val'))

  const confirmBtn1 = host.collectElements(
    dryRunEl1,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write',
  )[0]
  const confirmBtn2 = host.collectElements(
    dryRunEl2,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write',
  )[0]
  assert.ok(confirmBtn1 && confirmBtn2, 'completed workit_apply dry_run with sessionId + actions.send must offer Confirm & Execute')
  confirmBtn1.props.onClick()
  confirmBtn2.props.onClick()
  // Allow rejected promise microtask to settle cleanly without unhandledRejection.
  await new Promise((resolve) => setImmediate(resolve))

  assert.equal(sentCalls.length, 2)
  assert.equal(sentCalls[0].sid, 'sess-A', 'actions.send first arg must be sessionId')
  assert.equal(typeof sentCalls[0].text, 'string', 'actions.send second arg must be message text')
  assert.ok(sentCalls[0].text.includes('docs.documents.batchUpdate'))
  assert.ok(sentCalls[0].text.includes('doc-42'))
  assert.ok(sentCalls[0].text.includes('preview #'))
  assert.ok(sentCalls[0].text.includes('dry_run: false'))
  assert.notEqual(
    sentCalls[0].text,
    sentCalls[1].text,
    'distinct dry-run previews targeting the same document must emit distinguishable confirmation messages',
  )

  // Missing sessionId or read-only roster must NOT render Confirm & Execute.
  const noSessionDryEl = buildDryRunRender('call-dry-nosess', 'Change', { sessionId: '' })
  assert.equal(
    host.collectElements(noSessionDryEl, (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write').length,
    0,
    'Confirm & Execute requires a valid non-empty sessionId',
  )
  const readonlyRosterDryEl = buildDryRunRender('call-dry-ro', 'Change', {
    roster: [{ sessionId: 'sess-A', writable: false }],
  })
  assert.equal(
    host.collectElements(readonlyRosterDryEl, (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write').length,
    0,
    'Confirm & Execute must be omitted for non-writable roster',
  )

  // R3-1: Host roster.readOnly is a non-empty reason string (or null); any truthy readOnly must hide Confirm & Execute.
  const sentBeforeReadOnly = sentCalls.length
  const reasonReadOnlyRosterEl = buildDryRunRender('call-dry-ro-reason', 'Change', {
    roster: { readOnly: 'The Bot team is read-only while the update is being checked.' },
  })
  assert.equal(
    host.collectElements(reasonReadOnlyRosterEl, (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write').length,
    0,
    'Confirm & Execute must be hidden when roster.readOnly is a non-empty reason string',
  )
  assert.equal(sentCalls.length, sentBeforeReadOnly, 'read-only reason string roster must emit 0 sends')

  const nullReadOnlyRosterEl = buildDryRunRender('call-dry-ro-null', 'Change', {
    roster: { readOnly: null },
  })
  const nullReadOnlyButtons = host.collectElements(
    nullReadOnlyRosterEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'confirm-execute-write',
  )
  assert.equal(
    nullReadOnlyButtons.length,
    1,
    'Confirm & Execute must be shown when roster.readOnly is null',
  )

  // Finding 2: bare call.approvalId without an answerable host approval object bound to (callId, sessionId)
  // must NOT render approval buttons (leave native host UI in charge).
  const unboundApprovalEl = card.render({
    tool: 'mcp__workit__gmail_send',
    call: { name: 'mcp__workit__gmail_send', callId: 'call-appr-unbound', approvalId: 'appr-fake' },
    sessionId: 'sess-A',
    done: false,
    arg: makeStringOnlyGetter({ to: 'ops@example.com', subject: 'Release Notice' }),
    argValue: makeGetter({ to: 'ops@example.com', subject: 'Release Notice' }),
    actions: {
      answerApproval() {
        throw new Error('must not be called')
      },
    },
  })
  assert.equal(
    host.collectElements(unboundApprovalEl, (el) => el.type === 'button').length,
    0,
    'bare call.approvalId without bound answerable approval must not render buttons',
  )

  // Mismatched sessionId, missing answerable, explicit answerable: false, or terminal status must omit approval buttons.
  const nonAnswerableApprovals = [
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-OTHER', status: 'pending', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'pending' },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', pending: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'pending', answerable: false },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'expired', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'resolved', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'allowed', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'rejected', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'canceled', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'cancelled', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'denied', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'completed', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'closed', answerable: true },
    // R4-2: explicit active allowlist rejects answered/approved/unknown in both status and state
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'answered', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'approved', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', state: 'answered', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', state: 'approved', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'pending', state: 'answered', answerable: true },
    { id: 'appr-77', callId: 'call-appr-1', sessionId: 'sess-A', status: 'archived', answerable: true },
  ]
  for (const approval of nonAnswerableApprovals) {
    const blockedApprovalEl = card.render({
      tool: 'mcp__workit__gmail_send',
      call: { name: 'mcp__workit__gmail_send', callId: 'call-appr-1' },
      sessionId: 'sess-A',
      approval,
      done: false,
      actions: {
        answerApproval() {
          throw new Error('must not be called for non-answerable or terminal approval')
        },
      },
    })
    assert.equal(
      host.collectElements(blockedApprovalEl, (el) => el.type === 'button').length,
      0,
      `approval ${JSON.stringify(approval)} must render 0 buttons`,
    )
  }

  // Real answerable host approval bound to exact (callId, sessionId) emits 'allow' and 'reject' (NEVER 'deny').
  const approvalAnswers = []
  const pendingEl = card.render({
    tool: 'mcp__workit__gmail_send',
    call: { name: 'mcp__workit__gmail_send', callId: 'call-appr-1' },
    sessionId: 'sess-A',
    approval: {
      id: 'appr-77',
      callId: 'call-appr-1',
      sessionId: 'sess-A',
      status: 'pending',
      answerable: true,
    },
    done: false,
    arg: makeStringOnlyGetter({ to: 'ops@example.com', subject: 'Release Notice' }),
    argValue: makeGetter({ to: 'ops@example.com', subject: 'Release Notice' }),
    actions: {
      answerApproval(id, choice) {
        approvalAnswers.push({ id, choice })
        return Promise.reject(new Error('simulated approval rejection'))
      },
    },
  })
  const allowBtn = host.collectElements(
    pendingEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'approve-write',
  )[0]
  const rejectBtn = host.collectElements(
    pendingEl,
    (el) => el.type === 'button' && el.props?.['data-workit-action'] === 'reject-write',
  )[0]
  assert.ok(allowBtn && rejectBtn, 'bound answerable host approval must render Allow and Reject buttons')
  allowBtn.props.onClick()
  rejectBtn.props.onClick()
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(approvalAnswers, [
    { id: 'appr-77', choice: 'allow' },
    { id: 'appr-77', choice: 'reject' },
  ])

  for (const activeApproval of [
    { id: 'appr-78', callId: 'call-appr-1', sessionId: 'sess-A', answerable: true },
    { id: 'appr-79', callId: 'call-appr-1', sessionId: 'sess-A', status: 'waiting', answerable: true },
    { id: 'appr-80', callId: 'call-appr-1', sessionId: 'sess-A', state: 'open', answerable: true },
  ]) {
    const activeEl = card.render({
      tool: 'mcp__workit__gmail_send',
      call: { name: 'mcp__workit__gmail_send', callId: 'call-appr-1' },
      sessionId: 'sess-A',
      approval: activeApproval,
      done: false,
      actions: { answerApproval() {} },
    })
    assert.equal(
      host.collectElements(activeEl, (el) => el.type === 'button').length,
      2,
      `active approval ${JSON.stringify(activeApproval)} must render Allow and Reject buttons`,
    )
  }

  // Finding 3: Affirmative success evidence required — empty, malformed, {}, unknown outcome,
  // dry_run: true with missing response, or done: false with outcome: 'applied' must NEVER show Executed!
  const nonExecutedCases = [
    { tool: 'mcp__workit__workit_apply', done: false, content: JSON.stringify({ outcome: 'applied', dry_run: false }), argValue: { op: 'docs.documents.batchUpdate', dry_run: false }, expectNot: 'Executed', expectHas: 'Running' },
    { tool: 'mcp__workit__workit_apply', done: true, content: '', argValue: { op: 'docs.documents.batchUpdate', dry_run: true }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: '{}', argValue: { op: 'docs.documents.batchUpdate', dry_run: false }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: '{malformed', argValue: { op: 'docs.documents.batchUpdate', dry_run: false }, expectNot: 'Executed', expectHas: 'Unverified' },
    // R3-2 + R4-1: strict affirmative live-write evidence (exact raw outcome === 'applied', boolean data.dry_run === false,
    // explicit boolean request dry_run === false; reject casing/whitespace, non-boolean/missing dry_run, negative/unrecognized outcomes)
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ dry_run: false, outcome: 'APPLIED' }), argValue: { op: 'docs.documents.batchUpdate', dry_run: false }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ dry_run: false, outcome: ' applied ' }), argValue: { op: 'docs.documents.batchUpdate', dry_run: false }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ dry_run: false, outcome: 'applied' }), argValue: { op: 'docs.documents.batchUpdate', dry_run: 'TRUE' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ dry_run: false, outcome: 'applied' }), argValue: { op: 'docs.documents.batchUpdate', dry_run: 1 }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ dry_run: false, outcome: 'applied' }), argValue: { op: 'docs.documents.batchUpdate' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ outcome: 'applied', dry_run: 'true' }), argValue: { op: 'docs.documents.batchUpdate' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ outcome: 'applied' }), argValue: { op: 'docs.documents.batchUpdate' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__workit_apply', done: true, content: JSON.stringify({ outcome: 'applied', dry_run: false }), argValue: { op: 'docs.documents.batchUpdate', dry_run: true }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__gmail_send', done: true, content: '', argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__gmail_send', done: true, content: '{}', argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__gmail_send', done: true, content: JSON.stringify({ sent: true }), argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__gmail_send', done: true, content: JSON.stringify({ outcome: 'not_sent', id: 'm' }), argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Failed' },
    { tool: 'mcp__workit__gmail_send', done: true, content: JSON.stringify({ outcome: 'failed', message_id: 'm' }), argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Failed' },
    { tool: 'mcp__workit__gmail_send', done: true, content: JSON.stringify({ outcome: 'cancelled', message_id: 'm' }), argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Failed' },
    { tool: 'mcp__workit__gmail_send', done: true, content: JSON.stringify({ outcome: 'queued', message_id: 'm' }), argValue: { to: 'team@example.com' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__calendar_create_event', done: true, content: '{}', argValue: { summary: 'Sync' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__calendar_create_event', done: true, content: JSON.stringify({ created: true }), argValue: { summary: 'Sync' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__calendar_create_event', done: true, content: JSON.stringify({ event_id: 'x' }), argValue: { summary: 'Sync' }, expectNot: 'Executed', expectHas: 'Unverified' },
    { tool: 'mcp__workit__calendar_create_event', done: true, content: JSON.stringify({ outcome: 'cancelled', event: { id: 'ev-1' } }), argValue: { summary: 'Sync' }, expectNot: 'Executed', expectHas: 'Failed' },
  ]
  for (const tc of nonExecutedCases) {
    const el = card.render({
      tool: tc.tool,
      call: { name: tc.tool, callId: `unv-${tc.tool}-${tc.done}`, isError: false },
      sessionId: 'sess-A',
      done: tc.done,
      argValue: makeGetter(tc.argValue),
      content: tc.content,
    })
    const txt = host.flattenText(el)
    assert.ok(!txt.includes(tc.expectNot), `${tc.tool} (done=${tc.done}, content=${tc.content}) must NOT show ${tc.expectNot}: ${txt}`)
    assert.ok(txt.includes(tc.expectHas), `${tc.tool} (done=${tc.done}, content=${tc.content}) must show ${tc.expectHas}: ${txt}`)
  }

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
        message: 'Provider returned {"client_secret":"sec-leak-probe"}',
      },
    }),
  })
  const appliedErrText = host.flattenText(appliedErrEl)
  assert.ok(appliedErrText.includes('Applied (Verify)'), 'outcome=applied + error must render Applied (Verify)')
  assert.ok(appliedErrText.includes('workit_read'), 'must display fixed reconciliation guidance')
  assert.ok(appliedErrText.includes('invalid_response'), 'must preserve safe machine error code')
  assert.ok(!appliedErrText.includes('sec-leak-probe'), 'must never leak error.message')
  assert.ok(!appliedErrText.includes('Failed'), 'outcome=applied must NEVER render Failed')

  // Finding 3c: uncertain outcome with call.isError: true takes precedence over Failed and never leaks error.message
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
        message: '{"client_secret":"sec-leak-probe"}',
      },
    }),
  })
  const uncertainText = host.flattenText(uncertainEl)
  assert.ok(uncertainText.includes('Uncertain'))
  assert.ok(uncertainText.includes('workit_read'))
  assert.ok(uncertainText.includes('timeout'))
  assert.ok(!uncertainText.includes('sec-leak-probe'))
  assert.ok(!uncertainText.includes('Failed'))
  assert.ok(!uncertainText.includes('Executed'))

  // Affirmative success on all 3 write tools renders Executed
  const applyOkEl = card.render({
    tool: 'mcp__workit__workit_apply',
    call: { name: 'mcp__workit__workit_apply', callId: 'call-apply-ok', isError: false },
    done: true,
    argValue: makeGetter({ op: 'docs.documents.batchUpdate', dry_run: false }),
    content: JSON.stringify({ op: 'docs.documents.batchUpdate', dry_run: false, outcome: 'applied', http_status: 200 }),
  })
  assert.ok(host.flattenText(applyOkEl).includes('Executed'))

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

  const calOkEl = card.render({
    tool: 'mcp__workit__calendar_create_event',
    call: { name: 'mcp__workit__calendar_create_event', callId: 'call-cal-ok', isError: false },
    done: true,
    argValue: makeGetter({ summary: 'Launch Review' }),
    content: JSON.stringify({ account: 'user@example.com', calendar_id: 'primary', event: { id: 'ev-42', summary: 'Launch Review' } }),
  })
  assert.ok(host.flattenText(calOkEl).includes('Executed'))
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
  // Finding 11: changed_spans uses real Go bounded array shape alongside edits_applied.
  const element1 = card.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-docx-1', isError: false },
    sessionId: 'sess-A',
    workspaceRoot: '/a',
    done: true,
    content: JSON.stringify({
      output_artifact_id: 'art-docx-A',
      filename: 'agreement-redlined.docx',
      author: 'Legal Team',
      changed_spans: [
        { type: 'del', id: '1', author: 'Legal Team', text: 'Net 60 days' },
        { type: 'ins', id: '2', author: 'Legal Team', text: 'Net 30 days' },
      ],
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

  // Finding 7 & 11: href/label use Google-host-validated URL, and edits_applied + preview span count render accurately.
  const text = host.flattenText(mountedTree)
  assert.ok(text.includes('agreement-redlined.docx'))
  assert.ok(text.includes('Legal Team'))
  assert.ok(text.includes('2 edits applied'), `must display applied edit count badge: ${text}`)
  assert.ok(text.includes('Preview spans: 2'), `must label bounded changed_spans array as preview: ${text}`)
  assert.ok(text.includes('- Net 60 days'))
  assert.ok(text.includes('+ Net 30 days'))

  // Numeric edits_applied + array changed_spans also renders cleanly.
  const numericEditsEl = card.render({
    tool: 'mcp__workit__workit_docx_track_replace',
    call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-docx-num', isError: false },
    sessionId: 'sess-num',
    done: true,
    content: JSON.stringify({
      output_artifact_id: 'art-docx-num',
      filename: 'brief.docx',
      edits_applied: 3,
      changed_spans: [{ type: 'del', text: 'Old' }, { type: 'ins', text: 'New' }],
    }),
  })
  const numericEditsText = host.flattenText(numericEditsEl)
  assert.ok(numericEditsText.includes('3 edits applied'))
  assert.ok(numericEditsText.includes('Preview spans: 2'))

  // Finding 3 (docx-diff): upload & fetch use neutral titles on failure/running/unverified (NEVER "Uploaded to Drive Failed"!).
  const failedUploadEl = card.render({
    tool: 'mcp__workit__workit_artifact_upload',
    call: { name: 'mcp__workit__workit_artifact_upload', callId: 'call-up-fail', isError: true },
    sessionId: 'sess-A',
    done: true,
    content: JSON.stringify({ error: { code: 'missing_scope', message: 'Denied' } }),
  })
  const failedUploadText = host.flattenText(failedUploadEl)
  assert.ok(failedUploadText.includes('Drive Upload'))
  assert.ok(failedUploadText.includes('Failed'))
  assert.ok(!failedUploadText.includes('Uploaded to Drive'), 'failed upload must NEVER say Uploaded to Drive')

  const failedFetchEl = card.render({
    tool: 'mcp__workit__workit_artifact_fetch',
    call: { name: 'mcp__workit__workit_artifact_fetch', callId: 'call-fetch-fail', isError: true },
    sessionId: 'sess-A',
    done: true,
    content: JSON.stringify({ error: { code: 'not_found', message: 'Missing' } }),
  })
  const failedFetchText = host.flattenText(failedFetchEl)
  assert.ok(failedFetchText.includes('Artifact Fetch'))
  assert.ok(!failedFetchText.includes('Document Staged'), 'failed fetch must NEVER say Document Staged')

  const okUploadEl = card.render({
    tool: 'mcp__workit__workit_artifact_upload',
    call: { name: 'mcp__workit__workit_artifact_upload', callId: 'call-up-ok', isError: false },
    sessionId: 'sess-A',
    done: true,
    content: JSON.stringify({ file_id: 'drive-file-1', name: 'final.docx', web_view_link: 'https://drive.google.com/file/d/drive-file-1/view' }),
  })
  assert.ok(host.flattenText(okUploadEl).includes('Uploaded to Drive'))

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
      file_id: 'f-ng-1',
      name: 'other.docx',
      web_view_link: 'https://evil.example/document/d/123',
    }),
  })
  assert.equal(host.collectElements(nonGoogleEl, (el) => el.type === 'a').length, 0)

  // Finding 9: Document actions slot requires a verified workspace/absolute binding (or explicit sessionId).
  // Session A was bound to workspaceRoot '/a':
  // - '/a/.workit/docs/agreement-redlined.docx' matches A's verified link.
  // - '/b/.workit/docs/agreement-redlined.docx' MUST return null EVEN BEFORE Session B records anything!
  const slot = host.activeSlots.get('sidebar.right.tab.document.actions:workit-doc-actions')
  assert.equal(
    slot.component({ absolutePath: '/b/.workit/docs/agreement-redlined.docx' }),
    null,
    'other-root /b/.workit/docs/... must return null BEFORE Session B records anything',
  )
  const verifiedRootActions = slot.component({
    absolutePath: '/a/.workit/docs/agreement-redlined.docx',
  })
  assert.ok(verifiedRootActions, 'verified exact absolutePath binding must render Google Docs link')
  const slotButtons = host.collectElements(verifiedRootActions, (el) => el.type === 'button')
  assert.equal(slotButtons.length, 0, 'broken Upload back to Drive button must not exist')
  const slotLinks = host.collectElements(verifiedRootActions, (el) => el.type === 'a')
  assert.equal(slotLinks.length, 1)
  assert.equal(slotLinks[0].props.href, 'https://docs.google.com/document/d/doc-A/edit')

  // Relative-only record (no workspaceRoot/absolutePath) must NEVER match an { absolutePath }-only slot call!
  host.renderTree(
    card.render({
      tool: 'mcp__workit__workit_docx_track_replace',
      call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-rel-only', isError: false },
      sessionId: 'sess-rel',
      done: true,
      content: JSON.stringify({
        output_artifact_id: 'art-rel-only',
        workspace_path: '.workit/docs/relative-only.docx',
        google_docs_url: 'https://docs.google.com/document/d/doc-rel/edit',
      }),
    }),
  )
  assert.equal(
    slot.component({ absolutePath: '/a/.workit/docs/relative-only.docx' }),
    null,
    'relative-only record without verified absolute binding must return null when slot has no sessionId',
  )
  assert.equal(
    slot.component({ absolutePath: '/b/.workit/docs/relative-only.docx' }),
    null,
    'relative-only record must return null for other-root path',
  )
  const explicitRelSession = slot.component({
    sessionId: 'sess-rel',
    absolutePath: '/a/.workit/docs/relative-only.docx',
  })
  assert.equal(
    host.collectElements(explicitRelSession, (el) => el.type === 'a')[0].props.href,
    'https://docs.google.com/document/d/doc-rel/edit',
  )

  // Unfinished or failed renders in Session B must NOT record metadata or pollute Session A.
  host.renderTree(
    card.render({
      tool: 'mcp__workit__workit_docx_track_replace',
      call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-B-err', isError: true },
      sessionId: 'sess-B',
      workspaceRoot: '/a',
      done: true,
      content: JSON.stringify({
        output_artifact_id: 'art-docx-B-err',
        workspace_path: '.workit/docs/agreement-redlined.docx',
        google_docs_url: 'https://docs.google.com/document/d/doc-B-err/edit',
      }),
    }),
  )
  const stillVerified = slot.component({
    absolutePath: '/a/.workit/docs/agreement-redlined.docx',
  })
  assert.ok(stillVerified, 'failed render in Session B must not create ambiguous entry')

  // Successful render of the SAME path in Session B (same root /a, no Google URL):
  // - Must NOT inherit Session A's Google URL.
  // - Slot with ONLY { absolutePath: '/a/...' } must return null (ambiguous across sessions A & B).
  host.renderTree(
    card.render({
      tool: 'mcp__workit__workit_docx_track_replace',
      call: { name: 'mcp__workit__workit_docx_track_replace', callId: 'call-B-ok', isError: false },
      sessionId: 'sess-B',
      workspaceRoot: '/a',
      done: true,
      content: JSON.stringify({
        output_artifact_id: 'art-docx-B',
        account: 'sender@example.com',
        workspace_path: '.workit/docs/agreement-redlined.docx',
      }),
    }),
  )
  assert.equal(
    slot.component({ absolutePath: '/a/.workit/docs/agreement-redlined.docx' }),
    null,
    'ambiguous same absolutePath across sessions A and B must return null when only absolutePath is given',
  )
  // Explicit sessionId disambiguates cleanly: A has link A (for /a), B has NO link (not A's link!).
  const actionsA = slot.component({
    sessionId: 'sess-A',
    absolutePath: '/a/.workit/docs/agreement-redlined.docx',
  })
  assert.equal(host.collectElements(actionsA, (el) => el.type === 'a')[0].props.href, 'https://docs.google.com/document/d/doc-A/edit')
  assert.equal(
    slot.component({
      sessionId: 'sess-B',
      absolutePath: '/a/.workit/docs/agreement-redlined.docx',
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
      workspaceRoot: '/a',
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
      absolutePath: '/a/.workit/docs/agreement-redlined.docx',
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
        from: { name: 'Test Sender', address: 'sender@contoso.example' },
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
  assert.ok(outlookText.includes('Test Sender <sender@contoso.example>'))
  assert.ok(outlookText.includes('2026-12-15 14:30 UTC'))
  assert.ok(outlookText.includes('Unread'), 'is_read: false must render Unread badge')

  // Finding 8 & 10b: m365_calendar_freebusy offset-free datetimes with time_zone: "UTC" must NOT shift under non-UTC TZ!
  const calCard = host.findCard('mcp__workit__m365_calendar_freebusy')
  const freeBusyEl = calCard.render({
    tool: 'mcp__workit__m365_calendar_freebusy',
    call: { name: 'mcp__workit__m365_calendar_freebusy', callId: 'fb-1', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'alice@contoso.example',
      schedules: [
        {
          schedule_id: 'sender@contoso.example',
          availability_view: '002200',
          schedule_items: [
            {
              status: 'busy',
              subject: 'Architecture Sync',
              start: { date_time: '2026-12-15T14:30:00', time_zone: 'UTC' },
              end: { date_time: '2026-12-15T15:00:00', time_zone: 'UTC' },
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
  assert.ok(fbText.includes('2026-12-15 14:30 UTC'), `offset-free UTC datetime must stay 14:30 UTC under any TZ: ${fbText}`)
  assert.ok(fbText.includes('2026-12-15 15:00 UTC'), `offset-free UTC end must stay 15:00 UTC under any TZ: ${fbText}`)
  assert.ok(!fbText.includes('17:30 UTC'), `must NOT shift 14:30 UTC to 17:30 UTC under America/Sao_Paulo: ${fbText}`)
  assert.ok(fbText.includes('busy'))
  assert.ok(fbText.includes('sender@contoso.example'))

  // Finding 8: M365 calendar events with named IANA zone (offset-free) and explicit offset
  const m365CalEl = calCard.render({
    tool: 'mcp__workit__m365_calendar_events',
    call: { name: 'mcp__workit__m365_calendar_events', callId: 'ev-tz-1', isError: false },
    done: true,
    content: JSON.stringify({
      account: 'alice@contoso.example',
      events: [
        {
          id: 'ev-ny',
          subject: 'Regional Briefing',
          start: { date_time: '2026-12-15T09:30:00', time_zone: 'America/New_York' },
          end: { date_time: '2026-12-15T10:30:00', time_zone: 'America/New_York' },
        },
        {
          id: 'ev-offset',
          subject: 'Offset Preserved',
          start: { date_time: '2026-12-15T11:30:00-03:00', time_zone: 'America/Sao_Paulo' },
          end: { date_time: '2026-12-15T12:00:00-03:00', time_zone: 'America/Sao_Paulo' },
        },
      ],
    }),
  })
  const m365CalText = host.flattenText(m365CalEl)
  assert.ok(m365CalText.includes('2026-12-15 09:30 America/New_York'), `named zone wall time must be preserved: ${m365CalText}`)
  assert.ok(m365CalText.includes('2026-12-15 14:30 UTC'), `explicit offset must convert accurately to UTC: ${m365CalText}`)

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

  // Finding 10: workit_describe exact-op detail and search envelopes render cleanly
  const describeCard = host.findCard('mcp__workit__workit_describe')
  const describeExactEl = describeCard.render({
    tool: 'mcp__workit__workit_describe',
    call: { name: 'mcp__workit__workit_describe', callId: 'wd-1', isError: false },
    done: true,
    content: JSON.stringify({
      kind: 'write',
      tool: 'workit_apply',
      op: 'docs.documents.batchUpdate',
      service: 'docs',
      description: 'Applies one or more updates to the document.',
      http_method: 'POST',
      required_params: ['documentId'],
      scopes: ['https://www.googleapis.com/auth/documents'],
      authorized: true,
      account: 'user@example.com',
    }),
  })
  const describeExactText = host.flattenText(describeExactEl)
  assert.ok(describeExactText.includes('Workit Describe: docs.documents.batchUpdate'))
  assert.ok(describeExactText.includes('Authorized'))
  assert.ok(describeExactText.includes('documentId'))

  const describeSearchEl = describeCard.render({
    tool: 'mcp__workit__workit_describe',
    call: { name: 'mcp__workit__workit_describe', callId: 'wd-2', isError: false },
    done: true,
    content: JSON.stringify({
      kind: 'read',
      total_matches: 2,
      operations: [
        {
          op: 'gmail.users.messages.list',
          kind: 'read',
          service: 'gmail',
          description: 'Lists the messages in the user mailbox.',
          required_params: [],
          authorized: true,
        },
        {
          op: 'drive.files.list',
          kind: 'read',
          service: 'drive',
          description: 'Lists files in Drive.',
          required_params: [],
          authorized: false,
        },
      ],
    }),
  })
  const describeSearchText = host.flattenText(describeSearchEl)
  assert.ok(describeSearchText.includes('2 ops'))
  assert.ok(describeSearchText.includes('gmail.users.messages.list'))
  assert.ok(describeSearchText.includes('drive.files.list'))
  assert.ok(describeSearchText.includes('Scope Needed'))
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

  // Finding 5: BOTH exact Go write restrictions (disabled_readonly_server & missing_write_scope)
  // force Read-Only even when write scopes like gmail.send are present, and readonly: false alone
  // NEVER grants Read-Write!
  for (const restriction of ['disabled_readonly_server', 'missing_write_scope']) {
    const serverRoEl = connCard.render({
      tool: 'mcp__workit__workit_connection_status',
      call: { name: 'mcp__workit__workit_connection_status', callId: `c-${restriction}`, isError: false },
      done: true,
      content: JSON.stringify({
        writes: restriction,
        connections: [
          {
            provider: 'google',
            account: 'writer@example.com',
            scopes: ['openid', 'https://www.googleapis.com/auth/gmail.send', 'https://www.googleapis.com/auth/drive.file'],
          },
        ],
      }),
    })
    const serverRoText = host.flattenText(serverRoEl)
    assert.ok(serverRoText.includes('Read-Only'), `server ${restriction} must force Read-Only`)
    assert.ok(!serverRoText.includes('Read-Write'), `server ${restriction} must hide Read-Write`)
  }

  const readonlyFalseNoScopesEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-ro-false', isError: false },
    done: true,
    content: JSON.stringify({
      connections: [
        {
          provider: 'google',
          account: 'id-only@example.com',
          readonly: false,
          scopes: ['openid', 'email'],
        },
      ],
    }),
  })
  const readonlyFalseText = host.flattenText(readonlyFalseNoScopesEl)
  assert.ok(!readonlyFalseText.includes('Read-Write'), 'readonly: false alone must NEVER infer Read-Write')

  // Finding 6: Real Go-shaped per-service doctor health maps aggregate accurately (never defaulting to ok!).
  const allMissingScopeEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-doc-miss', isError: false },
    done: true,
    content: JSON.stringify({
      google: {
        gmail: 'missing_scope',
        drive: 'missing_scope',
        calendar: 'missing_scope',
      },
      m365: 'not_connected',
      writes: 'missing_write_scope',
    }),
  })
  const allMissingText = host.flattenText(allMissingScopeEl)
  assert.ok(allMissingText.includes('Attention'), `failed doctor checks must show Attention: ${allMissingText}`)
  assert.ok(allMissingText.includes('missing_scope'))
  assert.ok(allMissingText.includes('gmail: missing_scope'))
  assert.ok(allMissingText.includes('drive: missing_scope'))
  assert.ok(allMissingText.includes('calendar: missing_scope'))
  assert.ok(!/\bok\b/i.test(allMissingText), `missing_scope doctor map must NEVER display ok: ${allMissingText}`)
  assert.ok(!allMissingText.includes('Healthy'))

  const mixedDoctorEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-doc-mixed', isError: false },
    done: true,
    content: JSON.stringify({
      google: { gmail: 'ok', drive: 'missing_scope', calendar: 'auth_error' },
      m365: { outlook: 'ok', calendar: 'unavailable' },
    }),
  })
  const mixedDoctorText = host.flattenText(mixedDoctorEl)
  assert.ok(mixedDoctorText.includes('Attention'))
  assert.ok(mixedDoctorText.includes('auth_error'))
  assert.ok(mixedDoctorText.includes('unavailable'))
  assert.ok(mixedDoctorText.includes('outlook: ok'))

  const emptyDoctorObjEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-doc-empty', isError: false },
    done: true,
    content: JSON.stringify({ google: {} }),
  })
  const emptyDoctorText = host.flattenText(emptyDoctorObjEl)
  assert.ok(emptyDoctorText.includes('unknown'), `empty doctor object must show unknown: ${emptyDoctorText}`)
  assert.ok(!/\bok\b/i.test(emptyDoctorText), `empty doctor object must NEVER default to ok: ${emptyDoctorText}`)

  const healthyDoctorEl = connCard.render({
    tool: 'mcp__workit__workit_connection_status',
    call: { name: 'mcp__workit__workit_connection_status', callId: 'c-doc-ok', isError: false },
    done: true,
    content: JSON.stringify({
      google: { gmail: 'ok', drive: 'ok', calendar: 'ok' },
    }),
  })
  const healthyDoctorText = host.flattenText(healthyDoctorEl)
  assert.ok(healthyDoctorText.includes('Healthy'))
  assert.ok(healthyDoctorText.includes('gmail: ok'))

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
