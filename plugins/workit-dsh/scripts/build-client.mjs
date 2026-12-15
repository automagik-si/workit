import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const pluginRoot = path.resolve(__dirname, '..')
const outputPath = path.join(pluginRoot, 'client.js')
const checkOnly = process.argv.includes('--check')

function wrapClassicModule(bundledCjs) {
  const normalized = bundledCjs.replace(/\r\n/g, '\n').trimEnd()
  return [
    'window.__ModuleLoader__.load({',
    "  id: '@automagik/workit-dsh',",
    '  factory: (require) => {',
    '    const module = { exports: {} }',
    normalized,
    "    return Object.defineProperty({ ...module.exports }, Symbol.toStringTag, { value: 'Module' })",
    '  },',
    '})',
    '',
  ].join('\n')
}

async function main() {
  const result = await esbuild.build({
    entryPoints: ['src/client/index.js'],
    bundle: true,
    format: 'cjs',
    platform: 'browser',
    target: 'es2022',
    external: [
      'react',
      'react-dom',
      '@deepseek-ai/dsh-client-ui-primitives',
      '@automagik/bots-dsh/client',
    ],
    treeShaking: false,
    charset: 'utf8',
    absWorkingDir: pluginRoot,
    write: false,
  })

  if (!result.outputFiles || result.outputFiles.length !== 1) {
    throw new Error('esbuild did not produce a single client bundle output')
  }

  const wrapped = wrapClassicModule(result.outputFiles[0].text)

  if (checkOnly) {
    let existing = ''
    try {
      existing = await readFile(outputPath, 'utf8')
    } catch {
      console.error(`Missing built bundle: ${path.relative(pluginRoot, outputPath)}`)
      process.exitCode = 1
      return
    }
    if (existing !== wrapped) {
      console.error('client.js is out of date. Run: npm run build:client')
      process.exitCode = 1
      return
    }
    console.log('client.js is up to date.')
    return
  }

  await writeFile(outputPath, wrapped, 'utf8')
  console.log(`Built ${path.relative(pluginRoot, outputPath)} (${Buffer.byteLength(wrapped, 'utf8')} bytes)`)
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err))
  process.exitCode = 1
})
