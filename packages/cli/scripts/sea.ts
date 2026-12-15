/**
 * Builds the CLI as one Node.js single executable application (SEA): esbuild bundles `src/bin.ts` and everything it
 * imports into one CommonJS file, then `node --build-sea` (Node.js 25.5 and later) copies the running Node.js binary
 * with that file inside. The executable runs on the same OS and architecture as the Node.js that built it.
 *
 *   tsx scripts/sea.ts            bundle and build `dist/sea/medusa-wallet-<os>-<arch>`
 *   tsx scripts/sea.ts --bundle   bundle only, `dist/sea/medusa-wallet.cjs`
 */
import { execFileSync } from 'node:child_process'
import { mkdir, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const SEA_DIR = join(packageDir, 'dist', 'sea')
export const BUNDLE = join(SEA_DIR, 'medusa-wallet.cjs')

// The executable's name for this OS and architecture, e.g. `medusa-wallet-linux-x64`.
export const executableName = (platform: string = process.platform, arch: string = process.arch) =>
  `medusa-wallet-${platform}-${arch}`

// `src/bin.ts` awaits at the top level, which CommonJS cannot. A SEA's `process.argv` is `[executable, executable,
// ...args]`, as `node bin.js ...args` gives, so the arguments start at 2 either way.
const ENTRY = `
import { run } from './index.ts'
run(process.argv.slice(2)).then((code) => {
  process.exitCode = code
})
`

// Runs before the bundled code.
// - `import.meta.url` for the few modules that read it: CommonJS has none.
// - Node.js hides the `punycode` (DEP0040) and `new Buffer()` (DEP0005) deprecation warnings when the caller is inside
//   node_modules; bundled, every module is outside it, so `whatwg-url` and `tr46` (under node-fetch 2) would print
//   DEP0040 on every run. Only those two are dropped, as running from node_modules drops them: stderr is part of the
//   CLI's output contract.
const PRELUDE = `var IMPORT_META_URL = require('node:url').pathToFileURL(__filename).href;
(() => {
  const emitWarning = process.emitWarning;
  process.emitWarning = function (warning, ...rest) {
    const code = rest[0] !== null && typeof rest[0] === 'object' ? rest[0].code : rest[1];
    if (code === 'DEP0040' || code === 'DEP0005') return;
    return Reflect.apply(emitWarning, this, [warning, ...rest]);
  };
})();`

/**
 * Bundles the CLI into one CommonJS file. Optional native accelerators are left out: `ws` and `cbor-x` load them
 * inside a try and fall back to JavaScript, and a SEA can only require Node.js built-ins anyway.
 */
export async function bundle(outfile: string = BUNDLE): Promise<void> {
  await mkdir(dirname(outfile), { recursive: true })
  const result = await build({
    stdin: { contents: ENTRY, resolveDir: join(packageDir, 'src'), sourcefile: 'sea-entry.ts', loader: 'ts' },
    outfile,
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node22.13',
    // Workspace packages resolve to their TypeScript sources, as in development: no `tsc --build` needed first.
    conditions: ['medusa-source'],
    // Credo resolves its services by class through tsyringe and reflect-metadata: keep class and function names.
    keepNames: true,
    external: ['bufferutil', 'utf-8-validate', 'cbor-extract'],
    define: { 'import.meta.url': 'IMPORT_META_URL' },
    banner: { js: PRELUDE },
    logLevel: 'warning',
    legalComments: 'none',
  })
  if (result.errors.length > 0) throw new Error('esbuild failed')
}

/** Builds the single executable from the bundle with the running Node.js, and returns its path. */
export async function buildExecutable(): Promise<string> {
  const output = join(SEA_DIR, executableName())
  const config = join(SEA_DIR, 'sea-config.json')
  await rm(output, { force: true })
  await writeFile(
    config,
    `${JSON.stringify({ main: BUNDLE, output, disableExperimentalSEAWarning: true, useSnapshot: false, useCodeCache: false }, null, 2)}\n`,
  )
  execFileSync(process.execPath, ['--build-sea', config], { stdio: 'inherit' })
  return output
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await bundle()
  if (!process.argv.includes('--bundle')) process.stdout.write(`${await buildExecutable()}\n`)
}
