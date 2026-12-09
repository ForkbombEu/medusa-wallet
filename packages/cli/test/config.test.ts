import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ConfigError, DEFAULT_CONFIG, parseConfig } from '../src/config.js'
import type { Io } from '../src/io.js'
import { federationAnchorsFrom, loadConfig } from '../src/wallet.js'
import { runCli } from './support/run-cli.js'

const anchor = {
  entityId: 'https://anchor.example',
  jwks: { keys: [{ kty: 'EC', kid: 'k1', crv: 'P-256', x: 'x', y: 'y' }] },
}

describe('config', () => {
  it('defaults to the file of @medusa-wallet/config: the Credimi federation, checked, and its proxy', () => {
    const file = createRequire(import.meta.url)('@medusa-wallet/config/defaults.json')
    expect(DEFAULT_CONFIG).toEqual(file)
    expect(DEFAULT_CONFIG.federation.enabled).toBe(true)
    expect(DEFAULT_CONFIG.federation.trustAnchors.map(({ entityId }) => entityId)).toEqual([
      'https://federation.credimi.io',
    ])
    expect(DEFAULT_CONFIG.web.proxyUrl).toBe('https://it.proxy.credimi.io/')
  })

  it('keeps the default of each section a file leaves out, and replaces a section it gives as a whole', () => {
    expect(parseConfig({}, DEFAULT_CONFIG)).toEqual(DEFAULT_CONFIG)
    expect(parseConfig({ federation: { trustAnchors: [anchor] } }, DEFAULT_CONFIG)).toEqual({
      federation: { enabled: true, trustAnchors: [anchor] },
      web: DEFAULT_CONFIG.web,
    })
    expect(parseConfig({ federation: { enabled: false, trustAnchors: [] } }, DEFAULT_CONFIG).federation).toEqual({
      enabled: false,
      trustAnchors: [],
    })
  })

  it.each([
    [[], 'a config is a JSON object'],
    [{ proxy: 'x' }, 'the config has an unknown setting "proxy"'],
    [{ federation: true }, '"federation" must be an object'],
    [{ federation: { enabled: true } }, '"federation.trustAnchors" must be an array of anchors'],
    [{ federation: { enabled: 'yes', trustAnchors: [] } }, '"federation.enabled" must be true or false'],
    [{ federation: { trustAnchors: [], anchors: [] } }, '"federation" has an unknown setting "anchors"'],
    [
      { federation: { trustAnchors: [{ ...anchor, entityId: 'http://anchor.example' }] } },
      '"federation.trustAnchors[0]": http://anchor.example is not an https URL',
    ],
    [{ web: { proxyUrl: 1 } }, '"web.proxyUrl" must be a string'],
  ])('refuses %j', (value, message) => {
    expect(() => parseConfig(value, DEFAULT_CONFIG)).toThrow(ConfigError)
    expect(() => parseConfig(value, DEFAULT_CONFIG)).toThrow(message)
  })

  it('accepts a plain-http anchor with insecure http, and needs every section without a base', () => {
    const insecure = { federation: { trustAnchors: [{ ...anchor, entityId: 'http://localhost:9000' }] } }
    expect(parseConfig(insecure, DEFAULT_CONFIG, { allowInsecureHttp: true }).federation.trustAnchors).toHaveLength(1)
    expect(() => parseConfig({ web: DEFAULT_CONFIG.web }, undefined)).toThrow('the config has no "federation"')
  })
})

describe('config file', () => {
  let dir: string
  let file: string
  let jwksFile: string
  let env: Record<string, string>
  const io = (vars: Record<string, string> = {}) => ({ env: vars }) as unknown as Io
  const other = { ...anchor, entityId: 'https://other.example' }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-config-'))
    file = join(dir, 'config.json')
    jwksFile = join(dir, 'jwks.json')
    await writeFile(jwksFile, JSON.stringify(other.jwks))
    env = { MEDUSA_WALLET_DIR: dir, MEDUSA_WALLET_KEY: 'secret' }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('is the defaults without one, else --config-file, else MEDUSA_WALLET_CONFIG', async () => {
    await writeFile(file, JSON.stringify({ federation: { trustAnchors: [anchor] } }))
    const fromFile = { federation: { enabled: true, trustAnchors: [anchor] }, web: DEFAULT_CONFIG.web }

    expect(await loadConfig(io(), {})).toBe(DEFAULT_CONFIG)
    expect(await loadConfig(io({ MEDUSA_WALLET_CONFIG: '' }), {})).toBe(DEFAULT_CONFIG)
    expect(await loadConfig(io({ MEDUSA_WALLET_CONFIG: file }), {})).toEqual(fromFile)
    expect(await loadConfig(io({ MEDUSA_WALLET_CONFIG: join(dir, 'none.json') }), { configFile: file })).toEqual(
      fromFile,
    )
  })

  it('gives the anchors unless a flag decides: --no-federation, then --trust-anchor, replacing them whole', async () => {
    const config = parseConfig({ federation: { trustAnchors: [anchor] } }, DEFAULT_CONFIG)
    const off = parseConfig({ federation: { enabled: false, trustAnchors: [anchor] } }, DEFAULT_CONFIG)

    expect(await federationAnchorsFrom({}, { config })).toEqual([anchor])
    expect(await federationAnchorsFrom({}, { config: off })).toEqual([])
    expect(await federationAnchorsFrom({ federation: false }, { config })).toEqual([])
    expect(await federationAnchorsFrom({ trustAnchor: [`${other.entityId}=${jwksFile}`] }, { config: off })).toEqual([
      other,
    ])
  })

  it('opens the wallet with a config file that turns the check off', async () => {
    await writeFile(file, JSON.stringify({ federation: { enabled: false, trustAnchors: [] } }))
    expect(await runCli(['--config-file', file, 'credentials', 'list'], env)).toEqual({
      code: 0,
      stdout: '[]\n',
      stderr: '',
    })
  })

  it.each([
    ['{nope', /^error: config .*config\.json: cannot read a JSON config: /],
    [JSON.stringify({ federation: { trustAnchors: 'none' } }), /"federation\.trustAnchors" must be an array/],
    [
      JSON.stringify({ federation: { trustAnchors: [{ ...anchor, entityId: 'http://a.example' }] } }),
      /not an https URL/,
    ],
  ])('refuses %s as a usage error', async (content, message) => {
    await writeFile(file, content)
    const result = await runCli(['credentials', 'list'], { ...env, MEDUSA_WALLET_CONFIG: file })
    expect(result.code).toBe(2)
    expect(result.stdout).toBe('')
    expect(result.stderr).toMatch(message)
  })

  it('refuses a config file that does not exist as a usage error', async () => {
    const result = await runCli(['--config-file', join(dir, 'none.json'), 'credentials', 'list'], env)
    expect(result.code).toBe(2)
    expect(result.stderr).toMatch(/^error: config .*none\.json: cannot read a JSON config: ENOENT/)
  })
})
