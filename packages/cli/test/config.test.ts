import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ConfigError, DEFAULT_CONFIG, parseConfig } from '../src/config.js'
import type { Io } from '../src/io.js'
import { federationAnchorsFrom, loadConfig, strictModeFrom, walletProviderFrom } from '../src/wallet.js'
import { selfSignedCertificate } from './support/certificate.js'
import { runCli } from './support/run-cli.js'

const anchor = {
  entityId: 'https://anchor.example',
  jwks: { keys: [{ kty: 'EC', kid: 'k1', crv: 'P-256', x: 'x', y: 'y' }] },
}

// A Verifier Attestation issuer's public key, as capture-wallet publishes it.
const ATTESTER_KEY = {
  kty: 'EC',
  crv: 'P-256',
  kid: 'attester-1',
  x: '2ldSq_sTWJLaPGrL4qQxw6GUFvlLFZMO8TdhYvam86I',
  y: 'k6MOL1nQaXAVqFkgpJEf5irtNRwTHE85NU3YQ0HShEo',
}

const PROVIDER = 'https://provider.example/key-attestation'

describe('config', () => {
  it('defaults to the file of @medusa-wallet/config: the Credimi federation, checked, and its proxy', () => {
    const file = createRequire(import.meta.url)('@medusa-wallet/config/defaults.json')
    expect(DEFAULT_CONFIG).toEqual(file)
    expect(DEFAULT_CONFIG.federation.enabled).toBe(true)
    expect(DEFAULT_CONFIG.federation.trustAnchors.map(({ entityId }) => entityId)).toEqual([
      'https://federation.credimi.io',
    ])
    expect(DEFAULT_CONFIG.web.proxyUrl).toBe('https://it.proxy.credimi.io/')
    // Warnings and errors are shown; strict mode is off, and covers status once turned on.
    expect(DEFAULT_CONFIG.findings).toEqual({ level: 'warning' })
    expect(DEFAULT_CONFIG.strict).toEqual({ enabled: false, areas: ['status'] })
    // request_uri_method=post sends everything OpenID4VP 1.0 §5.10.1 has the wallet send, and no scope maps to a DCQL
    // query: a request by scope is invalid_scope.
    expect(DEFAULT_CONFIG.presentation).toEqual({
      requestUriPost: { walletMetadata: true, walletNonce: true, encryption: true },
      scopes: {},
    })
    // No verifier trust anchors: x509 chains are reported as not validated. No trusted client ids, no attesters.
    expect(DEFAULT_CONFIG.verifier).toEqual({ trustAnchors: [], trustedClientIds: [], attesters: [] })
    // No issuer trust anchors: received credentials are not reported against any.
    expect(DEFAULT_CONFIG.issuer).toEqual({ trustAnchors: [] })
  })

  it('reads issuer trust anchors, and keeps none for a file written before they existed', () => {
    const certificate = selfSignedCertificate()
    expect(parseConfig({ issuer: { trustAnchors: [certificate] } }, DEFAULT_CONFIG)).toEqual({
      ...DEFAULT_CONFIG,
      issuer: { trustAnchors: [certificate] },
    })
    const { issuer: _, ...older } = DEFAULT_CONFIG
    expect(parseConfig(older, undefined).issuer).toEqual({ trustAnchors: [] })
  })

  it('reads verifier trust anchors, and keeps none for a file written before they existed', () => {
    const certificate = selfSignedCertificate()
    expect(parseConfig({ verifier: { trustAnchors: [certificate] } }, DEFAULT_CONFIG)).toEqual({
      ...DEFAULT_CONFIG,
      verifier: { trustAnchors: [certificate], trustedClientIds: [], attesters: [] },
    })
    const { verifier: _, ...older } = DEFAULT_CONFIG
    expect(parseConfig(older, undefined).verifier).toEqual({ trustAnchors: [], trustedClientIds: [], attesters: [] })
  })

  it('reads verifier trusted client ids, none for a file written before they existed', () => {
    const trustedClientIds = ['x509_san_dns:verifier.example', 'x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk']
    expect(parseConfig({ verifier: { trustAnchors: [], trustedClientIds } }, DEFAULT_CONFIG).verifier).toEqual({
      trustAnchors: [],
      trustedClientIds,
      attesters: [],
    })
  })

  it('reads Verifier Attestation issuers with their keys, none for a file written before they existed', () => {
    const attesters = [{ issuer: 'https://attester.example', jwks: { keys: [ATTESTER_KEY] } }]
    expect(parseConfig({ verifier: { trustAnchors: [], attesters } }, DEFAULT_CONFIG).verifier).toEqual({
      trustAnchors: [],
      trustedClientIds: [],
      attesters,
    })
  })

  it('reads what request_uri_method=post sends, each part on unless set to false', () => {
    expect(
      parseConfig({ presentation: { requestUriPost: { walletNonce: false } } }, DEFAULT_CONFIG).presentation,
    ).toEqual({ requestUriPost: { walletMetadata: true, walletNonce: false, encryption: true }, scopes: {} })
    expect(parseConfig({ presentation: {} }, DEFAULT_CONFIG).presentation).toEqual(DEFAULT_CONFIG.presentation)
  })

  it('maps OpenID4VP scopes to DCQL queries, and reads a config without them', () => {
    const query = { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:eudi:pid:1'] } }] }
    expect(parseConfig({ presentation: { scopes: { pid: query } } }, DEFAULT_CONFIG).presentation).toEqual({
      requestUriPost: { walletMetadata: true, walletNonce: true, encryption: true },
      scopes: { pid: query },
    })
    const { presentation: _, ...older } = DEFAULT_CONFIG
    expect(parseConfig(older, undefined).presentation).toEqual(DEFAULT_CONFIG.presentation)
  })

  it('keeps the default of each section a file leaves out, and replaces a section it gives as a whole', () => {
    expect(parseConfig({}, DEFAULT_CONFIG)).toEqual(DEFAULT_CONFIG)
    expect(parseConfig({ federation: { trustAnchors: [anchor] } }, DEFAULT_CONFIG)).toEqual({
      federation: { enabled: true, trustAnchors: [anchor] },
      issuer: DEFAULT_CONFIG.issuer,
      verifier: DEFAULT_CONFIG.verifier,
      keyAttestation: DEFAULT_CONFIG.keyAttestation,
      web: DEFAULT_CONFIG.web,
      findings: DEFAULT_CONFIG.findings,
      strict: DEFAULT_CONFIG.strict,
      presentation: DEFAULT_CONFIG.presentation,
    })
    expect(parseConfig({ strict: { enabled: true, areas: ['trust', 'status', 'trust'] } }, DEFAULT_CONFIG)).toEqual({
      ...DEFAULT_CONFIG,
      strict: { enabled: true, areas: ['trust', 'status'] },
    })
    expect(parseConfig({ findings: { level: 'info' } }, DEFAULT_CONFIG)).toEqual({
      ...DEFAULT_CONFIG,
      findings: { level: 'info' },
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
    [{ verifier: { trustAnchors: 'x' } }, '"verifier.trustAnchors" must be an array of PEM or base64 DER certificates'],
    [{ verifier: { trustAnchors: ['nope'] } }, '"verifier.trustAnchors[0]": not a PEM or base64 DER certificate'],
    [{ verifier: { anchors: [] } }, '"verifier" has an unknown setting "anchors"'],
    [{ issuer: [] }, '"issuer" must be an object'],
    [{ issuer: {} }, '"issuer.trustAnchors" must be an array of PEM or base64 DER certificates'],
    [{ issuer: { trustAnchors: ['nope'] } }, '"issuer.trustAnchors[0]": not a PEM or base64 DER certificate'],
    [{ issuer: { trustAnchors: [], anchors: [] } }, '"issuer" has an unknown setting "anchors"'],
    [
      { verifier: { trustAnchors: [], trustedClientIds: 'x' } },
      '"verifier.trustedClientIds" must be an array of client ids',
    ],
    [
      { verifier: { trustAnchors: [], trustedClientIds: ['redirect_uri:https://verifier.example/cb'] } },
      '"verifier.trustedClientIds[0]": a redirect_uri client id cannot be trusted',
    ],
    [
      { verifier: { trustAnchors: [], trustedClientIds: ['verifier.example'] } },
      '"verifier.trustedClientIds[0]": no client identifier prefix medusa can trust',
    ],
    [{ verifier: { trustAnchors: [], attesters: {} } }, '"verifier.attesters" must be an array of attesters'],
    [
      { verifier: { trustAnchors: [], attesters: [{ issuer: 'https://attester.example', jwks: { keys: [] } }] } },
      '"verifier.attesters[0]": the JWKS of https://attester.example has no keys',
    ],
    [
      {
        verifier: {
          trustAnchors: [],
          attesters: [{ issuer: 'https://attester.example', jwks: { keys: [{ ...ATTESTER_KEY, d: 'x' }] } }],
        },
      },
      '"verifier.attesters[0]": the JWKS of https://attester.example: key 0 holds private key material',
    ],
    [
      {
        verifier: {
          trustAnchors: [],
          attesters: [
            { issuer: 'https://attester.example', jwks: { keys: [ATTESTER_KEY] } },
            { issuer: 'https://attester.example', jwks: { keys: [ATTESTER_KEY] } },
          ],
        },
      },
      '"verifier.attesters[1]": https://attester.example is listed twice',
    ],
    [{ keyAttestation: [] }, '"keyAttestation" must be an object'],
    [{ keyAttestation: { walletProvider: null, url: 'x' } }, '"keyAttestation" has an unknown setting "url"'],
    [
      { keyAttestation: { walletProviders: 'x', walletProvider: null } },
      '"keyAttestation.walletProviders" must be an array of URLs',
    ],
    [
      { keyAttestation: { walletProviders: ['http://provider.example/'], walletProvider: null } },
      '"keyAttestation.walletProviders[0]": http://provider.example/ is not an https URL',
    ],
    [
      { keyAttestation: { walletProviders: [PROVIDER, PROVIDER], walletProvider: PROVIDER } },
      `"keyAttestation.walletProviders[1]": ${PROVIDER} is listed twice`,
    ],
    [{ keyAttestation: { walletProviders: [PROVIDER] } }, '"keyAttestation.walletProvider" must be one of'],
    [
      { keyAttestation: { walletProviders: [], walletProvider: PROVIDER } },
      '"keyAttestation.walletProvider" must be one of "keyAttestation.walletProviders", or null',
    ],
    [{ federation: { enabled: true } }, '"federation.trustAnchors" must be an array of anchors'],
    [{ federation: { enabled: 'yes', trustAnchors: [] } }, '"federation.enabled" must be true or false'],
    [{ federation: { trustAnchors: [], anchors: [] } }, '"federation" has an unknown setting "anchors"'],
    [
      { federation: { trustAnchors: [{ ...anchor, entityId: 'http://anchor.example' }] } },
      '"federation.trustAnchors[0]": http://anchor.example is not an https URL',
    ],
    [{ web: { proxyUrl: 1 } }, '"web.proxyUrl" must be a string'],
    [{ presentation: { scopes: [] } }, '"presentation.scopes" must map each scope to a DCQL query'],
    [{ presentation: { scopes: { pid: {} } } }, '"presentation.scopes.pid" must be a DCQL query'],
    [{ presentation: { queries: {} } }, '"presentation" has an unknown setting "queries"'],
    [{ findings: 'warning' }, '"findings" must be an object'],
    [{ findings: {} }, '"findings.level" must be one of "info", "warning", "error"'],
    [{ findings: { level: 'debug' } }, '"findings.level" must be one of "info", "warning", "error"'],
    [{ findings: { level: 'info', show: true } }, '"findings" has an unknown setting "show"'],
    [{ strict: true }, '"strict" must be an object'],
    [{ strict: { areas: [] } }, '"strict.enabled" must be true or false'],
    [{ strict: { enabled: true } }, '"strict.areas" must be an array of "status", "trust", "issuance", "presentation"'],
    [{ strict: { enabled: true, areas: ['federation'] } }, '"strict.areas" must be an array of'],
    [{ strict: { enabled: true, areas: [], level: 'error' } }, '"strict" has an unknown setting "level"'],
    [{ presentation: [] }, '"presentation" must be an object'],
    [{ presentation: { post: {} } }, '"presentation" has an unknown setting "post"'],
    [{ presentation: { requestUriPost: true } }, '"presentation.requestUriPost" must be an object'],
    [
      { presentation: { requestUriPost: { walletNonce: 'no' } } },
      '"presentation.requestUriPost.walletNonce" must be true or false',
    ],
    [
      { presentation: { requestUriPost: { issuer: false } } },
      '"presentation.requestUriPost" has an unknown setting "issuer"',
    ],
    // Status enforcement was folded into strict mode; the old section says where it went.
    [
      { status: { enforce: true } },
      '"status" is no longer a setting: status enforcement is strict mode for the area "status"',
    ],
  ])('refuses %j', (value, message) => {
    expect(() => parseConfig(value, DEFAULT_CONFIG)).toThrow(ConfigError)
    expect(() => parseConfig(value, DEFAULT_CONFIG)).toThrow(message)
  })

  it('takes strict mode on or off from --strict and --no-strict over the config, its areas from the config', () => {
    const config = parseConfig({ strict: { enabled: false, areas: ['trust', 'presentation'] } }, DEFAULT_CONFIG)
    expect(strictModeFrom({}, config)).toEqual({ enabled: false, areas: ['trust', 'presentation'] })
    expect(strictModeFrom({ strict: true }, config)).toEqual({ enabled: true, areas: ['trust', 'presentation'] })
    const on = parseConfig({ strict: { enabled: true, areas: ['status'] } }, DEFAULT_CONFIG)
    expect(strictModeFrom({ strict: false }, on)).toEqual({ enabled: false, areas: ['status'] })
    expect(strictModeFrom({}, on)).toEqual({ enabled: true, areas: ['status'] })
  })

  it('has the EUDI wallet provider attest keys by default, and medusa itself for a config without the section', () => {
    const eudi = 'https://wallet-provider.eudiw.dev/key-attestation/jwk-set'
    expect(DEFAULT_CONFIG.keyAttestation).toEqual({ walletProviders: [eudi], walletProvider: eudi })
    const { keyAttestation: _, ...older } = DEFAULT_CONFIG
    expect(parseConfig(older, undefined).keyAttestation).toEqual({ walletProviders: [], walletProvider: null })
    expect(parseConfig({ keyAttestation: { walletProvider: null } }, DEFAULT_CONFIG).keyAttestation).toEqual({
      walletProviders: [],
      walletProvider: null,
    })
  })

  it('takes the wallet provider from --wallet-provider and --no-wallet-provider over the config', () => {
    const chosen = { keyAttestation: { walletProviders: [PROVIDER], walletProvider: PROVIDER } }
    const config = parseConfig(chosen, DEFAULT_CONFIG)
    expect(walletProviderFrom({}, { config })).toBe(PROVIDER)
    expect(walletProviderFrom({ walletProvider: false }, { config })).toBeUndefined()
    expect(walletProviderFrom({ walletProvider: 'https://other.example/' }, { config })).toBe('https://other.example/')
    const own = parseConfig({ keyAttestation: { walletProvider: null } }, DEFAULT_CONFIG)
    expect(walletProviderFrom({}, { config: own })).toBeUndefined()
    const plain = { walletProvider: 'http://localhost:8080/' }
    expect(() => walletProviderFrom(plain, { config })).toThrow('--wallet-provider: http://localhost:8080/ is not an')
    expect(walletProviderFrom(plain, { config, allowInsecureHttp: true })).toBe('http://localhost:8080/')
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
    file = join(dir, 'user.json')
    jwksFile = join(dir, 'jwks.json')
    await writeFile(jwksFile, JSON.stringify(other.jwks))
    env = { MEDUSA_WALLET_DIR: dir }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('reads one file: --config-file, else MEDUSA_WALLET_CONFIG, else <wallet-dir>/config.json, else none', async () => {
    const walletDirFile = join(dir, 'config.json')
    const envFile = join(dir, 'env.json')
    const config = (trustAnchors: unknown[]) => ({ federation: { trustAnchors } })
    await writeFile(file, JSON.stringify(config([anchor])))
    await writeFile(envFile, JSON.stringify(config([other])))
    const parsed = (trustAnchors: unknown[]) => ({
      federation: { enabled: true, trustAnchors },
      issuer: DEFAULT_CONFIG.issuer,
      verifier: DEFAULT_CONFIG.verifier,
      keyAttestation: DEFAULT_CONFIG.keyAttestation,
      web: DEFAULT_CONFIG.web,
      findings: DEFAULT_CONFIG.findings,
      strict: DEFAULT_CONFIG.strict,
      presentation: DEFAULT_CONFIG.presentation,
    })
    const vars = { MEDUSA_WALLET_DIR: dir }

    // No file in the wallet dir: the defaults, and no file named.
    expect(await loadConfig(io(vars), {})).toEqual({ config: DEFAULT_CONFIG })
    expect(await loadConfig(io({ ...vars, MEDUSA_WALLET_CONFIG: '' }), {})).toEqual({ config: DEFAULT_CONFIG })

    await writeFile(walletDirFile, JSON.stringify(config([])))
    expect(await loadConfig(io(vars), {})).toEqual({ config: parsed([]), file: walletDirFile })
    expect(await loadConfig(io({ ...vars, MEDUSA_WALLET_CONFIG: envFile }), {})).toEqual({
      config: parsed([other]),
      file: envFile,
    })
    expect(await loadConfig(io({ ...vars, MEDUSA_WALLET_CONFIG: envFile }), { configFile: file })).toEqual({
      config: parsed([anchor]),
      file,
    })
    // --wallet-dir moves the file looked for with it.
    expect(await loadConfig(io(), { walletDir: join(dir, 'elsewhere') })).toEqual({ config: DEFAULT_CONFIG })
  })

  it('never merges files: the one read replaces the default sections, the others are not read', async () => {
    await writeFile(join(dir, 'config.json'), JSON.stringify({ web: { proxyUrl: 'https://wallet-dir.example/' } }))
    await writeFile(file, JSON.stringify({ federation: { trustAnchors: [anchor] } }))

    const { config } = await loadConfig(io({ MEDUSA_WALLET_DIR: dir }), { configFile: file })
    expect(config).toEqual({
      federation: { enabled: true, trustAnchors: [anchor] },
      issuer: DEFAULT_CONFIG.issuer,
      verifier: DEFAULT_CONFIG.verifier,
      keyAttestation: DEFAULT_CONFIG.keyAttestation,
      web: DEFAULT_CONFIG.web,
      findings: DEFAULT_CONFIG.findings,
      strict: DEFAULT_CONFIG.strict,
      presentation: DEFAULT_CONFIG.presentation,
    })
  })

  it('names the file it read on stderr, before the result; nothing with the defaults only', async () => {
    expect(await runCli(['credentials', 'list'], env)).toEqual({ code: 0, stdout: '[]\n', stderr: '' })

    const walletDirFile = join(dir, 'config.json')
    await writeFile(walletDirFile, JSON.stringify({ federation: { enabled: false, trustAnchors: [] } }))
    expect(await runCli(['credentials', 'list'], env)).toEqual({
      code: 0,
      stdout: '[]\n',
      stderr: `config: ${walletDirFile}\n`,
    })
  })

  it('refuses an invalid <wallet-dir>/config.json as a usage error', async () => {
    await writeFile(join(dir, 'config.json'), JSON.stringify({ federation: { trustAnchors: 'none' } }))
    const result = await runCli(['credentials', 'list'], env)
    expect(result).toEqual({
      code: 2,
      stdout: '',
      stderr: `error: config ${join(dir, 'config.json')}: "federation.trustAnchors" must be an array of anchors\n`,
    })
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
      stderr: `config: ${file}\n`,
    })
  })

  it('opens the wallet with issuer trust anchors from the config file', async () => {
    await writeFile(file, JSON.stringify({ issuer: { trustAnchors: [selfSignedCertificate()] } }))
    expect(await runCli(['--config-file', file, 'credentials', 'list'], env)).toEqual({
      code: 0,
      stdout: '[]\n',
      stderr: `config: ${file}\n`,
    })
  })

  it.each([
    ['{nope', /^error: config .*user\.json: cannot read a JSON config: /],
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
