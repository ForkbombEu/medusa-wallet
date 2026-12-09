import { createRequire } from 'node:module'
import { describe, expect, it } from 'vitest'
import { ConfigError, DEFAULT_CONFIG, parseConfig } from '../src/config.js'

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
