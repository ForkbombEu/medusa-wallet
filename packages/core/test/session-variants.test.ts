import { describe, expect, it } from 'vitest'
import type { IssuerCase } from './support/capture-wallet.js'
import { representativeCases, SESSION_VARIANTS, variantsFor } from './support/session-variants.js'

function issuerCase(configurationId: string, overrides: Partial<IssuerCase> = {}): IssuerCase {
  return {
    issuerId: 'issuer',
    credentialIssuer: 'https://issuer.medusa.test',
    configurationId,
    configuration: { format: 'dc+sd-jwt', vct: 'urn:eudi:pid:1' },
    flow: 'pre_authorized_code',
    skipReason: undefined,
    issuerBehaviour: '{}',
    ...overrides,
  }
}

describe('session variants', () => {
  it('picks the first runnable pre-authorized PID configuration of each format', () => {
    const mdoc = { format: 'mso_mdoc', doctype: 'eu.europa.ec.eudi.pid.1' }
    const cases = [
      issuerCase('skipped', { skipReason: 'not yet' }),
      issuerCase('auth-code', { flow: 'authorization_code' }),
      issuerCase('degree', { configuration: { format: 'dc+sd-jwt', vct: 'urn:credimi:degree:1' } }),
      issuerCase('pid-sd-jwt'),
      issuerCase('pid-mdoc', { configuration: mdoc }),
      issuerCase('pid-sd-jwt-later'),
    ]

    expect(representativeCases(cases).map((representative) => representative.configurationId)).toEqual([
      'pid-sd-jwt',
      'pid-mdoc',
    ])
  })

  it('leaves out the default offer, which the base suite already runs', () => {
    const offers = SESSION_VARIANTS.filter((variant) => variant.options.offer_scheme)
    expect(offers).toHaveLength(5)
    expect(offers.map((variant) => variant.options)).not.toContainEqual({
      credential_offer_mode: 'credential_offer',
      offer_scheme: 'openid-credential-offer://',
    })
  })

  it('applies disclosure digest variants to SD-JWT VC only', () => {
    const digests = (format: string) => variantsFor(format).filter((variant) => variant.options.digest_algorithm)
    expect(digests('dc+sd-jwt')).toHaveLength(2)
    expect(digests('mso_mdoc')).toEqual([])
  })

  it('expects claims for every fixture in both formats', () => {
    for (const variant of SESSION_VARIANTS.filter((candidate) => candidate.options.fixture_id)) {
      expect(Object.keys(variant.claims ?? {})).toEqual(['dc+sd-jwt', 'mso_mdoc'])
    }
  })
})
