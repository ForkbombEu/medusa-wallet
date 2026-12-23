import { describe, expect, it } from 'vitest'
import type { IssuerCase } from './support/capture-wallet.js'
import type { CredentialConfigurationMetadata } from './support/issuer-matrix.js'
import {
  behaviourOf,
  behavioursOf,
  caseName,
  casesOfPass,
  matrixMode,
  matrixReport,
  omittedCases,
  reducedCases,
} from './support/reduced-matrix.js'

type ProofTypes = NonNullable<CredentialConfigurationMetadata['proof_types_supported']>

const ES256 = { proof_signing_alg_values_supported: ['ES256'] }
const ATTESTED = { ...ES256, key_attestations_required: {} }
const SD_JWT = (vct: string, proofs: ProofTypes) => ({
  format: 'dc+sd-jwt',
  vct,
  proof_types_supported: proofs,
})
const MDOC = (doctype: string, proofs: ProofTypes) => ({
  format: 'mso_mdoc',
  doctype,
  proof_types_supported: proofs,
})

// As capture-wallet lays its issuers out: the same types repeated under issuers that differ in one parameter.
const url = (issuer: string) => `https://capture.medusa.test/issuers/${issuer}`
function issuer(issuerId: string, parameters: object, proofs: ProofTypes): IssuerCase[] {
  const configurations: Record<string, CredentialConfigurationMetadata> = {
    'pid.sd-jwt': SD_JWT('urn:eudi:pid:1', proofs),
    'pid.mdoc': MDOC('eu.europa.ec.eudi.pid.1', proofs),
    'degree.sd-jwt': SD_JWT('urn:credimi:degree:1', proofs),
    'numeric.sd-jwt': SD_JWT('urn:credimi:numeric:1', proofs),
  }
  return Object.entries(configurations).flatMap(([configurationId, configuration]) =>
    (['pre_authorized_code', 'authorization_code'] as const).map((flow) => ({
      issuerId,
      credentialIssuer: url(issuerId),
      configurationId,
      configuration,
      flow,
      skipReason: undefined,
      issuerBehaviour: behaviourOf({ credential_issuer: url(issuerId), ...parameters }),
    })),
  )
}
const BOTH_PROOFS = { jwt: ATTESTED, attestation: ATTESTED }
const cases = [
  ...issuer('jwt-only', {}, { jwt: ES256 }),
  ...issuer('device-bound', {}, BOTH_PROOFS),
  ...issuer('batch', { batch_credential_issuance: { batch_size: 5 } }, BOTH_PROOFS),
  ...issuer('encrypted', { credential_request_encryption: { encryption_required: true } }, BOTH_PROOFS),
  ...issuer('twin-of-batch', { batch_credential_issuance: { batch_size: 5 } }, BOTH_PROOFS),
]
const members = [url('device-bound'), url('member')]
const behavioursIn = (some: IssuerCase[]) => new Set(some.flatMap((one) => behavioursOf(one, members)))

describe('matrix mode', () => {
  it('is reduced on a pull request and full anywhere else', () => {
    expect(matrixMode({ GITHUB_EVENT_NAME: 'pull_request' })).toBe('reduced')
    expect(matrixMode({ GITHUB_EVENT_NAME: 'push' })).toBe('full')
    expect(matrixMode({})).toBe('full')
  })

  it('is what E2E_MATRIX says, and nothing else than full or reduced', () => {
    expect(matrixMode({ E2E_MATRIX: 'full', GITHUB_EVENT_NAME: 'pull_request' })).toBe('full')
    expect(matrixMode({ E2E_MATRIX: 'reduced' })).toBe('reduced')
    for (const wrong of ['', 'Full', 'all']) expect(() => matrixMode({ E2E_MATRIX: wrong })).toThrow('E2E_MATRIX')
  })
})

describe('reduced matrix', () => {
  const kept = reducedCases(cases, members)

  it('covers every behaviour and every issuer with fewer combinations', () => {
    expect(behavioursIn(kept)).toEqual(behavioursIn(cases))
    expect(new Set(kept.map(({ issuerId }) => issuerId))).toEqual(new Set(cases.map(({ issuerId }) => issuerId)))
    expect(kept.length).toBeLessThan(cases.length / 2)
  })

  it('keeps no combination whose behaviours the others cover', () => {
    for (const one of kept) {
      expect(behavioursIn(kept.filter((other) => other !== one)).size).toBeLessThan(behavioursIn(cases).size)
    }
  })

  it('always keeps the same combinations, in the order of the matrix', () => {
    expect(reducedCases(structuredClone(cases), members)).toEqual(kept)
    expect(kept).toEqual(cases.filter((one) => kept.includes(one)))
  })

  it.each<[string, (one: IssuerCase) => IssuerCase]>([
    ['an issuer parameter medusa does not know', (one) => ({ ...one, issuerBehaviour: '{"new_parameter":true}' })],
    [
      'another algorithm',
      (one) => ({
        ...one,
        configuration: {
          ...one.configuration,
          proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256', 'EdDSA'] } },
        },
      }),
    ],
    ['another type', (one) => ({ ...one, configuration: { ...one.configuration, vct: 'urn:new:1' } })],
    ['another format', (one) => ({ ...one, configuration: { ...one.configuration, format: 'new' } })],
    ['another issuer', (one) => ({ ...one, issuerId: 'new' })],
    [
      'a federation member among issuers alike',
      (one) => ({ ...one, credentialIssuer: url('member'), issuerBehaviour: cases.at(-1)?.issuerBehaviour ?? '' }),
    ],
  ])('picks up %s by itself', (_name, change) => {
    const [first] = cases
    if (!first) throw new Error('no case')
    const added = change({ ...first, configurationId: 'added' })
    expect(reducedCases([...cases, added], members)).toContain(added)
  })

  it('compares metadata by what it asks for, not by its URLs, texts and keys', () => {
    const metadata = (id: string, extra: object = {}) =>
      behaviourOf({
        nonce_endpoint: `${url(id)}/nonce`,
        display: [{ name: id }],
        credential_request_encryption: { jwks: { keys: [{ kty: 'EC', crv: 'P-256', x: id, y: id, kid: id }] } },
        ...extra,
      })
    expect(metadata('a')).toBe(metadata('b'))
    expect(metadata('a')).not.toBe(metadata('a', { notification_endpoint: `${url('a')}/notification` }))
  })
})

describe('omitted combinations', () => {
  const unsupported = { ...(cases[0] as IssuerCase), configurationId: 'unsupported', skipReason: 'not yet' }

  it('are none with the full matrix', () => {
    expect(omittedCases('full', cases, members)).toEqual({ 'default proof': [], 'attestation proof': [] })
  })

  it('are each pass its own, without those medusa cannot run, which say why themselves', () => {
    const omitted = omittedCases('reduced', [...cases, unsupported], members)

    for (const pass of ['default proof', 'attestation proof'] as const) {
      const all = casesOfPass(pass, cases)
      const kept = reducedCases(all, members)
      expect(omitted[pass]).toEqual(all.filter((one) => !kept.includes(one)).map(caseName))
      expect(omitted[pass]).not.toEqual([])
    }
    expect(casesOfPass('attestation proof', cases).map(({ issuerId }) => issuerId)).not.toContain('jwt-only')
  })

  it('are counted and listed', () => {
    const omitted = omittedCases('reduced', cases, members)
    const report = matrixReport('reduced', cases, omitted).split('\n')
    const count = omitted['default proof'].length
    expect(report[0]).toBe(
      `e2e matrix (reduced), default proof: ${cases.length - count} of ${cases.length} combinations kept, ${count} omitted`,
    )
    expect(report[1]).toBe(`  omitted: ${omitted['default proof'][0]}`)
    expect(report).toHaveLength(2 + count + omitted['attestation proof'].length)
  })
})
