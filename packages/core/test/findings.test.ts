import { describe, expect, it } from 'vitest'
import { issuerTrustFindings } from '../src/federation/findings.js'
import {
  type Finding,
  formatFinding,
  isFindingSeverity,
  isFindingShown,
  isStrict,
  isStrictArea,
  STRICT_OFF,
  StrictModeError,
  strictRefusals,
} from '../src/index.js'
import { strictErrorCode } from '../src/presentation/presentation.js'

const finding = (overrides: Partial<Finding> = {}): Finding => ({
  code: 'status.list_expired',
  severity: 'error',
  message: 'the Status List Token expired at 2026-05-22T09:00:00.000Z',
  spec: 'draft-ietf-oauth-status-list-16 §8.3',
  step: 'status',
  area: 'status',
  ...overrides,
})

describe('findings', () => {
  it('formats a finding as one line: severity, area, message, code and spec', () => {
    expect(formatFinding(finding())).toBe(
      'error: status: the Status List Token expired at 2026-05-22T09:00:00.000Z [status.list_expired] (draft-ietf-oauth-status-list-16 §8.3)',
    )
    const { spec: _, ...withoutSpec } = finding({ severity: 'info', code: 'trust.trusted', area: 'trust' })
    expect(formatFinding({ ...withoutSpec, message: 'trusted via https://anchor' })).toBe(
      'info: trust: trusted via https://anchor [trust.trusted]',
    )
  })

  it.each([
    ['info', ['info', 'warning', 'error']],
    ['warning', ['warning', 'error']],
    ['error', ['error']],
  ] as const)('shows from level %s the severities %j', (level, shown) => {
    const all = (['info', 'warning', 'error'] as const).map((severity) => finding({ severity }))
    expect(all.filter((each) => isFindingShown(each, level)).map(({ severity }) => severity)).toEqual(shown)
  })

  it('tells severities and areas from other values', () => {
    expect(['info', 'warning', 'error', 'fatal', undefined].map(isFindingSeverity)).toEqual([
      true,
      true,
      true,
      false,
      false,
    ])
    expect(['status', 'trust', 'issuance', 'presentation', 'federation'].map(isStrictArea)).toEqual([
      true,
      true,
      true,
      true,
      false,
    ])
  })

  it('refuses only the errors of the areas strict mode is on for, and nothing when it is off', () => {
    const findings = [
      finding(),
      finding({ severity: 'warning', code: 'status.iat_future' }),
      finding({ area: 'trust', code: 'trust.chain_invalid' }),
    ]
    expect(strictRefusals(STRICT_OFF, findings)).toEqual([])
    expect(strictRefusals({ enabled: false, areas: ['status', 'trust'] }, findings)).toEqual([])
    expect(strictRefusals({ enabled: true, areas: ['status'] }, findings)).toEqual([findings[0]])
    expect(strictRefusals({ enabled: true, areas: ['status', 'trust'] }, findings)).toEqual([findings[0], findings[2]])
    expect(isStrict({ enabled: true, areas: ['presentation'] }, 'status')).toBe(false)
  })

  it('names the areas and the refused findings in StrictModeError', () => {
    const error = new StrictModeError([
      finding(),
      finding({ area: 'trust', code: 'trust.chain_invalid', message: 'x' }),
    ])
    expect(error.name).toBe('StrictModeError')
    expect(error.message).toBe(
      'Strict mode (status, trust) refuses it: the Status List Token expired at 2026-05-22T09:00:00.000Z [status.list_expired]; x [trust.chain_invalid]',
    )
  })

  it('maps a request refused in strict mode to an OpenID4VP 1.0 §8.5 code', () => {
    const vp = (code: string) => finding({ code, area: 'presentation', step: 'request' })
    expect(strictErrorCode([vp('vp.request.state_missing')])).toBe('invalid_request')
    expect(strictErrorCode([vp('vp.request_object.aud_mismatch')])).toBe('invalid_request_object')
    expect(strictErrorCode([vp('vp.request.state_missing'), vp('vp.transaction_data.unknown_type')])).toBe(
      'invalid_transaction_data',
    )
    expect(strictErrorCode([vp('vp.client_metadata.encryption_key_missing')])).toBe('invalid_request')
  })

  it('maps a verifier that does not authenticate to invalid_request_object for its signature, else invalid_request', () => {
    const trust = (code: string) => finding({ code, area: 'trust', step: 'request' })
    expect(strictErrorCode([trust('trust.verifier.signature_invalid')])).toBe('invalid_request_object')
    expect(
      strictErrorCode([trust('trust.verifier.client_id_mismatch'), trust('trust.verifier.signature_invalid')]),
    ).toBe('invalid_request_object')
    for (const code of [
      'trust.verifier.client_id_mismatch',
      'trust.verifier.pre_registered_unknown',
      'trust.verifier_attestation.missing',
      'trust.verifier_attestation.cnf_missing',
      'trust.verifier.federation_key_missing',
      'trust.verifier_attestation.signature_invalid',
    ]) {
      expect(strictErrorCode([trust(code)])).toBe('invalid_request')
    }
  })
})

describe('issuer trust findings', () => {
  const checkedAt = '2026-12-11T12:00:00.000Z'

  it.each([
    [{ status: 'unknown', reason: 'no authority_hints', checkedAt }, 'trust.not_in_federation', 'warning'],
    [
      { status: 'unknown', reason: 'could not fetch https://anchor: HTTP 502', unreachable: true, checkedAt },
      'trust.unreachable',
      'warning',
    ],
    [{ status: 'invalid', reason: 'bad signature', checkedAt }, 'trust.chain_invalid', 'error'],
  ] as const)('reports %j as %s', (trust, code, severity) => {
    expect(issuerTrustFindings(trust)).toEqual([
      expect.objectContaining({ code, severity, area: 'trust', step: 'federation' }),
    ])
  })

  it('reports a trusted chain, its metadata differences and an applied metadata_policy', () => {
    const findings = issuerTrustFindings({
      status: 'trusted',
      anchor: 'https://anchor',
      chain: [],
      metadata: { matches: false, differences: ['credential_endpoint'], policy: 'applied' },
      checkedAt,
    })
    expect(findings.map(({ code, severity, spec }) => [code, severity, spec])).toEqual([
      ['trust.trusted', 'info', 'OpenID Federation 1.0 §10'],
      ['trust.metadata_mismatch', 'warning', 'OpenID Federation 1.0 §5.1'],
      ['trust.metadata_policy_applied', 'info', 'OpenID Federation 1.0 §6.1.4.2'],
    ])
    expect(findings[1]?.message).toBe("the issuer metadata differs from the federation's in credential_endpoint")
  })

  it('reports a chain whose metadata_policy fails as invalid, with the differences without the policy', () => {
    const findings = issuerTrustFindings({
      status: 'invalid',
      reason:
        "the federation's metadata policy fails: metadata_policy on display: the parameter is essential and absent",
      metadata: { matches: false, differences: ['credential_endpoint'], policy: 'failed' },
      checkedAt,
    })
    expect(findings.map(({ code, severity, spec }) => [code, severity, spec])).toEqual([
      ['trust.chain_invalid', 'error', 'OpenID Federation 1.0 §6.1.4'],
      ['trust.metadata_mismatch', 'warning', 'OpenID Federation 1.0 §5.1'],
    ])
    expect(findings[1]?.message).toBe(
      "the issuer metadata differs from the federation's (metadata policy not applied) in credential_endpoint",
    )
  })
})
