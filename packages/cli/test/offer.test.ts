import {
  type Finding,
  type Issuance,
  IssuanceError,
  OfferResolutionError,
  type ResolvedOffer,
} from '@medusa-wallet/core'
import { describe, expect, it } from 'vitest'
import { inspectOffer } from '../src/commands/offer.js'
import type { Io } from '../src/io.js'
import { assessmentNote, errorLine, failureFindings } from '../src/output.js'

const finding = (code: string, severity: Finding['severity'], message: string, spec: string): Finding => ({
  code,
  severity,
  message,
  spec,
  step: 'offer',
  area: 'issuance',
})
const noIssuer = finding(
  'vci.as_metadata.issuer_missing',
  'error',
  'https://issuer.example: the Authorization Server Metadata has no issuer',
  'RFC 8414 §2',
)
const noAttestation = finding(
  'haip.vci.wallet_attestation_not_advertised',
  'info',
  'https://issuer.example does not list attest_jwt_client_auth',
  'OpenID4VC HAIP 1.0 §4.4.1',
)

const resolved: ResolvedOffer = {
  credentialIssuer: 'https://issuer.example',
  credentialConfigurations: [],
  grants: { preAuthorizedCode: { txCode: undefined } },
  findings: [noIssuer, noAttestation],
  documents: [
    { kind: 'credential_issuer_metadata', url: 'https://issuer.example/.well-known/openid-credential-issuer' },
    { kind: 'authorization_server_metadata', url: 'https://issuer.example/.well-known/oauth-authorization-server' },
  ],
}

function capturingIo(): Io & { err: string } {
  const io = { err: '', stderr: (text: string) => (io.err += text) }
  return io as unknown as Io & { err: string }
}

const issuance = (resolveOffer: Issuance['resolveOffer']) => ({ resolveOffer })

describe('offer inspect', () => {
  it('prints the assessment and its findings from the level up, and returns the offer', async () => {
    const io = capturingIo()

    expect(
      await inspectOffer(
        io,
        issuance(async () => resolved),
        'openid-credential-offer://?x',
        'warning',
      ),
    ).toBe(resolved)
    expect(io.err).toBe(
      'assessment: 1 error, 0 warnings, 1 info, in 2 documents fetched\n' +
        'error: issuance: https://issuer.example: the Authorization Server Metadata has no issuer [vci.as_metadata.issuer_missing] (RFC 8414 §2)\n',
    )
  })

  it('prints what the assessment found when the offer cannot be resolved', async () => {
    const io = capturingIo()
    const failure = new OfferResolutionError('Could not resolve the credential offer: Validation of metadata failed')
    failure.findings = [noIssuer, noAttestation]
    failure.exchangeId = 'e-1'

    await expect(
      inspectOffer(
        io,
        issuance(async () => Promise.reject(failure)),
        'openid-credential-offer://?x',
        'info',
      ),
    ).rejects.toBe(failure)
    expect(io.err.split('\n').filter(Boolean)).toEqual([
      expect.stringContaining('[vci.as_metadata.issuer_missing]'),
      expect.stringContaining('[haip.vci.wallet_attestation_not_advertised]'),
    ])
    expect(errorLine(failure)).toBe(
      'error: OfferResolutionError: Could not resolve the credential offer: Validation of metadata failed (exchanges show e-1)\n',
    )
  })
})

describe('issuance failures', () => {
  it('carry their findings and name their exchange', () => {
    const failure = new IssuanceError('Token request failed: invalid_grant', { error: 'invalid_grant' })
    failure.findings = [noIssuer]
    failure.exchangeId = 'e-2'

    expect(failureFindings(failure, 'warning')).toContain('[vci.as_metadata.issuer_missing]')
    expect(failureFindings(new Error('other'), 'warning')).toBe('')
    expect(errorLine(failure)).toMatch(/\(exchanges show e-2\)\n$/)
  })

  it('sums up an assessment without findings', () => {
    expect(assessmentNote([], 1)).toBe('assessment: 0 errors, 0 warnings, 0 info, in 1 document fetched\n')
  })
})
