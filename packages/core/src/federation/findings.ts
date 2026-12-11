import type { Finding } from '../findings.js'
import { describeIssuerTrust, type IssuerTrust } from './types.js'

const FEDERATION = 'OpenID Federation 1.0'

/**
 * What the issuer's trust chain says, as findings of area `trust` in the `federation` step: `trust.trusted` (info),
 * `trust.not_in_federation` (warning: nothing vouches for the issuer), `trust.unreachable` (warning: the chain could
 * not be fetched, which says nothing of the issuer), `trust.chain_invalid` (error: a statement of the chain breaks a
 * MUST), and for a trusted chain `trust.metadata_mismatch` (warning) and `trust.metadata_policy_ignored` (info).
 */
export function issuerTrustFindings(trust: IssuerTrust): Finding[] {
  const finding = (code: string, severity: Finding['severity'], message: string, spec: string): Finding => ({
    code: `trust.${code}`,
    severity,
    message,
    spec,
    step: 'federation',
    area: 'trust',
  })
  const summary = describeIssuerTrust(trust)
  if (trust.status !== 'trusted') {
    if (trust.status === 'invalid') return [finding('chain_invalid', 'error', summary, `${FEDERATION} §10.2`)]
    return trust.unreachable
      ? [finding('unreachable', 'warning', summary, `${FEDERATION} §8.9`)]
      : [finding('not_in_federation', 'warning', summary, `${FEDERATION} §10`)]
  }
  return [
    finding('trusted', 'info', summary, `${FEDERATION} §10`),
    ...(trust.metadata.matches
      ? []
      : [
          finding(
            'metadata_mismatch',
            'warning',
            `the issuer metadata differs from the federation's in ${trust.metadata.differences.join(', ')}`,
            `${FEDERATION} §5.1`,
          ),
        ]),
    ...(trust.metadata.policyIgnored
      ? [
          finding(
            'metadata_policy_ignored',
            'info',
            'the chain carries a metadata_policy, which medusa does not apply',
            `${FEDERATION} §6.1`,
          ),
        ]
      : []),
  ]
}
