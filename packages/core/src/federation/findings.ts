import type { Finding } from '../findings.js'
import { describeIssuerTrust, type FederationMetadataCheck, type IssuerTrust } from './types.js'

const FEDERATION = 'OpenID Federation 1.0'

/**
 * What the issuer's trust chain says, as findings of area `trust` in the `federation` step: `trust.trusted` (info),
 * `trust.not_in_federation` (warning: nothing vouches for the issuer), `trust.unreachable` (warning: the chain could
 * not be fetched, which says nothing of the issuer), `trust.chain_invalid` (error: a statement of the chain breaks a
 * MUST, or its `metadata_policy` fails), and for a trusted chain `trust.metadata_mismatch` (warning) and
 * `trust.metadata_policy_applied` (info). A chain whose policy fails still reports `trust.metadata_mismatch`, compared
 * without the policy.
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
  const mismatch = (metadata: FederationMetadataCheck | undefined): Finding[] =>
    !metadata || metadata.matches
      ? []
      : [
          finding(
            'metadata_mismatch',
            'warning',
            `the issuer metadata differs from the federation's${metadata.policy === 'failed' ? ' (metadata policy not applied)' : ''} in ${metadata.differences.join(', ')}`,
            `${FEDERATION} §5.1`,
          ),
        ]
  if (trust.status === 'invalid') {
    const policyFailed = trust.metadata?.policy === 'failed'
    return [
      finding('chain_invalid', 'error', summary, `${FEDERATION} ${policyFailed ? '§6.1.4' : '§10.2'}`),
      ...mismatch(trust.metadata),
    ]
  }
  if (trust.status === 'unknown') {
    return trust.unreachable
      ? [finding('unreachable', 'warning', summary, `${FEDERATION} §8.9`)]
      : [finding('not_in_federation', 'warning', summary, `${FEDERATION} §10`)]
  }
  return [
    finding('trusted', 'info', summary, `${FEDERATION} §10`),
    ...mismatch(trust.metadata),
    ...(trust.metadata.policy === 'applied'
      ? [
          finding(
            'metadata_policy_applied',
            'info',
            "the federation's metadata_policy for openid_credential_issuer was applied to the issuer's metadata",
            `${FEDERATION} §6.1.4.2`,
          ),
        ]
      : []),
  ]
}
