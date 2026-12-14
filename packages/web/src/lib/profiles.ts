import type { HaipRule, ProfileReport } from '@medusa-wallet/core'

/** What each HAIP 1.0 rule of the report checks, in a few words, for the table's first column. */
export const HAIP_RULE_LABELS: Record<HaipRule, string> = {
  response_type: 'Response type vp_token',
  dcql_query: 'DCQL query',
  request_uri_signed: 'Signed request by request_uri',
  response_mode: 'Response mode direct_post.jwt',
  response_encryption: 'ECDH-ES on P-256, A128GCM or A256GCM',
  encryption_enc_values: 'Verifier lists A128GCM and A256GCM',
  ephemeral_key: 'Encryption key for this request only',
  client_id_prefix: 'Client id prefix x509_hash',
  x5c_leaf_not_self_signed: 'Leaf certificate not self-signed',
  x5c_no_trust_anchor: 'No trust anchor in x5c',
  signing_alg: 'ES256',
  holder_binding: 'KB-JWT or mdoc DeviceAuth',
  redirect_uri: 'redirect_uri to follow',
  trusted_authorities: 'trusted_authorities by aki',
  credential_formats: 'dc+sd-jwt or mso_mdoc',
}

/** The label of a rule, its id when core reports one this frontend does not know yet. */
export const ruleLabel = (rule: string): string => HAIP_RULE_LABELS[rule as HaipRule] ?? rule

/** The report's headline: `Met` or `Not met`, and `N over M rules met`. */
export function profileSummary(report: ProfileReport): { label: string; count: string; met: boolean } {
  const met = report.items.filter((item) => item.met).length
  return {
    label: report.met ? 'Met' : 'Not met',
    count: `${met} over ${report.items.length} rules met`,
    met: report.met,
  }
}
