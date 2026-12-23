import { type DcqlQueryResult, type MdocRecord, SdJwtVcRecord } from '@credo-ts/core'
import { trustAnchors } from '../federation/anchors.js'
import { resolveTrustChain } from '../federation/chain.js'
import type { FederationTrustAnchor } from '../federation/types.js'
import type { Finding } from '../findings.js'
import type { RawDcqlQuery } from './matching.js'
import { requestFinding } from './request.js'

/*
 * DCQL `trusted_authorities` (OpenID4VP 1.0 §6.1.1) beyond what Credo 0.8.0-alpha and `dcql` 4.0.1 match. They match `aki`
 * only, so a query naming `openid_federation` or `etsi_tl` matches no credential at all. medusa matches the query
 * again without those entries and keeps a credential that `dcql` matched by `aki`, whose issuer's OpenID Federation
 * trust chain passes through an `openid_federation` value, or that an entry medusa cannot check might accept
 * (`etsi_tl`: medusa reads no ETSI trusted list). The trust chain is resolved from the issuer up, with the wallet's
 * own trust anchors and their pinned keys: no URL taken from `trusted_authorities` is ever fetched (§15.10).
 */

const SPEC = 'OpenID4VP 1.0 §6.1.1'

type Authority = { type: string; values: string[] }
type CredentialRecord = SdJwtVcRecord | MdocRecord
type Verdict = { verdict: 'match' | 'no_match' | 'not_checked'; reason: string }

export interface AuthorityMatchOptions {
  /** The wallet's fetch, which the exchange recorder sees. */
  fetch: typeof globalThis.fetch
  /** The wallet's federation trust anchors; none means a federation authority cannot be checked. */
  anchors: readonly FederationTrustAnchor[]
  allowInsecureHttp: boolean
  /** The credential issuer a record came from: the counterparty of the issuance that stored it. */
  issuedBy(credentialId: string): Promise<string | undefined>
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const authoritiesOf = (query: { trusted_authorities?: unknown }): Authority[] =>
  Array.isArray(query.trusted_authorities)
    ? query.trusted_authorities.filter(
        (entry): entry is Authority => isObject(entry) && typeof entry.type === 'string' && Array.isArray(entry.values),
      )
    : []

/** Whether a query names a trusted authority Credo does not match: any type but `aki`. */
export const needsOwnMatching = (query: { trusted_authorities?: unknown }) =>
  authoritiesOf(query).some(({ type }) => type !== 'aki')

/** Whether medusa must match the trusted authorities of `dcqlQuery` itself. */
export const hasOwnAuthorities = (dcqlQuery: RawDcqlQuery) => dcqlQuery.credentials.some(needsOwnMatching)

/** The query without the trusted authorities of the queries medusa matches itself. */
export function withoutOwnAuthorities(dcqlQuery: RawDcqlQuery): RawDcqlQuery {
  return {
    ...dcqlQuery,
    credentials: dcqlQuery.credentials.map((query) => {
      if (!needsOwnMatching(query)) return query
      const { trusted_authorities: _dropped, ...rest } = query
      return rest
    }),
  }
}

const sameEntity = (a: string, b: string) => a.replace(/\/+$/, '') === b.replace(/\/+$/, '')

/**
 * Matches the trusted authorities of `dcqlQuery` that Credo does not: from `relaxed`, the result of the query without
 * them, it keeps for each such query the credentials `original` matched (by `aki`) and those an `openid_federation`
 * or unchecked entry accepts; the others become failed credentials, not issued under a trusted authority. Reports
 * each verdict as a finding.
 */
export async function matchOwnAuthorities(
  dcqlQuery: RawDcqlQuery,
  original: DcqlQueryResult,
  relaxed: DcqlQueryResult,
  options: AuthorityMatchOptions,
): Promise<{ queryResult: DcqlQueryResult; findings: Finding[] }> {
  const findings: Finding[] = []
  const anchors = trustAnchors(options.anchors)
  type Chain = { trusted: true; entities: string[] } | { trusted: false; reason: string; unreachable: boolean }
  const chains = new Map<string, Promise<Chain>>()

  // The chain of an issuer, resolved once per request, with every entity on it.
  const chainOf = (issuer: string) => {
    let chain = chains.get(issuer)
    if (!chain) {
      chain = resolveTrustChain(issuer, {
        fetch: options.fetch,
        anchors,
        allowInsecureHttp: options.allowInsecureHttp,
      }).then(
        (resolution): Chain =>
          resolution.status === 'trusted'
            ? {
                trusted: true,
                entities: [resolution.anchor, ...resolution.statements.flatMap(({ iss, sub }) => [iss, sub])],
              }
            : {
                trusted: false,
                reason: resolution.reason,
                unreachable: resolution.status === 'unknown' && resolution.unreachable === true,
              },
      )
      chains.set(issuer, chain)
    }
    return chain
  }

  async function issuerOf(record: CredentialRecord): Promise<string | undefined> {
    if (record instanceof SdJwtVcRecord) {
      const iss = (record.firstCredential.payload as Record<string, unknown>).iss
      if (typeof iss === 'string' && /^https?:\/\//.test(iss)) return iss
    }
    return options.issuedBy(record.id)
  }

  async function federation(record: CredentialRecord, values: string[]): Promise<Verdict> {
    if (options.anchors.length === 0) {
      return { verdict: 'not_checked', reason: 'no federation trust anchor is configured to resolve a chain to' }
    }
    const issuer = await issuerOf(record)
    if (issuer === undefined) return { verdict: 'not_checked', reason: 'its issuer is not known to the wallet' }
    const chain = await chainOf(issuer)
    if (!chain.trusted) {
      return {
        // A federation that cannot be reached says nothing about the credential.
        verdict: chain.unreachable ? 'not_checked' : 'no_match',
        reason: `the trust chain of its issuer ${issuer} does not resolve to a trust anchor of the wallet: ${chain.reason}`,
      }
    }
    const through = values.find((value) => chain.entities.some((entity) => sameEntity(entity, value)))
    return through
      ? { verdict: 'match', reason: `the trust chain of its issuer ${issuer} passes through ${through}` }
      : { verdict: 'no_match', reason: `the trust chain of its issuer ${issuer} passes through none of them` }
  }

  async function verdictOf(record: CredentialRecord, authority: Authority): Promise<Verdict> {
    if (authority.type === 'aki') return { verdict: 'no_match', reason: 'no authority key identifier matches' }
    if (authority.type === 'openid_federation') return federation(record, authority.values)
    return {
      verdict: 'not_checked',
      reason:
        authority.type === 'etsi_tl'
          ? 'medusa reads no ETSI trusted list (ETSI TS 119 612)'
          : `medusa does not know the type ${authority.type}`,
    }
  }

  const credentialMatches = { ...original.credential_matches } as Record<string, unknown>
  for (const query of dcqlQuery.credentials) {
    if (!needsOwnMatching(query)) continue
    const before = original.credential_matches[query.id] as { valid_credentials?: Array<{ record: { id: string } }> }
    const matchedByAki = new Set((before?.valid_credentials ?? []).map(({ record }) => record.id))
    const after = relaxed.credential_matches[query.id] as {
      success: boolean
      valid_credentials?: Array<Record<string, unknown> & { record: CredentialRecord }>
      failed_credentials?: Array<Record<string, unknown>>
    }
    if (!after) continue
    const valid: Array<Record<string, unknown>> = []
    const failed: Array<Record<string, unknown>> = [...(after.failed_credentials ?? [])]
    const decided = new Map<string, boolean>()
    for (const credential of after.valid_credentials ?? []) {
      const { record } = credential
      let keep = decided.get(record.id)
      if (keep === undefined) {
        keep = matchedByAki.has(record.id)
        if (!keep) {
          for (const authority of authoritiesOf(query)) {
            const { verdict, reason } = await verdictOf(record, authority)
            if (authority.type === 'aki') continue
            findings.push(
              requestFinding(
                verdict === 'not_checked' ? 'dcql.trusted_authority_not_checked' : 'dcql.trusted_authority',
                verdict === 'not_checked' ? 'warning' : 'info',
                verdict === 'not_checked'
                  ? `query ${query.id}: the ${authority.type} trusted authority ${authority.values.join(', ')} is not checked for credential ${record.id}: ${reason}; the credential stays a candidate`
                  : `query ${query.id}: credential ${record.id} ${verdict === 'match' ? 'matches' : 'does not match'} the ${authority.type} trusted authority ${authority.values.join(', ')}: ${reason}`,
                SPEC,
              ),
            )
            if (verdict !== 'no_match') keep = true
          }
        }
        decided.set(record.id, keep)
      }
      if (keep) valid.push(credential)
      else failed.push({ ...credential, success: false, trusted_authorities: { success: false } })
    }
    credentialMatches[query.id] =
      valid.length > 0
        ? { ...after, success: true, valid_credentials: valid, failed_credentials: failed }
        : { ...after, success: false, valid_credentials: undefined, failed_credentials: failed }
  }
  return {
    queryResult: { ...relaxed, credential_matches: credentialMatches } as unknown as DcqlQueryResult,
    findings,
  }
}
