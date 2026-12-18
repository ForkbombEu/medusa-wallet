import {
  type DcqlFailedCredential,
  type DcqlQueryResult,
  type DcqlValidCredential,
  MdocRecord,
  SdJwtVcRecord,
} from '@credo-ts/core'
import { UNHELD_KEY_ID } from '../keys/holder-keys.js'
import type {
  CandidateClaimSet,
  ClaimPath,
  ClaimsPathPointer,
  PresentationCandidate,
  PresentationCredentialSet,
  PresentationQuery,
  QueryMatchLog,
  RequestedClaim,
  UnmatchedQuery,
} from './types.js'

/** A credential that answers a query, with what core needs to present it. */
export interface CandidateRecord {
  record: SdJwtVcRecord | MdocRecord
  /** Its claims: the SD-JWT VC payload with every disclosure, or the mdoc's elements by namespace. */
  claims: Record<string, unknown>
  /**
   * For each claim set of the query the credential satisfies, the claims it asks for as paths into the credential: a
   * disclosure covers a claim set when each path is at or below a disclosed path.
   */
  claimSets: ClaimPath[][]
}

/** How the wallet's credentials meet a DCQL query: what the resolved request reports, and the records behind it. */
export interface DcqlMatching {
  queries: PresentationQuery[]
  credentialSets?: PresentationCredentialSet[]
  matches: Record<string, PresentationCandidate[]>
  unmatched: UnmatchedQuery[]
  /** By query id, then credential id. */
  candidates: Map<string, Map<string, CandidateRecord>>
  /** For the exchange log: for each query, its candidates and why every other credential looked at is not one. */
  report: QueryMatchLog[]
}

type RawClaim = {
  id?: unknown
  path?: unknown
  namespace?: unknown
  claim_name?: unknown
  values?: unknown
  intent_to_retain?: unknown
}
type RawQuery = {
  id: string
  format: string
  meta?: Record<string, unknown>
  claims?: RawClaim[]
  claim_sets?: string[][]
  multiple?: boolean
  require_cryptographic_holder_binding?: boolean
  trusted_authorities?: Array<{ type: string; values: string[] }>
}
type RawCredentialSet = { options: string[][]; required?: boolean; purpose?: PresentationCredentialSet['purpose'] }
export type RawDcqlQuery = { credentials: RawQuery[]; credential_sets?: RawCredentialSet[] }

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function requestedClaim(claim: RawClaim): RequestedClaim {
  // A claims query names an mdoc element by `path`, or (as drafts did) by `namespace` and `claim_name`.
  const path = Array.isArray(claim.path) ? (claim.path as ClaimsPathPointer) : [claim.namespace, claim.claim_name]
  return {
    ...(typeof claim.id === 'string' && { id: claim.id }),
    path: path as ClaimsPathPointer,
    ...(Array.isArray(claim.values) && { values: claim.values as NonNullable<RequestedClaim['values']> }),
    ...(typeof claim.intent_to_retain === 'boolean' && { intentToRetain: claim.intent_to_retain }),
  }
}

function toQuery(raw: RawQuery, credentialSets: PresentationCredentialSet[] | undefined): PresentationQuery {
  return {
    id: raw.id,
    format: raw.format,
    ...(raw.meta && { meta: raw.meta }),
    ...(raw.claims && { claims: raw.claims.map(requestedClaim) }),
    ...(raw.claim_sets && { claimSets: raw.claim_sets }),
    multiple: raw.multiple ?? false,
    requireCryptographicHolderBinding: raw.require_cryptographic_holder_binding ?? true,
    ...(raw.trusted_authorities && { trustedAuthorities: raw.trusted_authorities }),
    // Without credential_sets every query is needed; with them, one in every option of a required set.
    required:
      credentialSets === undefined ||
      credentialSets.some((set) => set.required && set.options.every((option) => option.includes(raw.id))),
  }
}

/** The claims of a credential record, as DCQL matches them. */
export function claimsOf(record: SdJwtVcRecord | MdocRecord): Record<string, unknown> {
  if (record instanceof SdJwtVcRecord) return record.firstCredential.prettyClaims as Record<string, unknown>
  return record.firstCredential.issuerSignedNamespaces as Record<string, unknown>
}

/**
 * The paths into `value` a claims path pointer selects: a `null` selects every element of an array, and with
 * `values` only the claims whose value is one of them.
 */
export function expandPointer(
  pointer: ClaimsPathPointer,
  value: unknown,
  values?: RequestedClaim['values'],
  path: ClaimPath = [],
): ClaimPath[] {
  if (value === undefined) return []
  if (pointer.length === 0) {
    return values === undefined || values.includes(value as string | number | boolean) ? [path] : []
  }
  const [head, ...rest] = pointer
  if (head === null || typeof head === 'number') {
    if (!Array.isArray(value)) return []
    if (head !== null) return expandPointer(rest, value[head], values, [...path, head])
    return value.flatMap((item, index) => expandPointer(rest, item, values, [...path, index]))
  }
  if (!isObject(value)) return []
  return expandPointer(rest, value[head as string], values, [...path, head as string])
}

// The `[namespace, element]` paths of an mdoc output.
const mdocPaths = (output: unknown): ClaimPath[] =>
  isObject(output)
    ? Object.entries(output).flatMap(([namespace, elements]) =>
        isObject(elements) ? Object.keys(elements).map((element) => [namespace, element]) : [],
      )
    : []

function candidateOf(
  query: PresentationQuery,
  credential: DcqlValidCredential,
): { candidate: PresentationCandidate; record: CandidateRecord } | undefined {
  const { record } = credential
  if (!(record instanceof SdJwtVcRecord || record instanceof MdocRecord)) return undefined
  const claims = claimsOf(record)
  const [first] = credential.claims.valid_claim_sets
  const disclosedPaths =
    record instanceof SdJwtVcRecord ? (first.disclosed_paths ?? []) : mdocPaths(first.output as unknown)
  // dcql lists the satisfied claim sets in the order of the query's `claim_sets`, each with its position there.
  const offered: CandidateClaimSet[] = []
  for (const claimSet of query.claimSets ? credential.claims.valid_claim_sets : []) {
    const index = claimSet.claim_set_index
    const claimIds = index === undefined ? undefined : query.claimSets?.[index]
    if (index === undefined || claimIds === undefined) continue
    const paths =
      record instanceof SdJwtVcRecord ? (claimSet.disclosed_paths ?? []) : mdocPaths(claimSet.output as unknown)
    offered.push({ index, claimIds, disclosedPaths: paths.map((path) => [...path]) })
  }
  const claimSets = credential.claims.valid_claim_sets.map((claimSet) =>
    (claimSet.valid_claim_indexes ?? []).flatMap((index) => {
      const claim = query.claims?.[index]
      return claim ? expandPointer(claim.path, claims, claim.values) : []
    }),
  )
  return {
    candidate: {
      credentialId: record.id,
      disclosedPaths: disclosedPaths.map((path) => [...path]),
      ...(query.claimSets && { claimSets: offered }),
    },
    record: { record, claims, claimSets },
  }
}

const describeIssues = (issues: unknown): string => {
  if (!isObject(issues)) return 'does not match'
  const messages = Object.values(issues).flatMap((issue) => (Array.isArray(issue) ? issue : [issue]))
  const text = messages.map((message) => (typeof message === 'string' ? message : JSON.stringify(message))).join('; ')
  return text.length > 0 ? text : 'does not match'
}

/**
 * Why a credential of the query's format and type does not satisfy it: the claims it lacks or whose value is not
 * among `values`, or a trusted authority it was not issued under. Empty when its format or type does not match.
 */
function shortfalls(query: PresentationQuery, credential: DcqlFailedCredential): string[] {
  if (!credential.meta.success) return []
  const reasons: string[] = []
  if (!credential.claims.success) {
    for (const failed of credential.claims.failed_claims ?? []) {
      const path = query.claims?.[failed.claim_index]?.path
      reasons.push(`claim ${JSON.stringify(path)}: ${describeIssues(failed.issues)}`)
    }
    if (reasons.length === 0) reasons.push('no claim set of the query is satisfied')
  }
  if (!credential.trusted_authorities.success) reasons.push('not issued under a trusted authority of the query')
  return reasons
}

/** Every reason a credential is not a candidate, its format or type included, for the exchange log. */
function rejection(query: PresentationQuery, credential: DcqlFailedCredential): string[] {
  if (credential.meta.success) {
    const reasons = shortfalls(query, credential)
    return reasons.length > 0 ? reasons : ['does not satisfy the query']
  }
  const issues = (credential.meta as { issues?: unknown }).issues
  return [`its format or type does not match the query's (${query.format}): ${describeIssues(issues)}`]
}

/**
 * A credential bound to a key the wallet does not hold (kept on receipt, `UNHELD_KEY_ID`) cannot answer a query that
 * needs holder binding: nothing can sign its Key Binding JWT or mdoc device signature.
 */
function unheldKey(query: PresentationQuery, record: SdJwtVcRecord | MdocRecord): string | undefined {
  if (record.credentialInstances.every((instance) => instance.kmsKeyId !== UNHELD_KEY_ID)) return undefined
  if (record instanceof SdJwtVcRecord && !query.requireCryptographicHolderBinding) return undefined
  return 'bound to a key the wallet does not hold (kept on receipt without proof of possession): it cannot be presented with holder binding'
}

const newestFirst = (a: CandidateRecord, b: CandidateRecord) =>
  b.record.createdAt.getTime() - a.record.createdAt.getTime()

/** Matches the request's DCQL query, as sent, with Credo's query result over the wallet's credentials. */
export function matchDcqlQuery(dcqlQuery: RawDcqlQuery, queryResult: DcqlQueryResult): DcqlMatching {
  const credentialSets = dcqlQuery.credential_sets?.map(
    (set): PresentationCredentialSet => ({
      options: set.options,
      required: set.required ?? true,
      ...(set.purpose !== undefined && { purpose: set.purpose }),
      satisfiable: [],
    }),
  )
  const queries = dcqlQuery.credentials.map((raw) => toQuery(raw, credentialSets))
  const matches: Record<string, PresentationCandidate[]> = {}
  const unmatched: UnmatchedQuery[] = []
  const report: QueryMatchLog[] = []
  const candidates = new Map<string, Map<string, CandidateRecord>>()

  for (const query of queries) {
    const match = queryResult.credential_matches[query.id]
    const found: Array<{ candidate: PresentationCandidate; record: CandidateRecord }> = []
    // Credo can list one record more than once (an SD-JWT VC under each of its types).
    const seen = new Set<string>()
    // Matched by Credo, yet not a candidate: the reason goes to the exchange log beside the rejected ones.
    const excluded = new Map<string, Set<string>>()
    for (const credential of match?.success ? match.valid_credentials : []) {
      if (seen.has(credential.record.id)) continue
      seen.add(credential.record.id)
      const unheld =
        credential.record instanceof SdJwtVcRecord || credential.record instanceof MdocRecord
          ? unheldKey(query, credential.record)
          : undefined
      if (unheld) {
        excluded.set(credential.record.id, new Set([unheld]))
        continue
      }
      const candidate = candidateOf(query, credential)
      if (candidate) found.push(candidate)
    }
    found.sort((a, b) => newestFirst(a.record, b.record))
    matches[query.id] = found.map(({ candidate }) => candidate)
    candidates.set(query.id, new Map(found.map(({ candidate, record }) => [candidate.credentialId, record])))
    const all: DcqlFailedCredential[] = match?.failed_credentials ?? []
    const failed = all.filter(({ record }) => !seen.has(record.id))
    if (found.length === 0) {
      const reasons = new Set<string>()
      for (const credential of failed) {
        const reason = shortfalls(query, credential)
        if (reason.length > 0) reasons.add(`credential ${credential.record.id}: ${reason.join('; ')}`)
      }
      for (const [credentialId, why] of excluded) reasons.add(`credential ${credentialId}: ${[...why].join('; ')}`)
      unmatched.push({ queryId: query.id, reasons: [...reasons] })
    }
    // Credo lists an SD-JWT VC once per format it could be (`dc+sd-jwt`, `vc+sd-jwt`): when one listing is of the
    // query's format and type, the others' mismatch says nothing about the credential.
    const listings = new Map<string, DcqlFailedCredential[]>()
    for (const credential of failed)
      listings.set(credential.record.id, [...(listings.get(credential.record.id) ?? []), credential])
    const rejected = new Map<string, Set<string>>(excluded)
    for (const [credentialId, listed] of listings) {
      const ofType = listed.filter(({ meta }) => meta.success)
      const reasons = new Set(
        (ofType.length > 0 ? ofType : listed).flatMap((credential) => rejection(query, credential)),
      )
      rejected.set(credentialId, reasons)
    }
    report.push({
      queryId: query.id,
      candidates: found.map(({ candidate }) => candidate.credentialId),
      rejected: [...rejected].map(([credentialId, reasons]) => ({ credentialId, reasons: [...reasons] })),
    })
  }

  for (const set of credentialSets ?? []) {
    set.satisfiable = set.options.map((option) => option.every((id) => (matches[id]?.length ?? 0) > 0))
  }
  return { queries, ...(credentialSets && { credentialSets }), matches, unmatched, candidates, report }
}
