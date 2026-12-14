import { ClaimFormat, type DcqlCredentialsForRequest, MdocRecord, SdJwtVcRecord } from '@credo-ts/core'
import { PresentationError } from '../errors.js'
import type { CandidateRecord } from './matching.js'
import type { ResolvedRequestState } from './request.js'
import type { ClaimPath, PresentationChoice, PresentationSelection, ResolvedPresentationRequest } from './types.js'

/** A choice checked against the request, and what Credo needs to present it. */
export interface PresentationPlan {
  /** The choice, defaults applied. */
  choice: PresentationChoice
  /** In the order of the choice. */
  presentedCredentialIds: string[]
  credentials: DcqlCredentialsForRequest
  /** For each `transaction_data` entry in order, the query whose presentation carries its hash. */
  transactionData?: Array<{ credentialId: string }>
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

// A choice the caller got wrong: nothing is sent, and the verifier is told nothing.
const refuse = (message: string): never => {
  throw new PresentationError(message, undefined)
}

const isClaimPath = (path: unknown): path is ClaimPath =>
  Array.isArray(path) &&
  path.length > 0 &&
  path.every((element) => typeof element === 'string' || (Number.isInteger(element) && element >= 0))

function valueAt(claims: unknown, path: ClaimPath): unknown {
  let value = claims
  for (const element of path) {
    if (typeof element === 'number' ? !Array.isArray(value) : !isObject(value)) return undefined
    value = (value as Record<string | number, unknown>)[element]
  }
  return value
}

// Whether `path` is `prefix` or below it.
const isAtOrBelow = (path: ClaimPath, prefix: ClaimPath) =>
  prefix.length <= path.length && prefix.every((element, index) => path[index] === element)

const show = (path: ClaimPath) => JSON.stringify(path)

function disclosedPathsFor(
  request: Pick<ResolvedPresentationRequest, 'matches'>,
  queryId: string,
  selection: PresentationSelection,
  candidate: CandidateRecord,
): ClaimPath[] {
  const paths =
    selection.disclosedPaths ??
    request.matches[queryId]?.find(({ credentialId }) => credentialId === selection.credentialId)?.disclosedPaths ??
    []
  for (const path of paths) {
    if (!isClaimPath(path)) refuse(`${show(path as ClaimPath)} is not a claim path (query ${queryId})`)
    if (candidate.record instanceof MdocRecord && path.length > 2) {
      refuse(`An mdoc discloses whole elements, [namespace, element]: ${show(path)} goes deeper (query ${queryId})`)
    }
    if (valueAt(candidate.claims, path) === undefined) {
      refuse(`Credential ${selection.credentialId} has no claim ${show(path)} (query ${queryId})`)
    }
  }
  const covers = candidate.claimSets.some((claimSet) =>
    claimSet.every((claim) => paths.some((path) => isAtOrBelow(claim, path))),
  )
  if (!covers) {
    refuse(
      `The disclosed claims of credential ${selection.credentialId} do not cover a claim set of query ${queryId}: disclose ${candidate.claimSets.map((claimSet) => claimSet.map(show).join(', ')).join(', or ')}`,
    )
  }
  return paths
}

// What the mdoc discloses: each element at or below a disclosed path, with its value.
function mdocDisclosure(claims: Record<string, unknown>, paths: ClaimPath[]): Record<string, Record<string, unknown>> {
  const disclosed: Record<string, Record<string, unknown>> = {}
  for (const [namespace, elements] of Object.entries(claims)) {
    if (!isObject(elements)) continue
    for (const [element, value] of Object.entries(elements)) {
      if (!paths.some((path) => isAtOrBelow([namespace, element], path))) continue
      disclosed[namespace] = { ...disclosed[namespace], [element]: value }
    }
  }
  return disclosed
}

// Whether the queries the choice answers satisfy the request (OpenID4VP 1.0 §6.4: all of it, or nothing).
function unsatisfied(
  request: Pick<ResolvedPresentationRequest, 'queries' | 'credentialSets'>,
  answered: Set<string>,
): string | undefined {
  if (request.credentialSets === undefined) {
    const missing = request.queries.filter(({ id }) => !answered.has(id)).map(({ id }) => id)
    return missing.length > 0 ? `it does not answer the queries ${missing.join(', ')}` : undefined
  }
  const index = request.credentialSets.findIndex(
    (set) => set.required && !set.options.some((option) => option.every((id) => answered.has(id))),
  )
  return index === -1 ? undefined : `it answers no option of the required credential set ${index}`
}

/**
 * Checks `choice` against the request and plans the presentation: PresentationError with no response for a choice
 * the request does not accept, and with `invalid_transaction_data` for `transaction_data` it cannot carry.
 */
export function planPresentation(
  request: Pick<ResolvedPresentationRequest, 'queries' | 'credentialSets' | 'matches' | 'transactionData'>,
  state: ResolvedRequestState,
  choice: PresentationChoice,
): PresentationPlan {
  const entries = Object.entries(choice.credentials ?? {})
  if (entries.length === 0) refuse('The choice presents no credential')

  const planned: PresentationChoice = { credentials: {} }
  const credentials: DcqlCredentialsForRequest = {}
  const presentedCredentialIds: string[] = []
  // One credential for `queryId`, checked and added to what Credo presents.
  const plan = (queryId: string, selection: PresentationSelection): PresentationSelection => {
    const candidate = state.candidates.get(queryId)?.get(selection.credentialId)
    if (!candidate) refuse(`Credential ${selection.credentialId} does not satisfy query ${queryId}`)
    const { record, claims } = candidate as CandidateRecord
    const disclosedPaths = disclosedPathsFor(request, queryId, selection, candidate as CandidateRecord)
    if (!presentedCredentialIds.includes(selection.credentialId)) presentedCredentialIds.push(selection.credentialId)
    credentials[queryId] = [
      ...(credentials[queryId] ?? []),
      record instanceof SdJwtVcRecord
        ? { claimFormat: ClaimFormat.SdJwtDc, credentialRecord: record, disclosedPaths }
        : {
            claimFormat: ClaimFormat.MsoMdoc,
            credentialRecord: record,
            disclosedPayload: mdocDisclosure(claims, disclosedPaths),
          },
    ] as DcqlCredentialsForRequest[string]
    return { credentialId: selection.credentialId, disclosedPaths }
  }
  for (const [queryId, selection] of entries) {
    if (!request.queries.some(({ id }) => id === queryId)) refuse(`The request has no query ${queryId}`)
    planned.credentials[queryId] = plan(queryId, selection)
  }
  // OpenID4VP 1.0 §6.1: only a query with `multiple: true` takes several credentials, each presented once.
  for (const [queryId, more] of Object.entries(choice.additional ?? {})) {
    if (more.length === 0) continue
    const first = planned.credentials[queryId]
    if (!first) refuse(`The choice adds credentials to query ${queryId}, which it does not answer`)
    if (!request.queries.find(({ id }) => id === queryId)?.multiple) {
      refuse(`Query ${queryId} does not allow multiple credentials (multiple is false)`)
    }
    const seen = [first?.credentialId]
    planned.additional = { ...planned.additional, [queryId]: [] }
    for (const selection of more) {
      if (seen.includes(selection.credentialId)) {
        refuse(`Credential ${selection.credentialId} is presented twice for query ${queryId}`)
      }
      seen.push(selection.credentialId)
      planned.additional[queryId]?.push(plan(queryId, selection))
    }
  }
  const problem = unsatisfied(request, new Set(Object.keys(planned.credentials)))
  if (problem) refuse(`The choice does not satisfy the request: ${problem}`)

  const transactionData = request.transactionData?.map((entry, index) => {
    const cannotCarry = (why: string): never => {
      throw new PresentationError(
        `transaction_data entry ${index} (${entry.type}) cannot be signed: ${why}`,
        undefined,
        {
          errorCode: 'invalid_transaction_data',
        },
      )
    }
    const queryId = entry.queryIds.find((id) => id in planned.credentials)
    if (queryId === undefined)
      return cannotCarry(`the choice answers none of its credential_ids ${entry.queryIds.join(', ')}`)
    const query = request.queries.find(({ id }) => id === queryId)
    const record = state.candidates.get(queryId)?.get(planned.credentials[queryId]?.credentialId ?? '')?.record
    if (!(record instanceof SdJwtVcRecord)) {
      return cannotCarry(`query ${queryId} is answered by an mdoc, and only an SD-JWT VC's key binding carries it`)
    }
    // OpenID4VP 1.0 B.3.3: the hashes go in the KB-JWT, so the credential must be presented with holder binding.
    if (query?.requireCryptographicHolderBinding === false) {
      return cannotCarry(`query ${queryId} asks for no holder binding, and the hashes go in the key binding JWT`)
    }
    if (record.firstCredential.holder === undefined) {
      return cannotCarry(`credential ${record.id} has no holder binding to carry the hashes in`)
    }
    return { credentialId: queryId }
  })

  return {
    choice: planned,
    presentedCredentialIds,
    credentials,
    ...(transactionData && { transactionData }),
  }
}
