import { NoMatchingCredentialError, PresentationError } from '../errors.js'
import {
  type ClaimPath,
  PRESENTED_FORMATS,
  type PresentationChoice,
  type PresentationSelection,
  type ResolvedPresentationRequest,
} from './types.js'

/**
 * What the user picks for a request, every part optional: `buildPresentationChoice` fills in the rest. The CLI and
 * the web app build their choice with it, so both answer `credential_sets`, `claim_sets` and `multiple` alike.
 */
export interface PresentationPreferences {
  /**
   * By the position of the set in `credential_sets`: the position of the option to answer, or `null` to leave an
   * optional set out. A set not named answers, if it is required, the first satisfiable option that holds every query
   * the other preferences name of it, else the first satisfiable option; if it is optional, that option when the
   * other preferences name one of its queries, else nothing (OpenID4VP 1.0 §6.2, §6.4.2).
   */
  credentialSets?: Record<number, number | null>
  /**
   * By query id: the position, in the query's `claim_sets`, of the claim set to disclose; default the first the
   * credential satisfies, in the verifier's order (OpenID4VP 1.0 §6.4.1).
   */
  claimSets?: Record<string, number>
  /**
   * By query id: the credentials to present, in order; default its first candidate. More than one only for a query
   * with `multiple: true` (OpenID4VP 1.0 §6.1).
   */
  credentials?: Record<string, string[]>
  /** By query id: the claims to disclose, for each credential presented for it, replacing the claim set's. */
  disclose?: Record<string, ClaimPath[]>
}

// A preference the request does not accept: nothing is sent, and the verifier is told nothing.
const refuse = (message: string): never => {
  throw new PresentationError(message, undefined)
}

/** The ids of the queries the preferences name. */
function namedQueries(preferences: PresentationPreferences): string[] {
  return [
    ...new Set([
      ...Object.keys(preferences.credentials ?? {}),
      ...Object.keys(preferences.claimSets ?? {}),
      ...Object.keys(preferences.disclose ?? {}),
    ]),
  ]
}

/**
 * The queries to answer: every query without `credential_sets`; with them, the chosen option of each set (see
 * PresentationPreferences.credentialSets). Throws NoMatchingCredentialError when a required set left to the default
 * has no satisfiable option, naming the unmatched queries of its options.
 */
function answeredQueries(request: ResolvedPresentationRequest, preferences: PresentationPreferences): string[] {
  const answerable = (queryId: string) => (request.matches[queryId]?.length ?? 0) > 0
  const named = namedQueries(preferences)
  const known = request.queries.map(({ id }) => id)
  for (const queryId of named) {
    if (!known.includes(queryId)) refuse(`The request has no query ${queryId} (it has ${known.join(', ') || 'none'})`)
  }
  const sets = request.credentialSets
  if (sets === undefined) {
    if (preferences.credentialSets && Object.keys(preferences.credentialSets).length > 0) {
      refuse('The request has no credential_sets to choose an option of')
    }
    return known
  }
  for (const index of Object.keys(preferences.credentialSets ?? {})) {
    if (sets[Number(index)] === undefined) refuse(`The request has no credential set ${index}`)
  }

  const answered: string[] = []
  const unmatched: string[] = []
  const add = (list: string[], queryId: string) => {
    if (!list.includes(queryId)) list.push(queryId)
  }
  sets.forEach((set, index) => {
    const preference = preferences.credentialSets?.[index]
    if (preference === null) {
      if (set.required) refuse(`Credential set ${index} is required: it cannot be left out`)
      return
    }
    if (preference !== undefined) {
      const option = set.options[preference]
      if (option === undefined) refuse(`Credential set ${index} has no option ${preference}`)
      const missing = (option as string[]).filter((id) => !answerable(id))
      if (missing.length > 0) {
        refuse(
          `Option ${preference} of credential set ${index} cannot be answered: no credential for ${missing.join(', ')}`,
        )
      }
      for (const id of option as string[]) add(answered, id)
      return
    }
    const wanted = named.filter((id) => set.options.some((option) => option.includes(id)))
    const satisfiable = set.options.filter((option) => option.every(answerable))
    if (wanted.length > 0) {
      const option = satisfiable.find((candidate) => wanted.every((id) => candidate.includes(id)))
      if (!option) refuse(`No satisfiable option of credential set ${index} answers ${wanted.join(', ')}`)
      for (const id of option as string[]) add(answered, id)
      return
    }
    if (!set.required) return
    const [first] = satisfiable
    if (first) for (const id of first) add(answered, id)
    else for (const id of set.options.flat()) if (!answerable(id)) add(unmatched, id)
  })
  if (unmatched.length > 0) throw noMatch(request, unmatched)
  const outside = named.filter((id) => !answered.includes(id))
  if (outside.length > 0) refuse(`The chosen options of credential_sets do not include ${outside.join(', ')}`)
  return answered
}

function noMatch(request: ResolvedPresentationRequest, queryIds: string[]): NoMatchingCredentialError {
  const presentable = request.queries.some(({ format }) => (PRESENTED_FORMATS as readonly string[]).includes(format))
  return new NoMatchingCredentialError(queryIds, {
    errorCode: presentable ? 'access_denied' : 'vp_formats_not_supported',
  })
}

/** The selection of one credential for a query: its claim set's disclosure, or the paths the preferences give. */
function selectionFor(
  request: ResolvedPresentationRequest,
  queryId: string,
  credentialId: string,
  preferences: PresentationPreferences,
): PresentationSelection {
  const candidate = request.matches[queryId]?.find((item) => item.credentialId === credentialId)
  if (!candidate) refuse(`Credential ${credentialId} does not satisfy query ${queryId}`)
  const disclose = preferences.disclose?.[queryId]
  if (disclose) return { credentialId, disclosedPaths: disclose }
  const claimSetIndex = preferences.claimSets?.[queryId]
  if (claimSetIndex === undefined) return { credentialId, disclosedPaths: candidate?.disclosedPaths ?? [] }
  const query = request.queries.find(({ id }) => id === queryId)
  if (query?.claimSets?.[claimSetIndex] === undefined) refuse(`Query ${queryId} has no claim set ${claimSetIndex}`)
  const claimSet = candidate?.claimSets?.find(({ index }) => index === claimSetIndex)
  if (!claimSet) refuse(`Credential ${credentialId} does not satisfy claim set ${claimSetIndex} of query ${queryId}`)
  return { credentialId, disclosedPaths: claimSet?.disclosedPaths ?? [] }
}

/**
 * The choice to present from what the user picked: the options of `credential_sets`, the claim set of each query,
 * several credentials for a query with `multiple: true`; everything not picked as `defaultPresentationChoice` has it
 * (the first satisfiable option of each required set and no optional set; the first candidate of each query; the
 * first claim set it satisfies). Throws PresentationError, with no code, for a pick the request does not accept, and
 * NoMatchingCredentialError when a query the choice needs has no candidate.
 */
export function buildPresentationChoice(
  request: ResolvedPresentationRequest,
  preferences: PresentationPreferences = {},
): PresentationChoice {
  const answered = answeredQueries(request, preferences)
  const unmatched = answered.filter((id) => (request.matches[id]?.length ?? 0) === 0)
  if (unmatched.length > 0) throw noMatch(request, unmatched)

  const choice: PresentationChoice = { credentials: {} }
  for (const queryId of answered) {
    const query = request.queries.find(({ id }) => id === queryId)
    const first = request.matches[queryId]?.[0]?.credentialId as string
    const credentialIds = preferences.credentials?.[queryId] ?? [first]
    if (credentialIds.length === 0) refuse(`No credential given for query ${queryId}`)
    if (credentialIds.length > 1 && !query?.multiple) {
      refuse(`Query ${queryId} does not allow multiple credentials (multiple is false): give one`)
    }
    const repeated = credentialIds.find((id, index) => credentialIds.indexOf(id) !== index)
    if (repeated !== undefined) refuse(`Credential ${repeated} is given twice for query ${queryId}`)
    const [head, ...rest] = credentialIds.map((id) => selectionFor(request, queryId, id, preferences))
    choice.credentials[queryId] = head as PresentationSelection
    if (rest.length > 0) choice.additional = { ...choice.additional, [queryId]: rest }
  }
  return choice
}
