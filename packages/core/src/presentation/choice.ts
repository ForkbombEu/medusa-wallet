import { NoMatchingCredentialError } from '../errors.js'
import { PRESENTED_FORMATS, type PresentationChoice, type ResolvedPresentationRequest } from './types.js'

/**
 * What `present` sends when the caller makes no choice: the first candidate of each query the request needs, with
 * its minimum disclosure (`PresentationCandidate.disclosedPaths`). Without `credential_sets` every query is needed;
 * with them, for each required set the first option whose queries all have a candidate, and no optional set. Throws
 * NoMatchingCredentialError naming the needed queries without a candidate (for a required set none of whose options
 * can be answered, each unmatched query of its options), with `vp_formats_not_supported` when the request asks for no
 * format medusa presents. A request that needs nothing gives an empty choice, which `present` refuses.
 */
export function defaultPresentationChoice(
  request: Pick<ResolvedPresentationRequest, 'queries' | 'credentialSets' | 'matches'>,
): PresentationChoice {
  const candidates = (queryId: string) => request.matches[queryId] ?? []
  const answerable = (queryId: string) => candidates(queryId).length > 0
  const needed: string[] = []
  const unmatched: string[] = []
  const add = (list: string[], queryId: string) => {
    if (!list.includes(queryId)) list.push(queryId)
  }

  if (request.credentialSets === undefined) {
    for (const { id } of request.queries) add(answerable(id) ? needed : unmatched, id)
  } else {
    for (const set of request.credentialSets) {
      if (!set.required) continue
      const option = set.options.find((queryIds) => queryIds.every(answerable))
      if (option) for (const id of option) add(needed, id)
      else for (const id of set.options.flat()) if (!answerable(id)) add(unmatched, id)
    }
  }

  if (unmatched.length > 0) {
    const presentable = request.queries.some(({ format }) => (PRESENTED_FORMATS as readonly string[]).includes(format))
    throw new NoMatchingCredentialError(unmatched, {
      errorCode: presentable ? 'access_denied' : 'vp_formats_not_supported',
    })
  }

  const credentials: PresentationChoice['credentials'] = {}
  for (const id of needed) {
    const [first] = candidates(id)
    if (first) credentials[id] = { credentialId: first.credentialId, disclosedPaths: first.disclosedPaths }
  }
  return { credentials }
}
