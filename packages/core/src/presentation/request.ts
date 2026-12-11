import type { AgentContext, DcqlQueryResult } from '@credo-ts/core'
import type { OpenId4VpResolvedAuthorizationRequest } from '@credo-ts/openid4vc'
import type { TrustPolicy } from '../agent.js'
import { PresentationRequestError } from '../errors.js'
import type { Finding } from '../findings.js'
import { type CandidateRecord, matchDcqlQuery, type RawDcqlQuery } from './matching.js'
import { requestParameters } from './request-errors.js'
import { requestSigner, verifierTrust } from './trust.js'
import type {
  PresentationRequestDelivery,
  PresentationResponseMode,
  PresentationTransactionData,
  QueryMatchLog,
  ResolvedPresentationRequest,
  VerifierClientIdPrefix,
} from './types.js'

/** What core keeps of a resolved request, out of the frontends' sight. */
export interface ResolvedRequestState {
  credo: OpenId4VpResolvedAuthorizationRequest
  /** By query id, then credential id. */
  candidates: Map<string, Map<string, CandidateRecord>>
  /** For the exchange log: why each credential is, or is not, a candidate. */
  report: QueryMatchLog[]
}

// Credo's resolved request stays private to core: frontends only see ResolvedPresentationRequest.
const resolvedRequests = new WeakMap<ResolvedPresentationRequest, ResolvedRequestState>()

export function stateFor(request: ResolvedPresentationRequest): ResolvedRequestState {
  const state = resolvedRequests.get(request)
  if (!state) {
    throw new TypeError('ResolvedPresentationRequest must come from this wallet: use presentation.resolveRequest()')
  }
  return state
}

const PREFIXES: readonly VerifierClientIdPrefix[] = [
  'x509_san_dns',
  'x509_hash',
  'decentralized_identifier',
  'redirect_uri',
]
const RESPONSE_MODES: readonly PresentationResponseMode[] = ['direct_post', 'direct_post.jwt']

// Plain JSON, so the request survives storage and printing.
const plainJson = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T

/** How the request reached the wallet, from the URI as given. */
export function requestDelivery(uri: string): PresentationRequestDelivery {
  const parameters = requestParameters(uri)
  if (parameters.has('request')) return { type: 'by_value' }
  const requestUri = parameters.get('request_uri')
  if (requestUri === null) return { type: 'plain' }
  const method = (parameters.get('request_uri_method') ?? 'get').toLowerCase()
  return { type: 'by_reference', requestUri, requestUriMethod: method === 'post' ? 'post' : 'get' }
}

/** A finding of area `presentation` in the `request` step. */
export function requestFinding(code: string, severity: Finding['severity'], message: string, spec?: string): Finding {
  return {
    code: `vp.${code}`,
    severity,
    message,
    ...(spec !== undefined && { spec }),
    step: 'request',
    area: 'presentation',
  }
}

/** What the way the request was delivered says. */
function deliveryFindings(delivery: PresentationRequestDelivery): Finding[] {
  if (delivery.type !== 'by_reference' || delivery.requestUriMethod !== 'post') return []
  return [
    requestFinding(
      'request.request_uri_post',
      'warning',
      'request_uri_method=post: the Request Object was fetched with an empty POST, no wallet_metadata and no wallet_nonce sent',
      'OpenID4VP 1.0 §5.10',
    ),
  ]
}

/**
 * Maps the request Credo resolved and verified to the domain, refusing what medusa does not answer: a client id
 * prefix, response mode or response type it does not support, or a request without a DCQL query.
 */
export async function toResolvedRequest(
  agentContext: AgentContext,
  trust: TrustPolicy,
  uri: string,
  credo: OpenId4VpResolvedAuthorizationRequest,
): Promise<ResolvedPresentationRequest> {
  const payload = credo.authorizationRequestPayload as Record<string, unknown>
  const prefix = credo.verifier.clientIdPrefix
  if (!(PREFIXES as readonly string[]).includes(prefix)) {
    throw new PresentationRequestError(
      `medusa does not answer verifiers with client id prefix ${prefix}`,
      'invalid_request',
    )
  }
  if (payload.response_type !== 'vp_token') {
    throw new PresentationRequestError(
      `medusa answers response_type vp_token only, not ${String(payload.response_type)}`,
      'unsupported_response_type',
    )
  }
  const responseMode = payload.response_mode
  if (!(RESPONSE_MODES as readonly unknown[]).includes(responseMode)) {
    throw new PresentationRequestError(
      `medusa answers with response_mode direct_post or direct_post.jwt, not ${String(responseMode)}`,
      'invalid_request',
    )
  }
  const responseUri = payload.response_uri
  if (typeof responseUri !== 'string')
    throw new PresentationRequestError('The request has no response_uri', 'invalid_request')
  const queryResult: DcqlQueryResult | undefined = credo.dcql?.queryResult
  if (!queryResult || payload.dcql_query === undefined) {
    // medusa maps no `scope` to a query: a scope alone is one it does not know (§8.5 `invalid_scope`).
    if (payload.scope !== undefined && payload.presentation_definition === undefined) {
      throw new PresentationRequestError(
        `medusa knows no DCQL query for scope ${String(payload.scope)}`,
        'invalid_scope',
      )
    }
    throw new PresentationRequestError(
      'medusa answers DCQL queries only: the request has no dcql_query',
      'invalid_request',
    )
  }

  const signed = credo.signedAuthorizationRequest
  const signer = signed ? requestSigner(signed.signer, String(signed.signer.alg ?? signed.header.alg)) : undefined
  const x5c = signed?.signer.method === 'x5c' ? signed.signer.x5c : undefined
  const matching = matchDcqlQuery(payload.dcql_query as RawDcqlQuery, queryResult)
  const delivery = requestDelivery(uri)

  const transactionData: PresentationTransactionData[] | undefined = credo.transactionData?.map(({ entry }) => {
    const decoded = plainJson(entry.transactionData) as Record<string, unknown> & {
      credential_ids: string[]
      transaction_data_hashes_alg?: string[]
    }
    return {
      type: String(decoded.type),
      queryIds: decoded.credential_ids,
      ...(decoded.transaction_data_hashes_alg && { hashAlgorithms: decoded.transaction_data_hashes_alg }),
      matchedQueryIds: decoded.credential_ids.filter((id) => (matching.matches[id]?.length ?? 0) > 0),
      decoded,
      encoded: entry.encoded,
    }
  })

  const resolved: ResolvedPresentationRequest = {
    verifier: {
      clientIdPrefix: prefix as VerifierClientIdPrefix,
      clientId: credo.verifier.effectiveClientId,
      ...(signer && { signer }),
      trust: await verifierTrust(agentContext, trust, signer, x5c),
    },
    responseMode: responseMode as PresentationResponseMode,
    responseUri,
    requestDelivery: delivery,
    nonce: String(payload.nonce),
    ...(typeof payload.state === 'string' && { state: payload.state }),
    queries: matching.queries,
    ...(matching.credentialSets && { credentialSets: matching.credentialSets }),
    matches: matching.matches,
    unmatched: matching.unmatched,
    ...(transactionData && { transactionData }),
    findings: deliveryFindings(delivery),
    raw: plainJson(payload),
  }
  resolvedRequests.set(resolved, { credo, candidates: matching.candidates, report: matching.report })
  return resolved
}
