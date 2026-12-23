import type { DcqlQueryResult } from '@credo-ts/core'
import { type AgentContext, DcqlService } from '@credo-ts/core'
import type { OpenId4VpResolvedAuthorizationRequest } from '@credo-ts/openid4vc'
import { PresentationRequestError } from '../errors.js'
import type { Finding } from '../findings.js'
import {
  type AuthorityMatchOptions,
  hasOwnAuthorities,
  matchOwnAuthorities,
  withoutOwnAuthorities,
} from './authorities.js'
import type { RawDcqlQuery } from './matching.js'
import { requestFinding } from './request.js'
import type { PresentationQuery } from './types.js'

/*
 * Where a request's DCQL query comes from (the request's `dcql_query`, or the caller's settings for its `scope`), how
 * the wallet's credentials match it beyond what Credo 0.8.0-alpha does (`authorities.ts`), and the findings about the query
 * that a resolution, or a failed one, reports.
 */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message.split('\n')[0] : String(error))

/** The DCQL query medusa answers a request with, and how the wallet's credentials match it. */
export interface RequestDcql {
  dcqlQuery: RawDcqlQuery
  queryResult: DcqlQueryResult
  /** The `scope` the query was mapped from (OpenID4VP 1.0 §5.5). */
  scope?: string
  findings: Finding[]
}

/**
 * The request's DCQL query, or the one `scopes` maps its `scope` to: undefined for a request with neither, which
 * `toResolvedRequest` refuses. Fails with PresentationRequestError (`invalid_scope`) for a scope the settings map to
 * no query, or to one that is not a valid DCQL query.
 */
export async function requestDcql(
  agentContext: AgentContext,
  credo: OpenId4VpResolvedAuthorizationRequest,
  scopes: Readonly<Record<string, unknown>> | undefined,
  authorities: AuthorityMatchOptions,
): Promise<RequestDcql | undefined> {
  const payload = credo.authorizationRequestPayload as Record<string, unknown>
  const service = agentContext.resolve(DcqlService)
  let dcql: RequestDcql
  if (payload.dcql_query !== undefined && credo.dcql?.queryResult) {
    dcql = { dcqlQuery: payload.dcql_query as RawDcqlQuery, queryResult: credo.dcql.queryResult, findings: [] }
  } else if (typeof payload.scope === 'string' && payload.presentation_definition === undefined) {
    const scope = payload.scope
    const mapped = scopes?.[scope]
    if (mapped === undefined) {
      throw new PresentationRequestError(
        `medusa knows no DCQL query for scope ${scope}: map the scope to one in the settings`,
        'invalid_scope',
      )
    }
    let dcqlQuery: RawDcqlQuery
    try {
      dcqlQuery = service.validateDcqlQuery(mapped as never) as unknown as RawDcqlQuery
    } catch (cause) {
      throw new PresentationRequestError(
        `The DCQL query set for scope ${scope} is not a valid DCQL query: ${errorMessage(cause)}`,
        'invalid_scope',
        { cause },
      )
    }
    dcql = {
      dcqlQuery,
      queryResult: await service.getCredentialsForRequest(agentContext, dcqlQuery as never),
      scope,
      findings: [
        requestFinding(
          'request.scope_mapped',
          'info',
          `the request asks by scope ${scope}: medusa answers the DCQL query its settings map the scope to`,
          'OpenID4VP 1.0 §5.5',
        ),
      ],
    }
  } else {
    return undefined
  }

  if (hasOwnAuthorities(dcql.dcqlQuery)) {
    const relaxed = await service.getCredentialsForRequest(agentContext, withoutOwnAuthorities(dcql.dcqlQuery) as never)
    const matched = await matchOwnAuthorities(dcql.dcqlQuery, dcql.queryResult, relaxed, authorities)
    dcql = { ...dcql, queryResult: matched.queryResult, findings: [...dcql.findings, ...matched.findings] }
  }
  return dcql
}

/**
 * The request as medusa answers it: for a request by scope, the mapped query in `dcql_query` and no `scope`, so that
 * Credo presents to it as to any DCQL request. The request as sent stays the resolved request's `raw`.
 */
export function answeredPayload(credo: OpenId4VpResolvedAuthorizationRequest, dcql: RequestDcql | undefined) {
  if (!dcql?.scope) return credo
  const { scope: _scope, ...payload } = credo.authorizationRequestPayload as Record<string, unknown>
  return {
    ...credo,
    authorizationRequestPayload: { ...payload, dcql_query: dcql.dcqlQuery },
  } as OpenId4VpResolvedAuthorizationRequest
}

/**
 * Queries that ask for claims with `values` (OpenID4VP 1.0 §6.3): a fact the tester should see, since a credential
 * whose value differs is not offered, and medusa answers that as it answers a decline (§15.4.1).
 */
export function valuesFindings(queries: readonly PresentationQuery[]): Finding[] {
  return queries.flatMap((query) => {
    const paths = (query.claims ?? []).filter(({ values }) => values !== undefined).map(({ path }) => path)
    if (paths.length === 0) return []
    return [
      requestFinding(
        'dcql.values_requested',
        'info',
        `the query ${query.id} asks for ${paths.map((path) => JSON.stringify(path)).join(', ')} with values: a credential whose value differs is not offered, and finding none tells the verifier what a decline does (access_denied, no description)`,
        'OpenID4VP 1.0 §6.3, §15.4.1',
      ),
    ]
  })
}

/**
 * What breaks the shape of the DCQL query in a way Credo refuses outright, so that the request cannot be matched at
 * all: an mdoc `doctype_value` that is not a string (Appendix B.2.3), e.g. an array. Read from the request decoded
 * without verifying it, when its resolution failed.
 */
export function dcqlShapeFindings(request: Record<string, unknown> | undefined): Finding[] {
  const dcql = request?.dcql_query
  const queries = isObject(dcql) && Array.isArray(dcql.credentials) ? dcql.credentials.filter(isObject) : []
  return queries.flatMap((query) => {
    const doctype = isObject(query.meta) ? query.meta.doctype_value : undefined
    if (query.format !== 'mso_mdoc' || doctype === undefined || typeof doctype === 'string') return []
    return [
      requestFinding(
        'dcql.doctype_value_not_string',
        'error',
        `the query ${String(query.id)} gives meta.doctype_value as ${Array.isArray(doctype) ? 'an array' : typeof doctype} (${JSON.stringify(doctype)}), where it is one string: Credo refuses the whole DCQL query, so medusa cannot match it`,
        'OpenID4VP 1.0 Appendix B.2.3',
      ),
    ]
  })
}
