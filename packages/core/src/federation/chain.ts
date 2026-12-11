import { fetchErrorMessage } from '../exchanges/http.js'
import { type DecodedJws, decodeJws, verifyJws } from './jws.js'
import type { FederationJwk } from './types.js'

/**
 * OpenID Federation 1.0 trust chain resolution, bottom-up: the leaf's Entity Configuration, then for each
 * of its `authority_hints` the superior's Entity Configuration and the Subordinate Statement it serves about the leaf
 * from its `federation_fetch_endpoint`, and so on up to a trust anchor whose keys are pinned. Each statement is checked
 * for its `typ`, `iss`, `sub`, `iat` and `exp`, and verified with the keys the statement above it gives for its issuer,
 * the pinned keys for the anchor's.
 *
 * `invalid` means a statement was fetched and is wrong, or the chain the statements declare is broken. A request
 * that gets no answer (a network error, a timeout) or a transient one (HTTP 5xx, 408, 429) is `unknown`, with
 * `unreachable` set and a reason naming the URL and the error: it says nothing of the issuer.
 */

export const ENTITY_STATEMENT_TYPE = 'entity-statement+jwt'
const WELL_KNOWN = '/.well-known/openid-federation'
// Tolerated clock difference for `iat`, in seconds.
const CLOCK_SKEW = 60
const DEFAULT_MAX_SUPERIORS = 5
const DEFAULT_TIMEOUT_MS = 10_000

export interface ChainResolutionOptions {
  /** Every federation request goes through it, so the exchange log records it. */
  fetch: typeof globalThis.fetch
  /** Trust anchors by Entity Identifier, with their pinned keys. */
  anchors: ReadonlyMap<string, readonly FederationJwk[]>
  allowInsecureHttp?: boolean
  /** Milliseconds since the epoch; defaults to the clock. */
  now?: () => number
  /** How many superiors a chain may climb; defaults to 5. */
  maxSuperiors?: number
  /** Per request; defaults to 10 s. */
  timeoutMs?: number
}

/** A verified entity statement: its signed JWS and its claims. */
export interface EntityStatement {
  jws: DecodedJws
  iss: string
  sub: string
  exp: number
  payload: Record<string, unknown>
}

export type ChainResolution =
  | { status: 'trusted'; anchor: string; statements: EntityStatement[] }
  | { status: 'unknown'; reason: string; unreachable?: true }
  | { status: 'invalid'; reason: string }

type Failure = Extract<ChainResolution, { reason: string }>

/** Ends resolution along one path, with what the result reports. */
class ChainFailure extends Error {
  constructor(
    readonly status: Failure['status'],
    message: string,
    /** A request got no answer, or a transient one: the chain could not be fetched, rather than found wrong. */
    readonly unreachable = false,
  ) {
    super(message)
  }

  toResolution(): Failure {
    if (this.status === 'invalid') return { status: 'invalid', reason: this.message }
    return { status: 'unknown', reason: this.message, ...(this.unreachable && { unreachable: true }) }
  }
}

const unknown = (reason: string) => new ChainFailure('unknown', reason)
const unreachable = (reason: string) => new ChainFailure('unknown', reason, true)
const invalid = (reason: string) => new ChainFailure('invalid', reason)
const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

/**
 * HTTP statuses that say the server could not answer now, not that the statement is absent: 5xx (RFC 9110 §15.6,
 * OpenID Federation 1.0 §8.9 `server_error` and `temporarily_unavailable`), 408 Request Timeout and 429 Too Many
 * Requests.
 */
const isTransientStatus = (status: number) => status >= 500 || status === 408 || status === 429

export const entityConfigurationUrl = (entityId: string) => `${entityId.replace(/\/$/, '')}${WELL_KNOWN}`

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
}

function jwksKeys(statement: EntityStatement): FederationJwk[] {
  const keys = (statement.payload.jwks as { keys?: unknown } | undefined)?.keys
  return Array.isArray(keys) ? (keys as FederationJwk[]) : []
}

/** What fetching and checking one entity statement needs. */
export type StatementOptions = Pick<ChainResolutionOptions, 'fetch' | 'allowInsecureHttp' | 'now' | 'timeoutMs'>

/** Fetches entity statements and checks their claims and signatures, failing with a `ChainFailure`. */
function statementReader({
  fetch,
  allowInsecureHttp = false,
  now = Date.now,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}: StatementOptions) {
  function checkUrl(url: string, what: string): URL {
    let parsed: URL
    try {
      parsed = new URL(url)
    } catch {
      throw invalid(`${what} ${url} is not a URL`)
    }
    if (parsed.protocol !== 'https:' && !(allowInsecureHttp && parsed.protocol === 'http:')) {
      throw invalid(`${what} ${url} is not https`)
    }
    return parsed
  }

  const failedRequest = (cause: unknown) =>
    cause instanceof Error && cause.name === 'TimeoutError'
      ? `no answer within ${timeoutMs} ms`
      : fetchErrorMessage(cause)

  /**
   * Fetches an entity statement. No answer, or a transient HTTP error, is `unreachable`; `missing` says what any
   * other HTTP error means for the chain.
   */
  async function fetchStatement(url: URL, missing: (status: number) => ChainFailure): Promise<DecodedJws> {
    let response: Response
    try {
      response = await fetch(url.toString(), {
        headers: { accept: `application/${ENTITY_STATEMENT_TYPE}` },
        signal: AbortSignal.timeout(timeoutMs),
      })
    } catch (cause) {
      throw unreachable(`could not fetch ${url}: ${failedRequest(cause)}`)
    }
    if (isTransientStatus(response.status)) {
      const statusText = response.statusText === '' ? '' : ` ${response.statusText}`
      throw unreachable(`could not fetch ${url}: HTTP ${response.status}${statusText}`)
    }
    if (!response.ok) throw missing(response.status)
    let body: string
    try {
      body = await response.text()
    } catch (cause) {
      throw unreachable(`could not read the answer of ${url}: ${failedRequest(cause)}`)
    }
    let jws: DecodedJws
    try {
      jws = decodeJws(body)
    } catch (cause) {
      throw invalid(`${url} answered no entity statement (${errorMessage(cause)})`)
    }
    if (jws.header.typ !== ENTITY_STATEMENT_TYPE) {
      throw invalid(`${url} answered a statement of typ ${String(jws.header.typ)}, not ${ENTITY_STATEMENT_TYPE}`)
    }
    return jws
  }

  /** Checks the claims every entity statement must carry and returns it; its signature is checked separately. */
  function statementOf(jws: DecodedJws, iss: string, sub: string, what: string): EntityStatement {
    const { payload } = jws
    if (payload.iss !== iss) throw invalid(`${what} is issued by ${String(payload.iss)}, not ${iss}`)
    if (payload.sub !== sub) throw invalid(`${what} is about ${String(payload.sub)}, not ${sub}`)
    const seconds = Math.floor(now() / 1000)
    if (typeof payload.iat !== 'number') throw invalid(`${what} has no iat`)
    if (payload.iat > seconds + CLOCK_SKEW) throw invalid(`${what} is issued in the future`)
    if (typeof payload.exp !== 'number') throw invalid(`${what} has no exp`)
    if (payload.exp <= seconds) throw invalid(`${what} expired at ${new Date(payload.exp * 1000).toISOString()}`)
    const statement: EntityStatement = { jws, iss, sub, exp: payload.exp, payload }
    if (jwksKeys(statement).length === 0) throw invalid(`${what} has no jwks`)
    // Extensions medusa does not implement must not be silently ignored.
    if (jws.header.crit !== undefined) throw invalid(`${what} has critical header parameters medusa does not support`)
    if (payload.crit !== undefined) throw invalid(`${what} has critical claims medusa does not support`)
    return statement
  }

  async function verify(statement: EntityStatement, keys: readonly FederationJwk[], what: string): Promise<void> {
    try {
      await verifyJws(statement.jws, keys)
    } catch (cause) {
      throw invalid(`${what}: ${errorMessage(cause)}`)
    }
  }

  return { checkUrl, fetchStatement, statementOf, verify }
}

/**
 * Fetches `entityId`'s Entity Configuration and checks it as any statement of a chain, signed by a key of its own
 * `jwks`. That proves only that whoever answered holds those keys: it says nothing of whom they belong to. Throws
 * with the reason.
 */
export async function fetchSelfSignedEntityConfiguration(
  entityId: string,
  options: StatementOptions,
): Promise<EntityStatement> {
  const { checkUrl, fetchStatement, statementOf, verify } = statementReader(options)
  const what = `the Entity Configuration of ${entityId}`
  const url = checkUrl(entityConfigurationUrl(entityId), what)
  const statement = statementOf(
    await fetchStatement(url, (status) => invalid(`${entityId} publishes no Entity Configuration (HTTP ${status})`)),
    entityId,
    entityId,
    what,
  )
  await verify(statement, jwksKeys(statement), what)
  return statement
}

export async function resolveTrustChain(entityId: string, options: ChainResolutionOptions): Promise<ChainResolution> {
  const { anchors, maxSuperiors = DEFAULT_MAX_SUPERIORS } = options
  const { checkUrl, fetchStatement, statementOf, verify } = statementReader(options)

  /** An entity's Entity Configuration, self-signed: with its pinned keys for an anchor, its own `jwks` otherwise. */
  async function entityConfiguration(
    id: string,
    missing: (status: number) => ChainFailure,
    what: string,
  ): Promise<EntityStatement> {
    const url = checkUrl(entityConfigurationUrl(id), what)
    const statement = statementOf(await fetchStatement(url, missing), id, id, what)
    const pinned = anchors.get(id)
    await verify(statement, pinned ?? jwksKeys(statement), pinned ? `${what} is not signed by its pinned keys` : what)
    return statement
  }

  type Climb = { anchor: string; statements: EntityStatement[] }

  /**
   * From `subject`, whose Entity Configuration is verified as self-signed, to an anchor through `superiorId`. Returns
   * the Subordinate Statement about `subject` and every statement above it, the anchor's Entity Configuration last.
   */
  async function climb(subject: EntityStatement, superiorId: string, visited: string[]): Promise<Climb> {
    if (visited.length > maxSuperiors) throw invalid(`the chain climbs more than ${maxSuperiors} superiors`)
    if (visited.includes(superiorId)) throw invalid(`the authority_hints loop through ${superiorId}`)
    const subjectId = subject.sub
    // A superior MUST publish its Entity Configuration (§9): a 4xx for it breaks the chain the subject declares.
    const superior = await entityConfiguration(
      superiorId,
      (status) => invalid(`authority hint ${superiorId} publishes no Entity Configuration (HTTP ${status})`),
      `the Entity Configuration of ${superiorId}`,
    )
    const federation = superior.payload.metadata as { federation_entity?: { federation_fetch_endpoint?: unknown } }
    const endpoint = federation?.federation_entity?.federation_fetch_endpoint
    if (typeof endpoint !== 'string') throw invalid(`${superiorId} has no federation_fetch_endpoint`)
    const fetchUrl = checkUrl(endpoint, `the federation_fetch_endpoint of ${superiorId}`)
    fetchUrl.searchParams.set('sub', subjectId)
    const what = `the statement of ${superiorId} about ${subjectId}`
    const statement = statementOf(
      await fetchStatement(fetchUrl, (status) =>
        status === 404
          ? unknown(`${superiorId} has no Subordinate Statement about ${subjectId} (HTTP 404)`)
          : invalid(`${superiorId} answered HTTP ${status} for its statement about ${subjectId}`),
      ),
      superiorId,
      subjectId,
      what,
    )
    // The superior vouches for the subject's keys: the subject's own Entity Configuration must be signed by one.
    await verify(
      subject,
      jwksKeys(statement),
      `the Entity Configuration of ${subjectId} is not signed by a key ${superiorId} vouches for`,
    )

    const pinned = anchors.get(superiorId)
    if (pinned) {
      await verify(statement, pinned, what)
      return { anchor: superiorId, statements: [statement, superior] }
    }
    const hints = stringArray(superior.payload.authority_hints)
    if (hints.length === 0) throw unknown(`the chain ends at ${superiorId}, which is not a trusted anchor`)
    const above = await firstChain(hints, (hint) => climb(superior, hint, [...visited, superiorId]))
    // Signed with the keys the statement above gives for the superior, not with whatever its own configuration lists.
    await verify(statement, jwksKeys(above.statements[0] as EntityStatement), what)
    return { anchor: above.anchor, statements: [statement, ...above.statements] }
  }

  /** The first hint that leads to an anchor; else the first broken path, or the first one that ends nowhere known. */
  async function firstChain(hints: string[], attempt: (hint: string) => Promise<Climb>): Promise<Climb> {
    const failures: ChainFailure[] = []
    for (const hint of hints) {
      try {
        return await attempt(hint)
      } catch (error) {
        if (!(error instanceof ChainFailure)) throw error
        failures.push(error)
      }
    }
    throw failures.find((failure) => failure.status === 'invalid') ?? (failures[0] as ChainFailure)
  }

  try {
    // OpenID Federation 1.0 §9: a Leaf Entity SHOULD publish its Entity Configuration, Intermediates and Trust
    // Anchors MUST. An issuer that answers HTTP 4xx for it publishes none: it is in no federation medusa can see, and
    // no chain was fetched that could be wrong. A superior that answers 4xx breaks the chain (`climb`).
    const leaf = await entityConfiguration(
      entityId,
      (status) => unknown(`${entityId} publishes no Entity Configuration (HTTP ${status})`),
      `the Entity Configuration of ${entityId}`,
    )
    if (anchors.has(entityId)) return { status: 'trusted', anchor: entityId, statements: [leaf] }
    const hints = stringArray(leaf.payload.authority_hints)
    if (hints.length === 0) throw unknown(`the Entity Configuration of ${entityId} names no authority_hints`)
    const { anchor, statements } = await firstChain(hints, (hint) => climb(leaf, hint, []))
    return { status: 'trusted', anchor, statements: [leaf, ...statements] }
  } catch (error) {
    if (error instanceof ChainFailure) return error.toResolution()
    // Not a verdict on any statement, so not `invalid`: medusa could not tell.
    return { status: 'unknown', reason: `trust resolution failed: ${errorMessage(error)}` }
  }
}

/**
 * The metadata of `entityType` the chain gives the leaf: its Entity Configuration's, with the parameters the
 * Subordinate Statement about it sets in `metadata` overriding them. `metadata_policy` is not
 * applied; `policyIgnored` says whether the chain has one.
 */
export function chainMetadata(
  statements: readonly EntityStatement[],
  entityType: string,
): { metadata: Record<string, unknown> | undefined; policyIgnored: boolean } {
  const of = (statement: EntityStatement | undefined, claim: string) =>
    (statement?.payload[claim] as Record<string, Record<string, unknown> | undefined> | undefined)?.[entityType]
  const [leaf, superior] = statements
  const own = of(leaf, 'metadata')
  const overrides = of(superior, 'metadata')
  const metadata = own || overrides ? { ...own, ...overrides } : undefined
  const policyIgnored = statements.slice(1).some((statement) => statement.payload.metadata_policy !== undefined)
  return { metadata, policyIgnored }
}
