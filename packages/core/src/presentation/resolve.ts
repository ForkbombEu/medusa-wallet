import { type AgentContext, DcqlService, Kms, TypedArrayEncoder, X509Certificate } from '@credo-ts/core'
import {
  getOid4vcCallbacks,
  OpenId4VpHolderService,
  type OpenId4VpResolvedAuthorizationRequest,
} from '@credo-ts/openid4vc'
import {
  getOpenid4vpClientId,
  isOpenid4vpAuthorizationRequestDcApi,
  isOpenid4vpAuthorizationRequestIae,
  Openid4vpClient,
  parseAuthorizationRequestVersion,
  parseTransactionData,
  validateOpenid4vpAuthorizationRequestPayload,
} from '@openid4vc/openid4vp'
import type { MedusaAgent } from '../agent.js'
import { PresentationRequestError } from '../errors.js'
import type { Finding } from '../findings.js'
import { requestParameters, requestUriParameters } from './request-errors.js'
import { checkRequestObject, type RequestObject, readRequestObject } from './request-object.js'
import { acceptedRequest, acceptedRequestUri, asSent, transactionDataAsSent } from './tolerance.js'
import { signerCertificate } from './trust.js'
import type { PresentationRequestSigner, VerifierClientIdPrefix, VerifierTrust } from './types.js'
import { readableParameters, readableUri, responseTypeFindings } from './unsupported.js'
import { checkAttestedRequest } from './verifier-attestation.js'
import type { VerifierAttesterJwk } from './verifier-attesters.js'
import {
  didBinding,
  redirectUriBinding,
  signatureInvalid,
  UNAUTHENTICATED,
  x509HashBinding,
  x509SanDnsBinding,
} from './verifier-binding.js'
import { applyTrustedClientIds } from './verifier-client-id.js'
import {
  checkFederatedRequest,
  type FederatedRequestCheck,
  type VerifierFederationOptions,
} from './verifier-federation.js'
import { checkX509Chain, trustFinding } from './verifier-x509.js'
import { verifyWithDid, verifyWithJwk } from './verify-jws.js'

/**
 * Resolves an OpenID4VP authorization request as Credo 0.8.0-alpha's holder does (`OpenId4VpHolderService
 * .resolveAuthorizationRequest`: the request resolved by `@openid4vc/openid4vp`, then the DCQL query against the
 * wallet's credentials), but without the library's `resolveOpenid4vpAuthorizationRequest`, which throws on what medusa
 * has to report on: a Request Object signature that does not verify, a client id its signer does not match, a
 * pre-registered verifier, and the `verifier_attestation` and `openid_federation` prefixes Credo refuses. medusa takes
 * its steps itself, with the library's exported pieces where they report nothing:
 *
 * - The Request Object is fetched with GET and decoded (`request-object.ts`), and refused only when there is nothing to
 *   resolve: unreadable, encrypted to no key of medusa's, without `client_id`. An `exp` past or `nbf` ahead, another
 *   `typ`, or another `client_id` than the request's are `error` findings of area `presentation`: the request is
 *   resolved under the Request Object's own `client_id`.
 * - The payload is parsed and validated by the library (`parseOpenid4vpAuthorizationRequest`,
 *   `validateOpenid4vpAuthorizationRequestPayload`, `parseAuthorizationRequestVersion`, `getOpenid4vpClientId`,
 *   `parseTransactionData`), whose failures fail the resolution. A `response_type` other than `vp_token`, which its
 *   schemas refuse outright, is reported first (`vp.request.response_type_unsupported`) and read as `vp_token`, so the
 *   rest of the request is still checked; the caller then refuses it (`responseTypeRefusal`).
 * - What authenticates the verifier is checked by medusa and reported, never refused: the signature, with the key the
 *   prefix names (an `x5c` leaf, `verifier-x509.ts` checking its chain apart; a Verifier Attestation's `cnf` key,
 *   `verifier-attestation.ts`; the federation key its `kid` names, `verifier-federation.ts`, or without a `kid`, which
 *   the library would refuse and medusa reports, the key of the federation's metadata that verifies it; a DID through
 *   Credo's callback), and the client id binding (`verifier-binding.ts`). Each failure is an `error` finding of area
 *   `trust`, and makes `verifier.trust` `invalid`; a pre-registered verifier, which medusa knows none of, is one too
 *   (`trust.verifier.pre_registered_unknown`). Strict mode for `trust` refuses them (`presentation.ts`).
 * - What a prefix requires of the request's form is reported too, as a finding of area `trust`, where the request can
 *   still be answered: an `x509_*` request without `x5c` or whose `x5c` leaf cannot be read (`error`s,
 *   `trust.verifier.x5c_missing`, `.x5c_leaf_unreadable`, both leaving it unauthenticated), a signed `redirect_uri`
 *   request (a `warning`, `trust.verifier.redirect_uri_signed`: §5.9.3 says it cannot be signed, and sets no MUST), a
 *   prefix medusa does not answer, a draft's `x509_san_uri` (a `warning`, `trust.verifier.client_id_prefix_unsupported`:
 *   §5.9.2 lets the wallet refuse it or not; the verifier then `unknown`, as a pre-registered one), and `origin` outside
 *   the DC API (an `error`, `trust.verifier.origin_outside_dc_api`: §5.9.3 has the wallet refuse it; the verifier
 *   `unknown`). The library throws on that last one, so medusa reports it before the library sees the request, then has
 *   the library validate the rest under a client id it accepts (`withStandInClientId`): every other check still runs,
 *   and the request is answered under its client id as sent (`withClientIdAsSent`). What stays a failure
 *   (`invalid_request`): an unsigned request under a prefix that needs a signature, and a `decentralized_identifier`
 *   one whose `kid` names no DID key.
 *
 * The resolved request keeps Credo's `OpenId4VpResolvedAuthorizationRequest` shape and the effective client id as sent,
 * so Credo's holder answers it, and the presentation is bound to that client id whatever the checks found.
 *
 * For a `request_uri_method=post` request, `walletNonce` is the `wallet_nonce` the Request Object carries back:
 * `@openid4vc/openid4vp` 0.11.0 refuses a request whose `wallet_nonce` differs from the one it expects, so it is told
 * that value; medusa checks the nonce itself (`request-uri-post.ts`).
 *
 * Every finding is also added to `found` as soon as it is known, so that a failure later in the resolution (a
 * malformed DCQL query, `transaction_data` naming no query) keeps what was found before it.
 *
 * For `openid_federation` the resolved request carries the federation's `openid_credential_verifier` metadata as its
 * `client_metadata` (§5.9.3 has the wallet ignore the request's), so Credo encrypts the response to the keys the
 * federation vouches for; `withVerifierMetadata` hands Credo the same metadata when it answers. Without such metadata
 * the request's `client_metadata` is left out all the same.
 */

export interface VerifierTrustOptions {
  /** The verifier trust anchors, read (`readVerifierTrustAnchors`). */
  anchors: readonly X509Certificate[]
  /** The verifier trusted client ids, read (`readVerifierTrustedClientIds`). */
  trustedClientIds: ReadonlySet<string>
  /** The Verifier Attestation issuers configured by their keys, read (`readVerifierAttesters`). */
  attesters: ReadonlyMap<string, readonly VerifierAttesterJwk[]>
  /** The wallet's federation trust anchors and fetch. */
  federation: VerifierFederationOptions
}

/** What medusa found about the verifier while it resolved the request. */
export interface VerifierCheck {
  trust: VerifierTrust
  findings: Finding[]
  /** Who signed the Request Object, as medusa read it; absent for an unsigned request. */
  signer?: PresentationRequestSigner
  /** For `openid_federation`: the metadata the federation gives, in place of the request's `client_metadata`. */
  clientMetadata?: Record<string, unknown>
}

export interface ResolvedAuthorizationRequest {
  credo: OpenId4VpResolvedAuthorizationRequest
  verifier: VerifierCheck
}

/**
 * The client id prefixes medusa answers: OpenID4VP 1.0 §5.9.2 and §5.9.3, `x509_san_uri` aside, which it reports
 * (`trust.verifier.client_id_prefix_unsupported`) and answers under the client id as sent.
 */
export const VERIFIER_CLIENT_ID_PREFIXES: readonly VerifierClientIdPrefix[] = [
  'x509_san_dns',
  'x509_hash',
  'decentralized_identifier',
  'redirect_uri',
  'verifier_attestation',
  'openid_federation',
  'pre-registered',
]

type Callbacks = ReturnType<typeof getOid4vcCallbacks>

const thumbprint = (publicJwk: Record<string, unknown>) =>
  TypedArrayEncoder.toBase64Url(Kms.PublicJwk.fromUnknown(publicJwk).getJwkThumbprint('sha-256'))

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const refuse = (message: string) => new PresentationRequestError(message, 'invalid_request')

/** `origin:`, or the drafts' `web-origin:`: Client Identifier Prefixes of the DC API only (OpenID4VP 1.0 Appendix A). */
const ORIGIN_PREFIX = /^(web-)?origin:/

/**
 * A client id under prefix `origin` outside the DC API, which OpenID4VP 1.0 §5.9.3 has the wallet refuse ("MUST NOT
 * accept"): nothing authenticates it there. `@openid4vc/openid4vp` 0.11.0 throws on it, so medusa reports it first.
 */
function originOutsideDcApi(clientId: string): Finding[] {
  if (!ORIGIN_PREFIX.test(clientId)) return []
  return [
    trustFinding(
      'trust.verifier',
      'origin_outside_dc_api',
      'error',
      `the client id ${clientId} uses prefix origin, which a wallet must not accept outside the Digital Credentials API: nothing authenticates the verifier`,
      'OpenID4VP 1.0 §5.9.3',
    ),
  ]
}

/**
 * `request` with an `origin` client id, which `@openid4vc/openid4vp` 0.11.0 throws on wherever it reads one, replaced by
 * one it accepts: under the prefix that says the same of the OpenID4VP version (`x509_hash` since draft 25, as `origin`;
 * `x509_san_uri` before, as `web-origin`). Any other request is given back as it is. The stand-in never leaves the
 * wallet: no response carries the client id, and what is signed over it is given the real one (`withClientIdAsSent`).
 */
export function withStandInClientId<T extends Record<string, unknown>>(request: T): T {
  const clientId = request.client_id
  if (typeof clientId !== 'string' || !ORIGIN_PREFIX.test(clientId)) return request
  const prefix = clientId.startsWith('web-') ? 'x509_san_uri' : 'x509_hash'
  return { ...request, client_id: `${prefix}:${clientId.replace(ORIGIN_PREFIX, '')}` }
}

/**
 * The prefix and identifier of the request's client id, as `@openid4vc/openid4vp`'s `getOpenid4vpClientId` reads them.
 * It throws on an `origin` client id, already reported (`originOutsideDcApi`), so medusa reads that one itself; under a
 * draft's `client_id_scheme`, that scheme is the prefix whatever the client id starts with.
 */
function effectiveClientId(
  clientId: string,
  parsed: Record<string, unknown>,
  version: ReturnType<typeof parseAuthorizationRequestVersion>,
): { clientIdPrefix: string; clientIdIdentifier: string; effectiveClientId: string } {
  const read = (id: string) =>
    getOpenid4vpClientId({
      clientId: id,
      legacyClientIdScheme: parsed.client_id_scheme as never,
      responseMode: parsed.response_mode as never,
      version,
    })
  if (!ORIGIN_PREFIX.test(clientId)) return read(clientId)
  const identifier = clientId.replace(ORIGIN_PREFIX, '')
  if (parsed.client_id_scheme === undefined) {
    return { clientIdPrefix: 'origin', clientIdIdentifier: identifier, effectiveClientId: clientId }
  }
  return { ...read(identifier), clientIdIdentifier: clientId, effectiveClientId: clientId }
}

/** The DID URL a Request Object's `kid` names: a DID URL, or a fragment of its `iss` DID. */
function didUrlOf({ header, payload }: RequestObject): string | undefined {
  const kid = header.kid
  if (typeof kid !== 'string') return undefined
  if (kid.startsWith('did:')) return kid
  if (kid.startsWith('#') && typeof payload.iss === 'string' && payload.iss.startsWith('did:')) {
    return `${payload.iss}${kid}`
  }
  return undefined
}

/** The `x5c` of a Request Object's header, leaf first; empty without one. */
const x5cOf = ({ header }: RequestObject): string[] =>
  Array.isArray(header.x5c) ? header.x5c.filter((item): item is string => typeof item === 'string') : []

/** The leaf of an `x5c`, or why it cannot be read. */
function leafOf(x5c: readonly string[]): { leaf: X509Certificate } | { unreadable: string } {
  try {
    return { leaf: X509Certificate.fromEncodedCertificate(x5c[0] as string) }
  } catch (error) {
    return { unreadable: error instanceof Error ? error.message : String(error) }
  }
}

/** The certificates of an `x5c` medusa can read, leaf first; an unreadable one is left out (its findings say). */
function readableChain(x5c: readonly string[]): NonNullable<PresentationRequestSigner['chain']> {
  return x5c.flatMap((encoded) => {
    try {
      return [signerCertificate(encoded)]
    } catch {
      return []
    }
  })
}

/** Verifies a Request Object signed by a DID through Credo's callback: its key, or why it does not verify. */
async function checkDidSignature(
  callbacks: Callbacks,
  requestObject: RequestObject,
  didUrl: string,
): Promise<{ publicJwk?: Record<string, unknown>; failure?: string }> {
  try {
    const result = await verifyWithDid(callbacks, requestObject, didUrl)
    if (result.verified) return { publicJwk: result.publicJwk }
    return { failure: `the Request Object does not verify with the key of ${didUrl}` }
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    return { failure: `the Request Object does not verify with the key of ${didUrl}: ${reason}` }
  }
}

/**
 * An `x5c` signer: its leaf key verifies the Request Object or not; its chain is checked apart. A leaf that cannot be
 * read leaves the request unauthenticated (`trust.verifier.x5c_leaf_unreadable`): nothing verifies its signature.
 */
async function x5cSigner(
  agentContext: AgentContext,
  requestObject: RequestObject,
  x5c: readonly string[],
  findings: Finding[],
): Promise<PresentationRequestSigner> {
  const alg = String(requestObject.header.alg)
  const read = leafOf(x5c)
  if ('unreadable' in read) {
    findings.push(
      trustFinding(
        'trust.verifier',
        'x5c_leaf_unreadable',
        'error',
        `the signing certificate of the Request Object cannot be read, so its signature cannot be verified: ${read.unreadable}`,
        'OpenID4VP 1.0 §5.9.3',
      ),
    )
    return { method: 'x5c', alg, chain: readableChain(x5c) }
  }
  const publicJwk = read.leaf.publicJwk.toJson() as Record<string, unknown>
  if (!(await verifyWithJwk(agentContext, requestObject.compact, publicJwk))) {
    findings.push(signatureInvalid('the Request Object signature does not verify with the key of its x5c leaf'))
  }
  return { method: 'x5c', alg, chain: readableChain(x5c), thumbprint: thumbprint(publicJwk) }
}

/** A DID signer: Credo resolves the DID and verifies the Request Object with the key `kid` names. */
async function didSigner(
  callbacks: Callbacks,
  requestObject: RequestObject,
  didUrl: string,
  findings: Finding[],
): Promise<PresentationRequestSigner> {
  const { publicJwk, failure } = await checkDidSignature(callbacks, requestObject, didUrl)
  if (failure) findings.push(signatureInvalid(failure))
  return {
    method: 'did',
    alg: String(requestObject.header.alg),
    didUrl,
    ...(publicJwk && { thumbprint: thumbprint(publicJwk) }),
  }
}

/**
 * Who signed a Request Object whose prefix gives medusa no key to check it with (a pre-registered verifier, a prefix
 * medusa does not answer, a signed `redirect_uri` request): the key its header names, if any, which verifies it or not.
 */
async function headerSigner(
  agentContext: AgentContext,
  callbacks: Callbacks,
  requestObject: RequestObject,
  findings: Finding[],
): Promise<PresentationRequestSigner | undefined> {
  const x5c = x5cOf(requestObject)
  const didUrl = didUrlOf(requestObject)
  const jwk = requestObject.header.jwk
  if (x5c.length > 0) return x5cSigner(agentContext, requestObject, x5c, findings)
  if (didUrl) return didSigner(callbacks, requestObject, didUrl, findings)
  if (!isObject(jwk)) return undefined
  if (!(await verifyWithJwk(agentContext, requestObject.compact, jwk))) {
    findings.push(signatureInvalid('the Request Object signature does not verify with the jwk in its header'))
  }
  return { method: 'jwk', alg: String(requestObject.header.alg), thumbprint: thumbprint(jwk) }
}

/** Who signed an `openid_federation` Request Object, as checkFederatedRequest read it. */
function federationSigner(result: FederatedRequestCheck, alg: string): PresentationRequestSigner {
  return {
    method: 'federation',
    alg,
    entityId: result.entityId,
    ...(result.kid !== undefined && { kid: result.kid }),
    ...(result.publicJwk && { thumbprint: thumbprint(result.publicJwk) }),
  }
}

interface VerifierCheckOptions {
  prefix: VerifierClientIdPrefix
  /** The client id without its prefix. */
  identifier: string
  payload: Record<string, unknown>
  requestObject?: RequestObject
  trust: VerifierTrustOptions
}

/**
 * What authenticates the verifier, under its client id prefix: the Request Object's signature, the client id binding,
 * and the trust in its signer. Reports, never refuses, except what the prefix requires of the request's form.
 */
export async function checkVerifier(
  agentContext: AgentContext,
  callbacks: Callbacks,
  { prefix, identifier, payload, requestObject, trust: { anchors, attesters, federation } }: VerifierCheckOptions,
): Promise<VerifierCheck> {
  const checkedAt = new Date().toISOString()
  const findings: Finding[] = []
  const unknown = (reason: string): VerifierTrust => ({ status: 'unknown', reason, checkedAt })

  if (prefix === 'redirect_uri') {
    findings.push(...redirectUriBinding(identifier, payload))
    if (!requestObject) return { trust: unknown('the request is not signed'), findings }
    findings.push(
      trustFinding(
        'trust.verifier',
        'redirect_uri_signed',
        'warning',
        'the request is signed, but a request under client id prefix redirect_uri cannot be: its signature authenticates nothing',
        'OpenID4VP 1.0 §5.9.3',
      ),
    )
    const signer = await headerSigner(agentContext, callbacks, requestObject, findings)
    return {
      trust: unknown('a redirect_uri client id, which nothing authenticates'),
      findings,
      ...(signer && { signer }),
    }
  }
  if (prefix === 'origin') {
    // Reported before the library saw the request (`originOutsideDcApi`); the header's key still says who signed it.
    const reason = 'an origin client id outside the DC API, which nothing authenticates'
    if (!requestObject) return { trust: unknown(reason), findings }
    const signer = await headerSigner(agentContext, callbacks, requestObject, findings)
    return { trust: unknown(reason), findings, ...(signer && { signer }) }
  }
  if (!VERIFIER_CLIENT_ID_PREFIXES.includes(prefix)) {
    // §5.9.2 lets the wallet refuse a prefix it does not support, or not.
    findings.push(
      trustFinding(
        'trust.verifier',
        'client_id_prefix_unsupported',
        'warning',
        `medusa does not answer verifiers with client id prefix ${prefix}, so it checks nothing that prefix requires`,
        'OpenID4VP 1.0 §5.9.2',
      ),
    )
    const reason = `a client id prefix medusa does not answer, ${prefix}`
    if (!requestObject) return { trust: unknown(reason), findings }
    const signer = await headerSigner(agentContext, callbacks, requestObject, findings)
    return { trust: unknown(reason), findings, ...(signer && { signer }) }
  }
  if (prefix === 'pre-registered') {
    findings.push(
      trustFinding(
        'trust.verifier',
        'pre_registered_unknown',
        'error',
        `the client id ${identifier} has no prefix, so it names a pre-registered verifier, and medusa knows none`,
        'OpenID4VP 1.0 §5.9.2',
      ),
    )
    const reason = 'a pre-registered verifier, which medusa knows none of'
    if (!requestObject) return { trust: unknown(reason), findings }
    // Its keys come with its registration; the header's own key, when it names one, still says who signed it.
    const signer = await headerSigner(agentContext, callbacks, requestObject, findings)
    return { trust: unknown(reason), findings, ...(signer && { signer }) }
  }
  if (!requestObject) {
    throw refuse(`A request under client id prefix ${prefix} must be signed (OpenID4VP 1.0 §5.9.3)`)
  }
  const alg = String(requestObject.header.alg)
  const { compact, header } = requestObject

  if (prefix === 'verifier_attestation') {
    const result = await checkAttestedRequest(agentContext, {
      compact,
      header,
      payload,
      clientIdentifier: identifier,
      anchors,
      attesters,
      // Through the wallet's fetch, so the exchange log keeps the request, with the federation's insecure-http rule.
      fetchKeys: { fetch: federation.fetch, allowInsecureHttp: federation.allowInsecureHttp ?? false },
    })
    return {
      trust: result.trust,
      findings: result.findings,
      signer: {
        method: 'verifier_attestation',
        alg,
        ...(result.attestation && { attestation: result.attestation }),
        ...(result.publicJwk && { thumbprint: thumbprint(result.publicJwk) }),
      },
    }
  }
  if (prefix === 'openid_federation') {
    const result = await checkFederatedRequest(agentContext, {
      compact,
      header,
      payload,
      entityId: identifier,
      federation,
    })
    return {
      trust: result.trust,
      findings: result.findings,
      signer: federationSigner(result, alg),
      ...(result.clientMetadata && { clientMetadata: result.clientMetadata }),
    }
  }
  if (prefix === 'decentralized_identifier') {
    const didUrl = didUrlOf(requestObject)
    if (!didUrl) throw refuse('A decentralized_identifier Request Object names no DID key in its kid')
    const signer = await didSigner(callbacks, requestObject, didUrl, findings)
    findings.push(...didBinding(identifier, didUrl))
    return { trust: unknown(`the request is signed by a DID (${didUrl}), not a certificate`), findings, signer }
  }

  // x509_san_dns, x509_hash
  const x5c = x5cOf(requestObject)
  if (x5c.length === 0) {
    findings.push(
      trustFinding(
        'trust.verifier',
        'x5c_missing',
        'error',
        `a ${prefix} Request Object carries no x5c in its header, so nothing binds its client id to its signer`,
        'OpenID4VP 1.0 §5.9.3',
      ),
    )
    const signer = await headerSigner(agentContext, callbacks, requestObject, findings)
    return { trust: unknown(`a ${prefix} request without x5c`), findings, ...(signer && { signer }) }
  }
  const signer = await x5cSigner(agentContext, requestObject, x5c, findings)
  const read = leafOf(x5c)
  if (prefix === 'x509_hash') findings.push(...(await x509HashBinding(identifier, x5c[0] as string, callbacks.hash)))
  else if ('leaf' in read) findings.push(...x509SanDnsBinding(identifier, read.leaf, payload))
  const chain = await checkX509Chain(agentContext, x5c, { prefix: 'trust.verifier', what: 'the request', anchors })
  findings.push(...chain.findings)
  return { trust: chain.trust, findings, signer }
}

/** `check`, its verifier `invalid` when a signature or a binding fails: it is unauthenticated, whoever vouches for it. */
export function authenticated(check: VerifierCheck): VerifierCheck {
  const failed = check.findings.find(({ code }) => UNAUTHENTICATED.has(code))
  if (!failed) return check
  return { ...check, trust: { status: 'invalid', reason: failed.message, checkedAt: check.trust.checkedAt } }
}

export async function resolveAuthorizationRequest(
  agentContext: AgentContext,
  uri: string,
  trustOptions: VerifierTrustOptions,
  walletNonce?: unknown,
  found: Finding[] = [],
): Promise<ResolvedAuthorizationRequest> {
  const callbacks = getOid4vcCallbacks(agentContext, { isVerifyOpenId4VpAuthorizationRequest: true })
  const client = new Openid4vpClient({ callbacks })
  // Of a request by value or by reference, only the Request Object's response_type counts (RFC 9101 §5).
  const uriParameters = requestParameters(uri)
  const plain = !uriParameters.has('request') && !uriParameters.has('request_uri')
  // Handed to the library without what it refuses the whole request for (`tolerance.ts`), read back as sent.
  const read = (authorizationRequest: string | Record<string, unknown>) =>
    client.parseOpenid4vpAuthorizationRequest({ authorizationRequest }).params as Record<string, unknown>
  const outer = plain ? { uri: readableUri(uri), findings: [] } : acceptedRequestUri(uri)
  const plainParameters = plain ? readableParameters(requestUriParameters(uri)) : {}
  const plainAccepted = acceptedRequest(plainParameters)
  const taken = plainAccepted.findings.length > 0 ? read(plainAccepted.request) : read(outer.uri)
  const parameters = plain
    ? asSent(taken, plainParameters, plainAccepted.request)
    : { ...taken, ...(uriParameters.get('client_id') === '' && { client_id: '' }) }
  const requestObject =
    'request' in parameters || 'request_uri' in parameters
      ? await readRequestObject(agentContext.config.agentDependencies.fetch, parameters)
      : undefined
  const responseType = requestObject ? requestObject.payload.response_type : uriParameters.get('response_type')
  const responseTypeFound = responseTypeFindings(responseType)
  found.push(...responseTypeFound)
  if (requestObject?.payload.client_id === '') {
    const version = parseAuthorizationRequestVersion(requestObject.payload as never)
    found.push(...checkRequestObject(requestObject, parameters, version))
    throw refuse('The Request Object has an empty client_id')
  }
  const claims = readableParameters(requestObject?.payload ?? {})
  const claimsAccepted = acceptedRequest(claims)
  const acceptedFindings = [...outer.findings, ...plainAccepted.findings, ...claimsAccepted.findings]
  found.push(...acceptedFindings)
  const library = requestObject ? read(claimsAccepted.request) : taken
  const parsed = requestObject ? asSent(library, claims, claimsAccepted.request) : parameters
  const typed = library as Parameters<typeof validateOpenid4vpAuthorizationRequestPayload>[0]['params']
  if (isOpenid4vpAuthorizationRequestDcApi(typed) || isOpenid4vpAuthorizationRequestIae(typed)) {
    throw refuse(
      `medusa answers with response_mode direct_post or direct_post.jwt, not ${String(parsed.response_mode)}`,
    )
  }
  if (typeof parsed.client_id !== 'string') throw refuse('The request has no client_id')
  // Reported before the library, which throws on it; the rest is validated under a client id it accepts, and that is no
  // https URL either, as the original is not (its `trust_chain` check reads that).
  const originFindings = originOutsideDcApi(parsed.client_id)
  found.push(...originFindings)
  validateOpenid4vpAuthorizationRequestPayload({
    params: withStandInClientId(typed),
    walletVerificationOptions:
      typeof walletNonce === 'string' && walletNonce !== '' ? { expectedNonce: walletNonce } : {},
  })
  const version = parseAuthorizationRequestVersion(typed)
  // What the Request Object breaks, whoever signed it: reported, the request resolved under its own client_id.
  const requestObjectFindings = requestObject ? checkRequestObject(requestObject, parameters, version) : []
  found.push(...requestObjectFindings)
  const clientId = effectiveClientId(parsed.client_id, parsed, version)
  const prefix = clientId.clientIdPrefix as VerifierClientIdPrefix

  const checked = await checkVerifier(agentContext, callbacks, {
    prefix,
    identifier: clientId.clientIdIdentifier,
    payload: parsed,
    ...(requestObject && { requestObject }),
    trust: trustOptions,
  })
  found.push(...checked.findings)
  const check: VerifierCheck = {
    ...checked,
    findings: [
      ...responseTypeFound,
      ...acceptedFindings,
      ...requestObjectFindings,
      ...originFindings,
      ...checked.findings,
    ],
  }
  const verifier = applyTrustedClientIds(
    authenticated(check),
    clientId.effectiveClientId,
    requestObject !== undefined,
    trustOptions.trustedClientIds,
  )

  const sentTransactionData = parsed.transaction_data as unknown[] | undefined
  const transactionData = library.transaction_data
    ? parseTransactionData({ transactionData: library.transaction_data as string[] }).map((entry, index) =>
        transactionDataAsSent(entry, sentTransactionData?.[index]),
      )
    : undefined
  let dcqlResult: OpenId4VpResolvedAuthorizationRequest['dcql']
  let matchedTransactionData: OpenId4VpResolvedAuthorizationRequest['transactionData']
  if (parsed.dcql_query) {
    const service = agentContext.dependencyManager.resolve(DcqlService)
    const query = service.validateDcqlQuery(parsed.dcql_query as never)
    const queryResult = await service.getCredentialsForRequest(agentContext, query)
    dcqlResult = { queryResult }
    const queryIds = new Set(query.credentials.map(({ id }) => id))
    for (const entry of transactionData ?? []) {
      const unknown = entry.transactionData.credential_ids.filter((id) => !queryIds.has(id))
      if (unknown.length > 0) {
        throw new PresentationRequestError(
          `Could not resolve the authorization request: transaction_data entry ${entry.transactionDataIndex} names no query of the request: ${unknown.join(', ')}`,
          'invalid_transaction_data',
        )
      }
    }
    matchedTransactionData = transactionData?.map((entry) => ({
      entry,
      matchedCredentialIds: entry.transactionData.credential_ids.filter(
        (credentialId) => queryResult.credential_matches[credentialId]?.success,
      ),
    }))
  }

  // §5.9.3: for openid_federation the federation's metadata, never the request's, even when it gives none.
  const sent: Record<string, unknown> = { ...parsed, response_type: responseType }
  const { client_metadata: _ignored, ...withoutMetadata } = sent
  const authorizationRequestPayload =
    prefix === 'openid_federation'
      ? { ...withoutMetadata, ...(verifier.clientMetadata && { client_metadata: verifier.clientMetadata }) }
      : sent
  const credo = {
    authorizationRequestPayload,
    origin: undefined,
    signedAuthorizationRequest: requestObject
      ? {
          signer: { method: verifier.signer?.method, alg: verifier.signer?.alg },
          payload: requestObject.payload,
          header: requestObject.header,
        }
      : undefined,
    verifier: { clientIdPrefix: prefix, effectiveClientId: clientId.effectiveClientId },
    transactionData: matchedTransactionData,
    presentationExchange: undefined,
    dcql: dcqlResult,
  } as unknown as OpenId4VpResolvedAuthorizationRequest
  return { credo, verifier }
}

/**
 * Runs `task` (Credo's `acceptOpenId4VpAuthorizationRequest`) with `clientMetadata` handed to the response it builds:
 * `@openid4vc/openid4vp` refuses to encrypt a response to an `openid_federation` verifier without the metadata its
 * federation gives, and Credo passes none. For the call only, an own property shadows the holder service's
 * `getOpenid4vpClient`, as `agent.ts` shadows methods Credo offers no option for.
 */
export async function withVerifierMetadata<T>(
  agent: MedusaAgent,
  clientMetadata: Record<string, unknown>,
  task: () => Promise<T>,
): Promise<T> {
  const service = agent.dependencyManager.resolve(OpenId4VpHolderService) as unknown as {
    getOpenid4vpClient: (...args: unknown[]) => Openid4vpClient
  }
  const original = service.getOpenid4vpClient.bind(service)
  service.getOpenid4vpClient = (...args: unknown[]) => {
    const client = original(...args)
    const create = client.createOpenid4vpAuthorizationResponse.bind(client)
    client.createOpenid4vpAuthorizationResponse = (options) =>
      create({ ...options, clientMetadata: clientMetadata as never })
    return client
  }
  try {
    return await task()
  } finally {
    Reflect.deleteProperty(service, 'getOpenid4vpClient')
  }
}

/**
 * Runs `task` (Credo's `acceptOpenId4VpAuthorizationRequest`, given a request under a stand-in client id) with the
 * presentations bound to `clientId`, the client id as sent: the audience of an SD-JWT VC's Key Binding JWT and the
 * client id of an mdoc's SessionTranscript. For the call only, an own property shadows the `createPresentation` of the
 * holder service's DCQL service, which signs them.
 */
export async function withClientIdAsSent<T>(agent: MedusaAgent, clientId: string, task: () => Promise<T>): Promise<T> {
  const { dcqlService } = agent.dependencyManager.resolve(OpenId4VpHolderService) as unknown as {
    dcqlService: DcqlService
  }
  const create = dcqlService.createPresentation.bind(dcqlService)
  dcqlService.createPresentation = (agentContext, options) => {
    const transcript = options.mdocSessionTranscript
    return create(agentContext, {
      ...options,
      domain: clientId,
      ...(transcript && 'clientId' in transcript && { mdocSessionTranscript: { ...transcript, clientId } }),
    })
  }
  try {
    return await task()
  } finally {
    Reflect.deleteProperty(dcqlService, 'createPresentation')
  }
}

/**
 * Runs `task` (Credo's `acceptOpenId4VpAuthorizationRequest`, given a request with `transaction_data` the library takes)
 * with each entry hashed as the verifier `sent` it (OpenID4VP 1.0 Appendix B.3.3.1). For the call only, an own property
 * shadows the method of the holder service that hashes them.
 */
export async function withTransactionDataAsSent<T>(
  agent: MedusaAgent,
  sent: unknown,
  task: () => Promise<T>,
): Promise<T> {
  const service = agent.dependencyManager.resolve(OpenId4VpHolderService) as unknown as {
    extendCredentialsWithTransactionDataHashes(
      credentials: unknown,
      parsed: { encoded: string }[] | undefined,
      chosen: unknown,
    ): unknown
  }
  const extend = service.extendCredentialsWithTransactionDataHashes.bind(service)
  const entries = Array.isArray(sent) ? sent : []
  service.extendCredentialsWithTransactionDataHashes = (credentials, parsed, chosen) =>
    extend(
      credentials,
      parsed?.map((entry, index) => ({ ...entry, encoded: String(entries[index] ?? entry.encoded) })),
      chosen,
    )
  try {
    return await task()
  } finally {
    Reflect.deleteProperty(service, 'extendCredentialsWithTransactionDataHashes')
  }
}

/**
 * What the trust of an unsigned request, or one signed by a DID or a bare key, rests on: nothing medusa checks. For a
 * DC API request, which Credo resolves (`dc-api.ts`).
 */
export function uncheckedVerifier(
  signer: OpenId4VpResolvedAuthorizationRequest['signedAuthorizationRequest'],
): VerifierCheck {
  const checkedAt = new Date().toISOString()
  if (!signer) return { trust: { status: 'unknown', reason: 'the request is not signed', checkedAt }, findings: [] }
  if (signer.signer.method === 'did') {
    const reason = `the request is signed by a DID (${signer.signer.didUrl}), not a certificate`
    return { trust: { status: 'unknown', reason, checkedAt }, findings: [] }
  }
  return {
    trust: { status: 'unknown', reason: 'the request is signed by a bare key, not a certificate', checkedAt },
    findings: [],
  }
}
