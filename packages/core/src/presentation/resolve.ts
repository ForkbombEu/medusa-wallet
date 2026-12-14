import { type AgentContext, DcqlService, Kms, TypedArrayEncoder, X509Certificate } from '@credo-ts/core'
import {
  getOid4vcCallbacks,
  OpenId4VpHolderService,
  type OpenId4VpResolvedAuthorizationRequest,
} from '@credo-ts/openid4vc'
import { getOpenid4vpClientId, Openid4vpClient } from '@openid4vc/openid4vp'
import type { MedusaAgent } from '../agent.js'
import { PresentationRequestError } from '../errors.js'
import type { Finding } from '../findings.js'
import type { PresentationRequestSigner, VerifierTrust } from './types.js'
import { checkAttestedRequest } from './verifier-attestation.js'
import {
  checkFederatedRequest,
  trustedAuthorityFindings,
  type VerifierFederationOptions,
} from './verifier-federation.js'
import { checkX509Chain } from './verifier-x509.js'
import { verifyWithJwk } from './verify-jws.js'

/**
 * Resolves an OpenID4VP authorization request as Credo 0.7.5's holder does (`OpenId4VpHolderService
 * .resolveAuthorizationRequest`: the `@openid4vc/openid4vp` client with Credo's callbacks, then the DCQL query against
 * the wallet's credentials), with two differences, because Credo refuses what medusa has to report on:
 *
 * - The Request Object's signature is verified by medusa's own `verifyJwt` callback. An `x5c` request is verified with
 *   its leaf key and its chain is checked apart (`verifier-x509.ts`), as findings: Credo would refuse a broken or
 *   expired chain outright and accept any root. `verifier_attestation` (`verifier-attestation.ts`) and
 *   `openid_federation` (`verifier-federation.ts`) requests, whose signer Credo cannot verify, are verified with the key
 *   the attestation or the federation gives. `did` and `jwk` signers go to Credo's callback unchanged.
 * - It accepts the client id prefixes `verifier_attestation` and `openid_federation`, which Credo throws on after
 *   verification, and refuses a pre-registered verifier (a client id without prefix) up front with `invalid_request`:
 *   medusa has no pre-registration.
 *
 * For a `request_uri_method=post` request, `walletNonce` is the `wallet_nonce` the Request Object carries back:
 * `@openid4vc/openid4vp` 0.6.0 refuses a request whose `wallet_nonce` differs from the one it expects, so it is told
 * that value; medusa checks the nonce itself (`request-uri-post.ts`).
 *
 * For `openid_federation` the resolved request carries the federation's `openid_credential_verifier` metadata as its
 * `client_metadata` (§5.9.3 has the wallet ignore the request's), so Credo encrypts the response to the keys the
 * federation vouches for; `withVerifierMetadata` hands Credo the same metadata when it answers.
 */

export interface VerifierTrustOptions {
  /** The verifier trust anchors, read (`readVerifierTrustAnchors`). */
  anchors: readonly X509Certificate[]
  /** The wallet's federation trust anchors and fetch. */
  federation: VerifierFederationOptions
}

/** What medusa found about the verifier while it resolved the request. */
export interface VerifierCheck {
  trust: VerifierTrust
  findings: Finding[]
  /** For `verifier_attestation` and `openid_federation`: the signer as medusa verified it. */
  signer?: PresentationRequestSigner
  /** For `openid_federation`: the metadata the federation gives, in place of the request's `client_metadata`. */
  clientMetadata?: Record<string, unknown>
}

export interface ResolvedAuthorizationRequest {
  credo: OpenId4VpResolvedAuthorizationRequest
  verifier: VerifierCheck
}

type VerifyJwt = ReturnType<typeof getOid4vcCallbacks>['verifyJwt']

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const thumbprint = (publicJwk: Record<string, unknown>) =>
  TypedArrayEncoder.toBase64Url(Kms.PublicJwk.fromUnknown(publicJwk).getJwkThumbprint('sha-256'))

/** The client id prefix and identifier, as `@openid4vc/openid4vp` reads them; undefined when it cannot. */
function clientIdOf(payload: Record<string, unknown>) {
  try {
    return getOpenid4vpClientId({
      clientId: payload.client_id as string | undefined,
      legacyClientIdScheme: payload.client_id_scheme as string | undefined,
      responseMode: payload.response_mode as string | undefined,
    } as Parameters<typeof getOpenid4vpClientId>[0])
  } catch {
    return undefined
  }
}

const refusePreRegistered = (clientId: unknown) =>
  new PresentationRequestError(
    `medusa answers no pre-registered verifiers: client id ${String(clientId)} has no client identifier prefix`,
    'invalid_request',
  )

/** What the trust of an unsigned request, or one signed by a DID or a bare key, rests on: nothing medusa checks. */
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

export async function resolveAuthorizationRequest(
  agentContext: AgentContext,
  uri: string,
  { anchors, federation }: VerifierTrustOptions,
  walletNonce?: unknown,
): Promise<ResolvedAuthorizationRequest> {
  const callbacks = getOid4vcCallbacks(agentContext, { isVerifyOpenId4VpAuthorizationRequest: true })
  let check: VerifierCheck | undefined
  // A refusal medusa raised inside the callback, which the library wraps in its own error.
  let refusal: PresentationRequestError | undefined

  const verifyJwt: VerifyJwt = async (signer, jwt) => {
    const header = jwt.header as Record<string, unknown>
    const payload = jwt.payload as Record<string, unknown>
    const clientId = clientIdOf(payload)
    const alg = String(header.alg)
    try {
      if (clientId?.clientIdPrefix === 'pre-registered') throw refusePreRegistered(payload.client_id)
      if (clientId?.clientIdPrefix === 'verifier_attestation') {
        const result = await checkAttestedRequest(agentContext, {
          compact: jwt.compact,
          header,
          payload,
          clientIdentifier: clientId.clientIdIdentifier,
          anchors,
        })
        check = {
          trust: result.trust,
          findings: result.findings,
          signer: {
            method: 'verifier_attestation',
            alg,
            attestation: result.attestation,
            thumbprint: thumbprint(result.publicJwk),
          },
        }
        return { verified: true, signerJwk: result.publicJwk as never }
      }
      if (clientId?.clientIdPrefix === 'openid_federation') {
        const result = await checkFederatedRequest(agentContext, {
          compact: jwt.compact,
          header,
          payload,
          entityId: clientId.clientIdIdentifier,
          federation,
        })
        check = {
          trust: result.trust,
          findings: result.findings,
          signer: {
            method: 'federation',
            alg,
            entityId: result.entityId,
            kid: result.kid,
            thumbprint: thumbprint(result.publicJwk),
          },
          clientMetadata: result.clientMetadata,
        }
        return { verified: true, signerJwk: result.publicJwk as never }
      }
      if (signer.method === 'x5c') {
        const leaf = X509Certificate.fromEncodedCertificate(signer.x5c[0] as string)
        const publicJwk = leaf.publicJwk.toJson() as Record<string, unknown>
        if (!(await verifyWithJwk(agentContext, jwt.compact, publicJwk))) return { verified: false }
        const chain = await checkX509Chain(agentContext, signer.x5c, {
          prefix: 'trust.verifier',
          what: 'the request',
          anchors,
        })
        check = { trust: chain.trust, findings: chain.findings }
        return { verified: true, signerJwk: publicJwk as never }
      }
      return await callbacks.verifyJwt(signer, jwt)
    } catch (error) {
      if (error instanceof PresentationRequestError) refusal = error
      throw error
    }
  }

  const client = new Openid4vpClient({ callbacks: { ...callbacks, verifyJwt } })
  let verified: Awaited<ReturnType<typeof client.resolveOpenId4vpAuthorizationRequest>>
  try {
    const { params } = client.parseOpenid4vpAuthorizationRequest({ authorizationRequest: uri })
    const parameters = params as Record<string, unknown>
    if (typeof parameters.client_id === 'string' && parameters.client_id_scheme === undefined) {
      if (!parameters.client_id.includes(':')) throw refusePreRegistered(parameters.client_id)
    }
    verified = await client.resolveOpenId4vpAuthorizationRequest({
      authorizationRequestPayload: params,
      responseMode: { type: 'direct_post' },
      ...(typeof walletNonce === 'string' && { wallet: { expectedNonce: walletNonce } }),
    })
  } catch (error) {
    throw refusal ?? error
  }
  if (verified.client.prefix === 'pre-registered') throw refusePreRegistered(verified.client.effective)

  const { authorizationRequestPayload, jar, dcql, transactionData } = verified
  let dcqlResult: OpenId4VpResolvedAuthorizationRequest['dcql']
  let matchedTransactionData: OpenId4VpResolvedAuthorizationRequest['transactionData']
  if (dcql?.query) {
    const service = agentContext.dependencyManager.resolve(DcqlService)
    const query = service.validateDcqlQuery(dcql.query)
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

  const verifier =
    check ??
    uncheckedVerifier(jar ? { signer: jar.signer, payload: jar.jwt.payload, header: jar.jwt.header } : undefined)
  try {
    verifier.findings.push(...(await trustedAuthorityFindings(authorizationRequestPayload.dcql_query, federation)))
  } catch (error) {
    // A bug, not a verdict on any authority: the request still resolves.
    verifier.findings.push({
      code: 'trust.authority.unreachable',
      severity: 'warning',
      message: `trusted authorities could not be resolved: ${errorMessage(error)}`,
      step: 'request',
      area: 'trust',
    })
  }
  const credo = {
    authorizationRequestPayload: verifier.clientMetadata
      ? { ...authorizationRequestPayload, client_metadata: verifier.clientMetadata }
      : authorizationRequestPayload,
    origin: undefined,
    signedAuthorizationRequest: jar
      ? { signer: jar.signer, payload: jar.jwt.payload, header: jar.jwt.header }
      : undefined,
    verifier: { clientIdPrefix: verified.client.prefix, effectiveClientId: verified.client.effective },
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
