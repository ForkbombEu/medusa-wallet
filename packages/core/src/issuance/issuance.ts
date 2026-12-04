import { MdocRecord, SdJwtVcRecord } from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'
import { decodeMdocRecord, decodeSdJwtVcRecord } from '../credentials/decode.js'
import type { Credential } from '../credentials/types.js'
import { IssuanceError, OfferResolutionError, TxCodeRequiredError, UnsupportedCredentialError } from '../errors.js'
import { p256JwkBinding } from '../keys/holder-binding.js'
import { type KeyAttester, loadKeyAttester } from '../keys/key-attestation.js'
import {
  type AuthorizationOptions,
  type AuthorizationSession,
  DEFAULT_CLIENT_ID,
  DEFAULT_REDIRECT_URI,
  followAuthorizationRedirects,
  fromAuthorizationSession,
  isRedirectToWallet,
  type StartedAuthorization,
  toAuthorizationSession,
} from './authorization.js'
import { credoOfferFor, type ResolvedOffer, toResolvedOffer } from './offer.js'

export interface ReceivePreAuthorizedOptions {
  txCode?: string
  /** Subset of the offered configurations to request; defaults to all of them. */
  credentialConfigurationIds?: string[]
}

export interface Issuance {
  /** Parses an offer (by value or by reference, any offer scheme) and resolves the issuer metadata. */
  resolveOffer(offerUri: string): Promise<ResolvedOffer>
  /** Runs the pre-authorized code flow and stores every credential the issuer returns. */
  receivePreAuthorized(offer: ResolvedOffer, options?: ReceivePreAuthorizedOptions): Promise<Credential[]>
  /**
   * Starts the authorization code flow (PAR, PKCE S256, DPoP when the server supports them): returns the URL
   * to log in at and the session `completeAuthorization` needs.
   */
  startAuthorization(offer: ResolvedOffer, options?: AuthorizationOptions): Promise<StartedAuthorization>
  /**
   * Exchanges the code in `redirectUrl`, the URL the authorization server redirected to, for an access token,
   * then stores every credential the issuer returns.
   */
  completeAuthorization(session: AuthorizationSession, redirectUrl: string): Promise<Credential[]>
  /**
   * Runs the authorization code flow headless: starts it, follows the redirects of an authorization server
   * that approves without a login (as capture-wallet's does), and completes it.
   */
  receiveWithAuthorization(offer: ResolvedOffer, options?: AuthorizationOptions): Promise<Credential[]>
}

// Credo's OAuth/OpenID4VCI client errors carry the server's error body under one of these keys. A failed
// credential request wraps it in a parse result instead; without a parsed error body the message carries the text.
function issuerResponse(error: unknown): unknown {
  if (typeof error !== 'object' || error === null) return undefined
  const candidate = error as Record<string, unknown>
  if (candidate.errorResponse !== undefined) return candidate.errorResponse
  const response = candidate.response as
    | { ok?: boolean; credentialErrorResponseResult?: { success: boolean; data?: unknown } }
    | undefined
  if (response?.ok === false) {
    return response.credentialErrorResponseResult?.success ? response.credentialErrorResponseResult.data : undefined
  }
  return candidate.response ?? candidate.body
}

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

export function createIssuance(agent: MedusaAgent): Issuance {
  const holder = agent.openid4vc.holder
  // Loaded once per wallet session; the resolver runs per credential configuration.
  let keyAttester: Promise<KeyAttester> | undefined
  const credentialBindingResolver = p256JwkBinding(() => {
    keyAttester ??= loadKeyAttester(agent).catch((error: unknown) => {
      keyAttester = undefined
      throw error
    })
    return keyAttester
  })

  async function store(record: unknown): Promise<Credential> {
    if (record instanceof SdJwtVcRecord) return decodeSdJwtVcRecord(await agent.sdJwtVc.store({ record }))
    if (record instanceof MdocRecord) return decodeMdocRecord(await agent.mdoc.store({ record }))
    throw new UnsupportedCredentialError('The issuer returned a credential format medusa does not store yet')
  }

  type CredoOffer = ReturnType<typeof credoOfferFor>
  type Token = Awaited<ReturnType<typeof holder.requestToken>>

  // Shared by both grants: the credential request and what medusa accepts as its outcome.
  async function requestAndStore(
    resolvedCredentialOffer: CredoOffer,
    token: Token,
    options: { credentialConfigurationIds?: string[] | undefined; clientId?: string },
  ): Promise<Credential[]> {
    let response: Awaited<ReturnType<typeof holder.requestCredentials>>
    try {
      response = await holder.requestCredentials({
        resolvedCredentialOffer,
        accessToken: token.accessToken,
        ...(token.cNonce !== undefined && { cNonce: token.cNonce }),
        ...(token.dpop !== undefined && { dpop: token.dpop }),
        ...(options.clientId !== undefined && { clientId: options.clientId }),
        ...(options.credentialConfigurationIds && { credentialConfigurationIds: options.credentialConfigurationIds }),
        allowedProofOfPossessionSignatureAlgorithms: ['ES256'],
        credentialBindingResolver,
      })
    } catch (cause) {
      throw new IssuanceError(`Credential request failed: ${errorMessage(cause)}`, issuerResponse(cause), { cause })
    }

    const credentials: Credential[] = []
    for (const { record } of response.credentials) credentials.push(await store(record))
    if (response.deferredCredentials.length > 0) {
      const deferred = response.deferredCredentials.map(({ credentialConfigurationId, transactionId, interval }) => ({
        credentialConfigurationId,
        transactionId,
        interval,
      }))
      throw new IssuanceError(
        `The issuer deferred ${deferred.map((entry) => entry.credentialConfigurationId).join(', ')}; medusa does not support deferred issuance yet${credentials.length > 0 ? ` (stored ${credentials.length} credential(s) issued immediately)` : ''}`,
        deferred,
      )
    }
    if (credentials.length === 0) throw new IssuanceError('The issuer returned no credential', undefined)
    return credentials
  }

  const issuance: Issuance = {
    async resolveOffer(offerUri) {
      try {
        return toResolvedOffer(await holder.resolveCredentialOffer(offerUri.trim()))
      } catch (cause) {
        throw new OfferResolutionError(`Could not resolve the credential offer: ${errorMessage(cause)}`, { cause })
      }
    },

    async receivePreAuthorized(offer, options = {}) {
      const resolvedCredentialOffer = credoOfferFor(offer)
      const preAuthorized = offer.grants.preAuthorizedCode
      if (!preAuthorized) throw new IssuanceError('The offer has no pre-authorized_code grant', undefined)
      if (preAuthorized.txCode && options.txCode === undefined) throw new TxCodeRequiredError(preAuthorized.txCode)

      let token: Token
      try {
        token = await holder.requestToken({
          resolvedCredentialOffer,
          ...(options.txCode !== undefined && { txCode: options.txCode }),
        })
      } catch (cause) {
        throw new IssuanceError(`Token request failed: ${errorMessage(cause)}`, issuerResponse(cause), { cause })
      }
      return requestAndStore(resolvedCredentialOffer, token, options)
    },

    async startAuthorization(offer, options = {}) {
      const resolvedCredentialOffer = credoOfferFor(offer)
      if (!offer.grants.authorizationCode)
        throw new IssuanceError('The offer has no authorization_code grant', undefined)
      const sessionOptions = {
        ...options,
        clientId: options.clientId ?? DEFAULT_CLIENT_ID,
        redirectUri: options.redirectUri ?? DEFAULT_REDIRECT_URI,
      }
      // Credo scopes the request to every offered configuration; narrow it to the requested ones.
      const scope = options.credentialConfigurationIds
        ?.map((id) => resolvedCredentialOffer.offeredCredentialConfigurations[id]?.scope)
        .filter((candidate) => candidate !== undefined)

      let request: Awaited<ReturnType<typeof holder.resolveOpenId4VciAuthorizationRequest>>
      try {
        request = await holder.resolveOpenId4VciAuthorizationRequest(resolvedCredentialOffer, {
          clientId: sessionOptions.clientId,
          redirectUri: sessionOptions.redirectUri,
          ...(scope && { scope }),
        })
      } catch (cause) {
        throw new IssuanceError(`Authorization request failed: ${errorMessage(cause)}`, issuerResponse(cause), {
          cause,
        })
      }
      if (!('authorizationRequestUrl' in request)) {
        throw new IssuanceError(
          'The issuer asks for a presentation during issuance, which medusa does not support yet',
          undefined,
        )
      }
      return {
        authorizationUrl: request.authorizationRequestUrl,
        session: toAuthorizationSession(resolvedCredentialOffer, sessionOptions, request.codeVerifier, request.dpop),
      }
    },

    async completeAuthorization(session, redirectUrl) {
      const { resolvedCredentialOffer, dpop } = fromAuthorizationSession(session)
      if (!isRedirectToWallet(redirectUrl, session.redirectUri)) {
        throw new IssuanceError(`${redirectUrl} is not a redirect to ${session.redirectUri}`, undefined)
      }

      let code: string
      try {
        code = holder.parseAuthorizationCodeFromAuthorizationResponse({
          authorizationResponseRedirectUrl: redirectUrl,
          resolvedCredentialOffer,
        }).authorizationCode
      } catch (cause) {
        throw new IssuanceError(`Authorization failed: ${errorMessage(cause)}`, issuerResponse(cause), { cause })
      }

      let token: Token
      try {
        token = await holder.requestToken({
          resolvedCredentialOffer,
          code,
          clientId: session.clientId,
          redirectUri: session.redirectUri,
          ...(session.codeVerifier !== undefined && { codeVerifier: session.codeVerifier }),
          ...(dpop !== undefined && { dpop }),
        })
      } catch (cause) {
        throw new IssuanceError(`Token request failed: ${errorMessage(cause)}`, issuerResponse(cause), { cause })
      }
      return requestAndStore(resolvedCredentialOffer, token, session)
    },

    async receiveWithAuthorization(offer, options = {}) {
      const { authorizationUrl, session } = await issuance.startAuthorization(offer, options)
      const redirectUrl = await followAuthorizationRedirects(authorizationUrl, session.redirectUri, {
        fetch: agent.config.agentDependencies.fetch,
        allowInsecureHttp: agent.config.allowInsecureHttpUrls,
      })
      return issuance.completeAuthorization(session, redirectUrl)
    },
  }
  return issuance
}
