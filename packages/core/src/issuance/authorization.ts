import { Kms } from '@credo-ts/core'
import type { OpenId4VciDpopRequestOptions, OpenId4VciResolvedCredentialOffer } from '@credo-ts/openid4vc'
import { IssuanceError } from '../errors.js'
import { base64UrlEncode } from '../federation/jws.js'
import type { Finding } from '../findings.js'
import type { ProofType } from '../keys/holder-binding.js'

/** medusa is a public OAuth client: no registration, no client authentication (`none`). */
export const DEFAULT_CLIENT_ID = 'medusa-wallet'
/**
 * Where the authorization server sends the user back. The reserved `.invalid` TLD never resolves, so the
 * code in the redirect reaches no server: medusa reads it from the redirect itself, and after a manual
 * login the browser shows an error page whose address is the URL to hand to `completeAuthorization`.
 */
export const DEFAULT_REDIRECT_URI = 'https://medusa-wallet.invalid/callback'

const MAX_REDIRECTS = 10

export interface AuthorizationOptions {
  /** OAuth `client_id`; defaults to `medusa-wallet`. */
  clientId?: string
  /**
   * OAuth `redirect_uri`; defaults to `https://medusa-wallet.invalid/callback`, a fallback for frontends that
   * cannot receive the redirect (the CLI, headless runs). A frontend that can, such as a web app, passes its
   * own, e.g. `${location.origin}/callback`.
   */
  redirectUri?: string
  /** Subset of the offered configurations to request; defaults to all of them. */
  credentialConfigurationIds?: string[]
  /** Proof type to send; defaults to `jwt`, or `attestation` for a configuration that offers only that. */
  proofType?: ProofType
  /**
   * Encrypt the credential request and ask for an encrypted credential response (OpenID4VCI 1.0 §10), failing when
   * the issuer does not support both. Defaults to false; an issuer's `encryption_required` applies regardless.
   */
  encrypt?: boolean
  /**
   * Send `authorization_details` of type `openid_credential` for the requested configurations in the authorization
   * request (OpenID4VCI 1.0 §5.1.1), then request each `credential_identifier` the token response grants (§8.2).
   * Defaults to false; identifiers a token response grants unasked are used regardless.
   */
  authorizationDetails?: boolean
}

/**
 * State kept between `startAuthorization` and `completeAuthorization`. Plain JSON, so a frontend can
 * persist it between the two steps. It holds the PKCE code verifier and the `state` sent: store it as privately as the
 * wallet.
 * The DPoP key stays in the wallet's KMS, so only the wallet that started a session can complete it.
 */
export interface AuthorizationSession {
  credentialIssuer: string
  clientId: string
  redirectUri: string
  credentialConfigurationIds: string[] | undefined
  /** The proof type `startAuthorization` was asked for; absent means the default. */
  proofType?: ProofType
  /** PKCE (RFC 7636) code verifier, sent with the token request. */
  codeVerifier: string | undefined
  /**
   * The `state` sent in the authorization request (RFC 6749 §4.1.1), which the authorization response must return.
   * Absent on a session an earlier medusa started: nothing is checked then.
   */
  state?: string
  /** DPoP (RFC 9449) public key and algorithm; the token request must be signed with the same key. */
  dpop: { alg: string; jwk: Record<string, unknown> } | undefined
  /** The resolved offer and issuer metadata, so completing needs no second resolution. Opaque to frontends. */
  resolvedOffer: Record<string, unknown>
  /** The pending exchange `completeAuthorization` appends to; without it, completing starts a new exchange. */
  exchangeId?: string
  /** `AuthorizationOptions.encrypt`, applied to the credential request `completeAuthorization` sends. */
  encrypt?: boolean
  /** `AuthorizationOptions.authorizationDetails`: the authorization request carried them, so the token response must grant identifiers. */
  authorizationDetails?: boolean
}

export interface StartedAuthorization {
  /** Open this URL to log in; the authorization server then redirects to the session's `redirectUri`. */
  authorizationUrl: string
  session: AuthorizationSession
}

export function toAuthorizationSession(
  resolvedOffer: OpenId4VciResolvedCredentialOffer,
  options: Required<Pick<AuthorizationOptions, 'clientId' | 'redirectUri'>> & AuthorizationOptions,
  { codeVerifier, state }: { codeVerifier: string | undefined; state: string },
  dpop: OpenId4VciDpopRequestOptions | undefined,
): AuthorizationSession {
  return {
    credentialIssuer: resolvedOffer.credentialOfferPayload.credential_issuer,
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    credentialConfigurationIds: options.credentialConfigurationIds,
    ...(options.proofType !== undefined && { proofType: options.proofType }),
    codeVerifier,
    state,
    dpop: dpop && { alg: dpop.alg, jwk: { ...dpop.jwk.toJson({ includeKid: true }) } },
    // A JSON round trip drops anything a frontend could not persist anyway.
    resolvedOffer: JSON.parse(JSON.stringify(resolvedOffer)) as Record<string, unknown>,
    ...(options.encrypt && { encrypt: true }),
    ...(options.authorizationDetails && { authorizationDetails: true }),
  }
}

/** A fresh `state` for one authorization request: 256 random bits, so nobody can guess it (RFC 6749 §10.10, §10.12). */
export const newState = (): string => base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)))

/**
 * What is wrong with the `state` of an authorization response, an error response included; undefined when it is the one
 * sent, or none was. RFC 6749 §4.1.2 and §4.1.2.1 have the authorization server return the exact value it received, once
 * (§3.1): an `error`, so strict mode for `issuance` refuses the response before its code is sent anywhere.
 * Without PKCE, `state` is all that ties a code to the login, and the message says so.
 */
export function stateFinding(
  redirectUrl: string,
  { state: sent, codeVerifier }: AuthorizationSession,
): Finding | undefined {
  if (sent === undefined) return undefined
  const returned = new URL(redirectUrl).searchParams.getAll('state')
  if (returned.length === 1 && returned[0] === sent) return undefined
  const problem = returned.length === 0 ? 'missing' : 'mismatch'
  const answer =
    returned.length === 0
      ? 'the authorization response carries no state, though the authorization request sent one: nothing says it answers the request medusa made'
      : `the authorization response carries state ${returned.map((value) => JSON.stringify(value)).join(' and ')}, not the one medusa sent: it may answer a request medusa did not make`
  const unbound =
    codeVerifier === undefined
      ? "; without PKCE nothing else ties the code to this login, so the credential received may be someone else's"
      : ''
  return {
    code: `vci.authorization_response.state_${problem}`,
    severity: 'error',
    message: `${answer}${unbound}`,
    spec: 'RFC 6749 §4.1.2, §10.12',
    step: 'authorization',
    area: 'issuance',
  }
}

/** The Credo inputs a session carries. Throws TypeError when `session` was not made by `startAuthorization`. */
export function fromAuthorizationSession(session: AuthorizationSession): {
  resolvedCredentialOffer: OpenId4VciResolvedCredentialOffer
  dpop: OpenId4VciDpopRequestOptions | undefined
} {
  const resolvedOffer = session.resolvedOffer as Partial<OpenId4VciResolvedCredentialOffer> | undefined
  if (
    !resolvedOffer?.credentialOfferPayload ||
    !resolvedOffer.metadata ||
    !resolvedOffer.offeredCredentialConfigurations
  ) {
    throw new TypeError('AuthorizationSession must come from issuance.startAuthorization()')
  }
  return {
    resolvedCredentialOffer: resolvedOffer as OpenId4VciResolvedCredentialOffer,
    dpop: session.dpop && {
      alg: session.dpop.alg as Kms.KnownJwaSignatureAlgorithm,
      jwk: Kms.PublicJwk.fromUnknown(session.dpop.jwk),
    },
  }
}

// Scheme, host and path: the authorization response adds its parameters to the query.
const endpoint = (url: URL) => `${url.protocol}//${url.host}${url.pathname}`

/** Whether `url` is the authorization response, i.e. it points at the wallet's `redirectUri`. */
export function isRedirectToWallet(url: string, redirectUri: string): boolean {
  return URL.canParse(url) && endpoint(new URL(url)) === endpoint(new URL(redirectUri))
}

async function responseBody(response: Response): Promise<unknown> {
  const text = await response.text()
  try {
    return JSON.parse(text) as unknown
  } catch {
    return text === '' ? undefined : text
  }
}

/**
 * Follows the authorization server's redirects from `authorizationUrl` until one points at `redirectUri`,
 * and returns that URL without requesting it. Works only when the server approves without a login, as
 * capture-wallet's does; otherwise it throws IssuanceError with what the server answered.
 */
export async function followAuthorizationRedirects(
  authorizationUrl: string,
  redirectUri: string,
  { fetch, allowInsecureHttp }: { fetch: typeof globalThis.fetch; allowInsecureHttp: boolean },
): Promise<string> {
  let url = authorizationUrl
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!allowInsecureHttp && new URL(url).protocol !== 'https:') {
      throw new IssuanceError(`Refusing to follow the authorization redirect to ${url}: not https`, undefined)
    }
    const response = await fetch(url, { redirect: 'manual' })
    const location = response.headers.get('location')
    if (response.status < 300 || response.status >= 400 || location === null) {
      throw new IssuanceError(
        `The authorization server did not redirect back to the wallet (HTTP ${response.status} from ${url}); complete the login manually`,
        await responseBody(response),
      )
    }
    await response.body?.cancel()
    url = new URL(location, url).toString()
    if (isRedirectToWallet(url, redirectUri)) return url
  }
  throw new IssuanceError(`The authorization server redirected more than ${MAX_REDIRECTS} times`, undefined)
}
