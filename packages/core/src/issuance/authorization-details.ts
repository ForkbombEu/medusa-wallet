import { IssuanceError } from '../errors.js'
import { base64UrlDecode, base64UrlEncode } from '../federation/jws.js'

/** An authorization details object of type `openid_credential` (OpenID4VCI 1.0 §5.1.1), as medusa sends it. */
export interface CredentialAuthorizationDetail {
  type: 'openid_credential'
  credential_configuration_id: string
}

/** One `openid_credential` object for each credential configuration, in order. */
export function authorizationDetailsFor(credentialConfigurationIds: string[]): CredentialAuthorizationDetail[] {
  return credentialConfigurationIds.map((id) => ({ type: 'openid_credential', credential_configuration_id: id }))
}

const fail = (message: string, response?: unknown) => new IssuanceError(message, response)

/**
 * The `credential_identifiers` a token response grants (OpenID4VCI 1.0 §6.2), by credential configuration. Empty when
 * the response has no `authorization_details` of type `openid_credential`. Throws IssuanceError when one of those
 * objects lacks its configuration or names no identifier, since the wallet could not request it.
 */
export function credentialIdentifiers(tokenResponse: unknown): Map<string, string[]> {
  const identifiers = new Map<string, string[]>()
  const details = (tokenResponse as { authorization_details?: unknown } | undefined)?.authorization_details
  if (details === undefined) return identifiers
  if (!Array.isArray(details)) throw fail('The token response authorization_details is not an array', details)
  for (const detail of details as unknown[]) {
    const {
      type,
      credential_configuration_id: id,
      credential_identifiers: ids,
    } = (detail ?? {}) as Record<string, unknown>
    if (type !== 'openid_credential') continue
    if (typeof id !== 'string') {
      throw fail(
        'The token response names an openid_credential authorization detail without credential_configuration_id',
        detail,
      )
    }
    if (!Array.isArray(ids) || ids.length === 0 || !ids.every((candidate) => typeof candidate === 'string')) {
      throw fail(`The token response grants ${id} without credential_identifiers (OpenID4VCI 1.0 §6.2)`, detail)
    }
    identifiers.set(id, [...(identifiers.get(id) ?? []), ...(ids as string[])])
  }
  return identifiers
}

/** One credential request: some configurations by id, as Credo sends them, or one credential identifier. */
export interface CredentialRequestTarget {
  /** Undefined requests every offered configuration. */
  credentialConfigurationIds: string[] | undefined
  /** Sent instead of `credential_configuration_id`; then `credentialConfigurationIds` names its one configuration. */
  credentialIdentifier?: string
}

/**
 * The credential requests to send (OpenID4VCI 1.0 §8.2): one per credential identifier the token response granted for
 * a requested configuration, and one by `credential_configuration_id` for each requested configuration it granted none.
 * Without identifiers, a single target as before: Credo requests the configurations in turn. With `asked`, the wallet
 * sent `authorization_details`, so the token response must grant identifiers for every requested configuration.
 */
export function planCredentialRequests(
  requested: string[] | undefined,
  offered: string[],
  identifiers: Map<string, string[]>,
  asked: boolean,
): CredentialRequestTarget[] {
  const configurations = requested ?? offered
  if (asked) {
    const missing = configurations.filter((id) => !identifiers.has(id))
    if (missing.length > 0) {
      throw fail(
        `medusa sent authorization_details, but the token response grants no credential_identifiers for ${missing.join(', ')} (OpenID4VCI 1.0 §6.2)`,
      )
    }
  }
  if (!configurations.some((id) => identifiers.has(id))) return [{ credentialConfigurationIds: requested }]
  return configurations.flatMap((id) => {
    const granted = identifiers.get(id)
    if (!granted) return [{ credentialConfigurationIds: [id] }]
    return granted.map((credentialIdentifier) => ({ credentialConfigurationIds: [id], credentialIdentifier }))
  })
}

/** Adds `authorization_details` to the query of an authorization request sent without PAR. */
export function withAuthorizationDetails(
  authorizationUrl: string,
  authorizationDetails: CredentialAuthorizationDetail[],
): string {
  const url = new URL(authorizationUrl)
  // With PAR, the pushed request carries them; the URL only names it.
  if (url.searchParams.has('request_uri')) return authorizationUrl
  url.searchParams.set('authorization_details', JSON.stringify(authorizationDetails))
  return url.toString()
}

/**
 * The scope handed to Credo when no requested configuration has one, and taken out of every request (`no_scope`): Credo
 * builds an empty `scope`, which the libraries refuse to send to an interactive authorization or authorization challenge
 * endpoint, and which RFC 6749 §3.3 gives no meaning.
 */
export const NO_SCOPE = 'medusa:no-scope'

/** The authorization request without `NO_SCOPE`, for one sent in the URL. */
export function withoutStandInScope(authorizationUrl: string): string {
  const url = new URL(authorizationUrl)
  if (url.searchParams.get('scope') !== NO_SCOPE) return authorizationUrl
  url.searchParams.delete('scope')
  return url.toString()
}

/** A wallet provider's key attestation, and what stands in for it in the request Credo builds. */
export interface AttestationInPlace {
  standIn: string
  /** As the wallet provider gave it. */
  attestation: string
  /** Signs `data` with ES256 and the holder key the attestation attests: the key of the `jwt` proof it goes in. */
  sign: (data: Uint8Array) => Promise<Uint8Array>
}

/**
 * What the wallet's fetch changes in the requests Credo sends, which has no option for any:
 * - `authorization_details`: adds the parameter to the form body of a POST to one of `endpoints` (PAR, token);
 * - `credential_identifier`: replaces `credential_configuration_id` with it in a credential request;
 * - `issuer_state`: adds the offer's `issuer_state` to the form body of a POST to one of `endpoints` (interactive
 *   authorization) that has none: `@openid4vc/openid4vci` 0.11.0 sends it with PAR but leaves it out there;
 * - `no_scope`: takes `NO_SCOPE` out of the form body of a POST to one of `endpoints`;
 * - `key_attestation`: puts each wallet provider's attestation in place of its stand-in in a credential request, as the
 *   `attestation` proof or in the header of a `jwt` proof, which the holder key then signs again: the library refuses to
 *   send an attestation whose header or claims are malformed, and how the issuer takes it is part of the test.
 */
export type RequestRewrite =
  | {
      kind: 'authorization_details'
      endpoints: string[]
      authorizationDetails: CredentialAuthorizationDetail[]
    }
  | { kind: 'credential_identifier'; credentialEndpoint: string; credentialIdentifier: string }
  | { kind: 'issuer_state'; endpoints: string[]; issuerState: string }
  | { kind: 'no_scope'; endpoints: string[] }
  | { kind: 'key_attestation'; credentialEndpoint: string; attestations: readonly AttestationInPlace[] }

/**
 * The wallet's fetch, rewriting the requests made during `during` as the `RequestRewrite`s say. It sits above the
 * encryption layer, so an encrypted credential request carries the identifier, and the exchange log shows the
 * requests as sent.
 */
export interface AuthorizationDetailsFetch {
  readonly fetch: typeof globalThis.fetch
  /**
   * Runs `task`, rewriting each request as every one of `rewrites` for its URL says, in order; nothing is rewritten
   * without one. One task at a time.
   */
  during<T>(rewrites: readonly RequestRewrite[], task: () => Promise<T>): Promise<T>
}

type FetchInput = Parameters<typeof globalThis.fetch>[0]

const urlOf = (input: FetchInput) => (input instanceof Request ? input.url : input instanceof URL ? input.href : input)

async function rewriteBody(rewrite: RequestRewrite, body: string): Promise<string> {
  if (rewrite.kind === 'credential_identifier') {
    const request = JSON.parse(body) as Record<string, unknown>
    delete request.credential_configuration_id
    return JSON.stringify({ credential_identifier: rewrite.credentialIdentifier, ...request })
  }
  if (rewrite.kind === 'key_attestation') return withAttestations(body, rewrite.attestations)
  const form = new URLSearchParams(body)
  if (rewrite.kind === 'authorization_details') {
    form.set('authorization_details', JSON.stringify(rewrite.authorizationDetails))
  } else if (rewrite.kind === 'issuer_state') {
    if (!form.has('issuer_state')) form.set('issuer_state', rewrite.issuerState)
  } else if (form.get('scope') === NO_SCOPE) {
    form.delete('scope')
  }
  return form.toString()
}

async function withAttestations(body: string, attestations: readonly AttestationInPlace[]): Promise<string> {
  const request = JSON.parse(body) as {
    proof?: { jwt?: string }
    proofs?: { jwt?: string[]; attestation?: string[] }
  }
  const inJwt = async (jwt: string): Promise<string> => {
    const [header = '', payload = ''] = jwt.split('.')
    const parameters = JSON.parse(new TextDecoder().decode(base64UrlDecode(header))) as Record<string, unknown>
    const found = attestations.find(({ standIn }) => standIn === parameters.key_attestation)
    if (!found) return jwt
    const signed = JSON.stringify({ ...parameters, key_attestation: found.attestation })
    const input = `${base64UrlEncode(new TextEncoder().encode(signed))}.${payload}`
    return `${input}.${base64UrlEncode(await found.sign(new TextEncoder().encode(input)))}`
  }
  const { proof, proofs } = request
  if (proof?.jwt) proof.jwt = await inJwt(proof.jwt)
  if (proofs?.jwt) proofs.jwt = await Promise.all(proofs.jwt.map(inJwt))
  if (proofs?.attestation) {
    proofs.attestation = proofs.attestation.map(
      (sent) => attestations.find(({ standIn }) => standIn === sent)?.attestation ?? sent,
    )
  }
  return JSON.stringify(request)
}

export function createAuthorizationDetailsFetch(next: typeof globalThis.fetch): AuthorizationDetailsFetch {
  let active: readonly RequestRewrite[] = []

  const applies = (rewrite: RequestRewrite, url: string) =>
    'credentialEndpoint' in rewrite ? rewrite.credentialEndpoint === url : rewrite.endpoints.includes(url)

  const fetch = (async (input, init) => {
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
    const rewrites = method === 'POST' ? active.filter((candidate) => applies(candidate, urlOf(input))) : []
    if (rewrites.length === 0) return next(input, init)
    if (typeof init?.body !== 'string') {
      const kinds = rewrites.map(({ kind }) => kind).join(', ')
      throw fail(`medusa could not read the request to ${urlOf(input)} to change it (${kinds})`)
    }
    let { body } = init
    for (const rewrite of rewrites) body = await rewriteBody(rewrite, body)
    return next(input, { ...init, body })
  }) as typeof globalThis.fetch

  return {
    fetch,

    async during(rewrites, task) {
      active = rewrites
      try {
        return await task()
      } finally {
        active = []
      }
    },
  }
}
