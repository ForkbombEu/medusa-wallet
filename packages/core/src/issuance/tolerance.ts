import type { OpenId4VciResolvedCredentialOffer } from '@credo-ts/openid4vc'
import type { ExchangeRecorder } from '../exchanges/recorder.js'
import type { Finding, FindingSeverity } from '../findings.js'
import {
  AUTHORIZATION_CODE_GRANT,
  isObject,
  issuerInfoAccepted,
  JSON_MEDIA_TYPE,
  type Json,
  mediaType,
  namesNoAlgorithm,
  requestEncryptionKeyProblems,
  SIGNING_ALGORITHMS,
} from './assessment-checks.js'

/*
 * What `@openid4vc/openid4vci` and `@openid4vc/oauth2` 0.11.0 refuse of an issuer's documents and answers although the
 * rest can be used: an empty string, a `Content-Type` that holds `application/json` and something else, a malformed
 * member medusa reads itself. 0.6.0, under Credo 0.7.5, took them, so refusing them would end the issuance before its
 * later findings. Credo is handed a copy without the member at fault, or with a stand-in for a required one; medusa
 * reports it (`assessment-checks.ts` for the documents, here for the answers), and the exchange log, the findings and
 * the resolved offer keep the original.
 */

const EMPTY = ''

/** Stands in for a required value that is empty, and never leaves the wallet: put back, or read by nothing. */
const STAND_IN = 'medusa:stand-in'

/** A well-formed `credential_request_encryption` in place of a malformed one: that it is there says the metadata is 1.0. */
const REQUEST_ENCRYPTION_STAND_IN = {
  jwks: { keys: [{ kty: 'EC', kid: STAND_IN, alg: 'ECDH-ES' }] },
  enc_values_supported: ['A128GCM'],
  encryption_required: false,
}

const isStrings = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((entry) => typeof entry === 'string')

/** The Credential Offer without an empty `issuer_state`: the same object when it has none. */
export function acceptedOffer(offer: Json): Json {
  const grant = isObject(offer.grants) ? offer.grants[AUTHORIZATION_CODE_GRANT] : undefined
  if (!isObject(grant) || grant.issuer_state !== EMPTY) return offer
  const { issuer_state: _empty, ...rest } = grant
  return { ...offer, grants: { ...(offer.grants as Json), [AUTHORIZATION_CODE_GRANT]: rest } }
}

function requestEncryptionAccepted(value: unknown): boolean {
  if (!isObject(value) || !isObject(value.jwks) || !Array.isArray(value.jwks.keys)) return false
  const { keys } = value.jwks
  return (
    keys.length > 0 &&
    keys.every((key) => isObject(key) && typeof key.kty === 'string' && typeof key.kid === 'string') &&
    requestEncryptionKeyProblems(value).length === 0 &&
    isStrings(value.enc_values_supported) &&
    value.enc_values_supported.length > 0 &&
    (value.zip_values_supported === undefined ||
      (isStrings(value.zip_values_supported) && value.zip_values_supported.length > 0)) &&
    typeof value.encryption_required === 'boolean'
  )
}

/** The members of a credential configuration that are put back in the resolved offer when they are empty. */
const REQUIRED_OF_CONFIGURATION = ['format', 'vct', 'doctype'] as const

/** The members of the metadata medusa reads itself, handed to Credo only when the library takes them. */
const PUT_BACK = ['credential_request_encryption', 'credential_response_encryption', 'issuer_info'] as const

/** The Credential Issuer Metadata as Credo is handed it: the same object when the library takes it as served. */
export function acceptedIssuerMetadata(metadata: Json): Json {
  const changes: Json = {}
  const drop: string[] = []
  const { credential_request_encryption: request, credential_response_encryption: response } = metadata
  if (request !== undefined && metadata.credential_configurations_supported === undefined) {
    // Draft 11 metadata, for which the library allows none.
    drop.push('credential_request_encryption')
  } else if (request !== undefined && !requestEncryptionAccepted(request)) {
    changes.credential_request_encryption = REQUEST_ENCRYPTION_STAND_IN
  }
  if (isObject(response) && response.zip_values_supported !== undefined && !isStrings(response.zip_values_supported)) {
    const { zip_values_supported: _zip, ...rest } = response
    changes.credential_response_encryption = rest
  }
  if (metadata.issuer_info !== undefined && !issuerInfoAccepted(metadata.issuer_info)) drop.push('issuer_info')

  const configurations = metadata.credential_configurations_supported
  if (isObject(configurations)) {
    const accepted = Object.entries(configurations).map(([id, value]) => [id, acceptedConfiguration(value)] as const)
    if (accepted.some(([id, value]) => value !== configurations[id])) {
      changes.credential_configurations_supported = Object.fromEntries(accepted)
    }
  }
  if (drop.length === 0 && Object.keys(changes).length === 0) return metadata
  return Object.fromEntries(Object.entries({ ...metadata, ...changes }).filter(([name]) => !drop.includes(name)))
}

function acceptedConfiguration(configuration: unknown): unknown {
  if (!isObject(configuration)) return configuration
  const empty = REQUIRED_OF_CONFIGURATION.filter((name) => configuration[name] === EMPTY)
  if (empty.length === 0 && configuration.scope !== EMPTY) return configuration
  const { scope, ...rest } = configuration
  return {
    ...rest,
    ...(scope !== undefined && scope !== EMPTY && { scope }),
    ...Object.fromEntries(empty.map((name) => [name, STAND_IN])),
  }
}

/**
 * Puts back in the offer Credo resolved what `acceptedIssuerMetadata` kept from it: medusa plans the encryption from the
 * issuer's own parameters, and compares a credential's type with the one the configuration really gives.
 */
export function withMetadataAsServed(
  credo: OpenId4VciResolvedCredentialOffer,
  served: Json,
): OpenId4VciResolvedCredentialOffer {
  const credentialIssuer = credo.metadata.credentialIssuer as unknown as Json
  const accepted = acceptedIssuerMetadata(served)
  if (accepted === served) return credo
  for (const name of PUT_BACK) if (served[name] !== accepted[name]) credentialIssuer[name] = served[name]
  const configurations = isObject(served.credential_configurations_supported)
    ? served.credential_configurations_supported
    : {}
  const known = [
    credentialIssuer.credential_configurations_supported,
    credo.metadata.knownCredentialConfigurations,
    credo.offeredCredentialConfigurations,
  ]
  for (const [id, configuration] of Object.entries(configurations)) {
    if (!isObject(configuration)) continue
    for (const name of REQUIRED_OF_CONFIGURATION) {
      if (configuration[name] !== EMPTY) continue
      for (const where of known) {
        const resolved = isObject(where) ? where[id] : undefined
        if (isObject(resolved)) resolved[name] = EMPTY
      }
    }
  }
  return credo
}

/** The Authorization Server Metadata without them; a list left empty is left out. The same object when it has none. */
export function acceptedServerMetadata(metadata: Json): Json {
  const accepted = { ...metadata }
  let changed = false
  for (const name of Object.keys(SIGNING_ALGORITHMS)) {
    const values = metadata[name]
    if (!Array.isArray(values) || !values.some(namesNoAlgorithm)) continue
    changed = true
    const kept = values.filter((alg) => !namesNoAlgorithm(alg))
    if (kept.length > 0) accepted[name] = kept
    else delete accepted[name]
  }
  return changed ? accepted : metadata
}

/** Whether 0.6.0 took `contentType` for JSON: anything that holds `application/json`. 0.11.0 wants exactly that. */
export const holdsJsonType = (contentType: string | null | undefined): boolean =>
  (contentType ?? '').toLowerCase().includes(JSON_MEDIA_TYPE)

// --- The answers of the endpoints --------------------------------------------------------------------------------

/** The endpoints whose JSON answer the libraries validate. */
export type AnswerKind = 'par' | 'interactive' | 'challenge' | 'token' | 'nonce' | 'credential'

interface AnswerRules {
  name: string
  /** What the finding codes start with. */
  prefix: string
  spec: string
  /** Optional parameters: an empty one is left out. */
  optional: readonly string[]
  /** Required ones medusa can go on without, and what stands in for each. */
  standIn?: Readonly<Record<string, string>>
  /** Required ones without which there is nothing to go on with: reported, and the library refuses the answer. */
  required?: readonly string[]
}

const VCI = 'OpenID4VCI 1.0'

const ANSWERS: Record<AnswerKind, AnswerRules> = {
  par: { name: 'PAR', prefix: 'vci.par_response', spec: 'RFC 9126 §2.2', optional: [], required: ['request_uri'] },
  interactive: {
    name: 'interactive authorization',
    prefix: 'vci.interactive_response',
    // The draft the library implements. Later ones build on the authorization challenge endpoint instead, and have the
    // server leave `auth_session` out when it sends the wallet to the web (editor's draft of 10 December 2026, §6.2.1.2).
    spec: "OpenID4VCI 1.1 editor's draft of 17 February 2026 §6.2",
    optional: [],
    // medusa never answers the session: it only follows the redirect.
    standIn: { auth_session: STAND_IN },
    required: ['request_uri', 'code'],
  },
  challenge: {
    name: 'authorization challenge',
    prefix: 'vci.challenge_response',
    // `presentation` is the library's: the draft does not define it.
    spec: 'draft-ietf-oauth-first-party-apps-04 §5.2',
    optional: ['auth_session', 'presentation', 'request_uri'],
    required: ['authorization_code'],
  },
  token: {
    name: 'token',
    prefix: 'vci.token_response',
    spec: 'RFC 6749 §5.1',
    // `c_nonce` is of the OpenID4VCI drafts before the Nonce Endpoint, here and in the credential response.
    optional: ['scope', 'refresh_token', 'c_nonce'],
    // Nothing reads it: the credential request goes with DPoP when the server supports it, with Bearer otherwise.
    standIn: { token_type: 'Bearer' },
    required: ['access_token'],
  },
  nonce: {
    name: 'nonce',
    prefix: 'vci.nonce_response',
    spec: `${VCI} §7.2`,
    optional: [],
    required: ['c_nonce'],
  },
  credential: {
    name: 'credential',
    prefix: 'vci.credential_response',
    spec: `${VCI} §8.3`,
    optional: ['notification_id', 'c_nonce', 'transaction_id'],
  },
}

/** The endpoints of a resolved offer, by URL; none for a session that keeps no metadata. */
export function answeringEndpoints(offer: OpenId4VciResolvedCredentialOffer): Map<string, AnswerKind> {
  const metadata: Partial<OpenId4VciResolvedCredentialOffer['metadata']> = offer.metadata ?? {}
  const endpoints = new Map<string, AnswerKind>()
  const add = (url: unknown, kind: AnswerKind) => {
    if (typeof url === 'string') endpoints.set(url, kind)
  }
  for (const server of metadata.authorizationServers ?? []) {
    add(server.pushed_authorization_request_endpoint, 'par')
    add(server.interactive_authorization_endpoint, 'interactive')
    add(server.authorization_challenge_endpoint, 'challenge')
    add(server.token_endpoint, 'token')
  }
  add(metadata.credentialIssuer?.nonce_endpoint, 'nonce')
  add(metadata.credentialIssuer?.credential_endpoint, 'credential')
  return endpoints
}

/**
 * The wallet's fetch, handing Credo the JSON answers of the issuer's endpoints during `during` as the libraries take
 * them. It sits above the encryption layer, so it reads a decrypted credential response, and above the recorder, which
 * keeps every answer as it came. What it changes, and an empty required parameter it does not, is a finding of area
 * `issuance`: an `error` for the wrong media type or a required parameter, which an empty one leaves missing, a
 * `warning` for an optional one. Strict mode for `issuance` refuses the errors before anything is stored.
 */
export interface AnswerTolerance {
  readonly fetch: typeof globalThis.fetch
  during<T>(endpoints: ReadonlyMap<string, AnswerKind>, task: () => Promise<T>): Promise<T>
}

type FetchInput = Parameters<typeof globalThis.fetch>[0]

const urlOf = (input: FetchInput) => (input instanceof Request ? input.url : input instanceof URL ? input.href : input)

export function createAnswerTolerance(next: typeof globalThis.fetch, recorder: ExchangeRecorder): AnswerTolerance {
  let active: ReadonlyMap<string, AnswerKind> = new Map()

  async function accepted(kind: AnswerKind, response: Response): Promise<Response> {
    const contentType = response.headers.get('content-type')
    if (!holdsJsonType(contentType)) return response
    const { name, prefix, spec, optional, standIn = {}, required = [] } = ANSWERS[kind]
    const findings: Finding[] = []
    const report = (code: string, severity: FindingSeverity, message: string) =>
      findings.push({
        code: `${prefix}.${code}`,
        severity,
        message: `the ${name} response ${message}`,
        spec,
        area: 'issuance',
      })
    if (mediaType(contentType) !== JSON_MEDIA_TYPE) {
      report('content_type', 'error', `is served as ${JSON.stringify(contentType)}, not ${JSON_MEDIA_TYPE}`)
    }
    let body: unknown
    try {
      body = await response.clone().json()
    } catch {
      // Not JSON whatever it says: the library's failure stands.
    }
    const answer = isObject(body) ? { ...body } : undefined
    if (answer) {
      for (const parameter of optional) {
        if (answer[parameter] !== EMPTY) continue
        delete answer[parameter]
        report('empty_parameter', 'warning', `has an empty ${parameter}: medusa reads it as absent`)
      }
      for (const [parameter, value] of Object.entries(standIn)) {
        if (answer[parameter] !== EMPTY) continue
        answer[parameter] = value
        report('empty_parameter', 'error', `has an empty ${parameter}, which is required: medusa goes on without it`)
      }
      for (const parameter of required) {
        if (answer[parameter] !== EMPTY) continue
        report('empty_parameter', 'error', `has an empty ${parameter}: there is nothing to go on with`)
      }
    }
    if (findings.length === 0) return response
    recorder.report(...findings)
    const headers = new Headers(response.headers)
    headers.set('content-type', JSON_MEDIA_TYPE)
    headers.delete('content-length')
    return new Response(answer ? JSON.stringify(answer) : await response.text(), {
      status: response.status,
      statusText: response.statusText,
      headers,
    })
  }

  return {
    fetch: (async (input, init) => {
      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
      const kind = method === 'POST' ? active.get(urlOf(input)) : undefined
      const response = await next(input, init)
      return kind ? accepted(kind, response) : response
    }) as typeof globalThis.fetch,

    async during(endpoints, task) {
      active = endpoints
      try {
        return await task()
      } finally {
        active = new Map()
      }
    },
  }
}
