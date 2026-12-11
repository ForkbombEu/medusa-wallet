import type { ExchangeStepName } from '../exchanges/types.js'
import type { Finding, FindingSeverity } from '../findings.js'
import type { RawDcqlQuery } from './matching.js'
import type {
  PresentationQuery,
  PresentationRequestDelivery,
  PresentationResponseMode,
  PresentationTransactionData,
} from './types.js'

/*
 * What Credo 0.7.5 does not check when it resolves an OpenID4VP 1.0 request, or when it presents, reported as findings
 * of area `presentation`: medusa resolves and presents all the same, unless strict mode is on for `presentation` and a
 * finding is an `error`. `docs/architecture.md` (Presentation) and `STANDARDS.md` (Findings and strict mode) list them.
 */

const VP = 'OpenID4VP 1.0'
const HAIP = 'OpenID4VC HAIP 1.0'

const finding = (
  code: string,
  severity: FindingSeverity,
  message: string,
  spec: string,
  step: ExchangeStepName,
): Finding => ({ code: `vp.${code}`, severity, message, spec, step, area: 'presentation' })

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/**
 * The `aud` of a Request Object, when the wallet sent no `wallet_metadata` with an `issuer` (medusa never does): the
 * static discovery value of §5.8.
 */
export const EXPECTED_REQUEST_AUD = 'https://self-issued.me/v2'

/** The media type of a Request Object (RFC 9101 §10.2). */
export const REQUEST_OBJECT_TYPE = 'application/oauth-authz-req+jwt'

/** Seconds of clock skew allowed for a Request Object's `iat`. */
const IAT_SKEW_SECONDS = 60

/** ASCII URL safe characters (§5.3): letters, digits, hyphen, period, underscore and tilde. */
const URL_SAFE = /^[A-Za-z0-9._~-]*$/

/** The fields every `transaction_data` entry has whatever its type (§5.1); the others belong to the type. */
const COMMON_TRANSACTION_DATA_FIELDS = ['type', 'credential_ids', 'transaction_data_hashes_alg']

/** The `meta` parameters each format defines (Appendix B.2.3, B.3.5). */
const META_PARAMETERS: Record<string, string[]> = {
  'dc+sd-jwt': ['vct_values'],
  mso_mdoc: ['doctype_value'],
}

export interface RequestCheckInput {
  /** The request as resolved: the Request Object's claims for a signed request. */
  payload: Record<string, unknown>
  /** Whether it came as a signed Request Object. */
  signed: boolean
  delivery: PresentationRequestDelivery
  /** The `Content-Type` the `request_uri` answered with, for a request by reference; null when it sent none. */
  requestObjectContentType?: string | null | undefined
  responseMode: PresentationResponseMode
  queries: readonly PresentationQuery[]
  transactionData?: readonly PresentationTransactionData[] | undefined
  /** Milliseconds since the epoch. */
  now: number
}

/** The Request Object's own claims: `aud` (§5.8), `iat`, and the media type it was served with. */
function requestObjectFindings(input: RequestCheckInput): Finding[] {
  if (!input.signed) return []
  const found: Finding[] = []
  const { aud, iat } = input.payload
  const audiences = Array.isArray(aud) ? aud : aud === undefined ? [] : [aud]
  if (audiences.length === 0) {
    found.push(
      finding(
        'request_object.aud_missing',
        'warning',
        `the Request Object has no aud; the wallet expects ${EXPECTED_REQUEST_AUD}`,
        `${VP} §5.8, RFC 9101 §4`,
        'request',
      ),
    )
  } else if (!audiences.includes(EXPECTED_REQUEST_AUD)) {
    found.push(
      finding(
        'request_object.aud_mismatch',
        'error',
        `the Request Object's aud is ${JSON.stringify(aud)}, not ${EXPECTED_REQUEST_AUD} (the wallet sent no wallet_metadata issuer)`,
        `${VP} §5.8`,
        'request',
      ),
    )
  }
  if (iat === undefined) {
    found.push(
      finding(
        'request_object.iat_missing',
        'warning',
        'the Request Object has no iat: its freshness cannot be judged',
        'RFC 7519 §4.1.6',
        'request',
      ),
    )
  } else if (typeof iat !== 'number' || !Number.isFinite(iat)) {
    found.push(
      finding(
        'request_object.iat_missing',
        'warning',
        'the Request Object iat is not a number',
        'RFC 7519 §4.1.6',
        'request',
      ),
    )
  } else if (iat - IAT_SKEW_SECONDS > input.now / 1000) {
    found.push(
      finding(
        'request_object.iat_future',
        'warning',
        `the Request Object was issued in the future, at ${new Date(iat * 1000).toISOString()}`,
        'RFC 7519 §4.1.6',
        'request',
      ),
    )
  }
  if (input.delivery.type === 'by_reference' && input.requestObjectContentType !== undefined) {
    const type = input.requestObjectContentType?.split(';')[0]?.trim().toLowerCase()
    if (type !== REQUEST_OBJECT_TYPE) {
      found.push(
        finding(
          'request_object.content_type',
          'error',
          `the request_uri answered with content type ${JSON.stringify(input.requestObjectContentType)}, not ${REQUEST_OBJECT_TYPE}`,
          `RFC 9101 §5.2.3, ${VP} §5.10`,
          'request',
        ),
      )
    }
  }
  return found
}

/** `state` (§5.3) and `redirect_uri` beside `response_uri` (§8.2). */
function parameterFindings(input: RequestCheckInput): Finding[] {
  const found: Finding[] = []
  const { state, redirect_uri: redirectUri } = input.payload
  if (state !== undefined && (typeof state !== 'string' || !URL_SAFE.test(state))) {
    found.push(
      finding(
        'request.state_not_url_safe',
        'error',
        `state ${JSON.stringify(state)} holds characters that are not ASCII URL safe`,
        `${VP} §5.3`,
        'request',
      ),
    )
  }
  const unbound = input.queries.filter((query) => !query.requireCryptographicHolderBinding).map((query) => query.id)
  if (state === undefined && unbound.length > 0) {
    found.push(
      finding(
        'request.state_missing',
        'error',
        `the request has no state, though ${unbound.length === 1 ? 'the query' : 'the queries'} ${unbound.join(', ')} ${unbound.length === 1 ? 'does' : 'do'} not require cryptographic holder binding`,
        `${VP} §5.3`,
        'request',
      ),
    )
  }
  if (redirectUri !== undefined) {
    found.push(
      finding(
        'request.redirect_uri_with_response_uri',
        'error',
        `the request has a redirect_uri beside its response_uri, which response mode ${input.responseMode} forbids`,
        `${VP} §8.2`,
        'request',
      ),
    )
  }
  if (input.responseMode === 'direct_post') {
    found.push(
      finding(
        'response.unencrypted',
        'info',
        'the response mode is direct_post: the presentation goes to the verifier unencrypted, where HAIP expects direct_post.jwt',
        `${HAIP} §5`,
        'request',
      ),
    )
  }
  return found
}

/** `transaction_data` of a type medusa does not know (§5.1, §8.4): it knows none. */
function transactionDataFindings(input: RequestCheckInput): Finding[] {
  return (input.transactionData ?? []).map((entry, index) => {
    const fields = Object.keys(entry.decoded).filter((field) => !COMMON_TRANSACTION_DATA_FIELDS.includes(field))
    return finding(
      'transaction_data.unknown_type',
      'error',
      `transaction_data ${index + 1} has type ${JSON.stringify(entry.type)}, which medusa does not support${fields.length > 0 ? `, nor its fields ${fields.join(', ')}` : ''}; without strict mode its hash is presented all the same`,
      `${VP} §5.1, §8.4`,
      'request',
    )
  })
}

/** The DCQL query itself: unique claim ids within a query (§6.3), and a `meta` that fits the format (§6.1). */
export function dcqlFindings(raw: unknown): Finding[] {
  const query = raw as Partial<RawDcqlQuery> | undefined
  const found: Finding[] = []
  for (const credential of Array.isArray(query?.credentials) ? query.credentials : []) {
    if (!isObject(credential)) continue
    const ids = (Array.isArray(credential.claims) ? credential.claims : [])
      .map((claim) => (isObject(claim) ? claim.id : undefined))
      .filter((id): id is string => typeof id === 'string')
    const duplicates = [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))]
    if (duplicates.length > 0) {
      found.push(
        finding(
          'dcql.duplicate_claim_id',
          'error',
          `the query ${String(credential.id)} names the claim ${duplicates.length === 1 ? 'id' : 'ids'} ${duplicates.join(', ')} more than once`,
          `${VP} §6.3`,
          'request',
        ),
      )
    }
    const expected = META_PARAMETERS[String(credential.format)]
    if (!isObject(credential.meta)) {
      found.push(
        finding(
          'dcql.meta_missing',
          'error',
          `the query ${String(credential.id)} has no meta`,
          `${VP} §6.1`,
          'request',
        ),
      )
    } else if (expected) {
      const given = Object.keys(credential.meta)
      const foreign = given.filter((parameter) => !expected.includes(parameter))
      const missing = expected.filter((parameter) => !given.includes(parameter))
      if (foreign.length > 0 || missing.length > 0) {
        found.push(
          finding(
            'dcql.meta_not_applicable',
            'error',
            `the meta of the query ${String(credential.id)} (${String(credential.format)}) ${[
              ...(missing.length > 0 ? [`lacks ${missing.join(', ')}`] : []),
              ...(foreign.length > 0 ? [`has ${foreign.join(', ')}, not defined for the format`] : []),
            ].join(' and ')}`,
            `${VP} §6.1, Appendix B.2.3, B.3.5`,
            'request',
          ),
        )
      }
    }
  }
  return found
}

/** The keys a `direct_post.jwt` response may be encrypted to: each must say its `alg` (§8.3). */
function encryptionKeyFindings(input: RequestCheckInput): Finding[] {
  return responseEncryptionKeys(input.payload)
    .filter((jwk) => jwk.alg === undefined)
    .map((jwk) =>
      finding(
        'client_metadata.jwk_alg_missing',
        'error',
        `the response encryption key${typeof jwk.kid === 'string' ? ` ${jwk.kid}` : ''} in client_metadata.jwks has no alg`,
        `${VP} §8.3`,
        'request',
      ),
    )
}

/** What the resolved request breaks or does that Credo does not check, in the `request` step. */
export function requestFindings(input: RequestCheckInput): Finding[] {
  return [
    ...requestObjectFindings(input),
    ...parameterFindings(input),
    ...dcqlFindings(input.payload.dcql_query),
    ...transactionDataFindings(input),
    ...encryptionKeyFindings(input),
  ]
}

/** The keys of `client_metadata.jwks` a `direct_post.jwt` response may be encrypted to. */
export function responseEncryptionKeys(payload: Record<string, unknown>): Record<string, unknown>[] {
  if (payload.response_mode !== 'direct_post.jwt') return []
  const metadata = payload.client_metadata
  const jwks = isObject(metadata) ? metadata.jwks : undefined
  return isObject(jwks) && Array.isArray(jwks.keys) ? jwks.keys.filter(isObject).filter((jwk) => jwk.use !== 'sig') : []
}

/** A verifier's response encryption key seen in an earlier request (§8.3: one ephemeral key per request). */
export const keyReused = (thumbprint: string, kid: unknown): Finding =>
  finding(
    'client_metadata.key_reused',
    'warning',
    `the response encryption key${typeof kid === 'string' ? ` ${kid}` : ''} (thumbprint ${thumbprint}) was used in an earlier request: a verifier should use a fresh key for each request`,
    `${VP} §8.3`,
    'request',
  )

/** COSE algorithm identifiers (RFC 9053) of the JWA signature algorithms Credo signs mdocs with. */
const COSE_ALGORITHMS: Record<string, number> = { ES256: -7, ES384: -35, ES512: -36, EdDSA: -8 }

/** What the wallet presented for one query, as `vp_formats_supported` sees it (Appendix B.2.2, B.3.4). */
export interface PresentedCredential {
  queryId: string
  format: 'dc+sd-jwt' | 'mso_mdoc'
  /** The JWA algorithm the issuer signed the credential with. */
  issuerAlg: string | undefined
  /** The JWA algorithm of the key binding: the KB-JWT, or the mdoc DeviceAuth. */
  holderAlg: string
}

/** Whether `value` is among `values`, when the verifier lists any. */
function supported(values: unknown, value: string | number | undefined): boolean {
  return !Array.isArray(values) || value === undefined || values.includes(value)
}

/** What presenting found: algorithms the verifier did not list, and a 200 without `redirect_uri`. */
export function presentationFindings(input: {
  clientMetadata: unknown
  presented: readonly PresentedCredential[]
  /** The verifier's answer had a `redirect_uri`. */
  redirected: boolean
}): Finding[] {
  const found: Finding[] = []
  const formats = isObject(input.clientMetadata) ? input.clientMetadata.vp_formats_supported : undefined
  for (const credential of input.presented) {
    const parameters = isObject(formats) ? formats[credential.format] : undefined
    if (!isObject(parameters)) continue
    const unlisted =
      credential.format === 'dc+sd-jwt'
        ? [
            ...(supported(parameters['sd-jwt_alg_values'], credential.issuerAlg)
              ? []
              : [`the issuer's ${credential.issuerAlg} (sd-jwt_alg_values)`]),
            ...(supported(parameters['kb-jwt_alg_values'], credential.holderAlg)
              ? []
              : [`the key binding's ${credential.holderAlg} (kb-jwt_alg_values)`]),
          ]
        : [
            ...(supported(
              parameters.issuerauth_alg_values,
              credential.issuerAlg && COSE_ALGORITHMS[credential.issuerAlg],
            )
              ? []
              : [`the issuer's ${credential.issuerAlg} (issuerauth_alg_values)`]),
            ...(supported(parameters.deviceauth_alg_values, COSE_ALGORITHMS[credential.holderAlg])
              ? []
              : [`the device's ${credential.holderAlg} (deviceauth_alg_values)`]),
          ]
    if (unlisted.length > 0) {
      found.push(
        finding(
          'formats.alg_not_supported',
          'warning',
          `the credential presented for ${credential.queryId} uses ${unlisted.join(' and ')}, which the verifier's vp_formats_supported does not list`,
          `${VP} Appendix ${credential.format === 'dc+sd-jwt' ? 'B.3.4' : 'B.2.2'}`,
          'presentation',
        ),
      )
    }
  }
  if (!input.redirected) {
    found.push(
      finding(
        'response.no_redirect_uri',
        'info',
        "the verifier's answer has no redirect_uri: the user stays in the wallet",
        `${VP} §8.2`,
        'presentation',
      ),
    )
  }
  return found
}
