import {
  type AuthorizationServerMetadata,
  type CredentialConfigurationMetadata,
  type Flow,
  flowsFor,
  unsupportedReason,
} from './issuer-matrix.js'
import { behaviourOf } from './reduced-matrix.js'
import { retryUpstream } from './upstream.js'

/** Minimal client for capture-wallet's session API, used by e2e tests to create flows and read evidence. */
export const captureWalletUrl = process.env.CAPTURE_WALLET_URL?.replace(/\/$/, '')

/** `POST /sessions` options beyond the issuer, configuration and flow; see `$CAPTURE_WALLET_URL/openapi.json`. */
export interface SessionOptions {
  credential_offer_mode?: 'credential_offer' | 'credential_offer_uri'
  offer_scheme?: 'openid-credential-offer://' | 'eu-eaa-offer://' | 'haip-vci://'
  digest_algorithm?: 'sha-256' | 'sha-384' | 'sha-512'
  fixture_id?: string
  document_number?: string
  evidence_mode?: 'redacted' | 'full'
  /** Embed a Token Status List reference in each issued credential. */
  status_list_enabled?: boolean
  /** Test-only: a malformed shape for the status structure of the issued credential, e.g. `negative_index`. */
  status_reference?: string
  /** Test-only: RFC 6901 JSON Pointer edits to the by-value offer. */
  offer_mutation?: { set?: Record<string, unknown>; unset?: string[] }
  /** Test-only: replaces what the wallet receives from the PAR or Credential Endpoint. */
  issuance_response_scenario?: { par?: EndpointResponseScenario; credential?: EndpointResponseScenario }
}

export interface EndpointResponseScenario {
  status?: number
  content_type?: string
  body?: string
  extra_parameters?: Record<string, unknown>
  omit_parameters?: string[]
}

export interface IssuanceSessionOptions extends SessionOptions {
  issuer_configuration_id: string
  credential_configuration_id: string
  flow?: Flow
}

export interface IssuanceSession {
  session_id: string
  deeplink: string
  status: string
  /** What the issuer verified of the wallet's requests, e.g. `proof_attestation_present`, `nonce_verified`. */
  checks?: Record<string, unknown>
  /** Each notification_id the issuer handed out, with what the wallet reported for it; absent until one is. */
  notifications?: Array<{
    notification_id: string
    credential_configuration_id: string
    received: Array<{ event: string; received_count: number }>
  }>
  /** The status list entry allocated to each issued credential, with `status_list_enabled`. */
  status_list_references?: Array<{ allocation_id: string; uri: string; idx: number }>
  /** Every `revokeSession` call, with what the Status List service answered for each reference. */
  status_list_updates?: Array<{ requested_status: string; results: Array<{ uri: string; idx: number; ok: boolean }> }>
}

export interface CaptureEvent {
  at: string
  type: string
  detail: Record<string, unknown>
}

function baseUrl(): string {
  if (!captureWalletUrl) throw new Error('CAPTURE_WALLET_URL is not set')
  return captureWalletUrl
}

async function json<T>(response: Response): Promise<T> {
  if (!response.ok) throw new Error(`capture-wallet ${response.url}: HTTP ${response.status} ${await response.text()}`)
  return (await response.json()) as T
}

/** A GET is safe to repeat, so an upstream failure is retried here, wherever it happens: a test, a hook or collection. */
async function getJson<T>(url: string): Promise<T> {
  return retryUpstream(`GET ${url}`, async () => json<T>(await fetch(url)))
}

/**
 * The entities the built-in trust anchor has Subordinate Statements about, from its `federation_list_endpoint`: the
 * oracle for which capture-wallet issuers medusa should report trusted. An issuer can name the anchor in its
 * `authority_hints` without being listed.
 */
export async function listFederationMembers(anchor: string): Promise<string[]> {
  return getJson<string[]>(`${anchor}/federation_list`)
}

/** capture-wallet's browser page for an issuance session: what the issuer saw, live. */
export function sessionPageUrl(sessionId: string): string {
  return `${baseUrl()}/ui/sessions/${encodeURIComponent(sessionId)}`
}

/** Creates a session and prints its browser page, so a run can be inspected in capture-wallet's UI. */
export async function createIssuanceSession(options: IssuanceSessionOptions): Promise<IssuanceSession> {
  const session = await json<IssuanceSession>(
    await fetch(`${baseUrl()}/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(options),
    }),
  )
  // biome-ignore lint/suspicious/noConsole: printing the session page is the point, so runs can be inspected in a browser.
  console.log(`capture-wallet session ${session.session_id}: ${sessionPageUrl(session.session_id)}`)
  return session
}

export async function getSession(sessionId: string): Promise<IssuanceSession> {
  return getJson(`${baseUrl()}/sessions/${sessionId}`)
}

/**
 * Test-only: revokes every credential the session issued, at the Status List service. Refused unless the deployment
 * sets FCAF_SCENARIOS_ENABLED.
 */
export async function revokeSession(sessionId: string): Promise<void> {
  await json(
    await fetch(`${baseUrl()}/sessions/${sessionId}/status`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'revoked' }),
    }),
  )
}

export async function getSessionEvents(sessionId: string): Promise<CaptureEvent[]> {
  return getJson(`${baseUrl()}/sessions/${sessionId}/events`)
}

/** An HTTP request capture-wallet received during a session, as `GET /sessions/<id>/requests` lists it. */
export interface CaptureRequest {
  method: string
  path: string
  headers: Record<string, unknown>
  /** The request body; an encrypted credential request appears decrypted. Secrets are redacted. */
  body: unknown
  response?: { status: number; content_type?: string }
}

export async function getSessionRequests(sessionId: string): Promise<CaptureRequest[]> {
  return (await getJson<{ requests: CaptureRequest[] }>(`${baseUrl()}/sessions/${sessionId}/requests`)).requests
}

export interface CaptureIssuer {
  id: string
  credential_issuer: string
  credential_issuer_metadata: string
  authorization_server_metadata: string
  credential_configuration_ids: string[]
}

export interface IssuerCase {
  issuerId: string
  credentialIssuer: string
  configurationId: string
  configuration: CredentialConfigurationMetadata
  flow: Flow
  skipReason: string | undefined
  /** What the metadata of the issuer and of its authorization server ask of the wallet, to compare issuers by. */
  issuerBehaviour: string
  /** The issuer's notification endpoint, when its metadata advertises one. */
  notificationEndpoint?: string
}

export async function listIssuers(): Promise<CaptureIssuer[]> {
  return getJson(`${baseUrl()}/issuers`)
}

/** How many issuers' metadata are fetched at once: the e2e project's worker cap (vitest.config.ts). */
const DISCOVERY_CONCURRENCY = 4

/**
 * Every issuer × credential configuration × flow capture-wallet publishes, classified by `unsupportedReason`, in the
 * order capture-wallet lists them.
 */
export async function discoverIssuerCases(): Promise<IssuerCase[]> {
  const issuers = await listIssuers()
  const cases: IssuerCase[][] = []
  const queue = issuers.entries()
  // Every worker takes the next issuer from the one queue.
  const worker = async () => {
    for (const [index, issuer] of queue) cases[index] = await casesOf(issuer)
  }
  await Promise.all(Array.from({ length: DISCOVERY_CONCURRENCY }, worker))
  return cases.flat()
}

async function casesOf(issuer: CaptureIssuer): Promise<IssuerCase[]> {
  const [issuerMetadata, authorizationServerMetadata] = await Promise.all([
    getJson<{
      credential_configurations_supported: Record<string, CredentialConfigurationMetadata>
      notification_endpoint?: string
    }>(issuer.credential_issuer_metadata),
    getJson<AuthorizationServerMetadata>(issuer.authorization_server_metadata),
  ])
  const flows = flowsFor(authorizationServerMetadata)
  const { credential_configurations_supported: configurations, ...issuerParameters } = issuerMetadata
  const issuerBehaviour = behaviourOf({ issuer: issuerParameters, authorizationServer: authorizationServerMetadata })
  return issuer.credential_configuration_ids.flatMap((configurationId) => {
    const configuration = configurations[configurationId]
    if (!configuration) throw new Error(`${issuer.id} lists ${configurationId} but its metadata does not define it`)
    return flows.map((flow) => ({
      issuerId: issuer.id,
      credentialIssuer: issuer.credential_issuer,
      configurationId,
      configuration,
      flow,
      skipReason: unsupportedReason(configuration),
      issuerBehaviour,
      ...(issuerMetadata.notification_endpoint !== undefined && {
        notificationEndpoint: issuerMetadata.notification_endpoint,
      }),
    }))
  })
}

/** The PID's names and birth date as SD-JWT VC, the claims every capture-wallet PID fixture carries. */
export const SD_JWT_PID_DCQL = {
  credentials: [
    {
      id: 'pid-sd-jwt',
      format: 'dc+sd-jwt',
      meta: { vct_values: ['urn:eudi:pid:1'] },
      claims: [{ path: ['given_name'] }, { path: ['family_name'] }, { path: ['birthdate'] }],
    },
  ],
}

/** The PID's names and birth date as mdoc: claims path pointers `[namespace, element]`. */
export const MDOC_PID_DCQL = {
  credentials: [
    {
      id: 'pid-mdoc',
      format: 'mso_mdoc',
      meta: { doctype_value: 'eu.europa.ec.eudi.pid.1' },
      claims: [
        { path: ['eu.europa.ec.eudi.pid.1', 'given_name'] },
        { path: ['eu.europa.ec.eudi.pid.1', 'family_name'] },
        { path: ['eu.europa.ec.eudi.pid.1', 'birth_date'] },
      ],
    },
  ],
}

/**
 * `POST /openid4vp/sessions` options; see `$CAPTURE_WALLET_URL/openapi.json`. `dcql_query` is required here: the
 * verifier's default asks for an SD-JWT VC and an mdoc PID together.
 */
export interface PresentationSessionOptions {
  dcql_query: Record<string, unknown>
  /** Default `direct_post.jwt`. */
  response_mode?: 'direct_post' | 'direct_post.jwt' | 'dc_api' | 'dc_api.jwt'
  /** Default `by_reference`. */
  request_delivery?: 'by_reference' | 'by_value' | 'plain'
  /** Only with `by_reference`; default `get`. Any string is delivered as given, for a wallet to refuse. */
  request_uri_method?: string
  /** Default `x509_hash`. `redirect_uri` requires `plain`; `x509_san_dns` needs a DNS name in the hosted certificate. */
  client_id_scheme?: 'x509_hash' | 'x509_san_dns' | 'decentralized_identifier' | 'verifier_attestation' | 'redirect_uri'
  /** Entries as objects, sent base64url-encoded, or as strings sent as they are. */
  transaction_data?: Array<Record<string, unknown> | string>
  /** Where the verifier sends the wallet after the response; `{{base_url}}/openid4vp/redirect` records the visit. */
  redirect_uri?: string
  /** The deeplink scheme, default `openid4vp://`. */
  scheme?: string
  /** Test-only (FCAF): RFC 6901 JSON Pointer edits to the request as delivered; the verifier checks the original. */
  request_mutation?: {
    request_object?: JsonPointerEdits
    request_object_header?: JsonPointerEdits
    outer_request?: JsonPointerEdits
    verification_applies?: boolean
  }
  /** Test-only (FCAF): how the request is delivered, beyond its payload. */
  request_behavior?: {
    signature?: 'corrupt'
    signing_key?: 'unrelated'
    certificate_chain?: 'unrelated_self_signed' | 'untrusted_root' | 'incomplete_chain' | 'with_trust_anchor'
    wallet_nonce?: 'echo' | 'mismatch' | 'omit'
    request_uri_response?: { status?: number; content_type?: string; body?: string }
    request_object_encryption?: 'none'
  }
  /** Test-only (FCAF): replaces the verifier's answer to the wallet's response; its own verdict is unaffected. */
  response_scenario?: {
    status?: number
    content_type?: string
    body?: string
    extra_parameters?: Record<string, unknown>
  }
}

export interface JsonPointerEdits {
  set?: Record<string, unknown>
  unset?: string[]
}

export interface PresentationSession {
  session_id: string
  /** The authorization request URI to give the wallet. */
  deeplink: string
  /** `created`, `request_retrieved`, then `presentation_validated` or `presentation_invalid`. */
  status: string
  request_delivery: string
  request_uri?: string
  request_uri_method?: string
  response_mode: string
  response_uri?: string
  redirect_uri?: string
  /** The verifier's own view of the request. */
  authorization_request?: Record<string, unknown>
  /** What the verifier checked of the wallet's response, once it got one. */
  checks?: {
    presentation_valid: boolean | null
    vp_token_format_valid: boolean
    nonce_verified: boolean
    holder_binding_verified: boolean
    dcql_query_matched: boolean
    /** Null when the request sent no transaction data. */
    transaction_data_verified: boolean | null
    errors: string[]
  }
  decoded_presentations?: Record<string, unknown>
  /** What the wallet sent: `wallet_response.value` is the response's form parameters as POSTed. */
  observed?: { wallet_response?: { value?: Record<string, unknown> } }
  /** What the verifier captured, e.g. `presentation_response_decrypted`: a `direct_post.jwt` response decrypted. */
  raw?: Record<string, unknown>
  /** How many times the `redirect_uri` capture page was visited with the session's `response_code`. */
  redirect_uri_visit_count?: number
}

/** capture-wallet's browser page for a presentation session. */
export function presentationSessionPageUrl(sessionId: string): string {
  return `${baseUrl()}/ui/openid4vp/sessions/${encodeURIComponent(sessionId)}`
}

/** Creates a verifier session and prints its browser page, so a run can be inspected in capture-wallet's UI. */
export async function createPresentationSession(options: PresentationSessionOptions): Promise<PresentationSession> {
  const { transaction_data, ...rest } = options
  const body = {
    ...rest,
    ...(transaction_data && {
      transaction_data: transaction_data.map((entry) =>
        typeof entry === 'string' ? entry : Buffer.from(JSON.stringify(entry)).toString('base64url'),
      ),
    }),
  }
  const session = await json<PresentationSession>(
    await fetch(`${baseUrl()}/openid4vp/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }),
  )
  // biome-ignore lint/suspicious/noConsole: printing the session page is the point, so runs can be inspected in a browser.
  console.log(
    `capture-wallet presentation session ${session.session_id}: ${presentationSessionPageUrl(session.session_id)}`,
  )
  return session
}

export async function getPresentationSession(sessionId: string): Promise<PresentationSession> {
  return getJson(`${baseUrl()}/openid4vp/sessions/${sessionId}`)
}

export async function getPresentationEvents(sessionId: string): Promise<CaptureEvent[]> {
  return getJson(`${baseUrl()}/openid4vp/sessions/${sessionId}/events`)
}

/** The client id the verifier presents under each prefix it supports, e.g. `{ x509_hash: 'x509_hash:...' }`. */
export async function listClientIdentifiers(): Promise<Record<string, string>> {
  return getJson(`${baseUrl()}/openid4vp/client-identifiers`)
}

/**
 * The OpenID4VP 1.0 §8.5 `error` the wallet sent the verifier, as the session recorded it: decrypted from a
 * `direct_post.jwt` response, or as posted for `direct_post`. Undefined when the wallet sent none.
 */
export function walletError(session: PresentationSession): unknown {
  const decrypted = session.raw?.presentation_response_decrypted
  if (typeof decrypted === 'object' && decrypted !== null && 'error' in decrypted) return decrypted.error
  return session.observed?.wallet_response?.value?.error
}

/**
 * Why capture-wallet refuses its test-only (FCAF) verifier scenarios, or undefined when it runs them: the deployment
 * must set `FCAF_SCENARIOS_ENABLED`, else `request_mutation`, `request_behavior` and `response_scenario` are answered
 * 400 `..._not_enabled`. Asks with a session that changes nothing the wallet sees and no test uses, so it is retried on
 * an upstream failure, as the GETs are: a failed probe fails every test of the file.
 */
export async function fcafScenariosDisabled(): Promise<string | undefined> {
  return retryUpstream('POST /openid4vp/sessions, the FCAF probe', async () => {
    const response = await fetch(`${baseUrl()}/openid4vp/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ dcql_query: SD_JWT_PID_DCQL, response_scenario: { extra_parameters: {} } }),
    })
    if (response.ok) return undefined
    const body = await response.text()
    if (response.status === 400 && body.includes('_not_enabled')) {
      return `capture-wallet at ${baseUrl()} has FCAF scenarios disabled (FCAF_SCENARIOS_ENABLED unset): ${body}`
    }
    throw new Error(`capture-wallet ${response.url}: HTTP ${response.status} ${body}`)
  })
}
