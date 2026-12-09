import {
  type AuthorizationServerMetadata,
  type CredentialConfigurationMetadata,
  type Flow,
  flowsFor,
  unsupportedReason,
} from './issuer-matrix.js'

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

/**
 * The entities the built-in trust anchor has Subordinate Statements about, from its `federation_list_endpoint`: the
 * oracle for which capture-wallet issuers medusa should report trusted. An issuer can name the anchor in its
 * `authority_hints` without being listed.
 */
export async function listFederationMembers(anchor: string): Promise<string[]> {
  return json<string[]>(await fetch(`${anchor}/federation_list`))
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
  return json(await fetch(`${baseUrl()}/sessions/${sessionId}`))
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
  return json(await fetch(`${baseUrl()}/sessions/${sessionId}/events`))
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
  return (await json<{ requests: CaptureRequest[] }>(await fetch(`${baseUrl()}/sessions/${sessionId}/requests`)))
    .requests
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
  /** The issuer's notification endpoint, when its metadata advertises one. */
  notificationEndpoint?: string
}

export async function listIssuers(): Promise<CaptureIssuer[]> {
  return json(await fetch(`${baseUrl()}/issuers`))
}

/** Every issuer × credential configuration × flow capture-wallet publishes, classified by `unsupportedReason`. */
export async function discoverIssuerCases(): Promise<IssuerCase[]> {
  const cases: IssuerCase[] = []
  for (const issuer of await listIssuers()) {
    const [issuerMetadata, authorizationServerMetadata] = await Promise.all([
      json<{
        credential_configurations_supported: Record<string, CredentialConfigurationMetadata>
        notification_endpoint?: string
      }>(await fetch(issuer.credential_issuer_metadata)),
      json<AuthorizationServerMetadata>(await fetch(issuer.authorization_server_metadata)),
    ])
    const flows = flowsFor(authorizationServerMetadata)
    for (const configurationId of issuer.credential_configuration_ids) {
      const configuration = issuerMetadata.credential_configurations_supported[configurationId]
      if (!configuration) throw new Error(`${issuer.id} lists ${configurationId} but its metadata does not define it`)
      for (const flow of flows) {
        cases.push({
          issuerId: issuer.id,
          credentialIssuer: issuer.credential_issuer,
          configurationId,
          configuration,
          flow,
          skipReason: unsupportedReason(configuration),
          ...(issuerMetadata.notification_endpoint !== undefined && {
            notificationEndpoint: issuerMetadata.notification_endpoint,
          }),
        })
      }
    }
  }
  return cases
}
