import type {
  DecodedPresentation,
  ExchangeMessage,
  ExchangeRequest,
  ExchangeResponse,
  ExchangeStepName,
  KeyAttestationLog,
  RequestUriPostLog,
  ResponseEncryptionLog,
  SignerCertificate,
  VerificationErrorResponseLog,
  VerificationLog,
  VerificationRequestLog,
} from '@medusa-wallet/core'
import { parseJson } from './exchanges.js'
import { deliveryLabel, pathLabel } from './presentation.js'
import { DEPLOYMENT_ATTESTER, OWN_ATTESTER } from './settings.js'

export const STEP_TITLES: Record<ExchangeStepName, string> = {
  request: 'Presentation request',
  presentation: 'Presentation',
  offer: 'Offer and metadata',
  federation: 'Federation trust',
  authorization: 'Authorization',
  issuance: 'Issuance',
  storage: 'Storage',
  notification: 'Notification',
  status: 'Status list',
  other: 'Other',
}

/** `123 ms` under a second, `1.2 s` above; undefined when either end is unknown. */
export function formatDuration(from: string | undefined, to: string | undefined): string | undefined {
  if (from === undefined || to === undefined) return undefined
  const ms = Date.parse(to) - Date.parse(from)
  if (!Number.isFinite(ms) || ms < 0) return undefined
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`
}

/** The HTTP status class of a message, for its colour: `error` when the request got no answer. */
export type StatusClass = 'ok' | 'redirect' | 'client' | 'server' | 'error'

export function statusOf(message: ExchangeMessage): { label: string; tone: StatusClass } {
  const { response } = message
  if (!response) return { label: 'No answer', tone: 'error' }
  const label = response.statusText ? `${response.status} ${response.statusText}` : String(response.status)
  if (response.status >= 500) return { label, tone: 'server' }
  if (response.status >= 400) return { label, tone: 'client' }
  if (response.status >= 300) return { label, tone: 'redirect' }
  return { label, tone: 'ok' }
}

export type BodyView =
  | { kind: 'none' }
  | { kind: 'json'; text: string }
  | { kind: 'form'; entries: [string, string][]; raw: string }
  | { kind: 'jwt'; label: 'JWT' | 'SD-JWT' | 'JWE'; text: string }
  | { kind: 'base64'; contentType: string | undefined; text: string }
  | { kind: 'text'; text: string }

const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/
const SD_JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(~[A-Za-z0-9_.-]*)+$/
// Compact JWE: header, encrypted key (empty for ECDH-ES), IV, ciphertext, tag.
const JWE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/

/** How to show a recorded body: pretty JSON, a decoded form, a token as is, or base64 labelled as such. */
export function describeBody(
  part: Pick<ExchangeRequest | ExchangeResponse, 'body' | 'encoding' | 'headers'>,
): BodyView {
  const { body } = part
  if (body === undefined || body === '') return { kind: 'none' }
  const contentType = part.headers['content-type']
  if (part.encoding === 'base64') return { kind: 'base64', contentType, text: body }
  const type = contentType?.split(';')[0]?.trim().toLowerCase() ?? ''
  if (type === 'application/x-www-form-urlencoded')
    return { kind: 'form', entries: [...new URLSearchParams(body)], raw: body }
  const trimmed = body.trim()
  if ((type.endsWith('json') || /^[[{]/.test(trimmed)) && !type.endsWith('jwt')) {
    const parsed = parseJson(trimmed)
    if (parsed !== undefined) return { kind: 'json', text: JSON.stringify(parsed, null, 2) }
  }
  if (SD_JWT.test(trimmed)) return { kind: 'jwt', label: 'SD-JWT', text: trimmed }
  if (JWT.test(trimmed)) return { kind: 'jwt', label: 'JWT', text: trimmed }
  if (JWE.test(trimmed)) return { kind: 'jwt', label: 'JWE', text: trimmed }
  return { kind: 'text', text: body }
}

/**
 * The plaintext of an encrypted body as a JSON body of its own: what medusa encrypted, or what it decrypted.
 * Undefined when the body was not encrypted.
 */
export function plaintextOf(
  part: ExchangeRequest | ExchangeResponse,
): Pick<ExchangeRequest, 'body' | 'headers'> | undefined {
  if (part.plaintext === undefined) return undefined
  return { body: part.plaintext, headers: { 'content-type': 'application/json' } }
}

const two = (value: number) => String(value).padStart(2, '0')

/** `HH:mm:ss`, 24 hours, local time: when a step or message happened, to the second. */
export function formatClock(iso: string | undefined): string {
  if (iso === undefined) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '—'
  return `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`
}

/*
 * The decoded verification log (`Exchange.verification`) as the log view shows it: facts as label and value rows,
 * JSON as text for JsonView. Values the verifier sent are shown as given.
 */

/** One row of a facts table. */
export interface LogFact {
  label: string
  value: string
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

// A scalar as text; objects and absent values have no row of their own.
function scalar(value: unknown): string | undefined {
  if (typeof value === 'string') return value === '' ? undefined : value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return undefined
}

function facts(rows: Array<[string, unknown]>): LogFact[] {
  return rows.flatMap(([label, value]) => {
    const text = scalar(value)
    return text === undefined ? [] : [{ label, value: text }]
  })
}

/** Pretty JSON for JsonView. */
export const prettyJson = (value: unknown): string => JSON.stringify(value, null, 2) ?? String(value)

/** What the request said and who sent it: from the resolved request, else from what could be read unverified. */
export function requestFacts(log: VerificationRequestLog): LogFact[] {
  const resolved = log.resolved
  const payload = log.payload ?? {}
  const signer = resolved?.verifier.signer
  return facts([
    // Resolved is not verified: a signature or a client id that fails is one of its findings.
    ['Resolved', resolved ? 'Yes' : 'No: the request failed to resolve, so this is what it says, unverified'],
    ['Client id', resolved?.verifier.clientId ?? payload.client_id ?? log.parameters.client_id],
    ['Client id prefix', resolved?.verifier.clientIdPrefix],
    ['Delivery', resolved && deliveryLabel(resolved.requestDelivery)],
    ['request_uri', log.parameters.request_uri],
    ['Response mode', resolved?.responseMode ?? payload.response_mode],
    ['response_uri', resolved?.responseUri ?? payload.response_uri],
    ['nonce', resolved?.nonce ?? payload.nonce],
    ['state', resolved?.state ?? payload.state],
    ['Signed with', signer && `${signer.method} · ${signer.alg}`],
    ['Signer DID URL', signer?.didUrl],
    ['Signer key thumbprint', signer?.thumbprint],
    ['Request Object typ', log.requestObject?.header.typ],
    ['Request Object alg', log.requestObject?.header.alg],
    ['Request Object kid', log.requestObject?.header.kid],
  ])
}

const NONCE_CHECKS = {
  match: 'Came back',
  missing: 'Missing from the Request Object',
  mismatch: 'Came back as another value',
  not_sent: 'Not sent',
}

/**
 * What medusa POSTed to `request_uri` for `request_uri_method=post` (OpenID4VP 1.0 §5.10.1) and what came of it: the
 * encryption key offered, the `wallet_nonce` sent and its check, how the Request Object came back, the client ids.
 */
export function requestUriPostFacts(post: RequestUriPostLog): LogFact[] {
  const keys = (post.sent.walletMetadata?.jwks as { keys?: Array<{ kid?: unknown }> } | undefined)?.keys ?? []
  const header = post.answer?.jweHeader
  return facts([
    ['wallet_metadata', post.sent.walletMetadata ? 'Sent' : 'Not sent'],
    ['Encryption key offered', post.sent.walletMetadata ? (keys[0]?.kid ?? 'None') : undefined],
    ['wallet_nonce sent', post.sent.walletNonce ?? 'None'],
    ['wallet_nonce check', NONCE_CHECKS[post.walletNonce.check]],
    ['wallet_nonce received', post.walletNonce.received],
    [
      'Request Object',
      post.answer &&
        (post.answer.encrypted ? `Encrypted, ${String(header?.alg)} ${String(header?.enc)}` : 'Signed, not encrypted'),
    ],
    ['JWE kid', header?.kid],
    ['client_id of the request', post.clientId?.request],
    ['client_id of the Request Object', post.clientId?.requestObject],
    ['client_ids match', post.clientId && (post.clientId.match ? 'Yes' : 'No')],
  ])
}

/** The X.509 chain that signed the request, leaf first: as resolved, else as its header gave it. */
export function signerChain(log: VerificationRequestLog): SignerCertificate[] {
  return log.resolved?.verifier.signer?.chain ?? log.requestObject?.chain ?? []
}

function attesterName(attester: KeyAttestationLog['attester']): string {
  if (attester.type === 'wallet_provider') return attester.url
  return attester.type === 'supplied' ? DEPLOYMENT_ATTESTER : OWN_ATTESTER
}

/** Who signed a key attestation the wallet obtained for a proof, and what it claims. */
export function keyAttestationFacts(attestation: KeyAttestationLog): LogFact[] {
  return facts([
    ['Attested by', attesterName(attestation.attester)],
    ['Signed by', attestation.signedBy],
    ['Credential configuration', attestation.credentialConfigurationId],
    ['Proof type', attestation.proofType],
    ['Key storage claimed', attestation.keyStorage?.join(', ')],
    ['User authentication claimed', attestation.userAuthentication?.join(', ')],
  ])
}

/** A certificate's facts. */
export function certificateFacts(certificate: SignerCertificate): LogFact[] {
  return facts([
    ['Subject', certificate.subject],
    ['Issuer', certificate.issuer],
    ['Valid from', certificate.notBefore],
    ['Valid until', certificate.notAfter],
    ['SAN DNS names', certificate.sanDnsNames.join(', ')],
    ['SAN URIs', certificate.sanUris.join(', ')],
  ])
}

const formatOf = (log: VerificationLog, queryId: string) =>
  log.request.resolved?.queries.find(({ id }) => id === queryId)?.format

/** One row per query answered: the credential and the claims it disclosed. */
export function presentedRows(
  log: VerificationLog,
): Array<{ queryId: string; credentialId: string; disclosed: string[] }> {
  return Object.entries(log.presentation?.choice.credentials ?? {}).map(([queryId, selection]) => ({
    queryId,
    credentialId: selection.credentialId,
    disclosed: (selection.disclosedPaths ?? []).map((path) => pathLabel(path, formatOf(log, queryId) ?? '')),
  }))
}

/** How a `direct_post.jwt` response was encrypted. */
export function encryptionFacts(encryption: ResponseEncryptionLog): LogFact[] {
  return facts([
    ['alg', encryption.alg],
    ['enc', encryption.enc],
    ['kid', encryption.kid],
    ['Verifier key thumbprint', encryption.verifierJwkThumbprint],
  ])
}

/** The Error Response the wallet sent, and how it went. */
export function errorResponseFacts(sent: VerificationErrorResponseLog): LogFact[] {
  return facts([
    ['error', sent.error],
    ['error_description', sent.errorDescription],
    ['Verifier answered', sent.verifierResponse?.status],
    ['Failure', sent.failure],
  ])
}

/** The verifier's answer to what the wallet sent. */
export function verifierAnswerFacts(log: VerificationLog): LogFact[] {
  return facts([
    ['HTTP status', log.verifierResponse?.status],
    ['redirect_uri', log.redirectUri],
    ['error', isRecord(log.verifierResponse?.body) ? log.verifierResponse.body.error : undefined],
    [
      'error_description',
      isRecord(log.verifierResponse?.body) ? log.verifierResponse.body.error_description : undefined,
    ],
  ])
}

/** A presentation's one-line summary: its format and what it holds. */
export function presentationSummary(presentation: DecodedPresentation): string {
  if (presentation.format === 'dc+sd-jwt') {
    const count = presentation.disclosures.length
    return `SD-JWT VC · ${count} ${count === 1 ? 'disclosure' : 'disclosures'}${presentation.keyBinding ? ' · key binding' : ''}`
  }
  if (presentation.format === 'mso_mdoc') {
    return `mDoc · ${presentation.documents.map(({ docType }) => docType).join(', ')}`
  }
  return `Not decoded: ${presentation.error}`
}
