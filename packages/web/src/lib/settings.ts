import defaults from '@medusa-wallet/config/defaults.json'
import {
  type FederationTrustAnchor,
  type FindingSeverity,
  isFindingSeverity,
  isStrictArea,
  issuerTrustAnchorProblem,
  type RequestUriPostOptions,
  STRICT_AREAS,
  type StrictArea,
  type StrictMode,
  trustAnchorProblem,
  type VerifierAttester,
  verifierAttesterProblem,
  verifierTrustAnchorProblem,
  verifierTrustedClientIdProblem,
  walletProviderUrlProblem,
} from '@medusa-wallet/core'
import { type CertificateSummary, summarizeCertificate } from './x509.js'

/** The `walletProvider` that stands for this deployment's attester: no URL, so no provider can be mistaken for it. */
export const DEPLOYMENT = 'deployment'

export interface Settings {
  /** CORS proxy every cross-origin request goes through; empty sends requests directly. */
  proxyUrl: string
  /** Allow plain-http issuer URLs (core option `allowInsecureHttp`), e.g. a local capture-wallet. */
  allowInsecureHttp: boolean
  /** Resolve each issuer's OpenID Federation trust chain on every issuance, report only. */
  federation: boolean
  /** The federation's trust anchors, each with its pinned JWKS: the only ones the wallet trusts. */
  trustAnchors: readonly FederationTrustAnchor[]
  /**
   * The issuer X.509 trust anchors, PEM or base64 DER (core `trust: { certificates }`): each received credential's
   * chain is reported as reaching one of them or not, a warning when it reaches none. Report only: the credential is
   * verified against its own chain and stored either way. None by default: nothing is reported.
   */
  issuerTrustAnchors: readonly string[]
  /**
   * The certificates (PEM or base64 DER) verifiers are trusted through, apart from issuers (core
   * `verifierTrustAnchors`): what a request's `x5c` chain, or its Verifier Attestation's, must reach. Report only.
   */
  verifierTrustAnchors: readonly string[]
  /**
   * The client ids, prefix included, of verifiers trusted by name (core `verifierTrustedClientIds`, OpenID4VP 1.0
   * §5.9.3): a request that authenticates one of them is trusted (an `x509_san_dns` or
   * `verifier_attestation` one only when a verifier trust anchor vouches for its certificate or attester). Report only.
   */
  verifierTrustedClientIds: readonly string[]
  /**
   * The Verifier Attestation issuers trusted by their keys (core `verifierAttesters`, OpenID4VP 1.0 §12): each an
   * `issuer`, the attestation's `iss`, and a JWKS of its public keys. Report only.
   */
  verifierAttesters: readonly VerifierAttester[]
  /** The wallet providers to choose from, each by the URL of its key attestation endpoint. */
  walletProviders: readonly string[]
  /**
   * The one of them that attests the holder keys (core `walletProviderUrl`), DEPLOYMENT for the attester this deployment
   * serves (core `keyAttester`), or null for medusa's own self-signed test attester. A provider gets each new holder
   * key's public JWK.
   */
  walletProvider: string | null
  /** The least severe finding shown in alerts: `warning` shows warnings and errors. The log keeps them all. */
  findingsLevel: FindingSeverity
  /** Strict mode (core `strict`): refuse a flow for an error finding of one of `strictAreas`. Off, only report. */
  strict: boolean
  /** The areas strict mode applies to, when it is on. */
  strictAreas: readonly StrictArea[]
  /**
   * What `request_uri_method=post` sends the verifier (core `ResolveRequestOptions.requestUriPost`, OpenID4VP 1.0
   * §5.10.1): `wallet_metadata`, a `wallet_nonce`, an encryption key. All on by default; off only for negative tests.
   */
  requestUriPost: Required<RequestUriPostOptions>
  /**
   * DCQL queries by OpenID4VP `scope` value (§5.5): a request that asks by scope is answered with the query its whole
   * `scope` value maps to. Empty by default: such a request fails as `invalid_scope`.
   */
  scopes: Readonly<Record<string, Record<string, unknown>>>
}

// First-run values and Restore defaults come from `@medusa-wallet/config`, the defaults the CLI starts from too.
export const DEFAULT_PROXY_URL: string = defaults.web.proxyUrl
export const SETTINGS_KEY = 'medusa-web:settings'
export const DEFAULT_SETTINGS: Settings = {
  proxyUrl: DEFAULT_PROXY_URL,
  allowInsecureHttp: false,
  federation: defaults.federation.enabled,
  trustAnchors: defaults.federation.trustAnchors as FederationTrustAnchor[],
  issuerTrustAnchors: defaults.issuer.trustAnchors as string[],
  verifierTrustAnchors: defaults.verifier.trustAnchors as string[],
  verifierTrustedClientIds: defaults.verifier.trustedClientIds as string[],
  verifierAttesters: defaults.verifier.attesters as VerifierAttester[],
  walletProviders: defaults.keyAttestation.walletProviders,
  walletProvider: defaults.keyAttestation.walletProvider,
  findingsLevel: defaults.findings.level as FindingSeverity,
  strict: defaults.strict.enabled,
  strictAreas: defaults.strict.areas as StrictArea[],
  requestUriPost: { ...defaults.presentation.requestUriPost },
  scopes: defaults.presentation.scopes as Record<string, Record<string, unknown>>,
}

/** Stored request_uri POST switches; a switch not stored as true or false keeps its default. */
function storedRequestUriPost(value: unknown): Settings['requestUriPost'] {
  const stored = typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : {}
  const pick = (key: keyof Settings['requestUriPost']) =>
    typeof stored[key] === 'boolean' ? stored[key] : DEFAULT_SETTINGS.requestUriPost[key]
  return { walletMetadata: pick('walletMetadata'), walletNonce: pick('walletNonce'), encryption: pick('encryption') }
}

/** The strict mode core opens the wallet with. */
export const strictModeOf = (settings: Settings): StrictMode => ({
  enabled: settings.strict,
  areas: settings.strictAreas,
})

/** Stored areas, when they are all areas; in the order of `STRICT_AREAS`, once each. */
function storedAreas(value: unknown): StrictArea[] | undefined {
  if (!Array.isArray(value) || !value.every(isStrictArea)) return undefined
  return STRICT_AREAS.filter((area) => value.includes(area))
}

/**
 * Strict mode as stored, or as the Enforce credential status switch stored it before strict mode replaced it: that
 * switch on is strict mode on, with `status` among its areas.
 */
function storedStrict(stored: Record<string, unknown>): Pick<Settings, 'strict' | 'strictAreas'> {
  const areas = storedAreas(stored.strictAreas) ?? DEFAULT_SETTINGS.strictAreas
  if (typeof stored.strict === 'boolean') return { strict: stored.strict, strictAreas: areas }
  if (stored.enforceStatus === true) {
    return { strict: true, strictAreas: STRICT_AREAS.filter((area) => area === 'status' || areas.includes(area)) }
  }
  return { strict: DEFAULT_SETTINGS.strict, strictAreas: areas }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** Why `value` is not a map from scope to DCQL query, or undefined when it is one. */
function scopesValueProblem(value: unknown): string | undefined {
  if (!isObject(value))
    return 'Enter an object mapping each scope to a DCQL query: { "<scope>": { "credentials": [ … ] } }.'
  for (const [scope, query] of Object.entries(value)) {
    if (scope.trim() === '') return 'A scope cannot be empty.'
    if (!isObject(query) || !Array.isArray(query.credentials)) {
      return `The query for ${scope} is not a DCQL query: give an object with "credentials".`
    }
  }
  return undefined
}

/**
 * The scopes the Settings form describes, as JSON text: `{ "<scope>": <DCQL query> }`, empty text being none. Throws
 * with the reason when the text is not one.
 */
export function parseScopes(text: string): Record<string, Record<string, unknown>> {
  if (text.trim() === '') return {}
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    throw new Error('Enter the scopes as JSON: { "<scope>": { "credentials": [ … ] } }.')
  }
  const problem = scopesValueProblem(value)
  if (problem) throw new Error(problem)
  return value as Record<string, Record<string, unknown>>
}

/** Why the scopes text is not one, or undefined when it is. */
export function scopesProblem(text: string): string | undefined {
  try {
    parseScopes(text)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

/** The scopes as the Settings form shows them: pretty JSON, empty text for none. */
export const scopesText = (scopes: Settings['scopes']): string =>
  Object.keys(scopes).length === 0 ? '' : JSON.stringify(scopes, null, 2)

/** localStorage can be missing or throw (private windows, blocked site data): fall back to the defaults. */
function defaultStorage(): Storage | undefined {
  try {
    return globalThis.localStorage
  } catch {
    return undefined
  }
}

/** Stored anchors, when every one is still a valid anchor; otherwise none of them. */
function storedAnchors(value: unknown, allowInsecureHttp: boolean): FederationTrustAnchor[] | undefined {
  if (!Array.isArray(value)) return undefined
  const valid = value.every((anchor) => trustAnchorProblem(anchor, { allowInsecureHttp }) === undefined)
  return valid ? (value as FederationTrustAnchor[]) : undefined
}

/** Stored issuer trust anchors, when every one is still a certificate; otherwise none of them. */
function storedIssuerAnchors(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  const valid = value.every((anchor) => typeof anchor === 'string' && issuerTrustAnchorProblem(anchor) === undefined)
  return valid ? (value as string[]) : undefined
}

/** Stored verifier trust anchors, when every one is still a certificate; otherwise none of them. */
function storedVerifierAnchors(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  const valid = value.every((anchor) => typeof anchor === 'string' && verifierTrustAnchorProblem(anchor) === undefined)
  return valid ? (value as string[]) : undefined
}

/** Stored verifier trusted client ids, when every one can still be trusted; otherwise none of them. */
function storedTrustedClientIds(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined
  const valid = value.every(
    (clientId) => typeof clientId === 'string' && verifierTrustedClientIdProblem(clientId) === undefined,
  )
  return valid ? (value as string[]) : undefined
}

/** Stored verifier attesters, when every one can still be used and no issuer is listed twice; otherwise none. */
function storedAttesters(value: unknown): VerifierAttester[] | undefined {
  if (!Array.isArray(value)) return undefined
  const valid = value.every((attester) => verifierAttesterProblem(attester) === undefined)
  const issuers = valid ? value.map((attester) => (attester as VerifierAttester).issuer) : []
  return valid && new Set(issuers).size === issuers.length ? (value as VerifierAttester[]) : undefined
}

/**
 * Stored wallet providers and the attester in use, when all are usable and the one in use is among them, this
 * deployment's or medusa's own; else the defaults.
 */
function storedWalletProviders(
  providers: unknown,
  provider: unknown,
  allowInsecureHttp: boolean,
): Pick<Settings, 'walletProviders' | 'walletProvider'> {
  const usable =
    Array.isArray(providers) &&
    new Set(providers).size === providers.length &&
    providers.every((url) => typeof url === 'string' && !walletProviderUrlProblem(url, { allowInsecureHttp })) &&
    (provider === null || provider === DEPLOYMENT || providers.includes(provider))
  return usable
    ? { walletProviders: providers, walletProvider: provider as string | null }
    : { walletProviders: DEFAULT_SETTINGS.walletProviders, walletProvider: DEFAULT_SETTINGS.walletProvider }
}

export function loadSettings(storage: Storage | undefined = defaultStorage()): Settings {
  try {
    const stored: unknown = JSON.parse(storage?.getItem(SETTINGS_KEY) ?? 'null')
    if (typeof stored !== 'object' || stored === null) return { ...DEFAULT_SETTINGS }
    const {
      proxyUrl,
      allowInsecureHttp,
      federation,
      trustAnchors,
      issuerTrustAnchors,
      verifierTrustAnchors,
      verifierTrustedClientIds,
      verifierAttesters,
      walletProviders,
      walletProvider,
      findingsLevel,
      requestUriPost,
      scopes,
    } = stored as Record<string, unknown>
    const insecure = typeof allowInsecureHttp === 'boolean' ? allowInsecureHttp : DEFAULT_SETTINGS.allowInsecureHttp
    return {
      proxyUrl: typeof proxyUrl === 'string' ? proxyUrl : DEFAULT_SETTINGS.proxyUrl,
      allowInsecureHttp: insecure,
      federation: typeof federation === 'boolean' ? federation : DEFAULT_SETTINGS.federation,
      trustAnchors: storedAnchors(trustAnchors, insecure) ?? DEFAULT_SETTINGS.trustAnchors,
      issuerTrustAnchors: storedIssuerAnchors(issuerTrustAnchors) ?? DEFAULT_SETTINGS.issuerTrustAnchors,
      verifierTrustAnchors: storedVerifierAnchors(verifierTrustAnchors) ?? DEFAULT_SETTINGS.verifierTrustAnchors,
      verifierTrustedClientIds:
        storedTrustedClientIds(verifierTrustedClientIds) ?? DEFAULT_SETTINGS.verifierTrustedClientIds,
      verifierAttesters: storedAttesters(verifierAttesters) ?? DEFAULT_SETTINGS.verifierAttesters,
      ...storedWalletProviders(walletProviders, walletProvider, insecure),
      findingsLevel: isFindingSeverity(findingsLevel) ? findingsLevel : DEFAULT_SETTINGS.findingsLevel,
      ...storedStrict(stored as Record<string, unknown>),
      requestUriPost: storedRequestUriPost(requestUriPost),
      scopes:
        scopes !== undefined && scopesValueProblem(scopes) === undefined
          ? (scopes as Settings['scopes'])
          : DEFAULT_SETTINGS.scopes,
    }
  } catch {
    return { ...DEFAULT_SETTINGS }
  }
}

/** Returns false when the browser refused to store the settings. */
export function saveSettings(settings: Settings, storage: Storage | undefined = defaultStorage()): boolean {
  try {
    if (!storage) return false
    storage.setItem(SETTINGS_KEY, JSON.stringify(settings))
    return true
  } catch {
    return false
  }
}

/** Returns a message when the proxy URL is unusable, or undefined when it is valid or empty (direct requests). */
export function proxyUrlProblem(value: string): string | undefined {
  const trimmed = value.trim()
  if (trimmed === '') return undefined
  try {
    const url = new URL(trimmed)
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return 'Use an http or https URL.'
    return undefined
  } catch {
    return 'Enter a full URL, such as https://proxy.example/.'
  }
}

// core's reasons start lowercase, or with a URL, which keeps its case.
const sentence = (text: string) =>
  `${/^https?:/.test(text) ? text : `${text.charAt(0).toUpperCase()}${text.slice(1)}`}.`

/**
 * The trust anchor the Settings add form describes: an entity identifier and its public JWKS, as JSON text
 * (`{ "keys": [ … ] }`). Throws with the reason when they are not one, or when `anchors` already holds that entity.
 */
export function parseTrustAnchor(
  entityId: string,
  jwks: string,
  { allowInsecureHttp = false, anchors = [] as readonly FederationTrustAnchor[] } = {},
): FederationTrustAnchor {
  const id = entityId.trim()
  if (id === '') throw new Error("Enter the anchor's entity identifier, an https URL.")
  if (anchors.some((anchor) => anchor.entityId === id)) throw new Error(`${id} is a trust anchor already.`)
  if (jwks.trim() === '') throw new Error("Paste the anchor's JWKS, or fetch its keys.")
  let keys: unknown
  try {
    keys = JSON.parse(jwks)
  } catch {
    throw new Error('Enter the JWKS as JSON: { "keys": [ … ] }.')
  }
  const anchor = { entityId: id, jwks: keys }
  const problem = trustAnchorProblem(anchor, { allowInsecureHttp })
  if (problem) throw new Error(sentence(problem))
  return anchor as FederationTrustAnchor
}

/** Why the add form does not describe a new trust anchor, or undefined when it does. */
export function trustAnchorInputProblem(
  entityId: string,
  jwks: string,
  options: { allowInsecureHttp?: boolean; anchors?: readonly FederationTrustAnchor[] } = {},
): string | undefined {
  try {
    parseTrustAnchor(entityId, jwks, options)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

/** Whether `anchors` are the default federation's, keys included. */
export function isDefaultFederation(anchors: readonly FederationTrustAnchor[]): boolean {
  return JSON.stringify(anchors) === JSON.stringify(DEFAULT_SETTINGS.trustAnchors)
}

/** The DER of a certificate given as PEM or base64 DER; throws when it is neither. */
export function certificateDer(text: string): Uint8Array {
  const body = text.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '')
  if (!/^[A-Za-z0-9+/]+=*$/.test(body)) throw new Error('Paste a certificate, PEM or base64 DER.')
  return Uint8Array.from(atob(body), (char) => char.charCodeAt(0))
}

/** A certificate trust anchor (issuer or verifier) as the Settings list shows it: as given, and what it names. */
export interface CertificateAnchorView {
  anchor: string
  summary?: CertificateSummary
}

/** What a stored certificate trust anchor names, for the Settings list; no summary when it cannot be read. */
export function certificateAnchorView(anchor: string): CertificateAnchorView {
  try {
    return { anchor, summary: summarizeCertificate(certificateDer(anchor)) }
  } catch {
    return { anchor }
  }
}

/** Whose trust anchors a certificate is added to in Settings: the issuers' or the verifiers'. */
export type AnchorParty = 'issuer' | 'verifier'

/** Why `anchor` cannot be a trust anchor of `party`, as core says, or undefined when it can. */
const anchorProblem = (party: AnchorParty, anchor: string): string | undefined =>
  party === 'issuer' ? issuerTrustAnchorProblem(anchor) : verifierTrustAnchorProblem(anchor)

/**
 * The certificate trust anchor the Settings add form holds: a certificate, PEM or base64 DER, trimmed. Throws with the
 * reason when it is not one, or when `anchors` already holds that certificate.
 */
export function parseCertificateAnchor(party: AnchorParty, text: string, anchors: readonly string[] = []): string {
  const anchor = text.trim()
  if (anchor === '') throw new Error("Paste the anchor's certificate, PEM or base64 DER.")
  const der = certificateDer(anchor)
  const problem = anchorProblem(party, anchor)
  if (problem) throw new Error(sentence(problem))
  const same = (other: string) => {
    try {
      const otherDer = certificateDer(other)
      return otherDer.length === der.length && otherDer.every((byte, index) => byte === der[index])
    } catch {
      return false
    }
  }
  if (anchors.some(same))
    throw new Error(`This certificate is ${party === 'issuer' ? 'an' : 'a'} ${party} trust anchor already.`)
  return anchor
}

/** Why the add form does not hold a new certificate trust anchor of `party`, or undefined when it does. */
export function certificateAnchorInputProblem(
  party: AnchorParty,
  text: string,
  anchors: readonly string[] = [],
): string | undefined {
  try {
    parseCertificateAnchor(party, text, anchors)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

/**
 * The verifier trusted client id the Settings add form holds: a full client id, prefix included, trimmed. Throws with
 * the reason when it is not one medusa can trust, or when `clientIds` already holds it.
 */
export function parseVerifierTrustedClientId(text: string, clientIds: readonly string[] = []): string {
  const clientId = text.trim()
  if (clientId === '') throw new Error("Enter the verifier's client id, prefix included.")
  const problem = verifierTrustedClientIdProblem(clientId)
  if (problem) throw new Error(sentence(problem))
  if (clientIds.includes(clientId)) throw new Error(`${clientId} is a trusted client id already.`)
  return clientId
}

/** Why the add form does not hold a new verifier trusted client id, or undefined when it does. */
export function verifierTrustedClientIdInputProblem(
  text: string,
  clientIds: readonly string[] = [],
): string | undefined {
  try {
    parseVerifierTrustedClientId(text, clientIds)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

/**
 * The Verifier Attestation issuer the Settings add form describes: its `iss` and its public JWKS, as JSON text
 * (`{ "keys": [ … ] }`). Throws with the reason when they are not one, or when `attesters` already holds that issuer.
 */
export function parseVerifierAttester(
  issuer: string,
  jwks: string,
  attesters: readonly VerifierAttester[] = [],
): VerifierAttester {
  const iss = issuer.trim()
  if (iss === '') throw new Error("Enter the attester's issuer, the iss of its attestations.")
  if (attesters.some((attester) => attester.issuer === iss)) throw new Error(`${iss} is a verifier attester already.`)
  if (jwks.trim() === '') throw new Error("Paste the attester's JWKS.")
  let keys: unknown
  try {
    keys = JSON.parse(jwks)
  } catch {
    throw new Error('Enter the JWKS as JSON: { "keys": [ … ] }.')
  }
  const attester = { issuer: iss, jwks: keys }
  const problem = verifierAttesterProblem(attester)
  if (problem) throw new Error(sentence(problem))
  return attester as VerifierAttester
}

/** Why the add form does not describe a new verifier attester, or undefined when it does. */
export function verifierAttesterInputProblem(
  issuer: string,
  jwks: string,
  attesters: readonly VerifierAttester[] = [],
): string | undefined {
  try {
    parseVerifierAttester(issuer, jwks, attesters)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

/** What the Settings and the exchange log call medusa's own key attester. */
export const OWN_ATTESTER = "Medusa's own test attester (self-signed)"

/** What they call the attester the web app supplies the wallet with (core `keyAttester`). */
export const DEPLOYMENT_ATTESTER = "This deployment's attester (shared test key)"

/**
 * The wallet provider the Settings add form holds: the URL of its key attestation endpoint, trimmed. Throws with the
 * reason when medusa cannot use it, or when `providers` already holds it.
 */
export function parseWalletProvider(
  text: string,
  { allowInsecureHttp = false, providers = [] as readonly string[] } = {},
): string {
  const url = text.trim()
  if (url === '') throw new Error("Enter the URL of the provider's key attestation endpoint.")
  const problem = walletProviderUrlProblem(url, { allowInsecureHttp })
  if (problem) throw new Error(sentence(problem))
  if (providers.includes(url)) throw new Error(`${url} is a wallet provider already.`)
  return url
}

/** Why the add form does not hold a new wallet provider, or undefined when it does. */
export function walletProviderInputProblem(
  text: string,
  options: { allowInsecureHttp?: boolean; providers?: readonly string[] } = {},
): string | undefined {
  try {
    parseWalletProvider(text, options)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}
