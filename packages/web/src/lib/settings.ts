import defaults from '@medusa-wallet/config/defaults.json'
import { type FederationTrustAnchor, trustAnchorProblem } from '@medusa-wallet/core'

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
   * Enforce credential status (core `enforceStatus`): refuse a credential whose status is not Valid or whose status
   * list breaks a MUST of the Token Status List draft, on receipt and on check. Off, the wallet only warns.
   */
  enforceStatus: boolean
}

// First-run values and Restore defaults come from `@medusa-wallet/config`, the defaults the CLI starts from too.
export const DEFAULT_PROXY_URL: string = defaults.web.proxyUrl
export const SETTINGS_KEY = 'medusa-web:settings'
export const DEFAULT_SETTINGS: Settings = {
  proxyUrl: DEFAULT_PROXY_URL,
  allowInsecureHttp: false,
  federation: defaults.federation.enabled,
  trustAnchors: defaults.federation.trustAnchors as FederationTrustAnchor[],
  enforceStatus: defaults.strict.enabled && defaults.strict.areas.includes('status'),
}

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

export function loadSettings(storage: Storage | undefined = defaultStorage()): Settings {
  try {
    const stored: unknown = JSON.parse(storage?.getItem(SETTINGS_KEY) ?? 'null')
    if (typeof stored !== 'object' || stored === null) return { ...DEFAULT_SETTINGS }
    const { proxyUrl, allowInsecureHttp, federation, trustAnchors, enforceStatus } = stored as Record<string, unknown>
    const insecure = typeof allowInsecureHttp === 'boolean' ? allowInsecureHttp : DEFAULT_SETTINGS.allowInsecureHttp
    return {
      proxyUrl: typeof proxyUrl === 'string' ? proxyUrl : DEFAULT_SETTINGS.proxyUrl,
      allowInsecureHttp: insecure,
      federation: typeof federation === 'boolean' ? federation : DEFAULT_SETTINGS.federation,
      trustAnchors: storedAnchors(trustAnchors, insecure) ?? DEFAULT_SETTINGS.trustAnchors,
      enforceStatus: typeof enforceStatus === 'boolean' ? enforceStatus : DEFAULT_SETTINGS.enforceStatus,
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
