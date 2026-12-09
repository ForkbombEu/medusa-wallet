import { type FederationTrustAnchor, trustAnchorProblem } from '@medusa-wallet/core'

export interface Settings {
  /** CORS proxy every cross-origin request goes through; empty sends requests directly. */
  proxyUrl: string
  /** Allow plain-http issuer URLs (core option `allowInsecureHttp`), e.g. a local capture-wallet. */
  allowInsecureHttp: boolean
  /**
   * OpenID Federation trust anchors added to the built-in one, as the JSON text the user entered: an array of
   * `{ "entityId": …, "jwks": { "keys": [...] } }`. Empty adds none.
   */
  trustAnchors: string
}

export const DEFAULT_PROXY_URL = 'https://it.proxy.credimi.io/'
export const SETTINGS_KEY = 'medusa-web:settings'
export const DEFAULT_SETTINGS: Settings = { proxyUrl: DEFAULT_PROXY_URL, allowInsecureHttp: false, trustAnchors: '' }

/** localStorage can be missing or throw (private windows, blocked site data): fall back to the defaults. */
function defaultStorage(): Storage | undefined {
  try {
    return globalThis.localStorage
  } catch {
    return undefined
  }
}

export function loadSettings(storage: Storage | undefined = defaultStorage()): Settings {
  try {
    const stored: unknown = JSON.parse(storage?.getItem(SETTINGS_KEY) ?? 'null')
    if (typeof stored !== 'object' || stored === null) return { ...DEFAULT_SETTINGS }
    const { proxyUrl, allowInsecureHttp, trustAnchors } = stored as Record<string, unknown>
    return {
      proxyUrl: typeof proxyUrl === 'string' ? proxyUrl : DEFAULT_SETTINGS.proxyUrl,
      allowInsecureHttp:
        typeof allowInsecureHttp === 'boolean' ? allowInsecureHttp : DEFAULT_SETTINGS.allowInsecureHttp,
      trustAnchors: typeof trustAnchors === 'string' ? trustAnchors : DEFAULT_SETTINGS.trustAnchors,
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
    return 'Enter a full URL, such as https://it.proxy.credimi.io/.'
  }
}

/**
 * The trust anchors in `text`, the Settings field: a JSON array of `{ entityId, jwks }`, each anchor's public JWKS
 * given, never fetched. Empty text is none. Throws with the reason when the text is not that.
 */
export function parseTrustAnchors(text: string, { allowInsecureHttp = false } = {}): FederationTrustAnchor[] {
  if (text.trim() === '') return []
  let anchors: unknown
  try {
    anchors = JSON.parse(text)
  } catch {
    throw new Error('Enter JSON: an array of { "entityId": "https://…", "jwks": { "keys": [ … ] } }.')
  }
  if (!Array.isArray(anchors)) throw new Error('Enter an array of anchors, [ … ], even for one.')
  for (const anchor of anchors) {
    const problem = trustAnchorProblem(anchor, { allowInsecureHttp })
    // core's reasons start lowercase, or with a URL, which keeps its case.
    if (problem)
      throw new Error(
        `${/^https?:/.test(problem) ? problem : `${problem.charAt(0).toUpperCase()}${problem.slice(1)}`}.`,
      )
  }
  return anchors as FederationTrustAnchor[]
}

/** Returns why the trust anchors text is unusable, or undefined when it is valid or empty. */
export function trustAnchorsProblem(text: string, options: { allowInsecureHttp?: boolean } = {}): string | undefined {
  try {
    parseTrustAnchors(text, options)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}
