import type { AuthorizationSession, ResolvedOffer } from '@medusa-wallet/core'

export type Flow = 'pre_authorized_code' | 'authorization_code'

/**
 * As the CLI chooses: the pre-authorized flow when the offer has that grant, since it needs no login; the
 * authorization code flow when it is the only grant. With no grant at all, the pre-authorized flow reports what is
 * missing.
 */
export function chooseFlow(offer: ResolvedOffer): Flow {
  return !offer.grants.preAuthorizedCode && offer.grants.authorizationCode
    ? 'authorization_code'
    : 'pre_authorized_code'
}

/** The OAuth `redirect_uri`: the `callback` page beside the app, `<origin>/callback` when the app is served from `/`. */
export function callbackUri(origin: string, base: string): string {
  return `${origin}${base}callback`
}

/**
 * The authorization response, when `href` is the callback page, else undefined. Static hosts serve
 * `callback/index.html` at `/callback/` and may redirect `/callback` there first, so both paths count; the response is
 * returned at the redirect URI itself, which is what the authorization server was given.
 */
export function authorizationResponse(href: string, base: string): string | undefined {
  const url = new URL(href)
  const path = `${base}callback`
  if (url.pathname !== path && url.pathname !== `${path}/`) return undefined
  return `${callbackUri(url.origin, base)}${url.search}`
}

export const PENDING_AUTHORIZATION_KEY = 'medusa-web:pending-authorization'

/** sessionStorage can be missing or throw (blocked site data). */
function defaultStorage(): Storage | undefined {
  try {
    return globalThis.sessionStorage
  } catch {
    return undefined
  }
}

/**
 * Keeps the session for the callback page. sessionStorage lasts as long as the tab, so the PKCE code verifier it holds
 * goes when the tab closes. Throws when the browser refuses to store it: the login could not be completed.
 */
export function savePendingAuthorization(
  session: AuthorizationSession,
  storage: Storage | undefined = defaultStorage(),
): void {
  try {
    if (!storage) throw new Error('no sessionStorage')
    storage.setItem(PENDING_AUTHORIZATION_KEY, JSON.stringify(session))
  } catch (cause) {
    throw new Error('The browser refused to keep the login session in sessionStorage, so the login cannot complete', {
      cause,
    })
  }
}

/** The session a login left in this tab, or undefined when there is none (or it is unreadable). */
export function loadPendingAuthorization(
  storage: Storage | undefined = defaultStorage(),
): AuthorizationSession | undefined {
  try {
    const stored: unknown = JSON.parse(storage?.getItem(PENDING_AUTHORIZATION_KEY) ?? 'null')
    if (typeof stored !== 'object' || stored === null) return undefined
    return typeof (stored as Record<string, unknown>).redirectUri === 'string'
      ? (stored as AuthorizationSession)
      : undefined
  } catch {
    return undefined
  }
}

export function clearPendingAuthorization(storage: Storage | undefined = defaultStorage()): void {
  try {
    storage?.removeItem(PENDING_AUTHORIZATION_KEY)
  } catch {
    // Nothing to clear, then.
  }
}
