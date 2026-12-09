import { createRequire } from 'node:module'
import { type FederationTrustAnchor, trustAnchorProblem } from '@medusa-wallet/core'

/**
 * The configuration the CLI and the web app share, in the format of `@medusa-wallet/config/defaults.json`:
 *
 * ```json
 * {
 *   "federation": { "enabled": true, "trustAnchors": [{ "entityId": "https://…", "jwks": { "keys": [ … ] } }] },
 *   "web": { "proxyUrl": "https://…/" },
 *   "status": { "enforce": false }
 * }
 * ```
 *
 * Every section is optional in a file; a section a file gives replaces the default one as a whole.
 */
export interface Config {
  federation: {
    /** Resolve each issuer's OpenID Federation trust chain, report only. */
    enabled: boolean
    /** The trust anchors, each with its pinned JWKS: the only ones the wallet trusts. */
    trustAnchors: FederationTrustAnchor[]
  }
  /** The web app's settings; the CLI reads none of them. */
  web: { proxyUrl: string }
  status: {
    /** Enforce credential status as the Token Status List draft has a relying party do (core `enforceStatus`). */
    enforce: boolean
  }
}

/** A config file that is not one, with the reason. */
export class ConfigError extends Error {
  override name = 'ConfigError'
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function onlyKeys(value: Record<string, unknown>, keys: string[], where: string): void {
  const unknown = Object.keys(value).find((key) => !keys.includes(key))
  if (unknown !== undefined) throw new ConfigError(`${where} has an unknown setting "${unknown}"`)
}

function federationSection(
  value: unknown,
  { allowInsecureHttp }: { allowInsecureHttp: boolean },
): Config['federation'] {
  if (!isObject(value)) throw new ConfigError('"federation" must be an object')
  onlyKeys(value, ['enabled', 'trustAnchors'], '"federation"')
  const { enabled = true, trustAnchors } = value
  if (typeof enabled !== 'boolean') throw new ConfigError('"federation.enabled" must be true or false')
  if (!Array.isArray(trustAnchors)) throw new ConfigError('"federation.trustAnchors" must be an array of anchors')
  for (const [index, anchor] of trustAnchors.entries()) {
    const problem = trustAnchorProblem(anchor, { allowInsecureHttp })
    if (problem) throw new ConfigError(`"federation.trustAnchors[${index}]": ${problem}`)
  }
  return { enabled, trustAnchors: trustAnchors as FederationTrustAnchor[] }
}

function webSection(value: unknown): Config['web'] {
  if (!isObject(value)) throw new ConfigError('"web" must be an object')
  onlyKeys(value, ['proxyUrl'], '"web"')
  if (typeof value.proxyUrl !== 'string') throw new ConfigError('"web.proxyUrl" must be a string')
  return { proxyUrl: value.proxyUrl }
}

function statusSection(value: unknown): Config['status'] {
  if (!isObject(value)) throw new ConfigError('"status" must be an object')
  onlyKeys(value, ['enforce'], '"status"')
  if (typeof value.enforce !== 'boolean') throw new ConfigError('"status.enforce" must be true or false')
  return { enforce: value.enforce }
}

/**
 * Reads `value`, a parsed config file, over `base`: each section it gives replaces that of `base` as a whole. Throws
 * ConfigError, with the reason, when it is not a config.
 */
export function parseConfig(value: unknown, base: Config | undefined, { allowInsecureHttp = false } = {}): Config {
  if (!isObject(value)) throw new ConfigError('a config is a JSON object')
  onlyKeys(value, ['federation', 'web', 'status'], 'the config')
  const federation =
    value.federation === undefined ? base?.federation : federationSection(value.federation, { allowInsecureHttp })
  const web = value.web === undefined ? base?.web : webSection(value.web)
  if (!federation) throw new ConfigError('the config has no "federation"')
  const status = value.status === undefined ? base?.status : statusSection(value.status)
  if (!web) throw new ConfigError('the config has no "web"')
  if (!status) throw new ConfigError('the config has no "status"')
  return { federation, web, status }
}

const require = createRequire(import.meta.url)

/** The defaults, from `@medusa-wallet/config`: the Credimi test federation, checked. */
export const DEFAULT_CONFIG: Config = parseConfig(require('@medusa-wallet/config/defaults.json'), undefined)
