import defaults from '@medusa-wallet/config/defaults.json' with { type: 'json' }
import {
  type FederationTrustAnchor,
  FINDING_SEVERITIES,
  type FindingSeverity,
  isFindingSeverity,
  isStrictArea,
  issuerTrustAnchorProblem,
  STRICT_AREAS,
  type StrictArea,
  trustAnchorProblem,
  type VerifierAttester,
  verifierAttesterProblem,
  verifierTrustAnchorProblem,
  verifierTrustedClientIdProblem,
  walletProviderUrlProblem,
} from '@medusa-wallet/core'

/**
 * The configuration the CLI and the web app share, in the format of `@medusa-wallet/config/defaults.json`:
 *
 * ```json
 * {
 *   "federation": { "enabled": true, "trustAnchors": [{ "entityId": "https://…", "jwks": { "keys": [ … ] } }] },
 *   "issuer": { "trustAnchors": ["-----BEGIN CERTIFICATE-----\n…"] },
 *   "verifier": {
 *     "trustAnchors": ["-----BEGIN CERTIFICATE-----\n…"],
 *     "trustedClientIds": ["x509_san_dns:…"],
 *     "attesters": [{ "issuer": "https://…", "jwks": { "keys": [ … ] } }]
 *   },
 *   "keyAttestation": { "walletProviders": ["https://…/jwk-set"], "walletProvider": "https://…/jwk-set" },
 *   "web": { "proxyUrl": "https://…/" },
 *   "findings": { "level": "warning" },
 *   "strict": { "enabled": false, "areas": ["status"] },
 *   "presentation": {
 *     "requestUriPost": { "walletMetadata": true, "walletNonce": true, "encryption": true },
 *     "scopes": { "<scope>": { "credentials": [ … ] } }
 *   }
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
  issuer: {
    /**
     * The issuer X.509 trust anchors (PEM or base64 DER; core `trust: { certificates }`): each received credential's
     * chain is reported as reaching one of them or not, a warning when it reaches none. Report only: the credential is
     * verified against its own chain and stored either way. None by default: nothing is reported.
     */
    trustAnchors: string[]
  }
  verifier: {
    /**
     * The certificates (PEM or base64 DER) verifiers are trusted through, apart from issuers (core
     * `verifierTrustAnchors`): what a Request Object's `x5c`, or its Verifier Attestation's, must reach. Report only.
     */
    trustAnchors: string[]
    /**
     * The client ids, prefix included, of verifiers trusted by name (core `verifierTrustedClientIds`, OpenID4VP 1.0
     * §5.9.3): a request that authenticates one of them is trusted (an `x509_san_dns` or
     * `verifier_attestation` one only when a verifier trust anchor vouches for its certificate or attester). Report only.
     */
    trustedClientIds: string[]
    /**
     * The Verifier Attestation issuers trusted by their keys (core `verifierAttesters`, OpenID4VP 1.0 §12): each an
     * `issuer`, the attestation's `iss`, and a JWKS of its public keys. Report only.
     */
    attesters: VerifierAttester[]
  }
  keyAttestation: {
    /** The wallet providers to choose from, each by the URL of its key attestation endpoint. */
    walletProviders: string[]
    /**
     * The one of them that attests the holder keys (core `walletProviderUrl`), or null for medusa's own self-signed
     * test attester. The provider gets each new holder key's public JWK.
     */
    walletProvider: string | null
  }
  /** The web app's settings; the CLI reads none of them. */
  web: { proxyUrl: string }
  findings: {
    /**
     * The least severe finding the user is shown (CLI stderr lines, web alerts): `warning` shows warnings and errors.
     * Every finding is kept in the exchange log whatever it says.
     */
    level: FindingSeverity
  }
  strict: {
    /** Strict mode (core `strict`): refuse a flow for an `error` finding of one of `areas`. */
    enabled: boolean
    /** The areas strict mode applies to, when it is enabled. */
    areas: StrictArea[]
  }
  presentation: {
    /**
     * What `request_uri_method=post` sends the verifier's `request_uri` (OpenID4VP 1.0 §5.10.1, core
     * `ResolveRequestOptions.requestUriPost`): `wallet_metadata`, a `wallet_nonce`, an encryption key in
     * `wallet_metadata.jwks`. All on by default; off only for negative tests.
     */
    requestUriPost: { walletMetadata: boolean; walletNonce: boolean; encryption: boolean }
    /**
     * DCQL queries by OpenID4VP `scope` value (§5.5): a request that asks by scope is answered with the query its whole
     * `scope` value maps to (core `ResolveRequestOptions.scopes`). Empty by default: such a request is `invalid_scope`.
     */
    scopes: Record<string, Record<string, unknown>>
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

function issuerSection(value: unknown): Config['issuer'] {
  if (!isObject(value)) throw new ConfigError('"issuer" must be an object')
  onlyKeys(value, ['trustAnchors'], '"issuer"')
  const { trustAnchors } = value
  if (!Array.isArray(trustAnchors) || !trustAnchors.every((anchor) => typeof anchor === 'string')) {
    throw new ConfigError('"issuer.trustAnchors" must be an array of PEM or base64 DER certificates')
  }
  for (const [index, anchor] of trustAnchors.entries()) {
    const problem = issuerTrustAnchorProblem(anchor)
    if (problem) throw new ConfigError(`"issuer.trustAnchors[${index}]": ${problem}`)
  }
  return { trustAnchors }
}

function verifierSection(value: unknown): Config['verifier'] {
  if (!isObject(value)) throw new ConfigError('"verifier" must be an object')
  onlyKeys(value, ['trustAnchors', 'trustedClientIds', 'attesters'], '"verifier"')
  // Files written before trusted client ids or attesters existed have none.
  const { trustAnchors, trustedClientIds = [], attesters = [] } = value
  if (!Array.isArray(trustAnchors) || !trustAnchors.every((anchor) => typeof anchor === 'string')) {
    throw new ConfigError('"verifier.trustAnchors" must be an array of PEM or base64 DER certificates')
  }
  for (const [index, anchor] of trustAnchors.entries()) {
    const problem = verifierTrustAnchorProblem(anchor)
    if (problem) throw new ConfigError(`"verifier.trustAnchors[${index}]": ${problem}`)
  }
  if (!Array.isArray(trustedClientIds) || !trustedClientIds.every((clientId) => typeof clientId === 'string')) {
    throw new ConfigError('"verifier.trustedClientIds" must be an array of client ids')
  }
  for (const [index, clientId] of trustedClientIds.entries()) {
    const problem = verifierTrustedClientIdProblem(clientId)
    if (problem) throw new ConfigError(`"verifier.trustedClientIds[${index}]": ${problem}`)
  }
  if (!Array.isArray(attesters)) throw new ConfigError('"verifier.attesters" must be an array of attesters')
  const issuers = new Set<string>()
  for (const [index, attester] of attesters.entries()) {
    const problem = verifierAttesterProblem(attester)
    if (problem) throw new ConfigError(`"verifier.attesters[${index}]": ${problem}`)
    const { issuer } = attester as VerifierAttester
    if (issuers.has(issuer)) throw new ConfigError(`"verifier.attesters[${index}]": ${issuer} is listed twice`)
    issuers.add(issuer)
  }
  return { trustAnchors, trustedClientIds, attesters: attesters as VerifierAttester[] }
}

function keyAttestationSection(
  value: unknown,
  { allowInsecureHttp }: { allowInsecureHttp: boolean },
): Config['keyAttestation'] {
  if (!isObject(value)) throw new ConfigError('"keyAttestation" must be an object')
  onlyKeys(value, ['walletProviders', 'walletProvider'], '"keyAttestation"')
  const { walletProviders = [], walletProvider } = value
  if (!Array.isArray(walletProviders) || !walletProviders.every((url) => typeof url === 'string')) {
    throw new ConfigError('"keyAttestation.walletProviders" must be an array of URLs')
  }
  for (const [index, url] of walletProviders.entries()) {
    const problem = walletProviderUrlProblem(url, { allowInsecureHttp })
    if (problem) throw new ConfigError(`"keyAttestation.walletProviders[${index}]": ${problem}`)
    if (walletProviders.indexOf(url) !== index) {
      throw new ConfigError(`"keyAttestation.walletProviders[${index}]": ${url} is listed twice`)
    }
  }
  if (walletProvider !== null && (typeof walletProvider !== 'string' || !walletProviders.includes(walletProvider))) {
    throw new ConfigError(
      '"keyAttestation.walletProvider" must be one of "keyAttestation.walletProviders", or null for medusa\'s own attester',
    )
  }
  return { walletProviders, walletProvider }
}

function webSection(value: unknown): Config['web'] {
  if (!isObject(value)) throw new ConfigError('"web" must be an object')
  onlyKeys(value, ['proxyUrl'], '"web"')
  if (typeof value.proxyUrl !== 'string') throw new ConfigError('"web.proxyUrl" must be a string')
  return { proxyUrl: value.proxyUrl }
}

function findingsSection(value: unknown): Config['findings'] {
  if (!isObject(value)) throw new ConfigError('"findings" must be an object')
  onlyKeys(value, ['level'], '"findings"')
  if (!isFindingSeverity(value.level)) {
    throw new ConfigError(
      `"findings.level" must be one of ${FINDING_SEVERITIES.map((level) => `"${level}"`).join(', ')}`,
    )
  }
  return { level: value.level }
}

function strictSection(value: unknown): Config['strict'] {
  if (!isObject(value)) throw new ConfigError('"strict" must be an object')
  onlyKeys(value, ['enabled', 'areas'], '"strict"')
  if (typeof value.enabled !== 'boolean') throw new ConfigError('"strict.enabled" must be true or false')
  const { areas } = value
  if (!Array.isArray(areas) || !areas.every(isStrictArea)) {
    throw new ConfigError(`"strict.areas" must be an array of ${STRICT_AREAS.map((area) => `"${area}"`).join(', ')}`)
  }
  return { enabled: value.enabled, areas: [...new Set(areas)] }
}

const REQUEST_URI_POST_KEYS = ['walletMetadata', 'walletNonce', 'encryption'] as const

function presentationSection(value: unknown): Config['presentation'] {
  if (!isObject(value)) throw new ConfigError('"presentation" must be an object')
  onlyKeys(value, ['requestUriPost', 'scopes'], '"presentation"')
  const post = value.requestUriPost ?? {}
  if (!isObject(post)) throw new ConfigError('"presentation.requestUriPost" must be an object')
  onlyKeys(post, [...REQUEST_URI_POST_KEYS], '"presentation.requestUriPost"')
  for (const key of REQUEST_URI_POST_KEYS) {
    if (post[key] !== undefined && typeof post[key] !== 'boolean') {
      throw new ConfigError(`"presentation.requestUriPost.${key}" must be true or false`)
    }
  }
  const { scopes = {} } = value
  if (!isObject(scopes)) throw new ConfigError('"presentation.scopes" must map each scope to a DCQL query')
  for (const [scope, query] of Object.entries(scopes)) {
    if (!isObject(query) || !Array.isArray(query.credentials)) {
      throw new ConfigError(`"presentation.scopes.${scope}" must be a DCQL query, an object with "credentials"`)
    }
  }
  return {
    requestUriPost: {
      walletMetadata: post.walletMetadata !== false,
      walletNonce: post.walletNonce !== false,
      encryption: post.encryption !== false,
    },
    scopes: scopes as Config['presentation']['scopes'],
  }
}

/**
 * Reads `value`, a parsed config file, over `base`: each section it gives replaces that of `base` as a whole. Throws
 * ConfigError, with the reason, when it is not a config.
 */
export function parseConfig(value: unknown, base: Config | undefined, { allowInsecureHttp = false } = {}): Config {
  if (!isObject(value)) throw new ConfigError('a config is a JSON object')
  if (value.status !== undefined) {
    throw new ConfigError(
      '"status" is no longer a setting: status enforcement is strict mode for the area "status", e.g. "strict": { "enabled": true, "areas": ["status"] }',
    )
  }
  onlyKeys(
    value,
    ['federation', 'issuer', 'verifier', 'keyAttestation', 'web', 'findings', 'strict', 'presentation'],
    'the config',
  )
  const federation =
    value.federation === undefined ? base?.federation : federationSection(value.federation, { allowInsecureHttp })
  const web = value.web === undefined ? base?.web : webSection(value.web)
  if (!federation) throw new ConfigError('the config has no "federation"')
  // Older config files have no "issuer": no anchors.
  const issuer = value.issuer === undefined ? (base?.issuer ?? { trustAnchors: [] }) : issuerSection(value.issuer)
  // Older config files have no "verifier": no anchors, no trusted client ids, no attesters.
  const verifier =
    value.verifier === undefined
      ? (base?.verifier ?? { trustAnchors: [], trustedClientIds: [], attesters: [] })
      : verifierSection(value.verifier)
  // Older config files have no "keyAttestation": medusa's own attester.
  const keyAttestation =
    value.keyAttestation === undefined
      ? (base?.keyAttestation ?? { walletProviders: [], walletProvider: null })
      : keyAttestationSection(value.keyAttestation, { allowInsecureHttp })
  const findings = value.findings === undefined ? base?.findings : findingsSection(value.findings)
  const strict = value.strict === undefined ? base?.strict : strictSection(value.strict)
  if (!web) throw new ConfigError('the config has no "web"')
  if (!findings) throw new ConfigError('the config has no "findings"')
  if (!strict) throw new ConfigError('the config has no "strict"')
  // Optional even without a base: configs written before it existed name no scope.
  const presentation =
    value.presentation === undefined
      ? (base?.presentation ?? presentationSection({}))
      : presentationSection(value.presentation)
  return { federation, issuer, verifier, keyAttestation, web, findings, strict, presentation }
}

/** The defaults, from `@medusa-wallet/config`: the Credimi test federation, checked. */
export const DEFAULT_CONFIG: Config = parseConfig(defaults, undefined)
