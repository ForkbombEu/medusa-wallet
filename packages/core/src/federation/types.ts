/** A public JSON Web Key (RFC 7517) as a federation publishes it in `jwks`. */
export interface FederationJwk {
  kty: string
  kid?: string
  [parameter: string]: unknown
}

/**
 * A trust anchor of an OpenID Federation 1.0: its Entity Identifier and the public keys its statements are verified
 * with. Resolution never takes an anchor's keys from the network: whoever configures the anchor gives them
 * (`fetchTrustAnchor` only offers them for the user to check and pin).
 */
export interface FederationTrustAnchor {
  entityId: string
  /** The anchor's federation signing keys, public JWKs with a `kid`. */
  jwks: { keys: FederationJwk[] }
}

/** One signed statement of a trust chain, leaf first: who signed it about whom, and until when it is valid. */
export interface TrustChainStatement {
  iss: string
  sub: string
  /** ISO 8601 time the statement expires. */
  expiresAt: string
}

/**
 * How the issuer metadata medusa used (from `/.well-known/openid-credential-issuer`) compares with the
 * `openid_credential_issuer` metadata the trust chain gives for the issuer, its `metadata_policy` applied
 * (OpenID Federation 1.0 §6.1.4.2). Parameters the chain adds (such as its `jwks`) are not differences.
 */
export interface FederationMetadataCheck {
  /** Every parameter of the metadata medusa used has the same value in the chain's metadata. */
  matches: boolean
  /** Parameters of the metadata medusa used that the chain's metadata lacks or gives another value. */
  differences: string[]
  /**
   * `applied`: the chain's metadata was compared with its `metadata_policy` applied; `none`: the chain has no policy
   * for the issuer; `failed`: the policy cannot be resolved or the metadata breaks it, so the chain is invalid and the
   * metadata was compared without it.
   */
  policy: 'none' | 'applied' | 'failed'
}

/**
 * What medusa found when it resolved the issuer's OpenID Federation trust chain. Report only: whatever it says,
 * the issuance goes on.
 * - `trusted`: a chain from the issuer's Entity Configuration up to a trust anchor medusa knows, every statement
 *   signed, current and naming the right `iss` and `sub`.
 * - `unknown`: the issuer is not in a known federation: it publishes no Entity Configuration, names no
 *   `authority_hints`, its superiors have no statement about it, or its chain ends at an anchor medusa does not know.
 *   With `unreachable`, medusa could not fetch the chain: a request got no answer (a network error, a timeout) or a
 *   transient one (HTTP 5xx, 408, 429), and `reason` names the URL and the error.
 * - `invalid`: the chain was fetched and is broken: a signature that does not verify, an expired statement, a
 *   statement about another entity, a superior that publishes no Entity Configuration, a `metadata_policy` that
 *   cannot be resolved or that the issuer's metadata breaks (§6.1.4).
 */
export type IssuerTrust =
  | {
      status: 'trusted'
      /** The anchor's Entity Identifier. */
      anchor: string
      /** Leaf first: the issuer's Entity Configuration, the Subordinate Statements, the anchor's Entity Configuration. */
      chain: TrustChainStatement[]
      metadata: FederationMetadataCheck
      checkedAt: string
    }
  | {
      status: 'unknown'
      reason: string
      /** The chain could not be fetched: the reason says which request failed and how. */
      unreachable?: true
      checkedAt: string
    }
  | {
      status: 'invalid'
      reason: string
      /** For a chain whose `metadata_policy` fails: the comparison without the policy, `policy` being `failed`. */
      metadata?: FederationMetadataCheck
      checkedAt: string
    }

/** The one-line summary the CLI and the web app show: `trusted via <anchor>`, or why not. */
export function describeIssuerTrust(trust: IssuerTrust): string {
  if (trust.status === 'trusted') return `trusted via ${trust.anchor}`
  if (trust.status === 'unknown') {
    return trust.unreachable
      ? `unknown, federation unreachable: ${trust.reason}`
      : `not in a known federation: ${trust.reason}`
  }
  return `chain invalid: ${trust.reason}`
}
