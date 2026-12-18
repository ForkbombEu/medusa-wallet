import type { VerifierCheck } from './resolve.js'
import { UNAUTHENTICATED } from './verifier-binding.js'
import { trustFinding } from './verifier-x509.js'

/**
 * Trusted verifier client identifiers, beside the verifier trust anchors: OpenID4VP 1.0 §5.9.3 lets the wallet
 * establish trust in a verifier by its Client Identifier, "e.g. because the Client Identifier is contained in a list of
 * trusted Client Identifiers". A request whose effective client id (prefix included) is in the list, and which
 * authenticates it, is `trusted` by it, with the finding `trust.verifier.client_id_trusted`; every other finding about
 * it stays. A client id the list does not hold changes nothing: the anchors decide.
 *
 * The request authenticates its client id when it is signed, its signature verifies, and the client id is bound to the
 * key that signed it: what `@openid4vc/openid4vp` checks for the X.509 and DID prefixes (the leaf certificate's hash or
 * a SAN dNSName, the DID of the key) and medusa for the others (the Verifier Attestation's signature and `sub`, the
 * federation metadata's key). A Request Object whose signature or binding does not verify is reported, not refused
 * (`verifier-binding.ts`, `UNAUTHENTICATED`): a listed client id never trusts it (`UNBOUND`).
 *
 * `x509_san_dns` and `verifier_attestation` bind the client id through a certificate or an attestation anyone can
 * issue, so they authenticate it only when a verifier trust anchor, or for an attestation a configured attester key,
 * vouches for that certificate or attester (the verdict is `trusted`, `ANCHORED`). Otherwise trust is left as it is and the warning
 * `trust.verifier.client_id_not_authenticated` says why. `x509_hash` (the certificate's hash), `decentralized_identifier`
 * (the DID's key) and `openid_federation` (the Entity Configuration at the entity id) authenticate it on their own.
 */

const SPEC = 'OpenID4VP 1.0 §5.9.3'

/** The client id prefixes a signed request binds its client id to the signer with. */
const PREFIXES = [
  'x509_hash',
  'x509_san_dns',
  'decentralized_identifier',
  'verifier_attestation',
  'openid_federation',
] as const

/** The prefixes whose binding a verifier trust anchor has to vouch for, with what names the client id. */
const ANCHORED: Readonly<Record<string, string>> = {
  x509_san_dns: 'the certificate',
  verifier_attestation: 'the Verifier Attestation',
}

/** Findings that say the request does not bind its client id to the key that signed it. */
const UNBOUND = new Set([
  ...UNAUTHENTICATED,
  'trust.verifier_attestation.signature_invalid',
  'trust.verifier_attestation.unverifiable',
  'trust.verifier_attestation.sub_mismatch',
])

/**
 * Why `value` cannot be a verifier trusted client id, or undefined when it can: a full client id with a prefix a
 * signed request authenticates. `redirect_uri` is not one: such a request cannot be signed, so nothing authenticates
 * its client id.
 */
export function verifierTrustedClientIdProblem(value: string): string | undefined {
  if (value === '') return 'empty'
  if (/\s/.test(value)) return 'contains whitespace'
  const colon = value.indexOf(':')
  const prefix = colon > 0 ? value.slice(0, colon) : undefined
  if (prefix === 'redirect_uri') {
    return 'a redirect_uri client id cannot be trusted: such a request cannot be signed, so nothing authenticates it'
  }
  if (!prefix || !(PREFIXES as readonly string[]).includes(prefix)) {
    return `no client identifier prefix medusa can trust (${PREFIXES.join(', ')})`
  }
  const identifier = value.slice(colon + 1)
  if (identifier === '') return `nothing follows the ${prefix}: prefix`
  if (prefix === 'decentralized_identifier' && !identifier.startsWith('did:')) {
    return 'a decentralized_identifier client id is a DID (did:...)'
  }
  return undefined
}

/**
 * Reads the verifier trusted client ids as configured. Throws, naming the first one that cannot be trusted, so a
 * wallet refuses to open with a broken setting.
 */
export function readVerifierTrustedClientIds(values: readonly string[]): ReadonlySet<string> {
  values.forEach((value, index) => {
    const problem = verifierTrustedClientIdProblem(value)
    if (problem) throw new TypeError(`Verifier trusted client id ${index + 1} (${value}): ${problem}`)
  })
  return new Set(values)
}

/**
 * `check` with the trusted client ids applied: `trusted` by `clientId`, the request's effective client id, when the
 * list holds it and the request authenticated it (`signed`, no finding in `UNBOUND`, and for an `ANCHORED` prefix the
 * anchors' verdict `trusted`); otherwise `check` unchanged, with a warning when only the anchor is missing.
 */
export function applyTrustedClientIds(
  check: VerifierCheck,
  clientId: string,
  signed: boolean,
  trustedClientIds: ReadonlySet<string>,
): VerifierCheck {
  if (!signed || !trustedClientIds.has(clientId)) return check
  if (check.findings.some(({ code }) => UNBOUND.has(code))) return check
  const prefix = clientId.slice(0, clientId.indexOf(':'))
  const naming = ANCHORED[prefix]
  if (naming && check.trust.status !== 'trusted') {
    const vouchers =
      prefix === 'verifier_attestation' ? 'verifier trust anchor or configured attester key' : 'verifier trust anchor'
    return {
      ...check,
      findings: [
        ...check.findings,
        trustFinding(
          'trust.verifier',
          'client_id_not_authenticated',
          'warning',
          `the client id ${clientId} is in the trusted list, but no ${vouchers} vouches for ${naming} that names it, so the client id is not authenticated`,
          SPEC,
        ),
      ],
    }
  }
  return {
    ...check,
    trust: { status: 'trusted', anchor: clientId, clientId: true, checkedAt: check.trust.checkedAt },
    findings: [
      ...check.findings,
      trustFinding(
        'trust.verifier',
        'client_id_trusted',
        'info',
        `the request is signed by a key bound to the client id ${clientId}, a verifier trusted client id`,
        SPEC,
      ),
    ],
  }
}
