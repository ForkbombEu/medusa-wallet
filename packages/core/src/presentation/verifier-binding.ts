import type { X509Certificate } from '@credo-ts/core'
import { calculateX509HashClientIdPrefixValue } from '@openid4vc/openid4vp'
import type { Finding } from '../findings.js'
import { trustFinding } from './verifier-x509.js'

/**
 * Whether a request authenticates its verifier: its Request Object signature, and whether its client id belongs to
 * whoever signed it, as its Client Identifier Prefix defines it (OpenID4VP 1.0 §5.9.3), the checks
 * `@openid4vc/openid4vp` 0.11.0 runs in `validateOpenid4vpClientId`, where it throws. medusa runs them itself and
 * reports each failure as an error finding, `trust.verifier.signature_invalid` or `trust.verifier.client_id_mismatch`:
 * the request is still resolved, and presented to outside strict mode, under its client id as sent.
 */

const PREFIX = 'trust.verifier'
const SPEC = 'OpenID4VP 1.0 §5.9.3'
const SIGNATURE_SPEC = 'RFC 9101 §6.2'

/** The codes of what leaves a request unauthenticated: `verifier.trust` is `invalid` with any of them. */
export const UNAUTHENTICATED = new Set([
  `${PREFIX}.signature_invalid`,
  `${PREFIX}.client_id_mismatch`,
  `${PREFIX}.federation_key_missing`,
  `${PREFIX}.x5c_missing`,
  `${PREFIX}.x5c_leaf_unreadable`,
  'trust.verifier_attestation.missing',
  'trust.verifier_attestation.malformed',
  'trust.verifier_attestation.cnf_missing',
])

/** A Request Object whose signature does not verify with the key its signer names. */
export const signatureInvalid = (message: string): Finding =>
  trustFinding(PREFIX, 'signature_invalid', 'error', message, SIGNATURE_SPEC)

const mismatch = (message: string): Finding => trustFinding(PREFIX, 'client_id_mismatch', 'error', message, SPEC)

const hostOf = (uri: string) => {
  try {
    return new URL(uri).hostname
  } catch {
    return undefined
  }
}

/** `x509_san_dns`: the name among the leaf's DNS SANs, and the host of the `redirect_uri` (or `response_uri`). */
export function x509SanDnsBinding(identifier: string, leaf: X509Certificate, payload: Record<string, unknown>) {
  const findings: Finding[] = []
  if (!leaf.sanDnsNames.includes(identifier)) {
    findings.push(
      mismatch(
        `the client id ${identifier} is not among the DNS names of the signing certificate: ${leaf.sanDnsNames.join(', ') || 'none'}`,
      ),
    )
  }
  const uri = payload.redirect_uri ?? payload.response_uri
  if (typeof uri === 'string' && hostOf(uri) !== identifier) {
    findings.push(mismatch(`the host of ${uri} is not the client id ${identifier}`))
  }
  return findings
}

/** `x509_hash`: the base64url SHA-256 hash of the leaf certificate's DER. */
export async function x509HashBinding(
  identifier: string,
  leaf: string,
  hash: Parameters<typeof calculateX509HashClientIdPrefixValue>[0]['hash'],
): Promise<Finding[]> {
  let certificate: Uint8Array
  try {
    // Read as leniently as the certificate itself: base64url is wrong in an x5c, but still says which one it is.
    const base64 = leaf.replace(/-/g, '+').replace(/_/g, '/')
    certificate = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0))
  } catch {
    return [mismatch(`the client id ${identifier} cannot be compared: the signing certificate is not base64`)]
  }
  const expected = await calculateX509HashClientIdPrefixValue({ x509Certificate: certificate, hash })
  if (expected === identifier) return []
  return [mismatch(`the client id ${identifier} is not the hash of the signing certificate, ${expected}`)]
}

/** `redirect_uri`: the `redirect_uri` and the `response_uri`, whichever the request gives. */
export function redirectUriBinding(identifier: string, payload: Record<string, unknown>): Finding[] {
  return (['redirect_uri', 'response_uri'] as const)
    .filter((parameter) => payload[parameter] !== undefined && payload[parameter] !== identifier)
    .map((parameter) => mismatch(`the ${parameter} ${String(payload[parameter])} is not the client id ${identifier}`))
}

/** `decentralized_identifier`: the DID of the key that signed the request. */
export function didBinding(identifier: string, didUrl: string): Finding[] {
  const [did] = didUrl.split('#')
  if (did === identifier) return []
  return [mismatch(`the request is signed by ${didUrl}, not by a key of the client id ${identifier}`)]
}
