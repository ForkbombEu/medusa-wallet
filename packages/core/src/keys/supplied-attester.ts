import { X509Certificate } from '@credo-ts/core'
import { base64UrlDecode, base64UrlEncode } from '../federation/jws.js'

/**
 * A key attester the caller supplies, e.g. one shared by every wallet of a deployment: a P-256 private key and its
 * certificate. Its key signs through WebCrypto and is never stored in the wallet.
 */
export interface SuppliedKeyAttester {
  /** The private key (RFC 7517), an EC P-256 JWK with `d`; members other than these are ignored. */
  privateJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string }
  /** The certificate of that key, base64 DER or PEM, sent as the attestation's `x5c`. */
  certificate: string
}

/** A supplied attester ready to sign: its key imported, and known to be the one its certificate certifies. */
export interface AttesterSigner {
  /** Base64 DER. */
  certificate: string
  /** The ES256 signature of `input`, as JWS has it (RFC 7518 §3.4). */
  sign(input: Uint8Array<ArrayBuffer>): Promise<Uint8Array>
}

const P256 = { name: 'ECDSA', namedCurve: 'P-256' }
const ES256 = { name: 'ECDSA', hash: 'SHA-256' }

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** The bytes of a P-256 JWK parameter, compared as bytes since base64url has more than one spelling; throws. */
function parameter(jwk: Record<string, unknown>, name: 'x' | 'y' | 'd'): Uint8Array<ArrayBuffer> {
  const value = jwk[name]
  let bytes: Uint8Array<ArrayBuffer> | undefined
  try {
    if (typeof value === 'string') bytes = base64UrlDecode(value)
  } catch {
    // Reported below, without the value: it may be the private key.
  }
  if (bytes?.length !== 32) throw new Error(`the ${name} of its private JWK is not 32 bytes in base64url`)
  return bytes
}

function readCertificate(certificate: unknown): X509Certificate {
  if (typeof certificate !== 'string') throw new Error('it has no certificate')
  try {
    return X509Certificate.fromEncodedCertificate(certificate)
  } catch (cause) {
    throw new Error('its certificate is neither PEM nor base64 DER', { cause })
  }
}

/** Reads a supplied attester, whatever it turns out to be; throws an Error that says why it cannot sign. */
export async function readKeyAttester(value: unknown): Promise<AttesterSigner> {
  if (!isObject(value) || !isObject(value.privateJwk)) throw new Error('it has no private JWK')
  const jwk = value.privateJwk
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new Error(`its key is not EC P-256 (kty ${String(jwk.kty)}, crv ${String(jwk.crv)})`)
  }
  const [x, y, d] = [parameter(jwk, 'x'), parameter(jwk, 'y'), parameter(jwk, 'd')]
  const certificate = readCertificate(value.certificate)
  const certified = certificate.publicJwk.toJson() as Record<string, unknown>
  const pair = { kty: 'EC', crv: 'P-256', x: base64UrlEncode(x), y: base64UrlEncode(y) }
  if (certified.crv !== 'P-256' || certified.x !== pair.x || certified.y !== pair.y) {
    throw new Error('its certificate is for another key')
  }
  // Not every WebCrypto checks that d belongs to x and y on import: a signature the certificate verifies does.
  let key: Awaited<ReturnType<typeof crypto.subtle.importKey>> | undefined
  let matches = false
  try {
    key = await crypto.subtle.importKey('jwk', { ...pair, d: base64UrlEncode(d) }, P256, false, ['sign'])
    const publicKey = await crypto.subtle.importKey('jwk', pair, P256, false, ['verify'])
    const probe = crypto.getRandomValues(new Uint8Array(32))
    matches = await crypto.subtle.verify(ES256, publicKey, await crypto.subtle.sign(ES256, key, probe), probe)
  } catch {
    // The same reason: the key and its public part do not belong together, or are no point of the curve.
  }
  if (!key || !matches) throw new Error('the d of its private JWK is not the private key of its x and y')
  const signingKey = key
  return {
    certificate: certificate.toString('base64'),
    sign: async (input) => new Uint8Array(await crypto.subtle.sign(ES256, signingKey, input)),
  }
}

/** Why `value` cannot be a wallet's `keyAttester`, or undefined when it can: a P-256 key matching its certificate. */
export async function keyAttesterProblem(value: unknown): Promise<string | undefined> {
  try {
    await readKeyAttester(value)
    return undefined
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}
