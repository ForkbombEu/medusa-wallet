import { TypedArrayEncoder } from '@credo-ts/core'

/**
 * Compact JWE (RFC 7516) with direct ECDH-ES key agreement on P-256 (RFC 7518 §4.6) and AES GCM content encryption,
 * the algorithms OpenID4VCI 1.0 §10 uses to encrypt credential requests and responses. Built on WebCrypto, which
 * Node.js and browsers both provide, so it needs no key from the platform's KMS.
 */

export type ContentEncryption = 'A128GCM' | 'A256GCM'

/** The `enc` values medusa encrypts and decrypts with, preferred first. */
export const CONTENT_ENCRYPTIONS: readonly ContentEncryption[] = ['A256GCM', 'A128GCM']

const KEY_BITS: Record<ContentEncryption, number> = { A128GCM: 128, A256GCM: 256 }

/**
 * A WebCrypto key, typed by the global `crypto` in scope: the DOM's `CryptoKey` in a browser build, `webcrypto.CryptoKey`
 * under @types/node. Not the global `CryptoKey` name: core builds without the DOM lib, and @types/node declares that
 * global only as a value, not as a type.
 */
type WebCryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const

export interface P256PublicJwk {
  kty: 'EC'
  crv: 'P-256'
  x: string
  y: string
}

export interface JweHeader {
  alg: string
  enc: string
  kid?: string
  epk?: unknown
  apu?: string
  apv?: string
  [parameter: string]: unknown
}

export const isContentEncryption = (value: unknown): value is ContentEncryption =>
  CONTENT_ENCRYPTIONS.includes(value as ContentEncryption)

export function isP256PublicJwk(value: unknown): value is P256PublicJwk {
  const jwk = value as Partial<P256PublicJwk> | null
  return (
    typeof jwk === 'object' &&
    jwk !== null &&
    jwk.kty === 'EC' &&
    jwk.crv === 'P-256' &&
    typeof jwk.x === 'string' &&
    typeof jwk.y === 'string'
  )
}

const utf8 = (text: string) => new TextEncoder().encode(text)

// A length-prefixed field of the Concat KDF's OtherInfo: a 32-bit big-endian length, then the bytes.
function lengthPrefixed(bytes: Uint8Array): Uint8Array {
  const field = new Uint8Array(4 + bytes.length)
  new DataView(field.buffer).setUint32(0, bytes.length)
  field.set(bytes, 4)
  return field
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const joined = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    joined.set(part, offset)
    offset += part.length
  }
  return joined
}

/**
 * The content encryption key ECDH-ES derives from the shared secret `z` (RFC 7518 §4.6.2): the Concat KDF of NIST
 * SP 800-56A with SHA-256, AlgorithmID `enc` (direct key agreement). One round is enough for a key of 256 bits or less.
 */
export async function concatKdf(
  z: Uint8Array,
  enc: ContentEncryption,
  apu: Uint8Array = new Uint8Array(),
  apv: Uint8Array = new Uint8Array(),
): Promise<Uint8Array> {
  const bits = KEY_BITS[enc]
  const suppPubInfo = new Uint8Array(4)
  new DataView(suppPubInfo.buffer).setUint32(0, bits)
  const round = concat(
    new Uint8Array([0, 0, 0, 1]),
    z,
    lengthPrefixed(utf8(enc)),
    lengthPrefixed(apu),
    lengthPrefixed(apv),
    suppPubInfo,
  )
  return new Uint8Array(await crypto.subtle.digest('SHA-256', round)).slice(0, bits / 8)
}

async function contentKey(
  privateKey: WebCryptoKey,
  publicJwk: P256PublicJwk,
  enc: ContentEncryption,
  header: JweHeader,
): Promise<WebCryptoKey> {
  const { kty, crv, x, y } = publicJwk
  const publicKey = await crypto.subtle.importKey('jwk', { kty, crv, x, y }, ECDH, false, [])
  const z = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256))
  const apu = header.apu === undefined ? undefined : TypedArrayEncoder.fromBase64Url(header.apu)
  const apv = header.apv === undefined ? undefined : TypedArrayEncoder.fromBase64Url(header.apv)
  const key = concat(await concatKdf(z, enc, apu, apv))
  return crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

/** A P-256 key pair for one message: the private key does not leave WebCrypto. */
export async function generateEncryptionKey(): Promise<{ privateKey: WebCryptoKey; publicJwk: P256PublicJwk }> {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(ECDH, false, ['deriveBits'])
  const { x, y } = await crypto.subtle.exportKey('jwk', publicKey)
  if (x === undefined || y === undefined) throw new Error('WebCrypto exported a P-256 public key without coordinates')
  return { privateKey, publicJwk: { kty: 'EC', crv: 'P-256', x, y } }
}

/**
 * Encrypts `plaintext` to `recipient` with a fresh ephemeral key. `header` adds protected header parameters, such
 * as the recipient key's `kid`.
 */
export async function encryptJwe(
  plaintext: string,
  recipient: P256PublicJwk,
  enc: ContentEncryption,
  header: Omit<JweHeader, 'alg' | 'enc' | 'epk'> = {},
): Promise<string> {
  const ephemeral = await generateEncryptionKey()
  const protectedHeader: JweHeader = { ...header, alg: 'ECDH-ES', enc, epk: ephemeral.publicJwk }
  const encodedHeader = TypedArrayEncoder.toBase64Url(utf8(JSON.stringify(protectedHeader)))
  const key = await contentKey(ephemeral.privateKey, recipient, enc, protectedHeader)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(encodedHeader), tagLength: 128 },
      key,
      utf8(plaintext),
    ),
  )
  const ciphertext = sealed.subarray(0, sealed.length - 16)
  const tag = sealed.subarray(sealed.length - 16)
  return [encodedHeader, '', iv, ciphertext, tag]
    .map((part) => (typeof part === 'string' ? part : TypedArrayEncoder.toBase64Url(part)))
    .join('.')
}

/** Decrypts a compact JWE sent to `privateKey`. Throws on anything but ECDH-ES with A128GCM or A256GCM. */
export async function decryptJwe(
  jwe: string,
  privateKey: WebCryptoKey,
): Promise<{ header: JweHeader; plaintext: string }> {
  const parts = jwe.trim().split('.')
  const [encodedHeader = '', encryptedKey, iv = '', ciphertext = '', tag = ''] = parts
  if (parts.length !== 5) throw new Error(`Not a compact JWE: ${parts.length} parts instead of 5`)
  const header = JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64Url(encodedHeader))) as JweHeader
  if (header.alg !== 'ECDH-ES') throw new Error(`Unsupported JWE alg ${String(header.alg)}: medusa decrypts ECDH-ES`)
  if (!isContentEncryption(header.enc)) {
    throw new Error(`Unsupported JWE enc ${String(header.enc)}: medusa decrypts ${CONTENT_ENCRYPTIONS.join(', ')}`)
  }
  if (encryptedKey !== '') throw new Error('An ECDH-ES JWE carries no encrypted key')
  if (!isP256PublicJwk(header.epk)) throw new Error('The JWE header has no P-256 ephemeral public key (epk)')
  const key = await contentKey(privateKey, header.epk, header.enc, header)
  const opened = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: concat(TypedArrayEncoder.fromBase64Url(iv)),
      additionalData: utf8(encodedHeader),
      tagLength: 128,
    },
    key,
    concat(TypedArrayEncoder.fromBase64Url(ciphertext), TypedArrayEncoder.fromBase64Url(tag)),
  )
  return { header, plaintext: new TextDecoder().decode(opened) }
}
