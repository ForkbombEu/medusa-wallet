import { type AgentContext, Kms } from '@credo-ts/core'
import { IDBFactory } from 'fake-indexeddb'
import { beforeEach, describe, expect, it } from 'vitest'
import { KEYS, request, WalletDatabase } from '../src/database.js'
import { WebCryptoKeyManagementService } from '../src/kms.js'

const context = {} as AgentContext
const data = new TextEncoder().encode('header.payload')
const P256 = { kty: 'EC', crv: 'P-256' } as const

describe('WebCrypto key management service', () => {
  let factory: IDBFactory
  let database: WalletDatabase
  let kms: WebCryptoKeyManagementService

  beforeEach(() => {
    factory = new IDBFactory()
    database = new WalletDatabase(factory, 'kms-test')
    kms = new WebCryptoKeyManagementService(database)
  })

  it('creates a P-256 key whose public JWK carries its id and no private part', async () => {
    const { keyId, publicJwk } = await kms.createKey(context, { type: P256 })

    expect(publicJwk).toMatchObject({ kty: 'EC', crv: 'P-256', kid: keyId })
    expect(publicJwk).not.toHaveProperty('d')
    expect(await kms.getPublicKey(context, keyId)).toEqual(publicJwk)
    expect(await kms.getPublicKey(context, 'unknown')).toBeNull()
  })

  it('uses the key id it is given and refuses to reuse it', async () => {
    const { keyId } = await kms.createKey(context, { type: P256, keyId: 'mine' })

    expect(keyId).toBe('mine')
    await expect(kms.createKey(context, { type: P256, keyId: 'mine' })).rejects.toBeInstanceOf(
      Kms.KeyManagementKeyExistsError,
    )
  })

  it('signs ES256 and verifies by key id and by public JWK', async () => {
    const { keyId, publicJwk } = await kms.createKey(context, { type: P256 })

    const { signature } = await kms.sign(context, { keyId, algorithm: 'ES256', data })

    expect(signature).toHaveLength(64)
    expect(await kms.verify(context, { key: { keyId }, algorithm: 'ES256', data, signature })).toEqual({
      verified: true,
      publicJwk,
    })
    expect(await kms.verify(context, { key: { publicJwk }, algorithm: 'ES256', data, signature })).toMatchObject({
      verified: true,
    })
    expect(
      await kms.verify(context, { key: { keyId }, algorithm: 'ES256', data: new Uint8Array([1]), signature }),
    ).toEqual({ verified: false })
  })

  it('does not verify with another key', async () => {
    const signer = await kms.createKey(context, { type: P256 })
    const other = await kms.createKey(context, { type: P256 })
    const { signature } = await kms.sign(context, { keyId: signer.keyId, algorithm: 'ES256', data })

    expect(await kms.verify(context, { key: { keyId: other.keyId }, algorithm: 'ES256', data, signature })).toEqual({
      verified: false,
    })
  })

  it('keeps keys across a reopened database, with the private key non-extractable', async () => {
    const { keyId, publicJwk } = await kms.createKey(context, { type: P256 })
    await database.close()

    const reopened = new WalletDatabase(factory, 'kms-test')
    const again = new WebCryptoKeyManagementService(reopened)
    const { signature } = await again.sign(context, { keyId, algorithm: 'ES256', data })
    expect(await kms.verify(context, { key: { publicJwk }, algorithm: 'ES256', data, signature })).toMatchObject({
      verified: true,
    })

    const store = (await reopened.open()).transaction(KEYS, 'readonly').objectStore(KEYS)
    const stored = (await request(store.get(keyId))) as { privateKey: CryptoKey; publicKey: CryptoKey }
    expect(stored.privateKey.extractable).toBe(false)
    await expect(crypto.subtle.exportKey('jwk', stored.privateKey)).rejects.toThrow()
  })

  it('deletes a key, and refuses to sign or verify with a missing one', async () => {
    const { keyId } = await kms.createKey(context, { type: P256 })

    expect(await kms.deleteKey(context, { keyId })).toBe(true)
    expect(await kms.deleteKey(context, { keyId })).toBe(false)
    expect(await kms.getPublicKey(context, keyId)).toBeNull()
    await expect(kms.sign(context, { keyId, algorithm: 'ES256', data })).rejects.toBeInstanceOf(
      Kms.KeyManagementKeyNotFoundError,
    )
    await expect(
      kms.verify(context, { key: { keyId }, algorithm: 'ES256', data, signature: new Uint8Array(64) }),
    ).rejects.toBeInstanceOf(Kms.KeyManagementKeyNotFoundError)
  })

  it('returns random bytes of the requested length', () => {
    const bytes = kms.randomBytes(context, { length: 32 })

    expect(bytes).toHaveLength(32)
    expect(bytes).not.toEqual(kms.randomBytes(context, { length: 32 }))
  })

  it('supports only P-256 key creation, ES256 signatures, deletion and random bytes', () => {
    expect(kms.isOperationSupported(context, { operation: 'createKey', type: P256 })).toBe(true)
    expect(kms.isOperationSupported(context, { operation: 'createKey', type: { kty: 'EC', crv: 'P-384' } })).toBe(false)
    expect(kms.isOperationSupported(context, { operation: 'createKey', type: { kty: 'OKP', crv: 'Ed25519' } })).toBe(
      false,
    )
    expect(kms.isOperationSupported(context, { operation: 'sign', algorithm: 'ES256' })).toBe(true)
    expect(kms.isOperationSupported(context, { operation: 'verify', algorithm: 'ES256' })).toBe(true)
    expect(kms.isOperationSupported(context, { operation: 'sign', algorithm: 'ES384' })).toBe(false)
    expect(kms.isOperationSupported(context, { operation: 'deleteKey' })).toBe(true)
    expect(kms.isOperationSupported(context, { operation: 'randomBytes' })).toBe(true)
    expect(kms.isOperationSupported(context, { operation: 'importKey', privateJwk: {} as never })).toBe(false)
  })

  it('throws Credo unsupported errors for unsupported operations', async () => {
    const unsupported = Kms.KeyManagementAlgorithmNotSupportedError
    await expect(kms.createKey(context, { type: { kty: 'EC', crv: 'P-384' } })).rejects.toBeInstanceOf(unsupported)
    await expect(kms.sign(context, { keyId: 'x', algorithm: 'ES384', data })).rejects.toBeInstanceOf(unsupported)
    expect(() => kms.importKey()).toThrow(unsupported)
    expect(() => kms.encrypt()).toThrow(unsupported)
    expect(() => kms.decrypt()).toThrow(unsupported)
  })
})
