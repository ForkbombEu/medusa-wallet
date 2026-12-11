import { type AgentContext, Kms } from '@credo-ts/core'
import { IDBFactory } from 'fake-indexeddb'
import { beforeEach, describe, expect, it } from 'vitest'
import { KEYS, request, WalletDatabase } from '../src/database.js'
import { concatKdf, WebCryptoKeyManagementService } from '../src/kms.js'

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
    const stored = (await request(store.get(keyId))) as { privateKey: CryptoKey; agreementKey: CryptoKey }
    for (const handle of [stored.privateKey, stored.agreementKey]) {
      expect(handle.extractable).toBe(false)
      await expect(crypto.subtle.exportKey('jwk', handle)).rejects.toThrow()
    }
    expect(stored.agreementKey.algorithm).toMatchObject({ name: 'ECDH' })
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

  it('supports only P-256 key creation, ES256 signatures, ECDH-ES with AES-GCM, deletion and random bytes', () => {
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
    const ecdhEs = (algorithm: string, externalPublicJwk?: Record<string, unknown>) =>
      kms.isOperationSupported(context, {
        operation: 'encrypt',
        encryption: { algorithm } as never,
        keyAgreement: { algorithm: 'ECDH-ES', ...(externalPublicJwk && { externalPublicJwk }) } as never,
      })
    expect(ecdhEs('A128GCM')).toBe(true)
    expect(ecdhEs('A256GCM', { ...P256, x: 'x', y: 'y' })).toBe(true)
    expect(ecdhEs('A192GCM')).toBe(false)
    expect(ecdhEs('A128CBC-HS256')).toBe(false)
    expect(ecdhEs('A128GCM', { kty: 'EC', crv: 'P-384', x: 'x', y: 'y' })).toBe(false)
    expect(kms.isOperationSupported(context, { operation: 'encrypt', encryption: { algorithm: 'A128GCM' } })).toBe(
      false,
    )
  })

  it('derives the ECDH-ES content encryption key of RFC 7518 Appendix C', async () => {
    const alice = {
      kty: 'EC',
      crv: 'P-256',
      x: 'gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0',
      y: 'SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps',
      d: '0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo',
    }
    const bob = {
      kty: 'EC',
      crv: 'P-256',
      x: 'weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ',
      y: 'e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck',
    }
    const ecdh = { name: 'ECDH', namedCurve: 'P-256' }
    const z = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'ECDH', public: await crypto.subtle.importKey('jwk', bob, ecdh, false, []) },
        await crypto.subtle.importKey('jwk', alice, ecdh, false, ['deriveBits']),
        256,
      ),
    )

    const key = await concatKdf(z, 'A128GCM', 128, new TextEncoder().encode('Alice'), new TextEncoder().encode('Bob'))

    expect(Buffer.from(key).toString('base64url')).toBe('VqqN6vgjbSBcIijNcacQGg')
  })

  it.each([
    ['A128GCM', 128],
    ['A256GCM', 256],
  ] as const)('encrypts with ECDH-ES and %s, which the recipient decrypts', async (enc, bits) => {
    const ecdh = { name: 'ECDH', namedCurve: 'P-256' } as const
    const recipient = await crypto.subtle.generateKey(ecdh, true, ['deriveBits'])
    const externalPublicJwk = (await crypto.subtle.exportKey('jwk', recipient.publicKey)) as never
    const ephemeral = await kms.createKey(context, { type: P256 })
    const apu = new TextEncoder().encode('medusa')
    const apv = new TextEncoder().encode('nonce')
    const aad = new TextEncoder().encode('protected header')
    const plaintext = new TextEncoder().encode('{"vp_token":{}}')

    const { encrypted, tag, iv } = await kms.encrypt(context, {
      key: { keyAgreement: { keyId: ephemeral.keyId, algorithm: 'ECDH-ES', externalPublicJwk, apu, apv } },
      encryption: { algorithm: enc, aad },
      data: plaintext,
    })

    expect(iv).toHaveLength(12)
    expect(tag).toHaveLength(16)
    const sender = await crypto.subtle.importKey('jwk', ephemeral.publicJwk as unknown as JsonWebKey, ecdh, false, [])
    const z = new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'ECDH', public: sender }, recipient.privateKey, 256),
    )
    const cek = await crypto.subtle.importKey('raw', await concatKdf(z, enc, bits, apu, apv), 'AES-GCM', false, [
      'decrypt',
    ])
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv ?? []), additionalData: aad },
      cek,
      new Uint8Array([...encrypted, ...(tag ?? [])]),
    )
    expect(new Uint8Array(decrypted)).toEqual(plaintext)
  })

  it('refuses to encrypt without ECDH-ES to a P-256 key, with AES-GCM, from a key it holds', async () => {
    const { keyId } = await kms.createKey(context, { type: P256 })
    const externalPublicJwk = {
      ...P256,
      x: 'gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0',
      y: 'SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps',
    }
    const encrypt = (options: Record<string, unknown>) =>
      kms.encrypt(context, { data, encryption: { algorithm: 'A128GCM' }, ...options } as never)

    await expect(encrypt({ key: { keyId } })).rejects.toBeInstanceOf(Kms.KeyManagementAlgorithmNotSupportedError)
    await expect(
      encrypt({
        key: { keyAgreement: { keyId, algorithm: 'ECDH-ES', externalPublicJwk } },
        encryption: { algorithm: 'A192GCM' },
      }),
    ).rejects.toBeInstanceOf(Kms.KeyManagementAlgorithmNotSupportedError)
    await expect(
      encrypt({ key: { keyAgreement: { keyId: 'unknown', algorithm: 'ECDH-ES', externalPublicJwk } } }),
    ).rejects.toBeInstanceOf(Kms.KeyManagementKeyNotFoundError)
  })

  it('throws Credo unsupported errors for unsupported operations', async () => {
    const unsupported = Kms.KeyManagementAlgorithmNotSupportedError
    await expect(kms.createKey(context, { type: { kty: 'EC', crv: 'P-384' } })).rejects.toBeInstanceOf(unsupported)
    await expect(kms.sign(context, { keyId: 'x', algorithm: 'ES384', data })).rejects.toBeInstanceOf(unsupported)
    expect(() => kms.importKey()).toThrow(unsupported)
    expect(() => kms.decrypt()).toThrow(unsupported)
  })
})
