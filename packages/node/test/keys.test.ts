import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AgentContext, Kms } from '@credo-ts/core'
import { NodeInMemoryKeyManagementStorage, NodeKeyManagementService } from '@credo-ts/node'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { WalletDatabase } from '../src/database.js'
import { SqliteKeyStorage } from '../src/keys.js'

const context = {} as AgentContext
const jwk = { kty: 'oct', k: 'c2VjcmV0', kid: 'one' } as Kms.KmsJwkPrivate

describe('SQLite key storage', () => {
  let dir: string
  let database: WalletDatabase
  let keys: SqliteKeyStorage

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-node-keys-test-'))
    database = new WalletDatabase(join(dir, 'wallet.db'))
    keys = new SqliteKeyStorage(database)
  })
  afterEach(async () => {
    database.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('stores, reads, replaces and deletes a private JWK by key id', () => {
    expect(keys.get(context, 'one')).toBeNull()
    expect(keys.has(context, 'one')).toBe(false)

    keys.set(context, 'one', jwk)
    expect(keys.has(context, 'one')).toBe(true)
    expect(keys.get(context, 'one')).toEqual(jwk)

    keys.set(context, 'one', { ...jwk, k: 'b3RoZXI' } as Kms.KmsJwkPrivate)
    expect(keys.get(context, 'one')).toMatchObject({ k: 'b3RoZXI' })

    expect(keys.delete(context, 'one')).toBe(true)
    expect(keys.delete(context, 'one')).toBe(false)
    expect(keys.get(context, 'one')).toBeNull()
  })

  it('keeps keys across a reopened file', () => {
    keys.set(context, 'one', jwk)
    database.close()

    expect(new SqliteKeyStorage(new WalletDatabase(join(dir, 'wallet.db'))).get(context, 'one')).toEqual(jwk)
  })

  describe("through Credo's Node.js key management service", () => {
    const kms = () => new NodeKeyManagementService(keys)

    it('creates a P-256 key that signs ES256 and survives a reopen', async () => {
      const { keyId, publicJwk } = await kms().createKey(context, { type: { kty: 'EC', crv: 'P-256' } })
      const data = new TextEncoder().encode('to be signed')
      const { signature } = await kms().sign(context, { keyId, algorithm: 'ES256', data })
      database.close()

      const reopened = new NodeKeyManagementService(new SqliteKeyStorage(new WalletDatabase(join(dir, 'wallet.db'))))
      expect(await reopened.getPublicKey(context, keyId)).toMatchObject({ kty: 'EC', crv: 'P-256', x: publicJwk.x })
      const { verified } = await reopened.verify(context, {
        key: { keyId },
        algorithm: 'ES256',
        data,
        signature,
      })
      expect(verified).toBe(true)
    })

    it('decrypts an ECDH-ES A256GCM message sent to a stored P-256 key', async () => {
      const { keyId, publicJwk } = await kms().createKey(context, { type: { kty: 'EC', crv: 'P-256' } })
      const sender = new NodeKeyManagementService(new NodeInMemoryKeyManagementStorage())
      const ephemeral = await sender.createKey(context, { type: { kty: 'EC', crv: 'P-256' } })
      const data = new TextEncoder().encode('to the wallet')

      const sealed = await sender.encrypt(context, {
        key: {
          keyAgreement: {
            algorithm: 'ECDH-ES',
            keyId: ephemeral.keyId,
            externalPublicJwk: publicJwk,
          },
        },
        encryption: { algorithm: 'A256GCM' },
        data,
      })
      const { data: opened } = await kms().decrypt(context, {
        key: {
          keyAgreement: {
            algorithm: 'ECDH-ES',
            keyId,
            externalPublicJwk: ephemeral.publicJwk as Kms.KmsJwkPublicEc,
          },
        },
        decryption: { algorithm: 'A256GCM', iv: sealed.iv as Uint8Array, tag: sealed.tag as Uint8Array },
        encrypted: sealed.encrypted,
      })

      expect(new TextDecoder().decode(opened)).toBe('to the wallet')
    })
  })
})
