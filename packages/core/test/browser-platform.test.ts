import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { openWallet, type Wallet } from '../src/index.js'
import { ISSUER_URL, PID_DOCTYPE, PID_VCT, TestIssuer } from './support/test-issuer.js'

let issuer: TestIssuer

beforeAll(async () => {
  issuer = await TestIssuer.create()
})
afterAll(async () => {
  await issuer.close()
})

describe('wallet on the browser platform', () => {
  let indexedDB: IDBFactory
  let wallet: Wallet

  beforeEach(async () => {
    indexedDB = new IDBFactory()
    wallet = await openWallet({ platform: browserPlatform({ indexedDB }) })
  })
  afterEach(async () => {
    await wallet.close()
  })

  it('opens an empty wallet on a fresh store', async () => {
    expect(await wallet.credentials.list()).toEqual([])
  })

  it('stores and decodes an SD-JWT VC and an mdoc', async () => {
    const sdJwt = await wallet.credentials.import(await issuer.sdJwtVc())
    const mdoc = await wallet.credentials.import(await issuer.mdoc())

    expect(sdJwt).toMatchObject({ format: 'dc+sd-jwt', type: PID_VCT, issuer: ISSUER_URL })
    expect(mdoc).toMatchObject({ format: 'mso_mdoc', type: PID_DOCTYPE })
    expect(await wallet.credentials.list()).toHaveLength(2)
  })

  it('keeps credentials when the wallet is reopened on the same database', async () => {
    const stored = await wallet.credentials.import(await issuer.sdJwtVc())
    await wallet.close()

    wallet = await openWallet({ platform: browserPlatform({ indexedDB }) })
    expect(await wallet.credentials.list()).toEqual([stored])

    await wallet.credentials.delete(stored.id)
    expect(await wallet.credentials.list()).toEqual([])
  })

  it('keeps wallets with different database names apart', async () => {
    await wallet.credentials.import(await issuer.sdJwtVc())

    const other = await openWallet({ platform: browserPlatform({ indexedDB, name: 'other' }) })
    expect(await other.credentials.list()).toEqual([])
    await other.close()
  })
})
