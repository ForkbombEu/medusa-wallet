import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, DateOnly, LogLevel } from '@credo-ts/core'
import { agentDependencies } from '@credo-ts/node'
import { nodePlatform } from '@medusa-wallet/node'
import { askarNodeJS } from '@openwallet-foundation/askar-nodejs'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import {
  CredentialNotFoundError,
  openWallet,
  UnsupportedCredentialError,
  type Wallet,
  WalletOpenError,
} from '../src/index.js'
import { ISSUER_URL, PID_DOCTYPE, PID_VCT, TestIssuer } from './support/test-issuer.js'

let issuer: TestIssuer

beforeAll(async () => {
  issuer = await TestIssuer.create()
})
afterAll(async () => {
  await issuer.close()
})

describe('wallet', () => {
  let dir: string
  let path: string
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-wallet-test-'))
    path = join(dir, 'nested', 'wallet.db')
    wallet = await openWallet({ platform: nodePlatform({ path }) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('starts empty', async () => {
    expect(await wallet.credentials.list()).toEqual([])
  })

  it('imports an SD-JWT VC and decodes its disclosed claims', async () => {
    const raw = await issuer.sdJwtVc()

    const credential = await wallet.credentials.import(raw)

    expect(credential).toMatchObject({
      format: 'dc+sd-jwt',
      type: PID_VCT,
      issuer: ISSUER_URL,
      claims: { given_name: 'Ada', family_name: 'Lovelace' },
      issuedAt: new Date(1_700_000_000_000),
      expiresAt: new Date(2_000_000_000_000),
      raw,
    })
    expect(await wallet.credentials.list()).toEqual([credential])
    expect(await wallet.credentials.get(credential.id)).toEqual(credential)
  })

  it('imports an mdoc and groups its claims by namespace', async () => {
    const raw = await issuer.mdoc()

    const credential = await wallet.credentials.import(raw)

    expect(credential).toMatchObject({
      format: 'mso_mdoc',
      type: PID_DOCTYPE,
      issuer: expect.stringContaining('Medusa Test Issuer'),
      claims: { [PID_DOCTYPE]: { given_name: 'Ada', family_name: 'Lovelace' } },
      issuedAt: new Date('2026-01-01T00:00:00Z'),
      validFrom: new Date('2026-01-01T00:00:00Z'),
      expiresAt: new Date('2036-01-01T00:00:00Z'),
      raw,
    })
  })

  it('decodes mdoc full-dates and nested maps into plain values', async () => {
    const raw = await issuer.mdoc({
      birth_date: new DateOnly('1990-01-01'),
      place_of_birth: new Map([['locality', 'München']]),
      nationality: ['FR', 'DE'],
    })

    const { claims } = await wallet.credentials.import(raw)

    expect(claims).toEqual({
      [PID_DOCTYPE]: { birth_date: '1990-01-01', place_of_birth: { locality: 'München' }, nationality: ['FR', 'DE'] },
    })
  })

  it('deletes a credential', async () => {
    const { id } = await wallet.credentials.import(await issuer.sdJwtVc())

    await wallet.credentials.delete(id)

    expect(await wallet.credentials.list()).toEqual([])
    await expect(wallet.credentials.get(id)).rejects.toBeInstanceOf(CredentialNotFoundError)
    await expect(wallet.credentials.delete(id)).rejects.toBeInstanceOf(CredentialNotFoundError)
  })

  it('rejects input that is neither an SD-JWT VC nor an mdoc', async () => {
    await expect(wallet.credentials.import('not a credential')).rejects.toBeInstanceOf(UnsupportedCredentialError)
  })

  it('persists credentials across reopen', async () => {
    const stored = await wallet.credentials.import(await issuer.sdJwtVc())
    await wallet.close()

    wallet = await openWallet({ platform: nodePlatform({ path }) })
    expect(await wallet.credentials.list()).toEqual([stored])
  })

  it('refuses a wallet Askar made, and says to use a new wallet directory', async () => {
    const askarPath = join(dir, 'askar', 'wallet.db')
    await mkdir(dirname(askarPath))
    const askar = new Agent({
      config: { logger: new ConsoleLogger(LogLevel.Off) },
      dependencies: agentDependencies,
      modules: {
        askar: new AskarModule({
          askar: askarNodeJS,
          store: { id: 'medusa', key: 'secret', database: { type: 'sqlite', config: { path: askarPath } } },
        }),
      },
    })
    await askar.initialize()
    await askar.shutdown()

    const opening = openWallet({ platform: nodePlatform({ path: askarPath }) })

    await expect(opening).rejects.toBeInstanceOf(WalletOpenError)
    await expect(opening).rejects.toThrow(/Askar wallet.*use a new wallet directory/)
  })
})
