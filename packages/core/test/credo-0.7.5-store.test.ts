import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { browserPlatform } from '@medusa-wallet/browser'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { openWallet, type Wallet, type WalletPlatform } from '../src/index.js'
import { FAKE_MDOC_PID_QUERY, FAKE_SD_JWT_PID_QUERY, FakeVerifier } from './support/fake-verifier.js'
import { PID_DOCTYPE, PID_VCT } from './support/test-issuer.js'

/*
 * A wallet Credo 0.7.5 wrote opens under the Credo medusa uses now, its credentials listed and its keys usable.
 *
 * `fixtures/wallet-credo-0.7.5.json` holds two such stores, written by medusa 27aa4cb, the last commit on Credo 0.7.5:
 * each received an SD-JWT VC PID and an mdoc PID from this directory's test issuer, bound to keys the wallet made, all of
 * them throwaway test keys. `node` is the rows of the SQLite file with the statements that made its tables (the exchange
 * log of the mdoc's issuance left out), `browser` the records of the IndexedDB database (both exchange logs left out)
 * and its keys. A non-extractable CryptoKey cannot be put in a file, so each browser key is its private JWK, captured as
 * it was generated, and becomes the two handles medusa stored then. That a browser still reads the handles it persisted
 * itself is not covered here: they are the browser's, not Credo's.
 */

interface Fixture {
  node: {
    schema: string[]
    records: { type: string; id: string; value: string; tags: string }[]
    keys: { id: string; jwk: string }[]
  }
  browser: {
    records: { type: string; id: string; json: string; tags: Record<string, unknown> }[]
    keys: { keyId: string; publicJwk: JsonWebKey; privateJwk: JsonWebKey }[]
  }
}

const fixture = JSON.parse(
  await readFile(new URL('./fixtures/wallet-credo-0.7.5.json', import.meta.url), 'utf8'),
) as Fixture

function writeSqlite(path: string): void {
  const database = new DatabaseSync(path)
  for (const statement of fixture.node.schema) database.exec(statement)
  const record = database.prepare('INSERT INTO records (type, id, value, tags) VALUES (?, ?, ?, ?)')
  for (const { type, id, value, tags } of fixture.node.records) record.run(type, id, value, tags)
  const key = database.prepare('INSERT INTO keys (id, jwk) VALUES (?, ?)')
  for (const { id, jwk } of fixture.node.keys) key.run(id, jwk)
  database.close()
}

async function writeIndexedDb(factory: IDBFactory): Promise<void> {
  const curve = { namedCurve: 'P-256' }
  const keys = await Promise.all(
    fixture.browser.keys.map(async ({ keyId, publicJwk, privateJwk }) => ({
      keyId,
      publicJwk,
      privateKey: await crypto.subtle.importKey('jwk', privateJwk, { name: 'ECDSA', ...curve }, false, ['sign']),
      publicKey: await crypto.subtle.importKey('jwk', publicJwk, { name: 'ECDSA', ...curve }, true, ['verify']),
      agreementKey: await crypto.subtle.importKey('jwk', privateJwk, { name: 'ECDH', ...curve }, false, ['deriveBits']),
    })),
  )
  await new Promise<void>((resolve, reject) => {
    const opening = factory.open('medusa', 1)
    opening.onerror = () => reject(opening.error)
    opening.onupgradeneeded = () => {
      const database = opening.result
      const records = database.createObjectStore('records', { keyPath: ['type', 'id'] })
      records.createIndex('by-type', 'type')
      for (const record of fixture.browser.records) records.put(record)
      const store = database.createObjectStore('keys', { keyPath: 'keyId' })
      for (const key of keys) store.put(key)
    }
    opening.onsuccess = () => {
      opening.result.close()
      resolve()
    }
  })
}

const decodeSegment = (segment: string | undefined) =>
  JSON.parse(Buffer.from(segment ?? '', 'base64url').toString()) as Record<string, unknown>

/** Whether the Key Binding JWT of an SD-JWT VC presentation verifies with the key the credential is bound to. */
async function keyBindingVerifies(presentation: string): Promise<boolean> {
  const { cnf } = decodeSegment(presentation.split('.')[1]) as { cnf: { jwk: JsonWebKey } }
  const kbJwt = presentation.split('~').at(-1) ?? ''
  const [header, payload, signature = ''] = kbJwt.split('.')
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }
  const key = await crypto.subtle.importKey('jwk', cnf.jwk, algorithm, false, ['verify'])
  const data = new TextEncoder().encode(`${header}.${payload}`)
  return crypto.subtle.verify(algorithm, key, Buffer.from(signature, 'base64url'), data)
}

describe.each(['node', 'browser'] as const)('a wallet Credo 0.7.5 wrote, on the %s platform', (name) => {
  let dir: string
  let verifier: FakeVerifier
  let wallet: Wallet

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-credo-0.7.5-'))
    verifier = await FakeVerifier.create()
    let platform: WalletPlatform
    if (name === 'node') {
      const path = join(dir, 'wallet.db')
      writeSqlite(path)
      platform = verifier.platform(path)
    } else {
      const indexedDB = new IDBFactory()
      await writeIndexedDb(indexedDB)
      const browser = browserPlatform({ indexedDB })
      platform = { ...browser, dependencies: { ...browser.dependencies, fetch: verifier.fetch } }
    }
    wallet = await openWallet({ platform })
  })
  afterEach(async () => {
    await wallet.close()
    await verifier.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('lists its credentials, decoded, with their verification reports', async () => {
    const credentials = await wallet.credentials.list()

    expect(credentials).toHaveLength(2)
    for (const [format, type] of [
      ['dc+sd-jwt', PID_VCT],
      ['mso_mdoc', PID_DOCTYPE],
    ]) {
      expect(credentials).toContainEqual(
        expect.objectContaining({
          format,
          type,
          verification: 'verified',
          verificationReport: expect.objectContaining({ checkedOn: 'receipt', keyHeld: true }),
        }),
      )
    }
  })

  it.each([
    ['an SD-JWT VC', FAKE_SD_JWT_PID_QUERY, 'pid-sd-jwt'],
    ['an mdoc', FAKE_MDOC_PID_QUERY, 'pid-mdoc'],
  ] as const)('presents %s with its key, by direct_post.jwt', async (_name, dcqlQuery, queryId) => {
    const { uri } = await verifier.request({ dcqlQuery, clientIdPrefix: 'x509_hash', responseMode: 'direct_post.jwt' })

    const result = await wallet.presentation.present(await wallet.presentation.resolveRequest(uri))

    expect(result).toMatchObject({ ok: true, presentedCredentialIds: [expect.any(String)] })
    const tokens = verifier.responses[0]?.payload.vp_token as Record<string, string[]> | undefined
    const presentation = tokens?.[queryId]?.[0]
    expect(presentation).toEqual(expect.any(String))
    if (queryId === 'pid-sd-jwt') await expect(keyBindingVerifies(String(presentation))).resolves.toBe(true)
  })

  it('recognises its keys when a credential bound to one is imported', async () => {
    for (const { raw } of await wallet.credentials.list()) {
      await expect(wallet.credentials.import(raw)).resolves.toMatchObject({ verificationReport: { keyHeld: true } })
    }
  })

  it.runIf(name === 'node')('reads its exchange log', async () => {
    await expect(wallet.exchanges.list()).resolves.toMatchObject([{ kind: 'issuance', status: 'succeeded' }])
  })
})
