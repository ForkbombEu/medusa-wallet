import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { AskarStoreError, WalletDatabase } from '../src/database.js'

describe('wallet database', () => {
  let dir: string

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-node-database-test-'))
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('creates the records and keys tables on first open, and opens once', () => {
    const database = new WalletDatabase(join(dir, 'wallet.db'))

    const opened = database.open()

    expect(database.open()).toBe(opened)
    const tables = opened.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all()
    expect(tables.map((table) => table.name)).toEqual(['keys', 'records'])
    database.close()
  })

  it('refuses an Askar store and says to use a new wallet directory', () => {
    const path = join(dir, 'wallet.db')
    const askar = new DatabaseSync(path)
    askar.exec('CREATE TABLE profiles (id INTEGER PRIMARY KEY); CREATE TABLE items (id INTEGER PRIMARY KEY)')
    askar.close()

    const database = new WalletDatabase(path)

    expect(() => database.open()).toThrow(AskarStoreError)
    expect(() => database.open()).toThrow(/use a new wallet directory/)
  })
})
