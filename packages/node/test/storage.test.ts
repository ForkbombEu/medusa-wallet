import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type AgentContext,
  type BaseRecordConstructor,
  GenericRecord,
  JsonTransformer,
  RecordDuplicateError,
  RecordNotFoundError,
  type TagsBase,
} from '@credo-ts/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { WalletDatabase } from '../src/database.js'
import { SqliteStorageService } from '../src/storage.js'

const context = {} as AgentContext

function record(id: string, tags: TagsBase = {}) {
  return new GenericRecord({ id, content: { id }, tags })
}

describe('SQLite storage service', () => {
  let dir: string
  let database: WalletDatabase
  let storage: SqliteStorageService<GenericRecord>

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-node-storage-test-'))
    database = new WalletDatabase(join(dir, 'wallet.db'))
    storage = new SqliteStorageService(database)
  })
  afterEach(async () => {
    database.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('does not support cursor pagination', () => {
    expect(storage.supportsCursorPagination).toBe(false)
  })

  it('saves a record and reads it back by id, stamping updatedAt', async () => {
    const saved = record('a', { colour: 'red' })

    await storage.save(context, saved)

    const loaded = await storage.getById(context, GenericRecord, 'a')
    expect(loaded.content).toEqual({ id: 'a' })
    expect(loaded.getTags()).toMatchObject({ colour: 'red' })
    expect(loaded.updatedAt).toBeInstanceOf(Date)
    expect(JsonTransformer.serialize(loaded)).toEqual(JsonTransformer.serialize(saved))
  })

  it('refuses to save a record twice', async () => {
    await storage.save(context, record('a'))

    await expect(storage.save(context, record('a'))).rejects.toBeInstanceOf(RecordDuplicateError)
  })

  it('updates a stored record and refuses to update a missing one', async () => {
    const stored = record('a', { colour: 'red' })
    await storage.save(context, stored)

    stored.content = { id: 'a', changed: true }
    stored.setTags({ colour: 'blue' })
    await storage.update(context, stored)

    const loaded = await storage.getById(context, GenericRecord, 'a')
    expect(loaded.content).toEqual({ id: 'a', changed: true })
    expect(await storage.findByQuery(context, GenericRecord, { colour: 'red' })).toEqual([])
    await expect(storage.update(context, record('missing'))).rejects.toBeInstanceOf(RecordNotFoundError)
  })

  it('deletes by record and by id, and reports a missing record', async () => {
    const first = record('a')
    await storage.save(context, first)
    await storage.save(context, record('b'))

    await storage.delete(context, first)
    await storage.deleteById(context, GenericRecord, 'b')

    expect(await storage.getAll(context, GenericRecord)).toEqual([])
    await expect(storage.delete(context, first)).rejects.toBeInstanceOf(RecordNotFoundError)
    await expect(storage.deleteById(context, GenericRecord, 'b')).rejects.toBeInstanceOf(RecordNotFoundError)
    await expect(storage.getById(context, GenericRecord, 'b')).rejects.toBeInstanceOf(RecordNotFoundError)
  })

  describe('queries', () => {
    const ids = async (
      query: Parameters<typeof storage.findByQuery>[2],
      options?: { limit?: number; offset?: number },
    ) => (await storage.findByQuery(context, GenericRecord, query, options)).map((found) => found.id).sort()

    beforeEach(async () => {
      await storage.save(context, record('red-small', { colour: 'red', size: 'small', flags: ['a', 'b'] }))
      await storage.save(context, record('red-large', { colour: 'red', size: 'large', flags: ['b'] }))
      await storage.save(context, record('blue-small', { colour: 'blue', size: 'small', done: true }))
    })

    it('matches tags by equality, including booleans', async () => {
      expect(await ids({ colour: 'red' })).toEqual(['red-large', 'red-small'])
      expect(await ids({ colour: 'red', size: 'small' })).toEqual(['red-small'])
      expect(await ids({ done: true })).toEqual(['blue-small'])
      expect(await ids({})).toEqual(['blue-small', 'red-large', 'red-small'])
    })

    it('matches an array tag that contains every queried value', async () => {
      expect(await ids({ flags: ['b'] })).toEqual(['red-large', 'red-small'])
      expect(await ids({ flags: ['a', 'b'] })).toEqual(['red-small'])
      expect(await ids({ flags: ['c'] })).toEqual([])
    })

    it('combines conditions with $and, $or and $not', async () => {
      expect(await ids({ $and: [{ colour: 'red' }, { size: 'large' }] })).toEqual(['red-large'])
      expect(await ids({ $or: [{ colour: 'blue' }, { size: 'large' }] })).toEqual(['blue-small', 'red-large'])
      expect(await ids({ $not: { colour: 'red' } })).toEqual(['blue-small'])
      expect(await ids({ size: 'small', $not: { flags: ['a'] } })).toEqual(['blue-small'])
    })

    it('matches every record with an empty $and or $or, as Askar did', async () => {
      expect(await ids({ $or: [] })).toEqual(['blue-small', 'red-large', 'red-small'])
      expect(await ids({ $and: [] })).toEqual(['blue-small', 'red-large', 'red-small'])
    })

    it('pages results with limit and offset', async () => {
      expect(await storage.findByQuery(context, GenericRecord, {}, { limit: 2 })).toHaveLength(2)
      expect(await storage.findByQuery(context, GenericRecord, {}, { offset: 2 })).toHaveLength(1)
      expect(await storage.findByQuery(context, GenericRecord, {}, { limit: 5, offset: 3 })).toEqual([])
    })
  })

  it('persists records across a reopened file, and keeps them apart from another file', async () => {
    await storage.save(context, record('a'))
    database.close()

    const reopened = new SqliteStorageService<GenericRecord>(new WalletDatabase(join(dir, 'wallet.db')))
    expect((await reopened.getById(context, GenericRecord, 'a')).id).toBe('a')

    const other = new SqliteStorageService<GenericRecord>(new WalletDatabase(join(dir, 'another.db')))
    expect(await other.getAll(context, GenericRecord)).toEqual([])
  })

  it('keeps record types apart under the same id', async () => {
    // Only the class's `type` reaches the storage service.
    const OtherRecord = { type: 'OtherRecord' } as unknown as BaseRecordConstructor<GenericRecord>
    await storage.save(context, record('a', { colour: 'red' }))

    expect(await storage.getAll(context, OtherRecord)).toEqual([])
    await expect(storage.getById(context, OtherRecord, 'a')).rejects.toBeInstanceOf(RecordNotFoundError)
  })
})
