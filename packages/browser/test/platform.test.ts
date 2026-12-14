import { EventEmitter } from 'node:events'
import { Agent, type AgentContext, GenericRecord, InjectionSymbols, Kms } from '@credo-ts/core'
import { IDBFactory } from 'fake-indexeddb'
import { describe, expect, it } from 'vitest'
import { browserPlatform } from '../src/index.js'

describe('browser platform', () => {
  it('builds the runtime dependencies Credo needs', () => {
    const { dependencies } = browserPlatform({ indexedDB: new IDBFactory() })

    expect(dependencies.EventEmitterClass).toBe(EventEmitter)
    expect(dependencies.fetch).toBeTypeOf('function')
    expect(dependencies).toHaveProperty('WebSocketClass')
  })

  it('leaves the User-Agent of what the wallet sends to the browser', () => {
    expect(browserPlatform({ indexedDB: new IDBFactory() }).userAgent).toBe('runtime')
  })

  it('gives a file system that exists nowhere and refuses to read or write', async () => {
    const files = new (browserPlatform({ indexedDB: new IDBFactory() }).dependencies.FileSystem)()

    expect([files.dataPath, files.cachePath, files.tempPath]).toEqual(['/', '/cache', '/tmp'])
    expect(await files.exists('/anything')).toBe(false)
    expect(() => files.read('/x')).toThrow(/not available in a browser/)
    expect(() => files.write('/x', 'y')).toThrow(/not available/)
    expect(() => files.createDirectory('/x')).toThrow(/not available/)
    expect(() => files.copyFile('/x', '/y')).toThrow(/not available/)
    expect(() => files.delete('/x')).toThrow(/not available/)
    expect(() => files.downloadToFile('https://x', '/y')).toThrow(/not available/)
  })

  it('builds fresh storage and key management modules for each agent', () => {
    const platform = browserPlatform({ indexedDB: new IDBFactory() })

    expect(Object.keys(platform.modules()).sort()).toEqual(['kms', 'storage'])
    expect(platform.modules().storage).not.toBe(platform.modules().storage)
    expect(platform.modules().kms).toBeInstanceOf(Kms.KeyManagementModule)
  })

  describe('with a Credo agent', () => {
    const open = (indexedDB: IDBFactory, name?: string) =>
      new Agent({
        config: {},
        dependencies: browserPlatform({ indexedDB }).dependencies,
        modules: browserPlatform({ indexedDB, ...(name && { name }) }).modules(),
      })

    it('initializes on a fresh store without a storage update, and keeps records across reopen', async () => {
      const indexedDB = new IDBFactory()
      const first = open(indexedDB)
      await first.initialize()
      await first.dependencyManager
        .resolve<{ save(c: AgentContext, r: GenericRecord): Promise<void> }>(InjectionSymbols.StorageService)
        .save(first.context, new GenericRecord({ id: 'kept', content: { n: 1 } }))
      await first.shutdown()

      const second = open(indexedDB)
      await second.initialize()
      const records = await second.genericRecords.getAll()
      expect(records.map((record) => record.id)).toEqual(['kept'])
      await second.shutdown()
    })

    it('keeps separate stores for separate database names', async () => {
      const indexedDB = new IDBFactory()
      const one = open(indexedDB, 'one')
      await one.initialize()
      await one.genericRecords.save({ id: 'only-in-one', content: {} })
      await one.shutdown()

      const two = open(indexedDB, 'two')
      await two.initialize()
      expect(await two.genericRecords.getAll()).toEqual([])
      await two.shutdown()
    })
  })
})
