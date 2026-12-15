import {
  type AgentContext,
  type BaseRecord,
  type BaseRecordAny,
  type BaseRecordConstructor,
  InjectionSymbols,
  JsonTransformer,
  type Module,
  type Query,
  type QueryOptions,
  RecordDuplicateError,
  RecordNotFoundError,
  type StorageService,
  StorageUpdateService,
  type TagValue,
} from '@credo-ts/core'
import type { WalletDatabase } from './database.js'

// A row of the records table: the record as Credo serialises it, plus its tags for queries, both JSON.
interface StoredRecord {
  value: string
  tags: string
}

// Credo queries are tag equality; an array-valued tag matches when it contains every queried value. Ported from the
// browser platform's IndexedDB storage (packages/browser/src/storage.ts), with one difference kept from Askar, which
// stored Node.js wallets before: an empty `$or` matches every record. Credo's DCQL service sends `{ $or: [] }` for the
// formats a query does not ask for, and medusa logs why each of those credentials is not a candidate.
export function matches(tags: Record<string, TagValue>, query: Query<BaseRecord>): boolean {
  const { $and, $or, $not, ...simple } = query as Record<string, unknown> & {
    $and?: Query<BaseRecord>[]
    $or?: Query<BaseRecord>[]
    $not?: Query<BaseRecord>
  }
  if ($and && !$and.every((inner) => matches(tags, inner))) return false
  if ($or && $or.length > 0 && !$or.some((inner) => matches(tags, inner))) return false
  if ($not && matches(tags, $not)) return false
  return Object.entries(simple).every(([name, wanted]) => {
    const actual = tags[name]
    if (Array.isArray(wanted)) return Array.isArray(actual) && wanted.every((value) => actual.includes(value))
    return actual === wanted
  })
}

/** Credo's StorageService over the wallet's SQLite file. Records are stored in clear. */
export class SqliteStorageService<T extends BaseRecordAny> implements StorageService<T> {
  readonly supportsCursorPagination = false

  constructor(private readonly database: WalletDatabase) {}

  async save(_agentContext: AgentContext, record: T): Promise<void> {
    if (this.exists(record.type, record.id)) {
      throw new RecordDuplicateError(`Record with id ${record.id} already exists`, { recordType: record.type })
    }
    const { value, tags } = serialize(record)
    this.database
      .open()
      .prepare('INSERT INTO records (type, id, value, tags) VALUES (?, ?, ?, ?)')
      .run(record.type, record.id, value, tags)
  }

  async update(_agentContext: AgentContext, record: T): Promise<void> {
    if (!this.exists(record.type, record.id)) throw notFound(record.type, record.id)
    const { value, tags } = serialize(record)
    this.database
      .open()
      .prepare('UPDATE records SET value = ?, tags = ? WHERE type = ? AND id = ?')
      .run(value, tags, record.type, record.id)
  }

  async delete(_agentContext: AgentContext, record: T): Promise<void> {
    this.remove(record.type, record.id)
  }

  async deleteById(_agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, id: string): Promise<void> {
    this.remove(recordClass.type, id)
  }

  async getById(_agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, id: string): Promise<T> {
    const stored = this.database
      .open()
      .prepare('SELECT value, tags FROM records WHERE type = ? AND id = ?')
      .get(recordClass.type, id) as StoredRecord | undefined
    if (!stored) throw notFound(recordClass.type, id)
    return JsonTransformer.deserialize(stored.value, recordClass)
  }

  async getAll(_agentContext: AgentContext, recordClass: BaseRecordConstructor<T>): Promise<T[]> {
    return this.ofType(recordClass.type).map((stored) => JsonTransformer.deserialize(stored.value, recordClass))
  }

  async findByQuery(
    _agentContext: AgentContext,
    recordClass: BaseRecordConstructor<T>,
    query: Query<T>,
    { limit, offset = 0 }: QueryOptions = {},
  ): Promise<T[]> {
    const found = this.ofType(recordClass.type).filter((stored) => matches(JSON.parse(stored.tags), query))
    return found
      .slice(offset, limit === undefined ? undefined : offset + limit)
      .map((stored) => JsonTransformer.deserialize(stored.value, recordClass))
  }

  private ofType(type: string): StoredRecord[] {
    return this.database
      .open()
      .prepare('SELECT value, tags FROM records WHERE type = ? ORDER BY rowid')
      .all(type) as unknown as StoredRecord[]
  }

  private exists(type: string, id: string): boolean {
    return this.database.open().prepare('SELECT 1 FROM records WHERE type = ? AND id = ?').get(type, id) !== undefined
  }

  private remove(type: string, id: string): void {
    const { changes } = this.database.open().prepare('DELETE FROM records WHERE type = ? AND id = ?').run(type, id)
    if (Number(changes) === 0) throw notFound(type, id)
  }
}

function serialize(record: BaseRecordAny): StoredRecord {
  record.updatedAt = new Date()
  return { value: JsonTransformer.serialize(record), tags: JSON.stringify(record.getTags()) }
}

function notFound(type: string, id: string): RecordNotFoundError {
  return new RecordNotFoundError(`Record with id ${id} not found`, { recordType: type })
}

/**
 * Registers the SQLite StorageService, as Credo's Askar module does for Askar. A store with no storage version record
 * is new, so it is stamped as current: Credo would otherwise treat it as a pre-0.2 wallet and refuse to start without
 * an update run.
 */
export class SqliteStorageModule implements Module {
  constructor(private readonly database: WalletDatabase) {}

  register(dependencyManager: Parameters<Module['register']>[0]): void {
    dependencyManager.registerInstance(InjectionSymbols.StorageService, new SqliteStorageService(this.database))
  }

  async initialize(agentContext: AgentContext): Promise<void> {
    const updates = agentContext.dependencyManager.resolve(StorageUpdateService)
    if (!(await updates.hasStorageVersionRecord(agentContext))) {
      await updates.setCurrentStorageVersion(agentContext, StorageUpdateService.frameworkStorageVersion)
    }
  }

  async shutdown(): Promise<void> {
    this.database.close()
  }
}
