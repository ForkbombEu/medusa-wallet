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
import { BY_TYPE, committed, RECORDS, request, type WalletDatabase } from './database.js'

// What an object-store entry holds: the record as Credo serialises it, plus its tags for queries.
interface StoredRecord {
  type: string
  id: string
  json: string
  tags: Record<string, TagValue>
}

// Credo queries are tag equality; an array-valued tag matches when it contains every queried value. An empty `$or`
// matches every record, as in Askar and the Node.js platform's storage (packages/node/src/storage.ts): Credo's DCQL
// service sends `{ $or: [] }` for the formats a query does not ask for, and medusa logs why each of those credentials is
// not a candidate.
function matches(tags: Record<string, TagValue>, query: Query<BaseRecord>): boolean {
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

/** Credo's StorageService over IndexedDB. Records are stored in clear. */
export class IndexedDbStorageService<T extends BaseRecordAny> implements StorageService<T> {
  readonly supportsCursorPagination = false

  constructor(private readonly database: WalletDatabase) {}

  async save(_agentContext: AgentContext, record: T): Promise<void> {
    const transaction = (await this.database.open()).transaction(RECORDS, 'readwrite')
    const store = transaction.objectStore(RECORDS)
    if (await request(store.getKey([record.type, record.id]))) {
      throw new RecordDuplicateError(`Record with id ${record.id} already exists`, { recordType: record.type })
    }
    store.put(serialize(record))
    await committed(transaction)
  }

  async update(_agentContext: AgentContext, record: T): Promise<void> {
    const transaction = (await this.database.open()).transaction(RECORDS, 'readwrite')
    const store = transaction.objectStore(RECORDS)
    if (!(await request(store.getKey([record.type, record.id])))) throw notFound(record.type, record.id)
    store.put(serialize(record))
    await committed(transaction)
  }

  delete(_agentContext: AgentContext, record: T): Promise<void> {
    return this.remove(record.type, record.id)
  }

  deleteById(_agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, id: string): Promise<void> {
    return this.remove(recordClass.type, id)
  }

  async getById(_agentContext: AgentContext, recordClass: BaseRecordConstructor<T>, id: string): Promise<T> {
    const store = (await this.database.open()).transaction(RECORDS, 'readonly').objectStore(RECORDS)
    const stored = (await request(store.get([recordClass.type, id]))) as StoredRecord | undefined
    if (!stored) throw notFound(recordClass.type, id)
    return JsonTransformer.deserialize(stored.json, recordClass)
  }

  async getAll(_agentContext: AgentContext, recordClass: BaseRecordConstructor<T>): Promise<T[]> {
    return (await this.ofType(recordClass.type)).map((stored) => JsonTransformer.deserialize(stored.json, recordClass))
  }

  async findByQuery(
    _agentContext: AgentContext,
    recordClass: BaseRecordConstructor<T>,
    query: Query<T>,
    { limit, offset = 0 }: QueryOptions = {},
  ): Promise<T[]> {
    const found = (await this.ofType(recordClass.type)).filter((stored) => matches(stored.tags, query))
    return found
      .slice(offset, limit === undefined ? undefined : offset + limit)
      .map((stored) => JsonTransformer.deserialize(stored.json, recordClass))
  }

  private async ofType(type: string): Promise<StoredRecord[]> {
    const store = (await this.database.open()).transaction(RECORDS, 'readonly').objectStore(RECORDS)
    return request(store.index(BY_TYPE).getAll(type))
  }

  private async remove(type: string, id: string): Promise<void> {
    const transaction = (await this.database.open()).transaction(RECORDS, 'readwrite')
    const store = transaction.objectStore(RECORDS)
    if (!(await request(store.getKey([type, id])))) throw notFound(type, id)
    store.delete([type, id])
    await committed(transaction)
  }
}

function serialize(record: BaseRecordAny): StoredRecord {
  record.updatedAt = new Date()
  return { type: record.type, id: record.id, json: JsonTransformer.serialize(record), tags: record.getTags() }
}

function notFound(type: string, id: string): RecordNotFoundError {
  return new RecordNotFoundError(`Record with id ${id} not found`, { recordType: type })
}

/**
 * Registers the IndexedDB StorageService, as Credo's Askar module does for Askar. A store with no
 * storage version record is new, so it is stamped as current: Credo would otherwise treat it as a
 * pre-0.2 wallet and refuse to start without an update run.
 */
export class IndexedDbStorageModule implements Module {
  constructor(private readonly database: WalletDatabase) {}

  register(dependencyManager: Parameters<Module['register']>[0]): void {
    dependencyManager.registerInstance(InjectionSymbols.StorageService, new IndexedDbStorageService(this.database))
  }

  async initialize(agentContext: AgentContext): Promise<void> {
    const updates = agentContext.dependencyManager.resolve(StorageUpdateService)
    if (!(await updates.hasStorageVersionRecord(agentContext))) {
      await updates.setCurrentStorageVersion(agentContext, StorageUpdateService.frameworkStorageVersion)
    }
  }

  async shutdown(): Promise<void> {
    await this.database.close()
  }
}
