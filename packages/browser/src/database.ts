/** Object store holding Credo records, keyed by `[type, id]`. */
export const RECORDS = 'records'
/** Index over the records' `type`, to read one record class without a key range. */
export const BY_TYPE = 'by-type'
/** Object store holding key pairs, keyed by key id. */
export const KEYS = 'keys'

/** Settles with the request's result, or rejects with its error. */
export function request<T>(idbRequest: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    idbRequest.onsuccess = () => resolve(idbRequest.result)
    idbRequest.onerror = () => reject(idbRequest.error)
  })
}

/** Settles when the transaction has committed, or rejects when it aborts. */
export function committed(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve()
    transaction.onerror = () => reject(transaction.error)
    transaction.onabort = () => reject(transaction.error)
  })
}

/**
 * The IndexedDB database holding the wallet's records and keys. It opens on first use, so building a
 * platform touches nothing, and every user of one platform instance shares one connection.
 */
export class WalletDatabase {
  private opened: Promise<IDBDatabase> | undefined

  constructor(
    private readonly factory: IDBFactory,
    private readonly name: string,
  ) {}

  open(): Promise<IDBDatabase> {
    this.opened ??= this.openNew()
    return this.opened
  }

  async close(): Promise<void> {
    const opened = this.opened
    this.opened = undefined
    if (opened) (await opened).close()
  }

  private openNew(): Promise<IDBDatabase> {
    const opening = this.factory.open(this.name, 1)
    opening.onupgradeneeded = () => {
      opening.result.createObjectStore(RECORDS, { keyPath: ['type', 'id'] }).createIndex(BY_TYPE, 'type')
      opening.result.createObjectStore(KEYS, { keyPath: 'keyId' })
    }
    return request(opening)
  }
}
