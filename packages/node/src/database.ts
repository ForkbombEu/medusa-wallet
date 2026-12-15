import type { DatabaseSync } from 'node:sqlite'

// Tables an Askar SQLite store has and a medusa store never has: how a wallet made before medusa dropped Askar is told apart.
const ASKAR_TABLES = ['items', 'profiles']

/** Thrown when the wallet file is an Askar store, which medusa no longer reads. */
export class AskarStoreError extends Error {
  override name = 'AskarStoreError'

  constructor(path: string) {
    super(
      `${path} is an encrypted Askar wallet, which medusa no longer reads: use a new wallet directory (--wallet-dir or MEDUSA_WALLET_DIR).`,
    )
  }
}

/**
 * Loads `node:sqlite` without the ExperimentalWarning some Node.js versions print when it loads, and only that one:
 * the CLI's stderr is part of its output contract.
 */
function loadSqlite(): typeof import('node:sqlite') {
  const emitWarning = process.emitWarning
  process.emitWarning = function (this: NodeJS.Process, warning: string | Error, ...rest: unknown[]) {
    const type = typeof rest[0] === 'string' ? rest[0] : (rest[0] as { type?: string } | undefined)?.type
    const message = typeof warning === 'string' ? warning : warning.message
    if (type === 'ExperimentalWarning' && message.startsWith('SQLite')) return
    return Reflect.apply(emitWarning, this, [warning, ...rest])
  } as typeof process.emitWarning
  try {
    return process.getBuiltinModule('node:sqlite')
  } finally {
    process.emitWarning = emitWarning
  }
}

/**
 * The SQLite file holding the wallet's records and keys, in clear. It opens on first use, so building a platform
 * touches nothing, and every user of one platform instance shares one connection.
 */
export class WalletDatabase {
  private opened: DatabaseSync | undefined

  constructor(private readonly path: string) {}

  open(): DatabaseSync {
    this.opened ??= this.openNew()
    return this.opened
  }

  close(): void {
    this.opened?.close()
    this.opened = undefined
  }

  private openNew(): DatabaseSync {
    const { DatabaseSync } = loadSqlite()
    const database = new DatabaseSync(this.path)
    try {
      const placeholders = ASKAR_TABLES.map(() => '?').join(', ')
      const askar = database
        .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${placeholders})`)
        .all(...ASKAR_TABLES)
      if (askar.length > 0) throw new AskarStoreError(this.path)
      database.exec(`
        PRAGMA busy_timeout = 5000;
        CREATE TABLE IF NOT EXISTS records (
          type TEXT NOT NULL,
          id TEXT NOT NULL,
          value TEXT NOT NULL,
          tags TEXT NOT NULL,
          PRIMARY KEY (type, id)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS keys (
          id TEXT NOT NULL PRIMARY KEY,
          jwk TEXT NOT NULL
        ) STRICT;
      `)
      return database
    } catch (error) {
      database.close()
      throw error
    }
  }
}
