import { type AgentDependencies, type FileSystem, Kms, type ModulesMap } from '@credo-ts/core'
import { EventEmitter } from 'events'
import { WalletDatabase } from './database.js'
import { proxiedFetch } from './fetch.js'
import { WebCryptoKeyManagementService } from './kms.js'
import { IndexedDbStorageModule } from './storage.js'

export interface BrowserPlatformOptions {
  /** IndexedDB database holding records and keys. Defaults to `medusa`. */
  name?: string
  /** CORS proxy URL, e.g. `https://proxy.example/`. Cross-origin http(s) requests are sent through it; unset means direct. */
  proxyUrl?: string
  /** IndexedDB implementation, for runtimes without a global one (tests). Defaults to `globalThis.indexedDB`. */
  indexedDB?: IDBFactory
}

// Credo asks for a file system, but the wallet reads and writes none in a browser.
class UnavailableFileSystem implements FileSystem {
  readonly dataPath = '/'
  readonly cachePath = '/cache'
  readonly tempPath = '/tmp'

  exists(): Promise<boolean> {
    return Promise.resolve(false)
  }
  createDirectory(): never {
    return unavailable()
  }
  copyFile(): never {
    return unavailable()
  }
  write(): never {
    return unavailable()
  }
  read(): never {
    return unavailable()
  }
  delete(): never {
    return unavailable()
  }
  downloadToFile(): never {
    return unavailable()
  }
}

function unavailable(): never {
  throw new Error('The file system is not available in a browser: the wallet keeps its data in IndexedDB.')
}

/**
 * The wallet platform for browsers: records in IndexedDB (in clear) and P-256 keys in WebCrypto,
 * non-extractable. Pass it to `openWallet` from `@medusa-wallet/core`, which defines the shape it must match.
 */
export function browserPlatform({
  name = 'medusa',
  proxyUrl,
  indexedDB = globalThis.indexedDB,
}: BrowserPlatformOptions = {}) {
  const dependencies: AgentDependencies = {
    FileSystem: UnavailableFileSystem,
    fetch: proxiedFetch(proxyUrl),
    EventEmitterClass: EventEmitter,
    WebSocketClass: globalThis.WebSocket as unknown as AgentDependencies['WebSocketClass'],
  }
  return {
    dependencies,
    // The browser sets User-Agent, Accept-Language, client hints and Origin itself; medusa reports it.
    userAgent: 'runtime' as const,
    modules: (): ModulesMap => {
      const database = new WalletDatabase(indexedDB, name)
      return {
        storage: new IndexedDbStorageModule(database),
        kms: new Kms.KeyManagementModule({ backends: [new WebCryptoKeyManagementService(database)] }),
      }
    },
  }
}
