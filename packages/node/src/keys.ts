import type { AgentContext, Kms } from '@credo-ts/core'
import type { NodeKeyManagementStorage } from '@credo-ts/node'
import type { WalletDatabase } from './database.js'

/**
 * Where Credo's Node.js key management service keeps private keys: the `keys` table of the wallet file, one private
 * JWK per key id, in clear. The wallet has one agent context, so keys are not scoped to one.
 */
export class SqliteKeyStorage implements NodeKeyManagementStorage {
  constructor(private readonly database: WalletDatabase) {}

  get(_agentContext: AgentContext, keyId: string): Kms.KmsJwkPrivate | null {
    const row = this.database.open().prepare('SELECT jwk FROM keys WHERE id = ?').get(keyId) as
      | { jwk: string }
      | undefined
    return row ? (JSON.parse(row.jwk) as Kms.KmsJwkPrivate) : null
  }

  has(_agentContext: AgentContext, keyId: string): boolean {
    return this.database.open().prepare('SELECT 1 FROM keys WHERE id = ?').get(keyId) !== undefined
  }

  set(_agentContext: AgentContext, keyId: string, jwk: Kms.KmsJwkPrivate): void {
    this.database
      .open()
      .prepare('INSERT INTO keys (id, jwk) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET jwk = excluded.jwk')
      .run(keyId, JSON.stringify(jwk))
  }

  delete(_agentContext: AgentContext, keyId: string): boolean {
    return Number(this.database.open().prepare('DELETE FROM keys WHERE id = ?').run(keyId).changes) > 0
  }
}
