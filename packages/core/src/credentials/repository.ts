import { type Agent, Mdoc, MdocRecord, RecordNotFoundError, SdJwtVcRecord } from '@credo-ts/core'
import { CredentialNotFoundError, UnsupportedCredentialError } from '../errors.js'
import type { ExchangeLog } from '../exchanges/types.js'
import {
  type IssuerNotification,
  type NotificationContext,
  type NotifyDeleted,
  readNotificationContext,
} from '../issuance/notification.js'
import { decodeMdocRecord, decodeSdJwtVcRecord } from './decode.js'
import type { Credential } from './types.js'

export interface CredentialRepository {
  list(): Promise<Credential[]>
  get(id: string): Promise<Credential>
  /**
   * Deletes the credential and the log of every issuance that stored it, then tells its issuer
   * (`credential_deleted`) when the issuance left a notification to send: the result says how that went. A failed
   * notification does not undo or fail the deletion.
   */
  delete(id: string): Promise<IssuerNotification | undefined>
  /**
   * Deletes every credential and every issuance log, those that stored no credential included, then tells each
   * issuer as `delete` does, one credential after the other.
   */
  deleteAll(): Promise<IssuerNotification[]>
  /**
   * Stores a credential obtained outside an issuance flow. The signature, issuer
   * trust, validity and status are NOT checked: medusa is a test instrument.
   */
  import(raw: string): Promise<Credential>
}

/** Without `notifyDeleted`, deleting tells no issuer. */
export function createCredentialRepository(
  agent: Agent,
  exchanges: ExchangeLog,
  notifyDeleted?: NotifyDeleted,
): CredentialRepository {
  // Credo keeps each format in its own record type; ids are UUIDs, unique across both.
  async function findRecord(id: string): Promise<SdJwtVcRecord | MdocRecord> {
    for (const lookup of [() => agent.sdJwtVc.getById(id), () => agent.mdoc.getById(id)]) {
      try {
        return await lookup()
      } catch (error) {
        if (!(error instanceof RecordNotFoundError)) throw error
      }
    }
    throw new CredentialNotFoundError(id)
  }

  const decode = (record: SdJwtVcRecord | MdocRecord): Credential =>
    record instanceof SdJwtVcRecord ? decodeSdJwtVcRecord(record) : decodeMdocRecord(record)

  return {
    async list() {
      const records = [...(await agent.sdJwtVc.getAll()), ...(await agent.mdoc.getAll())]
      return records.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime()).map(decode)
    },

    async get(id) {
      return decode(await findRecord(id))
    },

    async delete(id) {
      const record = await findRecord(id)
      // Read before the record goes: the issuance log that also holds it is deleted below.
      const context = readNotificationContext(record)
      if (record instanceof SdJwtVcRecord) await agent.sdJwtVc.deleteById(id)
      else await agent.mdoc.deleteById(id)
      for (const exchange of await exchanges.list({ kind: 'issuance' })) {
        if (exchange.credentialIds.includes(id)) await exchanges.delete(exchange.id)
      }
      return context && notifyDeleted ? notifyDeleted(id, context) : undefined
    },

    async deleteAll() {
      const pending: Array<[string, NotificationContext]> = []
      for (const record of [...(await agent.sdJwtVc.getAll()), ...(await agent.mdoc.getAll())]) {
        const context = readNotificationContext(record)
        if (context) pending.push([record.id, context])
      }
      for (const record of await agent.sdJwtVc.getAll()) await agent.sdJwtVc.deleteById(record.id)
      for (const record of await agent.mdoc.getAll()) await agent.mdoc.deleteById(record.id)
      await exchanges.deleteAll({ kind: 'issuance' })
      const notifications: IssuerNotification[] = []
      if (notifyDeleted) for (const [id, context] of pending) notifications.push(await notifyDeleted(id, context))
      return notifications
    },

    async import(raw) {
      const input = raw.trim()
      // A compact SD-JWT always contains the `~` disclosure separator; base64url IssuerSigned never does.
      if (input.includes('~')) {
        let record: SdJwtVcRecord
        try {
          record = SdJwtVcRecord.fromSdJwtVc(agent.sdJwtVc.fromCompact(input))
        } catch (cause) {
          throw new UnsupportedCredentialError('Input looks like an SD-JWT but could not be parsed', { cause })
        }
        return decodeSdJwtVcRecord(await agent.sdJwtVc.store({ record }))
      }
      let record: MdocRecord
      try {
        record = MdocRecord.fromMdoc(Mdoc.fromBase64Url(input))
      } catch (cause) {
        throw new UnsupportedCredentialError('Input is neither a compact SD-JWT VC nor a base64url mdoc', { cause })
      }
      return decodeMdocRecord(await agent.mdoc.store({ record }))
    },
  }
}
