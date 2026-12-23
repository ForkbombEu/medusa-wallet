import { type Agent, Mdoc, MdocRecord, RecordNotFoundError, SdJwtVcRecord } from '@credo-ts/core'
import { CredentialNotFoundError, StrictModeError, UnsupportedCredentialError } from '../errors.js'
import type { ExchangeLog } from '../exchanges/types.js'
import { type StrictMode, strictRefusals } from '../findings.js'
import {
  type IssuerNotification,
  type NotificationContext,
  type NotifyDeleted,
  readNotificationContext,
} from '../issuance/notification.js'
import { keepReport, type ReceiptVerification, toReport } from '../issuance/receipt.js'
import { UNHELD_KEY_ID } from '../keys/holder-keys.js'
import { decodeMdocRecord, decodeSdJwtVcRecord } from './decode.js'
import type { CheckStatus, CheckStatusOptions, CredentialStatus } from './status.js'
import type { Credential } from './types.js'

export interface DeleteOptions {
  /**
   * Also tell the issuer, with `credential_deleted` at its notification endpoint, when the issuance left what that
   * needs. Off by default: OpenID4VCI 1.0 Section 11.1 defines the event for an issuance a user action made
   * unsuccessful, not for deleting a stored credential. It works only while the issuance's access token is valid.
   */
  notifyIssuer?: boolean
}

export interface CredentialRepository {
  list(): Promise<Credential[]>
  get(id: string): Promise<Credential>
  /**
   * Deletes the credential and the log of every issuance that stored it. With `notifyIssuer`, then tells its issuer
   * (`credential_deleted`) when the issuance left a notification to send: the result says how that went. A failed
   * notification does not undo or fail the deletion. Without it, or with nothing to send, the result is undefined.
   */
  delete(id: string, options?: DeleteOptions): Promise<IssuerNotification | undefined>
  /**
   * Deletes every credential and every issuance log, those that stored no credential included. With `notifyIssuer`,
   * then tells each issuer as `delete` does, one credential after the other; without it, the result is empty.
   */
  deleteAll(options?: DeleteOptions): Promise<IssuerNotification[]>
  /**
   * Stores a credential obtained outside an issuance flow, after verifying it as one received would be (signature,
   * `x5c` chain, Disclosures, `exp`/`nbf`, `typ`, `vct`, the mdoc's checks, whether the wallet holds the key it is bound
   * to). It is stored whatever the checks find, `verificationReport` saying what, unless strict mode is on for
   * `issuance`: then an `error` finding refuses it with StrictModeError, and nothing is stored. Its status is not
   * checked (`checkStatus` does), no `vct` type metadata is fetched (a DID issuer is resolved), and nothing is logged.
   */
  import(raw: string): Promise<Credential>
  /**
   * Fetches the credential's Status List Token afresh, verifies it with the key material it carries, and reports the
   * status at the credential's index and who signed the list; logged as a `status` exchange. Reports only: the
   * credential stays stored whatever its status. A status that cannot be established is reported too
   * (`established: false`, with the reason and every finding); only strict mode for `status` fails the check, with
   * StrictModeError. With `aggregation`, also fetches the Status List Aggregation the token or the issuer metadata
   * advertises.
   */
  checkStatus(id: string, options?: CheckStatusOptions): Promise<CredentialStatus>
}

/** Without `notifyDeleted`, deleting tells no issuer. */
export function createCredentialRepository(
  agent: Agent,
  exchanges: ExchangeLog,
  {
    notifyDeleted,
    checkStatus,
    receipt,
    strict,
  }: { notifyDeleted?: NotifyDeleted; checkStatus: CheckStatus; receipt: ReceiptVerification; strict: StrictMode },
): CredentialRepository {
  /** Verifies `record` and keeps the report with it; refuses it, before anything is stored, as strict mode says. */
  async function verified<T extends SdJwtVcRecord | MdocRecord>(record: T): Promise<T> {
    const report = toReport('import', await receipt.verifyImported(record))
    const refused = strictRefusals(strict, report.findings)
    if (refused.length > 0) throw new StrictModeError(refused)
    keepReport(record, report)
    return record
  }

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

    async delete(id, { notifyIssuer = false } = {}) {
      const record = await findRecord(id)
      // Read before the record goes: the issuance log that also holds it is deleted below.
      const context = notifyIssuer ? readNotificationContext(record) : undefined
      if (record instanceof SdJwtVcRecord) await agent.sdJwtVc.deleteById(id)
      else await agent.mdoc.deleteById(id)
      for (const exchange of await exchanges.list({ kind: 'issuance' })) {
        if (exchange.credentialIds.includes(id)) await exchanges.delete(exchange.id)
      }
      return context && notifyDeleted ? notifyDeleted(id, context) : undefined
    },

    async deleteAll({ notifyIssuer = false } = {}) {
      const pending: Array<[string, NotificationContext]> = []
      if (notifyIssuer) {
        for (const record of [...(await agent.sdJwtVc.getAll()), ...(await agent.mdoc.getAll())]) {
          const context = readNotificationContext(record)
          if (context) pending.push([record.id, context])
        }
      }
      for (const record of await agent.sdJwtVc.getAll()) await agent.sdJwtVc.deleteById(record.id)
      for (const record of await agent.mdoc.getAll()) await agent.mdoc.deleteById(record.id)
      await exchanges.deleteAll({ kind: 'issuance' })
      const notifications: IssuerNotification[] = []
      if (notifyDeleted) for (const [id, context] of pending) notifications.push(await notifyDeleted(id, context))
      return notifications
    },

    async checkStatus(id, options) {
      return checkStatus(await findRecord(id), options)
    },

    async import(raw) {
      const input = raw.trim()
      // A compact SD-JWT always contains the `~` disclosure separator; base64url IssuerSigned never does.
      if (input.includes('~')) {
        let record: SdJwtVcRecord
        try {
          const sdJwtVc = agent.sdJwtVc.fromCompact(input)
          // Credo stores no credential bound to a JWK without a key id: `verified` replaces it with the wallet's own.
          if (sdJwtVc.holder?.method === 'jwk') sdJwtVc.kmsKeyId = UNHELD_KEY_ID
          record = SdJwtVcRecord.fromSdJwtVc(sdJwtVc)
        } catch (cause) {
          const error = new UnsupportedCredentialError('Input looks like an SD-JWT but could not be parsed', { cause })
          error.findings = await receipt.undecodable(input, cause)
          throw error
        }
        return decodeSdJwtVcRecord(await agent.sdJwtVc.store({ record: await verified(record) }))
      }
      let record: MdocRecord
      try {
        const mdoc = Mdoc.fromBase64Url(input)
        mdoc.deviceKeyId = UNHELD_KEY_ID
        record = MdocRecord.fromMdoc(mdoc)
      } catch (cause) {
        throw new UnsupportedCredentialError('Input is neither a compact SD-JWT VC nor a base64url mdoc', { cause })
      }
      return decodeMdocRecord(await agent.mdoc.store({ record: await verified(record) }))
    },
  }
}
