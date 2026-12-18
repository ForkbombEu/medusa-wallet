import { readFile } from 'node:fs/promises'
import type {
  Credential,
  CredentialStatus,
  ExchangeLog,
  FindingSeverity,
  IssuerNotification,
} from '@medusa-wallet/core'
import type { Command } from 'commander'
import type { Io } from '../io.js'
import { failureFindings, findingLines, toJson } from '../output.js'
import { UsageError, type WalletFlags, withWallet } from '../wallet.js'

/**
 * A `credential_deleted` notification the issuer did not get never fails the delete: its exchange holds the finding
 * (`issuance.notification_failed`, a warning), printed on stderr from `level` up.
 */
export async function reportUndeleted(
  io: Io,
  log: Pick<ExchangeLog, 'get'>,
  notifications: Array<IssuerNotification | undefined>,
  level: FindingSeverity,
): Promise<void> {
  for (const notification of notifications) {
    if (!notification?.error) continue
    const exchange = await log.get(notification.exchangeId).catch(() => undefined)
    io.stderr(findingLines(exchange?.findings ?? [], level))
  }
}

/**
 * What a check found: for a status it could not establish, a `status: not established:` line with the reason, whatever
 * the level; then the findings from `level` up: a status that is not VALID (`status.not_valid`, an error), each rule
 * the list breaks, why no status was established, an unlinked signer (info), an aggregation not advertised (info) or
 * not fetched (warning). None fails the check without strict mode; with it, core fails it instead.
 */
export function reportStatus(io: Io, checked: CredentialStatus, level: FindingSeverity): void {
  if (!checked.established) {
    const { code, message } = checked.reason
    io.stderr(`status: not established: ${message} [${code}] (exchanges show ${checked.exchangeId})\n`)
  }
  io.stderr(findingLines(checked.findings, level))
}

/**
 * `verification`: `verified`, `failed` (it did not verify on receipt or import, or is bound to a key the wallet does
 * not hold), or `unchecked` (stored before medusa recorded verification).
 */
const summary = ({ id, format, type, issuer, storedAt, expiresAt, verification }: Credential) => ({
  id,
  format,
  type,
  issuer,
  storedAt,
  expiresAt,
  verification,
})

/** The issuance exchanges that stored the credential, newest first: `exchanges show <id>` prints each one. */
export async function exchangeIdsOf(log: Pick<ExchangeLog, 'list'>, credentialId: string): Promise<string[]> {
  const exchanges = await log.list({ kind: 'issuance' })
  return exchanges.filter((exchange) => exchange.credentialIds.includes(credentialId)).map((exchange) => exchange.id)
}

export function registerCredentials(program: Command, io: Io): void {
  const credentials = program.command('credentials').description('inspect and manage stored credentials')
  const flags = () => program.opts<WalletFlags>()

  credentials
    .command('list')
    .description('list stored credentials')
    .action(async () => {
      const all = await withWallet(io, flags(), (wallet) => wallet.credentials.list())
      io.stdout(toJson(all.map(summary)))
    })

  credentials
    .command('show')
    .description('show a credential with its decoded claims and the ids of the exchanges that stored it')
    .argument('<id>', 'credential id')
    .option('--raw', 'print only the credential as issued')
    .action(async (id: string, options: { raw?: boolean }) => {
      const output = await withWallet(io, flags(), async (wallet) => {
        const credential = await wallet.credentials.get(id)
        if (options.raw) return `${credential.raw}\n`
        return toJson({ ...credential, exchangeIds: await exchangeIdsOf(wallet.exchanges, id) })
      })
      io.stdout(output)
    })

  credentials
    .command('status')
    .description("fetch the credential's Token Status List afresh and report its status and who signed the list")
    .argument('<id>', 'credential id')
    .option('--aggregation', "also fetch the issuer's Status List Aggregation and list its Status List URIs")
    .action(async (id: string, options: { aggregation?: boolean }) => {
      const aggregation = Boolean(options.aggregation)
      const checked = await withWallet(io, flags(), async (wallet, { level }) => {
        const result = await wallet.credentials.checkStatus(id, { aggregation })
        reportStatus(io, result, level)
        return result
      })
      io.stdout(toJson(checked))
    })

  credentials
    .command('import')
    .description('verify a compact SD-JWT VC or base64url mdoc as on receipt, and store it whatever that finds')
    .argument('[file]', 'file to read; stdin when omitted or "-"')
    .action(async (file?: string) => {
      const raw = !file || file === '-' ? await io.readStdin() : await readFile(file, 'utf8')
      const credential = await withWallet(io, flags(), async (wallet, { level }) => {
        try {
          const imported = await wallet.credentials.import(raw)
          io.stderr(findingLines(imported.verificationReport?.findings ?? [], level))
          return imported
        } catch (error) {
          io.stderr(failureFindings(error, level))
          throw error
        }
      })
      io.stdout(toJson(summary(credential)))
    })

  credentials
    .command('delete')
    .description('delete a credential with the logs of the issuances that stored it, or everything with --all')
    .argument('[id]', 'credential id')
    .option('--all', 'delete every credential and every issuance log')
    .option(
      '--notify-issuer',
      'also tell the issuer (credential_deleted), while the access token of the issuance is valid',
    )
    .action(async (id: string | undefined, options: { all?: boolean; notifyIssuer?: boolean }) => {
      if (Boolean(options.all) === (id !== undefined))
        throw new UsageError('credentials delete: give a credential id or --all')
      const notifyIssuer = { notifyIssuer: Boolean(options.notifyIssuer) }
      const deleted = await withWallet(io, flags(), async (wallet, { level }) => {
        if (id !== undefined) {
          await reportUndeleted(io, wallet.exchanges, [await wallet.credentials.delete(id, notifyIssuer)], level)
          return id
        }
        const ids = (await wallet.credentials.list()).map((credential) => credential.id)
        await reportUndeleted(io, wallet.exchanges, await wallet.credentials.deleteAll(notifyIssuer), level)
        return ids
      })
      io.stdout(toJson({ deleted }))
    })
}
