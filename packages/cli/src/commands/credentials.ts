import { readFile } from 'node:fs/promises'
import type { Credential, CredentialStatus, ExchangeLog, IssuerNotification } from '@medusa-wallet/core'
import type { Command } from 'commander'
import type { Io } from '../io.js'
import { toJson, unnotified } from '../output.js'
import { UsageError, type WalletFlags, withWallet } from '../wallet.js'

/** A `credential_deleted` notification the issuer did not get never fails the delete: it is a warning on stderr. */
export function warnUndeleted(io: Io, notifications: Array<IssuerNotification | undefined>): void {
  for (const notification of notifications) {
    if (notification?.error) io.stderr(unnotified(notification.error.message, notification.exchangeId))
  }
}

/** The signer of a status list that is not the credential's own key is a warning, never a failure. */
export function warnUnlinkedSigner(io: Io, checked: CredentialStatus): void {
  if (checked.signerLinkedToIssuer) return
  const { signer } = checked
  io.stderr(
    `warning: the status list is not signed by the credential's issuer key: ${signer.subject ?? signer.thumbprint}\n`,
  )
}

/**
 * With `--aggregation`: the Status List Aggregation missing, or not fetched, is a warning; the status stands. Its
 * request and answer are in the check's exchange.
 */
export function warnAggregation(io: Io, checked: CredentialStatus): void {
  const { aggregation } = checked
  if (!aggregation) {
    io.stderr(
      'warning: no status list aggregation is advertised (no aggregation_uri in the status list, no status_list_aggregation_endpoint in the issuer metadata)\n',
    )
  } else if (aggregation.error) {
    io.stderr(
      `warning: the status list aggregation could not be fetched: ${aggregation.error.message} (exchanges show ${checked.exchangeId})\n`,
    )
  }
}

/**
 * Without status enforced, a status that is not VALID, and what is wrong with a list the status could still be read
 * from, are reported and warned about, never a failure: the credential stays in the wallet. With it, core fails the
 * check instead, and only SHOULD-level warnings get here.
 */
export function warnNotValid(io: Io, checked: CredentialStatus): void {
  if (checked.status !== 'VALID') {
    io.stderr(
      `warning: the credential's status is ${checked.status} (0x${checked.value.toString(16).padStart(2, '0')})\n`,
    )
  }
  for (const finding of checked.findings) {
    if (finding.severity !== 'info' && finding.code !== 'status.not_valid') io.stderr(`warning: ${finding.message}\n`)
  }
}

const summary = ({ id, format, type, issuer, storedAt, expiresAt }: Credential) => ({
  id,
  format,
  type,
  issuer,
  storedAt,
  expiresAt,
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
      const checked = await withWallet(io, flags(), (wallet) => wallet.credentials.checkStatus(id, { aggregation }))
      warnNotValid(io, checked)
      warnUnlinkedSigner(io, checked)
      if (aggregation) warnAggregation(io, checked)
      io.stdout(toJson(checked))
    })

  credentials
    .command('import')
    .description('store a compact SD-JWT VC or base64url mdoc WITHOUT verifying it')
    .argument('[file]', 'file to read; stdin when omitted or "-"')
    .action(async (file?: string) => {
      const raw = !file || file === '-' ? await io.readStdin() : await readFile(file, 'utf8')
      const credential = await withWallet(io, flags(), (wallet) => wallet.credentials.import(raw))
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
      const deleted = await withWallet(io, flags(), async (wallet) => {
        if (id !== undefined) {
          warnUndeleted(io, [await wallet.credentials.delete(id, notifyIssuer)])
          return id
        }
        const ids = (await wallet.credentials.list()).map((credential) => credential.id)
        warnUndeleted(io, await wallet.credentials.deleteAll(notifyIssuer))
        return ids
      })
      io.stdout(toJson({ deleted }))
    })
}
