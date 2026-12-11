import { type Exchange, type ExchangeKind, MedusaError, type Wallet } from '@medusa-wallet/core'
import { type Command, Option } from 'commander'
import type { Io } from '../io.js'
import { toJson } from '../output.js'
import { UsageError, type WalletFlags, withWallet } from '../wallet.js'

// core's exchange log answers undefined for an unknown id; the CLI reports it like an unknown credential.
export class ExchangeNotFoundError extends MedusaError {
  override name = 'ExchangeNotFoundError'

  constructor(readonly exchangeId: string) {
    super(`No exchange with id ${exchangeId}`)
  }
}

const KINDS: ExchangeKind[] = ['issuance', 'notification', 'status', 'verification']

// The list leaves the messages and the decoded verification out: they hold every header, body, token and
// presentation, so `show` prints them one exchange at a time.
export const summary = ({ steps, error, verification: _verification, ...exchange }: Exchange) => ({
  ...exchange,
  ...(error && { error: { name: error.name, message: error.message, ...(error.code && { code: error.code }) } }),
  messages: steps.reduce((count, step) => count + step.messages.length, 0),
})

async function find(wallet: Wallet, id: string): Promise<Exchange> {
  const exchange = await wallet.exchanges.get(id)
  if (!exchange) throw new ExchangeNotFoundError(id)
  return exchange
}

export function registerExchanges(program: Command, io: Io): void {
  const exchanges = program
    .command('exchanges')
    .description('read the log of what the wallet sent to issuers and what they answered, failed flows included')
  const flags = () => program.opts<WalletFlags>()

  exchanges
    .command('list')
    .description('list the exchanges, newest first, without their messages')
    .addOption(new Option('--kind <kind>', 'only exchanges of this kind').choices(KINDS))
    .action(async (options: { kind?: ExchangeKind }) => {
      const all = await withWallet(io, flags(), (wallet) => wallet.exchanges.list(options))
      io.stdout(toJson(all.map(summary)))
    })

  exchanges
    .command('show')
    .description('show an exchange with every request and answer, in steps, tokens and credentials in clear')
    .argument('<id>', 'exchange id')
    .action(async (id: string) => {
      io.stdout(toJson(await withWallet(io, flags(), (wallet) => find(wallet, id))))
    })

  exchanges
    .command('delete')
    .description('delete an exchange, or every exchange with --all; credentials stay in the wallet')
    .argument('[id]', 'exchange id')
    .option('--all', 'delete every exchange')
    .action(async (id: string | undefined, options: { all?: boolean }) => {
      if (Boolean(options.all) === (id !== undefined))
        throw new UsageError('exchanges delete: give an exchange id or --all')
      const deleted = await withWallet(io, flags(), async (wallet) => {
        if (id !== undefined) {
          await find(wallet, id)
          await wallet.exchanges.delete(id)
          return id
        }
        const ids = (await wallet.exchanges.list()).map((exchange) => exchange.id)
        await wallet.exchanges.deleteAll()
        return ids
      })
      io.stdout(toJson({ deleted }))
    })
}
