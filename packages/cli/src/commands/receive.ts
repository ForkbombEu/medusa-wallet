import {
  type AuthorizationOptions,
  type Credential,
  DEFAULT_CLIENT_ID,
  DEFAULT_REDIRECT_URI,
  type Exchange,
  type FindingSeverity,
  isRedirectToWallet,
  PROOF_TYPES,
  type ProofType,
  type ResolvedOffer,
  type Wallet,
} from '@medusa-wallet/core'
import { type Command, Option } from 'commander'
import type { Io } from '../io.js'
import { failureFindings, findingLines, toJson, trustNote } from '../output.js'
import {
  deletePendingAuthorization,
  loadPendingAuthorization,
  savePendingAuthorization,
} from '../pending-authorization.js'
import { UsageError, type WalletFlags, walletDir, withWallet } from '../wallet.js'

export interface ReceiveFlags {
  txCode?: string
  config?: string[]
  manualLogin?: boolean
  redirectUri?: string
  clientId?: string
  proofType?: ProofType
  start?: boolean
  complete?: string
  encrypt?: boolean
  authorizationDetails?: boolean
}

export type Flow = 'pre_authorized_code' | 'authorization_code'

/**
 * The pre-authorized flow when the offer has that grant, since it needs no login; the authorization code
 * flow when it is the only grant or an authorization flag asks for it. With no grant at all, the
 * pre-authorized flow reports what is missing.
 */
export function chooseFlow(offer: ResolvedOffer, flags: ReceiveFlags): Flow {
  const wantsAuthorization = flags.manualLogin || flags.redirectUri !== undefined || flags.clientId !== undefined
  if (wantsAuthorization || (!offer.grants.preAuthorizedCode && offer.grants.authorizationCode)) {
    return 'authorization_code'
  }
  return 'pre_authorized_code'
}

/**
 * How `receive` runs: in one go (`receive`), or split around a login done elsewhere (`start`, then
 * `complete`). Throws UsageError on conflicting flags.
 */
export type ReceiveMode = { mode: 'receive' | 'start'; offer: string } | { mode: 'complete'; redirectUrl: string }

export function receiveMode(offer: string | undefined, flags: ReceiveFlags): ReceiveMode {
  const conflict = (message: string) => new UsageError(`receive: ${message}`)
  if (flags.start && flags.complete !== undefined) throw conflict('--start and --complete are separate steps')
  if (flags.manualLogin && (flags.start || flags.complete !== undefined)) {
    throw conflict('--manual-login does both steps; use it without --start or --complete')
  }
  if ((flags.start || flags.complete !== undefined) && flags.txCode !== undefined) {
    throw conflict('--tx-code belongs to the pre-authorized flow, not to --start or --complete')
  }
  if (flags.complete !== undefined) {
    if (offer !== undefined) throw conflict('--complete takes the redirect URL, not an offer')
    if (
      flags.redirectUri !== undefined ||
      flags.clientId !== undefined ||
      flags.config ||
      flags.proofType ||
      flags.encrypt ||
      flags.authorizationDetails
    ) {
      throw conflict('--complete reuses the options given to --start')
    }
    return { mode: 'complete', redirectUrl: flags.complete }
  }
  if (offer === undefined) throw conflict('missing the offer argument')
  return { mode: flags.start ? 'start' : 'receive', offer }
}

const authorizationOptions = (flags: ReceiveFlags): AuthorizationOptions => ({
  ...(flags.redirectUri !== undefined && { redirectUri: flags.redirectUri }),
  ...(flags.clientId !== undefined && { clientId: flags.clientId }),
  ...(flags.config && { credentialConfigurationIds: flags.config }),
  ...(flags.proofType && { proofType: flags.proofType }),
  ...(flags.encrypt && { encrypt: true }),
  ...(flags.authorizationDetails && { authorizationDetails: true }),
})

/** The issuer's federation trust that core left on `exchange`, as a note on stderr. */
export function reportTrust(io: Io, exchange: Exchange | undefined): void {
  if (exchange?.issuerTrust) io.stderr(trustNote(exchange.issuerTrust, exchange.id))
}

/**
 * What core left on the issuance exchange that stored `credentials`, on stderr: the issuer's federation trust, then
 * the exchange's findings from `level` up (trust, status on receipt, a failed notification), none of which failed the
 * issuance.
 */
export async function reportIssuance(
  io: Io,
  wallet: Wallet,
  credentials: Credential[],
  level: FindingSeverity,
): Promise<void> {
  const [first] = credentials
  if (!first) return
  try {
    const exchanges = await wallet.exchanges.list({ kind: 'issuance' })
    const stored = exchanges.find((exchange) => exchange.credentialIds.includes(first.id))
    reportTrust(io, stored)
    if (stored) io.stderr(findingLines(stored.findings, level))
  } catch {
    // Nothing to report, then: the credentials are stored either way.
  }
}

/** Runs `task`; when it fails, prints the findings the failure carries (the issuer assessment's included) first. */
async function reportingFailure<T>(io: Io, level: FindingSeverity, task: () => Promise<T>): Promise<T> {
  try {
    return await task()
  } catch (error) {
    io.stderr(failureFindings(error, level))
    throw error
  }
}

async function receive(io: Io, wallet: Wallet, uri: string, flags: ReceiveFlags, level: FindingSeverity) {
  const credentials = await reportingFailure(io, level, () => receiveOffer(io, wallet, uri, flags))
  await reportIssuance(io, wallet, credentials, level)
  return credentials
}

async function receiveOffer(io: Io, wallet: Wallet, uri: string, flags: ReceiveFlags): Promise<Credential[]> {
  const offer = await wallet.issuance.resolveOffer(uri)
  const credentialConfigurationIds = flags.config && { credentialConfigurationIds: flags.config }
  if (chooseFlow(offer, flags) === 'pre_authorized_code') {
    return wallet.issuance.receivePreAuthorized(offer, {
      ...(flags.txCode !== undefined && { txCode: flags.txCode }),
      ...credentialConfigurationIds,
      ...(flags.proofType && { proofType: flags.proofType }),
      ...(flags.encrypt && { encrypt: true }),
      ...(flags.authorizationDetails && { authorizationDetails: true }),
    })
  }

  const options = authorizationOptions(flags)
  if (!flags.manualLogin) return wallet.issuance.receiveWithAuthorization(offer, options)

  const { authorizationUrl, session } = await wallet.issuance.startAuthorization(offer, options)
  io.stderr(`Log in at:\n${authorizationUrl}\nthen paste the URL you were redirected to (${session.redirectUri}...):\n`)
  return wallet.issuance.completeAuthorization(session, (await io.readLine()).trim())
}

// `receive --start`: pushes the authorization request and keeps the session for `receive --complete`.
async function start(io: Io, wallet: Wallet, dir: string, uri: string, flags: ReceiveFlags, level: FindingSeverity) {
  const { authorizationUrl, session } = await reportingFailure(io, level, async () =>
    wallet.issuance.startAuthorization(await wallet.issuance.resolveOffer(uri), authorizationOptions(flags)),
  )
  const replaced = await savePendingAuthorization(dir, session)
  if (replaced !== undefined) io.stderr(`warning: replaced the pending authorization for ${replaced}\n`)
  if (session.exchangeId !== undefined) {
    const exchange = await wallet.exchanges.get(session.exchangeId).catch(() => undefined)
    reportTrust(io, exchange)
    io.stderr(findingLines(exchange?.findings ?? [], level))
  }
  return { authorizationUrl }
}

// `receive --complete`: a wrong URL or a wallet that does not open leaves the session pending for another
// try; once the wallet tries to complete, the code is spent and the session goes, whatever the outcome.
async function complete(io: Io, flags: WalletFlags, dir: string, redirectUrl: string) {
  const session = await loadPendingAuthorization(dir)
  if (!isRedirectToWallet(redirectUrl, session.redirectUri)) {
    throw new UsageError(`receive: ${redirectUrl} is not a redirect to ${session.redirectUri}`)
  }
  return withWallet(io, flags, async (wallet, { level }) => {
    let credentials: Credential[]
    try {
      credentials = await reportingFailure(io, level, () => wallet.issuance.completeAuthorization(session, redirectUrl))
    } finally {
      await deletePendingAuthorization(dir)
    }
    await reportIssuance(io, wallet, credentials, level)
    return credentials
  })
}

export function registerReceive(program: Command, io: Io): void {
  program
    .command('receive')
    .description('receive the credentials of an offer and store them (pre-authorized or authorization code flow)')
    .argument('[offer]', 'credential offer URI')
    .option('--tx-code <code>', 'transaction code, when the offer requires one')
    .option('--config <id...>', 'request only these credential configuration ids')
    .addOption(
      new Option(
        '--proof-type <type>',
        'proof type to send (default jwt, or attestation when a configuration offers only that)',
      ).choices(PROOF_TYPES),
    )
    .option('--encrypt', 'encrypt the credential request and ask for an encrypted credential response')
    .option(
      '--authorization-details',
      'send authorization_details for the requested configurations and request each credential_identifier granted',
    )
    .option('--manual-login', 'authorization code flow: print the login URL, then read the redirect URL from stdin')
    .option('--start', 'authorization code flow: print the login URL as JSON and keep the session for --complete')
    .option('--complete <redirect-url>', 'authorization code flow: finish the pending --start with the redirect URL')
    .option('--redirect-uri <uri>', `authorization code flow: OAuth redirect_uri (default ${DEFAULT_REDIRECT_URI})`)
    .option('--client-id <id>', `authorization code flow: OAuth client_id (default ${DEFAULT_CLIENT_ID})`)
    .action(async (uri: string | undefined, flags: ReceiveFlags) => {
      const walletFlags = program.opts<WalletFlags>()
      const dir = walletDir(io, walletFlags)
      const run = receiveMode(uri, flags)
      const result: unknown =
        run.mode === 'complete'
          ? await complete(io, walletFlags, dir, run.redirectUrl)
          : await withWallet(
              io,
              walletFlags,
              async (wallet, { level }): Promise<unknown> =>
                run.mode === 'start'
                  ? start(io, wallet, dir, run.offer, flags, level)
                  : receive(io, wallet, run.offer, flags, level),
            )
      io.stdout(toJson(result))
    })
}
