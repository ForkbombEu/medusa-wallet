import {
  type AuthorizationOptions,
  DEFAULT_CLIENT_ID,
  DEFAULT_REDIRECT_URI,
  type ResolvedOffer,
  type Wallet,
} from '@medusa-wallet/core'
import type { Command } from 'commander'
import type { Io } from '../io.js'
import { toJson } from '../output.js'
import { type WalletFlags, withWallet } from '../wallet.js'

export interface ReceiveFlags {
  txCode?: string
  config?: string[]
  manualLogin?: boolean
  redirectUri?: string
  clientId?: string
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

async function receive(io: Io, wallet: Wallet, uri: string, flags: ReceiveFlags) {
  const offer = await wallet.issuance.resolveOffer(uri)
  const credentialConfigurationIds = flags.config && { credentialConfigurationIds: flags.config }
  if (chooseFlow(offer, flags) === 'pre_authorized_code') {
    return wallet.issuance.receivePreAuthorized(offer, {
      ...(flags.txCode !== undefined && { txCode: flags.txCode }),
      ...credentialConfigurationIds,
    })
  }

  const options: AuthorizationOptions = {
    ...(flags.redirectUri !== undefined && { redirectUri: flags.redirectUri }),
    ...(flags.clientId !== undefined && { clientId: flags.clientId }),
    ...credentialConfigurationIds,
  }
  if (!flags.manualLogin) return wallet.issuance.receiveWithAuthorization(offer, options)

  const { authorizationUrl, session } = await wallet.issuance.startAuthorization(offer, options)
  io.stderr(`Log in at:\n${authorizationUrl}\nthen paste the URL you were redirected to (${session.redirectUri}...):\n`)
  return wallet.issuance.completeAuthorization(session, (await io.readLine()).trim())
}

export function registerReceive(program: Command, io: Io): void {
  program
    .command('receive')
    .description('receive the credentials of an offer and store them (pre-authorized or authorization code flow)')
    .argument('<offer>', 'credential offer URI')
    .option('--tx-code <code>', 'transaction code, when the offer requires one')
    .option('--config <id...>', 'request only these credential configuration ids')
    .option('--manual-login', 'authorization code flow: print the login URL, then read the redirect URL from stdin')
    .option('--redirect-uri <uri>', `authorization code flow: OAuth redirect_uri (default ${DEFAULT_REDIRECT_URI})`)
    .option('--client-id <id>', `authorization code flow: OAuth client_id (default ${DEFAULT_CLIENT_ID})`)
    .action(async (uri: string, flags: ReceiveFlags) => {
      const credentials = await withWallet(io, program.opts<WalletFlags>(), (wallet) => receive(io, wallet, uri, flags))
      io.stdout(toJson(credentials))
    })
}
