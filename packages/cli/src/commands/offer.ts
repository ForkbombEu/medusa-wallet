import type { FindingSeverity, Issuance, ResolvedOffer } from '@medusa-wallet/core'
import type { Command } from 'commander'
import type { Io } from '../io.js'
import { assessmentNote, failureFindings, findingLines, toJson } from '../output.js'
import { type WalletFlags, withWallet } from '../wallet.js'

/**
 * `offer inspect`: resolves the offer, which runs the issuer assessment, and reports on stderr what it found, a summary
 * line and each finding from `level` up. When the offer cannot be resolved, the findings of the failure come first.
 */
export async function inspectOffer(
  io: Io,
  issuance: Pick<Issuance, 'resolveOffer'>,
  uri: string,
  level: FindingSeverity = 'warning',
): Promise<ResolvedOffer> {
  try {
    const offer = await issuance.resolveOffer(uri)
    io.stderr(assessmentNote(offer.findings, offer.documents.length))
    io.stderr(findingLines(offer.findings, level))
    return offer
  } catch (error) {
    io.stderr(failureFindings(error, level))
    throw error
  }
}

export function registerOffer(program: Command, io: Io): void {
  const offer = program.command('offer').description('work with OpenID4VCI credential offers')

  offer
    .command('inspect')
    .description('resolve an offer and its issuer metadata and assess the issuer, without requesting anything')
    .argument('<offer>', 'credential offer URI (openid-credential-offer://, eu-eaa-offer://, haip-vci://)')
    .action(async (uri: string) => {
      const resolved = await withWallet(io, program.opts<WalletFlags>(), (wallet, { level }) =>
        inspectOffer(io, wallet.issuance, uri, level),
      )
      io.stdout(toJson(resolved))
    })
}
