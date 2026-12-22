import { formatFinding, IssuanceError, MedusaError, StatusCheckError, StrictModeError } from '@medusa-wallet/core'
import corePkg from '@medusa-wallet/core/package.json' with { type: 'json' }
import { Command, CommanderError } from 'commander'
import pkg from '../package.json' with { type: 'json' }
import { banner } from './banner.js'
import { registerCredentials } from './commands/credentials.js'
import { registerExchanges } from './commands/exchanges.js'
import { registerOffer } from './commands/offer.js'
import { registerPresent } from './commands/present.js'
import { registerReceive } from './commands/receive.js'
import { registerTrustAnchor } from './commands/trust-anchor.js'
import { DEFAULT_CONFIG } from './config.js'
import { type Io, processIo } from './io.js'
import { errorLine, presentationFailureDetail, toJson } from './output.js'
import { UsageError } from './wallet.js'

export function createProgram(io: Io = processIo): Command {
  const program = new Command()
    .name('medusa-wallet')
    .description('Headless EUDI-ARF holder wallet for testing issuers and verifiers')
    .version(`${pkg.version} (core ${corePkg.version})`)
    .addHelpText('beforeAll', banner)
    .option('--wallet-dir <dir>', 'wallet storage directory (env MEDUSA_WALLET_DIR, default ~/.medusa-wallet)')
    .option('--insecure-http', 'allow plain-http issuer URLs, e.g. a local capture-wallet')
    .option(
      '--trust-anchor <entity-id=jwks-file>',
      `resolve issuer trust to this OpenID Federation anchor, its public JWKS read from the file (repeatable; replaces the configured anchors as a whole, by default ${DEFAULT_CONFIG.federation.trustAnchors.map((anchor) => anchor.entityId).join(', ')})`,
      (value: string, previous: string[] | undefined) => [...(previous ?? []), value],
    )
    .option('--no-federation', 'skip the issuer federation trust check')
    .option(
      '--wallet-provider <url>',
      `have this wallet provider attest the holder keys when an issuer requires it: it is sent each new key's public JWK (default: config keyAttestation.walletProvider, else ${DEFAULT_CONFIG.keyAttestation.walletProvider})`,
    )
    .option('--no-wallet-provider', "sign key attestations with medusa's own self-signed test attester")
    .option(
      '--strict',
      `strict mode: refuse a flow for an error finding of the config's strict.areas (by default ${DEFAULT_CONFIG.strict.areas.join(', ')}) instead of only reporting it (default: config strict.enabled, else off)`,
    )
    .option('--no-strict', 'only report findings, whatever the config says')
    .option(
      '--config-file <file>',
      'the one JSON config file over the defaults (else env MEDUSA_WALLET_CONFIG, else <wallet-dir>/config.json; flags win over it)',
    )
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr })
    .exitOverride()
  registerOffer(program, io)
  registerReceive(program, io)
  registerPresent(program, io)
  registerCredentials(program, io)
  registerExchanges(program, io)
  registerTrustAnchor(program, io)
  return program
}

/** Runs the CLI and returns the process exit code: 0 ok, 1 operation failed, 2 usage error. */
export async function run(argv: string[], io: Io = processIo): Promise<number> {
  try {
    await createProgram(io).parseAsync(argv, { from: 'user' })
    return 0
  } catch (error) {
    if (error instanceof CommanderError) return error.exitCode === 0 ? 0 : 2
    if (error instanceof UsageError) {
      io.stderr(`error: ${error.message}\n`)
      return 2
    }
    if (error instanceof MedusaError) {
      io.stderr(errorLine(error))
      // What strict mode refused the flow for: errors, shown whatever the visible level.
      if (error instanceof StrictModeError)
        io.stderr(error.findings.map((finding) => `${formatFinding(finding)}\n`).join(''))
      if ((error instanceof IssuanceError || error instanceof StatusCheckError) && error.response !== undefined)
        io.stderr(toJson({ response: error.response }))
      // A strict status check refused for a status it could not establish: the status list's error answer.
      if (
        error instanceof StrictModeError &&
        error.status?.established === false &&
        error.status.reason.response !== undefined
      )
        io.stderr(toJson({ response: error.status.reason.response }))
      io.stderr(presentationFailureDetail(error))
      return 1
    }
    throw error
  }
}
