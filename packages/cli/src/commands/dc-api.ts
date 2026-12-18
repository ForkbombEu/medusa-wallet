import { readFile } from 'node:fs/promises'
import {
  type DcApiInspection,
  type DcApiInspector,
  describeVerifierTrust,
  type FindingSeverity,
  isWebOrigin,
} from '@medusa-wallet/core'
import type { Command } from 'commander'
import type { Io } from '../io.js'
import { failureFindings, findingLines, toJson } from '../output.js'
import { UsageError, type WalletFlags, withWallet } from '../wallet.js'

/** `present dc-api`'s own flag. */
export interface DcApiFlags {
  origin?: string
}

/** The origin `--origin` gives, as core takes it. Throws UsageError when it is missing or not a web origin. */
export function parseOrigin(origin: string | undefined): string {
  if (origin === undefined)
    throw new UsageError('present dc-api: give --origin <origin>, e.g. https://verifier.example')
  if (!isWebOrigin(origin)) {
    throw new UsageError(
      `present dc-api: --origin ${origin} is not a web origin: give scheme://host[:port], with no path or trailing slash`,
    )
  }
  return origin
}

/**
 * The stderr lines of an inspection: who the verifier is and whether it is trusted, the origin and what the response
 * is bound to, that nothing was sent, then each finding from `level` up.
 */
export function inspectionNote(inspection: DcApiInspection, level: FindingSeverity = 'warning'): string {
  const { verifier, origin, protocol, responseMode } = inspection.request
  return [
    `verifier: ${verifier.clientId} (${verifier.clientIdPrefix}): ${describeVerifierTrust(verifier.trust)}\n`,
    `dc-api: ${protocol}, ${responseMode}, origin ${origin}, bound to ${inspection.audience}: built, not sent (exchanges show ${inspection.exchangeId})\n`,
    findingLines(inspection.findings, level),
  ].join('')
}

/**
 * Inspects the DC API request in `text` for `origin` and reports it on stderr; when its resolution fails, prints the
 * findings the failure carries first.
 */
export async function inspectDcApi(
  io: Io,
  dcApi: DcApiInspector,
  text: string,
  origin: string,
  level: FindingSeverity = 'warning',
): Promise<DcApiInspection> {
  let inspection: DcApiInspection
  try {
    inspection = await dcApi.inspect(text, { origin })
  } catch (error) {
    io.stderr(failureFindings(error, level))
    throw error
  }
  io.stderr(inspectionNote(inspection, level))
  return inspection
}

/** `present dc-api [file]`, under `present`. */
export function registerDcApi(present: Command, program: Command, io: Io): void {
  present
    .command('dc-api')
    .description(
      'inspect an OpenID4VP request over the Digital Credentials API: build the response a DC API wallet would return for an origin, without sending it',
    )
    .argument('[file]', 'the request a page passes to navigator.credentials.get, as JSON (default -, stdin)')
    .option('--origin <origin>', "the verifier page's web origin, e.g. https://verifier.example")
    .action(async (file: string | undefined, flags: DcApiFlags) => {
      // `present` parses every option of its own, also those given after `dc-api`.
      const given = Object.keys(present.opts()).map((key) => `--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`)
      if (given.length > 0) throw new UsageError(`present dc-api: only --origin applies, not ${given.join(', ')}`)
      const origin = parseOrigin(flags.origin)
      const text = !file || file === '-' ? await io.readStdin() : await readFile(file, 'utf8')
      const inspection = await withWallet(io, program.opts<WalletFlags>(), (wallet, { level }) =>
        inspectDcApi(io, wallet.dcApi, text, origin, level),
      )
      io.stdout(toJson(inspection))
    })
}
