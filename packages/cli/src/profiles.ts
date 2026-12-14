import { type ExchangeLog, type ExchangeProfiles, formatProfileSummary } from '@medusa-wallet/core'

/*
 * The interoperability profiles a verification exchange was checked against (core `Exchange.profiles`), as `present`
 * prints them: one stderr line per profile, and the profiles in the stdout JSON. Report only: a profile not met never
 * changes the exit code.
 */

/** The stderr lines of an exchange's profiles: `profile: HAIP 1.0: met (13/13)`, or nothing without one. */
export function profileNote(profiles: ExchangeProfiles | undefined): string {
  return profiles?.haip ? `profile: ${formatProfileSummary('HAIP 1.0', profiles.haip)}\n` : ''
}

/** The profiles of the exchange `exchangeId` names, as the log keeps them; undefined when it has none. */
export async function exchangeProfiles(
  exchanges: ExchangeLog,
  exchangeId: string | undefined,
): Promise<ExchangeProfiles | undefined> {
  if (!exchangeId) return undefined
  try {
    return (await exchanges.get(exchangeId))?.profiles
  } catch {
    // Reading the log must never mask the outcome of the flow it records.
    return undefined
  }
}
