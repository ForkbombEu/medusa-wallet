import type { Agent, GenericRecord } from '@credo-ts/core'

// Kept as Credo generic records tagged with this marker, in the wallet's own store, apart from the exchange log.
const RECORD_TAG = { medusa: 'verifier-key' } as const

/** How many thumbprints the wallet keeps: the oldest go first. */
export const VERIFIER_KEYS_KEPT = 500

/**
 * The RFC 7638 thumbprints of the response encryption keys verifiers asked the wallet to encrypt to, so a key reused
 * across requests can be reported (OpenID4VP 1.0 §8.3). Only thumbprints are kept: no key, no request.
 */
export interface VerifierKeyStore {
  /** Whether an earlier request carried the key; records it either way. */
  seenBefore(thumbprint: string, clientId: string): Promise<boolean>
}

export function createVerifierKeyStore(agent: Agent): VerifierKeyStore {
  const records = agent.genericRecords
  const seenAt = (record: GenericRecord) => String(record.content.seenAt ?? '')

  return {
    async seenBefore(thumbprint, clientId) {
      const [known] = await records.findAllByQuery({ ...RECORD_TAG, thumbprint })
      const now = new Date().toISOString()
      if (known) {
        known.content = { ...known.content, seenAt: now, clientId }
        await records.update(known)
        return true
      }
      await records.save({
        content: { thumbprint, clientId, firstSeenAt: now, seenAt: now },
        tags: { ...RECORD_TAG, thumbprint },
      })
      const all = await records.findAllByQuery(RECORD_TAG)
      if (all.length > VERIFIER_KEYS_KEPT) {
        const oldest = all.sort((a, b) => seenAt(a).localeCompare(seenAt(b))).slice(0, all.length - VERIFIER_KEYS_KEPT)
        for (const record of oldest) await records.delete(record)
      }
      return false
    },
  }
}
