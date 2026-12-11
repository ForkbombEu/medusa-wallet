import type { Agent, GenericRecord } from '@credo-ts/core'

// Kept as Credo generic records tagged with this marker, in the wallet's own store, apart from the exchange log.
const RECORD_TAG = { medusa: 'verifier-key' } as const

/** How many thumbprints the wallet keeps: the least recently seen go first. */
export const VERIFIER_KEYS_KEPT = 500

/** How many request nonces each thumbprint remembers, the most recent. */
const NONCES_KEPT = 10

/**
 * The RFC 7638 thumbprints of the response encryption keys verifiers asked the wallet to encrypt to, each with the
 * `nonce`s of the requests that carried it, so a key reused across requests can be reported (OpenID4VP 1.0 §8.3).
 * Resolving the same request again (same `nonce`) is not a reuse. Only thumbprints and nonces are kept.
 */
export interface VerifierKeyStore {
  /** Whether another request (another `nonce`) carried the key before; records this one either way. */
  usedByAnotherRequest(thumbprint: string, request: { clientId: string; nonce: string }): Promise<boolean>
}

const noncesOf = (record: GenericRecord): string[] =>
  Array.isArray(record.content.nonces) ? record.content.nonces.filter((nonce) => typeof nonce === 'string') : []

export function createVerifierKeyStore(agent: Agent): VerifierKeyStore {
  const records = agent.genericRecords
  const seenAt = (record: GenericRecord) => String(record.content.seenAt ?? '')

  return {
    async usedByAnotherRequest(thumbprint, { clientId, nonce }) {
      const [known] = await records.findAllByQuery({ ...RECORD_TAG, thumbprint })
      const now = new Date().toISOString()
      if (known) {
        const nonces = noncesOf(known)
        known.content = {
          ...known.content,
          clientId,
          seenAt: now,
          nonces: [...nonces.filter((seen) => seen !== nonce), nonce].slice(-NONCES_KEPT),
        }
        await records.update(known)
        return nonces.some((seen) => seen !== nonce)
      }
      await records.save({
        content: { thumbprint, clientId, firstSeenAt: now, seenAt: now, nonces: [nonce] },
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
