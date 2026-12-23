import {
  type AgentContext,
  GenericRecordsApi,
  Kms,
  Mdoc,
  type MdocRecord,
  type SdJwtVcRecord,
  TypedArrayEncoder,
} from '@credo-ts/core'
import type { MedusaAgent } from '../agent.js'

/**
 * The holder keys the wallet created for issuances, by JWK thumbprint: the KMS names a key by an id of its own, so
 * without this index nothing says which key an imported credential is bound to. Only the thumbprint and the key id
 * are kept.
 */
const RECORD_TAG = { medusa: 'holder-key' } as const

/**
 * The key id a credential gets when it is bound to a key the wallet does not hold, received or imported: it names no
 * key, so nothing can ever sign for it.
 */
export const UNHELD_KEY_ID = 'medusa:unheld-key'

const thumbprintOf = (jwk: Kms.PublicJwk) => TypedArrayEncoder.toBase64Url(jwk.getJwkThumbprint())

/** Records a holder key the wallet just created, so a credential bound to it can be recognised on import. */
export async function rememberHolderKey(agentContext: AgentContext, keyId: string, jwk: Kms.PublicJwk): Promise<void> {
  await agentContext.dependencyManager
    .resolve(GenericRecordsApi)
    .save({ content: { keyId }, tags: { ...RECORD_TAG, thumbprint: thumbprintOf(jwk) } })
}

/**
 * The KMS id of the key `jwk` is, when the wallet holds it: looked up in the holder key index, else among the keys
 * of the credentials the wallet stores (keys created before the index existed), and confirmed with the KMS.
 */
export async function heldKeyId(agent: MedusaAgent, jwk: Kms.PublicJwk): Promise<string | undefined> {
  const thumbprint = thumbprintOf(jwk)
  const indexed = (await agent.genericRecords.findAllByQuery({ ...RECORD_TAG, thumbprint })).map((record) =>
    String(record.content.keyId),
  )
  for (const keyId of [...indexed, ...(await storedKeyIds(agent, thumbprint))]) {
    try {
      const { publicKey } = await agent.kms.getPublicKey({ keyId })
      if (thumbprintOf(Kms.PublicJwk.fromUnknown(publicKey)) === thumbprint) return keyId
    } catch (error) {
      // Not a key the KMS has (any more): try the next. Any other error is not about the key, so it is not hidden.
      if (!(error instanceof Kms.KeyManagementKeyNotFoundError)) throw error
    }
  }
  return undefined
}

/** The key ids the stored credentials bound to the key of `thumbprint` were received with. */
async function storedKeyIds(agent: MedusaAgent, thumbprint: string): Promise<string[]> {
  const found: string[] = []
  const records: Array<SdJwtVcRecord | MdocRecord> = [...(await agent.sdJwtVc.getAll()), ...(await agent.mdoc.getAll())]
  for (const record of records) {
    for (const instance of record.credentialInstances) {
      if (!instance.kmsKeyId || instance.kmsKeyId === UNHELD_KEY_ID) continue
      try {
        const key =
          'compactSdJwtVc' in instance
            ? agent.sdJwtVc.fromCompact(instance.compactSdJwtVc).holder
            : { method: 'jwk' as const, jwk: Mdoc.fromBase64Url(instance.issuerSignedBase64Url).deviceKey }
        if (key?.method === 'jwk' && thumbprintOf(key.jwk) === thumbprint) found.push(instance.kmsKeyId)
      } catch {
        // A credential that cannot be decoded binds no key medusa can name.
      }
    }
  }
  return found
}
