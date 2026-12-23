import { type AgentContext, Kms } from '@credo-ts/core'
import type { OpenId4VciCredentialBindingResolver, OpenId4VciResolvedCredentialOffer } from '@credo-ts/openid4vc'
import { IssuanceError } from '../errors.js'
import { rememberHolderKey } from './holder-keys.js'

/**
 * OpenID4VCI 1.0 proof types medusa can send: `jwt` (Appendix F.1), signed by the holder key, or `attestation`
 * (Appendix F.3), a key attestation carrying the issuer's `c_nonce`, which the holder key does not sign.
 */
export type ProofType = 'jwt' | 'attestation'

/** What a key attestation is asked for: the proof it goes in, and the `c_nonce` it carries, for an `attestation` proof. */
export interface KeyAttestationPurpose {
  credentialConfigurationId: string
  proofType: ProofType
  nonce?: string | undefined
}

/**
 * Gets a `key-attestation+jwt` listing `holderKey` alone, under its `kid`, the KMS key id: from medusa's own attester
 * or a wallet provider.
 */
export type AttestHolderKey = (
  agentContext: AgentContext,
  holderKey: Kms.PublicJwk,
  purpose: KeyAttestationPurpose,
) => Promise<string>

export const PROOF_TYPES: readonly ProofType[] = ['jwt', 'attestation']

// The one algorithm medusa signs proofs and key attestations with.
const PROOF_ALGORITHM = 'ES256'

/**
 * Throws IssuanceError when a configuration to request does not offer `proofType` with ES256, so a requested
 * proof type fails before the wallet asks for a token, instead of being swapped for another.
 */
export function assertProofTypeOffered(
  resolvedOffer: OpenId4VciResolvedCredentialOffer,
  credentialConfigurationIds: string[] | undefined,
  proofType: ProofType,
): void {
  for (const id of credentialConfigurationIds ?? Object.keys(resolvedOffer.offeredCredentialConfigurations)) {
    const supported = resolvedOffer.offeredCredentialConfigurations[id]?.proof_types_supported ?? {}
    const algorithms = supported[proofType]?.proof_signing_alg_values_supported
    if (supported[proofType] && (!algorithms || algorithms.includes(PROOF_ALGORITHM))) continue
    throw new IssuanceError(
      `Credential configuration ${id} does not offer the ${proofType} proof type with ${PROOF_ALGORITHM} (offered: ${Object.keys(supported).join(', ') || 'none'})`,
      undefined,
    )
  }
}

/**
 * Binds each credential to a fresh P-256 key in the wallet KMS (HAIP mandates ES256); Credo turns it into a COSE
 * key for mdoc. The proof type is `proofType` when given, otherwise `jwt` when the configuration offers it and
 * `attestation` when it offers only that.
 *
 * When the `jwt` proof type requires key attestations (`key_attestations_required`, even an empty object), the key
 * is attested through `attest` and Credo puts the attestation in the proof's `key_attestation` header. The
 * `attestation` proof is that key attestation with the `c_nonce` as its `nonce`: Credo sends `proofs.attestation`
 * for an attestation with a nonce, so the attestation in a `jwt` proof has none.
 */
export function p256JwkBinding(attest: AttestHolderKey, proofType?: ProofType): OpenId4VciCredentialBindingResolver {
  return async ({ agentContext, proofTypes, cNonce, credentialConfigurationId }) => {
    const sent = proofType ?? (proofTypes.jwt ? 'jwt' : 'attestation')
    if (!proofTypes[sent]) {
      throw new IssuanceError(
        `Credential configuration ${credentialConfigurationId} does not offer the ${sent} proof type`,
        undefined,
      )
    }
    // Credo takes the next configuration's c_nonce from the last credential response, where OpenID4VCI 1.0 no
    // longer defines one; without it Credo would quietly send a jwt proof instead.
    if (sent === 'attestation' && !cNonce) {
      throw new IssuanceError(
        `No c_nonce for the attestation proof of credential configuration ${credentialConfigurationId}`,
        undefined,
      )
    }
    const kms = agentContext.resolve(Kms.KeyManagementApi)
    const created = await kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
    // With its KMS key id, which `attest` lists it under and Credo signs the proof with.
    const holderKey = Kms.PublicJwk.fromKmsKey(created)
    await rememberHolderKey(agentContext, created.keyId, holderKey)
    if (sent === 'jwt' && proofTypes.jwt?.keyAttestationsRequired === undefined) {
      return { method: 'jwk', keys: [holderKey] }
    }

    const nonce = sent === 'attestation' ? cNonce : undefined
    const keyAttestationJwt = await attest(agentContext, holderKey, {
      credentialConfigurationId,
      proofType: sent,
      nonce,
    })
    return { method: 'attestation', keyAttestationJwt, keys: [holderKey] }
  }
}
