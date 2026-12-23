import { type AgentContext, JwsService, Kms } from '@credo-ts/core'
import type { getOid4vcCallbacks } from '@credo-ts/openid4vc'

/**
 * Whether a compact JWS verifies with `publicJwk`, whatever else its header carries (`x5c`, `jwt`, `kid`): only the
 * signature, through Credo's JWS service. Throws nothing: an unusable key or algorithm does not verify.
 */
export async function verifyWithJwk(
  agentContext: AgentContext,
  compact: string,
  publicJwk: Record<string, unknown>,
): Promise<boolean> {
  try {
    const { isValid } = await agentContext.dependencyManager.resolve(JwsService).verifyJws(agentContext, {
      jws: compact,
      jwsSigner: { method: 'jwk', jwk: Kms.PublicJwk.fromUnknown(publicJwk) },
    })
    return isValid
  } catch {
    return false
  }
}

/**
 * Verifies a compact JWS with the key `didUrl` names, resolved by Credo's OpenID4VC callback; `publicJwk` is that key
 * when it verifies. Throws what Credo throws when the DID, or the key under its `authentication` relationship, cannot be
 * resolved.
 */
export async function verifyWithDid(
  { verifyJws }: Pick<ReturnType<typeof getOid4vcCallbacks>, 'verifyJws'>,
  { compact, header, payload }: { compact: string; header: Record<string, unknown>; payload: Record<string, unknown> },
  didUrl: string,
): Promise<{ verified: false } | { verified: true; publicJwk: Record<string, unknown> }> {
  const signatureStart = compact.lastIndexOf('.')
  const result = await verifyJws({ method: 'did', didUrl, alg: String(header.alg) }, {
    signingInput: compact.slice(0, signatureStart),
    signature: compact.slice(signatureStart + 1),
    protectedHeader: header,
    jwtPayload: payload,
  } as Parameters<typeof verifyJws>[1])
  return result.verified
    ? { verified: true, publicJwk: result.signerJwk as unknown as Record<string, unknown> }
    : { verified: false }
}
