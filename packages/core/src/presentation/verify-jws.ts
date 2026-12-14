import { type AgentContext, JwsService, Kms } from '@credo-ts/core'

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
