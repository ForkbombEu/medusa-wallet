import {
  Agent,
  ConsoleLogger,
  type GetTrustedIssuersForVerification,
  LogLevel,
  type VerificationSigner,
} from '@credo-ts/core'
import { OpenId4VcModule } from '@credo-ts/openid4vc'
import type { WalletPlatform } from './platform.js'

/**
 * How issuer X.509 certificate chains are trusted when a credential is verified.
 * - `presented-chain`: trust the root of whatever chain the credential carries. Signatures and
 *   chain consistency are still checked; only the trust anchor is taken from the credential itself.
 *   This lets a test wallet receive from any issuer.
 * - `{ certificates }`: trust only these base64 DER or PEM certificates.
 */
export type TrustPolicy = 'presented-chain' | { certificates: string[] }

export interface AgentOptions {
  /** Where the store and keys live, built by an adapter such as `@medusa-wallet/node`. */
  platform: WalletPlatform
  /** Defaults to `presented-chain`. */
  trust?: TrustPolicy
  /** Allow plain-http issuer and verifier URLs, e.g. a local capture-wallet. Defaults to false. */
  allowInsecureHttp?: boolean
}

// `{ type: string }` admits the verification types other modules (openid4vc) add to the context.
function trustedIssuers(trust: TrustPolicy): GetTrustedIssuersForVerification<VerificationSigner, { type: string }> {
  return async (_agentContext, { signer }) => {
    // DID-signed credentials fall through to Credo's DID resolution.
    if (signer.method !== 'x509') return undefined
    const issuance =
      trust === 'presented-chain'
        ? signer.certificateChain.slice(-1).map((certificate) => certificate.toString('base64'))
        : trust.certificates
    return { trustedIssuers: [{ method: 'x509', issuance }] }
  }
}

/** `fetch` replaces the platform's, e.g. to record exchanges; it should call the platform's in turn. */
export function createAgent(
  { platform, trust = 'presented-chain', allowInsecureHttp = false }: AgentOptions,
  fetch: typeof globalThis.fetch = platform.dependencies.fetch,
) {
  return new Agent({
    config: {
      logger: new ConsoleLogger(LogLevel.Off),
      allowInsecureHttpUrls: allowInsecureHttp,
      getTrustedIssuersForVerification: trustedIssuers(trust),
    },
    dependencies: { ...platform.dependencies, fetch },
    modules: { ...platform.modules(), openid4vc: new OpenId4VcModule() },
  })
}

export type MedusaAgent = ReturnType<typeof createAgent>
