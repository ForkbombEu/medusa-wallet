import {
  Agent,
  ConsoleLogger,
  type GetTrustedIssuersForVerification,
  LogLevel,
  MdocService,
  SdJwtVcService,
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

/**
 * The verification type of an OpenID4VP Request Object (RFC 9101), as Credo's openid4vc module names it. Only a DC API
 * request comes here, resolved by Credo (`presentation/dc-api.ts`): its chain is verified against its own root
 * whatever the policy, and checked against the verifier trust anchors apart (`presentation/verifier-x509.ts`). A
 * request to a `response_uri` never does: medusa verifies its signer itself (`presentation/resolve.ts`).
 */
const AUTHORIZATION_REQUEST_VERIFICATION = 'oauth2SecuredAuthorizationRequest'

// `{ type: string }` admits the verification types other modules (openid4vc) add to the context.
function trustedIssuers(trust: TrustPolicy): GetTrustedIssuersForVerification<VerificationSigner, { type: string }> {
  return async (_agentContext, { signer, verification }) => {
    // DID-signed credentials fall through to Credo's DID resolution.
    if (signer.method !== 'x509') return undefined
    const issuance =
      trust === 'presented-chain' || verification.type === AUTHORIZATION_REQUEST_VERIFICATION
        ? signer.certificateChain.slice(-1).map((certificate) => certificate.toString('base64'))
        : trust.certificates
    return { trustedIssuers: [{ method: 'x509', issuance }] }
  }
}

/**
 * Credo 0.7.5 checks an SD-JWT VC's status list whenever it verifies one, receipt included: its OpenID4VCI holder
 * never passes `verifyCredentialStatus`, so a credential whose status list is signed by another chain than the
 * issuer's, unreachable, or revoked is refused. medusa checks status with its own checker, the same for both formats
 * and logged (`credentials.checkStatus`, and on every receipt), so its SD-JWT VC verification skips
 * Credo's status check unless a caller asks for it.
 */
function skipStatusOnVerify(agent: Agent): void {
  const service = agent.dependencyManager.resolve(SdJwtVcService)
  const verify = service.verify.bind(service)
  service.verify = (agentContext, options) =>
    verify(agentContext, { ...options, verifyCredentialStatus: options.verifyCredentialStatus ?? false })
}

/**
 * Credo 0.7.5 also checks an mdoc's status list (ISO/IEC 18013-5 MSO `status`) whenever it verifies one, receipt
 * included, and has no option to skip it: `Mdoc.verify` passes `disableStatusValidation: false` to `@owf/mdoc`, and
 * without dedicated status certificates it trusts only the issuer's own root for the list. So an mdoc whose list is
 * signed by another chain (capture-wallet's are), unreachable, or revoked is refused, and medusa's own check could
 * never see it. For the one verification Credo runs, an own property shadows the `verifyStatus` method of that
 * mdoc's `IssuerAuth`, so `@owf/mdoc` reads no status; everything else (signature, chain, validity) is still checked.
 * Credo 0.8.0-alpha does the same.
 */
function skipMdocStatusOnVerify(agent: Agent): void {
  const service = agent.dependencyManager.resolve(MdocService)
  const verify = service.verifyMdoc.bind(service)
  service.verifyMdoc = async (agentContext, mdoc, options) => {
    const issuerAuth = mdoc.issuerSigned.issuerAuth
    issuerAuth.verifyStatus = async () => ({})
    try {
      return await verify(agentContext, mdoc, options)
    } finally {
      Reflect.deleteProperty(issuerAuth, 'verifyStatus')
    }
  }
}

/** `fetch` replaces the platform's, e.g. to record exchanges; it should call the platform's in turn. */
export function createAgent(
  { platform, trust = 'presented-chain', allowInsecureHttp = false }: AgentOptions,
  fetch: typeof globalThis.fetch = platform.dependencies.fetch,
) {
  const agent = new Agent({
    config: {
      logger: new ConsoleLogger(LogLevel.Off),
      allowInsecureHttpUrls: allowInsecureHttp,
      getTrustedIssuersForVerification: trustedIssuers(trust),
    },
    dependencies: { ...platform.dependencies, fetch },
    modules: { ...platform.modules(), openid4vc: new OpenId4VcModule() },
  })
  skipStatusOnVerify(agent)
  skipMdocStatusOnVerify(agent)
  return agent
}

export type MedusaAgent = ReturnType<typeof createAgent>
