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
 * The issuer X.509 trust anchors.
 * - `presented-chain`: none. Every received credential is verified against the root of the chain it carries:
 *   signatures and chain consistency are checked, only the trust anchor is taken from the credential itself. This
 *   lets a test wallet receive from any issuer.
 * - `{ certificates }`: these base64 DER or PEM certificates. The credential is still verified as above and received;
 *   whether its chain reaches one of them is reported as a finding (`issuance/issuer-x509.ts`), a `warning` when it
 *   reaches none.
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
 * Credo verifies every X.509 chain against the root it carries, whatever the policy: received credentials (the issuer
 * trust anchors are checked apart, `issuance/issuer-x509.ts`) and DC API Request Objects, which Credo resolves
 * (`presentation/dc-api.ts`, checked against the verifier trust anchors apart, `presentation/verifier-x509.ts`). A
 * request to a `response_uri` never comes here: medusa verifies its signer itself (`presentation/resolve.ts`).
 */
// `{ type: string }` admits the verification types other modules (openid4vc) add to the context.
const presentedChain: GetTrustedIssuersForVerification<VerificationSigner, { type: string }> = async (
  _agentContext,
  { signer },
) => {
  // DID-signed credentials fall through to Credo's DID resolution.
  if (signer.method !== 'x509') return undefined
  const issuance = signer.certificateChain.slice(-1).map((certificate) => certificate.toString('base64'))
  return { trustedIssuers: [{ method: 'x509', issuance }] }
}

/**
 * Credo 0.8.0-alpha checks an SD-JWT VC's status list whenever it verifies one, receipt included: its OpenID4VCI holder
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
 * Credo 0.8.0-alpha also checks an mdoc's status list (ISO/IEC 18013-5 MSO `status`) whenever it verifies one, receipt
 * included, and has no option to skip it: `Mdoc.verify` passes `disableStatusValidation: false` to `@owf/mdoc`, and
 * without dedicated status certificates it trusts only the issuer's own root for the list. So an mdoc whose list is
 * signed by another chain (capture-wallet's are), unreachable, or revoked is refused, and medusa's own check could
 * never see it. For the one verification Credo runs, an own property shadows the `verifyStatus` method of that
 * mdoc's `IssuerAuth`, so `@owf/mdoc` reads no status; everything else (signature, chain, validity) is still checked.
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
  { platform, allowInsecureHttp = false }: AgentOptions,
  fetch: typeof globalThis.fetch = platform.dependencies.fetch,
) {
  const agent = new Agent({
    config: {
      logger: new ConsoleLogger(LogLevel.Off),
      allowInsecureHttpUrls: allowInsecureHttp,
      getTrustedIssuersForVerification: presentedChain,
    },
    dependencies: { ...platform.dependencies, fetch },
    modules: {
      ...platform.modules(),
      // medusa asks for signed Credential Issuer Metadata and verifies it itself (`issuance/assessment.ts`): Credo is
      // answered with JSON, and would otherwise ask for signed metadata nothing in medusa has checked.
      openid4vc: new OpenId4VcModule({ holder: { signedMetadata: 'disallowed' } }),
    },
  })
  skipStatusOnVerify(agent)
  skipMdocStatusOnVerify(agent)
  return agent
}

export type MedusaAgent = ReturnType<typeof createAgent>
