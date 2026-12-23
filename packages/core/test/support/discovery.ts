import { createRequire } from 'node:module'
import type { FederationTrustAnchor } from '../../src/index.js'
import { discoverIssuerCases, type IssuerCase, listFederationMembers } from './capture-wallet.js'
import { type MatrixMode, omittedCases, type Pass } from './reduced-matrix.js'

/**
 * What the e2e files ask capture-wallet before they can name their tests, asked once per run: e2e-global-setup.ts
 * provides it to every file.
 */
export interface Discovery {
  cases: IssuerCase[]
  /** The issuers the Credimi federation's anchor lists: their chains must come out trusted. */
  federationMembers: string[]
  /** The combinations each per-issuer pass leaves out of this run, by name (`caseName`). */
  omitted: Record<Pass, string[]>
}

declare module 'vitest' {
  interface ProvidedContext {
    /** Undefined when CAPTURE_WALLET_URL is unset: every e2e test is then skipped. */
    discovery: Discovery | undefined
  }
}

// The wallets trust the frontends' default federation (`@medusa-wallet/config`), the one capture-wallet's issuers
// belong to: core knows none.
export const DEFAULT_FEDERATION_TRUST_ANCHORS = (
  createRequire(import.meta.url)('@medusa-wallet/config/defaults.json') as {
    federation: { trustAnchors: FederationTrustAnchor[] }
  }
).federation.trustAnchors
export const anchorId = DEFAULT_FEDERATION_TRUST_ANCHORS[0]?.entityId ?? ''

/** Fails rather than answer with nothing: no combination would mean no test, and a green run. */
export async function discover(mode: MatrixMode): Promise<Discovery> {
  const [cases, federationMembers] = await Promise.all([discoverIssuerCases(), listFederationMembers(anchorId)])
  if (cases.length === 0) throw new Error('capture-wallet publishes no issuer × configuration × flow to test')
  return { cases, federationMembers, omitted: omittedCases(mode, cases, federationMembers) }
}
