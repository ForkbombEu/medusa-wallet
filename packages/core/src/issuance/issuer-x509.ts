import { type AgentContext, CredoWebCrypto, MdocRecord, type SdJwtVcRecord, X509Certificate } from '@credo-ts/core'
import type { Finding } from '../findings.js'
import { signedBy } from '../presentation/verifier-x509.js'

/*
 * The issuer trust anchors (`trust: { certificates }`): Credo verifies every received credential against the root of
 * the chain it carries (`agent.ts`), so signatures, validity and chain consistency are always checked and any issuer
 * can be received from; whether that chain reaches one of the anchors is checked here, apart, and reported. No
 * specification says which anchors a wallet trusts, so a chain that reaches none is a `warning` (medusa policy), never
 * a refusal, as for a verifier's chain (`presentation/verifier-x509.ts`).
 */

const POLICY = 'medusa policy'

const finding = (code: string, severity: Finding['severity'], message: string): Finding => ({
  code: `trust.issuer.${code}`,
  severity,
  message,
  spec: POLICY,
  step: 'issuance',
  area: 'trust',
})

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

/**
 * Reads the issuer trust anchors as configured: PEM or base64 DER certificates. Throws, naming the first unreadable
 * one, so a wallet refuses to open with a broken setting.
 */
export function readIssuerTrustAnchors(anchors: readonly string[]): X509Certificate[] {
  return anchors.map((anchor, index) => {
    try {
      return X509Certificate.fromEncodedCertificate(anchor.trim())
    } catch (error) {
      throw new TypeError(
        `Issuer trust anchor ${index + 1} is not a PEM or base64 DER certificate: ${errorMessage(error)}`,
      )
    }
  })
}

/** Why `anchor` cannot be an issuer trust anchor (not a PEM or base64 DER certificate), or undefined when it can. */
export function issuerTrustAnchorProblem(anchor: string): string | undefined {
  try {
    X509Certificate.fromEncodedCertificate(anchor.trim())
    return undefined
  } catch (error) {
    return `not a PEM or base64 DER certificate: ${errorMessage(error)}`
  }
}

/** The certificate chain a received credential carries, leaf first: its SD-JWT VC `x5c`, or its mdoc `x5chain`. */
function chainOf(record: SdJwtVcRecord | MdocRecord): X509Certificate[] | undefined {
  if (record instanceof MdocRecord) {
    return record.firstCredential.issuerSignedCertificateChain.map((certificate) =>
      X509Certificate.fromRawCertificate(certificate),
    )
  }
  const x5c = (record.firstCredential.header as Record<string, unknown>).x5c
  if (!Array.isArray(x5c) || x5c.length === 0 || !x5c.every((value) => typeof value === 'string')) return undefined
  return x5c.map((certificate) => X509Certificate.fromEncodedCertificate(certificate))
}

/** The issuer trust anchor `chain` (leaf first) reaches: one it holds, or one that signed its last certificate. */
export async function reachedAnchor(
  webCrypto: CredoWebCrypto,
  chain: readonly X509Certificate[],
  anchors: readonly X509Certificate[],
): Promise<X509Certificate | undefined> {
  const held = chain.map((certificate) => anchors.find((candidate) => candidate.equal(certificate))).find(Boolean)
  if (held) return held
  const last = chain[chain.length - 1]
  if (!last) return undefined
  for (const candidate of anchors) {
    if (await signedBy(webCrypto, last, candidate)) return candidate
  }
  return undefined
}

/**
 * Checks the chain of each received credential against the issuer trust anchors: one finding per credential, `info`
 * when the chain reaches an anchor (it holds one, or its last certificate is signed by one), a `warning` when it
 * reaches none or carries no chain. Nothing without anchors.
 */
export async function issuerAnchorFindings(
  agentContext: AgentContext,
  records: readonly (SdJwtVcRecord | MdocRecord)[],
  anchors: readonly X509Certificate[],
): Promise<Finding[]> {
  if (anchors.length === 0) return []
  const webCrypto = new CredoWebCrypto(agentContext)
  const findings: Finding[] = []
  for (const record of records) {
    const what =
      record instanceof MdocRecord ? `the mdoc ${record.getTags().docType}` : `the SD-JWT VC ${record.getTags().vct}`
    let chain: X509Certificate[] | undefined
    try {
      chain = chainOf(record)
    } catch (error) {
      findings.push(
        finding('x5c_untrusted', 'warning', `the certificate chain of ${what} cannot be read: ${errorMessage(error)}`),
      )
      continue
    }
    if (!chain) {
      findings.push(
        finding(
          'x5c_missing',
          'warning',
          `${what} carries no x5c chain, so it was not checked against the issuer trust anchors`,
        ),
      )
      continue
    }
    const leaf = chain[0] as X509Certificate
    const anchor = await reachedAnchor(webCrypto, chain, anchors)
    findings.push(
      anchor
        ? finding(
            'x5c_trusted',
            'info',
            `${what}, signed by ${leaf.subject}, is trusted through the issuer trust anchor ${anchor.subject}`,
          )
        : finding(
            'x5c_untrusted',
            'warning',
            `${what}, signed by ${leaf.subject}, has a certificate chain that reaches none of the issuer trust anchors; it was verified against its own root and received`,
          ),
    )
  }
  return findings
}
