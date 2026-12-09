import type { StatusName, StatusReference } from './status-list.js'

/**
 * What the status check on receipt found, for a credential that points at a Token Status List. Without status
 * enforced, every problem is one of `warnings` and the credential is stored all the same; with it, the credential was
 * stored only because its status is VALID and its list breaks no MUST, so only SHOULD-level `warnings` are left.
 */
export interface StatusOnReceipt {
  checkedAt: Date
  /** Whether status was enforced (`enforceStatus`) when the credential was received. */
  enforced: boolean
  /** The status read; absent when none could be established. */
  status?: StatusName
  /** The raw value at `idx`. */
  value?: number
  /** Whether the list is signed by the key that signed the credential (see `CredentialStatus`). Never a warning. */
  signerLinkedToIssuer?: boolean
  /**
   * A status that is not VALID, each rule the Status List Token or its answer breaks (naming the rule and how hard),
   * or why no status could be established. Empty when the status is VALID and the list follows every rule.
   */
  warnings: string[]
}

export type CredentialFormat = 'dc+sd-jwt' | 'mso_mdoc'

/** A credential held by the wallet, decoded into format-independent fields. */
export interface Credential {
  id: string
  format: CredentialFormat
  /** `vct` for SD-JWT VC, `docType` for mdoc. */
  type: string
  /** `iss` for SD-JWT VC, the signing certificate subject for mdoc. */
  issuer: string | undefined
  /**
   * Subject claims. SD-JWT VC: the disclosed payload without the
   * registered/metadata claims surfaced as fields here. mdoc: elements grouped by namespace,
   * with CBOR maps as objects, full-dates as `YYYY-MM-DD` strings and byte strings as Uint8Array.
   */
  claims: Record<string, unknown>
  issuedAt: Date | undefined
  validFrom: Date | undefined
  expiresAt: Date | undefined
  /** When the wallet stored the credential. */
  storedAt: Date
  /**
   * The Token Status List entry the credential points at (SD-JWT VC `status.status_list`, or the mdoc MSO's
   * `status.status_list`), when it carries a well-formed one; `credentials.checkStatus` reads it. An SD-JWT VC's
   * `status` claim also stays in `claims`, as issued.
   */
  statusList?: StatusReference
  /** What the status check on receipt found, when the credential pointed at a status list as it was received. */
  statusOnReceipt?: StatusOnReceipt
  /** The credential as issued: compact SD-JWT VC or base64url IssuerSigned. */
  raw: string
}
