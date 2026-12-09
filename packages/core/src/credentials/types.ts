import type { StatusReference } from './status-list.js'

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
  /** The credential as issued: compact SD-JWT VC or base64url IssuerSigned. */
  raw: string
}
