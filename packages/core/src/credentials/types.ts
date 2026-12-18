import type { Finding } from '../findings.js'
import type { StatusName, StatusReference } from './status-list.js'

/**
 * What the status check on receipt found, for a credential that points at a Token Status List. The credential was
 * stored, so with strict mode on for `status` no `error` is among the findings; without it, every problem is one.
 */
export interface StatusOnReceipt {
  checkedAt: Date
  /** Whether strict mode was on for `status` when the credential was received. */
  strict: boolean
  /** The status read; absent when none could be established. */
  status?: StatusName
  /** The raw value at `idx`. */
  value?: number
  /** Whether the list is signed by the key that signed the credential (see `CredentialStatus`). */
  signerLinkedToIssuer?: boolean
  /**
   * What the check found (area `status`, as in the issuance's `Exchange.findings`): a status that is not VALID, each
   * rule the Status List Token or its answer breaks, a list signed by another key (info), or why no status could be
   * established. Nothing but `info` when the status is VALID and the list follows every rule.
   */
  findings: Finding[]
}

/**
 * Whether a stored credential verified: `verified` when it passed every check and is bound to a key the wallet holds
 * (or to none), `failed` when it did not, `unchecked` when it was stored before medusa recorded its verification
 * (imported, or received, before 2026-12-18): nothing says either way.
 */
export type VerificationState = 'verified' | 'failed' | 'unchecked'

/**
 * What verifying a credential found, as it was received or imported. medusa keeps a credential that does not verify,
 * or that is bound to a key the wallet does not hold, unless strict mode is on for `issuance`: a tester sees what is
 * wrong with it, and can still present it (one whose key the wallet holds) to see what a verifier makes of it.
 */
export interface VerificationReport {
  /** Whether every check passed and the wallet holds the key the credential is bound to (if any). */
  verified: boolean
  /** Where the checks ran: on receipt in an issuance, or on `credentials.import`. */
  checkedOn: 'receipt' | 'import'
  checkedAt: Date
  /** Whether the wallet holds the key the credential is bound to; one it does not hold is never a presentation candidate. */
  keyHeld: boolean
  /**
   * One finding per rule the credential breaks (area `issuance`), empty when it verified. On receipt they are also in
   * the issuance's `Exchange.findings` (step `issuance`); an import has no exchange, and its findings no step.
   */
  findings: Finding[]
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
  /**
   * Whether the credential verified (signature, chain, Disclosures, validity, `typ`, `vct`, the mdoc's checks, the
   * type the issuance asked for, the key it is bound to), on receipt or on import; `verificationReport` says what was
   * found. `unchecked` for a credential stored before medusa recorded its verification.
   */
  verification: VerificationState
  /** What verifying the credential found; absent when `unchecked`. */
  verificationReport?: VerificationReport
  /** The credential as issued: compact SD-JWT VC or base64url IssuerSigned. */
  raw: string
}
