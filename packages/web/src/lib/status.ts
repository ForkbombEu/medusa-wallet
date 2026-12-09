import type { CredentialStatus, StatusName } from '@medusa-wallet/core'

/** What each status of a Token Status List means, in words; the raw value goes beside it. */
export const STATUS_NAME_LABELS: Record<StatusName, string> = {
  VALID: 'Valid',
  INVALID: 'Invalid (revoked)',
  SUSPENDED: 'Suspended',
  APPLICATION_SPECIFIC: 'Application-specific',
}

/** A status value as the draft writes it: `0x01`. */
export const formatStatusValue = (value: number): string => `0x${value.toString(16).padStart(2, '0')}`

/** Who signed the status list: the certificate subject, or the key's thumbprint for a bare key. */
export const signerName = ({ signer }: Pick<CredentialStatus, 'signer'>): string =>
  signer.subject ?? `Key ${signer.thumbprint}`
