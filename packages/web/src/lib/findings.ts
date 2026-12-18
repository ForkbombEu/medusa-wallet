import { type Finding, type FindingSeverity, isFindingShown, type StrictArea } from '@medusa-wallet/core'

/** How the web app names each severity. */
export const SEVERITY_LABELS: Record<FindingSeverity, string> = {
  info: 'Info',
  warning: 'Warning',
  error: 'Error',
}

/** How the web app names each strict area. */
export const AREA_LABELS: Record<StrictArea, string> = {
  status: 'Credential status',
  trust: 'Trust (issuers and verifiers)',
  issuance: 'Issuance',
  presentation: 'Presentation',
}

/**
 * What an alert of findings shows at `level`: the findings from it up, how many it leaves to the exchange log, its
 * title, and its variant: a warning when any shown finding is a warning or an error, else information.
 */
export function findingsView(findings: readonly Finding[], level: FindingSeverity) {
  const shown = findings.filter((finding) => isFindingShown(finding, level))
  return {
    shown,
    hidden: findings.length - shown.length,
    title: `${shown.length} ${shown.length === 1 ? 'finding' : 'findings'}`,
    variant: shown.some((finding) => finding.severity !== 'info') ? ('warning' as const) : ('info' as const),
  }
}
