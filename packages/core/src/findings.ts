import type { ExchangeStepName } from './exchanges/types.js'

/**
 * How serious a finding is: `error`, a MUST of the cited specification is violated; `warning`, a SHOULD is, or the
 * situation is suspicious; `info`, a notable fact.
 */
export type FindingSeverity = 'info' | 'warning' | 'error'

/** Every severity, least serious first. */
export const FINDING_SEVERITIES: readonly FindingSeverity[] = ['info', 'warning', 'error']

/**
 * The part of the wallet a finding belongs to, and the unit strict mode is turned on for: `status` (Token Status
 * List), `trust` (issuer federation trust), `issuance` (OpenID4VCI), `presentation` (OpenID4VP).
 */
export type StrictArea = 'status' | 'trust' | 'issuance' | 'presentation'

export const STRICT_AREAS: readonly StrictArea[] = ['status', 'trust', 'issuance', 'presentation']

/**
 * Something medusa noticed about a counterparty during a flow. medusa is a test and reporting tool: a finding never
 * stops a flow by itself, unless strict mode is on for its area and it is an `error` (see StrictMode). Every finding
 * is kept in the exchange log (`Exchange.findings`), whatever the frontends show.
 */
export interface Finding {
  /** Stable and namespaced by area, e.g. `status.list_expired`, `trust.chain_invalid`, `vp.request.aud_mismatch`. */
  code: string
  severity: FindingSeverity
  message: string
  /** The normative source, e.g. `OpenID4VP 1.0 §5.8`, `draft-ietf-oauth-status-list-16 §8.3`. */
  spec?: string
  /** The exchange step it was found in. */
  step?: ExchangeStepName
  area: StrictArea
}

/**
 * Strict mode: when `enabled`, an `error` finding in one of `areas` refuses the flow with StrictModeError, following
 * the protocol's failure path. Warnings and info never refuse. Off by default.
 */
export interface StrictMode {
  enabled: boolean
  areas: readonly StrictArea[]
}

export const STRICT_OFF: StrictMode = { enabled: false, areas: [] }

/** Whether strict mode applies to `area`. */
export const isStrict = (strict: StrictMode, area: StrictArea): boolean => strict.enabled && strict.areas.includes(area)

/** The findings strict mode refuses a flow for: the `error`s of the areas it is on for. */
export const strictRefusals = (strict: StrictMode, findings: readonly Finding[]): Finding[] =>
  findings.filter((finding) => finding.severity === 'error' && isStrict(strict, finding.area))

/** Whether a frontend that shows findings from `level` up shows `finding`. */
export const isFindingShown = (finding: Finding, level: FindingSeverity): boolean =>
  FINDING_SEVERITIES.indexOf(finding.severity) >= FINDING_SEVERITIES.indexOf(level)

/** Whether `value` is a severity, e.g. a level read from a config file. */
export const isFindingSeverity = (value: unknown): value is FindingSeverity =>
  (FINDING_SEVERITIES as readonly unknown[]).includes(value)

/** Whether `value` is an area, e.g. one read from a config file. */
export const isStrictArea = (value: unknown): value is StrictArea =>
  (STRICT_AREAS as readonly unknown[]).includes(value)

/** One line for a finding: `<severity>: <area>: <message> [<code>] (<spec>)`, the spec only when it has one. */
export const formatFinding = (finding: Finding): string =>
  `${finding.severity}: ${finding.area}: ${finding.message} [${finding.code}]${finding.spec ? ` (${finding.spec})` : ''}`

/** The Token Status List draft medusa follows, as Credo's `@owf/token-status-list` 0.4 does. */
export const TSL_SPEC = 'draft-ietf-oauth-status-list-16'
