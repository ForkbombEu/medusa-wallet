import {
  type AttesterKeySummary,
  buildPresentationChoice,
  type ClaimPath,
  type ClaimsPathPointer,
  type Credential,
  type Exchange,
  type ExchangeStatus,
  NoMatchingCredentialError,
  type PresentationCandidate,
  type PresentationChoice,
  PresentationError,
  type PresentationErrorCode,
  type PresentationQuery,
  type PresentationRequestDelivery,
  PresentationRequestError,
  type ResolvedPresentationRequest,
  type SentErrorResponse,
} from '@medusa-wallet/core'
import { formatDateTime, formatLabel } from './format.js'
import { links } from './route.js'

/** What a query asks for: its SD-JWT VC types or its mdoc doctype, as the verifier sent them. */
export function queryType(query: PresentationQuery): string | undefined {
  const { vct_values: vcts, doctype_value: doctype } = query.meta ?? {}
  if (Array.isArray(vcts) && vcts.length > 0) return vcts.map(String).join(', ')
  if (typeof doctype === 'string') return doctype
  return undefined
}

/** A query's heading line: its format and type, e.g. `SD-JWT VC · urn:eudi:pid:1`. */
export function describeQuery(query: PresentationQuery): string {
  const type = queryType(query)
  const format = formatLabel(query.format)
  return type ? `${format} · ${type}` : format
}

/**
 * A claim path as text: dotted keys with `[n]` positions and `[*]` for every element (SD-JWT VC), or
 * `namespace / element` for an mdoc, whose namespaces hold dots.
 */
export function pathLabel(path: ClaimsPathPointer, format: string): string {
  if (format === 'mso_mdoc') return path.map(String).join(' / ')
  return path.reduce<string>((label, part) => {
    if (part === null) return `${label}[*]`
    if (typeof part === 'number') return `${label}[${part}]`
    return label === '' ? part : `${label}.${part}`
  }, '')
}

export const samePath = (a: ClaimsPathPointer, b: ClaimsPathPointer) =>
  a.length === b.length && a.every((part, index) => part === b[index])

/** The value a path points at in a credential's claims; undefined when it has none. */
export function claimAt(claims: unknown, path: ClaimPath): unknown {
  let value = claims
  for (const part of path) {
    if (value === null || typeof value !== 'object') return undefined
    value = (value as Record<string | number, unknown>)[part]
  }
  return value
}

/** One claim the user can see in a query's disclosure: the minimum is disclosed always, the rest on request. */
export interface DisclosureOption {
  path: ClaimPath
  /** Stable key of the path, for the switches and the `extra` lists. */
  key: string
  label: string
  /** In the candidate's minimum disclosure: the request needs it, so it cannot be switched off. */
  required: boolean
}

export const pathKey = (path: ClaimPath) => JSON.stringify(path)

/**
 * The claims a query's chosen credential can disclose: the candidate's minimum (`disclosedPaths`, which covers a claim
 * set of the query) first, locked on, then every other top-level claim of the credential (for an mdoc each element of
 * each namespace), which the user may add. A path stands for everything below it.
 */
export function disclosureOptions(
  minimum: ClaimPath[],
  credential: Pick<Credential, 'format' | 'claims'> | undefined,
): DisclosureOption[] {
  const format = credential?.format ?? 'dc+sd-jwt'
  const options: DisclosureOption[] = minimum.map((path) => ({
    path,
    key: pathKey(path),
    label: pathLabel(path, format),
    required: true,
  }))
  if (!credential) return options
  const paths: ClaimPath[] =
    format === 'mso_mdoc'
      ? Object.entries(credential.claims).flatMap(([namespace, elements]) =>
          typeof elements === 'object' && elements !== null
            ? Object.keys(elements).map((element) => [namespace, element])
            : [],
        )
      : Object.keys(credential.claims).map((key) => [key])
  for (const path of paths) {
    if (minimum.some((required) => samePath(required, path))) continue
    options.push({ path, key: pathKey(path), label: pathLabel(path, format), required: false })
  }
  return options
}

/** What the user picked for one query: a candidate, and the claims added to its minimum disclosure. */
export interface QueryPick {
  credentialId: string
  /** `pathKey`s of the extra claims switched on. */
  extra: string[]
  /** For a query with `multiple: true`: the other candidates presented after `credentialId`, in order. */
  more?: string[]
  /** For a query with `claim_sets`: the position of the claim set to disclose; default the first one satisfied. */
  claimSet?: number
}

/**
 * The minimum a candidate discloses for the claim set picked (`PresentationCandidate.claimSets`), or its default
 * minimum when none is picked or it does not satisfy that one.
 */
export function minimumFor(candidate: PresentationCandidate | undefined, claimSet: number | undefined): ClaimPath[] {
  if (!candidate) return []
  if (claimSet === undefined) return candidate.disclosedPaths
  return candidate.claimSets?.find(({ index }) => index === claimSet)?.disclosedPaths ?? candidate.disclosedPaths
}

/**
 * The picks for the queries the chosen options of `credential_sets` answer (`setOptions`, by set position: an option
 * position, or null to leave an optional set out; the default for a set not named), from core's choice: a query
 * picked before keeps its pick, any other starts from its first candidate. Throws as `buildPresentationChoice` does.
 */
export function picksFor(
  request: ResolvedPresentationRequest,
  setOptions: Record<number, number | null>,
  previous: Record<string, QueryPick> = {},
): Record<string, QueryPick> {
  const choice = buildPresentationChoice(request, { credentialSets: setOptions })
  return Object.fromEntries(
    Object.entries(choice.credentials).map(([queryId, selection]) => [
      queryId,
      previous[queryId] ?? { credentialId: selection.credentialId, extra: [] },
    ]),
  )
}

/**
 * The choice to present: for each picked query, its credential and the candidate's minimum disclosure (for the claim
 * set picked) plus the extra claims switched on, in the order the credential lists them; for a query with `multiple:
 * true`, the other credentials picked, each disclosing the same claim set and the extra claims it has.
 */
export function buildChoice(
  request: ResolvedPresentationRequest,
  picks: Record<string, QueryPick>,
  credentials: ReadonlyMap<string, Pick<Credential, 'format' | 'claims'>>,
): PresentationChoice {
  const choice: PresentationChoice = { credentials: {} }
  for (const [queryId, pick] of Object.entries(picks)) {
    // Each credential presented discloses the claim set picked, and the extra claims it has.
    const selection = (credentialId: string) => {
      const candidate = request.matches[queryId]?.find((match) => match.credentialId === credentialId)
      if (!candidate) return undefined
      const minimum = minimumFor(candidate, pick.claimSet)
      const options = disclosureOptions(minimum, credentials.get(credentialId))
      const extra = options.filter((option) => !option.required && pick.extra.includes(option.key))
      return { credentialId, disclosedPaths: [...minimum, ...extra.map((option) => option.path)] }
    }
    const first = selection(pick.credentialId)
    if (!first) continue
    choice.credentials[queryId] = first
    const more = (pick.more ?? []).flatMap((id) => {
      const next = id === pick.credentialId ? undefined : selection(id)
      return next ? [next] : []
    })
    if (more.length > 0) choice.additional = { ...choice.additional, [queryId]: more }
  }
  return choice
}

/** How the request reached the wallet, in words. */
export function deliveryLabel(delivery: PresentationRequestDelivery): string {
  if (delivery.type === 'plain') return 'Plain, unsigned'
  if (delivery.type === 'by_value') return 'By value'
  return `By reference, ${delivery.requestUriMethod.toUpperCase()}`
}

/**
 * The attester key a Verifier Attestation verifies with, as the verifier card names it: its `kid` (else its thumbprint)
 * and whether it is configured in Settings or was fetched from the attester, which never makes the attester trusted.
 */
export function attesterKeyLabel(key: AttesterKeySummary): string {
  const named = key.kid ?? `thumbprint ${key.thumbprint}`
  return key.source === 'configured'
    ? `${named} · configured in Settings`
    : `${named} · fetched from ${key.url ?? 'the attester'}, not trusted`
}

/** A candidate as the picker names it: type, format and when it was stored; its id when the wallet lists no such credential. */
export function candidateLabel(credential: Credential | undefined, credentialId: string): string {
  if (!credential) return credentialId
  return `${credential.type} · ${formatLabel(credential.format)} · stored ${formatDateTime(credential.storedAt)}`
}

/** What a presentation failure carries besides its message: the §8.5 code, the exchange, and what the verifier was told. */
export interface PresentationFailure {
  errorCode: PresentationErrorCode | undefined
  exchangeId: string | undefined
  sentErrorResponse: SentErrorResponse | undefined
}

export function presentationFailure(error: unknown): PresentationFailure | undefined {
  if (
    error instanceof PresentationRequestError ||
    error instanceof PresentationError ||
    error instanceof NoMatchingCredentialError
  ) {
    return { errorCode: error.errorCode, exchangeId: error.exchangeId, sentErrorResponse: error.sentErrorResponse }
  }
  return undefined
}

/** One line on the Error Response sent with `notifyVerifier`: what was sent and how the verifier took it. */
export function describeSentErrorResponse(sent: SentErrorResponse): string {
  const answer = sent.verifierResponse ? `, which answered ${sent.verifierResponse.status}` : ''
  return sent.failure
    ? `The wallet tried to send ${sent.error} to the verifier${answer}, and failed: ${sent.failure}`
    : `The wallet sent ${sent.error} to the verifier${answer}.`
}

/** A row of the Verifications tab. */
export interface VerificationRow {
  exchange: Exchange
  verifier: string
  /** The credentials presented, linked when the wallet still holds them. */
  items: { label: string; href: string | undefined }[]
  date: Date
  status: ExchangeStatus
}

/** Every `verification` exchange, newest first, naming the credentials it presented. */
export function verificationRows(exchanges: Exchange[], credentials: Credential[]): VerificationRow[] {
  const byId = new Map(credentials.map((credential) => [credential.id, credential]))
  return exchanges
    .filter((exchange) => exchange.kind === 'verification')
    .map((exchange) => ({
      exchange,
      verifier: exchange.counterparty ?? '—',
      items: exchange.credentialIds.map((id) => {
        const credential = byId.get(id)
        return credential
          ? { label: credential.type, href: links.credential(id) }
          : { label: 'Deleted credential', href: undefined }
      }),
      date: new Date(exchange.startedAt),
      status: exchange.status,
    }))
    .sort((a, b) => b.date.getTime() - a.date.getTime())
}
