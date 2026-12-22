import {
  buildPresentationChoice,
  type ClaimPath,
  type DeclineResult,
  describeVerifierTrust,
  type ExchangeLog,
  type ExchangeProfiles,
  type FindingSeverity,
  NoMatchingCredentialError,
  PRESENTATION_ERROR_CODES,
  type Presentation,
  type PresentationChoice,
  PresentationError,
  type PresentationErrorCode,
  type PresentationPreferences,
  type PresentationResult,
  type RequestUriPostOptions,
  type ResolvedPresentationRequest,
  type ResolveRequestOptions,
} from '@medusa-wallet/core'
import { type Command, Option } from 'commander'
import type { Io } from '../io.js'
import { failureFindings, findingLines, loggedExchange, toJson } from '../output.js'
import { exchangeProfiles, failureProfiles, profileNote } from '../profiles.js'
import { UsageError, type WalletFlags, withWallet } from '../wallet.js'
import { registerDcApi } from './dc-api.js'

export interface PresentFlags {
  /** `--credential <query>=<credential-id>`, repeatable, also for one query with `multiple: true`. */
  credential?: string[]
  /** `--credential-set <set>=<option|none>`, repeatable. */
  credentialSet?: string[]
  /** `--claim-set <query>=<claim-set>`, repeatable. */
  claimSet?: string[]
  /** `--disclose <query>=<path>`, repeatable. */
  disclose?: string[]
  notifyVerifier?: boolean
  decline?: boolean
  error?: PresentationErrorCode
  errorDescription?: string
}

/** What `present` does with a resolved request: present (with a choice, or core's default), or decline. */
export type PresentAction =
  | {
      action: 'present'
      /** By query, the credentials in order: more than one for a query with `multiple: true`. */
      credentials: Map<string, string[]>
      disclose: Map<string, ClaimPath[]>
      /** By credential set position, the option position, or null to leave an optional set out. */
      credentialSets?: Map<number, number | null>
      /** By query, the position of the claim set to disclose. */
      claimSets?: Map<string, number>
    }
  | { action: 'decline'; error?: PresentationErrorCode; errorDescription?: string }

const repeatable = (value: string, previous: string[] | undefined) => [...(previous ?? []), value]

/** Splits `<query>=<value>` at the first `=`. Throws UsageError when either side is empty. */
export function parseAssignment(flag: string, value: string): [string, string] {
  const separator = value.indexOf('=')
  if (separator <= 0 || separator === value.length - 1) {
    const right = { '--credential': 'credential-id', '--disclose': 'path', '--claim-set': 'claim-set' }[flag] ?? 'value'
    const left = flag === '--credential-set' ? 'set' : 'query'
    throw new UsageError(`${flag} ${value}: give <${left}>=<${flag === '--credential-set' ? 'option|none' : right}>`)
  }
  return [value.slice(0, separator), value.slice(separator + 1)]
}

/**
 * A claim path as `--disclose` takes it: segments separated by `/` (`address/street_address`, `nationalities/0`, an
 * mdoc's `eu.europa.ec.eudi.pid.1/family_name`), a segment of digits only being an array position; or, for a key the
 * slash form cannot spell (one holding `/`, or made of digits), a JSON array of strings and non-negative integers
 * (`["address","street_address"]`). Throws UsageError on an empty segment or a malformed array.
 */
export function parseClaimPath(text: string): ClaimPath {
  if (text.startsWith('[')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      throw new UsageError(`--disclose ${text}: not a JSON array`)
    }
    const segment = (value: unknown) =>
      (typeof value === 'string' && value !== '') || (Number.isInteger(value) && (value as number) >= 0)
    if (!Array.isArray(parsed) || parsed.length === 0 || !parsed.every(segment)) {
      throw new UsageError(`--disclose ${text}: give a non-empty array of keys and array positions`)
    }
    return parsed as ClaimPath
  }
  const segments = text.split('/')
  if (segments.some((segment) => segment === '')) {
    throw new UsageError(`--disclose ${text}: empty path segment (separate keys with a single /, no leading /)`)
  }
  return segments.map((segment) => (/^\d+$/.test(segment) ? Number(segment) : segment))
}

/** The action the flags ask for. Throws UsageError on flags that do not go together. */
export function presentAction(flags: PresentFlags): PresentAction {
  if (flags.decline) {
    if (flags.credential || flags.disclose || flags.credentialSet || flags.claimSet) {
      throw new UsageError(
        'present: --decline sends no credential; drop --credential, --disclose, --credential-set and --claim-set',
      )
    }
    return {
      action: 'decline',
      ...(flags.error && { error: flags.error }),
      ...(flags.errorDescription !== undefined && { errorDescription: flags.errorDescription }),
    }
  }
  if (flags.error || flags.errorDescription !== undefined) {
    throw new UsageError('present: --error and --error-description go with --decline')
  }
  const credentials = new Map<string, string[]>()
  for (const value of flags.credential ?? []) {
    const [queryId, credentialId] = parseAssignment('--credential', value)
    // Several for one query: core refuses them unless the query has `multiple: true`.
    credentials.set(queryId, [...(credentials.get(queryId) ?? []), credentialId])
  }
  const credentialSets = new Map<number, number | null>()
  for (const value of flags.credentialSet ?? []) {
    const [set, option] = parseAssignment('--credential-set', value)
    if (!/^\d+$/.test(set) || !(option === 'none' || /^\d+$/.test(option))) {
      throw new UsageError(`--credential-set ${value}: give <set>=<option|none>, positions from 0`)
    }
    if (credentialSets.has(Number(set))) throw new UsageError(`present: --credential-set names the set ${set} twice`)
    credentialSets.set(Number(set), option === 'none' ? null : Number(option))
  }
  const claimSets = new Map<string, number>()
  for (const value of flags.claimSet ?? []) {
    const [queryId, index] = parseAssignment('--claim-set', value)
    if (!/^\d+$/.test(index)) throw new UsageError(`--claim-set ${value}: give <query>=<claim-set>, a position from 0`)
    if (claimSets.has(queryId)) throw new UsageError(`present: --claim-set names the query ${queryId} twice`)
    claimSets.set(queryId, Number(index))
  }
  const disclose = new Map<string, ClaimPath[]>()
  for (const value of flags.disclose ?? []) {
    const [queryId, path] = parseAssignment('--disclose', value)
    disclose.set(queryId, [...(disclose.get(queryId) ?? []), parseClaimPath(path)])
  }
  return {
    action: 'present',
    credentials,
    disclose,
    ...(credentialSets.size > 0 && { credentialSets }),
    ...(claimSets.size > 0 && { claimSets }),
  }
}

/**
 * The choice to present from the flags, through core's `buildPresentationChoice`: `--credential-set` picks an option
 * of a credential set (or `none` for an optional one), `--credential` the credentials of a query (several for one with
 * `multiple: true`), `--claim-set` the claim set a query discloses, `--disclose` replaces the claims of a query. What
 * no flag names keeps core's default; naming a query of another option of a credential set answers that option.
 * Undefined without flags, and when the choice needs a query nothing satisfies, so that core reports it (and tells
 * the verifier with `--notify-verifier`). A query the request does not have, or a pick it does not accept, is a
 * UsageError: nothing is sent.
 */
export function buildChoice(
  request: ResolvedPresentationRequest,
  flags: Omit<Extract<PresentAction, { action: 'present' }>, 'action'>,
): PresentationChoice | undefined {
  const named = [
    ...new Set([...flags.credentials.keys(), ...flags.disclose.keys(), ...(flags.claimSets?.keys() ?? [])]),
  ]
  if (named.length === 0 && (flags.credentialSets?.size ?? 0) === 0) return undefined
  const known = request.queries.map(({ id }) => id)
  for (const queryId of named) {
    if (!known.includes(queryId)) {
      throw new UsageError(`present: the request has no query ${queryId} (it has ${known.join(', ') || 'none'})`)
    }
  }
  const preferences: PresentationPreferences = {
    credentials: Object.fromEntries(flags.credentials),
    disclose: Object.fromEntries(flags.disclose),
    ...(flags.credentialSets && { credentialSets: Object.fromEntries(flags.credentialSets) }),
    ...(flags.claimSets && { claimSets: Object.fromEntries(flags.claimSets) }),
  }
  try {
    return buildPresentationChoice(request, preferences)
  } catch (error) {
    if (error instanceof NoMatchingCredentialError) return undefined
    if (error instanceof PresentationError) throw new UsageError(`present: ${error.message}`)
    throw error
  }
}

const show = (value: unknown) => JSON.stringify(value)

/**
 * The stderr lines on what the request lets the user pick, with the flag that picks it: each credential set with
 * its options, whether each can be answered and which is the default; each query with `multiple: true`; each claim
 * set of a query, with the candidates that satisfy it. Empty for a request with nothing to pick.
 */
export function choiceNote(request: ResolvedPresentationRequest): string {
  const lines: string[] = []
  let defaults: string[] = []
  try {
    defaults = Object.keys(buildPresentationChoice(request).credentials)
  } catch {
    // Nothing satisfies the default: no option is marked.
  }
  for (const [index, set] of (request.credentialSets ?? []).entries()) {
    lines.push(`credential set ${index} (${set.required ? 'required' : 'optional, left out by default'}):`)
    for (const [position, option] of set.options.entries()) {
      const satisfiable = set.satisfiable?.[position] ?? option.every((id) => (request.matches[id]?.length ?? 0) > 0)
      const chosen = set.required && option.every((id) => defaults.includes(id))
      lines.push(
        `  option ${position}: ${option.join(' + ')}${satisfiable ? '' : ', no credential'}${chosen ? ' (default)' : ''}  --credential-set ${index}=${position}`,
      )
    }
  }
  for (const query of request.queries) {
    if (query.multiple) {
      lines.push(
        `query ${query.id}: multiple allowed, ${request.matches[query.id]?.length ?? 0} candidates  --credential ${query.id}=<id> (repeat)`,
      )
    }
    for (const [index, claimIds] of (query.claimSets ?? []).entries()) {
      const by = (request.matches[query.id] ?? [])
        .filter(({ claimSets }) => claimSets?.some((claimSet) => claimSet.index === index))
        .map(({ credentialId }) => credentialId)
      lines.push(
        `query ${query.id} claim set ${index}: ${show(claimIds)}, ${by.length > 0 ? `satisfied by ${by.join(', ')}` : 'no credential'}  --claim-set ${query.id}=${index}`,
      )
    }
  }
  return lines.map((line) => `${line}\n`).join('')
}

const NONCE_CHECKS = {
  match: 'came back',
  missing: 'missing from the Request Object',
  mismatch: 'came back as another value',
  not_sent: 'not sent',
}

/**
 * Who vouches for the signer, when the prefix says more than the client id: the attester, with the key its attestation
 * verifies with when medusa had it apart from the header (configured, or fetched from the attester), the federation
 * entity.
 */
function vouchedBy(request: ResolvedPresentationRequest): string {
  const { signer } = request.verifier
  if (signer?.method === 'verifier_attestation') {
    const attester = `, attested by ${signer.attestation?.iss ?? 'an unnamed issuer'}`
    const key = signer.attestation?.attesterKey
    if (!key) return attester
    const named = key.kid === undefined ? `key with thumbprint ${key.thumbprint}` : `key ${key.kid}`
    return key.source === 'configured'
      ? `${attester}, ${named} configured`
      : `${attester}, ${named} fetched from ${key.url ?? 'the attester'}`
  }
  if (signer?.method === 'federation') return `, federation entity ${signer.entityId ?? ''}, key ${signer.kid ?? ''}`
  return ''
}

/**
 * The stderr line on a `request_uri_method=post` request (OpenID4VP 1.0 §5.10.1): what medusa POSTed, how the
 * Request Object came back and what came of the `wallet_nonce`. Empty for any other request.
 */
export function requestUriPostNote(request: ResolvedPresentationRequest): string {
  const delivery = request.requestDelivery
  if (delivery.type !== 'by_reference' || !delivery.post) return ''
  const { sent, answer, walletNonce } = delivery.post
  const keys = (sent.walletMetadata?.jwks as { keys?: Array<{ kid?: unknown }> } | undefined)?.keys ?? []
  const metadata = sent.walletMetadata
    ? `wallet_metadata${keys[0] ? ` (encryption key ${String(keys[0].kid)})` : ' (no encryption key)'}`
    : 'no wallet_metadata'
  const nonce = sent.walletNonce === undefined ? 'no wallet_nonce' : `wallet_nonce ${sent.walletNonce}`
  const object = answer?.encrypted
    ? `encrypted (${String(answer.jweHeader?.alg)} ${String(answer.jweHeader?.enc)})`
    : 'signed, not encrypted'
  return `request_uri POST: ${metadata}, ${nonce}; Request Object ${object}; wallet_nonce ${NONCE_CHECKS[walletNonce.check]}\n`
}

/**
 * The stderr lines on the verifier of a resolved request: who it is and whether it is trusted, what medusa POSTed
 * for `request_uri_method=post`, then each finding of the request from `level` up, the verifier trust ones (area
 * `trust`) included.
 */
export function verifierNote(request: ResolvedPresentationRequest, level: FindingSeverity = 'warning'): string {
  const { clientId, clientIdPrefix, trust } = request.verifier
  const who = `${clientId} (${clientIdPrefix}${vouchedBy(request)})`
  // The client id leads the line already.
  const trusted =
    trust.status === 'trusted' && trust.clientId ? 'trusted via its client id' : describeVerifierTrust(trust)
  return `verifier: ${who}: ${trusted}\n${requestUriPostNote(request)}${findingLines(request.findings, level)}`
}

/**
 * Resolves the request; when that fails, prints the findings the failure carries (what the request was found with
 * before it failed) first, as a failed issuance does.
 */
async function resolving(
  io: Io,
  presentation: Presentation,
  uri: string,
  options: ResolveRequestOptions,
  level: FindingSeverity,
): Promise<ResolvedPresentationRequest> {
  try {
    return await presentation.resolveRequest(uri, options)
  } catch (error) {
    io.stderr(failureFindings(error, level))
    throw error
  }
}

/**
 * Resolves the request, reports its verifier on stderr, then presents or declines it as `action` says. With
 * `notifyVerifier`, a failure to resolve or to present tells the verifier (an Error Response, OpenID4VP 1.0 §8.5).
 */
export async function answerRequest(
  io: Io,
  presentation: Presentation,
  uri: string,
  action: PresentAction,
  notifyVerifier: boolean,
  level: FindingSeverity = 'warning',
  requestUriPost?: RequestUriPostOptions,
  scopes: Record<string, Record<string, unknown>> = {},
): Promise<PresentationResult | DeclineResult> {
  const options = { notifyVerifier, ...(requestUriPost && { requestUriPost }), ...scopeOption(scopes) }
  const request = await resolving(io, presentation, uri, options, level)
  io.stderr(verifierNote(request, level))
  if (action.action === 'decline') {
    return presentation.decline(request, {
      ...(action.error && { error: action.error }),
      ...(action.errorDescription !== undefined && { errorDescription: action.errorDescription }),
    })
  }
  const choice = buildChoice(request, action)
  const result = await presentation.present(request, { ...(choice && { choice }), notifyVerifier })
  // Those of the request are printed already: what presenting found comes after them.
  io.stderr(findingLines(result.findings.slice(request.findings.length), level))
  return result
}

/**
 * `present`: answerRequest, then the profiles the exchange was checked against (HAIP 1.0, report only): a summary line
 * on stderr, and `profiles` in the result. A failure that logged an exchange prints its line too, before the error's.
 */
export async function answerAndProfile(
  io: Io,
  wallet: { presentation: Presentation; exchanges: ExchangeLog },
  uri: string,
  action: PresentAction,
  notifyVerifier: boolean,
  level: FindingSeverity = 'warning',
  requestUriPost?: RequestUriPostOptions,
  scopes: Record<string, Record<string, unknown>> = {},
): Promise<(PresentationResult | DeclineResult) & { profiles?: ExchangeProfiles }> {
  let answered: PresentationResult | DeclineResult
  try {
    answered = await answerRequest(io, wallet.presentation, uri, action, notifyVerifier, level, requestUriPost, scopes)
  } catch (error) {
    const logged = error instanceof Error ? loggedExchange(error) : undefined
    io.stderr(profileNote(await exchangeProfiles(wallet.exchanges, logged)))
    throw error
  }
  const profiles = await exchangeProfiles(wallet.exchanges, answered.exchangeId)
  io.stderr(profileNote(profiles))
  return { ...answered, ...(profiles && { profiles }) }
}

/**
 * `present inspect`: resolves the request and reports its verifier, what it lets the user pick (`choiceNote`) and the
 * profiles it was checked against (HAIP 1.0: the rules the request alone decides), without answering it. A request that
 * fails to resolve prints its profiles too, before the error's line.
 */
export async function inspectRequest(
  io: Io,
  presentation: Presentation,
  uri: string,
  notifyVerifier: boolean,
  level: FindingSeverity = 'warning',
  requestUriPost?: RequestUriPostOptions,
  scopes: Record<string, Record<string, unknown>> = {},
): Promise<ResolvedPresentationRequest> {
  const options = { notifyVerifier, ...(requestUriPost && { requestUriPost }), ...scopeOption(scopes) }
  let request: ResolvedPresentationRequest
  try {
    request = await resolving(io, presentation, uri, options, level)
  } catch (error) {
    io.stderr(profileNote(failureProfiles(error)))
    throw error
  }
  io.stderr(verifierNote(request, level) + choiceNote(request) + profileNote(request.profiles))
  return request
}

// The config's scopes, only when it maps any, so that a request by scope is invalid_scope otherwise.
const scopeOption = (scopes: Record<string, Record<string, unknown>>) =>
  Object.keys(scopes).length > 0 ? { scopes } : {}

export function registerPresent(program: Command, io: Io): void {
  const present = program
    .command('present')
    .description('answer an OpenID4VP authorization request: present credentials (DCQL), or decline')
    .argument('<request>', 'authorization request URI (openid4vp://, haip-vp://, https://...)')
    .option(
      '--credential <query=credential-id>',
      'answer the query with this credential (repeatable; repeat a query with multiple: true to present several; default the first candidate)',
      repeatable,
    )
    .option(
      '--credential-set <set=option>',
      'answer this option of the credential set, positions from 0, or none to leave an optional set out (repeatable; default the first satisfiable option of each required set, no optional set)',
      repeatable,
    )
    .option(
      '--claim-set <query=claim-set>',
      'disclose this claim set of the query, a position from 0 in its claim_sets (repeatable; default the first the credential satisfies)',
      repeatable,
    )
    .option(
      '--disclose <query=path>',
      "disclose this claim for the query (repeatable; path a/b/0, mdoc namespace/element, or a JSON array); the paths given replace the query's default claims, they do not add to them",
      repeatable,
    )
    .option(
      '--notify-verifier',
      'when resolving or presenting fails, send the verifier an error response (OpenID4VP 1.0 §8.5)',
    )
    .option('--decline', 'decline: send the verifier an error response instead of a presentation')
    .addOption(
      new Option('--error <code>', 'with --decline: the error code to send (default access_denied)').choices(
        PRESENTATION_ERROR_CODES,
      ),
    )
    .option('--error-description <text>', 'with --decline: the error_description to send')
    .action(async (uri: string, flags: PresentFlags) => {
      const action = presentAction(flags)
      const result = await withWallet(io, program.opts<WalletFlags>(), (wallet, { level, requestUriPost, scopes }) =>
        answerAndProfile(io, wallet, uri, action, Boolean(flags.notifyVerifier), level, requestUriPost, scopes),
      )
      io.stdout(toJson(result))
    })

  present
    .command('inspect')
    .description('resolve an authorization request and match it against the wallet, without answering it')
    .argument('<request>', 'authorization request URI (openid4vp://, haip-vp://, https://...)')
    .action(async (uri: string) => {
      // `present` parses every option of its own, also those given after `inspect`.
      const { notifyVerifier, ...answerFlags } = present.opts<PresentFlags>()
      const given = Object.keys(answerFlags).map((key) => `--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`)
      if (given.length > 0) {
        throw new UsageError(`present inspect: only --notify-verifier applies, not ${given.join(', ')}`)
      }
      const request = await withWallet(io, program.opts<WalletFlags>(), (wallet, { level, requestUriPost, scopes }) =>
        inspectRequest(io, wallet.presentation, uri, Boolean(notifyVerifier), level, requestUriPost, scopes),
      )
      io.stdout(toJson(request))
    })

  registerDcApi(present, program, io)
}
