import {
  type ClaimPath,
  type DeclineResult,
  defaultPresentationChoice,
  describeVerifierTrust,
  type ExchangeLog,
  type ExchangeProfiles,
  type FindingSeverity,
  NoMatchingCredentialError,
  PRESENTATION_ERROR_CODES,
  type Presentation,
  type PresentationChoice,
  type PresentationErrorCode,
  type PresentationResult,
  type RequestUriPostOptions,
  type ResolvedPresentationRequest,
} from '@medusa-wallet/core'
import { type Command, Option } from 'commander'
import type { Io } from '../io.js'
import { findingLines, loggedExchange, toJson } from '../output.js'
import { exchangeProfiles, profileNote } from '../profiles.js'
import { UsageError, type WalletFlags, withWallet } from '../wallet.js'
import { registerDcApi } from './dc-api.js'

export interface PresentFlags {
  /** `--credential <query>=<credential-id>`, repeatable. */
  credential?: string[]
  /** `--disclose <query>=<path>`, repeatable. */
  disclose?: string[]
  notifyVerifier?: boolean
  decline?: boolean
  error?: PresentationErrorCode
  errorDescription?: string
}

/** What `present` does with a resolved request: present (with a choice, or core's default), or decline. */
export type PresentAction =
  | { action: 'present'; credentials: Map<string, string>; disclose: Map<string, ClaimPath[]> }
  | { action: 'decline'; error?: PresentationErrorCode; errorDescription?: string }

const repeatable = (value: string, previous: string[] | undefined) => [...(previous ?? []), value]

/** Splits `<query>=<value>` at the first `=`. Throws UsageError when either side is empty. */
export function parseAssignment(flag: string, value: string): [string, string] {
  const separator = value.indexOf('=')
  if (separator <= 0 || separator === value.length - 1) {
    throw new UsageError(`${flag} ${value}: give <query>=<${flag === '--credential' ? 'credential-id' : 'path'}>`)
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
    if (flags.credential || flags.disclose) {
      throw new UsageError('present: --decline sends no credential; drop --credential and --disclose')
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
  const credentials = new Map<string, string>()
  for (const value of flags.credential ?? []) {
    const [queryId, credentialId] = parseAssignment('--credential', value)
    if (credentials.has(queryId)) throw new UsageError(`present: --credential names the query ${queryId} twice`)
    credentials.set(queryId, credentialId)
  }
  const disclose = new Map<string, ClaimPath[]>()
  for (const value of flags.disclose ?? []) {
    const [queryId, path] = parseAssignment('--disclose', value)
    disclose.set(queryId, [...(disclose.get(queryId) ?? []), parseClaimPath(path)])
  }
  return { action: 'present', credentials, disclose }
}

/**
 * The choice to present, from core's default (`defaultPresentationChoice`) with what the flags override per query:
 * `--credential` picks the credential, `--disclose` replaces the claims to disclose (otherwise the chosen candidate's
 * minimum). A query named by `--disclose` alone keeps the default credential, else its first candidate. Undefined
 * without overrides, so that core applies the default itself and reports a request nothing satisfies. Whether the
 * choice is one the request accepts is core's to check; a query the request does not have is a UsageError.
 */
export function buildChoice(
  request: ResolvedPresentationRequest,
  overrides: { credentials: Map<string, string>; disclose: Map<string, ClaimPath[]> },
): PresentationChoice | undefined {
  const named = [...new Set([...overrides.credentials.keys(), ...overrides.disclose.keys()])]
  if (named.length === 0) return undefined
  const known = request.queries.map(({ id }) => id)
  for (const queryId of named) {
    if (!known.includes(queryId)) {
      throw new UsageError(`present: the request has no query ${queryId} (it has ${known.join(', ') || 'none'})`)
    }
  }

  let base: PresentationChoice
  try {
    base = defaultPresentationChoice(request)
  } catch (error) {
    // The flags may answer what the default cannot, e.g. another option of a credential set.
    if (!(error instanceof NoMatchingCredentialError)) throw error
    base = { credentials: {} }
  }

  const credentials = { ...base.credentials }
  for (const queryId of named) {
    const candidates = request.matches[queryId] ?? []
    const credentialId =
      overrides.credentials.get(queryId) ?? base.credentials[queryId]?.credentialId ?? candidates[0]?.credentialId
    if (credentialId === undefined) {
      throw new UsageError(`present: no credential in the wallet satisfies the query ${queryId}; give --credential`)
    }
    const disclosedPaths =
      overrides.disclose.get(queryId) ??
      candidates.find((candidate) => candidate.credentialId === credentialId)?.disclosedPaths
    credentials[queryId] = { credentialId, ...(disclosedPaths && { disclosedPaths }) }
  }
  return { credentials }
}

const NONCE_CHECKS = {
  match: 'came back',
  missing: 'missing from the Request Object',
  mismatch: 'came back as another value',
  not_sent: 'not sent',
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
 * for `request_uri_method=post`, then each finding of the request from `level` up.
 */
export function verifierNote(request: ResolvedPresentationRequest, level: FindingSeverity = 'warning'): string {
  const { clientId, clientIdPrefix, trust } = request.verifier
  return `verifier: ${clientId} (${clientIdPrefix}): ${describeVerifierTrust(trust)}\n${requestUriPostNote(request)}${findingLines(request.findings, level)}`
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
): Promise<PresentationResult | DeclineResult> {
  const request = await presentation.resolveRequest(uri, { notifyVerifier, ...(requestUriPost && { requestUriPost }) })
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
): Promise<(PresentationResult | DeclineResult) & { profiles?: ExchangeProfiles }> {
  let answered: PresentationResult | DeclineResult
  try {
    answered = await answerRequest(io, wallet.presentation, uri, action, notifyVerifier, level, requestUriPost)
  } catch (error) {
    const logged = error instanceof Error ? loggedExchange(error) : undefined
    io.stderr(profileNote(await exchangeProfiles(wallet.exchanges, logged)))
    throw error
  }
  const profiles = await exchangeProfiles(wallet.exchanges, answered.exchangeId)
  io.stderr(profileNote(profiles))
  return { ...answered, ...(profiles && { profiles }) }
}

/** `present inspect`: resolves the request and reports its verifier, without answering it. */
export async function inspectRequest(
  io: Io,
  presentation: Presentation,
  uri: string,
  notifyVerifier: boolean,
  level: FindingSeverity = 'warning',
  requestUriPost?: RequestUriPostOptions,
): Promise<ResolvedPresentationRequest> {
  const request = await presentation.resolveRequest(uri, { notifyVerifier, ...(requestUriPost && { requestUriPost }) })
  io.stderr(verifierNote(request, level))
  return request
}

export function registerPresent(program: Command, io: Io): void {
  const present = program
    .command('present')
    .description('answer an OpenID4VP authorization request: present credentials (DCQL), or decline')
    .argument('<request>', 'authorization request URI (openid4vp://, haip-vp://, https://...)')
    .option(
      '--credential <query=credential-id>',
      'answer the query with this credential (repeatable; default the first candidate)',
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
      const result = await withWallet(io, program.opts<WalletFlags>(), (wallet, { level, requestUriPost }) =>
        answerAndProfile(io, wallet, uri, action, Boolean(flags.notifyVerifier), level, requestUriPost),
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
      const request = await withWallet(io, program.opts<WalletFlags>(), (wallet, { level, requestUriPost }) =>
        inspectRequest(io, wallet.presentation, uri, Boolean(notifyVerifier), level, requestUriPost),
      )
      io.stdout(toJson(request))
    })

  registerDcApi(present, program, io)
}
