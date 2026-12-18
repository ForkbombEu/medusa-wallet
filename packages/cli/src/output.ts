import {
  describeIssuerTrust,
  type Finding,
  type FindingSeverity,
  formatFinding,
  IssuanceError,
  type IssuerTrust,
  isFindingShown,
  NoMatchingCredentialError,
  OfferResolutionError,
  PresentationError,
  PresentationRequestError,
  StatusCheckError,
  StrictModeError,
  UnsupportedCredentialError,
} from '@medusa-wallet/core'

// mdoc claims can hold CBOR bytes, maps and big integers; render them as plain JSON.
function toJsonValue(_key: string, value: unknown): unknown {
  if (value instanceof Uint8Array) return Buffer.from(value).toString('base64url')
  if (value instanceof Map) return Object.fromEntries(value)
  if (typeof value === 'bigint') return value.toString()
  return value
}

export const toJson = (value: unknown): string => `${JSON.stringify(value, toJsonValue, 2)}\n`

/**
 * The stderr lines of the findings the user is shown, those from `level` up, one per finding:
 * `<severity>: <area>: <message> [<code>] (<spec>)`. Every finding stays in the exchange log, shown or not.
 */
export const findingLines = (findings: readonly Finding[], level: FindingSeverity): string =>
  findings
    .filter((finding) => isFindingShown(finding, level))
    .map((finding) => `${formatFinding(finding)}\n`)
    .join('')

/**
 * The stderr line with what the issuer's federation trust chain says of it, report only; the exchange holds the chain,
 * the federation requests and the `trust` findings (a metadata difference among them).
 */
export function trustNote(trust: IssuerTrust, exchangeId: string): string {
  return `trust: ${describeIssuerTrust(trust)} (exchanges show ${exchangeId})\n`
}

/**
 * The stderr line that sums up the issuer assessment of a resolved offer: how many findings of each severity, and how
 * many documents it fetched. Each finding from `level` up follows on a line of its own (`findingLines`).
 */
export function assessmentNote(findings: readonly Finding[], documents: number): string {
  const count = (severity: Finding['severity']) => findings.filter((finding) => finding.severity === severity).length
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`
  return `assessment: ${plural(count('error'), 'error')}, ${plural(count('warning'), 'warning')}, ${count('info')} info, in ${plural(documents, 'document')} fetched\n`
}

/**
 * The findings a failed issuance, import or request resolution carries, from `level` up: what the issuer assessment
 * and the flow found before the failure (`OfferResolutionError`, `IssuanceError`), what is wrong with a credential
 * that cannot be imported (`UnsupportedCredentialError`), what the request was found with before its resolution
 * failed (`PresentationRequestError`: the verifier's trust, the Request Object, the DCQL query). Empty for any other
 * error.
 */
export function failureFindings(error: unknown, level: FindingSeverity): string {
  if (
    !(
      error instanceof OfferResolutionError ||
      error instanceof IssuanceError ||
      error instanceof UnsupportedCredentialError ||
      error instanceof PresentationRequestError
    )
  )
    return ''
  return findingLines(error.findings, level)
}

/** The exchange that logged a failure, for `exchanges show`: status checks, presentations and issuances name it. */
export function loggedExchange(error: Error): string | undefined {
  if (
    error instanceof OfferResolutionError ||
    error instanceof IssuanceError ||
    error instanceof StatusCheckError ||
    error instanceof StrictModeError ||
    error instanceof PresentationRequestError ||
    error instanceof PresentationError ||
    error instanceof NoMatchingCredentialError
  ) {
    return error.exchangeId || undefined
  }
  return undefined
}

/**
 * The OpenID4VP 1.0 §8.5 error code of a presentation failure, as the exchange log keeps it (`ExchangeError.code`):
 * the `errorCode` the failure maps to, or, when the verifier refused the response, the `error` its answer carries.
 */
export function errorCode(error: Error): string | undefined {
  if (error instanceof PresentationRequestError || error instanceof NoMatchingCredentialError) return error.errorCode
  // A request strict mode refused: the code it maps to (`strictErrorCode`); none for a status refusal.
  if (error instanceof StrictModeError) return error.errorCode
  if (!(error instanceof PresentationError)) return undefined
  if (error.errorCode) return error.errorCode
  const body = error.response?.body
  return typeof body === 'object' && body !== null && typeof body.error === 'string' ? body.error : undefined
}

/** The stderr line of a failure: its name, its error code when it has one, its message, and its exchange. */
export function errorLine(error: Error): string {
  const code = errorCode(error)
  const logged = loggedExchange(error)
  return `error: ${error.name}${code ? ` [${code}]` : ''}: ${error.message}${logged ? ` (exchanges show ${logged})` : ''}\n`
}

/**
 * What a presentation failure carries beyond its message, as JSON for stderr (a request strict mode refused
 * included): the OpenID4VP 1.0 §8.5 `errorCode` it maps to, the answer it got (`response`: the verifier's, or the `request_uri` fetch's), and the Error Response sent
 * to the verifier with `--notify-verifier` (`sentErrorResponse`). Empty for any other error, or when there is none.
 */
export function presentationFailureDetail(error: Error): string {
  if (
    !(
      error instanceof PresentationRequestError ||
      error instanceof PresentationError ||
      error instanceof NoMatchingCredentialError ||
      error instanceof StrictModeError
    )
  ) {
    return ''
  }
  const response =
    error instanceof NoMatchingCredentialError || error instanceof StrictModeError ? undefined : error.response
  const detail = {
    ...(error.errorCode && { errorCode: error.errorCode }),
    ...(response !== undefined && { response }),
    ...(error.sentErrorResponse && { sentErrorResponse: error.sentErrorResponse }),
  }
  return Object.keys(detail).length > 0 ? toJson(detail) : ''
}
