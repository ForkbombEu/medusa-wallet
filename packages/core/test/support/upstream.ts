/**
 * Tells a failure of capture-wallet's hosting (its gateway answers 502, a connection drops, nothing answers in time)
 * from a failure of medusa, for the e2e project to retry the first and never the second. See Retries in
 * docs/testing-against-capture-wallet.md.
 */

/** What an error shows of itself, thrown or as Vitest serialized it. */
interface ErrorLike {
  name?: string
  message?: string
  code?: unknown
  status?: unknown
  cause?: unknown
  response?: unknown
}

// How the harness ("HTTP 502"), Credo ("response with status 502") and the gateway's own error page, which some of
// their errors quote, name the status.
const GATEWAY_STATUS = /\b(?:HTTP|status(?: code)?|Error code) (50[234])\b/
const GATEWAY_PAGE = /\b(50[234]):? (?:Bad gateway|Service (?:Temporarily )?Unavailable|Gateway time-?out)/i
const CONNECTION = /\b(ECONNRESET|ECONNREFUSED|UND_ERR_SOCKET|UND_ERR_(?:CONNECT|HEADERS|BODY)_TIMEOUT)\b/
const FETCH_FAILED = /\bfetch failed\b/
// Vitest's own: the test's time ran out, or what `expect.poll` asks for did not answer in its own.
const TIMEOUT = /^(?:Test timed out in \d+ms|expect\.poll\(\) function didn't resolve in time)/

const isObject = (value: unknown): value is ErrorLike => typeof value === 'object' && value !== null

/** The upstream failure `text` names, e.g. `HTTP 502`, or undefined. */
export function upstreamFailureIn(text: string): string | undefined {
  const status = (GATEWAY_STATUS.exec(text) ?? GATEWAY_PAGE.exec(text))?.[1]
  if (status) return `HTTP ${status}`
  return CONNECTION.exec(text)?.[1] ?? FETCH_FAILED.exec(text)?.[0]
}

/**
 * The upstream failure `error` shows, or undefined. An assertion that failed is never one, whatever it quotes: medusa
 * gave an answer, and it was wrong.
 */
export function upstreamFailure(error: unknown): string | undefined {
  if (!isObject(error) || error.name === 'AssertionError') return undefined
  const timeout = TIMEOUT.exec(error.message ?? '')?.[0]
  if (timeout) return timeout
  const found: string[] = []
  const seen = new Set<unknown>()
  for (let current: unknown = error; isObject(current) && !seen.has(current); current = current.cause) {
    seen.add(current)
    const shown = upstreamFailureIn(`${current.message ?? ''} ${current.code ?? ''}`) ?? answeredStatus(current)
    if (shown) found.push(shown)
  }
  // The cause of a failed fetch says more than "fetch failed".
  return found.find((shown) => shown !== 'fetch failed') ?? found[0]
}

// The HTTP answer medusa's errors carry: a status, or a fetch Response, possibly inside Credo's result of the request.
function answeredStatus({ response }: ErrorLike): string | undefined {
  for (
    let current: unknown = response, depth = 0;
    isObject(current) && depth < 3;
    current = current.response, depth++
  ) {
    if (typeof current.status === 'number' && [502, 503, 504].includes(current.status)) return `HTTP ${current.status}`
  }
  return undefined
}

/** What `markUpstreamFailure` appends to the message of an upstream failure. */
const MARK = '[upstream failure: '

/**
 * How the e2e project retries a test (vitest.config.ts). Vitest matches `condition` against the message of the last
 * error alone, so e2e-setup.ts marks the messages first. A function would see the whole error, but Vitest 5.1.2 drops
 * it before the tests run, and then retries every failure.
 */
export const UPSTREAM_RETRY = { count: 2, delay: 2_000, condition: /\[upstream failure: [^\n]+\]$/ }

/** Marks the message of the attempt's last error, the one Vitest reads, when it is an upstream failure. */
export function markUpstreamFailure(errors: ReadonlyArray<{ message: string }> | undefined): void {
  const error = errors?.at(-1)
  if (!error || error.message.includes(MARK)) return
  const failure = upstreamFailure(error)
  if (failure) error.message += `\n${MARK}${failure}]`
}

/**
 * Runs `request` again, twice at most, while it fails upstream: for what a test's retry does not cover, hooks and
 * collection. Only for a request that is safe to repeat. Each new attempt is printed.
 */
export async function retryUpstream<T>(what: string, request: () => Promise<T>, delay = 1_000): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await request()
    } catch (error) {
      const failure = upstreamFailure(error)
      if (!failure || attempt > 2) throw error
      // biome-ignore lint/suspicious/noConsole: a retry must be visible in the run's output.
      console.warn(`upstream retry ${attempt} of 2: ${what}: ${failure}`)
      await new Promise((resolve) => setTimeout(resolve, delay * attempt))
    }
  }
}
