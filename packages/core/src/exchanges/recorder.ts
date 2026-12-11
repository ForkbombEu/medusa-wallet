import type { Finding } from '../findings.js'
import { describeRequest, describeResponse, fetchErrorMessage } from './http.js'
import type { Exchange, ExchangeError, ExchangeKind, ExchangeStep, ExchangeStepName } from './types.js'

/**
 * Records what the wallet's fetch sends and receives into the exchange that is running. One recorder per agent.
 *
 * Exchanges run one at a time (`record` is a promise-chain mutex), so every request made while one runs belongs to
 * it: concurrent issuances wait for each other instead of mixing their messages.
 */
export interface ExchangeRecorder {
  /** Wraps the platform's fetch; requests made while no exchange runs pass through unrecorded. */
  readonly fetch: typeof globalThis.fetch
  /** Runs `task` once every earlier exchange is done, recording its requests into `exchange`. */
  record<T>(exchange: Exchange, task: () => Promise<T>): Promise<T>
  /**
   * Inside `record`: requests made during `task` go to the step `name`, appended to the last step when it has the
   * same name. A failing `task` leaves its error on the step.
   */
  step<T>(name: ExchangeStepName, task: () => Promise<T>): Promise<T>
  /**
   * Adds the plaintext of encrypted bodies to the message `fetch` recorded for `init`, the RequestInit it was called
   * with. Does nothing for a request that was not recorded.
   */
  reveal(init: RequestInit, plaintext: { request?: string; response?: string }): void
  /**
   * Inside `record`: adds findings to the running exchange, each in the step that runs unless it names its own.
   * Returns them as added. Outside `record` it adds nothing and returns them without a step.
   */
  report(...findings: Finding[]): Finding[]
}

const now = () => new Date().toISOString()
const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))
export function newExchange(kind: ExchangeKind, fields: Partial<Exchange> = {}): Exchange {
  return {
    id: crypto.randomUUID(),
    kind,
    status: 'pending',
    startedAt: now(),
    credentialIds: [],
    findings: [],
    steps: [],
    ...fields,
  }
}

// Plain JSON, so it survives storage; whatever does not serialize is dropped.
function plainJson(value: unknown): unknown {
  try {
    const json = JSON.stringify(value)
    return json === undefined ? undefined : JSON.parse(json)
  } catch {
    return undefined
  }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

// The OpenID4VP 1.0 §8.5 code of a presentation failure, or the `error` of the verifier's refusal.
function codeOf(error: Error): string | undefined {
  const { errorCode, response } = error as { errorCode?: unknown; response?: unknown }
  if (typeof errorCode === 'string') return errorCode
  if (error.name !== 'PresentationError' || !isObject(response) || !isObject(response.body)) return undefined
  return typeof response.body.error === 'string' ? response.body.error : undefined
}

export function toExchangeError(error: unknown): ExchangeError {
  if (!(error instanceof Error)) return { name: 'Error', message: errorMessage(error) }
  const carried = error as { response?: unknown; txCode?: unknown }
  const detail = plainJson(carried.response ?? carried.txCode)
  const code = codeOf(error)
  return {
    name: error.name,
    message: error.message,
    ...(detail !== undefined && { detail }),
    ...(code !== undefined && { code }),
  }
}

/** Marks `exchange` finished, with the error that ended it if any. */
export function settle(exchange: Exchange, error?: unknown): void {
  exchange.finishedAt = now()
  if (error === undefined) {
    exchange.status = 'succeeded'
    delete exchange.error
  } else {
    exchange.status = 'failed'
    exchange.error = toExchangeError(error)
  }
}

export function createExchangeRecorder(platformFetch: typeof globalThis.fetch): ExchangeRecorder {
  let queue: Promise<unknown> = Promise.resolve()
  let active: Exchange | undefined
  let current: ExchangeStep | undefined
  // The message each recorded request was sent with, by its RequestInit, for `reveal`.
  const sent = new WeakMap<RequestInit, ExchangeStep['messages'][number]>()

  // A new step, or the last one when it has the same name, so a flow split across calls keeps one step per phase.
  function enter(exchange: Exchange, name: ExchangeStepName): ExchangeStep {
    const last = exchange.steps.at(-1)
    if (last?.name === name) {
      delete last.finishedAt
      return last
    }
    const step: ExchangeStep = { name, startedAt: now(), messages: [] }
    exchange.steps.push(step)
    return step
  }

  const fetch = (async (input, init) => {
    const exchange = active
    if (!exchange) return platformFetch(input, init)
    const step = current ?? enter(exchange, 'other')
    const message: ExchangeStep['messages'][number] = { request: await describeRequest(input, init) }
    step.messages.push(message)
    if (init) sent.set(init, message)
    try {
      const response = await platformFetch(input, init)
      message.response = await describeResponse(response)
      return response
    } catch (error) {
      message.error = { message: fetchErrorMessage(error), at: now() }
      throw error
    } finally {
      if (step !== current) step.finishedAt = now()
    }
  }) as typeof globalThis.fetch

  return {
    fetch,

    record(exchange, task) {
      const run = queue.then(async () => {
        active = exchange
        try {
          return await task()
        } finally {
          active = undefined
          current = undefined
        }
      })
      queue = run.catch(() => undefined)
      return run
    },

    async step(name, task) {
      if (!active) throw new Error('ExchangeRecorder.step runs only inside record')
      const outer = current
      const step = enter(active, name)
      current = step
      try {
        return await task()
      } catch (error) {
        step.error = { name: error instanceof Error ? error.name : 'Error', message: errorMessage(error) }
        throw error
      } finally {
        step.finishedAt = now()
        current = outer
      }
    },

    report(...findings) {
      const exchange = active
      if (!exchange) return findings
      const added = findings.map((finding) =>
        finding.step !== undefined || current === undefined ? finding : { ...finding, step: current.name },
      )
      exchange.findings.push(...added)
      return added
    },

    reveal(init, plaintext) {
      const message = sent.get(init)
      if (!message) return
      if (plaintext.request !== undefined) message.request.plaintext = plaintext.request
      if (plaintext.response !== undefined && message.response) message.response.plaintext = plaintext.response
    },
  }
}
