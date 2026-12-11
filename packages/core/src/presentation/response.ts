import type { Exchange } from '../exchanges/types.js'
import type { VerifierResponse } from './types.js'

/* What the verifier answered to a response medusa POSTed, and what medusa sent it in clear. */

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** A verifier's HTTP answer, its JSON object or text. */
export async function verifierResponse(response: Response): Promise<VerifierResponse> {
  const text = await response.text().catch(() => '')
  let body: VerifierResponse['body'] = text.length > 0 ? text : null
  try {
    const json = JSON.parse(text) as unknown
    if (isObject(json)) body = json
  } catch {
    // Text it is.
  }
  return { status: response.status, body }
}

/**
 * Keeps the JSON medusa encrypted beside the JWE it POSTed to `responseUri`, as the exchange recorded it: the last
 * such request of the exchange.
 */
export function revealResponsePlaintext(exchange: Exchange, responseUri: string, plaintext: string): void {
  for (const step of [...exchange.steps].reverse()) {
    const message = [...step.messages]
      .reverse()
      .find(({ request }) => request.method === 'POST' && request.url === responseUri)
    if (message) {
      message.request.plaintext = plaintext
      return
    }
  }
}
