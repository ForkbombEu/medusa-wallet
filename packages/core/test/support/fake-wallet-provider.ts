import type { FakeIssuer } from './fake-issuer.js'

export const FAKE_WALLET_PROVIDER = 'https://wallet-provider.medusa.test/key-attestation/jwk-set'

const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')

export interface AttestationRequest {
  jwkSet: { keys: Record<string, unknown>[] }
  nonce?: string
}

/**
 * A `key-attestation+jwt` as the EUDI wallet provider answers it, for the keys and nonce it was sent. Its signature is
 * made up, and it has no x5c: the wallet reports both, and sends it all the same.
 */
export function attest(
  { jwkSet, nonce }: AttestationRequest,
  { header = {}, payload = {} }: { header?: Record<string, unknown>; payload?: Record<string, unknown> } = {},
): string {
  const now = Math.floor(Date.now() / 1000)
  return [
    encode({ typ: 'key-attestation+jwt', alg: 'ES256', ...header }),
    encode({
      iat: now,
      exp: now + 3600,
      attested_keys: jwkSet.keys,
      key_storage: ['iso_18045_high'],
      user_authentication: ['iso_18045_high'],
      ...(nonce !== undefined && { nonce }),
      ...payload,
    }),
    'c2lnbmF0dXJl',
  ].join('.')
}

/** Has the fake issuer's fetch answer as a wallet provider too; `requests` collects what the provider was sent. */
export function addWalletProvider(
  issuer: FakeIssuer,
  answer: (request: AttestationRequest) => Response | Promise<Response> = (request) =>
    Response.json({ keyAttestation: attest(request) }),
): AttestationRequest[] {
  const requests: AttestationRequest[] = []
  issuer.routes[FAKE_WALLET_PROVIDER] = async (request) => {
    const body = (await request.json()) as AttestationRequest
    requests.push(body)
    return answer(body)
  }
  return requests
}
