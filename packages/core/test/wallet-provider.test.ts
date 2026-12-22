import { Kms } from '@credo-ts/core'
import { describe, expect, it } from 'vitest'
import { IssuanceError, walletProviderUrlProblem } from '../src/index.js'
import { requestKeyAttestation } from '../src/keys/wallet-provider.js'
import { type AttestationRequest, attest, FAKE_WALLET_PROVIDER } from './support/fake-wallet-provider.js'

const JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: '2sasAI_nURiuRXeDn6KWiddbw51FP9P4jvo64K8ehak',
  y: 'D0QN3AQ9RNC1kv2n6ZPEODKchfUdxRx7lQT6799EUDk',
} as const

function holderKey(): Kms.PublicJwk {
  const key = Kms.PublicJwk.fromPublicJwk(JWK)
  key.keyId = 'kms-key-1'
  return key
}

describe('requestKeyAttestation', () => {
  function ask(
    answer: (request: AttestationRequest) => Response | Promise<Response>,
    options: { nonce?: string; timeoutMs?: number } = {},
  ) {
    const sent: { url: string; init: RequestInit }[] = []
    const { nonce, ...rest } = options
    const attempt = requestKeyAttestation(
      {
        url: FAKE_WALLET_PROVIDER,
        fetch: (async (url: string, init: RequestInit) => {
          sent.push({ url, init })
          return answer(JSON.parse(String(init.body)) as AttestationRequest)
        }) as typeof globalThis.fetch,
        ...rest,
      },
      { holderKey: holderKey(), nonce },
    )
    return { attempt, sent }
  }

  it('sends the public key under its KMS key id, and nothing else', async () => {
    const { attempt, sent } = ask((request) => Response.json({ keyAttestation: attest(request) }))

    await expect(attempt).resolves.toMatch(/^ey/)
    expect(sent).toHaveLength(1)
    expect(sent[0]?.url).toBe(FAKE_WALLET_PROVIDER)
    expect(sent[0]?.init).toMatchObject({
      method: 'POST',
      headers: { accept: 'application/json', 'content-type': 'application/json' },
    })
    expect(JSON.parse(String(sent[0]?.init.body))).toEqual({ jwkSet: { keys: [{ ...JWK, kid: 'kms-key-1' }] } })
  })

  it('sends the nonce when there is one', async () => {
    const { attempt, sent } = ask((request) => Response.json({ keyAttestation: attest(request) }), { nonce: 'n-1' })

    await expect(attempt).resolves.toMatch(/^ey/)
    expect(JSON.parse(String(sent[0]?.init.body))).toMatchObject({ nonce: 'n-1' })
  })

  const answering =
    (changes: Parameters<typeof attest>[1]): ((request: AttestationRequest) => Response) =>
    (request) =>
      Response.json({ keyAttestation: attest(request, changes) })
  const past = Math.floor(Date.now() / 1000) - 60

  it.each<[string, (request: AttestationRequest) => Response, string, string?]>([
    ['an HTTP error', () => Response.json({ error: 'busy' }, { status: 503 }), 'HTTP 503'],
    ['a body that is not JSON', () => new Response('<html>'), 'not JSON with a keyAttestation'],
    ['JSON without the attestation', () => Response.json({}), 'not JSON with a keyAttestation'],
    ['an attestation that is not a JWT', () => Response.json({ keyAttestation: 'nope' }), 'it is not a JWT'],
    ['another typ', answering({ header: { typ: 'JWT' } }), 'its typ is JWT, not key-attestation+jwt'],
    ['no iat', answering({ payload: { iat: undefined } }), 'it has no iat'],
    ['no exp, for a jwt proof', answering({ payload: { exp: undefined } }), 'it has no exp'],
    ['an expired attestation', answering({ payload: { exp: past } }), 'it is expired'],
    ['no attested key', answering({ payload: { attested_keys: [] } }), 'it attests 0 keys, not the one sent'],
    ['two attested keys', answering({ payload: { attested_keys: [JWK, JWK] } }), 'it attests 2 keys, not the one sent'],
    ['another key', answering({ payload: { attested_keys: [{ ...JWK, kid: 'kms-key-1', x: 'AA' }] } }), 'another key'],
    ['the key without its kid', answering({ payload: { attested_keys: [JWK] } }), 'under another kid'],
    ['a nonce not asked for', answering({ payload: { nonce: 'n-2' } }), 'it carries a nonce, though none was sent'],
    ['another nonce', answering({ payload: { nonce: 'n-2' } }), 'it does not carry the nonce sent', 'n-1'],
    ['no nonce', answering({ payload: { nonce: undefined } }), 'it does not carry the nonce sent', 'n-1'],
  ])('refuses %s, naming the provider', async (_name, answer, reason, nonce) => {
    const { attempt } = ask(answer, nonce === undefined ? {} : { nonce })

    const error = await attempt.catch((thrown: unknown) => thrown)
    expect(error).toBeInstanceOf(IssuanceError)
    expect((error as Error).message).toContain(
      `The wallet provider ${FAKE_WALLET_PROVIDER} gave no usable key attestation: `,
    )
    expect((error as Error).message).toContain(reason)
  })

  it('keeps what the provider answered in the error', async () => {
    const { attempt } = ask(() => Response.json({ error: 'busy' }, { status: 503 }))

    await expect(attempt).rejects.toMatchObject({ response: { error: 'busy' } })
  })

  it('reports every problem of a wrong answer at once', async () => {
    const { attempt } = ask(answering({ header: { typ: 'JWT' }, payload: { exp: past, attested_keys: [] } }))

    await expect(attempt).rejects.toThrow(
      'its typ is JWT, not key-attestation+jwt; it is expired; it attests 0 keys, not the one sent',
    )
  })

  it('accepts an attestation proof without exp, which is optional there', async () => {
    const { attempt } = ask(answering({ payload: { exp: undefined } }), { nonce: 'n-1' })

    await expect(attempt).resolves.toMatch(/^ey/)
  })

  it('says when the provider cannot be reached, and why', async () => {
    const { attempt } = ask(() => {
      throw new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND') })
    })

    await expect(attempt).rejects.toThrow('fetch failed: getaddrinfo ENOTFOUND')
  })

  it('gives up on a provider that does not answer in time', async () => {
    const attempt = requestKeyAttestation(
      {
        url: FAKE_WALLET_PROVIDER,
        timeoutMs: 20,
        fetch: ((_url: string, init: RequestInit) =>
          new Promise((_resolve, reject) => {
            init.signal?.addEventListener('abort', () => reject(init.signal?.reason))
          })) as typeof globalThis.fetch,
      },
      { holderKey: holderKey() },
    )

    await expect(attempt).rejects.toThrow('no answer within 20 ms')
  })
})

describe('walletProviderUrlProblem', () => {
  it.each([
    ['https://provider.example/key-attestation/jwk-set', {}, undefined],
    ['http://localhost:8080/jwk-set', { allowInsecureHttp: true }, undefined],
    ['http://localhost:8080/jwk-set', {}, 'http://localhost:8080/jwk-set is not an https URL'],
    ['ftp://provider.example/', { allowInsecureHttp: true }, 'ftp://provider.example/ is not an https URL'],
    ['provider', {}, 'provider is not a URL'],
    ['https://user:secret@provider.example/', {}, 'the wallet provider URL holds credentials'],
    ['https://provider.example/#set', {}, 'https://provider.example/#set has a fragment'],
  ])('%s with %o: %s', (url, options, problem) => {
    expect(walletProviderUrlProblem(url, options)).toBe(problem)
  })
})
