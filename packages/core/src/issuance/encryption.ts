import { IssuanceError } from '../errors.js'
import type { ExchangeRecorder } from '../exchanges/recorder.js'
import type { Finding } from '../findings.js'
import {
  CONTENT_ENCRYPTIONS,
  type ContentEncryption,
  decryptJwe,
  encryptJwe,
  generateEncryptionKey,
  isP256PublicJwk,
  type P256PublicJwk,
} from './jwe.js'

/** The encryption parameters of OpenID4VCI 1.0 issuer metadata (§12.2.4), as medusa reads them. */
interface EncryptionMetadata {
  credential_endpoint?: unknown
  credential_request_encryption?: {
    jwks?: { keys?: unknown }
    enc_values_supported?: unknown
    encryption_required?: unknown
  }
  credential_response_encryption?: {
    alg_values_supported?: unknown
    enc_values_supported?: unknown
    encryption_required?: unknown
  }
}

/** What the credential requests of one issuance encrypt (OpenID4VCI 1.0 §8.2, §10). */
export interface EncryptionPlan {
  credentialEndpoint: string
  /** The issuer key and `enc` the credential request is encrypted to. */
  request: { jwk: P256PublicJwk & { kid: string }; enc: ContentEncryption }
  /** The `enc` the issuer is asked to encrypt the credential response with; absent when only the request is. */
  response?: { enc: ContentEncryption }
}

const fail = (message: string) => new IssuanceError(message, undefined)

// The first `enc` medusa supports among the issuer's, in medusa's order of preference.
function chooseEnc(supported: unknown, what: string): ContentEncryption {
  const values = Array.isArray(supported) ? supported : []
  const enc = CONTENT_ENCRYPTIONS.find((candidate) => values.includes(candidate))
  if (!enc) {
    throw fail(
      `The issuer's ${what} supports none of the enc values medusa encrypts with (${CONTENT_ENCRYPTIONS.join(', ')})`,
    )
  }
  return enc
}

/**
 * Chooses how to encrypt the credential request from the issuer's metadata. The response is encrypted when `encrypt`
 * asks for it or the issuer requires it; the request is then encrypted too, as §8.2 requires, and also when the issuer
 * requires it on its own. Undefined when nothing is encrypted. Throws IssuanceError when the issuer's metadata does
 * not allow what is needed: medusa encrypts with ECDH-ES on P-256 and A256GCM or A128GCM, and compresses nothing.
 */
export function planEncryption(credentialIssuer: unknown, encrypt: boolean): EncryptionPlan | undefined {
  const metadata = credentialIssuer as EncryptionMetadata
  const requestMetadata = metadata.credential_request_encryption
  const responseMetadata = metadata.credential_response_encryption
  const encryptResponse = encrypt || responseMetadata?.encryption_required === true
  if (!encryptResponse && requestMetadata?.encryption_required !== true) return undefined

  if (encryptResponse && !responseMetadata) {
    throw fail('Encryption was asked for, but the issuer advertises no credential_response_encryption')
  }
  if (!requestMetadata) {
    throw fail(
      'The credential response must be encrypted, but the issuer advertises no credential_request_encryption: an encrypted response needs an encrypted request (OpenID4VCI 1.0 §8.2)',
    )
  }
  if (typeof metadata.credential_endpoint !== 'string') throw fail('The issuer metadata has no credential_endpoint')

  const keys: unknown[] = Array.isArray(requestMetadata.jwks?.keys) ? requestMetadata.jwks.keys : []
  const jwk = keys.find(
    (key): key is P256PublicJwk & { kid: string } =>
      isP256PublicJwk(key) &&
      typeof (key as { kid?: unknown }).kid === 'string' &&
      (key as { alg?: unknown }).alg === 'ECDH-ES' &&
      [undefined, 'enc'].includes((key as { use?: unknown }).use as string | undefined),
  )
  if (!jwk) {
    throw fail(
      "The issuer's credential_request_encryption has no key medusa can encrypt to: a P-256 JWK with a kid and alg ECDH-ES",
    )
  }
  const plan: EncryptionPlan = {
    credentialEndpoint: metadata.credential_endpoint,
    request: { jwk, enc: chooseEnc(requestMetadata.enc_values_supported, 'credential_request_encryption') },
  }
  if (!encryptResponse || !responseMetadata) return plan

  const algs = Array.isArray(responseMetadata.alg_values_supported) ? responseMetadata.alg_values_supported : []
  if (!algs.includes('ECDH-ES')) {
    throw fail("The issuer's credential_response_encryption does not support ECDH-ES, the only alg medusa decrypts")
  }
  return {
    ...plan,
    response: { enc: chooseEnc(responseMetadata.enc_values_supported, 'credential_response_encryption') },
  }
}

/**
 * The resolved offer without the issuer's encryption parameters, for Credo's credential request: Credo 0.8 encrypts the
 * request, and asks for an encrypted response, by itself when they require it, and medusa's fetch layer would encrypt
 * the result once more. medusa's own plan (`planEncryption`), the log and the findings read the metadata as received.
 */
export function withoutEncryptionMetadata<
  Offer extends {
    metadata: {
      credentialIssuer: { credential_request_encryption?: unknown; credential_response_encryption?: unknown }
    }
  },
>(offer: Offer): Offer {
  const {
    credential_request_encryption: _request,
    credential_response_encryption: _response,
    ...credentialIssuer
  } = offer.metadata.credentialIssuer
  return { ...offer, metadata: { ...offer.metadata, credentialIssuer } }
}

/**
 * The wallet's fetch, encrypting the credential requests made during `during` and decrypting their responses, so
 * Credo, told of no encryption (`withoutEncryptionMetadata`), still reads plain JSON. It wraps the recorder's fetch: the exchange log
 * keeps the JWEs as sent and received, with their plaintext beside them. A response that breaks the encryption medusa
 * asked for, but can still be read (in clear, or under another `enc` or `kid`), is an `error` finding of area
 * `issuance` and is read all the same: only strict mode refuses it (`issuance.ts`). One that cannot be decrypted
 * fails with IssuanceError.
 */
export interface CredentialEncryption {
  readonly fetch: typeof globalThis.fetch
  /** Runs `task`, encrypting as `plan` says; nothing is encrypted without a plan. One task at a time. */
  during<T>(plan: EncryptionPlan | undefined, task: () => Promise<T>): Promise<T>
}

type FetchInput = Parameters<typeof globalThis.fetch>[0]

const RESPONSE_SPEC = 'OpenID4VCI 1.0 §8.2, §10'

const responseFinding = (code: string, message: string): Finding => ({
  code: `vci.credential_response.${code}`,
  severity: 'error',
  message,
  spec: RESPONSE_SPEC,
  area: 'issuance',
})

const urlOf = (input: FetchInput) => (input instanceof Request ? input.url : input instanceof URL ? input.href : input)
const mediaType = (response: Response) => response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()

export function createCredentialEncryption(recorder: ExchangeRecorder): CredentialEncryption {
  let active: EncryptionPlan | undefined

  async function encrypted(plan: EncryptionPlan, input: FetchInput, init: RequestInit): Promise<Response> {
    if (typeof init.body !== 'string') throw fail('medusa could not read the credential request to encrypt it')
    const request = JSON.parse(init.body) as Record<string, unknown>
    // A key of its own for each credential request, gone with it.
    const responseKey = plan.response && {
      ...(await generateEncryptionKey()),
      kid: crypto.randomUUID(),
      enc: plan.response.enc,
    }
    if (responseKey) {
      request.credential_response_encryption = {
        jwk: { ...responseKey.publicJwk, alg: 'ECDH-ES', use: 'enc', kid: responseKey.kid },
        enc: responseKey.enc,
      }
    }
    const plaintext = JSON.stringify(request)
    const headers = new Headers(init.headers)
    headers.set('content-type', 'application/jwt')
    const sent: RequestInit = {
      ...init,
      headers,
      body: await encryptJwe(plaintext, plan.request.jwk, plan.request.enc, { kid: plan.request.jwk.kid }),
    }

    let response: Response
    try {
      response = await recorder.fetch(input, sent)
    } finally {
      recorder.reveal(sent, { request: plaintext })
    }
    // Error responses are never encrypted (§8.3.1.2).
    if (!responseKey || !response.ok) return response
    if (mediaType(response) !== 'application/jwt') {
      recorder.report(
        responseFinding(
          'not_encrypted',
          `medusa asked for an encrypted credential response, but the issuer answered in clear (${response.headers.get('content-type') ?? 'no content type'})`,
        ),
      )
      return response
    }

    let decrypted: Awaited<ReturnType<typeof decryptJwe>>
    try {
      decrypted = await decryptJwe(await response.text(), responseKey.privateKey)
    } catch (cause) {
      const reason = cause instanceof Error ? cause.message : String(cause)
      throw new IssuanceError(`Could not decrypt the credential response: ${reason}`, undefined, { cause })
    }
    recorder.reveal(sent, { response: decrypted.plaintext })
    if (decrypted.header.enc !== responseKey.enc) {
      recorder.report(
        responseFinding(
          'enc_mismatch',
          `the credential response is encrypted with ${String(decrypted.header.enc)}, not ${responseKey.enc} as asked`,
        ),
      )
    }
    if (decrypted.header.kid !== responseKey.kid) {
      recorder.report(
        responseFinding(
          'kid_mismatch',
          `the credential response JWE names kid ${String(decrypted.header.kid)}, not the key medusa sent`,
        ),
      )
    }
    const answered = new Headers(response.headers)
    answered.set('content-type', 'application/json')
    answered.delete('content-length')
    return new Response(decrypted.plaintext, {
      status: response.status,
      statusText: response.statusText,
      headers: answered,
    })
  }

  const fetch = (async (input, init) => {
    const plan = active
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
    if (!plan || method !== 'POST' || urlOf(input) !== plan.credentialEndpoint) return recorder.fetch(input, init)
    return encrypted(plan, input, init ?? {})
  }) as typeof globalThis.fetch

  return {
    fetch,

    async during(plan, task) {
      active = plan
      try {
        return await task()
      } finally {
        active = undefined
      }
    },
  }
}
