import { NativeAskar } from '@askar-ts/nodejs'
import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, Kms, LogLevel, Mdoc, MdocRecord, SdJwtVcRecord } from '@credo-ts/core'
import { agentDependencies } from '@credo-ts/node'
import { OpenId4VcModule } from '@credo-ts/openid4vc'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  FAKE_MDOC_PID_QUERY,
  FAKE_RESPONSE_URI,
  FAKE_SD_JWT_PID_QUERY,
  type FakeClientIdPrefix,
  type FakeRequestOptions,
  FakeVerifier,
} from './support/fake-verifier.js'
import { TestIssuer } from './support/test-issuer.js'

/*
 * The FakeVerifier checked against Credo's own OpenID4VP holder, independently of medusa's presentation: its requests
 * resolve under each delivery and client id prefix, and its response endpoint receives what the holder sends.
 */

let issuer: TestIssuer
let verifier: FakeVerifier
let holder: Agent<{ askar: AskarModule; openid4vc: OpenId4VcModule }>

beforeAll(async () => {
  issuer = await TestIssuer.create()
  verifier = await FakeVerifier.create()
  holder = new Agent({
    config: { logger: new ConsoleLogger(LogLevel.Off) },
    dependencies: { ...agentDependencies, fetch: verifier.fetch },
    modules: {
      askar: new AskarModule({
        askar: NativeAskar,
        store: {
          id: `holder-${crypto.randomUUID()}`,
          key: 'holder',
          database: { type: 'sqlite', config: { inMemory: true } },
        },
      }),
      openid4vc: new OpenId4VcModule(),
    },
  })
  await holder.initialize()

  // Bound to keys in the holder's KMS, named on the credential as Credo's OpenID4VCI holder does when it receives one.
  const holderKey = async () => {
    const { keyId, publicJwk } = await holder.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
    return { keyId, jwk: Kms.PublicJwk.fromPublicJwk(publicJwk) }
  }
  const sdJwtKey = await holderKey()
  const sdJwtVc = holder.sdJwtVc.fromCompact(await issuer.sdJwtVc(undefined, sdJwtKey.jwk))
  sdJwtVc.kmsKeyId = sdJwtKey.keyId
  await holder.sdJwtVc.store({ record: SdJwtVcRecord.fromSdJwtVc(sdJwtVc) })
  const mdocKey = await holderKey()
  const mdoc = Mdoc.fromBase64Url(await issuer.mdoc(undefined, { holder: mdocKey.jwk }))
  mdoc.deviceKeyId = mdocKey.keyId
  await holder.mdoc.store({ record: MdocRecord.fromMdoc(mdoc) })
})

afterAll(async () => {
  await holder.shutdown()
  await verifier.close()
  await issuer.close()
})

// The verifier certificate is self-signed: Credo needs it as a trusted certificate to verify an `x5c` request.
const resolve = (uri: string) =>
  holder.openid4vc.holder.resolveOpenId4VpAuthorizationRequest(uri, {
    trustedCertificates: [verifier.certificateBase64],
  })

async function presentWithCredo(options: FakeRequestOptions) {
  const { uri } = await verifier.request(options)
  const resolved = await resolve(uri)
  const queryResult = resolved.dcql?.queryResult
  if (!queryResult) throw new Error('the request carries no DCQL query')
  return holder.openid4vc.holder.acceptOpenId4VpAuthorizationRequest({
    authorizationRequestPayload: resolved.authorizationRequestPayload,
    dcql: { credentials: holder.openid4vc.holder.selectCredentialsForDcqlRequest(queryResult) },
  })
}

describe('fake verifier', () => {
  it.each<[NonNullable<FakeRequestOptions['delivery']>, FakeClientIdPrefix]>([
    ['plain', 'redirect_uri'],
    ['by_value', 'x509_san_dns'],
    ['by_value', 'x509_hash'],
    ['by_reference', 'x509_san_dns'],
    ['by_reference', 'x509_hash'],
    ['by_reference', 'decentralized_identifier'],
  ])('makes a %s request Credo resolves under %s', async (delivery, prefix) => {
    const { uri, payload } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      delivery,
      clientIdPrefix: prefix,
    })

    const resolved = await resolve(uri)

    expect(resolved.verifier).toEqual({ clientIdPrefix: prefix, effectiveClientId: verifier.clientId(prefix) })
    expect(resolved.authorizationRequestPayload).toMatchObject({
      nonce: payload.nonce,
      response_uri: FAKE_RESPONSE_URI,
    })
    expect(resolved.signedAuthorizationRequest === undefined).toBe(delivery === 'plain')
    expect(resolved.dcql?.queryResult.can_be_satisfied).toBe(true)
  })

  it('serves a request by reference to a POST as well, for request_uri_method=post', async () => {
    const { uri, requestObject } = await verifier.request({
      dcqlQuery: FAKE_SD_JWT_PID_QUERY,
      requestUriMethod: 'post',
    })

    const resolved = await resolve(uri)

    expect(resolved.signedAuthorizationRequest?.payload).toMatchObject({ client_id: verifier.clientId('x509_san_dns') })
    const fetched = verifier.requests.at(-1)
    expect(fetched?.method).toBe('POST')
    expect(await fetched?.text()).toBe('')
    expect(requestObject).toBeDefined()
  })

  it.each(['direct_post', 'direct_post.jwt'] as const)('receives an SD-JWT VC presentation by %s', async (mode) => {
    const result = await presentWithCredo({ dcqlQuery: FAKE_SD_JWT_PID_QUERY, responseMode: mode })

    expect(result.ok).toBe(true)
    expect(result.serverResponse?.status).toBe(200)
    const received = verifier.responses.at(-1)
    expect(received?.encrypted).toBe(mode === 'direct_post.jwt')
    expect(Object.keys(received?.payload.vp_token as object)).toEqual(['pid-sd-jwt'])
    expect(received?.payload.state).toBe(result.authorizationResponsePayload.state)
  })

  it('receives an mdoc presentation by direct_post.jwt', async () => {
    const result = await presentWithCredo({ dcqlQuery: FAKE_MDOC_PID_QUERY, responseMode: 'direct_post.jwt' })

    expect(result.ok).toBe(true)
    expect(Object.keys(verifier.responses.at(-1)?.payload.vp_token as object)).toEqual(['pid-mdoc'])
  })

  it('answers what refuse says, which Credo reports as ok: false', async () => {
    verifier.refuse(400, { error: 'invalid_request', error_description: 'refused by the test' })
    try {
      const result = await presentWithCredo({ dcqlQuery: FAKE_SD_JWT_PID_QUERY })

      expect(result.ok).toBe(false)
      expect(result.serverResponse).toEqual({
        status: 400,
        body: { error: 'invalid_request', error_description: 'refused by the test' },
      })
    } finally {
      verifier.answer = () => Response.json({})
    }
  })
})
