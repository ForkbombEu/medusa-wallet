import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { nodePlatform } from '@medusa-wallet/node'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  type Credential,
  type FindingSeverity,
  openWallet,
  PresentationError,
  type PresentationErrorCode,
  PresentationRequestError,
  type SentErrorResponse,
  StrictModeError,
  type UnsupportedPresentationFeature,
  UnsupportedPresentationRequestError,
  type Wallet,
  type WalletNonceCheck,
} from '../src/index.js'
import {
  captureWalletUrl,
  createIssuanceSession,
  createPresentationSession,
  fcafScenariosDisabled,
  getPresentationEvents,
  getPresentationSession,
  MDOC_PID_DCQL,
  type PresentationSessionOptions,
  SD_JWT_PID_DCQL,
  walletError,
} from './support/capture-wallet.js'
import { retryUpstream } from './support/upstream.js'

/*
 * OpenID4VP 1.0 against a misbehaving capture-wallet verifier: its test-only (FCAF) scenarios deliver a request that
 * is broken on purpose (`request_mutation`: JSON Pointer edits to the Request Object, its header or the outer
 * parameters; `request_behavior`: a bad signature, another key or chain, a wrong `request_uri` answer) or answer the
 * wallet's response with something else (`response_scenario`). The verifier keeps checking against the request it
 * generated. Each case asserts what medusa does with it: the OpenID4VP 1.0 §8.5 code it refuses the request with, read
 * back from the session when medusa could tell the verifier; or the finding it reports, the presentation it sends all
 * the same, and the code strict mode refuses it with. The scenarios need FCAF_SCENARIOS_ENABLED on the deployment: when
 * it is off, every case that uses one is skipped, saying so. One presentation at a time: capture-wallet flakes under
 * load.
 */

const ISSUER = 'eu-pid-jwt-proof-only'

/** Where each scenario starts from: the verifier's defaults, said explicitly. */
const BASE: PresentationSessionOptions = {
  dcql_query: SD_JWT_PID_DCQL,
  response_mode: 'direct_post.jwt',
  request_delivery: 'by_reference',
  client_id_scheme: 'x509_hash',
}

const usesFcaf = (options: Partial<PresentationSessionOptions>) =>
  options.request_mutation !== undefined ||
  options.request_behavior !== undefined ||
  options.response_scenario !== undefined

/** A request medusa refuses to resolve, with the code it maps the failure to. */
interface Refused {
  name: string
  options: Partial<PresentationSessionOptions>
  code: PresentationErrorCode
  /**
   * Whether medusa can tell the verifier (`notifyVerifier`): it needs a `response_uri`, read from the request even when
   * it did not verify. A `request_uri` that answers no Request Object leaves none.
   */
  told: boolean
  /** For a request medusa refuses by design: the feature its UnsupportedPresentationRequestError names. */
  feature?: UnsupportedPresentationFeature
  /** Findings made before the failure, which the error carries (the wallet has no verifier trust anchors). */
  carries?: string[]
}

/** An `exp` long past, as a NumericDate: 2001-09-09. */
const LONG_AGO = 1_000_000_000

const REFUSED: Refused[] = [
  {
    // capture-wallet answers 500 with the Request Object as the body, so medusa reads the response_uri all the same.
    name: 'a request_uri answering HTTP 500',
    options: { request_behavior: { request_uri_response: { status: 500 } } },
    code: 'invalid_request',
    told: true,
  },
  {
    name: 'a request_uri answering something that is not a JWT',
    options: { request_behavior: { request_uri_response: { body: 'not a request object' } } },
    code: 'invalid_request_object',
    told: false,
  },
  {
    name: 'a request_uri_method neither get nor post',
    options: { request_uri_method: 'PUT' },
    code: 'invalid_request_uri_method',
    told: false,
  },
  {
    name: 'a Request Object without response_uri',
    options: { request_mutation: { request_object: { unset: ['/response_uri'] } } },
    code: 'invalid_request',
    told: false,
  },
  {
    name: 'a response_type other than vp_token',
    options: { request_mutation: { request_object: { set: { '/response_type': 'code' } } } },
    code: 'unsupported_response_type',
    told: true,
    feature: 'authorization_code',
    carries: ['vp.request.response_type_unsupported', 'trust.verifier.anchors_not_configured', 'haip.response_type'],
  },
  {
    name: 'a response_type OpenID4VP leaves the VP Token unspecified for',
    options: { request_mutation: { request_object: { set: { '/response_type': 'token' } } } },
    code: 'unsupported_response_type',
    told: true,
    carries: ['vp.request.response_type_unsupported', 'trust.verifier.anchors_not_configured', 'haip.response_type'],
  },
  {
    name: 'a request without dcql_query',
    options: { request_mutation: { request_object: { unset: ['/dcql_query'] } } },
    code: 'invalid_request',
    told: true,
    carries: ['haip.dcql_query'],
  },
  {
    name: 'a scope alone, which medusa maps to no query',
    options: {
      request_mutation: { request_object: { set: { '/scope': 'medusa_e2e_unknown' }, unset: ['/dcql_query'] } },
    },
    code: 'invalid_scope',
    told: true,
  },
  {
    name: 'transaction_data that is not base64url-encoded JSON',
    options: { request_mutation: { request_object: { set: { '/transaction_data': ['not transaction data'] } } } },
    code: 'invalid_transaction_data',
    told: true,
  },
  {
    name: 'transaction_data whose credential_ids name no query',
    options: { transaction_data: [{ type: 'medusa_e2e_payment', credential_ids: ['no-such-query'] }] },
    code: 'invalid_transaction_data',
    told: true,
    carries: ['trust.verifier.anchors_not_configured'],
  },
]

/**
 * A request medusa resolves, reporting what it breaks: presented all the same where it can be, refused in strict mode
 * for the finding's area.
 */
interface Reported {
  name: string
  options: Partial<PresentationSessionOptions>
  finding: string
  severity: FindingSeverity
  /** Default `presentation`. */
  area?: 'presentation' | 'trust'
  /**
   * What capture-wallet makes of the presentation medusa sends all the same; `not_presented` when medusa cannot send
   * one (`present` fails before anything is sent).
   */
  verifier: 'presentation_validated' | 'presentation_invalid' | 'not_presented'
  /** For an `error` finding: the code strict mode refuses the request with (`strictErrorCode`). */
  strictCode?: PresentationErrorCode
  /** Whether strict mode's Error Response can reach the verifier; default true. */
  strictTold?: boolean
}

/** An x509_hash client id that is no certificate's hash. */
const NOT_THE_HASH = `x509_hash:${'A'.repeat(43)}`

/** A client id under the DC API's prefix, origin. */
const ORIGIN_CLIENT_ID = 'origin:https://verifier.invalid'

/** A client id under openid_federation, for an Entity Identifier that publishes nothing. */
const FEDERATION_CLIENT_ID = 'openid_federation:https://verifier.invalid'

const REPORTED: Reported[] = [
  {
    name: 'a Request Object whose signature does not verify, by reference',
    options: { request_behavior: { signature: 'corrupt' } },
    finding: 'trust.verifier.signature_invalid',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'a Request Object whose signature does not verify, by value',
    options: { request_delivery: 'by_value', request_behavior: { signature: 'corrupt' } },
    finding: 'trust.verifier.signature_invalid',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'a Request Object whose signature does not verify, under decentralized_identifier',
    options: { client_id_scheme: 'decentralized_identifier', request_behavior: { signature: 'corrupt' } },
    finding: 'trust.verifier.signature_invalid',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'a Request Object signed with a key unrelated to its x5c certificate',
    options: { request_behavior: { signing_key: 'unrelated' } },
    finding: 'trust.verifier.signature_invalid',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'a Request Object signed with a key unrelated to its DID',
    options: { client_id_scheme: 'decentralized_identifier', request_behavior: { signing_key: 'unrelated' } },
    finding: 'trust.verifier.signature_invalid',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    // Presented under the client id as sent, which is not the one capture-wallet generated and checks the KB-JWT for.
    name: 'an x509_hash client id that is not the hash of the signing certificate',
    options: {
      request_mutation: {
        request_object: { set: { '/client_id': NOT_THE_HASH } },
        outer_request: { set: { '/client_id': NOT_THE_HASH } },
      },
    },
    finding: 'trust.verifier.client_id_mismatch',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_invalid',
    strictCode: 'invalid_request',
  },
  {
    name: 'a verifier_attestation client id with no Verifier Attestation in the jwt header',
    options: {
      request_mutation: {
        request_object: { set: { '/client_id': 'verifier_attestation:medusa-e2e' } },
        outer_request: { set: { '/client_id': 'verifier_attestation:medusa-e2e' } },
      },
    },
    finding: 'trust.verifier_attestation.missing',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_invalid',
    strictCode: 'invalid_request',
  },
  {
    // §5.9.3: the wallet must not accept origin outside the DC API; medusa reports it and answers under it as sent.
    name: 'an origin client id outside the DC API',
    options: {
      request_mutation: {
        request_object: { set: { '/client_id': ORIGIN_CLIENT_ID } },
        outer_request: { set: { '/client_id': ORIGIN_CLIENT_ID } },
      },
    },
    finding: 'trust.verifier.origin_outside_dc_api',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_invalid',
    strictCode: 'invalid_request',
  },
  {
    // @openid4vc/openid4vp refuses a Request Object without kid under openid_federation: medusa reports it and checks
    // the rest. Its federation gives no metadata: a warning, no key set saying a kid is required, nor a key to encrypt to.
    name: 'an openid_federation client id whose Request Object names no kid',
    options: {
      request_mutation: {
        request_object_header: { unset: ['/kid'] },
        request_object: { set: { '/client_id': FEDERATION_CLIENT_ID } },
        outer_request: { set: { '/client_id': FEDERATION_CLIENT_ID } },
      },
    },
    finding: 'trust.verifier.federation_kid_missing',
    severity: 'warning',
    area: 'trust',
    verifier: 'not_presented',
  },
  {
    name: 'an openid_federation client id whose federation gives no metadata',
    options: {
      request_mutation: {
        request_object: { set: { '/client_id': FEDERATION_CLIENT_ID } },
        outer_request: { set: { '/client_id': FEDERATION_CLIENT_ID } },
      },
    },
    finding: 'trust.verifier.federation_metadata_missing',
    severity: 'error',
    area: 'trust',
    verifier: 'not_presented',
    strictCode: 'invalid_request',
    strictTold: false,
  },
  {
    name: 'a direct_post.jwt request without a key to encrypt to',
    options: { request_mutation: { request_object: { unset: ['/client_metadata/jwks'] } } },
    finding: 'vp.client_metadata.encryption_key_missing',
    severity: 'error',
    verifier: 'not_presented',
    strictCode: 'invalid_request',
    strictTold: false,
  },
  {
    name: 'a Request Object typ other than oauth-authz-req+jwt',
    options: { request_mutation: { request_object_header: { set: { '/typ': 'jwt' } } } },
    finding: 'vp.request_object.typ',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'an expired Request Object',
    options: { request_mutation: { request_object: { set: { '/exp': LONG_AGO } } } },
    finding: 'vp.request_object.expired',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    // Answered under the Request Object's client_id, the one capture-wallet generated and signed.
    name: 'an outer client_id other than the Request Object one',
    options: { request_mutation: { outer_request: { set: { '/client_id': NOT_THE_HASH } } } },
    finding: 'vp.request.client_id_mismatch',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request',
  },
  {
    name: 'an x509_hash Request Object without x5c',
    options: { request_mutation: { request_object_header: { unset: ['/x5c'] } } },
    finding: 'trust.verifier.x5c_missing',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request',
  },
  {
    name: 'an x509_hash Request Object whose x5c leaf cannot be read',
    options: { request_mutation: { request_object_header: { set: { '/x5c/0': 'bm90IGEgY2VydGlmaWNhdGU' } } } },
    finding: 'trust.verifier.x5c_leaf_unreadable',
    severity: 'error',
    area: 'trust',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request',
  },
  {
    name: 'a Request Object aud other than https://self-issued.me/v2',
    options: { request_mutation: { request_object: { set: { '/aud': 'https://verifier.invalid' } } } },
    finding: 'vp.request_object.aud_mismatch',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'a Request Object without aud',
    options: { request_mutation: { request_object: { unset: ['/aud'] } } },
    finding: 'vp.request_object.aud_missing',
    severity: 'warning',
    verifier: 'presentation_validated',
  },
  {
    name: 'a Request Object without iat',
    options: { request_mutation: { request_object: { unset: ['/iat'] } } },
    finding: 'vp.request_object.iat_missing',
    severity: 'warning',
    verifier: 'presentation_validated',
  },
  {
    name: 'a Request Object issued in the future',
    options: { request_mutation: { request_object: { set: { '/iat': 4_102_444_800 } } } }, // 2100-01-01
    finding: 'vp.request_object.iat_future',
    severity: 'warning',
    verifier: 'presentation_validated',
  },
  {
    name: 'a request_uri answering a content type other than application/oauth-authz-req+jwt',
    options: { request_behavior: { request_uri_response: { content_type: 'application/jwt' } } },
    finding: 'vp.request_object.content_type',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request_object',
  },
  {
    name: 'a state that is not ASCII URL safe',
    options: { request_mutation: { request_object: { set: { '/state': 'not url safe!' } } } },
    finding: 'vp.request.state_not_url_safe',
    severity: 'error',
    verifier: 'presentation_invalid',
    strictCode: 'invalid_request',
  },
  {
    name: 'a redirect_uri beside the response_uri',
    options: { request_mutation: { request_object: { set: { '/redirect_uri': 'https://verifier.invalid/done' } } } },
    finding: 'vp.request.redirect_uri_with_response_uri',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request',
  },
  {
    name: 'a DCQL meta parameter the format does not define',
    options: {
      request_mutation: {
        request_object: { set: { '/dcql_query/credentials/0/meta/doctype_value': 'eu.europa.ec.eudi.pid.1' } },
      },
    },
    finding: 'vp.dcql.meta_not_applicable',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request',
  },
  {
    name: 'a response encryption key without alg',
    options: { request_mutation: { request_object: { unset: ['/client_metadata/jwks/keys/0/alg'] } } },
    finding: 'vp.client_metadata.jwk_alg_missing',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_request',
  },
  {
    name: 'transaction_data of a type medusa does not know',
    options: { transaction_data: [{ type: 'medusa_e2e_payment', credential_ids: ['pid-sd-jwt'], amount: '1 EUR' }] },
    finding: 'vp.transaction_data.unknown_type',
    severity: 'error',
    verifier: 'presentation_validated',
    strictCode: 'invalid_transaction_data',
  },
]

/**
 * `request_uri_method=post`: medusa POSTs `wallet_metadata`, with a key to encrypt the Request Object to, and a
 * `wallet_nonce` (`request-uri-post.ts`). How the verifier answers the nonce (echo, mismatch, omit) or skips the
 * encryption is what medusa reports: the nonce check, whether the Request Object came encrypted, and the finding.
 * capture-wallet validates each presentation all the same.
 */
const POST_BEHAVIORS: Array<{
  name: string
  behavior?: PresentationSessionOptions['request_behavior']
  walletNonce: WalletNonceCheck
  encrypted: boolean
  finding?: { code: string; severity: FindingSeverity }
}> = [
  { name: 'no behavior', walletNonce: 'match', encrypted: true },
  { name: 'wallet_nonce echo', behavior: { wallet_nonce: 'echo' }, walletNonce: 'match', encrypted: true },
  {
    name: 'wallet_nonce mismatch',
    behavior: { wallet_nonce: 'mismatch' },
    walletNonce: 'mismatch',
    encrypted: true,
    finding: { code: 'vp.request_object.wallet_nonce_mismatch', severity: 'error' },
  },
  {
    name: 'wallet_nonce omit',
    behavior: { wallet_nonce: 'omit' },
    walletNonce: 'missing',
    encrypted: true,
    finding: { code: 'vp.request_object.wallet_nonce_missing', severity: 'error' },
  },
  {
    name: 'request_object_encryption none',
    behavior: { request_object_encryption: 'none' },
    walletNonce: 'match',
    encrypted: false,
    finding: { code: 'vp.request_object.not_encrypted', severity: 'info' },
  },
]

/**
 * `certificate_chain`: what medusa reports of a request signed under another chain, by a wallet whose verifier trust
 * anchor is the verifier's own certificate (`verifier-x509.ts`), and the `error` finding strict mode for `trust`
 * refuses it for: a chain the configured anchors do not reach is an error (OpenID4VP 1.0 §5.9.3), while HAIP's rules on
 * the x5c are warnings for a verifier that did not declare HAIP.
 */
const CHAINS: Array<{
  chain: 'unrelated_self_signed' | 'untrusted_root' | 'incomplete_chain'
  findings: Array<{ code: string; severity: FindingSeverity }>
  strictFinding: string
}> = [
  {
    chain: 'unrelated_self_signed',
    findings: [
      { code: 'trust.verifier.x5c_self_signed_leaf', severity: 'warning' },
      { code: 'trust.verifier.untrusted', severity: 'error' },
    ],
    strictFinding: 'trust.verifier.untrusted',
  },
  {
    chain: 'untrusted_root',
    findings: [
      { code: 'trust.verifier.x5c_includes_anchor', severity: 'warning' },
      { code: 'trust.verifier.untrusted', severity: 'error' },
    ],
    strictFinding: 'trust.verifier.untrusted',
  },
  {
    chain: 'incomplete_chain',
    findings: [{ code: 'trust.verifier.x5c_chain_incomplete', severity: 'error' }],
    strictFinding: 'trust.verifier.x5c_chain_incomplete',
  },
]

describe.skipIf(!captureWalletUrl)('capture-wallet verifier', () => {
  let dir: string
  let wallet: Wallet
  let strictWallet: Wallet
  let strictTrustWallet: Wallet
  let pid: Credential
  // Why FCAF scenarios cannot run, or undefined when they can.
  let fcafDisabled: string | undefined

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-e2e-misbehaving-verifier-'))
    const allowInsecureHttp = captureWalletUrl?.startsWith('http://') ?? false
    wallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'wallet.db') }),
      allowInsecureHttp,
    })
    // Strict mode refuses at resolveRequest, before matching: these wallets hold no credential.
    strictWallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'strict.db') }),
      allowInsecureHttp,
      strict: { enabled: true, areas: ['presentation'] },
    })
    strictTrustWallet = await openWallet({
      platform: nodePlatform({ path: join(dir, 'strict-trust.db') }),
      allowInsecureHttp,
      strict: { enabled: true, areas: ['trust'] },
    })
    // Vitest does not retry a hook. A failed attempt stores nothing.
    const [credential] = await retryUpstream('receiving the PID', async () => {
      const session = await createIssuanceSession({
        issuer_configuration_id: ISSUER,
        credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.sd-jwt.jwt-proof',
        flow: 'pre_authorized_code',
      })
      return wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(session.deeplink))
    })
    if (!credential) throw new Error(`${ISSUER} issued no SD-JWT VC PID`)
    pid = credential
    fcafDisabled = await fcafScenariosDisabled()
    // biome-ignore lint/suspicious/noConsole: a skipped scenario must say why, in the run's output.
    if (fcafDisabled) console.warn(`FCAF scenarios skipped: ${fcafDisabled}`)
  }, 120_000)
  afterAll(async () => {
    await wallet?.close()
    await strictWallet?.close()
    await strictTrustWallet?.close()
    if (dir) await rm(dir, { recursive: true, force: true })
  })

  /** Creates the session, or skips the test when it needs FCAF scenarios the deployment has off. */
  async function session(
    context: { skip: (condition: boolean, note?: string) => void },
    options: Partial<PresentationSessionOptions>,
  ) {
    context.skip(usesFcaf(options) && fcafDisabled !== undefined, fcafDisabled)
    return createPresentationSession({ ...BASE, ...options })
  }

  /** The scenario was applied: capture-wallet logged it, so a pass cannot come from an unchanged request. */
  async function expectApplied(sessionId: string, options: Partial<PresentationSessionOptions>) {
    const types = (await getPresentationEvents(sessionId)).map(({ type }) => type)
    if (options.request_mutation) expect(types).toContain('vp_request_mutation_applied')
    if (options.request_behavior) expect(types).toContain('vp_request_behavior_applied')
    if (options.response_scenario) expect(types).toContain('vp_response_scenario_selected')
  }

  /**
   * The verifier got the Error Response medusa sent (`notifyVerifier`) and read `code` from it. Until capture-wallet
   * 5829915 (2026-12-18) it took a decrypted payload holding exactly two `.` for a JWT and dropped it; now it reads
   * JSON first, so every told case is acknowledged.
   */
  async function expectVerifierTold(
    from: Wallet,
    refused: { exchangeId?: string | undefined; sentErrorResponse?: SentErrorResponse | undefined },
    sessionId: string,
    code: PresentationErrorCode,
  ) {
    const logged = (await from.exchanges.get(refused.exchangeId as string))?.verification?.errorResponse
    expect(logged?.payload).toMatchObject({ error: code })
    const recorded = await getPresentationSession(sessionId)
    const seen = {
      sent: refused.sentErrorResponse,
      status: recorded.status,
      error: walletError(recorded),
      received: recorded.raw?.presentation_response !== undefined,
    }
    expect(seen).toMatchObject({
      sent: { error: code, verifierResponse: { status: 200, body: {} } },
      status: 'presentation_invalid',
      error: code,
      received: true,
    })
    expect(refused.sentErrorResponse?.failure).toBeUndefined()
  }

  describe('misbehaving verifier', () => {
    describe('refused requests', () => {
      for (const { name, options, code, told, feature, carries = [] } of REFUSED) {
        it(`refuses ${name} with ${code}${told ? ', and tells the verifier' : ''}`, async (context) => {
          const created = await session(context, options)

          const error = await wallet.presentation
            .resolveRequest(created.deeplink, { notifyVerifier: true })
            .catch((caught: unknown) => caught)

          expect(error).toBeInstanceOf(PresentationRequestError)
          const refused = error as PresentationRequestError
          expect(refused.errorCode).toBe(code)
          if (feature) {
            expect(refused).toBeInstanceOf(UnsupportedPresentationRequestError)
            expect(refused).toMatchObject({ feature })
          }
          const exchange = await wallet.exchanges.get(refused.exchangeId as string)
          expect(exchange).toMatchObject({
            kind: 'verification',
            status: 'failed',
            error: { name: feature ? 'UnsupportedPresentationRequestError' : 'PresentationRequestError', code },
          })
          // The error carries every finding made before the failure, as the exchange log keeps them.
          expect(refused.findings).toEqual(exchange?.findings)
          expect(refused.findings.map((finding) => finding.code)).toEqual(expect.arrayContaining(carries))
          await expectApplied(created.session_id, options)
          if (told) {
            await expectVerifierTold(wallet, refused, created.session_id, code)
          } else {
            expect(refused.sentErrorResponse).toMatchObject({ error: code, failure: expect.any(String) })
            expect(refused.sentErrorResponse?.verifierResponse).toBeUndefined()
            const recorded = await getPresentationSession(created.session_id)
            // capture-wallet keeps an empty wallet_response until the wallet posts one.
            expect(recorded.observed?.wallet_response?.value ?? null).toBeNull()
            expect(walletError(recorded)).toBeUndefined()
          }
        })
      }
    })

    describe('reported requests', () => {
      for (const {
        name,
        options,
        finding,
        severity,
        area = 'presentation',
        verifier,
        strictCode,
        strictTold = true,
      } of REPORTED) {
        it(`reports ${name} (${finding}, ${severity}) and presents all the same`, async (context) => {
          const created = await session(context, options)

          const request = await wallet.presentation.resolveRequest(created.deeplink)
          expect(request.findings).toContainEqual(
            expect.objectContaining({ code: finding, severity, area, step: 'request' }),
          )
          const outcome = await wallet.presentation.present(request).catch((caught: unknown) => caught)

          await expectApplied(created.session_id, options)
          if (verifier === 'not_presented') {
            // medusa could not build a response the verifier can read: it fails before sending anything.
            expect(outcome).toBeInstanceOf(PresentationError)
            expect(outcome).toMatchObject({ errorCode: 'invalid_request', response: undefined })
            return
          }
          const recorded = await getPresentationSession(created.session_id)
          expect(recorded.status).toBe(verifier)
          if (verifier === 'presentation_validated') {
            expect(outcome).toMatchObject({ ok: true, presentedCredentialIds: [pid.id] })
            expect((outcome as { findings: unknown[] }).findings).toContainEqual(
              expect.objectContaining({ code: finding }),
            )
          } else {
            // The verifier refuses it, and says so: medusa sent it.
            expect(outcome).toBeInstanceOf(PresentationError)
            expect((outcome as PresentationError).response).toMatchObject({ status: 400 })
          }
        })

        if (strictCode === undefined) continue
        const strictFor = () => (area === 'trust' ? strictTrustWallet : strictWallet)
        it(`refuses ${name} in strict mode for ${area} with ${strictCode}${strictTold ? ', and tells the verifier' : ''}`, async (context) => {
          const created = await session(context, options)

          const error = await strictFor()
            .presentation.resolveRequest(created.deeplink, { notifyVerifier: true })
            .catch((caught: unknown) => caught)

          expect(error).toBeInstanceOf(StrictModeError)
          const refused = error as StrictModeError
          expect(refused.findings).toContainEqual(expect.objectContaining({ code: finding, severity: 'error' }))
          expect(refused.errorCode).toBe(strictCode)
          expect(await strictFor().exchanges.get(refused.exchangeId as string)).toMatchObject({
            status: 'failed',
            error: { name: 'StrictModeError', code: strictCode },
          })
          if (strictTold) {
            await expectVerifierTold(strictFor(), refused, created.session_id, strictCode)
          } else {
            // No key to encrypt the Error Response to either.
            expect(refused.sentErrorResponse).toMatchObject({ error: strictCode, failure: expect.any(String) })
          }
        })
      }
    })

    describe('request_uri_method post', () => {
      for (const { name, behavior, walletNonce, encrypted, finding } of POST_BEHAVIORS) {
        it(`posts wallet_metadata and a wallet_nonce to the request_uri and reports the answer (${name})`, async (context) => {
          const options: Partial<PresentationSessionOptions> = {
            request_uri_method: 'post',
            ...(behavior && { request_behavior: behavior }),
          }
          const created = await session(context, options)

          const request = await wallet.presentation.resolveRequest(created.deeplink)
          expect(request.requestDelivery).toMatchObject({
            type: 'by_reference',
            requestUri: created.request_uri,
            requestUriMethod: 'post',
            post: { answer: { encrypted }, walletNonce: { check: walletNonce }, clientId: { match: true } },
          })
          const findings = request.findings.filter(({ code }) => code.startsWith('vp.request_object.'))
          expect(findings.map(({ code, severity }) => ({ code, severity }))).toEqual(finding ? [finding] : [])
          const result = await wallet.presentation.present(request)

          expect(result).toMatchObject({ ok: true, presentedCredentialIds: [pid.id] })
          await expectApplied(created.session_id, options)
          const events = await getPresentationEvents(created.session_id)
          const retrieved = events.find(({ type }) => type === 'vp_request_retrieved')
          expect(retrieved?.detail).toMatchObject({ wallet_nonce_present: true })
          expect((await getPresentationSession(created.session_id)).status).toBe('presentation_validated')
        })
      }
    })

    /*
     * `certificate_chain` replaces the x5c chain and recomputes the x509_hash client id from its leaf, so the chain is
     * the only defect. medusa checks a Request Object's chain apart from issuers, against the verifier trust anchors
     * (`verifier-x509.ts`): each defect is a finding of area `trust` and `verifier.trust` says whether an anchor vouches
     * for the verifier, refused only in strict mode for `trust` (`invalid_request`). capture-wallet signs with its leaf
     * alone, so the anchor here is that certificate, pinned: a warning, not an anchor inside the x5c. FCAF expects a wallet with a trust
     * list to refuse these requests; medusa does in strict mode for an `error` finding, and reports them otherwise.
     */
    describe('another certificate chain', () => {
      let anchoredWallet: Wallet
      let strictAnchoredWallet: Wallet

      beforeAll(async () => {
        const request = await retryUpstream('resolving a request for its certificate chain', async () => {
          const created = await createPresentationSession(BASE)
          return wallet.presentation.resolveRequest(created.deeplink)
        })
        const signer = request.verifier.signer
        const anchor = signer?.chain?.at(-1)?.der
        if (signer?.method !== 'x5c' || anchor === undefined) {
          throw new Error('the x509_hash request is not signed with an x5c chain')
        }
        const allowInsecureHttp = captureWalletUrl?.startsWith('http://') ?? false
        anchoredWallet = await openWallet({
          platform: nodePlatform({ path: join(dir, 'anchored.db') }),
          allowInsecureHttp,
          verifierTrustAnchors: [anchor],
        })
        strictAnchoredWallet = await openWallet({
          platform: nodePlatform({ path: join(dir, 'strict-anchored.db') }),
          allowInsecureHttp,
          verifierTrustAnchors: [anchor],
          strict: { enabled: true, areas: ['trust'] },
        })
      }, 60_000)
      afterAll(async () => {
        await anchoredWallet?.close()
        await strictAnchoredWallet?.close()
      })

      const trustFindings = (request: { findings: readonly { code: string; severity: string; area: string }[] }) =>
        request.findings.filter(({ area }) => area === 'trust').map(({ code, severity }) => ({ code, severity }))

      it("reports the verifier's own chain trusted by its pinned certificate, a warning strict mode for trust answers", async () => {
        const created = await createPresentationSession(BASE)
        const request = await anchoredWallet.presentation.resolveRequest(created.deeplink)
        expect(request.verifier.trust.status).toBe('trusted')
        expect(trustFindings(request)).toEqual([
          { code: 'trust.verifier.x5c_leaf_is_anchor', severity: 'warning' },
          { code: 'trust.verifier.trusted', severity: 'info' },
        ])

        const strict = await createPresentationSession(BASE)
        const strictRequest = await strictAnchoredWallet.presentation.resolveRequest(strict.deeplink)
        expect(strictRequest.verifier.trust.status).toBe('trusted')
      })

      for (const { chain, findings, strictFinding } of CHAINS) {
        it(`resolves a request signed under a ${chain} chain, reported unknown to the anchor`, async (context) => {
          const options = { request_behavior: { certificate_chain: chain } }
          const created = await session(context, options)

          const request = await anchoredWallet.presentation.resolveRequest(created.deeplink)

          await expectApplied(created.session_id, options)
          expect(request.verifier.clientIdPrefix).toBe('x509_hash')
          expect(request.verifier.signer).toMatchObject({ method: 'x5c' })
          expect(request.verifier.trust.status).toBe('unknown')
          expect(trustFindings(request)).toEqual(findings)
        })

        it(`refuses a request signed under a ${chain} chain in strict mode for trust with invalid_request, and tells the verifier`, async (context) => {
          const created = await session(context, { request_behavior: { certificate_chain: chain } })

          const error = await strictAnchoredWallet.presentation
            .resolveRequest(created.deeplink, { notifyVerifier: true })
            .catch((caught: unknown) => caught)

          expect(error).toBeInstanceOf(StrictModeError)
          const refused = error as StrictModeError
          expect(refused.findings.map(({ code }) => code)).toEqual([strictFinding])
          expect(refused.errorCode).toBe('invalid_request')
          await expectVerifierTold(strictAnchoredWallet, refused, created.session_id, 'invalid_request')
        })
      }

      it('resolves a request whose x5c carries the trust anchor', async (context) => {
        const options = { request_behavior: { certificate_chain: 'with_trust_anchor' as const } }
        context.skip(fcafDisabled !== undefined, fcafDisabled)
        const created = await createPresentationSession({ ...BASE, ...options }).catch((caught: unknown) => caught)
        // The hosted instance must hold the CA that issued its certificate; without it the scenario is refused.
        if (created instanceof Error && /verifier_ca_certificate_not_configured/.test(created.message)) {
          context.skip(`capture-wallet has no verifier CA configured: ${created.message}`)
        }
        if (created instanceof Error) throw created
        const { deeplink, session_id } = created as Awaited<ReturnType<typeof createPresentationSession>>

        const request = await wallet.presentation.resolveRequest(deeplink)

        await expectApplied(session_id, options)
        expect(request.verifier.signer).toMatchObject({ method: 'x5c', chain: [expect.anything(), expect.anything()] })
      })
    })

    describe("the verifier's answer", () => {
      it('reports a presentation the verifier answers with an error, though it validated it', async (context) => {
        const options = {
          response_scenario: {
            status: 400,
            body: JSON.stringify({ error: 'invalid_request', error_description: 'medusa e2e' }),
          },
        }
        const created = await session(context, options)
        const request = await wallet.presentation.resolveRequest(created.deeplink)

        const error = await wallet.presentation.present(request).catch((caught: unknown) => caught)

        expect(error).toBeInstanceOf(PresentationError)
        const refused = error as PresentationError
        expect(refused.response).toEqual({
          status: 400,
          body: { error: 'invalid_request', error_description: 'medusa e2e' },
        })
        expect(await wallet.exchanges.get(refused.exchangeId as string)).toMatchObject({
          status: 'failed',
          credentialIds: [pid.id],
          error: { name: 'PresentationError', code: 'invalid_request' },
        })
        await expectApplied(created.session_id, options)
        // The scenario changes the answer only: capture-wallet's own verdict stands.
        expect((await getPresentationSession(created.session_id)).status).toBe('presentation_validated')
      })

      it('reports a presentation the verifier answers with HTTP 500', async (context) => {
        const created = await session(context, { response_scenario: { status: 500 } })
        const request = await wallet.presentation.resolveRequest(created.deeplink)

        const error = await wallet.presentation.present(request).catch((caught: unknown) => caught)

        expect(error).toBeInstanceOf(PresentationError)
        expect((error as PresentationError).response).toMatchObject({ status: 500 })
        expect((await getPresentationSession(created.session_id)).status).toBe('presentation_validated')
      })

      it('accepts a 200 answer that is not JSON, keeping no body', async (context) => {
        const created = await session(context, { response_scenario: { content_type: 'text/plain', body: 'accepted' } })
        const request = await wallet.presentation.resolveRequest(created.deeplink)

        const result = await wallet.presentation.present(request)

        // Credo reads a 2xx body as JSON only, and keeps {} otherwise.
        expect(result).toMatchObject({ ok: true, verifierResponse: { status: 200, body: {} } })
        expect(result.redirectUri).toBeUndefined()
      })

      it('keeps a parameter of the answer it does not know', async (context) => {
        const created = await session(context, {
          response_scenario: { extra_parameters: { medusa_e2e_unknown: 'kept' } },
        })
        const request = await wallet.presentation.resolveRequest(created.deeplink)

        const result = await wallet.presentation.present(request)

        expect(result.verifierResponse).toEqual({ status: 200, body: { medusa_e2e_unknown: 'kept' } })
        expect(result.findings).toContainEqual(
          expect.objectContaining({ code: 'vp.response.no_redirect_uri', severity: 'info' }),
        )
      })

      it('hands back a redirect_uri the answer adds', async (context) => {
        const redirectUri = 'https://verifier.invalid/medusa-e2e/done'
        const created = await session(context, {
          response_scenario: { extra_parameters: { redirect_uri: redirectUri } },
        })
        const request = await wallet.presentation.resolveRequest(created.deeplink)

        const result = await wallet.presentation.present(request)

        expect(result.redirectUri).toBe(redirectUri)
        expect(result.findings.map(({ code }) => code)).not.toContain('vp.response.no_redirect_uri')
      })

      it('reports a decline the verifier answers with an error', async (context) => {
        const created = await session(context, { response_scenario: { status: 400 } })
        const request = await wallet.presentation.resolveRequest(created.deeplink)

        const error = await wallet.presentation.decline(request).catch((caught: unknown) => caught)

        expect(error).toBeInstanceOf(PresentationError)
        expect((error as PresentationError).sentErrorResponse).toMatchObject({
          error: 'access_denied',
          verifierResponse: { status: 400 },
        })
        const recorded = await getPresentationSession(created.session_id)
        expect(walletError(recorded)).toBe('access_denied')
      })
    })

    // No FCAF scenario needed: the request is well formed, the wallet cannot answer it as asked.
    it('refuses transaction_data on an mdoc with invalid_transaction_data, and tells the verifier', async () => {
      const issued = await createIssuanceSession({
        issuer_configuration_id: ISSUER,
        credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1.mdoc.jwt-proof',
        flow: 'pre_authorized_code',
      })
      const [mdoc] = await wallet.issuance.receivePreAuthorized(await wallet.issuance.resolveOffer(issued.deeplink))
      expect(mdoc?.format).toBe('mso_mdoc')
      const created = await createPresentationSession({
        ...BASE,
        dcql_query: MDOC_PID_DCQL,
        transaction_data: [{ type: 'medusa_e2e_payment', credential_ids: ['pid-mdoc'] }],
      })
      const request = await wallet.presentation.resolveRequest(created.deeplink)

      const error = await wallet.presentation
        .present(request, { notifyVerifier: true })
        .catch((caught: unknown) => caught)

      expect(error).toBeInstanceOf(PresentationError)
      expect((error as PresentationError).errorCode).toBe('invalid_transaction_data')
      expect((error as PresentationError).sentErrorResponse).toMatchObject({
        error: 'invalid_transaction_data',
        verifierResponse: { status: 200 },
      })
      expect(walletError(await getPresentationSession(created.session_id))).toBe('invalid_transaction_data')
    })
  })
})
