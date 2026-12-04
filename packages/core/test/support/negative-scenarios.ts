import { IssuanceError, type MedusaError, OfferResolutionError, TxCodeRequiredError } from '../../src/index.js'
import type { EndpointResponseScenario, SessionOptions } from './capture-wallet.js'
import type { Flow } from './issuer-matrix.js'
import type { Format } from './session-variants.js'

/**
 * capture-wallet test-only scenarios (FCAF) where the issuer misbehaves on purpose: a mutated credential
 * offer, or a replaced PAR or Credential Endpoint response. medusa must refuse each with a typed error and
 * store nothing. They run on the representative configurations of `session-variants.ts`.
 */
export interface NegativeScenario {
  name: string
  options: SessionOptions
  formats: Format[]
  /** Defaults to `pre_authorized_code`; `authorization_code` receives headless. */
  flow?: Flow
  /** The wallet call that must fail: resolving the offer, or receiving with it. */
  failsAt: 'resolveOffer' | 'receive'
  error: new (...args: never[]) => MedusaError
  message?: RegExp
  /** What `IssuanceError.response` must carry: the issuer's error body, when it sent one. */
  response?: Record<string, unknown> | unknown[]
}

const SD_JWT: Format[] = ['dc+sd-jwt']
const BOTH: Format[] = ['dc+sd-jwt', 'mso_mdoc']
const PRE_AUTHORIZED_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'

const credentialResponse = (scenario: EndpointResponseScenario): SessionOptions => ({
  issuance_response_scenario: { credential: scenario },
})

const parResponse = (scenario: EndpointResponseScenario): SessionOptions => ({
  issuance_response_scenario: { par: scenario },
})

const credentialError = (body: Record<string, unknown>): SessionOptions =>
  credentialResponse({ status: 400, content_type: 'application/json', body: JSON.stringify(body) })

export function negativeScenarios(captureWalletUrl: string): NegativeScenario[] {
  return [
    {
      name: 'offer without credential_issuer',
      options: { offer_mutation: { unset: ['/credential_issuer'] } },
      formats: SD_JWT,
      failsAt: 'resolveOffer',
      error: OfferResolutionError,
    },
    {
      name: 'offer without credential_configuration_ids',
      options: { offer_mutation: { unset: ['/credential_configuration_ids'] } },
      formats: SD_JWT,
      failsAt: 'resolveOffer',
      error: OfferResolutionError,
    },
    {
      name: 'offer with no credential configuration',
      options: { offer_mutation: { set: { '/credential_configuration_ids': [] } } },
      formats: SD_JWT,
      failsAt: 'resolveOffer',
      error: OfferResolutionError,
      message: /names no credential configuration/,
    },
    {
      name: 'offer naming a configuration the issuer does not define',
      options: { offer_mutation: { set: { '/credential_configuration_ids': ['urn:medusa:undefined'] } } },
      formats: SD_JWT,
      failsAt: 'resolveOffer',
      error: OfferResolutionError,
      message: /does not define .*urn:medusa:undefined/,
    },
    {
      name: 'offer from an issuer without metadata',
      options: { offer_mutation: { set: { '/credential_issuer': `${captureWalletUrl}/issuers/medusa-undefined` } } },
      formats: SD_JWT,
      failsAt: 'resolveOffer',
      error: OfferResolutionError,
    },
    {
      name: 'offer without grants',
      options: { offer_mutation: { unset: ['/grants'] } },
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
      message: /no pre-authorized_code grant/,
    },
    {
      name: 'offer with a wrong pre-authorized code',
      options: { offer_mutation: { set: { [`/grants/${PRE_AUTHORIZED_GRANT}/pre-authorized_code`]: 'medusa-wrong' } } },
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Token request failed/,
      response: { error: 'invalid_grant' },
    },
    {
      name: 'offer requiring a transaction code',
      options: { offer_mutation: { set: { [`/grants/${PRE_AUTHORIZED_GRANT}/tx_code`]: { length: 4 } } } },
      formats: SD_JWT,
      failsAt: 'receive',
      error: TxCodeRequiredError,
    },
    {
      name: 'credential request denied',
      options: credentialError({ error: 'credential_request_denied', error_description: 'medusa negative test' }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Credential request failed/,
      response: { error: 'credential_request_denied', error_description: 'medusa negative test' },
    },
    {
      name: 'credential request with an invalid proof',
      options: credentialError({ error: 'invalid_proof' }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
      response: { error: 'invalid_proof' },
    },
    {
      name: 'credential endpoint server error',
      options: credentialResponse({ status: 500, body: '' }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
    },
    {
      name: 'credential response that is not JSON',
      options: credentialResponse({ content_type: 'text/plain', body: 'not json' }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
    },
    {
      name: 'credential response without credentials',
      options: credentialResponse({ omit_parameters: ['/credentials'] }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
    },
    {
      name: 'credential response with an empty credentials array',
      options: credentialResponse({ extra_parameters: { credentials: [] } }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
    },
    {
      name: 'credential that does not parse',
      options: credentialResponse({ extra_parameters: { credentials: [{ credential: 'medusa-garbage' }] } }),
      formats: BOTH,
      failsAt: 'receive',
      error: IssuanceError,
    },
    {
      name: 'deferred credential',
      options: credentialResponse({
        status: 202,
        content_type: 'application/json',
        body: JSON.stringify({ transaction_id: 'medusa-tx', interval: 5 }),
      }),
      formats: SD_JWT,
      failsAt: 'receive',
      error: IssuanceError,
      message: /does not support deferred issuance/,
      response: [{ transactionId: 'medusa-tx', interval: 5 }],
    },
    {
      name: 'authorization code offer without that grant',
      options: { offer_mutation: { unset: ['/grants/authorization_code'] } },
      formats: SD_JWT,
      flow: 'authorization_code',
      failsAt: 'receive',
      error: IssuanceError,
      message: /no authorization_code grant/,
    },
    {
      name: 'authorization code offer with a wrong issuer_state',
      options: { offer_mutation: { set: { '/grants/authorization_code/issuer_state': 'medusa-wrong' } } },
      formats: SD_JWT,
      flow: 'authorization_code',
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Authorization request failed/,
      response: { error: 'invalid_request' },
    },
    {
      name: 'pushed authorization request denied',
      options: parResponse({
        status: 400,
        content_type: 'application/json',
        body: JSON.stringify({ error: 'invalid_request', error_description: 'medusa negative test' }),
      }),
      formats: SD_JWT,
      flow: 'authorization_code',
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Authorization request failed/,
      response: { error: 'invalid_request', error_description: 'medusa negative test' },
    },
    {
      name: 'PAR endpoint server error',
      options: parResponse({ status: 500, body: '' }),
      formats: SD_JWT,
      flow: 'authorization_code',
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Authorization request failed/,
    },
    {
      name: 'PAR response that is not JSON',
      options: parResponse({ content_type: 'text/plain', body: 'not json' }),
      formats: SD_JWT,
      flow: 'authorization_code',
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Authorization request failed/,
    },
    {
      name: 'PAR response without request_uri',
      options: parResponse({ omit_parameters: ['/request_uri'] }),
      formats: SD_JWT,
      flow: 'authorization_code',
      failsAt: 'receive',
      error: IssuanceError,
      message: /^Authorization request failed/,
    },
  ]
}
