import {
  type DcApiInspection,
  NoMatchingCredentialError,
  PresentationRequestError,
  StrictModeError,
  UnsupportedPresentationRequestError,
} from '@medusa-wallet/core'
import { render, screen } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import Verify from '../src/components/Verify.svelte'
import { finding, stubWallet } from './support.js'

const ORIGIN = 'https://verifier.example'
const REQUEST = JSON.stringify({ protocol: 'openid4vp-v1-unsigned', data: { response_mode: 'dc_api' } })

function inspection(overrides: Partial<DcApiInspection> = {}): DcApiInspection {
  return {
    exchangeId: 'dc-1',
    request: {
      protocol: 'openid4vp-v1-unsigned',
      origin: ORIGIN,
      verifier: {
        clientIdPrefix: 'origin',
        clientId: `origin:${ORIGIN}`,
        trust: { status: 'unknown', reason: 'the request is not signed', checkedAt: '2026-12-14T12:00:00Z' },
      },
      responseMode: 'dc_api',
      nonce: 'n-1',
      queries: [],
      matches: {},
      unmatched: [],
      findings: [],
      raw: {},
    },
    choice: { credentials: { pid: { credentialId: 'cred-1' } } },
    presentedCredentialIds: ['cred-1'],
    response: { protocol: 'openid4vp-v1-unsigned', data: { vp_token: { pid: ['sd-jwt-presentation'] } } },
    payload: { vp_token: { pid: ['sd-jwt-presentation'] } },
    vpToken: {},
    audience: `origin:${ORIGIN}`,
    findings: [],
    ...overrides,
  }
}

function setup() {
  const wallet = stubWallet()
  render(Verify, { getWallet: wallet.getWallet, proxyUrl: 'https://it.proxy.credimi.io/' })
  return wallet
}

/** Opens Advanced, pastes the request and types the origin. */
async function fill(origin = ORIGIN) {
  const user = userEvent.setup()
  await user.click(screen.getByText('Advanced: Digital Credentials API (inspect only)'))
  await user.click(screen.getByLabelText('DC API request (JSON)'))
  await user.paste(REQUEST)
  await user.type(screen.getByLabelText('Origin'), origin)
  return user
}

const inspectButton = () => screen.getByRole('button', { name: 'Inspect' }) as HTMLButtonElement

describe('Verify, Digital Credentials API inspect', () => {
  it('asks for a request and a web origin before inspecting', async () => {
    setup()
    expect(inspectButton().disabled).toBe(true)
    await fill(`${ORIGIN}/page`)
    expect(inspectButton().disabled).toBe(true)
  })

  it('inspects for the origin and shows the response built, not sent, and the findings', async () => {
    const { stub } = setup()
    stub.inspectDcApi.mockResolvedValue(
      inspection({ findings: [finding({ code: 'vp.dc_api.client_id_ignored', message: 'client_id ignored' })] }),
    )
    const user = await fill()

    await user.click(inspectButton())

    expect(stub.inspectDcApi).toHaveBeenCalledWith(REQUEST, { origin: ORIGIN })
    expect(await screen.findByText('Response built, not sent')).toBeTruthy()
    expect(screen.getAllByText(`origin:${ORIGIN}`).length).toBeGreaterThan(0)
    expect(screen.getByText(/client_id ignored/)).toBeTruthy()
    expect(screen.getByText('Response the page would get')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toContain('dc-1')
    expect(stub.resolveRequest).not.toHaveBeenCalled()
  })

  it('shows the encrypted payload for dc_api.jwt', async () => {
    const { stub } = setup()
    const base = inspection()
    stub.inspectDcApi.mockResolvedValue(
      inspection({
        request: { ...base.request, responseMode: 'dc_api.jwt' },
        response: { protocol: 'openid4vp-v1-unsigned', data: { response: 'jwe' } },
      }),
    )
    const user = await fill()

    await user.click(inspectButton())

    expect(await screen.findByText('Payload, as encrypted')).toBeTruthy()
  })

  it.each([
    [
      'a named refusal',
      new UnsupportedPresentationRequestError('multisigned_request', 'multi-signed', 'invalid_request_object', {
        exchangeId: 'dc-2',
      }),
    ],
    ['strict mode', new StrictModeError([finding({ severity: 'error' })], { exchangeId: 'dc-2' })],
    ['no match', new NoMatchingCredentialError(['pid'], { exchangeId: 'dc-2' })],
  ])('shows %s with its exchange log', async (_name, failure) => {
    const { stub } = setup()
    stub.inspectDcApi.mockRejectedValue(failure)
    const user = await fill()

    await user.click(inspectButton())

    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toContain('dc-2')
  })

  it('shows what the request was found with before inspecting it failed', async () => {
    const { stub } = setup()
    const failure = new PresentationRequestError('not a DC API response mode', 'invalid_request', {
      exchangeId: 'dc-2',
    })
    failure.findings = [finding({ code: 'vp.dc_api.response_mode', severity: 'error', message: 'direct_post' })]
    stub.inspectDcApi.mockRejectedValue(failure)
    const user = await fill()

    await user.click(inspectButton())

    await screen.findByRole('alert')
    const found = screen.getByText('What the request was found with').closest('.alert') as HTMLElement
    expect(found.textContent).toContain('vp.dc_api.response_mode')
  })
})
