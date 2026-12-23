import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { openWallet, type Wallet } from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'

/*
 * An authorization server with an interactive authorization endpoint, which `@openid4vc/openid4vci` 0.11.0 prefers
 * to PAR. The library leaves the offer's `issuer_state` out of that request, which OpenID4VCI 1.0 §4.1.1 has the
 * wallet send: medusa adds it, so an issuer that issues only from an offer can tell the flow apart from a
 * wallet-initiated one.
 */

const AS_METADATA = `${FAKE_ISSUER}/.well-known/oauth-authorization-server`
const INTERACTIVE = `${FAKE_ISSUER}/interactive`

describe('interactive authorization', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  // The fake issuer's authorization server metadata, with `extra` over it.
  async function advertise(extra: Record<string, unknown>) {
    const metadata = (await (await issuer.routes[AS_METADATA]?.(new Request(AS_METADATA)))?.json()) as object
    issuer.routes[AS_METADATA] = () => Response.json({ ...metadata, ...extra })
  }

  const interactiveRequests = () => issuer.requests.filter((request) => request.url === INTERACTIVE)

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-interactive-authorization-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
    await advertise({ interactive_authorization_endpoint: INTERACTIVE })
    issuer.routes[INTERACTIVE] = () =>
      Response.json({
        status: 'require_interaction',
        type: 'redirect_to_web',
        auth_session: 'session-1',
        request_uri: 'urn:medusa:request-1',
      })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it("sends the offer's issuer_state to the interactive authorization endpoint", async () => {
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    const { authorizationUrl } = await wallet.issuance.startAuthorization(offer)

    expect(interactiveRequests()).toHaveLength(1)
    const form = new URLSearchParams(await interactiveRequests()[0]?.text())
    expect(form.get('issuer_state')).toBe('state-1')
    expect(form.get('scope')).not.toBeNull()
    expect(new URL(authorizationUrl).searchParams.get('request_uri')).toBe('urn:medusa:request-1')
  })

  it('sends issuer_state also when asked for authorization details', async () => {
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    await wallet.issuance.startAuthorization(offer, { authorizationDetails: true })

    const form = new URLSearchParams(await interactiveRequests()[0]?.text())
    expect(form.get('issuer_state')).toBe('state-1')
  })
})
