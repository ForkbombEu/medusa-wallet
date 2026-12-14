import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { IssuanceError, openWallet, type Wallet } from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'

/*
 * An authorization server that asks for an OpenID4VP presentation before it issues an authorization code: through
 * its authorization challenge endpoint (`insufficient_authorization` with a `presentation`), or its interactive
 * authorization endpoint (`require_interaction`, `openid4vp_presentation`). medusa refuses both with IssuanceError.
 */

const AS_METADATA = `${FAKE_ISSUER}/.well-known/oauth-authorization-server`
const PRESENTATION = 'openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fissuer.medusa.test%2Frequest'

describe('presentation during issuance', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  // The fake issuer's authorization server metadata, with `extra` added.
  async function advertise(extra: Record<string, unknown>) {
    const metadata = (await (await issuer.routes[AS_METADATA]?.(new Request(AS_METADATA)))?.json()) as object
    issuer.routes[AS_METADATA] = () => Response.json({ ...metadata, ...extra })
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-presentation-during-issuance-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('refuses an authorization challenge that asks for a presentation, naming it', async () => {
    await advertise({ authorization_challenge_endpoint: `${FAKE_ISSUER}/challenge` })
    issuer.routes[`${FAKE_ISSUER}/challenge`] = () =>
      Response.json(
        { error: 'insufficient_authorization', auth_session: 'session-1', presentation: PRESENTATION },
        { status: 400 },
      )
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    const error = await wallet.issuance.startAuthorization(offer).catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(IssuanceError)
    expect((error as IssuanceError).message).toMatch(
      /asks for an OpenID4VP presentation before it issues an authorization code \(presentation during issuance, through its authorization challenge endpoint\): medusa does not support presentation during issuance/,
    )
  })

  it('refuses an interactive authorization that asks for a presentation, naming it', async () => {
    await advertise({ interactive_authorization_endpoint: `${FAKE_ISSUER}/interactive` })
    issuer.routes[`${FAKE_ISSUER}/interactive`] = () =>
      Response.json({
        status: 'require_interaction',
        type: 'openid4vp_presentation',
        auth_session: 'session-1',
        openid4vp_request: { client_id: 'x509_hash:abc', response_type: 'vp_token', nonce: 'n' },
      })
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))

    const error = await wallet.issuance.startAuthorization(offer).catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(IssuanceError)
    expect((error as IssuanceError).message).toMatch(
      /presentation during issuance, through its interactive authorization endpoint\): medusa does not support/,
    )
  })
})
