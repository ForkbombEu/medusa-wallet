import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { IssuanceError, openWallet, type Wallet } from '../src/index.js'
import { FAKE_ISSUER, FakeIssuer } from './support/fake-issuer.js'

/*
 * The token request of either grant. Credo refuses a grant the authorization server's `grant_types_supported` does not
 * list without sending anything; medusa reports it (`vci.as_metadata.grant_type_not_advertised`, a warning) and sends
 * the request anyway, so the server's own answer decides. A token request Credo refuses unsent says so.
 */

const AS_METADATA = `${FAKE_ISSUER}/.well-known/oauth-authorization-server`
const TOKEN = `${FAKE_ISSUER}/token`
const PRE_AUTHORIZED_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'

describe('token request', () => {
  let dir: string
  let issuer: FakeIssuer
  let wallet: Wallet

  // The fake issuer's authorization server metadata, with `extra` over it.
  async function advertise(extra: Record<string, unknown>) {
    const metadata = (await (await issuer.routes[AS_METADATA]?.(new Request(AS_METADATA)))?.json()) as object
    issuer.routes[AS_METADATA] = () => Response.json({ ...metadata, ...extra })
  }

  const tokenRequests = () => issuer.requests.filter((request) => request.url === TOKEN)

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-token-request-'))
    issuer = new FakeIssuer()
    wallet = await openWallet({ platform: issuer.platform(join(dir, 'wallet.db')) })
  })
  afterEach(async () => {
    await wallet.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('sends the pre-authorized token request although grant_types_supported does not list the grant', async () => {
    await advertise({ grant_types_supported: ['authorization_code'] })
    const offer = await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))

    const error = await wallet.issuance.receivePreAuthorized(offer).catch((caught: unknown) => caught)

    expect(offer.findings).toContainEqual(
      expect.objectContaining({
        code: 'vci.as_metadata.grant_type_not_advertised',
        severity: 'warning',
        message: expect.stringMatching(/medusa sends the token request anyway$/),
      }),
    )
    expect(tokenRequests()).toHaveLength(1)
    expect(new URLSearchParams(await tokenRequests()[0]?.text()).get('grant_type')).toBe(PRE_AUTHORIZED_GRANT)
    // The fake token endpoint answers invalid_grant: the server decided, not Credo.
    expect(error).toBeInstanceOf(IssuanceError)
    expect((error as IssuanceError).message).toMatch(/^Token request failed: /)
    expect((error as IssuanceError).response).toEqual({ error: 'invalid_grant' })
  })

  it('sends the authorization code token request although grant_types_supported does not list the grant', async () => {
    await advertise({ grant_types_supported: [PRE_AUTHORIZED_GRANT] })
    const offer = await wallet.issuance.resolveOffer(issuer.offer('authorization_code'))
    const { session } = await wallet.issuance.startAuthorization(offer)

    const error = await wallet.issuance
      .completeAuthorization(session, `${session.redirectUri}?code=code-1`)
      .catch((caught: unknown) => caught)

    expect(tokenRequests()).toHaveLength(1)
    expect(new URLSearchParams(await tokenRequests()[0]?.text()).get('grant_type')).toBe('authorization_code')
    expect((error as IssuanceError).message).toMatch(/^Token request failed: /)
  })

  it('says the token request was not sent when Credo refuses it before sending', async () => {
    await advertise({ dpop_signing_alg_values_supported: ['medusa-unknown'] })
    const offer = await wallet.issuance.resolveOffer(issuer.offer('pre-authorized_code'))

    const error = await wallet.issuance.receivePreAuthorized(offer).catch((caught: unknown) => caught)

    expect(tokenRequests()).toHaveLength(0)
    expect(error).toBeInstanceOf(IssuanceError)
    expect((error as IssuanceError).message).toMatch(/^Token request not sent: /)
  })
})
