import { generateKeyPairSync } from 'node:crypto'
import { Kms } from '@credo-ts/core'
import type { OpenId4VciResolvedCredentialOffer } from '@credo-ts/openid4vc'
import { describe, expect, it } from 'vitest'
import { IssuanceError } from '../src/index.js'
import {
  DEFAULT_REDIRECT_URI,
  followAuthorizationRedirects,
  fromAuthorizationSession,
  isRedirectToWallet,
  toAuthorizationSession,
} from '../src/issuance/authorization.js'

const AUTHORIZE = 'https://as.medusa.test/authorize?client_id=medusa-wallet&request_uri=urn%3Apar%3A1'
const CALLBACK = `${DEFAULT_REDIRECT_URI}?iss=https%3A%2F%2Fas.medusa.test&code=the-code`

// A fetch that answers each URL from `routes` and records what was requested.
function fakeFetch(routes: Record<string, () => Response>) {
  const requested: string[] = []
  const fetch = (async (input: string | URL | Request) => {
    const url = input.toString()
    requested.push(url)
    const route = routes[url]
    if (!route) throw new Error(`unexpected request to ${url}`)
    return route()
  }) as typeof globalThis.fetch
  return { fetch, requested }
}

const redirect = (location: string) => () => new Response(null, { status: 302, headers: { location } })

describe('authorization redirects', () => {
  it('recognises the redirect to the wallet by scheme, host and path', () => {
    expect(isRedirectToWallet(CALLBACK, DEFAULT_REDIRECT_URI)).toBe(true)
    expect(isRedirectToWallet('https://medusa-wallet.invalid/other?code=1', DEFAULT_REDIRECT_URI)).toBe(false)
    expect(isRedirectToWallet('https://as.medusa.test/callback?code=1', DEFAULT_REDIRECT_URI)).toBe(false)
    expect(isRedirectToWallet('medusa-wallet://authorization?code=1', 'medusa-wallet://authorization')).toBe(true)
    expect(isRedirectToWallet('not a url', DEFAULT_REDIRECT_URI)).toBe(false)
  })

  it('follows absolute and relative redirects and stops at the wallet without requesting it', async () => {
    const { fetch, requested } = fakeFetch({
      [AUTHORIZE]: redirect('https://upstream.medusa.test/authorize?state=1'),
      'https://upstream.medusa.test/authorize?state=1': redirect('/back?code=upstream'),
      'https://upstream.medusa.test/back?code=upstream': redirect(CALLBACK),
    })

    await expect(
      followAuthorizationRedirects(AUTHORIZE, DEFAULT_REDIRECT_URI, { fetch, allowInsecureHttp: false }),
    ).resolves.toBe(CALLBACK)
    expect(requested).toHaveLength(3)
  })

  it('fails with the server answer when it does not redirect, e.g. to show a login page', async () => {
    const { fetch } = fakeFetch({
      [AUTHORIZE]: () => Response.json({ error: 'invalid_request' }, { status: 400 }),
    })

    const error = await followAuthorizationRedirects(AUTHORIZE, DEFAULT_REDIRECT_URI, {
      fetch,
      allowInsecureHttp: false,
    }).catch((thrown: unknown) => thrown)
    expect(error).toBeInstanceOf(IssuanceError)
    expect((error as IssuanceError).message).toMatch(/HTTP 400/)
    expect((error as IssuanceError).response).toEqual({ error: 'invalid_request' })
  })

  it('refuses plain-http hops unless insecure http is allowed', async () => {
    const routes = {
      [AUTHORIZE]: redirect('http://upstream.medusa.test/authorize'),
      'http://upstream.medusa.test/authorize': redirect(CALLBACK),
    }

    await expect(
      followAuthorizationRedirects(AUTHORIZE, DEFAULT_REDIRECT_URI, { ...fakeFetch(routes), allowInsecureHttp: false }),
    ).rejects.toThrow(/not https/)
    await expect(
      followAuthorizationRedirects(AUTHORIZE, DEFAULT_REDIRECT_URI, { ...fakeFetch(routes), allowInsecureHttp: true }),
    ).resolves.toBe(CALLBACK)
  })

  it('gives up on a redirect loop', async () => {
    const { fetch } = fakeFetch({ [AUTHORIZE]: redirect(AUTHORIZE) })

    await expect(
      followAuthorizationRedirects(AUTHORIZE, DEFAULT_REDIRECT_URI, { fetch, allowInsecureHttp: false }),
    ).rejects.toThrow(/more than 10 times/)
  })
})

describe('authorization session', () => {
  const resolvedOffer = {
    credentialOfferPayload: {
      credential_issuer: 'https://issuer.medusa.test',
      credential_configuration_ids: ['pid-sd-jwt'],
      grants: { authorization_code: { issuer_state: 'state-1' } },
    },
    offeredCredentialConfigurations: { 'pid-sd-jwt': { format: 'dc+sd-jwt', vct: 'urn:eudi:pid:1' } },
    metadata: { credentialIssuer: { credential_issuer: 'https://issuer.medusa.test' }, authorizationServers: [] },
  } as unknown as OpenId4VciResolvedCredentialOffer
  const jwk = Kms.PublicJwk.fromUnknown({
    ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }),
    kid: 'dpop-key',
  })

  it('survives a JSON round trip with the DPoP key id and the resolved offer', () => {
    const session = toAuthorizationSession(
      resolvedOffer,
      {
        clientId: 'medusa-wallet',
        redirectUri: DEFAULT_REDIRECT_URI,
        credentialConfigurationIds: ['pid-sd-jwt'],
        encrypt: true,
      },
      { codeVerifier: 'verifier', state: 'the-state' },
      { alg: 'ES256', jwk },
    )
    const persisted = JSON.parse(JSON.stringify(session)) as typeof session

    expect(persisted).toEqual(session)
    expect(persisted).toMatchObject({
      credentialIssuer: 'https://issuer.medusa.test',
      credentialConfigurationIds: ['pid-sd-jwt'],
      codeVerifier: 'verifier',
      state: 'the-state',
      encrypt: true,
    })
    const restored = fromAuthorizationSession(persisted)
    expect(restored.resolvedCredentialOffer).toEqual(resolvedOffer)
    expect(restored.dpop?.alg).toBe('ES256')
    expect(restored.dpop?.jwk.keyId).toBe('dpop-key')
    expect(restored.dpop?.jwk.equals(jwk)).toBe(true)
  })

  it('refuses a session startAuthorization did not make', () => {
    const forged = {
      credentialIssuer: 'x',
      clientId: 'x',
      redirectUri: DEFAULT_REDIRECT_URI,
      credentialConfigurationIds: undefined,
      codeVerifier: undefined,
      dpop: undefined,
      resolvedOffer: {},
    }

    expect(() => fromAuthorizationSession(forged)).toThrow(TypeError)
  })
})
