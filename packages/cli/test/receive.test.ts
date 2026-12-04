import type { ResolvedOffer } from '@medusa-wallet/core'
import { describe, expect, it } from 'vitest'
import { chooseFlow } from '../src/commands/receive.js'

const offer = (grants: ResolvedOffer['grants']): ResolvedOffer => ({
  credentialIssuer: 'https://issuer.medusa.test',
  credentialConfigurations: [],
  grants,
})
const preAuthorizedCode = { txCode: undefined }
const authorizationCode = { issuerState: 'state-1' }

describe('receive flow selection', () => {
  it('prefers the pre-authorized flow, which needs no login', () => {
    expect(chooseFlow(offer({ preAuthorizedCode, authorizationCode }), {})).toBe('pre_authorized_code')
  })

  it('runs the authorization code flow when it is the only grant', () => {
    expect(chooseFlow(offer({ authorizationCode }), {})).toBe('authorization_code')
  })

  it('runs the authorization code flow when an authorization flag asks for it', () => {
    const both = offer({ preAuthorizedCode, authorizationCode })
    expect(chooseFlow(both, { manualLogin: true })).toBe('authorization_code')
    expect(chooseFlow(both, { redirectUri: 'https://wallet.medusa.test/cb' })).toBe('authorization_code')
    expect(chooseFlow(both, { clientId: 'medusa' })).toBe('authorization_code')
  })

  it('leaves an offer without grants to the pre-authorized flow, which reports the missing grant', () => {
    expect(chooseFlow(offer({}), {})).toBe('pre_authorized_code')
  })
})
