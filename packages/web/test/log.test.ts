import { WalletOpenError } from '@medusa-wallet/core'
import { cleanup, render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import ExchangeLog from '../src/components/ExchangeLog.svelte'
import IssuanceDetail from '../src/components/IssuanceDetail.svelte'
import { exchange, finding, message, stubWallet, verification, verificationLog } from './support.js'

const at = (ms: number) => new Date(Date.UTC(2026, 4, 20, 12, 32, 0, ms)).toISOString()

/** A failed pre-authorized issuance: the offer resolved, the token request was form-encoded and refused. */
function failed() {
  return exchange({
    id: 'ex-9',
    status: 'failed',
    credentialIds: [],
    error: {
      name: 'IssuanceError',
      message: 'Token request failed: invalid_grant',
      detail: { error: 'invalid_grant' },
    },
    steps: [
      exchange().steps[0] as ReturnType<typeof exchange>['steps'][number],
      {
        name: 'authorization',
        startedAt: at(500),
        finishedAt: at(900),
        error: { name: 'IssuanceError', message: 'Token request failed: invalid_grant' },
        messages: [
          message({
            request: {
              method: 'POST',
              url: 'https://issuer.example/token',
              headers: { 'content-type': 'application/x-www-form-urlencoded', dpop: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln' },
              body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre-authorized_code=abc',
              at: at(500),
            },
            response: {
              status: 400,
              statusText: 'Bad Request',
              headers: { 'content-type': 'application/json' },
              body: '{"error":"invalid_grant"}',
              at: at(740),
            },
          }),
          message({
            request: { method: 'GET', url: 'https://issuer.example/status', headers: {}, at: at(800) },
            response: undefined,
            error: { message: 'Failed to fetch', at: at(850) },
          }),
        ],
      },
      { name: 'storage', startedAt: at(900), finishedAt: at(900), messages: [] },
    ],
  })
}

function setup(found = failed()) {
  const wallet = stubWallet()
  wallet.stub.exchanges.get.mockResolvedValue(found)
  render(ExchangeLog, { id: found.id, getWallet: wallet.getWallet })
  return wallet
}

afterEach(() => vi.restoreAllMocks())

/** A succeeded issuance whose federation step trusted the issuer through the Credimi anchor. */
function trusted() {
  const anchor = 'https://federation.credimi.io'
  return exchange({
    issuerTrust: {
      status: 'trusted',
      anchor,
      chain: [
        { iss: 'https://issuer.example', sub: 'https://issuer.example', expiresAt: at(0) },
        { iss: anchor, sub: 'https://issuer.example', expiresAt: at(0) },
        { iss: anchor, sub: anchor, expiresAt: at(0) },
      ],
      metadata: { matches: true, differences: [], policy: 'none' },
      checkedAt: at(450),
    },
    steps: [
      exchange().steps[0] as ReturnType<typeof exchange>['steps'][number],
      {
        name: 'federation',
        startedAt: at(400),
        finishedAt: at(450),
        messages: [
          message({
            request: {
              method: 'GET',
              url: 'https://issuer.example/.well-known/openid-federation',
              headers: { accept: 'application/entity-statement+jwt' },
              at: at(400),
            },
          }),
        ],
      },
    ],
  })
}

describe('ExchangeLog', () => {
  it('says in the issuance step who signed each key attestation, and nothing when none was needed', async () => {
    const issuance = { name: 'issuance' as const, startedAt: at(0), finishedAt: at(10), messages: [message()] }
    const claims = { credentialConfigurationId: 'pid', keyStorage: ['iso_18045_high'] }
    const url = 'https://provider.example/keys'
    setup(
      exchange({
        steps: [issuance],
        keyAttestations: [
          { ...claims, proofType: 'jwt', attester: { type: 'wallet_provider', url }, signedBy: 'CN=Provider' },
          { ...claims, proofType: 'attestation', attester: { type: 'medusa' } },
          { ...claims, proofType: 'jwt', attester: { type: 'supplied' }, signedBy: 'CN=Shared' },
        ],
      }),
    )
    const [byProvider, own, shared] = await screen.findAllByRole('table', { name: 'Key attestation' })
    expect(byProvider?.textContent).toContain(`Attested by${url}`)
    expect(byProvider?.textContent).toContain('Signed byCN=Provider')
    expect(byProvider?.textContent).toContain('Key storage claimediso_18045_high')
    expect(own?.textContent).toContain("Attested byMedusa's own test attester (self-signed)")
    expect(shared?.textContent).toContain("Attested byThis deployment's attester")

    cleanup()
    setup(exchange({ steps: [issuance] }))
    await screen.findByRole('heading', { level: 2, name: 'Issuance' })
    expect(screen.queryByRole('table', { name: 'Key attestation' })).toBeNull()
  })

  it('shows one section per step in order, with its timing and how many messages it holds', async () => {
    const { stub } = setup()
    expect(await screen.findByRole('heading', { level: 2, name: 'Offer and metadata' })).toBeTruthy()
    expect(stub.exchanges.get).toHaveBeenCalledWith('ex-9')
    expect(screen.getByRole('heading', { level: 1, name: 'Exchange log' })).toBeTruthy()
    expect(screen.getByText(/Everything the wallet sent to https:\/\/issuer.example/)).toBeTruthy()
    expect(screen.getAllByRole('heading', { level: 2 }).map((heading) => heading.textContent?.trim())).toEqual([
      'Offer and metadata',
      'Authorization',
      'Storage',
    ])
    expect(screen.getAllByLabelText(/messages?$/).map((chip) => chip.getAttribute('aria-label'))).toEqual([
      '2 messages',
      '2 messages',
      '0 messages',
    ])
    const offer = screen.getByRole('region', { name: 'Offer and metadata' })
    expect(
      within(offer)
        .getByText(/Started at/)
        .textContent?.replace(/\s+/g, ' '),
    ).toMatch(/^Started at \d\d:32:00, took 400 ms\.$/)
    expect(screen.getByText('No request in this step: the wallet worked on its own.')).toBeTruthy()
  })

  it('shows what the federation step found about the issuer, above its requests', async () => {
    setup(trusted())

    const step = (await screen.findByRole('heading', { level: 2, name: 'Federation trust' })).closest('section')
    const alert = within(step as HTMLElement).getByRole('status')
    expect(within(alert).getByText('Issuer trusted via https://federation.credimi.io')).toBeTruthy()
    expect(
      within(alert)
        .getAllByRole('listitem')
        .map((item) => item.textContent?.trim()),
    ).toEqual([
      'https://issuer.example',
      'https://federation.credimi.io about https://issuer.example',
      'https://federation.credimi.io',
    ])
    expect(within(step as HTMLElement).getByText(/openid-federation/)).toBeTruthy()
  })

  it('reports an issuer outside every known federation as information, not as an error', async () => {
    setup(
      exchange({
        ...trusted(),
        issuerTrust: {
          status: 'unknown',
          reason: 'https://issuer.example publishes no Entity Configuration (HTTP 404)',
          checkedAt: at(450),
        },
      }),
    )

    const alert = (await screen.findByText('Issuer not in a known federation')).closest('.alert') as HTMLElement
    expect(alert.classList.contains('alert-info')).toBe(true)
    expect(
      within(alert).getByText(
        'https://issuer.example publishes no Entity Configuration (HTTP 404). The wallet does not refuse an issuer for it: issuer trust is report only.',
      ),
    ).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('summarises each message: method, URL, status and duration', async () => {
    setup()
    await screen.findByRole('heading', { level: 2, name: 'Authorization' })
    const summaries = Array.from(document.querySelectorAll('summary'), (summary) =>
      summary.textContent?.replace(/\s+/g, ' ').trim(),
    )
    expect(summaries).toEqual([
      'GET https://issuer.example/offers/1 200 OK 120 ms',
      'GET https://issuer.example/.well-known/openid-credential-issuer 200 100 ms',
      'POST https://issuer.example/token 400 Bad Request 240 ms',
      'GET https://issuer.example/status No answer 50 ms',
    ])
    expect(screen.getByText('400 Bad Request').classList.contains('log-status-client')).toBe(true)
    expect(screen.getByText('No answer').classList.contains('log-status-error')).toBe(true)
  })

  it('shows the error where the exchange failed, with what the issuer answered', async () => {
    setup()
    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('IssuanceError')).toBeTruthy()
    expect(within(alert).getByText('Token request failed: invalid_grant')).toBeTruthy()
    expect(within(alert).getByRole('group', { name: 'Issuer response' }).textContent).toContain('invalid_grant')
    const section = screen.getByRole('region', { name: /Authorization/ })
    expect(within(section).getByRole('alert')).toBe(alert)
  })

  it('shows a notification the issuer rejected in its own step, the issuance still succeeded', async () => {
    setup(
      exchange({
        id: 'ex-2',
        steps: [
          exchange().steps[0] as ReturnType<typeof exchange>['steps'][number],
          {
            name: 'notification',
            startedAt: at(900),
            finishedAt: at(1000),
            error: { name: 'IssuanceError', message: 'Notification (credential_accepted) failed' },
            messages: [
              message({
                request: { method: 'POST', url: 'https://issuer.example/notification', headers: {}, at: at(900) },
                response: { status: 400, headers: {}, body: '{"error":"invalid_notification_id"}', at: at(950) },
              }),
            ],
          },
        ],
      }),
    )
    const section = await screen.findByRole('region', { name: /Notification/ })
    expect(within(section).getByRole('alert').textContent).toContain('Notification (credential_accepted) failed')
    expect(within(section).getByText('POST')).toBeTruthy()
    expect(screen.getAllByRole('alert')).toHaveLength(1)
  })

  it('opens a message on demand: headers as a table, a form body decoded, a JSON body pretty-printed', async () => {
    setup()
    const user = userEvent.setup()
    await user.click(await screen.findByText('https://issuer.example/token'))

    const requestHeaders = screen.getByRole('table', { name: 'Request headers' })
    expect(within(requestHeaders).getByRole('rowheader', { name: 'dpop' })).toBeTruthy()
    expect(within(requestHeaders).getByText('eyJhbGciOiJFUzI1NiJ9.e30.c2ln')).toBeTruthy()
    const form = screen.getByRole('table', { name: 'Request body, form fields' })
    expect(within(form).getByText('urn:ietf:params:oauth:grant-type:pre-authorized_code')).toBeTruthy()
    expect(within(form).getByText('pre-authorized_code')).toBeTruthy()
    expect(screen.getByRole('group', { name: 'Request body, as sent' }).textContent).toContain('grant_type=urn%3A')
    expect(screen.getByRole('group', { name: 'Response body' }).textContent).toContain('"error": "invalid_grant"')
  })

  it('shows the proof a credential request carried, an attestation proof included', async () => {
    const keyAttestation = 'eyJ0eXAiOiJrZXktYXR0ZXN0YXRpb24rand0In0.eyJub25jZSI6Im4tMSJ9.c2ln'
    setup(
      exchange({
        steps: [
          {
            name: 'issuance',
            startedAt: at(0),
            messages: [
              message({
                request: {
                  method: 'POST',
                  url: 'https://issuer.example/credential',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({
                    credential_configuration_id: 'pid-sd-jwt',
                    proofs: { attestation: [keyAttestation] },
                  }),
                  at: at(0),
                },
              }),
            ],
          },
        ],
      }),
    )
    const user = userEvent.setup()
    await user.click(await screen.findByText('https://issuer.example/credential'))

    const body = screen.getByRole('group', { name: 'Request body' }).textContent
    expect(body).toContain('"attestation": [')
    expect(body).toContain(keyAttestation)
  })

  it('shows why a request got no answer', async () => {
    setup()
    const user = userEvent.setup()
    await user.click(await screen.findByText('https://issuer.example/status'))
    const alerts = screen.getAllByRole('alert')
    expect(alerts.some((alert) => alert.textContent?.includes('Failed to fetch'))).toBe(true)
    expect(screen.getByText('No body')).toBeTruthy()
    expect(screen.getByText('No headers')).toBeTruthy()
  })

  it('shows an encrypted request and response as sent, with their plaintext', async () => {
    setup(
      exchange({
        steps: [
          {
            name: 'issuance',
            startedAt: at(0),
            messages: [
              message({
                request: {
                  method: 'POST',
                  url: 'https://issuer.example/credential',
                  headers: { 'content-type': 'application/jwt' },
                  body: 'eyJhbGciOiJFQ0RILUVTIn0..aXY.cmVx.dGFn',
                  plaintext: '{"credential_configuration_id":"pid-sd-jwt"}',
                  at: at(0),
                },
                response: {
                  status: 200,
                  headers: { 'content-type': 'application/jwt' },
                  body: 'eyJhbGciOiJFQ0RILUVTIn0..aXY.cmVz.dGFn',
                  plaintext: '{"credentials":[{"credential":"eyJ.sd.jwt~"}]}',
                  at: at(10),
                },
              }),
            ],
          },
        ],
      }),
    )
    const user = userEvent.setup()
    await user.click(await screen.findByText('https://issuer.example/credential'))

    expect(screen.getAllByText('JWE, as sent')).toHaveLength(2)
    expect(screen.getByRole('group', { name: 'Request body' }).textContent).toBe(
      'eyJhbGciOiJFQ0RILUVTIn0..aXY.cmVx.dGFn',
    )
    expect(screen.getByText('Body before encryption')).toBeTruthy()
    expect(screen.getByRole('group', { name: 'Request body before encryption' }).textContent).toContain(
      '"credential_configuration_id": "pid-sd-jwt"',
    )
    expect(screen.getByText('Body, decrypted')).toBeTruthy()
    expect(screen.getByRole('group', { name: 'Response body, decrypted' }).textContent).toContain('"eyJ.sd.jwt~"')
  })

  it('shows no plaintext for a body sent in clear', async () => {
    setup()
    const user = userEvent.setup()
    await user.click(await screen.findByText('https://issuer.example/token'))
    expect(screen.queryByText('Body before encryption')).toBeNull()
    expect(screen.queryByText('Body, decrypted')).toBeNull()
  })

  it('labels tokens and base64 bodies as such', async () => {
    setup(
      exchange({
        steps: [
          {
            name: 'issuance',
            startedAt: at(0),
            messages: [
              message({
                request: { method: 'POST', url: 'https://issuer.example/credential', headers: {}, at: at(0) },
                response: {
                  status: 200,
                  headers: { 'content-type': 'application/statuslist+jwt' },
                  body: 'eyJhbGciOiJFUzI1NiJ9.eyJzdGF0dXMiOjB9.c2ln',
                  at: at(10),
                },
              }),
              message({
                request: { method: 'GET', url: 'https://issuer.example/cbor', headers: {}, at: at(20) },
                response: {
                  status: 200,
                  headers: { 'content-type': 'application/cbor' },
                  body: 'oWFhAQ==',
                  encoding: 'base64',
                  at: at(30),
                },
              }),
            ],
          },
        ],
      }),
    )
    const user = userEvent.setup()
    await user.click(await screen.findByText('https://issuer.example/credential'))
    await user.click(screen.getByText('https://issuer.example/cbor'))
    expect(screen.getByText('JWT, as sent')).toBeTruthy()
    expect(screen.getByText('Base64 of application/cbor')).toBeTruthy()
    expect(screen.getAllByRole('group', { name: 'Response body' }).map((group) => group.textContent)).toEqual([
      'eyJhbGciOiJFUzI1NiJ9.eyJzdGF0dXMiOjB9.c2ln',
      'oWFhAQ==',
    ])
  })

  it('downloads the exchange as JSON', async () => {
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:log')
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    setup()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Download JSON' }))

    expect(click).toHaveBeenCalledTimes(1)
    expect((click.mock.contexts[0] as HTMLAnchorElement).download).toBe('medusa-exchange-ex-9.json')
    const blob = createObjectURL.mock.calls[0]?.[0] as Blob
    expect(JSON.parse(await blob.text())).toMatchObject({ id: 'ex-9', status: 'failed' })
  })

  it('leads to the credential it stored, or to the issuance when it stored none', async () => {
    setup(exchange({ id: 'ex-ok', credentialIds: ['cred-1'] }))
    const credentialLink = await screen.findByRole('link', { name: 'See the credential' })
    expect(credentialLink.getAttribute('href')).toBe('#/credentials/cred-1')
    expect(screen.queryByRole('link', { name: 'See the issuance' })).toBeNull()
    cleanup()

    setup()
    expect((await screen.findByRole('link', { name: 'See the issuance' })).getAttribute('href')).toBe(
      '#/issuances/ex-9',
    )
    expect(screen.queryByRole('link', { name: 'See the credential' })).toBeNull()
  })

  it('shows a verification: the request with the verifier trust and warnings, then the presentation', async () => {
    setup(verification({ findings: [finding()] }))

    await screen.findByRole('heading', { level: 2, name: 'Presentation' })
    const steps = screen.getAllByRole('heading', { level: 2 })
    expect(steps.map((step) => step.textContent)).toEqual(['Presentation request', 'Presentation'])
    const request = (steps[0] as HTMLElement).closest('section') as HTMLElement
    const trust = within(request).getByText('Verifier not trusted').closest('.alert') as HTMLElement
    expect(trust.classList.contains('alert-info')).toBe(true)
    expect(
      within(trust).getByText(
        'The trust policy is presented-chain. The wallet presents to the verifier either way, unless strict mode is on for trust: verifier trust is report only.',
      ),
    ).toBeTruthy()
    const found = within(request).getByText('1 finding').closest('.alert') as HTMLElement
    expect(found.textContent).toContain('request_uri_method=post: no wallet_metadata sent')
    expect(found.textContent).toContain('vp.request.request_uri_post · OpenID4VP 1.0 §5.10')
    expect(screen.getByText(/Everything the wallet sent to x509_hash:verifier-hash/)).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See the credential' }).getAttribute('href')).toBe('#/credentials/cred-1')
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('shows each finding in the step it was found in, from the level up', async () => {
    const { step: _, ...stepless } = finding({ code: 'presentation.unclassified', message: 'kept before findings' })
    const answered = finding({ code: 'vp.response.x', message: 'found answering', step: 'presentation' })
    const fact = finding({ code: 'vp.response.y', severity: 'info', message: 'a fact', step: 'presentation' })
    setup(verification({ findings: [finding(), stepless, answered, fact] }))

    await screen.findByRole('heading', { level: 2, name: 'Presentation' })
    const [request, presentation] = screen
      .getAllByRole('heading', { level: 2 })
      .map((heading) => heading.closest('section') as HTMLElement)
    const inRequest = within(request as HTMLElement)
      .getByText('2 findings')
      .closest('.alert') as HTMLElement
    expect(inRequest.textContent).toContain('no wallet_metadata sent')
    expect(inRequest.textContent).toContain('kept before findings')
    const inPresentation = within(presentation as HTMLElement)
      .getByText('1 finding')
      .closest('.alert') as HTMLElement
    expect(inPresentation.textContent).toContain('found answering')
    expect(inPresentation.textContent).toContain('1 more finding is below the level shown (Settings).')
  })

  it('shows a refused presentation with what the verifier answered', async () => {
    setup(
      verification({
        status: 'failed',
        error: {
          name: 'PresentationError',
          message: 'The verifier refused the presentation (HTTP 400)',
          detail: { status: 400, body: { error: 'invalid_request' } },
        },
      }),
    )
    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('PresentationError')).toBeTruthy()
    expect(within(alert).getByRole('group', { name: 'Verifier response' }).textContent).toContain('invalid_request')
  })

  it('decodes a request_uri_method=post: what was sent, the encrypted answer and the wallet_nonce check', async () => {
    const log = verificationLog()
    log.request.requestUriPost = {
      sent: { walletMetadata: { jwks: { keys: [{ kid: 'medusa-request-1' }] } }, walletNonce: 'wn-1' },
      answer: { encrypted: true, jweHeader: { alg: 'ECDH-ES', enc: 'A256GCM', kid: 'medusa-request-1' } },
      walletNonce: { check: 'mismatch', received: 'wn-0' },
      clientId: { request: 'x509_hash:other', requestObject: 'x509_hash:verifier-hash', match: false },
    }
    setup(verification({ verification: log }))
    const user = userEvent.setup()

    const decoded = await screen.findByRole('group', { name: 'Decoded request' })
    const summary = within(decoded).getByText('Request URI POST', { selector: '.log-facet' })
    expect(summary.closest('details')?.textContent).toContain('wallet_nonce: mismatch')
    await user.click(summary)
    const table = within(decoded).getByRole('table', { name: 'Request URI POST' })
    for (const name of [
      /Encryption key offered medusa-request-1/,
      /wallet_nonce sent wn-1/,
      /wallet_nonce check Came back as another value/,
      /wallet_nonce received wn-0/,
      /Request Object Encrypted, ECDH-ES A256GCM/,
      /client_id of the request x509_hash:other/,
      /client_ids match No/,
    ]) {
      expect(within(table).getByRole('row', { name })).toBeTruthy()
    }
  })

  it('decodes the request: the Request Object, the verifier and its certificates, client_metadata, DCQL and matching', async () => {
    setup(verification({ verification: verificationLog() }))
    const user = userEvent.setup()

    const decoded = await screen.findByRole('group', { name: 'Decoded request' })
    const open = async (title: string) => {
      const summary = within(decoded).getByText(title, { selector: '.log-facet' })
      await user.click(summary)
      return summary.closest('details') as HTMLElement
    }
    const request = await open('Request')
    const facts = within(request).getByRole('table', { name: 'Request' })
    expect(within(facts).getByRole('row', { name: /Client id x509_hash:verifier-hash/ })).toBeTruthy()
    expect(within(facts).getByRole('row', { name: /Delivery By reference, GET/ })).toBeTruthy()
    expect(within(facts).getByRole('row', { name: /Signer key thumbprint signer-thumbprint/ })).toBeTruthy()
    const requestObject = await open('Request Object')
    expect(within(requestObject).getByRole('group', { name: 'Request Object header' }).textContent).toContain(
      'oauth-authz-req+jwt',
    )
    expect(within(requestObject).getByRole('group', { name: 'Request Object, as received' }).textContent).toBe(
      'eyJhbGciOiJFUzI1NiJ9.e30.c2ln',
    )
    const certificates = await open('Signer certificates')
    expect(within(certificates).getByRole('row', { name: /Subject CN=verifier.example/ })).toBeTruthy()
    expect(within(await open('client_metadata')).getByRole('group', { name: 'client_metadata' }).textContent).toContain(
      'enc-1',
    )
    expect(within(await open('DCQL query')).getByRole('group', { name: 'DCQL query' }).textContent).toContain(
      'dc+sd-jwt',
    )
    const matching = within(await open('Matching')).getByRole('table', { name: 'Matching' })
    expect(within(matching).getByRole('row', { name: /pid cred-1 cred-2: claim \["given_name"\]/ })).toBeTruthy()
  })

  it('decodes the answer: what was presented, the SD-JWT VC, the encryption and the verifier answer', async () => {
    setup(verification({ verification: verificationLog() }))
    const user = userEvent.setup()

    const decoded = await screen.findByRole('group', { name: 'Decoded answer' })
    const open = async (title: string) => {
      const summary = within(decoded).getByText(title, { selector: '.log-facet' })
      await user.click(summary)
      return summary.closest('details') as HTMLElement
    }
    const presented = within(await open('Presented')).getByRole('table', { name: 'Presented' })
    expect(within(presented).getByRole('row', { name: 'pid cred-1 given_name, address.locality' })).toBeTruthy()
    expect(within(decoded).getByText('SD-JWT VC · 1 disclosure · key binding')).toBeTruthy()
    const token = await open('vp_token · pid')
    const disclosures = within(token).getByRole('table', { name: 'vp_token · pid, disclosures' })
    expect(within(disclosures).getByRole('row', { name: 'given_name "Ada" digest-1' })).toBeTruthy()
    expect(within(token).getByRole('group', { name: 'vp_token · pid, key binding payload' }).textContent).toContain(
      'n-0S6',
    )
    const encryption = await open('Response encryption')
    expect(within(encryption).getByRole('row', { name: /Verifier key thumbprint verifier-thumbprint/ })).toBeTruthy()
    expect(within(encryption).getByRole('group', { name: 'Response encryption, JWE header' }).textContent).toContain(
      'epk',
    )
    const answer = await open('Verifier answer')
    expect(within(answer).getByRole('row', { name: 'redirect_uri https://verifier.example/done' })).toBeTruthy()
    expect(within(decoded).queryByText('Error Response')).toBeNull()
  })

  it('shows the error code of a failed verification, and the Error Response sent', async () => {
    const log = verificationLog({
      presentation: undefined,
      errorResponse: {
        error: 'access_denied',
        errorDescription: 'No credential in the wallet satisfies the query pid',
        verifierResponse: { status: 200, body: {} },
        payload: { error: 'access_denied', state: 'st-1' },
      },
      verifierResponse: { status: 200, body: {} },
      redirectUri: undefined,
    })
    setup(
      verification({
        status: 'failed',
        credentialIds: [],
        verification: { ...log, request: { parameters: log.request.parameters, payload: log.request.payload ?? {} } },
        error: {
          name: 'NoMatchingCredentialError',
          message: 'No credential in the wallet satisfies the query pid',
          code: 'access_denied',
        },
      }),
    )
    const user = userEvent.setup()

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('access_denied')).toBeTruthy()
    const decoded = screen.getByRole('group', { name: 'Decoded answer' })
    const summary = within(decoded).getByText('Error Response', { selector: '.log-facet' })
    await user.click(summary)
    const sent = summary.closest('details') as HTMLElement
    expect(within(sent).getByRole('row', { name: 'error access_denied' })).toBeTruthy()
    expect(within(sent).getByRole('group', { name: 'Error Response, as sent' }).textContent).toContain('st-1')
    const request = screen.getByRole('group', { name: 'Decoded request' })
    expect(within(request).getByText('Not resolved')).toBeTruthy()
  })

  it('says so when the exchange is gone', async () => {
    const wallet = stubWallet()
    render(ExchangeLog, { id: 'gone', getWallet: wallet.getWallet })
    expect(await screen.findByText('No such exchange')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Download JSON' })).toBeNull()
  })

  it('shows the error when the wallet cannot be opened', async () => {
    render(ExchangeLog, {
      id: 'x',
      getWallet: () => Promise.reject(new WalletOpenError('Could not open the wallet store')),
    })
    expect(await screen.findByText('Could not open the wallet store')).toBeTruthy()
  })
})

describe('IssuanceDetail', () => {
  function detail(found = failed()) {
    const wallet = stubWallet()
    wallet.stub.exchanges.get.mockResolvedValue(found)
    const deleted: string[] = []
    render(IssuanceDetail, { id: found.id, getWallet: wallet.getWallet, ondeleted: () => deleted.push(found.id) })
    return { ...wallet, deleted }
  }

  it('shows a failed issuance: status, issuer, what was offered, times and the error', async () => {
    detail()
    expect(await screen.findByRole('heading', { level: 1, name: 'Failed issuance' })).toBeTruthy()
    expect(screen.getByText('Failed').classList.contains('status-failed')).toBe(true)
    expect(screen.getByText('https://issuer.example')).toBeTruthy()
    expect(screen.getByText('urn:eudi:pid:1 · SD-JWT VC')).toBeTruthy()
    expect(screen.getByText('No credential')).toBeTruthy()
    expect(screen.getByText(/^openid-credential-offer:\/\/\?credential_offer_uri=/)).toBeTruthy()
    const alert = screen.getByRole('alert')
    expect(within(alert).getByText('Token request failed: invalid_grant')).toBeTruthy()
    expect(within(alert).getByRole('group', { name: 'Issuer response' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See the exchange log' }).getAttribute('href')).toBe('#/issuances/ex-9/log')
  })

  it('says what the federation found about the issuer', async () => {
    detail(trusted())
    const row = (await screen.findByText('Issuer trust')).closest('div') as HTMLElement
    expect(within(row).getByText('trusted via https://federation.credimi.io')).toBeTruthy()
  })

  it('says when the issuer trust was not checked', async () => {
    detail()
    const row = (await screen.findByText('Issuer trust')).closest('div') as HTMLElement
    expect(within(row).getByText('Not checked')).toBeTruthy()
  })

  it('labels detail that is not an issuer response as such', async () => {
    detail(
      exchange({
        status: 'failed',
        error: { name: 'TxCodeRequiredError', message: 'The offer requires a tx_code', detail: { length: 4 } },
      }),
    )
    expect(await screen.findByRole('group', { name: 'Detail' })).toBeTruthy()
  })

  it('deletes the issuance once confirmed', async () => {
    const { stub, deleted } = detail()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(screen.getByText('The wallet forgets the log of this issuance for good.')).toBeTruthy()
    await user.click(screen.getByRole('button', { name: 'Delete issuance' }))
    expect(stub.exchanges.delete).toHaveBeenCalledWith('ex-9')
    expect(stub.delete).not.toHaveBeenCalled()
    await expect.poll(() => deleted).toEqual(['ex-9'])
  })

  it('says so when the issuance is gone', async () => {
    const wallet = stubWallet()
    render(IssuanceDetail, { id: 'gone', getWallet: wallet.getWallet, ondeleted: () => {} })
    expect(await screen.findByText('No such issuance')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull()
  })
})
