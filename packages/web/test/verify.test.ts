import {
  MedusaError,
  NoMatchingCredentialError,
  PresentationError,
  PresentationRequestError,
  type RequestUriPostOptions,
  type ResolvedPresentationRequest,
} from '@medusa-wallet/core'
import { render, screen, within } from '@testing-library/svelte'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import Verify from '../src/components/Verify.svelte'
import { credential, declineResult, finding, presentationRequest, presentationResult, stubWallet } from './support.js'

const REQUEST_URI =
  'openid4vp://?client_id=x509_hash%3Averifier-hash&request_uri=https%3A%2F%2Fverifier.example%2Frequest%2F1'

function setup(
  request: ResolvedPresentationRequest = presentationRequest(),
  proxyUrl = 'https://it.proxy.credimi.io/',
  props: { requestUriPost?: RequestUriPostOptions; scopes?: Record<string, Record<string, unknown>> } = {},
) {
  const wallet = stubWallet()
  wallet.stub.resolveRequest.mockResolvedValue(request)
  wallet.stub.list.mockResolvedValue([credential()])
  render(Verify, { getWallet: wallet.getWallet, proxyUrl, ...props })
  return { ...wallet, request }
}

/** Pastes the request and resolves it; resolves once the verifier shows (or the resolution failed). */
async function resolve(options: { notify?: boolean } = {}) {
  const user = userEvent.setup()
  await user.click(screen.getByLabelText('Request deeplink'))
  await user.paste(REQUEST_URI)
  if (options.notify) await user.click(screen.getByRole('switch', { name: 'Tell the verifier when something fails' }))
  await user.click(screen.getByRole('button', { name: 'Resolve' }))
  await screen.findByRole('heading', { level: 2, name: 'Verifier' }).catch(() => screen.findByRole('alert'))
  return user
}

const kv = (term: string) => screen.getByText(term, { selector: 'dt' }).nextElementSibling?.textContent?.trim()

/** The PID request with two candidates for `pid`: `cred-2`, stored last, first. */
function twoCandidates() {
  return presentationRequest({
    matches: {
      pid: [
        { credentialId: 'cred-2', disclosedPaths: [['given_name']] },
        { credentialId: 'cred-1', disclosedPaths: [['given_name']] },
      ],
    },
  })
}

describe('Verify', () => {
  it('asks for a request, with telling the verifier about failures off until switched on', () => {
    setup()
    expect((screen.getByRole('button', { name: 'Resolve' }) as HTMLButtonElement).disabled).toBe(true)
    const notify = screen.getByRole('switch', { name: 'Tell the verifier when something fails' }) as HTMLInputElement
    expect(notify.checked).toBe(false)
    expect(screen.queryByRole('button', { name: 'Share' })).toBeNull()
  })

  it('shows the verifier and what it asks for once the request resolves', async () => {
    const { stub } = setup()
    await resolve()

    expect(stub.resolveRequest).toHaveBeenCalledWith(REQUEST_URI, {})
    expect(kv('Client id')).toBe('x509_hash:verifier-hash')
    expect(kv('Client id prefix')).toBe('x509_hash')
    expect(kv('Signer')).toBe('x5c · ES256')
    expect(kv('Delivery')).toBe('By reference, GET')
    expect(kv('Response mode')).toBe('direct_post.jwt')
    expect(kv('Response URI')).toBe('https://verifier.example/response')
    const trust = screen.getByText('Verifier not trusted').closest('.alert') as HTMLElement
    expect(trust.classList.contains('alert-info')).toBe(true)
    expect(within(trust).getByText(/The trust policy is presented-chain\. .*report only\./)).toBeTruthy()
    const chain = screen.getByRole('list', { name: 'Certificate chain, leaf first' })
    expect(chain.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      'CN=verifier.example, issued by CN=verifier.example, valid 01/01/2026 to 01/01/2028, DNS verifier.example',
    )

    const query = screen.getByRole('group', { name: 'pid' })
    expect(within(query).getByText('SD-JWT VC · urn:eudi:pid:1')).toBeTruthy()
    expect(
      within(query)
        .getByText(/^Asks for/)
        .textContent?.replace(/\s+/g, ' ')
        .trim(),
    ).toBe('Asks for given_name')
    expect(
      within(query)
        .getByRole('link', { name: /^urn:eudi:pid:1 · SD-JWT VC · stored / })
        .getAttribute('href'),
    ).toBe('#/credentials/cred-1')
    const table = within(query).getByRole('table', { name: 'Claims to disclose for pid' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows.map((row) => within(row).getAllByRole('cell')[0]?.textContent)).toEqual([
      'given_name',
      'address',
      'nationalities',
      'portrait',
    ])
    expect(within(rows[0] as HTMLElement).getByText('Ada')).toBeTruthy()
    expect(within(rows[0] as HTMLElement).getByText('Requested')).toBeTruthy()
    expect(within(rows[0] as HTMLElement).queryByRole('switch')).toBeNull()
    const extra = within(rows[1] as HTMLElement).getByRole('switch', { name: 'Disclose address for pid' })
    expect((extra as HTMLInputElement).checked).toBe(false)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('shows what a request_uri_method=post sent and the wallet_nonce check, with the settings passed to core', async () => {
    const settings = { walletMetadata: true, walletNonce: true, encryption: false }
    const { stub } = setup(
      presentationRequest({
        requestDelivery: {
          type: 'by_reference',
          requestUri: 'https://verifier.example/request/1',
          requestUriMethod: 'post',
          post: {
            sent: { walletMetadata: { vp_formats_supported: {} }, walletNonce: 'wn-1' },
            answer: { encrypted: false },
            walletNonce: { check: 'missing' },
            clientId: { request: 'x509_hash:verifier-hash', requestObject: 'x509_hash:verifier-hash', match: true },
          },
        },
      }),
      undefined,
      { requestUriPost: settings },
    )
    await resolve()

    expect(stub.resolveRequest).toHaveBeenCalledWith(REQUEST_URI, { requestUriPost: settings })
    expect(kv('Delivery')).toBe('By reference, POST')
    const table = screen.getByRole('table', { name: 'Request URI POST' })
    const row = (label: string) => within(table).getByText(label, { selector: 'th' }).nextElementSibling?.textContent
    expect(row('wallet_metadata')).toBe('Sent')
    expect(row('Encryption key offered')).toBe('None')
    expect(row('wallet_nonce sent')).toBe('wn-1')
    expect(row('wallet_nonce check')).toBe('Missing from the Request Object')
    expect(row('Request Object')).toBe('Signed, not encrypted')
    expect(row('client_ids match')).toBe('Yes')
    expect(screen.getByRole('group', { name: 'wallet_metadata, as sent' }).textContent).toContain(
      'vp_formats_supported',
    )
  })

  it('shows no request_uri POST for a request fetched with GET', async () => {
    setup()
    await resolve()
    expect(screen.queryByRole('table', { name: 'Request URI POST' })).toBeNull()
  })

  it('shows what the request was found with, from the level up, with code and spec', async () => {
    const fact = finding({ code: 'vp.response.mode_unencrypted', severity: 'info', message: 'answered in clear' })
    setup(presentationRequest({ findings: [finding(), fact] }))
    await resolve()
    const alert = screen.getByText('What the request was found with').closest('.alert') as HTMLElement
    expect(alert.classList.contains('alert-warning')).toBe(true)
    expect(alert.textContent).toContain('Warning · Presentation: request_uri_method=post: no wallet_metadata sent')
    expect(alert.textContent).toContain('vp.request.request_uri_post · OpenID4VP 1.0 §5.10')
    expect(alert.textContent).not.toContain('answered in clear')
    expect(alert.textContent).toContain('1 more finding is below the level shown (Settings).')
  })

  it('shows a chain the verifier trust anchors do not reach as an error, the verifier not trusted', async () => {
    const base = presentationRequest()
    const reason = 'the root CN=Other Root is not a verifier trust anchor'
    setup(
      presentationRequest({
        verifier: {
          ...base.verifier,
          trust: { status: 'unknown', reason, checkedAt: base.verifier.trust.checkedAt },
        },
        findings: [
          finding({
            code: 'trust.verifier.untrusted',
            severity: 'error',
            area: 'trust',
            message: `the x5c of the request: ${reason}`,
            spec: 'OpenID4VP 1.0 §5.9.3',
          }),
        ],
      }),
    )
    await resolve()
    const trust = screen.getByText('Verifier not trusted').closest('.alert') as HTMLElement
    expect(trust.textContent).toContain('The root CN=Other Root is not a verifier trust anchor.')
    const alert = screen.getByText('What the request was found with').closest('.alert') as HTMLElement
    expect(alert.textContent).toContain(`Error · Trust (issuers and verifiers): the x5c of the request: ${reason}`)
    expect(alert.textContent).toContain('trust.verifier.untrusted · OpenID4VP 1.0 §5.9.3')
  })

  it('says when the verifier is trusted by its client id', async () => {
    const base = presentationRequest()
    const clientId = 'x509_hash:verifier-hash'
    setup(
      presentationRequest({
        verifier: {
          ...base.verifier,
          trust: { status: 'trusted', anchor: clientId, clientId: true, checkedAt: base.verifier.trust.checkedAt },
        },
      }),
    )
    await resolve()
    const trust = screen.getByText(`Verifier trusted by its client id, ${clientId}`).closest('.alert') as HTMLElement
    expect(trust.classList.contains('alert-success')).toBe(true)
    expect(within(trust).getByText(/one of the wallet's trusted client identifiers \(Settings\)/)).toBeTruthy()
  })

  it('shows who attested the verifier, and its trust findings, area trust', async () => {
    const base = presentationRequest()
    setup(
      presentationRequest({
        verifier: {
          clientIdPrefix: 'verifier_attestation',
          clientId: 'verifier_attestation:verifier.example',
          signer: {
            method: 'verifier_attestation',
            alg: 'ES256',
            attestation: { iss: 'https://attester.example', expiresAt: '2027-01-01T00:00:00.000Z', jwt: 'a.b.c' },
            thumbprint: 'thumb',
          },
          trust: {
            status: 'invalid',
            reason: 'the Verifier Attestation signature does not verify',
            checkedAt: base.verifier.trust.checkedAt,
          },
        },
        findings: [
          finding({
            code: 'trust.verifier_attestation.signature_invalid',
            severity: 'error',
            area: 'trust',
            message: 'the Verifier Attestation signature does not verify',
          }),
        ],
      }),
    )
    await resolve()
    expect(screen.getByText('Verifier invalid')).toBeTruthy()
    expect(screen.getByText('https://attester.example')).toBeTruthy()
    const alert = screen.getByText('What the request was found with').closest('.alert') as HTMLElement
    expect(alert.textContent).toContain('trust.verifier_attestation.signature_invalid')
  })

  it("shows the attester key fetched from the attester, and the warning that it is the attester's own", async () => {
    const base = presentationRequest()
    setup(
      presentationRequest({
        verifier: {
          clientIdPrefix: 'verifier_attestation',
          clientId: 'verifier_attestation:verifier.example',
          signer: {
            method: 'verifier_attestation',
            alg: 'ES256',
            attestation: {
              iss: 'https://attester.example',
              jwt: 'a.b.c',
              attesterKey: {
                source: 'fetched',
                kid: 'k-1',
                thumbprint: 'tp',
                url: 'https://attester.example/jwks.json',
              },
            },
          },
          trust: {
            status: 'unknown',
            reason: 'no keys are configured for it',
            checkedAt: base.verifier.trust.checkedAt,
          },
        },
        findings: [
          finding({
            code: 'trust.verifier_attestation.key_from_attester',
            severity: 'warning',
            area: 'trust',
            message: "the attester's own key, not one configured as trusted",
          }),
        ],
      }),
    )
    await resolve()
    expect(screen.getByText('k-1 · fetched from https://attester.example/jwks.json, not trusted')).toBeTruthy()
    const alert = screen.getByText('What the request was found with').closest('.alert') as HTMLElement
    expect(alert.textContent).toContain('trust.verifier_attestation.key_from_attester')
  })

  it('shares the default choice: the first candidate with the requested claims', async () => {
    const { stub, request } = setup()
    stub.present.mockResolvedValue(presentationResult({ redirectUri: 'https://verifier.example/done?session=1' }))
    const user = await resolve()
    await user.click(screen.getByRole('button', { name: 'Share' }))

    const success = await screen.findByText('Presented to the verifier')
    expect(stub.present).toHaveBeenCalledWith(request, {
      choice: { credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name']] } } },
    })
    const alert = success.closest('.alert') as HTMLElement
    expect(within(alert).getByText(/accepted 1 credential, answering/)).toBeTruthy()
    // The redirect is shown, never followed.
    expect(within(alert).getByText('https://verifier.example/done?session=1')).toBeTruthy()
    expect(within(alert).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/verifications/vp-1/log',
    )
    expect(within(alert).getByRole('link', { name: 'See all verifications ↗' }).getAttribute('href')).toBe(
      '#/verifications',
    )
    expect((screen.getByRole('button', { name: 'Share' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Decline' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('shows what presenting found after the request, from the level up', async () => {
    const { stub } = setup(presentationRequest({ findings: [finding()] }))
    const noRedirect = finding({
      code: 'vp.response.no_redirect_uri',
      severity: 'warning',
      message: "the verifier's 200 has no redirect_uri",
      step: 'presentation',
    })
    stub.present.mockResolvedValue(presentationResult({ findings: [finding(), noRedirect] }))
    const user = await resolve()
    await user.click(screen.getByRole('button', { name: 'Share' }))

    const alert = (await screen.findByText('What presenting found')).closest('.alert') as HTMLElement
    expect(within(alert).getAllByRole('listitem')).toHaveLength(1)
    expect(alert.textContent).toContain("the verifier's 200 has no redirect_uri")
    expect(within(alert).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/verifications/vp-1/log',
    )
  })

  it('shares the credential picked and the claims switched on besides the requested ones', async () => {
    const { stub, request } = setup(twoCandidates())
    stub.list.mockResolvedValue([
      credential(),
      credential({
        id: 'cred-2',
        claims: { given_name: 'Grace', family_name: 'Hopper' },
        storedAt: new Date(2026, 5, 1),
      }),
    ])
    stub.present.mockResolvedValue(presentationResult())
    const user = await resolve()

    const picker = screen.getByRole('combobox', { name: 'Credential for pid' }) as HTMLSelectElement
    expect(picker.value).toBe('cred-2')
    await user.click(screen.getByRole('switch', { name: 'Disclose family_name for pid' }))
    // Picking another credential starts over from its requested claims.
    await user.selectOptions(picker, 'cred-1')
    expect(screen.queryByRole('switch', { name: 'Disclose family_name for pid' })).toBeNull()
    await user.click(screen.getByRole('switch', { name: 'Disclose nationalities for pid' }))
    await user.click(screen.getByRole('switch', { name: 'Disclose address for pid' }))
    await user.click(screen.getByRole('switch', { name: 'Disclose nationalities for pid' }))
    await user.click(screen.getByRole('button', { name: 'Share' }))

    await screen.findByText('Presented to the verifier')
    expect(stub.present).toHaveBeenCalledWith(request, {
      choice: { credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name'], ['address']] } } },
    })
  })

  it('declines with the error code and description chosen', async () => {
    const { stub, request } = setup()
    stub.decline.mockResolvedValue(
      declineResult({
        error: 'invalid_request',
        verifierResponse: { status: 200, body: { status: 'error_received' } },
      }),
    )
    const user = await resolve()
    await user.click(screen.getByText('Decline options'))
    const code = screen.getByRole('combobox', { name: 'Error code' }) as HTMLSelectElement
    expect(code.value).toBe('access_denied')
    expect([...code.options].map((option) => option.value)).toContain('invalid_transaction_data')
    await user.selectOptions(code, 'invalid_request')
    await user.type(screen.getByRole('textbox', { name: 'Error description' }), 'Not today')
    await user.click(screen.getByRole('button', { name: 'Decline' }))

    const declined = (await screen.findByText('Request declined')).closest('.alert') as HTMLElement
    expect(stub.decline).toHaveBeenCalledWith(request, { error: 'invalid_request', errorDescription: 'Not today' })
    expect(stub.present).not.toHaveBeenCalled()
    expect(within(declined).getByRole('group', { name: 'Verifier response' }).textContent).toContain('error_received')
    expect(within(declined).getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/verifications/vp-2/log',
    )
  })

  it('declines with access_denied by default', async () => {
    const { stub, request } = setup()
    stub.decline.mockResolvedValue(declineResult())
    const user = await resolve()
    await user.click(screen.getByRole('button', { name: 'Decline' }))
    await screen.findByText('Request declined')
    expect(stub.decline).toHaveBeenCalledWith(request, { error: 'access_denied' })
  })

  it('passes the consent to tell the verifier about failures to resolving and presenting', async () => {
    const { stub, request } = setup()
    stub.present.mockResolvedValue(presentationResult())
    const user = await resolve({ notify: true })
    expect(stub.resolveRequest).toHaveBeenCalledWith(REQUEST_URI, { notifyVerifier: true })
    await user.click(screen.getByRole('button', { name: 'Share' }))
    await screen.findByText('Presented to the verifier')
    expect(stub.present).toHaveBeenCalledWith(request, {
      choice: { credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name']] } } },
      notifyVerifier: true,
    })
  })

  it('reports a query nothing matches, and lets core refuse it, telling the verifier when asked', async () => {
    const { stub, request } = setup(
      presentationRequest({
        matches: { pid: [] },
        unmatched: [{ queryId: 'pid', reasons: ['cred-1 has no claim family_name'] }],
      }),
    )
    stub.present.mockRejectedValue(
      new NoMatchingCredentialError(['pid'], {
        exchangeId: 'vp-7',
        sentErrorResponse: { error: 'access_denied', verifierResponse: { status: 200, body: {} } },
      }),
    )
    const user = await resolve({ notify: true })

    expect(screen.getByText('No credential for pid').closest('.alert')?.textContent).toMatch(/telling the verifier/)
    const query = screen.getByRole('group', { name: 'pid' })
    expect(within(query).getByText('No credential in this wallet satisfies this query.')).toBeTruthy()
    expect(within(query).getByRole('list', { name: 'Why pid matches nothing' }).textContent).toContain(
      'cred-1 has no claim family_name',
    )
    await user.click(screen.getByRole('button', { name: 'Share' }))

    const alert = await screen.findByRole('alert')
    expect(stub.present).toHaveBeenCalledWith(request, { notifyVerifier: true })
    expect(within(alert).getByText('NoMatchingCredentialError')).toBeTruthy()
    expect(within(alert).getByText('access_denied', { selector: '.data' })).toBeTruthy()
    expect(within(alert).getByText('The wallet sent access_denied to the verifier, which answered 200.')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/verifications/vp-7/log',
    )
  })

  it('shows a request that fails to resolve with its error code, the answer and the exchange log', async () => {
    const { stub } = setup()
    stub.resolveRequest.mockRejectedValue(
      new PresentationRequestError('The request_uri answered HTTP 404', 'invalid_request', {
        exchangeId: 'vp-9',
        response: { error: 'not_found' },
        sentErrorResponse: { error: 'invalid_request', failure: 'no response_uri known' },
      }),
    )
    await resolve({ notify: true })

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('PresentationRequestError')).toBeTruthy()
    expect(within(alert).getByText('The request_uri answered HTTP 404')).toBeTruthy()
    expect(within(alert).getByText('invalid_request', { selector: '.data' })).toBeTruthy()
    expect(
      within(alert).getByText(
        'The wallet tried to send invalid_request to the verifier, and failed: no response_uri known',
      ),
    ).toBeTruthy()
    expect(within(alert).getByRole('group', { name: 'Verifier response' }).textContent).toContain('not_found')
    expect(screen.getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/verifications/vp-9/log',
    )
    expect(screen.queryByRole('heading', { level: 2, name: 'Verifier' })).toBeNull()
  })

  it('shows what the request was found with before its resolution failed, from the level up', async () => {
    const { stub } = setup()
    const failure = new PresentationRequestError(
      'transaction_data entry 0 names no query of the request: no-such-query',
      'invalid_transaction_data',
      { exchangeId: 'vp-9' },
    )
    failure.findings = [
      finding({
        code: 'trust.verifier.anchors_not_configured',
        severity: 'error',
        message: 'no verifier trust anchors configured',
        spec: 'OpenID4VP 1.0 §5.9.3',
        area: 'trust',
      }),
      finding({ code: 'vp.request.scope_mapped', severity: 'info', message: 'asked by scope' }),
    ]
    stub.resolveRequest.mockRejectedValue(failure)
    await resolve()

    await screen.findByRole('alert')
    const found = screen.getByText('What the request was found with').closest('.alert') as HTMLElement
    expect(found.classList.contains('alert-warning')).toBe(true)
    expect(found.textContent).toContain('Error · Trust (issuers and verifiers): no verifier trust anchors configured')
    expect(found.textContent).toContain('trust.verifier.anchors_not_configured · OpenID4VP 1.0 §5.9.3')
    expect(found.textContent).not.toContain('asked by scope')
    expect(found.textContent).toContain('1 more finding is below the level shown (Settings).')
    expect(screen.queryByRole('heading', { level: 2, name: 'Verifier' })).toBeNull()
  })

  it('shows no findings for a resolution failure that carries none', async () => {
    const { stub } = setup()
    stub.resolveRequest.mockRejectedValue(new PresentationRequestError('gone', 'invalid_request'))
    await resolve()
    await screen.findByRole('alert')
    expect(screen.queryByText('What the request was found with')).toBeNull()
  })

  it('shows a refused presentation with what the verifier answered', async () => {
    const { stub } = setup()
    stub.present.mockRejectedValue(
      new PresentationError(
        'The verifier refused the presentation (HTTP 400)',
        { status: 400, body: { error: 'invalid_request', error_description: 'nonce mismatch' } },
        { exchangeId: 'vp-3' },
      ),
    )
    const user = await resolve()
    await user.click(screen.getByRole('button', { name: 'Share' }))

    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('PresentationError')).toBeTruthy()
    expect(within(alert).getByRole('group', { name: 'Verifier response' }).textContent).toContain('nonce mismatch')
    expect(within(alert).queryByText(/Error code/)).toBeNull()
    expect(screen.getByRole('link', { name: 'See the exchange log ↗' }).getAttribute('href')).toBe(
      '#/verifications/vp-3/log',
    )
    // The request stays: the user may decline it instead.
    expect((screen.getByRole('button', { name: 'Decline' }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('shows any other failure without a log link', async () => {
    const { stub } = setup()
    stub.resolveRequest.mockRejectedValue(new MedusaError('OpenID4VP presentation is not implemented yet'))
    await resolve()
    const alert = await screen.findByRole('alert')
    expect(within(alert).getByText('OpenID4VP presentation is not implemented yet')).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'See the exchange log ↗' })).toBeNull()
  })

  it('says requests go direct without a proxy', () => {
    setup(presentationRequest(), '')
    expect(screen.getByText('Requests go direct')).toBeTruthy()
  })

  describe('DCQL picks', () => {
    const [pidQuery] = presentationRequest().queries
    const query = (id: string, more: Record<string, unknown> = {}) =>
      ({ ...pidQuery, id, required: false, ...more }) as never

    /** Two queries, `pid` and `other`, in one required credential set, `other` with multiple and two claim sets. */
    function picks() {
      return presentationRequest({
        queries: [query('pid'), query('other', { multiple: true, claimSets: [['given'], ['family']] })],
        credentialSets: [{ options: [['pid'], ['other']], required: true, satisfiable: [true, true] }],
        matches: {
          pid: [{ credentialId: 'cred-1', disclosedPaths: [['given_name']] }],
          other: [
            {
              credentialId: 'cred-2',
              disclosedPaths: [['given_name']],
              claimSets: [
                { index: 0, claimIds: ['given'], disclosedPaths: [['given_name']] },
                { index: 1, claimIds: ['family'], disclosedPaths: [['family_name']] },
              ],
            },
            { credentialId: 'cred-1', disclosedPaths: [['given_name']] },
          ],
        },
      })
    }

    it('answers the option of a credential set picked, the first by default', async () => {
      const { stub, request } = setup(picks())
      stub.present.mockResolvedValue(presentationResult())
      const user = await resolve()

      const set = screen.getByRole('combobox', { name: 'Credential set 1' }) as HTMLSelectElement
      expect(set.value).toBe('0')
      expect([...set.options].map((option) => option.textContent?.trim())).toEqual(['pid', 'other'])
      await user.selectOptions(set, '1')
      expect(
        within(screen.getByRole('group', { name: 'pid' })).getByText(/Not presented: the options picked/),
      ).toBeTruthy()
      await user.click(screen.getByRole('button', { name: 'Share' }))

      await screen.findByText('Presented to the verifier')
      expect(stub.present).toHaveBeenCalledWith(request, {
        choice: { credentials: { other: { credentialId: 'cred-2', disclosedPaths: [['given_name']] } } },
      })
    })

    it('presents the claim set picked, and several credentials for a query with multiple', async () => {
      const { stub, request } = setup(picks())
      stub.list.mockResolvedValue([
        credential(),
        credential({ id: 'cred-2', claims: { given_name: 'Grace', family_name: 'Hopper' } }),
      ])
      stub.present.mockResolvedValue(presentationResult())
      const user = await resolve()
      await user.selectOptions(screen.getByRole('combobox', { name: 'Credential set 1' }), '1')

      const claimSet = screen.getByRole('combobox', { name: 'Claim set for other' }) as HTMLSelectElement
      expect([...claimSet.options].map((option) => option.textContent?.trim())).toEqual([
        'Claim set 1: given',
        'Claim set 2: family',
      ])
      await user.selectOptions(claimSet, '1')
      const also = within(screen.getByRole('group', { name: 'Also present for other' }))
      await user.click(also.getByRole('switch', { name: /^urn:eudi:pid:1 · SD-JWT VC · stored / }))
      await user.click(screen.getByRole('button', { name: 'Share' }))

      await screen.findByText('Presented to the verifier')
      expect(stub.present).toHaveBeenCalledWith(request, {
        choice: {
          credentials: { other: { credentialId: 'cred-2', disclosedPaths: [['family_name']] } },
          additional: { other: [{ credentialId: 'cred-1', disclosedPaths: [['given_name']] }] },
        },
      })
    })

    it('marks an option nothing in the wallet can answer, and lets an optional set be left out', async () => {
      setup(
        presentationRequest({
          queries: [query('pid'), query('other')],
          credentialSets: [
            { options: [['pid']], required: true, satisfiable: [true] },
            { options: [['other']], required: false, satisfiable: [false] },
          ],
          matches: { pid: [{ credentialId: 'cred-1', disclosedPaths: [['given_name']] }], other: [] },
        }),
      )
      await resolve()
      const optional = screen.getByRole('combobox', { name: 'Credential set 2, optional' }) as HTMLSelectElement
      expect(optional.value).toBe('none')
      const [other, none] = [...optional.options]
      expect(other?.textContent?.trim()).toBe('other (no credential in this wallet)')
      expect(other?.disabled).toBe(true)
      expect(none?.textContent?.trim()).toBe('Leave out')
    })

    it('passes the scopes of the settings to resolving, only when there are any', async () => {
      const scopes = { pid: { credentials: [] } }
      const { stub } = setup(presentationRequest(), 'https://it.proxy.credimi.io/', { scopes })
      await resolve()
      expect(stub.resolveRequest).toHaveBeenCalledWith(REQUEST_URI, { scopes })
    })
  })
})
