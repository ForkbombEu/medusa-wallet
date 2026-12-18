import { mkdtemp, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Exchange } from '@medusa-wallet/core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { summary } from '../src/commands/exchanges.js'
import { runCli } from './support/run-cli.js'

// Every runCli opens the encrypted wallet anew (about 0.6 s on CI), and these tests run up to seven of them.
describe('exchanges', { timeout: 20_000 }, () => {
  let server: Server
  let offerUri: string
  let dir: string
  let env: Record<string, string>

  // An issuer that answers every request with 404, so each receive leaves one failed exchange with one message.
  beforeAll(async () => {
    server = createServer((_request, response) => response.writeHead(404, { 'content-type': 'text/plain' }).end('gone'))
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    offerUri = `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(`http://127.0.0.1:${port}/offer`)}`
  })
  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve))
  })

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-exchanges-'))
    env = { MEDUSA_WALLET_DIR: dir }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  const failReceive = async () => {
    expect((await runCli(['--insecure-http', 'receive', offerUri], env)).code).toBe(1)
  }
  const list = async (...args: string[]) => {
    const result = await runCli(['exchanges', 'list', ...args], env)
    expect(result).toMatchObject({ code: 0, stderr: '' })
    return JSON.parse(result.stdout) as Array<{ id: string } & Record<string, unknown>>
  }
  const credentialIds = async () => {
    const result = await runCli(['credentials', 'list'], env)
    expect(result).toMatchObject({ code: 0, stderr: '' })
    return (JSON.parse(result.stdout) as Array<{ id: string }>).map((credential) => credential.id)
  }
  // An unsigned compact SD-JWT VC: `credentials import` stores it although it does not verify (its DID resolves to
  // nothing, and nothing is fetched to try), the finding on stderr.
  const importCredential = async () => {
    const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const header = part({ alg: 'ES256', typ: 'dc+sd-jwt', kid: 'did:example:issuer#key-1' })
    const payload = part({ vct: 'urn:eudi:pid:1', iss: 'did:example:issuer', iat: 1_700_000_000 })
    const result = await runCli(['credentials', 'import'], env, `${header}.${payload}.${part({})}~`)
    expect(result).toMatchObject({ code: 0, stderr: expect.stringContaining('[issuance.credential.invalid]') })
    return (JSON.parse(result.stdout) as { id: string }).id
  }

  it('lists an empty log as a JSON array', async () => {
    expect(await runCli(['exchanges', 'list'], env)).toEqual({ code: 0, stdout: '[]\n', stderr: '' })
  })

  it('lists a failed receive with its error and how many messages it holds', async () => {
    await failReceive()

    const [exchange] = await list()
    expect(exchange).toMatchObject({
      kind: 'issuance',
      status: 'failed',
      offer: offerUri,
      credentialIds: [],
      error: { name: 'OfferResolutionError' },
      messages: 1,
    })
    expect(exchange).not.toHaveProperty('steps')
  })

  it('filters the list by kind', async () => {
    await failReceive()

    expect(await list('--kind', 'issuance')).toHaveLength(1)
    expect(await list('--kind', 'verification')).toEqual([])
  })

  it('refuses an unknown kind', async () => {
    const result = await runCli(['exchanges', 'list', '--kind', 'presentation'], env)

    expect(result.code).toBe(2)
    expect(result.stderr).toContain('issuance, notification, status, verification')
  })

  it('shows every request and answer of an exchange', async () => {
    await failReceive()
    const [{ id } = { id: '' }] = await list()

    const result = await runCli(['exchanges', 'show', id], env)

    expect(result.code).toBe(0)
    const exchange = JSON.parse(result.stdout) as Exchange
    const [message] = exchange.steps.flatMap((step) => step.messages)
    expect(message?.request).toMatchObject({ method: 'GET', url: expect.stringMatching(/\/offer$/) })
    expect(message?.response).toMatchObject({ status: 404, body: 'gone' })
  })

  it('reports an unknown exchange id', async () => {
    for (const command of ['show', 'delete']) {
      const result = await runCli(['exchanges', command, 'missing'], env)

      expect(result.code).toBe(1)
      expect(result.stderr).toContain('ExchangeNotFoundError')
    }
  })

  it('deletes one exchange', async () => {
    await failReceive()
    await failReceive()
    const [first, second] = await list()

    expect(await runCli(['exchanges', 'delete', first?.id ?? ''], env)).toMatchObject({
      code: 0,
      stdout: `${JSON.stringify({ deleted: first?.id }, null, 2)}\n`,
    })
    expect((await list()).map((exchange) => exchange.id)).toEqual([second?.id])
  })

  it('deletes every exchange with --all', async () => {
    await failReceive()
    await failReceive()
    const ids = (await list()).map((exchange) => exchange.id)

    const result = await runCli(['exchanges', 'delete', '--all'], env)

    expect(result.code).toBe(0)
    expect(JSON.parse(result.stdout)).toEqual({ deleted: ids })
    expect(await list()).toEqual([])
  })

  it.each([
    ['neither an id nor --all', []],
    ['both an id and --all', ['some-id', '--all']],
  ])('refuses delete with %s', async (_name, args) => {
    for (const command of ['exchanges', 'credentials']) {
      const result = await runCli([command, 'delete', ...args], env)

      expect(result.code).toBe(2)
      expect(result.stderr).toContain('--all')
    }
  })

  it('deletes a credential and keeps the logs of issuances that did not store it', async () => {
    await failReceive()
    const id = await importCredential()

    expect(await runCli(['credentials', 'delete', id], env)).toMatchObject({
      code: 0,
      stdout: `${JSON.stringify({ deleted: id }, null, 2)}\n`,
    })
    expect(await credentialIds()).toEqual([])
    expect(await list()).toHaveLength(1)
  })

  it('reports an unknown credential id on delete', async () => {
    const result = await runCli(['credentials', 'delete', 'missing'], env)

    expect(result.code).toBe(1)
    expect(result.stderr).toContain('CredentialNotFoundError')
  })

  it('deletes every credential and every issuance log with credentials delete --all', async () => {
    await failReceive()
    await importCredential()
    await importCredential()
    const ids = await credentialIds()

    const result = await runCli(['credentials', 'delete', '--all'], env)

    expect(result.code).toBe(0)
    expect(JSON.parse(result.stdout)).toEqual({ deleted: ids })
    expect(ids).toHaveLength(2)
    expect(await credentialIds()).toEqual([])
    expect(await list()).toEqual([])
  })
})

describe('exchanges list summary', () => {
  it('keeps the error code of a verification and leaves its messages and decoded log to show', () => {
    const exchange: Exchange = {
      id: 'vp-1',
      kind: 'verification',
      status: 'failed',
      startedAt: '2026-12-11T10:00:00.000Z',
      credentialIds: [],
      findings: [],
      error: { name: 'PresentationRequestError', message: 'bad', detail: 'gone', code: 'invalid_request_object' },
      verification: { request: { parameters: { client_id: 'x509_hash:abc' } } },
      steps: [{ name: 'request', startedAt: '2026-12-11T10:00:00.000Z', messages: [] }],
    }

    expect(summary(exchange)).toEqual({
      id: 'vp-1',
      kind: 'verification',
      status: 'failed',
      startedAt: '2026-12-11T10:00:00.000Z',
      credentialIds: [],
      findings: [],
      error: { name: 'PresentationRequestError', message: 'bad', code: 'invalid_request_object' },
      messages: 0,
    })
  })
})
