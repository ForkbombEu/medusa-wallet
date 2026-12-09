import { mkdtemp, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { CredentialStatus } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { warnAggregation, warnUnlinkedSigner } from '../src/commands/credentials.js'
import type { Io } from '../src/io.js'
import { runCli } from './support/run-cli.js'

const base64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')

// Import stores without verifying, so the credential's signature can be junk.
const sdJwtVc = (status?: unknown) =>
  [
    base64url({ alg: 'ES256', typ: 'dc+sd-jwt', kid: 'did:example:issuer#key-1' }),
    base64url({ iss: 'did:example:issuer', vct: 'urn:medusa:test', ...(status !== undefined && { status }) }),
    'c2ln~',
  ].join('.')

// A one-bit list with `statuses`, ZLIB-compressed and base64url, as a Status List Token's `lst`.
async function lst(statuses: number[]): Promise<string> {
  const bytes = new Uint8Array(Math.ceil(statuses.length / 8))
  statuses.forEach((status, index) => {
    bytes[index >> 3] = (bytes[index >> 3] ?? 0) | (status << (index % 8))
  })
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate'))
  return Buffer.from(await new Response(stream).arrayBuffer()).toString('base64url')
}

// A Status List Token signed with a fresh P-256 key, carried in its `jwk` header.
async function statusListToken(uri: string, statuses: number[], aggregationUri?: string): Promise<string> {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ])
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
  const now = Math.floor(Date.now() / 1000)
  const signed = `${base64url({ alg: 'ES256', typ: 'statuslist+jwt', jwk: { kty, crv, x, y } })}.${base64url({
    sub: uri,
    iat: now,
    exp: now + 600,
    status_list: { bits: 1, lst: await lst(statuses), ...(aggregationUri && { aggregation_uri: aggregationUri }) },
  })}`
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, Buffer.from(signed))
  return `${signed}.${Buffer.from(signature).toString('base64url')}`
}

describe('credentials status', () => {
  let dir: string
  let env: Record<string, string>
  let server: Server
  let uri: string
  let answer: () => { status: number; body: string }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-status-test-'))
    env = { MEDUSA_WALLET_DIR: dir, MEDUSA_WALLET_KEY: 'secret' }
    server = createServer((request, response) => {
      if (request.url === '/aggregation') {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ status_lists: [uri] }))
        return
      }
      const { status, body } = answer()
      response.writeHead(status, { 'content-type': 'application/statuslist+jwt' }).end(body)
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    uri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/lists/1`
  })
  afterEach(async () => {
    await new Promise((resolve) => server.close(resolve))
    await rm(dir, { recursive: true, force: true })
  })

  const imported = async (status?: unknown) =>
    (JSON.parse((await runCli(['credentials', 'import'], env, sdJwtVc(status))).stdout) as { id: string }).id

  it('prints the status and who signed the list, and warns that the signer is not the issuer', async () => {
    const id = await imported({ status_list: { uri, idx: 1 } })
    const token = await statusListToken(uri, [0, 1])
    answer = () => ({ status: 200, body: token })

    const result = await runCli(['--insecure-http', 'credentials', 'status', id], env)

    expect(result.code).toBe(0)
    expect(result.stderr).toMatch(/^warning: the status list is not signed by the credential's issuer key: [\w-]+\n$/)
    const printed = JSON.parse(result.stdout) as Record<string, unknown>
    expect(printed).toMatchObject({
      credentialId: id,
      status: 'INVALID',
      value: 1,
      idx: 1,
      uri,
      signer: { method: 'jwk', thumbprint: expect.any(String) },
      signerLinkedToIssuer: false,
      checkedAt: expect.any(String),
      exchangeId: expect.any(String),
    })
    const shown = JSON.parse((await runCli(['exchanges', 'show', String(printed.exchangeId)], env)).stdout)
    expect(shown).toMatchObject({ kind: 'status', status: 'succeeded', credentialIds: [id] })
    expect(JSON.parse((await runCli(['credentials', 'show', id], env)).stdout).statusList).toEqual({ uri, idx: 1 })
  })

  it('lists the Status List URIs of the aggregation with --aggregation, and warns when none is advertised', async () => {
    const id = await imported({ status_list: { uri, idx: 0 } })
    const aggregationUri = new URL('/aggregation', uri).href
    const token = await statusListToken(uri, [0], aggregationUri)
    answer = () => ({ status: 200, body: token })

    const result = await runCli(['--insecure-http', 'credentials', 'status', id, '--aggregation'], env)

    expect(result.code).toBe(0)
    expect(result.stderr).not.toContain('aggregation')
    expect(JSON.parse(result.stdout)).toMatchObject({
      status: 'VALID',
      list: { aggregationUri },
      aggregation: { source: 'status_list', uri: aggregationUri, statusLists: [uri] },
    })

    const plain = await statusListToken(uri, [0])
    answer = () => ({ status: 200, body: plain })
    const none = await runCli(['--insecure-http', 'credentials', 'status', id, '--aggregation'], env)
    expect(none.code).toBe(0)
    expect(none.stderr).toContain('warning: no status list aggregation is advertised')
    expect(JSON.parse(none.stdout).aggregation).toBeUndefined()
  })

  it('fails naming the exchange and printing the answer when the list cannot be fetched', async () => {
    const id = await imported({ status_list: { uri, idx: 0 } })
    answer = () => ({ status: 503, body: 'down' })

    const result = await runCli(['--insecure-http', 'credentials', 'status', id], env)

    expect(result.code).toBe(1)
    expect(result.stdout).toBe('')
    expect(result.stderr).toMatch(
      /^error: StatusCheckError: The status list answered HTTP 503 \(exchanges show [\w-]+\)\n\{\n {2}"response": "down"\n\}\n$/,
    )
    const listed = JSON.parse((await runCli(['exchanges', 'list', '--kind', 'status'], env)).stdout)
    expect(listed).toMatchObject([{ kind: 'status', status: 'failed', counterparty: uri }])
  })

  it('refuses a plain-http list without --insecure-http, and a credential with no reference', async () => {
    const id = await imported({ status_list: { uri, idx: 0 } })
    expect(await runCli(['credentials', 'status', id], env)).toMatchObject({
      code: 1,
      stderr: `error: StatusCheckError: The status list uri is not https: ${uri}\n`,
    })

    const plain = await imported()
    expect(await runCli(['credentials', 'status', plain], env)).toMatchObject({
      code: 1,
      stderr: 'error: StatusCheckError: The credential carries no status list reference\n',
    })
  })
})

describe('warnUnlinkedSigner', () => {
  const capture = () => {
    const lines: string[] = []
    const io = { stderr: (text: string) => lines.push(text) } as unknown as Io
    return { io, lines }
  }
  const checked = (signerLinkedToIssuer: boolean) =>
    ({
      signerLinkedToIssuer,
      signer: { method: 'x5c', subject: 'CN=Status List', issuer: 'CN=Status List', thumbprint: 'abc' },
    }) as CredentialStatus

  it('warns with the signer subject only when the list is not signed by the issuer key', () => {
    const unlinked = capture()
    warnUnlinkedSigner(unlinked.io, checked(false))
    expect(unlinked.lines).toEqual([
      "warning: the status list is not signed by the credential's issuer key: CN=Status List\n",
    ])

    const linked = capture()
    warnUnlinkedSigner(linked.io, checked(true))
    expect(linked.lines).toEqual([])
  })
})

describe('warnAggregation', () => {
  it('warns when the aggregation could not be fetched, naming the exchange', () => {
    const lines: string[] = []
    const io = { stderr: (text: string) => lines.push(text) } as unknown as Io
    warnAggregation(io, {
      exchangeId: 'ex-1',
      aggregation: {
        source: 'status_list',
        uri: 'https://a.test/',
        error: { name: 'StatusCheckError', message: 'down' },
      },
    } as CredentialStatus)
    warnAggregation(io, {
      exchangeId: 'ex-2',
      aggregation: { source: 'status_list', uri: 'https://a.test/', statusLists: [] },
    } as unknown as CredentialStatus)
    expect(lines).toEqual(['warning: the status list aggregation could not be fetched: down (exchanges show ex-1)\n'])
  })
})
