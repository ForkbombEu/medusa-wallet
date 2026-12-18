import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { CredentialStatus, Finding } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { reportStatus } from '../src/commands/credentials.js'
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

// Every runCli opens the encrypted wallet anew, and a test runs several of them: under a full parallel run they
// outlast the default 5 s, as in exchanges.test.ts.
describe('credentials status', { timeout: 20_000 }, () => {
  let dir: string
  let env: Record<string, string>
  let server: Server
  let uri: string
  let answer: () => { status: number; body: string }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-status-test-'))
    env = { MEDUSA_WALLET_DIR: dir }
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

  it('prints the status and who signed the list, with a finding line for each finding from the level up', async () => {
    const id = await imported({ status_list: { uri, idx: 1 } })
    const token = await statusListToken(uri, [0, 1])
    answer = () => ({ status: 200, body: token })

    const result = await runCli(['--insecure-http', 'credentials', 'status', id], env)

    expect(result.code).toBe(0)
    // Reported: a status that is not VALID never fails the check without strict mode. The unlinked signer is info,
    // below the default level.
    // The test server is plain http: the uri is fetched (--insecure-http) and reported as a warning.
    const insecure = 'warning: status: the status list uri is not https: http:[^ ]+ \\[status\\.uri_insecure\\]\\n'
    const notValid =
      "error: status: The credential's status is INVALID \\(0x01\\) in http:[^ ]+ at index 1 \\[status\\.not_valid\\] \\(draft-ietf-oauth-status-list-16 §8\\.3\\)\\n"
    expect(result.stderr).toMatch(new RegExp(`^${insecure}${notValid}$`))
    const config = join(dir, 'info.json')
    await writeFile(config, JSON.stringify({ findings: { level: 'info' } }))
    const all = await runCli(['--insecure-http', '--config-file', config, 'credentials', 'status', id], env)
    expect(all.stderr).toMatch(
      new RegExp(
        `^config: ${config}\\n${insecure}${notValid}info: status: the status list is not signed by the credential's issuer key: [\\w-]+ \\[status\\.signer_not_linked\\] \\(draft-ietf-oauth-status-list-16 §11\\.3\\)\\n$`,
      ),
    )
    const errorsOnly = join(dir, 'error.json')
    await writeFile(errorsOnly, JSON.stringify({ findings: { level: 'error' } }))
    const quiet = await runCli(['--insecure-http', '--config-file', errorsOnly, 'credentials', 'status', id], env)
    expect(quiet.stderr).toMatch(new RegExp(`^config: ${errorsOnly}\\n${notValid}$`))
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

  it('lists the Status List URIs of the aggregation with --aggregation, and reports when none is advertised', async () => {
    const id = await imported({ status_list: { uri, idx: 0 } })
    const aggregationUri = new URL('/aggregation', uri).href
    const token = await statusListToken(uri, [0], aggregationUri)
    answer = () => ({ status: 200, body: token })

    const result = await runCli(['--insecure-http', 'credentials', 'status', id, '--aggregation'], env)

    expect(result.code).toBe(0)
    // Only the warnings that the uris are plain http: nothing about the aggregation going wrong.
    expect(result.stderr).toMatch(
      /^warning: status: the status list uri is not https: http:[^ ]+ \[status\.uri_insecure\]\nwarning: status: the status list aggregation uri is not https: http:[^ ]+ \[status\.uri_insecure\]\n$/,
    )
    expect(JSON.parse(result.stdout)).toMatchObject({
      status: 'VALID',
      list: { aggregationUri },
      aggregation: { source: 'status_list', uri: aggregationUri, statusLists: [uri] },
    })

    const plain = await statusListToken(uri, [0])
    answer = () => ({ status: 200, body: plain })
    const config = join(dir, 'info.json')
    await writeFile(config, JSON.stringify({ findings: { level: 'info' } }))
    const none = await runCli(
      ['--insecure-http', '--config-file', config, 'credentials', 'status', id, '--aggregation'],
      env,
    )
    expect(none.code).toBe(0)
    expect(none.stderr).toContain('info: status: no status list aggregation is advertised')
    expect(none.stderr).toContain('[status.aggregation_not_advertised]')
    expect(JSON.parse(none.stdout).aggregation).toBeUndefined()
  })

  it('reports a status it cannot establish, with the answer, when the list cannot be fetched', async () => {
    const id = await imported({ status_list: { uri, idx: 0 } })
    answer = () => ({ status: 503, body: 'down' })

    const result = await runCli(['--insecure-http', 'credentials', 'status', id], env)

    expect(result.code).toBe(0)
    expect(JSON.parse(result.stdout)).toMatchObject({
      established: false,
      reason: { code: 'status.http_error', message: 'The status list answered HTTP 503', response: 'down' },
    })
    expect(result.stderr).toMatch(
      /^status: not established: The status list answered HTTP 503 \[status\.http_error\] \(exchanges show [\w-]+\)\nwarning: status: the status list uri is not https: [^\n]+\nerror: status: The status list answered HTTP 503 \[status\.http_error\] \(draft-ietf-oauth-status-list-16 §8\.3\)\n$/,
    )
    const listed = JSON.parse((await runCli(['exchanges', 'list', '--kind', 'status'], env)).stdout)
    expect(listed).toMatchObject([{ kind: 'status', status: 'failed', counterparty: uri }])

    // With strict mode, the error refuses the check, and the answer follows the refused finding.
    const refused = await runCli(['--insecure-http', '--strict', 'credentials', 'status', id], env)
    expect(refused).toMatchObject({ code: 1, stdout: '' })
    expect(refused.stderr).toMatch(
      /^error: StrictModeError: Strict mode \(status\) refuses it: The status list answered HTTP 503 \[status\.http_error\] \(exchanges show [\w-]+\)\nerror: status: [^\n]+\n\{\n {2}"response": "down"\n\}\n$/,
    )
  })

  it('fails a status that is not VALID with --strict or the config, unless --no-strict', async () => {
    const id = await imported({ status_list: { uri, idx: 1 } })
    const token = await statusListToken(uri, [0, 1])
    answer = () => ({ status: 200, body: token })
    const refused =
      /^error: StrictModeError: Strict mode \(status\) refuses it: The credential's status is INVALID \(0x01\) in http:[^ ]+ at index 1 \[status\.not_valid\] \(exchanges show [\w-]+\)\nerror: status: The credential's status is INVALID \(0x01\) in http:[^ ]+ at index 1 \[status\.not_valid\] \(draft-ietf-oauth-status-list-16 §8\.3\)\n$/

    // The default areas hold status.
    const flagged = await runCli(['--insecure-http', '--strict', 'credentials', 'status', id], env)
    expect(flagged).toMatchObject({ code: 1, stdout: '' })
    expect(flagged.stderr).toMatch(refused)

    const config = join(dir, 'strict.json')
    await writeFile(config, JSON.stringify({ strict: { enabled: true, areas: ['status'] } }))
    const configured = await runCli(['--insecure-http', '--config-file', config, 'credentials', 'status', id], env)
    expect(configured.code).toBe(1)
    expect(configured.stderr).toMatch(new RegExp(`^config: ${config}\n${refused.source.slice(1)}`))

    const relaxed = ['--insecure-http', '--config-file', config, '--no-strict', 'credentials', 'status', id]
    expect(await runCli(relaxed, env)).toMatchObject({ code: 0 })

    // --strict turns strict mode on for the config's areas only.
    const otherAreas = join(dir, 'trust.json')
    await writeFile(otherAreas, JSON.stringify({ strict: { enabled: false, areas: ['trust'] } }))
    const trustOnly = ['--insecure-http', '--config-file', otherAreas, '--strict', 'credentials', 'status', id]
    expect(await runCli(trustOnly, env)).toMatchObject({ code: 0 })
    const listed = JSON.parse((await runCli(['exchanges', 'list', '--kind', 'status'], env)).stdout)
    expect(listed.map(({ status }: { status: string }) => status)).toEqual([
      'succeeded',
      'succeeded',
      'failed',
      'failed',
    ])
  })

  it('refuses the removed --enforce-status flag and the status section of a config file', async () => {
    expect(await runCli(['--enforce-status', 'credentials', 'list'], env)).toMatchObject({ code: 2 })
    const config = join(dir, 'old.json')
    await writeFile(config, JSON.stringify({ status: { enforce: true } }))
    const old = await runCli(['--config-file', config, 'credentials', 'list'], env)
    expect(old.code).toBe(2)
    expect(old.stderr).toContain(
      '"status" is no longer a setting: status enforcement is strict mode for the area "status"',
    )
  })

  it('does not fetch a plain-http list without --insecure-http, and a credential with no reference', async () => {
    const id = await imported({ status_list: { uri, idx: 0 } })
    const insecure = await runCli(['credentials', 'status', id], env)
    expect(insecure.code).toBe(0)
    expect(JSON.parse(insecure.stdout)).toMatchObject({ established: false, reason: { code: 'status.uri_insecure' } })
    expect(insecure.stderr.split('\n')[0]).toMatch(
      /^status: not established: The status list uri is not https and plain http is not allowed, so it is not fetched: \S+ \[status\.uri_insecure\] \(exchanges show [\w-]+\)$/,
    )

    // The reason is an info finding: the line says it whatever the level.
    const plain = await imported()
    const unchecked = await runCli(['credentials', 'status', plain], env)
    expect(unchecked.code).toBe(0)
    expect(JSON.parse(unchecked.stdout)).toMatchObject({
      established: false,
      reason: { code: 'status.no_reference', message: 'The credential carries no status list reference' },
    })
    expect(unchecked.stderr).toMatch(
      /^status: not established: The credential carries no status list reference \[status\.no_reference\] \(exchanges show [\w-]+\)\n$/,
    )
  })
})

describe('reportStatus', () => {
  const finding = (code: string, severity: Finding['severity'], message: string): Finding => ({
    code,
    severity,
    message,
    spec: 'draft-ietf-oauth-status-list-16 §8.3',
    step: 'status',
    area: 'status',
  })
  const checked = {
    established: true,
    findings: [
      finding('status.not_valid', 'error', "The credential's status is SUSPENDED (0x02) in https://s.test at index 1"),
      finding('status.iat_future', 'warning', 'the Status List Token was issued in the future'),
      finding('status.signer_not_linked', 'info', "the status list is not signed by the credential's issuer key: CN=S"),
    ],
  } as CredentialStatus

  it.each([
    ['error', 1],
    ['warning', 2],
    ['info', 3],
  ] as const)('prints the findings from level %s up, one line each', (level, count) => {
    const lines: string[] = []
    reportStatus({ stderr: (text: string) => lines.push(text) } as unknown as Io, checked, level)
    const printed = lines.join('').split('\n').filter(Boolean)
    expect(printed).toHaveLength(count)
    expect(printed[0]).toBe(
      "error: status: The credential's status is SUSPENDED (0x02) in https://s.test at index 1 [status.not_valid] (draft-ietf-oauth-status-list-16 §8.3)",
    )
  })

  it('says why no status was established before the findings, whatever the level', () => {
    const lines: string[] = []
    const unestablished = {
      established: false,
      reason: { code: 'status.unverifiable', message: 'the Status List Token signature does not verify' },
      exchangeId: 'st-1',
      findings: [finding('status.unverifiable', 'error', 'the Status List Token signature does not verify')],
    } as CredentialStatus
    reportStatus({ stderr: (text: string) => lines.push(text) } as unknown as Io, unestablished, 'error')
    expect(lines.join('')).toBe(
      'status: not established: the Status List Token signature does not verify [status.unverifiable] (exchanges show st-1)\n' +
        'error: status: the Status List Token signature does not verify [status.unverifiable] (draft-ietf-oauth-status-list-16 §8.3)\n',
    )
  })
})
