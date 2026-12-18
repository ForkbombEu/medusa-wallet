import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type DcApiInspection, type DcApiInspector, type Finding, PresentationRequestError } from '@medusa-wallet/core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { inspectDcApi, inspectionNote, parseOrigin } from '../src/commands/dc-api.js'
import type { Io } from '../src/io.js'
import { UsageError } from '../src/wallet.js'
import { runCli } from './support/run-cli.js'

const ORIGIN = 'https://verifier.medusa.test'

const finding = (severity: Finding['severity'], code: string): Finding => ({
  code,
  severity,
  message: `${code} happened`,
  spec: 'OpenID4VP 1.0 Appendix A.2',
  step: 'request',
  area: 'presentation',
})

function inspection(findings: Finding[] = []): DcApiInspection {
  return {
    exchangeId: 'exchange-1',
    request: {
      protocol: 'openid4vp-v1-unsigned',
      origin: ORIGIN,
      verifier: {
        clientIdPrefix: 'origin',
        clientId: `origin:${ORIGIN}`,
        trust: { status: 'unknown', reason: 'the request is not signed', checkedAt: '2026-12-14T12:00:00Z' },
      },
      responseMode: 'dc_api',
      nonce: 'nonce-1',
      queries: [],
      matches: {},
      unmatched: [],
      findings,
      raw: {},
    },
    choice: { credentials: { pid: { credentialId: 'cred-1', disclosedPaths: [['given_name']] } } },
    presentedCredentialIds: ['cred-1'],
    response: { protocol: 'openid4vp-v1-unsigned', data: { vp_token: { pid: ['ey…'] } } },
    payload: { vp_token: { pid: ['ey…'] } },
    vpToken: {},
    audience: `origin:${ORIGIN}`,
    findings,
  }
}

function capturingIo(): Io & { err: string } {
  const io = {
    err: '',
    env: {},
    stdout: () => {},
    stderr: (text: string) => {
      io.err += text
    },
    readStdin: async () => '',
    readLine: async () => '',
  }
  return io
}

describe('present dc-api', () => {
  it('takes a web origin only', () => {
    expect(parseOrigin(ORIGIN)).toBe(ORIGIN)
    expect(() => parseOrigin(undefined)).toThrow(UsageError)
    expect(() => parseOrigin(`${ORIGIN}/`)).toThrow(/not a web origin/)
    expect(() => parseOrigin('verifier.medusa.test')).toThrow(UsageError)
  })

  it('inspects for the origin and reports the verifier, the binding and the findings from the level up', async () => {
    const calls: Array<[unknown, unknown]> = []
    const result = inspection([
      finding('info', 'vp.dc_api.unencrypted'),
      finding('warning', 'vp.dc_api.client_id_ignored'),
    ])
    const dcApi: DcApiInspector = {
      inspect: async (request, options) => {
        calls.push([request, options])
        return result
      },
    }
    const io = capturingIo()

    expect(await inspectDcApi(io, dcApi, '{"protocol":"openid4vp-v1-unsigned"}', ORIGIN)).toBe(result)

    expect(calls).toEqual([['{"protocol":"openid4vp-v1-unsigned"}', { origin: ORIGIN }]])
    expect(io.err).toBe(
      [
        `verifier: origin:${ORIGIN} (origin): not trusted: the request is not signed\n`,
        `dc-api: openid4vp-v1-unsigned, dc_api, origin ${ORIGIN}, bound to origin:${ORIGIN}: built, not sent (exchanges show exchange-1)\n`,
        'warning: presentation: vp.dc_api.client_id_ignored happened [vp.dc_api.client_id_ignored] (OpenID4VP 1.0 Appendix A.2)\n',
      ].join(''),
    )
    expect(inspectionNote(result, 'info')).toContain('[vp.dc_api.unencrypted]')
  })

  it('prints the findings a failed resolution carries, from the level up, before failing', async () => {
    const failure = new PresentationRequestError('not a DC API response mode', 'invalid_request')
    failure.findings = [finding('error', 'vp.dc_api.response_mode'), finding('info', 'vp.dc_api.unencrypted')]
    const dcApi: DcApiInspector = {
      inspect: async () => {
        throw failure
      },
    }
    const io = capturingIo()

    await expect(inspectDcApi(io, dcApi, '{}', ORIGIN)).rejects.toBe(failure)

    expect(io.err).toBe(
      'error: presentation: vp.dc_api.response_mode happened [vp.dc_api.response_mode] (OpenID4VP 1.0 Appendix A.2)\n',
    )
  })
})

describe('present dc-api command line', () => {
  let dir: string
  let env: Record<string, string>

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-cli-dc-api-'))
    env = { MEDUSA_WALLET_DIR: dir }
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  const request = JSON.stringify({
    protocol: 'openid4vp-v1-unsigned',
    data: {
      response_type: 'vp_token',
      response_mode: 'dc_api',
      nonce: 'nonce-1',
      dcql_query: {
        credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:eudi:pid:1'] } }],
      },
    },
  })

  it.each<[string, string[], RegExp]>([
    ['no --origin', ['present', 'dc-api', '-'], /give --origin/],
    ['an origin with a path', ['present', 'dc-api', '--origin', `${ORIGIN}/page`], /not a web origin/],
    ['an answer flag', ['present', 'dc-api', '--origin', ORIGIN, '--decline'], /only --origin applies, not --decline/],
  ])('refuses %s with exit 2', async (_name, args, message) => {
    const result = await runCli(args, {}, request)
    expect(result.code).toBe(2)
    expect(result.stdout).toBe('')
    expect(result.stderr).toMatch(message)
  })

  it('reads the request from stdin or a file, and fails as present does, the would-be error response logged', async () => {
    const file = join(dir, 'request.json')
    await writeFile(file, request)

    const fromStdin = await runCli(['present', 'dc-api', '--origin', ORIGIN], env, request)
    const fromFile = await runCli(['present', 'dc-api', file, '--origin', ORIGIN], env)

    for (const result of [fromStdin, fromFile]) {
      expect(result.code).toBe(1)
      expect(result.stdout).toBe('')
      expect(result.stderr).toMatch(
        /error: NoMatchingCredentialError \[access_denied\]: No credential in the wallet satisfies the query pid \(exchanges show [\w-]+\)/,
      )
    }
    const id = /exchanges show ([\w-]+)/.exec(fromFile.stderr)?.[1] ?? ''
    const shown = await runCli(['exchanges', 'show', id], env)
    expect(JSON.parse(shown.stdout)).toMatchObject({
      kind: 'verification',
      counterparty: `origin:${ORIGIN}`,
      verification: {
        request: { parameters: { protocol: 'openid4vp-v1-unsigned', origin: ORIGIN } },
        errorResponse: { error: 'access_denied', failure: expect.stringMatching(/^not sent/) },
      },
    })
  })

  it('lists present dc-api in the help', async () => {
    const help = (await runCli(['present', '--help'], {})).stdout
    expect(help).toContain('dc-api')
  })
})
