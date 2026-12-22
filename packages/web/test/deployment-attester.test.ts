import { X509Certificate } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { generateKeyAttester } from '../../core/test/support/certificate.js'
import { fetchDeploymentAttester, KEY_ATTESTER_URL, readDeploymentAttester } from '../src/lib/deployment-attester.js'

const attester = generateKeyAttester('Shared')
const fetchFile = vi.fn<typeof fetch>()
const page = () => new Response('<!doctype html>', { headers: { 'content-type': 'text/html' } })

beforeEach(() => {
  fetchFile.mockReset()
  vi.stubGlobal('fetch', fetchFile)
})
afterEach(() => vi.unstubAllGlobals())

describe('the attester a deployment serves', () => {
  it('is read beside the app, revalidated, with its certificate to register and never its key', async () => {
    fetchFile.mockResolvedValue(Response.json(attester))

    const read = await readDeploymentAttester()

    expect(KEY_ATTESTER_URL).toBe('/key-attester.json')
    expect(fetchFile).toHaveBeenCalledWith(KEY_ATTESTER_URL, expect.objectContaining({ cache: 'no-cache' }))
    if (read.state !== 'available') throw new Error(read.state)
    expect(read.certificate.summary?.subject).toBe('CN=Shared')
    const certificate = new X509Certificate(read.pem)
    expect(certificate.raw.toString('base64')).toBe(attester.certificate)
    expect(read.fingerprint).toBe(certificate.fingerprint256)
    expect(JSON.stringify(read)).not.toContain(attester.privateJwk.d)
  })

  it.each([
    ['a 404', () => new Response('', { status: 404 })],
    ['the app itself, as some static hosts answer any path', page],
  ])('is absent when the site answers %s', async (_name, answer) => {
    fetchFile.mockImplementation(async () => answer())

    expect(await readDeploymentAttester()).toEqual({ state: 'absent' })
    await expect(fetchDeploymentAttester()).rejects.toThrow('this deployment serves none (/key-attester.json)')
  })

  it.each<[string, () => Response, string]>([
    ['an HTTP error', () => new Response('', { status: 403 }), '/key-attester.json answered HTTP 403'],
    ['a file that is not JSON', () => new Response('{"privateJwk"'), '/key-attester.json is not JSON'],
    [
      'the certificate of another key',
      () => Response.json({ ...attester, certificate: generateKeyAttester().certificate }),
      'its certificate is for another key',
    ],
  ])('is unusable with %s', async (_name, answer, problem) => {
    fetchFile.mockImplementation(async () => answer())

    expect(await readDeploymentAttester()).toEqual({ state: 'unusable', problem })
  })

  it('is unusable when the site cannot be reached', async () => {
    fetchFile.mockRejectedValue(new TypeError('Failed to fetch'))

    expect(await readDeploymentAttester()).toEqual({ state: 'unusable', problem: 'Failed to fetch' })
  })
})
