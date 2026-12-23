import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { keyAttesterProblem, type SuppliedKeyAttester } from '../../core/src/index.js'
import { captureWalletUrl } from '../../core/test/support/capture-wallet.js'
import { attestationCases, receivesAndStores, useNodeWallet } from '../../core/test/support/issuer-suite.js'

// The root Dockerfile's image, run for real: how its first start makes the deployment's key attester, what keeps it, and
// that the site is served whatever the volume. Skipped without Docker, or without CAPTURE_WALLET_URL as every e2e file.
const runnable = captureWalletUrl !== undefined && spawnSync('docker', ['info'], { stdio: 'ignore' }).status === 0

const DATA = '/var/lib/medusa'
const run = `medusa-image-e2e-${randomUUID().slice(0, 8)}`
const docker = (...args: string[]) => execFileSync('docker', args, { encoding: 'utf8', stdio: 'pipe' }).trim()

// No retry: the requests go to the image's own server, where a refused connection or a 502 is the image's failure.
describe.skipIf(!runnable)('web image', { retry: 0 }, () => {
  const image = `${run}:root`
  const walletImage = `${run}:wallet`
  const containers: string[] = []
  const volumes: string[] = []

  beforeAll(() => {
    const repository = join(import.meta.dirname, '../../..')
    docker('build', '--quiet', '--tag', image, repository)
    docker('build', '--quiet', '--build-arg', 'BASE_PATH=/wallet/', '--tag', walletImage, repository)
  }, 600_000)
  afterEach(() => {
    if (containers.length > 0) docker('rm', '--force', ...containers.splice(0))
    if (volumes.length > 0) docker('volume', 'rm', ...volumes.splice(0))
  })
  afterAll(() => {
    spawnSync('docker', ['image', 'rm', image, walletImage])
  })

  function newVolume(): string {
    const name = `${run}-${volumes.length}`
    docker('volume', 'create', name)
    volumes.push(name)
    return name
  }

  /** Runs `script` as root on the volume, to put it in the state a test needs. */
  const prepare = (volume: string, script: string) =>
    docker('run', '--rm', '--user', '0', '--entrypoint', 'sh', '--volume', `${volume}:${DATA}`, image, '-c', script)

  const url = (container: string) =>
    `http://127.0.0.1:${docker('port', container, '8080/tcp').split('\n')[0]?.split(':').at(-1)}`

  async function serving(container: string): Promise<string> {
    await expect
      .poll(
        () =>
          fetch(`${url(container)}/healthz`).then(
            ({ status }) => status,
            () => 0,
          ),
        { timeout: 20_000 },
      )
      .toBe(200)
    return url(container)
  }

  function launch(mount: string | undefined, name = image): string {
    const volume = mount === undefined ? [] : ['--volume', mount]
    const container = docker('run', '--detach', '--publish', '127.0.0.1::8080', ...volume, name)
    containers.push(container)
    return container
  }

  async function start(mount: string | undefined, name = image) {
    const container = launch(mount, name)
    return { container, origin: await serving(container) }
  }

  // The line of the start script, without the entrypoint's own.
  const logged = (container: string) =>
    spawnSync('docker', ['logs', container], { encoding: 'utf8' })
      .stdout.split('\n')
      .filter((line) => line.startsWith('key-attester: '))

  async function attesterOf(origin: string): Promise<SuppliedKeyAttester> {
    const response = await fetch(`${origin}/key-attester.json`)
    expect(response.status).toBe(200)
    expect(response.headers.get('content-type')).toBe('application/json')
    expect(response.headers.get('cache-control')).toBe('no-cache')
    return (await response.json()) as SuppliedKeyAttester
  }

  async function servesWithoutAttester(origin: string) {
    expect((await fetch(`${origin}/`)).status).toBe(200)
    expect((await fetch(`${origin}/key-attester.json`)).status).toBe(404)
  }

  it('makes one attester at the first start and keeps it across restarts and new containers', async () => {
    const volume = newVolume()
    const first = await start(`${volume}:${DATA}`)
    const attester = await attesterOf(first.origin)

    expect(await keyAttesterProblem(attester)).toBeUndefined()
    expect(Object.keys(attester)).toEqual(['privateJwk', 'certificate'])
    expect(logged(first.container)).toEqual([expect.stringMatching(/created .*SHA-256 [0-9A-F:]{95}\. .*public/)])
    expect(logged(first.container).join()).not.toContain(attester.privateJwk.d)

    docker('restart', first.container)
    expect(await attesterOf(await serving(first.container))).toEqual(attester)
    docker('rm', '--force', first.container)
    containers.splice(0)

    // A deploy: a new container, here of another build, on the same volume.
    const next = await start(`${volume}:${DATA}`, walletImage)
    expect(await attesterOf(`${next.origin}/wallet`)).toEqual(attester)
    expect(logged(next.container)).toEqual([expect.stringContaining('using /var/lib/medusa/key-attester.json')])
    expect((await fetch(`${next.origin}/wallet/callback`)).status).toBe(200)
    expect((await fetch(`${next.origin}/key-attester.json`)).status).toBe(404)
    // A volume that turned read-only still serves what it holds.
    expect(await attesterOf((await start(`${volume}:${DATA}:ro`)).origin)).toEqual(attester)
  })

  it('makes one attester when two containers start at once on the volume', async () => {
    const volume = newVolume()
    const [one, other] = [launch(`${volume}:${DATA}`), launch(`${volume}:${DATA}`)]

    expect(await attesterOf(await serving(one))).toEqual(await attesterOf(await serving(other)))
    expect(prepare(volume, `ls -A ${DATA}`)).toBe('key-attester.json')
  })

  it('serves the site without an attester when no volume is mounted', async () => {
    const { container, origin } = await start(undefined)

    await servesWithoutAttester(origin)
    expect(logged(container)).toEqual([expect.stringContaining('no volume is mounted on /var/lib/medusa')])
  })

  it.each([
    ['read-only', 'true', ':ro'],
    // Not empty, or Docker would give the volume the owner the image's directory has.
    ['owned by another user', `touch ${DATA}/other && chown 0:0 ${DATA}`, ''],
  ])('serves the site without an attester when the volume is %s', async (_name, script, mode) => {
    const volume = newVolume()
    prepare(volume, script)

    const { container, origin } = await start(`${volume}:${DATA}${mode}`)

    await servesWithoutAttester(origin)
    expect(logged(container)).toEqual([expect.stringContaining('needs /var/lib/medusa writable by uid 101')])
  })

  it.each([
    ['truncated', 'printf "{\\"privateJwk\\"" > key-attester.json'],
    ['unreadable', 'echo secret > key-attester.json && chmod 000 key-attester.json'],
    ['a dangling link', 'ln -s nowhere key-attester.json'],
  ])('leaves a file that is %s as it is, and serves the site', async (_name, script) => {
    const volume = newVolume()
    prepare(volume, `cd ${DATA} && ${script}`)
    const state = () => prepare(volume, `cd ${DATA} && ls -lA && cat key-attester.json 2>&1 || true`)
    const before = state()

    const { container, origin } = await start(`${volume}:${DATA}`)

    expect((await fetch(`${origin}/`)).status).toBe(200)
    expect(logged(container)).toEqual([expect.stringContaining('It is left as it is')])
    expect(state()).toBe(before)
  })

  describe('against capture-wallet', () => {
    let served: SuppliedKeyAttester
    const wallet = useNodeWallet({ keyAttester: async () => served })
    const issuerCase = attestationCases.find(({ flow }) => flow === 'pre_authorized_code')

    it.each(['jwt', 'attestation'] as const)(
      'signs for the %s proof type, and an issuer accepts it',
      async (proofType) => {
        if (!issuerCase) throw new Error('capture-wallet offers no configuration with the attestation proof type')
        served = await attesterOf((await start(`${newVolume()}:${DATA}`)).origin)

        const { exchange } = await receivesAndStores(wallet(), issuerCase, {}, { proofType })

        expect(exchange?.keyAttestations).toMatchObject([
          { proofType, attester: { type: 'supplied' }, signedBy: 'CN=Medusa PUBLIC TEST Key Attester' },
        ])
      },
    )
  })
})
