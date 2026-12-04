import { mkdtemp, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { nodePlatform } from '../src/index.js'

describe('node platform', () => {
  let dir: string

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'medusa-node-platform-test-'))
  })
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true })
  })

  it('creates the store directory, private to the user, before the store opens', async () => {
    const storeDir = join(dir, 'nested', 'wallet')
    await nodePlatform({ path: join(storeDir, 'wallet.db'), key: 'secret' }).prepare()

    expect(((await stat(storeDir)).mode & 0o777).toString(8)).toBe('700')
  })

  it('builds fresh Askar modules for each agent', () => {
    const platform = nodePlatform({ path: join(dir, 'wallet.db'), key: 'secret' })

    expect(Object.keys(platform.modules())).toEqual(['askar'])
    expect(platform.modules().askar).not.toBe(platform.modules().askar)
  })
})
