import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { SLOW_FILES, slowFirst } from './support/e2e-sequencer.js'

const repository = join(import.meta.dirname, '../../..')
const spec = (name: string, file: string) => ({ project: { name }, moduleId: join(repository, file) })

describe('e2e sequencer', () => {
  it('starts the slow e2e files first, and keeps every other file in its place', () => {
    const [slowest = '', next = ''] = SLOW_FILES
    const files = [
      spec('e2e', 'packages/core/test/new.e2e.test.ts'),
      spec('e2e', next),
      spec('unit', 'packages/core/test/b.test.ts'),
      spec('e2e', slowest),
      spec('e2e', 'packages/core/test/other.e2e.test.ts'),
      spec('unit', 'packages/core/test/a.test.ts'),
    ]

    expect(slowFirst(files)).toEqual([files[3], files[1], files[2], files[0], files[4], files[5]])
  })

  it('names files that exist', () => {
    expect(SLOW_FILES.filter((file) => !existsSync(join(repository, file)))).toEqual([])
  })
})
