import { BaseSequencer, type TestSpecification } from 'vitest/node'

/**
 * The e2e files that take the longest, the longest first (CI, 2026-12-23). Vitest starts the larger files first when it
 * has no timings of an earlier run, as in CI, and these are among the smallest: started last, they leave three workers
 * idle while the last one finishes. A file left out still runs, after these, in Vitest's order.
 */
export const SLOW_FILES = [
  'packages/core/test/issuers-pre-authorized-code.e2e.test.ts',
  'packages/core/test/issuers-authorization-code.e2e.test.ts',
  'packages/core/test/issuers-attestation-pre-authorized-code.e2e.test.ts',
  'packages/core/test/issuers-attestation-authorization-code.e2e.test.ts',
  'packages/core/test/issuers-session-options-sd-jwt.e2e.test.ts',
  'packages/core/test/verifiers-misbehaving-verifier.e2e.test.ts',
  'packages/cli/test/receive.e2e.test.ts',
  'packages/core/test/issuers-session-options-mdoc.e2e.test.ts',
]

type Spec = Pick<TestSpecification, 'moduleId'> & { project: { name: string } }

/** `files` with the e2e project's slow ones ahead of its others; the places of the other projects' files stay. */
export function slowFirst<T extends Spec>(files: readonly T[]): T[] {
  const rank = ({ moduleId }: T) => {
    const index = SLOW_FILES.findIndex((file) => moduleId.endsWith(`/${file}`))
    return index === -1 ? SLOW_FILES.length : index
  }
  const isE2e = ({ project }: T) => project.name === 'e2e'
  const e2e = files.filter(isE2e).sort((a, b) => rank(a) - rank(b))
  return files.map((file) => (isE2e(file) ? (e2e.shift() ?? file) : file))
}

export class E2eSequencer extends BaseSequencer {
  override async sort(files: TestSpecification[]): Promise<TestSpecification[]> {
    return slowFirst(await super.sort(files))
  }
}
