import { afterEach } from 'vitest'
import { markUpstreamFailure } from './upstream.js'

// Setup file of the e2e project. Runs after each attempt, once Vitest recorded its error and before it decides on a
// retry; a file's own afterEach hooks run first.
afterEach(({ task }) => {
  markUpstreamFailure(task.result?.errors)
})
