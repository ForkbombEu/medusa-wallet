import { afterEach, describe, expect, it } from 'vitest'

// Run by retry.test.ts in a Vitest of its own, with the e2e project's retry and setup file. Each test's name says what
// must become of it.
const attempts: Record<string, number> = {}
const attempt = (name: string) => {
  attempts[name] = (attempts[name] ?? 0) + 1
  return attempts[name]
}

const BAD_GATEWAY = 'capture-wallet https://issuer.test/sessions: HTTP 502 <!DOCTYPE html>\n<html>\n</html>'

it('passes at the second attempt after a 502', () => {
  if (attempt('502') === 1) throw new Error(BAD_GATEWAY)
})
it('passes at the third attempt after a dropped connection and a timeout', async () => {
  const count = attempt('mixed')
  if (count === 1)
    throw new TypeError('fetch failed', { cause: Object.assign(new Error('read'), { code: 'ECONNRESET' }) })
  if (count === 2) await new Promise((resolve) => setTimeout(resolve, 5_000))
}, 100)
it('fails after three attempts at a 502 that lasts', () => {
  throw new Error(BAD_GATEWAY)
})
it('fails at once on an assertion', () => {
  expect(attempt('assertion')).toBe(2)
})
it('fails at once on an assertion that quotes a 502', async () => {
  await expect(Promise.reject(new Error(BAD_GATEWAY))).rejects.toThrow(/HTTP 400/)
})
it('fails at once on another error', () => {
  throw new Error('capture-wallet https://issuer.test/sessions: HTTP 500 {}')
})
it('stops at an assertion after a 502', () => {
  if (attempt('then assertion') === 1) throw new Error(BAD_GATEWAY)
  expect(1).toBe(2)
})
describe('retry off', { retry: 0 }, () => {
  it('fails at once on a 502', () => {
    throw new Error(BAD_GATEWAY)
  })
})
describe('a hook that fails after the test', () => {
  afterEach(() => {
    throw new Error('the wallet did not close')
  })
  it('fails at once, whatever the test failed with', () => {
    throw new Error(BAD_GATEWAY)
  })
})
