import { describe, expect, it } from 'vitest'
import { keyAttesterProblem } from '../src/index.js'
import { generateKeyAttester } from './support/certificate.js'

const attester = generateKeyAttester()
const other = generateKeyAttester()
const { privateJwk, certificate } = attester
const pem = `-----BEGIN CERTIFICATE-----\n${certificate}\n-----END CERTIFICATE-----\n`

describe('keyAttesterProblem', () => {
  it.each<[string, unknown]>([
    ['a key and its certificate', attester],
    ['a PEM certificate', { privateJwk, certificate: pem }],
    ['members it does not know', { ...attester, privateJwk: { ...privateJwk, use: 'sig' }, note: 'public' }],
  ])('finds none with %s', async (_name, value) => {
    expect(await keyAttesterProblem(value)).toBeUndefined()
  })

  it.each<[string, unknown, string]>([
    ['nothing', undefined, 'it has no private JWK'],
    ['no key', { certificate }, 'it has no private JWK'],
    ['no certificate', { privateJwk }, 'it has no certificate'],
    ['an unreadable certificate', { privateJwk, certificate: 'AAAA' }, 'its certificate is neither PEM nor base64 DER'],
    ['a P-384 key', generateKeyAttester('p384', 'secp384r1'), 'its key is not EC P-256 (kty EC, crv P-384)'],
    [
      'a public key',
      { privateJwk: { ...privateJwk, d: undefined }, certificate },
      'the d of its private JWK is not 32 bytes in base64url',
    ],
    [
      'the certificate of another key',
      { privateJwk, certificate: other.certificate },
      'its certificate is for another key',
    ],
    [
      'the d of another key',
      { privateJwk: { ...privateJwk, d: other.privateJwk.d }, certificate },
      'the d of its private JWK is not the private key of its x and y',
    ],
  ])('names the one with %s, without the private key', async (_name, value, problem) => {
    expect(await keyAttesterProblem(value)).toBe(problem)
  })
})
