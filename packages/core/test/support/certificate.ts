import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto'
import type { SuppliedKeyAttester } from '../../src/index.js'

/*
 * A self-signed P-256 X.509 certificate built at test time, so no certificate is committed: DER by hand, signed with
 * node:crypto. Enough for a trust anchor setting or a supplied key attester.
 */

const length = (size: number): Buffer => {
  if (size < 0x80) return Buffer.from([size])
  const bytes: number[] = []
  for (let rest = size; rest > 0; rest >>= 8) bytes.unshift(rest & 0xff)
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
const tlv = (tag: number, ...content: Buffer[]): Buffer => {
  const body = Buffer.concat(content)
  return Buffer.concat([Buffer.from([tag]), length(body.length), body])
}
const sequence = (...content: Buffer[]) => tlv(0x30, ...content)
const oid = (dotted: string): Buffer => {
  const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number)
  const bytes = [first * 40 + second]
  for (const arc of rest) {
    const groups: number[] = []
    for (let value = arc; ; value = Math.floor(value / 128)) {
      groups.unshift((value % 128) | (groups.length > 0 ? 0x80 : 0))
      if (value < 128) break
    }
    bytes.push(...groups)
  }
  return tlv(0x06, Buffer.from(bytes))
}
const utcTime = (date: Date) =>
  tlv(0x17, Buffer.from(`${date.toISOString().slice(2, 19).replace(/[-:T]/g, '')}Z`, 'ascii'))

/** A self-signed certificate for `commonName`, base64 DER. */
export function selfSignedCertificate(commonName = 'medusa web test anchor'): string {
  return certify(commonName, generateKeyPairSync('ec', { namedCurve: 'prime256v1' }))
}

/** A key attester made for the test: its private JWK and self-signed certificate, as core's `keyAttester` takes it. */
export function generateKeyAttester(commonName = 'Medusa supplied test attester', namedCurve = 'prime256v1') {
  const keys = generateKeyPairSync('ec', { namedCurve })
  const { kty, crv, x, y, d } = keys.privateKey.export({ format: 'jwk' })
  return { privateJwk: { kty, crv, x, y, d }, certificate: certify(commonName, keys) } as SuppliedKeyAttester
}

function certify(commonName: string, { publicKey, privateKey }: { publicKey: KeyObject; privateKey: KeyObject }) {
  const name = sequence(tlv(0x31, sequence(oid('2.5.4.3'), tlv(0x0c, Buffer.from(commonName, 'utf8')))))
  const algorithm = sequence(oid('1.2.840.10045.4.3.2'))
  const now = Date.now()
  const tbs = sequence(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, Buffer.from([1])),
    algorithm,
    name,
    sequence(utcTime(new Date(now - 60_000)), utcTime(new Date(now + 365 * 24 * 3600 * 1000))),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
  )
  const signature = sign('sha256', tbs, privateKey)
  return sequence(tbs, algorithm, tlv(0x03, Buffer.from([0]), signature)).toString('base64')
}
