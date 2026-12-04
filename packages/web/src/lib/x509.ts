// Just enough DER to name a certificate: subject, issuer and validity.

export interface CertificateSummary {
  subject: string
  issuer: string
  notBefore: string
  notAfter: string
}

interface Tlv {
  tag: number
  start: number
  content: number
  end: number
}

function tlv(bytes: Uint8Array, pos: number): Tlv {
  const tag = bytes[pos]
  let length = bytes[pos + 1]
  if (tag === undefined || length === undefined) throw new Error('Truncated certificate')
  let content = pos + 2
  if (length & 0x80) {
    const count = length & 0x7f
    length = 0
    for (let index = 0; index < count; index += 1) length = length * 256 + (bytes[content + index] ?? 0)
    content += count
  }
  if (content + length > bytes.length) throw new Error('Truncated certificate')
  return { tag, start: pos, content, end: content + length }
}

function children(bytes: Uint8Array, parent: Tlv): Tlv[] {
  const result: Tlv[] = []
  for (let pos = parent.content; pos < parent.end; ) {
    const child = tlv(bytes, pos)
    result.push(child)
    pos = child.end
  }
  return result
}

const OIDS: Record<string, string> = {
  '2.5.4.3': 'CN',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.97': 'organizationIdentifier',
}

function oid(bytes: Uint8Array, node: Tlv): string {
  const parts: number[] = []
  let value = 0
  for (let pos = node.content; pos < node.end; pos += 1) {
    const byte = bytes[pos] as number
    value = value * 128 + (byte & 0x7f)
    if (!(byte & 0x80)) {
      parts.push(value)
      value = 0
    }
  }
  const first = parts.shift() ?? 0
  return [Math.min(Math.floor(first / 40), 2), first - 40 * Math.min(Math.floor(first / 40), 2), ...parts].join('.')
}

function name(bytes: Uint8Array, node: Tlv): string {
  return children(bytes, node)
    .map((set) => {
      const [pair] = children(bytes, set)
      const [type, value] = pair ? children(bytes, pair) : []
      if (!type || !value) return ''
      const key = oid(bytes, type)
      return `${OIDS[key] ?? key}=${new TextDecoder().decode(bytes.subarray(value.content, value.end))}`
    })
    .filter(Boolean)
    .join(', ')
}

function time(bytes: Uint8Array, node: Tlv): string {
  const text = new TextDecoder().decode(bytes.subarray(node.content, node.end))
  const digits = node.tag === 0x17 ? (Number(text.slice(0, 2)) < 50 ? `20${text}` : `19${text}`) : text
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/.exec(digits)
  return match ? `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}Z` : text
}

export function summarizeCertificate(der: Uint8Array): CertificateSummary {
  const certificate = tlv(der, 0)
  const [tbs] = children(der, certificate)
  if (!tbs) throw new Error('Not a certificate')
  const fields = children(der, tbs)
  // [0] version is optional; serial, signature algorithm, issuer, validity, subject follow.
  const offset = fields[0]?.tag === 0xa0 ? 1 : 0
  const issuer = fields[offset + 2]
  const validity = fields[offset + 3]
  const subject = fields[offset + 4]
  if (!issuer || !validity || !subject) throw new Error('Not a certificate')
  const [notBefore, notAfter] = children(der, validity)
  if (!notBefore || !notAfter) throw new Error('Not a certificate')
  return {
    subject: name(der, subject),
    issuer: name(der, issuer),
    notBefore: time(der, notBefore),
    notAfter: time(der, notAfter),
  }
}
