import { type Anatomy, certificates, type EncodedSegment, type Section, type SegmentKind, shorten } from './anatomy.js'
import { base64UrlDecode, base64UrlEncode, digest, toHex } from './bytes.js'
import { type CborNode, cborToJs, decodeCbor, mapGet } from './cbor.js'

const COSE_ALGORITHMS: Record<string, string> = { '-7': 'ES256', '-35': 'ES384', '-36': 'ES512', '-8': 'EdDSA' }
const COSE_CURVES: Record<string, string> = { '1': 'P-256', '2': 'P-384', '3': 'P-521', '6': 'Ed25519' }
const COSE_KEY_TYPES: Record<string, string> = { '1': 'OKP', '2': 'EC' }

interface Range {
  start: number
  end: number
  kind: SegmentKind
  group: string
  label: string
}

function asBytes(node: CborNode | undefined): Uint8Array | undefined {
  return node?.value instanceof Uint8Array ? node.value : undefined
}

/** A COSE header map with readable labels: `alg`, `kid`, `x5chain`. */
function coseHeader(node: CborNode | undefined): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  for (const [key, value] of node?.entries ?? []) {
    const label = String(key.value)
    if (label === '1') result.alg = `${COSE_ALGORITHMS[String(value.value)] ?? 'unknown'} (${String(value.value)})`
    else if (label === '4') result.kid = value.value instanceof Uint8Array ? toHex(value.value) : value.value
    else if (label === '33') {
      const chain = value.kind === 'array' ? (value.items ?? []) : [value]
      result.x5chain = `${chain.length} certificate${chain.length === 1 ? '' : 's'}`
    } else result[label] = shorten(cborToJs(value))
  }
  return result
}

function x5chain(node: CborNode | undefined): Uint8Array[] {
  const chain = mapGet(node, 33)
  if (!chain) return []
  return (chain.kind === 'array' ? (chain.items ?? []) : [chain]).flatMap((item) => asBytes(item) ?? [])
}

/** The COSE_Key of the MSO's deviceKey, as the fields of a JWK. */
function deviceKey(node: CborNode | undefined): Record<string, unknown> | undefined {
  if (node?.kind !== 'map') return undefined
  const field = (label: number) => mapGet(node, label)?.value
  const encode = (value: unknown) => (value instanceof Uint8Array ? base64UrlEncode(value) : value)
  return {
    kty: COSE_KEY_TYPES[String(field(1))] ?? field(1),
    crv: COSE_CURVES[String(field(-1))] ?? field(-1),
    x: encode(field(-2)),
    y: encode(field(-3)),
  }
}

export async function mdocAnatomy(raw: string): Promise<Anatomy> {
  const bytes = base64UrlDecode(raw.trim())
  const root = decodeCbor(bytes)
  if (root.kind !== 'map') throw new Error('An IssuerSigned structure is a CBOR map')

  let auth = mapGet(root, 'issuerAuth')
  if (auth?.kind === 'tag' && auth.child) auth = auth.child
  const [protectedNode, unprotectedNode, payloadNode, signatureNode] = auth?.items ?? []
  const nameSpaces = mapGet(root, 'nameSpaces')

  const ranges: Range[] = []
  if (protectedNode)
    ranges.push({
      start: protectedNode.start,
      end: protectedNode.end,
      kind: 'header',
      group: 'header',
      label: 'Protected header',
    })
  if (unprotectedNode)
    ranges.push({
      start: unprotectedNode.start,
      end: unprotectedNode.end,
      kind: 'header',
      group: 'header',
      label: 'Unprotected header and certificates',
    })
  if (payloadNode)
    ranges.push({
      start: payloadNode.start,
      end: payloadNode.end,
      kind: 'payload',
      group: 'payload',
      label: 'Mobile security object',
    })
  if (signatureNode)
    ranges.push({
      start: signatureNode.start,
      end: signatureNode.end,
      kind: 'signature',
      group: 'signature',
      label: 'Signature',
    })

  // The MSO sits in a byte string, usually as tag 24 over another byte string.
  const msoNode = payloadNode?.value instanceof Uint8Array ? decodeCbor(payloadNode.value) : undefined
  const mso = msoNode?.kind === 'tag' ? (msoNode.embedded ?? msoNode.child) : msoNode
  const digestAlgorithm = String(mapGet(mso, 'digestAlgorithm')?.value ?? 'SHA-256')
  const valueDigests = mapGet(mso, 'valueDigests')

  const disclosureSections: Section[] = []
  for (const [namespaceKey, items] of nameSpaces?.entries ?? []) {
    const namespace = String(namespaceKey.value)
    for (const item of items.items ?? []) {
      const index = disclosureSections.length
      const content = item.embedded ?? item.child
      const identifier = String(mapGet(content, 'elementIdentifier')?.value ?? `element ${index + 1}`)
      const group = `disclosure-${index}`
      ranges.push({
        start: item.start,
        end: item.end,
        kind: 'disclosure',
        group,
        label: `Disclosure ${index + 1}: ${identifier}`,
      })

      const id = mapGet(content, 'digestID')?.value
      const expected = asBytes(mapGet(mapGet(valueDigests, namespace), id as number))
      const actual = await digest(digestAlgorithm, bytes.subarray(item.start, item.end))
      const hex = actual ? toHex(actual) : undefined
      disclosureSections.push({
        key: group,
        group,
        kind: 'disclosure',
        title: `Disclosure ${index + 1}: ${identifier}`,
        facts: [
          ['Namespace', namespace],
          ['Digest ID', String(id)],
          ['Random', toHex(asBytes(mapGet(content, 'random')) ?? new Uint8Array())],
          ['Digest', hex ?? `${digestAlgorithm} is not supported`],
        ],
        json: shorten(content ? cborToJs(mapGet(content, 'elementValue') ?? content) : undefined),
        name: identifier,
        claim: identifier,
        namespace,
        match: hex === undefined ? 'unchecked' : expected && toHex(expected) === hex ? 'matched' : 'unmatched',
      })
    }
  }

  // Segments: the ranges in order, with the CBOR framing between them as muted separators.
  ranges.sort((a, b) => a.start - b.start)
  const segments: EncodedSegment[] = []
  const hex = (from: number, to: number) =>
    Array.from(bytes.subarray(from, to), (byte) => byte.toString(16).padStart(2, '0')).join(' ')
  let cursor = 0
  for (const range of ranges) {
    if (range.start > cursor) segments.push({ text: `${hex(cursor, range.start)} `, kind: 'separator' })
    segments.push({ text: `${hex(range.start, range.end)} `, kind: range.kind, group: range.group, label: range.label })
    cursor = range.end
  }
  if (cursor < bytes.length) segments.push({ text: hex(cursor, bytes.length), kind: 'separator' })

  const protectedBytes = asBytes(protectedNode)
  const protectedHeader = protectedBytes && protectedBytes.length > 0 ? coseHeader(decodeCbor(protectedBytes)) : {}
  const chain = certificates(x5chain(unprotectedNode))
  const key = deviceKey(mapGet(mapGet(mso, 'deviceKeyInfo'), 'deviceKey'))
  const msoJs = mso ? (cborToJs(mso) as Record<string, unknown>) : undefined

  return {
    format: 'mdoc',
    encodedTitle: 'Encoded mdoc (CBOR, hex)',
    segments,
    issuer: [
      {
        key: 'header',
        group: 'header',
        kind: 'header',
        title: 'COSE headers',
        json: { protected: protectedHeader, unprotected: coseHeader(unprotectedNode) },
      },
      {
        key: 'payload',
        group: 'payload',
        kind: 'payload',
        title: 'Mobile security object',
        json: msoJs
          ? shorten(Object.fromEntries(Object.entries(msoJs).filter(([name]) => name !== 'deviceKeyInfo')))
          : undefined,
        ...(msoJs === undefined && { note: 'Could not decode the mobile security object.' }),
      },
      {
        key: 'signature',
        group: 'signature',
        kind: 'signature',
        title: 'Signature',
        facts: [['Signature', toHex(asBytes(signatureNode) ?? new Uint8Array())]],
        certificates: chain,
      },
    ],
    keyBinding: [
      key
        ? { key: 'device-key', group: 'payload', kind: 'payload', title: 'Device key (deviceKeyInfo)', json: key }
        : {
            key: 'device-key',
            kind: 'payload',
            title: 'Device key (deviceKeyInfo)',
            note: 'The mobile security object has no device key.',
          },
    ],
    disclosures: disclosureSections,
  }
}
