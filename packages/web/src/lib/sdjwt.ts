import { type Anatomy, certificates, type EncodedSegment, type Section, shorten } from './anatomy.js'
import { base64UrlDecode, base64UrlEncode, digest } from './bytes.js'

const decoder = new TextDecoder()

function decodeJson(part: string): unknown {
  try {
    return JSON.parse(decoder.decode(base64UrlDecode(part)))
  } catch {
    return undefined
  }
}

/**
 * Walks the signed payload and, through the digests it references, the values of the disclosures it reveals, at any
 * depth: `signed` holds every digest reached that way (`_sd` entries and `{"...": digest}` array elements), and
 * `elements` where each array element disclosure sits, as a claim path (`nationalities[0]`). A digest referenced only by
 * a disclosure the payload never reaches is not signed. Each disclosure is revealed once, so a cycle ends.
 */
export function walkDigests(
  payload: unknown,
  byDigest: Map<string, unknown[]>,
): { signed: Set<string>; elements: Map<string, string> } {
  const signed = new Set<string>()
  const elements = new Map<string, string>()
  const revealed = new Set<string>()
  const reveal = (hash: string, path: string) => {
    signed.add(hash)
    const fields = byDigest.get(hash)
    if (!fields || revealed.has(hash)) return
    revealed.add(hash)
    const name = fields.length === 3 ? String(fields[1]) : undefined
    walk(fields[fields.length - 1], name === undefined ? path : path ? `${path}.${name}` : name)
  }
  const walk = (value: unknown, path: string) => {
    if (Array.isArray(value)) {
      value.forEach((item, index) => {
        const itemPath = `${path}[${index}]`
        const hash = typeof item === 'object' && item !== null ? (item as Record<string, unknown>)['...'] : undefined
        if (typeof hash === 'string') {
          elements.set(hash, itemPath)
          reveal(hash, itemPath)
        } else walk(item, itemPath)
      })
    } else if (typeof value === 'object' && value !== null) {
      for (const [key, item] of Object.entries(value)) {
        if (key === '_sd' && Array.isArray(item)) {
          for (const hash of item) if (typeof hash === 'string') reveal(hash, path)
        } else walk(item, path ? `${path}.${key}` : key)
      }
    }
  }
  walk(payload, '')
  return { signed, elements }
}

function jwtSections(
  prefix: 'issuer' | 'kb',
  parts: string[],
  titles: [string, string, string],
): { header: unknown; payload: unknown; signature: string | undefined; sections: Section[] } {
  const header = parts[0] === undefined ? undefined : decodeJson(parts[0])
  const payload = parts[1] === undefined ? undefined : decodeJson(parts[1])
  const kinds = prefix === 'kb' ? (['kb', 'kb', 'kb'] as const) : (['header', 'payload', 'signature'] as const)
  const sections: Section[] = [
    {
      key: `${prefix}-header`,
      group: `${prefix}-header`,
      kind: kinds[0],
      title: titles[0],
      json: header === undefined ? undefined : shorten(header),
      ...(header === undefined && { note: 'Could not decode this part as JSON.' }),
    },
    {
      key: `${prefix}-payload`,
      group: `${prefix}-payload`,
      kind: kinds[1],
      title: titles[1],
      json: payload === undefined ? undefined : shorten(payload),
      ...(payload === undefined && { note: 'Could not decode this part as JSON.' }),
    },
  ]
  return { header, payload, signature: parts[2], sections }
}

/** Splits a compact SD-JWT into its issuer-signed JWT, disclosures and optional key binding JWT. */
export function splitSdJwt(raw: string): { jwt: string; disclosures: string[]; keyBinding: string | undefined } {
  const parts = raw.split('~')
  const jwt = parts[0] ?? ''
  if (parts.length === 1) return { jwt, disclosures: [], keyBinding: undefined }
  const last = parts[parts.length - 1] as string
  return { jwt, disclosures: parts.slice(1, -1), keyBinding: last === '' ? undefined : last }
}

export async function sdJwtAnatomy(raw: string): Promise<Anatomy> {
  const { jwt, disclosures, keyBinding } = splitSdJwt(raw)
  const jwtParts = jwt.split('.')
  const kbParts = keyBinding?.split('.')

  const segments: EncodedSegment[] = []
  const push = (text: string, segment: Omit<EncodedSegment, 'text'>) => {
    if (text !== '' || segment.kind !== 'separator') segments.push({ text, ...segment })
  }
  const dot: Omit<EncodedSegment, 'text'> = { kind: 'separator' }
  const pushJwt = (parts: string[], kinds: Array<EncodedSegment['kind']>, groups: string[], labels: string[]) => {
    parts.forEach((part, index) => {
      if (index > 0) push('.', dot)
      push(part, {
        kind: kinds[index] ?? 'signature',
        group: groups[index] ?? 'signature',
        label: labels[index] ?? 'Part',
      })
    })
  }
  pushJwt(
    jwtParts,
    ['header', 'payload', 'signature'],
    ['issuer-header', 'issuer-payload', 'issuer-signature'],
    ['Header', 'Payload', 'Signature'],
  )
  disclosures.forEach((disclosure, index) => {
    push('~', dot)
    const decoded = decodeJson(disclosure)
    const name = Array.isArray(decoded) && decoded.length === 3 ? String(decoded[1]) : `element ${index + 1}`
    push(disclosure, { kind: 'disclosure', group: `disclosure-${index}`, label: `Disclosure ${index + 1}: ${name}` })
  })
  if (jwtParts.length > 0 && (disclosures.length > 0 || raw.includes('~'))) push('~', dot)
  if (kbParts) {
    pushJwt(
      kbParts,
      ['kb', 'kb', 'kb'],
      ['kb-header', 'kb-payload', 'kb-signature'],
      ['Key binding header', 'Key binding payload', 'Key binding signature'],
    )
  }

  const issuerJwt = jwtSections('issuer', jwtParts, ['Header', 'Payload', 'Signature'])
  const header = issuerJwt.header as Record<string, unknown> | undefined
  const payload = issuerJwt.payload as Record<string, unknown> | undefined
  const [headerSection, payloadSection] = issuerJwt.sections as [Section, Section]

  const x5c = Array.isArray(header?.x5c)
    ? header.x5c
        .filter((entry): entry is string => typeof entry === 'string')
        .map((entry) => base64UrlDecode(entry.replace(/\+/g, '-').replace(/\//g, '_')))
    : []
  const signatureSection: Section = {
    key: 'issuer-signature',
    group: 'issuer-signature',
    kind: 'signature',
    title: 'Signature',
    facts: [['Signature', issuerJwt.signature ?? '—']],
    ...(x5c.length > 0 && { certificates: certificates(x5c) }),
    ...(header?.jwk !== undefined && { json: header.jwk }),
    ...(x5c.length === 0 &&
      header?.jwk === undefined && {
        note: 'The header carries no certificate or key: the verifier resolves the issuer key from `iss` or `kid`.',
      }),
  }

  const algorithm = typeof payload?._sd_alg === 'string' ? payload._sd_alg : 'sha-256'
  const decodedDisclosures: Array<{ fields: unknown[]; hash: string | undefined }> = []
  for (const disclosure of disclosures) {
    const decoded = decodeJson(disclosure)
    const bytes = await digest(algorithm, new TextEncoder().encode(disclosure))
    decodedDisclosures.push({
      fields: Array.isArray(decoded) ? decoded : [],
      hash: bytes ? base64UrlEncode(bytes) : undefined,
    })
  }
  const byDigest = new Map<string, unknown[]>()
  for (const { fields, hash } of decodedDisclosures) if (hash && fields.length >= 2) byDigest.set(hash, fields)
  const { signed, elements: positions } = walkDigests(payload, byDigest)
  const disclosureSections: Section[] = []
  for (const [index, { fields, hash }] of decodedDisclosures.entries()) {
    const isObjectProperty = fields.length === 3
    const section: Section = {
      key: `disclosure-${index}`,
      group: `disclosure-${index}`,
      kind: 'disclosure',
      title: `Disclosure ${index + 1}${isObjectProperty ? `: ${String(fields[1])}` : ' (array element)'}`,
      name: isObjectProperty
        ? String(fields[1])
        : fields.length === 2
          ? ((hash && positions.get(hash)) ?? 'array element')
          : 'undecodable',
      facts: [
        ['Salt', String(fields[0] ?? '—')],
        [isObjectProperty ? 'Claim' : 'Element', isObjectProperty ? String(fields[1]) : `value of an array`],
        ['Digest', hash ?? `${algorithm} is not supported`],
      ],
      json: shorten(fields[fields.length - 1]),
      ...(isObjectProperty ? { claim: String(fields[1]) } : fields.length === 2 ? { element: String(fields[1]) } : {}),
      match: hash === undefined ? 'unchecked' : signed.has(hash) ? 'matched' : 'unmatched',
      ...(fields.length < 2 && { note: 'Could not decode this disclosure.' }),
    }
    disclosureSections.push(section)
  }

  const keyBindingSections: Section[] = []
  const cnf = payload?.cnf
  keyBindingSections.push(
    cnf === undefined
      ? {
          key: 'cnf',
          kind: 'payload',
          title: 'Holder key (cnf)',
          note: 'The payload has no `cnf` claim: the credential is not bound to a holder key.',
        }
      : { key: 'cnf', group: 'issuer-payload', kind: 'payload', title: 'Holder key (cnf)', json: cnf },
  )
  if (kbParts) {
    const kb = jwtSections('kb', kbParts, ['Key binding header', 'Key binding payload', 'Key binding signature'])
    keyBindingSections.push(...kb.sections, {
      key: 'kb-signature',
      group: 'kb-signature',
      kind: 'kb',
      title: 'Key binding signature',
      facts: [['Signature', kb.signature ?? '—']],
    })
  } else {
    keyBindingSections.push({
      key: 'kb-note',
      kind: 'kb',
      title: 'Key binding JWT',
      note: 'This credential ends with ~ and no key binding JWT: the wallet creates one only when presenting it.',
    })
  }

  return {
    format: 'sd-jwt',
    encodedTitle: 'Encoded SD-JWT',
    segments,
    issuer: [headerSection, payloadSection, signatureSection],
    keyBinding: keyBindingSections,
    disclosures: disclosureSections,
  }
}
