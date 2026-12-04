// A small CBOR walker (RFC 8949) that keeps byte offsets, so a hex dump can be coloured by structure.
// It decodes definite and indefinite lengths and every major type, and opens tag 24 (embedded CBOR).

export type CborKind = 'uint' | 'nint' | 'bytes' | 'text' | 'array' | 'map' | 'tag' | 'simple' | 'float'

export interface CborNode {
  kind: CborKind
  /** First byte of the item, including its head. */
  start: number
  /** One past the last byte. */
  end: number
  /** First byte after the head: a string's content, or a container's first item. */
  contentStart: number
  /** Scalars: numbers (bigint beyond 2^53), strings, Uint8Array, booleans, null, undefined. */
  value?: unknown
  items?: CborNode[]
  entries?: Array<[CborNode, CborNode]>
  tag?: number
  child?: CborNode
  /** Tag 24 over a byte string: the embedded item, with offsets in the same buffer. */
  embedded?: CborNode
}

export class CborError extends Error {
  override name = 'CborError'
}

const MAX_DEPTH = 64

function read(bytes: Uint8Array, pos: number, depth: number): CborNode {
  if (depth > MAX_DEPTH) throw new CborError('CBOR nesting is too deep')
  if (pos >= bytes.length) throw new CborError(`Unexpected end of CBOR at offset ${pos}`)
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const initial = bytes[pos] as number
  const major = initial >> 5
  const info = initial & 31
  let cursor = pos + 1
  const need = (count: number) => {
    if (cursor + count > bytes.length) throw new CborError(`Unexpected end of CBOR at offset ${cursor}`)
  }

  if (major === 7) {
    if (info === 25) {
      need(2)
      const half = view.getUint16(cursor)
      cursor += 2
      const exponent = (half >> 10) & 31
      const fraction = half & 1023
      const sign = half & 0x8000 ? -1 : 1
      const value =
        exponent === 0
          ? sign * 2 ** -14 * (fraction / 1024)
          : exponent === 31
            ? fraction
              ? Number.NaN
              : sign * Infinity
            : sign * 2 ** (exponent - 15) * (1 + fraction / 1024)
      return { kind: 'float', start: pos, end: cursor, contentStart: pos + 1, value }
    }
    if (info === 26 || info === 27) {
      const size = info === 26 ? 4 : 8
      need(size)
      const value = info === 26 ? view.getFloat32(cursor) : view.getFloat64(cursor)
      cursor += size
      return { kind: 'float', start: pos, end: cursor, contentStart: pos + 1, value }
    }
    if (info === 24) {
      need(1)
      const value = bytes[cursor] as number
      cursor += 1
      return { kind: 'simple', start: pos, end: cursor, contentStart: pos + 1, value }
    }
    const simple: Record<number, unknown> = { 20: false, 21: true, 22: null, 23: undefined }
    if (info < 24 && (info <= 19 || info in simple)) {
      return {
        kind: 'simple',
        start: pos,
        end: cursor,
        contentStart: cursor,
        value: info in simple ? simple[info] : info,
      }
    }
    throw new CborError(`Unexpected CBOR break or reserved value at offset ${pos}`)
  }

  let argument: number | bigint = 0
  let indefinite = false
  if (info < 24) argument = info
  else if (info === 24) {
    need(1)
    argument = bytes[cursor] as number
    cursor += 1
  } else if (info === 25) {
    need(2)
    argument = view.getUint16(cursor)
    cursor += 2
  } else if (info === 26) {
    need(4)
    argument = view.getUint32(cursor)
    cursor += 4
  } else if (info === 27) {
    need(8)
    const big = view.getBigUint64(cursor)
    argument = big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big
    cursor += 8
  } else if (info === 31 && major >= 2 && major <= 5) indefinite = true
  else throw new CborError(`Invalid CBOR head at offset ${pos}`)

  const head = cursor
  const isBreak = () => bytes[cursor] === 0xff
  const length = (): number => {
    if (typeof argument !== 'number') throw new CborError(`CBOR length too large at offset ${pos}`)
    return argument
  }

  switch (major) {
    case 0:
      return { kind: 'uint', start: pos, end: cursor, contentStart: cursor, value: argument }
    case 1:
      return {
        kind: 'nint',
        start: pos,
        end: cursor,
        contentStart: cursor,
        value: typeof argument === 'number' ? -1 - argument : -1n - argument,
      }
    case 2:
    case 3: {
      let content: Uint8Array
      if (indefinite) {
        const chunks: Uint8Array[] = []
        while (!isBreak()) {
          const chunk = read(bytes, cursor, depth + 1)
          if (chunk.kind !== (major === 2 ? 'bytes' : 'text'))
            throw new CborError(`Bad chunk in indefinite string at offset ${cursor}`)
          chunks.push(major === 2 ? (chunk.value as Uint8Array) : new TextEncoder().encode(chunk.value as string))
          cursor = chunk.end
        }
        cursor += 1
        content = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0))
        let offset = 0
        for (const chunk of chunks) {
          content.set(chunk, offset)
          offset += chunk.length
        }
      } else {
        const size = length()
        need(size)
        content = bytes.subarray(cursor, cursor + size)
        cursor += size
      }
      return {
        kind: major === 2 ? 'bytes' : 'text',
        start: pos,
        end: cursor,
        contentStart: head,
        value: major === 2 ? content : new TextDecoder().decode(content),
      }
    }
    case 4: {
      const items: CborNode[] = []
      if (indefinite) {
        while (cursor < bytes.length && !isBreak()) {
          const item = read(bytes, cursor, depth + 1)
          items.push(item)
          cursor = item.end
        }
        if (cursor >= bytes.length) throw new CborError('Unexpected end of CBOR in indefinite array')
        cursor += 1
      } else {
        for (let index = 0; index < length(); index += 1) {
          const item = read(bytes, cursor, depth + 1)
          items.push(item)
          cursor = item.end
        }
      }
      return { kind: 'array', start: pos, end: cursor, contentStart: head, items }
    }
    case 5: {
      const entries: Array<[CborNode, CborNode]> = []
      const readEntry = () => {
        const key = read(bytes, cursor, depth + 1)
        const value = read(bytes, key.end, depth + 1)
        entries.push([key, value])
        cursor = value.end
      }
      if (indefinite) {
        while (cursor < bytes.length && !isBreak()) readEntry()
        if (cursor >= bytes.length) throw new CborError('Unexpected end of CBOR in indefinite map')
        cursor += 1
      } else {
        for (let index = 0; index < length(); index += 1) readEntry()
      }
      return { kind: 'map', start: pos, end: cursor, contentStart: head, entries }
    }
    default: {
      const child = read(bytes, cursor, depth + 1)
      const node: CborNode = { kind: 'tag', start: pos, end: child.end, contentStart: head, tag: length(), child }
      if (node.tag === 24 && child.kind === 'bytes') {
        node.embedded = read(bytes.subarray(0, child.end), child.contentStart, depth + 1)
      }
      return node
    }
  }
}

/** Decodes one item starting at `offset`; offsets in the result are relative to `bytes`. */
export function decodeCbor(bytes: Uint8Array, offset = 0): CborNode {
  return read(bytes, offset, 0)
}

/** The plain JavaScript value of a node: maps become objects (integer keys as strings), tag 24 is opened. */
export function cborToJs(node: CborNode): unknown {
  switch (node.kind) {
    case 'array':
      return (node.items ?? []).map(cborToJs)
    case 'map':
      return Object.fromEntries((node.entries ?? []).map(([key, value]) => [String(cborToJs(key)), cborToJs(value)]))
    case 'tag':
      return cborToJs(node.embedded ?? (node.child as CborNode))
    default:
      return node.value
  }
}

/** The value for a text or integer key of a map node. */
export function mapGet(node: CborNode | undefined, key: string | number): CborNode | undefined {
  if (node?.kind !== 'map') return undefined
  return node.entries?.find(([candidate]) => candidate.value === key)?.[1]
}
