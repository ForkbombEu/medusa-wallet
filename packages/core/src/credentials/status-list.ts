/**
 * The Token Status List data model (IETF draft-ietf-oauth-status-list): the reference a credential carries, and the
 * compressed list of statuses a Status List Token holds. Plain data, no Credo: decoding runs on every platform
 * through the `DecompressionStream` that Node.js and browsers both provide.
 */

/** Where a credential's status lives: the Status List Token at `uri`, entry `idx`. */
export interface StatusReference {
  uri: string
  idx: number
}

/**
 * What the value at a credential's index means: `0x00` VALID, `0x01` INVALID (revoked), `0x02` SUSPENDED; any other
 * value is application-specific (or reserved by the draft), and the raw value says which.
 */
export type StatusName = 'VALID' | 'INVALID' | 'SUSPENDED' | 'APPLICATION_SPECIFIC'

/** The `bits` a Status List may use per entry. */
export const STATUS_BITS = [1, 2, 4, 8] as const

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/**
 * The `status.status_list` member of a credential's payload: absent when the credential has none; `problem` names
 * what is wrong with one that is malformed.
 */
export function readStatusReference(status: unknown): { reference: StatusReference } | { problem: string } | undefined {
  if (!isRecord(status) || !('status_list' in status)) return undefined
  const statusList = status.status_list
  if (!isRecord(statusList)) return { problem: '`status.status_list` is not an object' }
  const { uri, idx } = statusList
  if (typeof uri !== 'string' || uri === '') return { problem: '`status.status_list.uri` is not a non-empty string' }
  if (!URL.canParse(uri)) return { problem: `\`status.status_list.uri\` is not a URL: ${uri}` }
  if (typeof idx !== 'number' || !Number.isSafeInteger(idx) || idx < 0) {
    return { problem: '`status.status_list.idx` is not a non-negative integer' }
  }
  return { reference: { uri, idx } }
}

export function statusName(value: number): StatusName {
  if (value === 0) return 'VALID'
  if (value === 1) return 'INVALID'
  if (value === 2) return 'SUSPENDED'
  return 'APPLICATION_SPECIFIC'
}

function fromBase64Url(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('`lst` is not base64url')
  const base64 = text.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4)), (char) => char.charCodeAt(0))
}

/** A decoded Status List: `bits` per entry, packed from the least significant bit of each byte. */
export interface StatusList {
  bits: (typeof STATUS_BITS)[number]
  bytes: Uint8Array
}

/** Decodes the `status_list` claim of a Status List Token: `lst` is base64url of the ZLIB (RFC 1950) compressed list. */
export async function decodeStatusList(claim: unknown): Promise<StatusList> {
  if (!isRecord(claim)) throw new Error('the token has no `status_list` object')
  const { bits, lst } = claim
  if (!STATUS_BITS.includes(bits as StatusList['bits'])) throw new Error(`\`status_list.bits\` is not 1, 2, 4 or 8`)
  if (typeof lst !== 'string') throw new Error('`status_list.lst` is not a string')
  const compressed = fromBase64Url(lst)
  let bytes: Uint8Array
  try {
    // `deflate` is the ZLIB format, header and checksum included.
    const stream = new Blob([compressed as Uint8Array<ArrayBuffer>])
      .stream()
      .pipeThrough(new DecompressionStream('deflate'))
    bytes = new Uint8Array(await new Response(stream).arrayBuffer())
  } catch (cause) {
    throw new Error('`status_list.lst` is not ZLIB compressed', { cause })
  }
  return { bits: bits as StatusList['bits'], bytes }
}

/** The status at `idx`; throws when the list is shorter. */
export function statusAt(list: StatusList, idx: number): number {
  const position = idx * list.bits
  const byte = list.bytes[Math.floor(position / 8)]
  if (byte === undefined) {
    throw new Error(`index ${idx} is beyond the end of the list (${(list.bytes.length * 8) / list.bits} entries)`)
  }
  return (byte >> (position % 8)) & ((1 << list.bits) - 1)
}
