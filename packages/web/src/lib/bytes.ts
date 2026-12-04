export function base64UrlDecode(text: string): Uint8Array {
  const base64 = text.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4))
  return Uint8Array.from(binary, (char) => char.charCodeAt(0))
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

const ALGORITHMS: Record<string, string> = { 'sha-256': 'SHA-256', 'sha-384': 'SHA-384', 'sha-512': 'SHA-512' }

/** Digest with a name such as `sha-256` or `SHA-256`; undefined when the algorithm is not supported. */
export async function digest(algorithm: string, data: Uint8Array): Promise<Uint8Array | undefined> {
  const name = ALGORITHMS[algorithm.toLowerCase()]
  if (!name) return undefined
  return new Uint8Array(await crypto.subtle.digest(name, data as BufferSource))
}
