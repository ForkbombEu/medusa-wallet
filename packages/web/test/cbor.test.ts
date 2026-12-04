import { describe, expect, it } from 'vitest'
import { cborToJs, decodeCbor, mapGet } from '../src/lib/cbor.js'

const hex = (text: string) =>
  Uint8Array.from(text.replace(/\s/g, '').match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))

describe('decodeCbor', () => {
  it.each([
    ['00', 0],
    ['17', 23],
    ['1818', 24],
    ['1903e8', 1000],
    ['1a000f4240', 1_000_000],
    ['20', -1],
    ['3903e7', -1000],
    ['f4', false],
    ['f5', true],
    ['f6', null],
    ['f7', undefined],
    ['f93c00', 1],
    ['f9c400', -4],
    ['f97c00', Number.POSITIVE_INFINITY],
    ['fa47c35000', 100000],
    ['fb3ff199999999999a', 1.1],
    ['6449455446', 'IETF'],
    ['62c3bc', 'ü'],
  ])('decodes the scalar %s', (encoded, expected) => {
    expect(decodeCbor(hex(encoded)).value).toEqual(expected)
  })

  it('reads 64-bit integers as bigint only beyond 2^53', () => {
    expect(decodeCbor(hex('1b0000000000000100')).value).toBe(256)
    expect(decodeCbor(hex('1bffffffffffffffff')).value).toBe(18446744073709551615n)
    expect(decodeCbor(hex('3bffffffffffffffff')).value).toBe(-18446744073709551616n)
  })

  it('keeps byte offsets of every item', () => {
    // {"a": [1, h'0102'], "b": "x"}
    const node = decodeCbor(hex('a2 6161 82 01 420102 6162 6178'))
    expect([node.start, node.end]).toEqual([0, 12])
    const array = mapGet(node, 'a')
    expect([array?.start, array?.end, array?.contentStart]).toEqual([3, 8, 4])
    const bytes = array?.items?.[1]
    expect([bytes?.start, bytes?.end, bytes?.contentStart]).toEqual([5, 8, 6])
    expect(bytes?.value).toEqual(Uint8Array.from([1, 2]))
    expect(cborToJs(node)).toEqual({ a: [1, Uint8Array.from([1, 2])], b: 'x' })
  })

  it('decodes indefinite arrays, maps and strings', () => {
    expect(cborToJs(decodeCbor(hex('9f 01 82 02 03 ff')))).toEqual([1, [2, 3]])
    expect(cborToJs(decodeCbor(hex('bf 6161 01 6162 02 ff')))).toEqual({ a: 1, b: 2 })
    expect(decodeCbor(hex('7f 6265 78 6161 ff')).value).toBe('ex' + 'a')
    const chunks = decodeCbor(hex('5f 4201 02 4103 ff'))
    expect(chunks.value).toEqual(Uint8Array.from([1, 2, 3]))
    expect(chunks.end).toBe(7)
  })

  it('opens tag 24 and leaves other tags transparent', () => {
    // 24(h'6161') wraps the text "a"; offsets are absolute
    const wrapped = decodeCbor(hex('d818 42 6161'))
    expect(wrapped.tag).toBe(24)
    expect(wrapped.embedded?.value).toBe('a')
    expect([wrapped.embedded?.start, wrapped.embedded?.end]).toEqual([3, 5])
    expect(cborToJs(wrapped)).toBe('a')
    const date = decodeCbor(hex('c0 74 323032302d30312d30325430303a30303a30305a'))
    expect(date.tag).toBe(0)
    expect(cborToJs(date)).toBe('2020-01-02T00:00:00Z')
  })

  it('names integer keys as strings and finds them by number or text', () => {
    const map = decodeCbor(hex('a2 01 26 20 6161'))
    expect(cborToJs(map)).toEqual({ '1': -7, '-1': 'a' })
    expect(mapGet(map, 1)?.value).toBe(-7)
    expect(mapGet(map, 'missing')).toBeUndefined()
    expect(mapGet(undefined, 1)).toBeUndefined()
  })

  it.each([
    ['truncated string', '65 6162'],
    ['truncated array', '82 01'],
    ['empty input', ''],
    ['stray break', 'ff'],
    ['reserved head', '1c'],
    ['truncated head', '19 01'],
    ['indefinite array without break', '9f 01'],
  ])('rejects %s', (_name, encoded) => {
    expect(() => decodeCbor(hex(encoded))).toThrow(/CBOR/)
  })

  it('refuses absurd nesting', () => {
    expect(() => decodeCbor(new Uint8Array(100).fill(0x81))).toThrow(/too deep/)
  })
})
