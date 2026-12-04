import { describe, expect, it } from 'vitest'
import { outlinePath } from '../src/lib/outline.js'

const line = (left: number, top: number, right: number, bottom: number) => ({ left, top, right, bottom })

describe('outlinePath', () => {
  it('has no outline without line boxes', () => {
    expect(outlinePath([])).toBeUndefined()
  })

  it('draws a rectangle around a run on one line', () => {
    expect(outlinePath([line(10, 0, 50, 20)])).toBe('M10,0H50V20H10Z')
  })

  it('draws one shape around a run that wraps over several lines', () => {
    const lines = [line(30, 0, 100, 20), line(0, 25, 100, 45), line(0, 50, 40, 70)]
    expect(outlinePath(lines)).toBe('M30,0H100V50H40V70H0V20H30Z')
  })

  it('merges the boxes of one line and grows the shape by the padding', () => {
    const lines = [line(10, 0, 30, 20), line(30, 0, 50, 20)]
    expect(outlinePath(lines, 2)).toBe('M8,-2H52V22H8Z')
  })

  it('ignores empty boxes', () => {
    expect(outlinePath([line(10, 0, 10, 20), line(10, 0, 50, 20)])).toBe('M10,0H50V20H10Z')
  })
})
