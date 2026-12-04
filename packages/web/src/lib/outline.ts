export interface LineBox {
  left: number
  top: number
  right: number
  bottom: number
}

const round = (value: number) => Math.round(value * 10) / 10

/**
 * One closed SVG path around an inline run that wraps over lines, given its line boxes
 * (`getClientRects()`, top to bottom): the first line from where the run starts, the last line up to
 * where it ends, and everything between. Boxes on the same line merge; `pad` grows the shape outwards.
 */
export function outlinePath(boxes: LineBox[], pad = 0): string | undefined {
  const lines: LineBox[] = []
  for (const box of boxes) {
    if (box.right - box.left <= 0) continue
    const last = lines.at(-1)
    if (last && Math.abs(last.top - box.top) < 1) {
      last.left = Math.min(last.left, box.left)
      last.right = Math.max(last.right, box.right)
      last.bottom = Math.max(last.bottom, box.bottom)
    } else {
      lines.push({ ...box })
    }
  }
  const first = lines[0]
  const last = lines.at(-1)
  if (!first || !last) return undefined

  const top = round(first.top - pad)
  const bottom = round(last.bottom + pad)
  if (first === last) {
    const left = round(first.left - pad)
    const right = round(first.right + pad)
    return `M${left},${top}H${right}V${bottom}H${left}Z`
  }
  const left = round(Math.min(...lines.slice(1).map((box) => box.left)) - pad)
  const right = round(Math.max(...lines.slice(0, -1).map((box) => box.right)) + pad)
  const start = round(first.left - pad)
  const end = round(last.right + pad)
  const firstBottom = round(first.bottom + pad)
  const lastTop = round(last.top - pad)
  return `M${start},${top}H${right}V${lastTop}H${end}V${bottom}H${left}V${firstBottom}H${start}Z`
}
