import { describe, expect, it } from 'vitest'
import { highlightJson } from '../src/lib/highlight.js'

describe('highlightJson', () => {
  it('returns a focusable Catppuccin Frappe block with every character of the JSON', async () => {
    const json = JSON.stringify({ a: '<b>&"x"', n: [1, 2, null, true] }, null, 2)
    const html = await highlightJson(json)
    expect(html).toMatch(/^<pre class="shiki catppuccin-frappe[^"]*code-display-scroller/)
    expect(html).toContain('tabindex="0"')
    expect(html).toContain('<span style=')
    const host = document.createElement('div')
    host.innerHTML = html
    expect(host.textContent).toBe(json)
    // The text is escaped: no element came from the data.
    expect(host.querySelector('b')).toBeNull()
  }, 20_000)
})
