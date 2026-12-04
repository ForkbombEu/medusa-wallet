import type { HighlighterCore } from 'shiki/core'

let highlighter: Promise<HighlighterCore> | undefined

// Fine-grained Shiki: only the JSON grammar, the Catppuccin Frappe theme and the JavaScript regex engine (no WASM),
// all fetched on first use so the main bundle does not carry them.
function load(): Promise<HighlighterCore> {
  highlighter ??= (async () => {
    const [{ createHighlighterCore }, { createJavaScriptRegexEngine }, json, theme] = await Promise.all([
      import('shiki/core'),
      import('shiki/engine/javascript'),
      import('shiki/langs/json.mjs'),
      import('shiki/themes/catppuccin-frappe.mjs'),
    ])
    return createHighlighterCore({
      themes: [theme.default],
      langs: [json.default],
      engine: createJavaScriptRegexEngine(),
    })
  })().catch((error: unknown) => {
    highlighter = undefined
    throw error
  })
  return highlighter
}

/**
 * Shiki's HTML for a JSON text: a focusable `<pre class="shiki catppuccin-frappe code-display-scroller">`
 * (DESIGN.md section 6). The markup is Shiki's own output, with the text escaped.
 */
export async function highlightJson(text: string): Promise<string> {
  const shiki = await load()
  return shiki.codeToHtml(text, {
    lang: 'json',
    theme: 'catppuccin-frappe',
    transformers: [
      {
        pre(node) {
          this.addClassToHast(node, 'code-display-scroller')
          node.properties.tabindex = 0
        },
      },
    ],
  })
}
