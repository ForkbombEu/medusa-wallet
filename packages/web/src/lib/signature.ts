// Styled console signature required by directives/BARIO.md ("Web Identity / Console Signature").
// Console styles cannot use var(), so the brand tokens are read from the loaded stylesheet.
export function printSignature(log: (...args: unknown[]) => void, root: Element = document.documentElement): void {
  const style = getComputedStyle(root)
  const token = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback
  const title = `font: 700 20px Inter, sans-serif; color: ${token('--brand-primary', 'inherit')};`
  const text = `font: 400 12px Inter, sans-serif; color: ${token('--fg-subtle', 'inherit')};`
  log(
    '%cmedusa wallet%c\nA headless EUDI wallet in your browser, a Credimi Extra.\nTest data only: do not use real credentials.',
    title,
    text,
  )
}
