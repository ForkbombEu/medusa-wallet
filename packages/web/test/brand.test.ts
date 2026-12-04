import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const repo = resolve(import.meta.dirname, '../../..')
const read = (path: string) => readFileSync(resolve(repo, path))
const sha256 = (path: string) => createHash('sha256').update(read(path)).digest('hex')

// DESIGN.md section 1: the web app serves the canonical logos, so each must match its pin.
const pins = {
  'brand/logos/credimi_logo.svg': '031885760a9165e9d8d49eab45baca30ba5ed8dd1fbf0b4699fba2de5dc4feac',
  'brand/logos/credimi_logo_negative.svg': '32df33f9f5ffa696d452e1f65f5d6738b920415c5114db4b010af1f997a8cb3a',
  'brand/logos/credimi_logo-transp.svg': '8407a3ed0beddc137599f71498f1ca8e68766a2684dba80093ea25e17173eef7',
  'brand/logos/credimi_logo-transp_white.svg': '196017744fca7d3836720995aca8c55c8531908e8dcdafc5ca5e7b48ef8f7e10',
}

describe('brand assets', () => {
  it.each(Object.entries(pins))('%s matches its SHA-256 pin', (path, hash) => {
    expect(sha256(path)).toBe(hash)
  })

  it('serves the mark as the favicon from the canonical file', () => {
    const config = read('packages/web/vite.config.ts').toString()
    expect(config).toContain("'../../brand/logos/credimi_logo.svg'")
    expect(read('packages/web/index.html').toString()).toContain(
      '<link rel="icon" type="image/svg+xml" href="/favicon.svg" />',
    )
  })

  it('loads brand/style.css before the application stylesheet', () => {
    const main = read('packages/web/src/main.ts').toString()
    expect(main.indexOf("'../../../brand/style.css'")).toBeGreaterThan(-1)
    expect(main.indexOf("'../../../brand/style.css'")).toBeLessThan(main.indexOf("'./app.css'"))
    expect(main.indexOf("import 'reflect-metadata'")).toBe(0)
  })

  it('keeps line breaks in alert bodies, so multi-line error messages stay readable', () => {
    const css = read('brand/style.css').toString()
    expect(css).toMatch(/\.alert-body \{[^}]*white-space: pre-wrap/)
  })

  it('caps the code block height so raw JSON scrolls instead of stretching the page', () => {
    const css = read('brand/style.css').toString()
    expect(css).toMatch(
      /pre\.shiki\.catppuccin-frappe\.code-display-scroller \{[^}]*max-height: 350px;[^}]*overflow: auto/,
    )
  })

  it('prints the console signature at startup', () => {
    expect(read('packages/web/src/main.ts').toString()).toContain('printSignature(console.log)')
  })

  it('declares the language and a title', () => {
    const html = read('packages/web/index.html').toString()
    expect(html).toContain('<html lang="en">')
    expect(html).toContain('<title>Medusa wallet</title>')
  })
})
