import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import { defaultClientConditions, defineConfig, type Plugin } from 'vite'

const root = import.meta.dirname
// The canonical mark doubles as the favicon, served from a stable same-origin path (DESIGN.md section 1).
const faviconSource = resolve(root, '../../brand/logos/credimi_logo.svg')

function favicon(): Plugin {
  return {
    name: 'medusa-favicon',
    configureServer(server) {
      server.middlewares.use('/favicon.svg', (_request, response) => {
        response.setHeader('content-type', 'image/svg+xml')
        response.end(readFileSync(faviconSource))
      })
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: 'favicon.svg', source: readFileSync(faviconSource) })
    },
  }
}

// The authorization server sends the browser back to `/callback` (docs/web.md). The dev and preview servers answer it
// with index.html by themselves; a copy of the page at callback/index.html does it on any static host.
function callbackPage(): Plugin {
  return {
    name: 'medusa-callback-page',
    enforce: 'post',
    generateBundle(_options, bundle) {
      const page = bundle['index.html']
      if (page?.type !== 'asset') throw new Error('The build emitted no index.html to copy to callback/index.html')
      this.emitFile({ type: 'asset', fileName: 'callback/index.html', source: page.source })
    },
  }
}

export default defineConfig({
  plugins: [svelte(), favicon(), callbackPage()],
  resolve: {
    // Workspace packages resolve to their TypeScript sources, so the app needs no prior `tsc --build`.
    conditions: [...defaultClientConditions, 'medusa-source'],
    alias: {
      // Credo expects Node's `events` and `buffer`: the npm packages are drop-in browser versions.
      events: resolve(root, 'node_modules/events/events.js'),
      buffer: resolve(root, 'node_modules/buffer/index.js'),
    },
  },
  define: { global: 'globalThis' },
  build: {
    target: 'es2022',
    // Logos and fonts stay files: a data: URI would not be byte-for-byte the canonical asset.
    assetsInlineLimit: 0,
  },
  server: { port: 5173 },
  preview: { port: 4173 },
})
