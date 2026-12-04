import { resolve } from 'node:path'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import { svelteTesting } from '@testing-library/svelte/vite'
import { defaultClientConditions } from 'vite'
import { defineConfig } from 'vitest/config'

const root = import.meta.dirname

export default defineConfig({
  plugins: [svelte(), svelteTesting()],
  resolve: {
    conditions: [...defaultClientConditions, 'medusa-source'],
    alias: {
      events: resolve(root, 'node_modules/events/events.js'),
      buffer: resolve(root, 'node_modules/buffer/index.js'),
    },
  },
  test: {
    name: 'web',
    environment: 'jsdom',
    include: ['test/**/*.test.ts'],
    exclude: ['**/*.e2e.test.ts'],
    setupFiles: ['./test/setup.ts'],
  },
})
