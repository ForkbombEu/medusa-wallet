import type { TestProject } from 'vitest/node'
import { captureWalletUrl } from './capture-wallet.js'
import { discover } from './discovery.js'
import { matrixMode, matrixReport } from './reduced-matrix.js'

// Global setup of the e2e project: runs once, before any of its files. What it throws fails the run.
export default async function setup(project: TestProject): Promise<void> {
  const mode = matrixMode(process.env)
  const discovery = captureWalletUrl ? await discover(mode) : undefined
  // biome-ignore lint/suspicious/noConsole: a run must say what it leaves out.
  if (discovery) console.log(matrixReport(mode, discovery.cases, discovery.omitted))
  project.provide('discovery', discovery)
}
