import type { TestProject } from 'vitest/node'
import { captureWalletUrl } from './capture-wallet.js'
import { discover } from './discovery.js'

// Global setup of the e2e project: runs once, before any of its files. What it throws fails the run.
export default async function setup(project: TestProject): Promise<void> {
  project.provide('discovery', captureWalletUrl ? await discover() : undefined)
}
