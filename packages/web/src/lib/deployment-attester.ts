import { keyAttesterProblem, type SuppliedKeyAttester } from '@medusa-wallet/core'
import { type CertificateAnchorView, certificateAnchorView, certificateDer } from './settings.js'

/**
 * The key attester this deployment shares with every browser: a private JWK and its certificate, in a file the Docker
 * image makes at its first start and serves beside the app, private key included (docs/deploy-coolify.md).
 */
export const KEY_ATTESTER_URL = `${import.meta.env.BASE_URL}key-attester.json`

const TIMEOUT_MS = 10_000

/** What the deployment serves: an attester to sign with, none, or one that cannot sign, and why. */
export type DeploymentAttester =
  | { state: 'available'; certificate: CertificateAnchorView; pem: string; fingerprint: string }
  | { state: 'absent' }
  | { state: 'unusable'; problem: string }

/** Reads what this deployment serves, for Settings. Never throws. */
export type ReadDeploymentAttester = () => Promise<DeploymentAttester>

/** The file as served, unchecked; undefined when the deployment serves none. */
async function fetchFile(): Promise<unknown> {
  // Same origin, so neither the CORS proxy nor the exchange log sees it.
  const response = await fetch(KEY_ATTESTER_URL, { cache: 'no-cache', signal: AbortSignal.timeout(TIMEOUT_MS) })
  // A static host that answers unknown paths with the app's page (Vite's servers do) serves no attester either.
  if (response.status === 404 || response.headers.get('content-type')?.includes('text/html')) return undefined
  if (!response.ok) throw new Error(`${KEY_ATTESTER_URL} answered HTTP ${response.status}`)
  try {
    return await response.json()
  } catch {
    throw new Error(`${KEY_ATTESTER_URL} is not JSON`)
  }
}

/** The attester the wallet signs with (core `keyAttester`, which checks it); throws when the deployment serves none. */
export async function fetchDeploymentAttester(): Promise<SuppliedKeyAttester> {
  const file = await fetchFile()
  if (file === undefined) throw new Error(`this deployment serves none (${KEY_ATTESTER_URL})`)
  return file as SuppliedKeyAttester
}

/** `der` as PEM, to register with an issuer. */
function toPem(der: Uint8Array): string {
  const lines = btoa(String.fromCharCode(...der)).match(/.{1,64}/g) ?? []
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`
}

async function sha256(der: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', der))
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0').toUpperCase()).join(':')
}

export const readDeploymentAttester: ReadDeploymentAttester = async () => {
  try {
    const file = await fetchFile()
    if (file === undefined) return { state: 'absent' }
    const problem = await keyAttesterProblem(file)
    if (problem) return { state: 'unusable', problem }
    const { certificate } = file as SuppliedKeyAttester
    const der = Uint8Array.from(certificateDer(certificate))
    return {
      state: 'available',
      certificate: certificateAnchorView(certificate),
      pem: toPem(der),
      fingerprint: await sha256(der),
    }
  } catch (error) {
    return { state: 'unusable', problem: error instanceof Error ? error.message : String(error) }
  }
}
