import type { IssuerCase } from './capture-wallet.js'
import { allowsEs256 } from './issuer-matrix.js'

/**
 * Which combinations the per-issuer passes run: all of them, or, on a pull request, one for each distinct behaviour.
 * See Reduced matrix in docs/testing-against-capture-wallet.md.
 */
export type MatrixMode = 'full' | 'reduced'

/** `E2E_MATRIX` decides; unset, a pull request's CI run is reduced and every other run is full. */
export function matrixMode(env: Record<string, string | undefined>): MatrixMode {
  const { E2E_MATRIX: asked, GITHUB_EVENT_NAME: event } = env
  if (asked === undefined) return event === 'pull_request' ? 'reduced' : 'full'
  if (asked === 'full' || asked === 'reduced') return asked
  throw new Error(`E2E_MATRIX must be full or reduced, not "${asked}"`)
}

/** The passes that run every combination: with the proof type medusa sends by default, and with `attestation`. */
export const PASSES = ['default proof', 'attestation proof'] as const
export type Pass = (typeof PASSES)[number]

/** The combinations `pass` can run. */
export function casesOfPass(pass: Pass, cases: IssuerCase[]): IssuerCase[] {
  const runnable = cases.filter(({ skipReason }) => !skipReason)
  return pass === 'default proof'
    ? runnable
    : runnable.filter(({ configuration }) => allowsEs256(configuration, 'attestation'))
}

/** A combination as the tests name it. */
export const caseName = ({ issuerId, configurationId, flow }: IssuerCase) =>
  `${issuerId} ${configurationId} via ${flow}`

// Values that differ between two issuers or configurations without medusa doing anything different: texts to show,
// claims to describe, a signature, key material.
const OPAQUE = new Set(['display', 'credential_metadata', 'claims', 'scope', 'signed_metadata'])
const KEY_MATERIAL = new Set(['x', 'y', 'n', 'e', 'kid', 'x5c', 'x5t#S256'])

/**
 * What `metadata` says of the behaviour it asks for, as a string to compare: every parameter, a new one included, with
 * URLs, texts and key material reduced to their presence.
 */
export function behaviourOf(metadata: object): string {
  return JSON.stringify(shape(metadata))
}

function shape(value: unknown): unknown {
  if (typeof value === 'string') return URL.canParse(value) && /^https?:/.test(value) ? 'url' : value
  if (Array.isArray(value)) return value.map(shape)
  if (typeof value !== 'object' || value === null) return value
  return Object.fromEntries(
    Object.entries(value)
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([key, inner]) => [key, OPAQUE.has(key) || KEY_MATERIAL.has(key) ? 'present' : shape(inner)]),
  )
}

/**
 * The behaviours a combination exercises. medusa builds the credential request from the flow and the configuration, and
 * everything around it from the flow and the issuer: each pair is a behaviour, their product is not. The type only
 * names what was asked for, so once per format is enough.
 */
export function behavioursOf(issuerCase: IssuerCase, federationMembers: readonly string[]): string[] {
  const { issuerId, credentialIssuer, configuration, flow, issuerBehaviour } = issuerCase
  const { vct, doctype, ...rest } = configuration
  return [
    `issuer ${issuerId}`,
    `type ${configuration.format} ${vct ?? doctype}`,
    `configuration via ${flow}: ${behaviourOf(rest)}`,
    `issuer via ${flow}: ${issuerBehaviour}, federation member: ${federationMembers.includes(credentialIssuer)}`,
  ]
}

/**
 * The combinations `reduced` keeps, in their order: taken one by one, each time the first that adds the most behaviours
 * not covered yet, until every behaviour of `cases` is. Computed from the metadata alone, so the same metadata always
 * gives the same combinations.
 */
export function reducedCases(cases: IssuerCase[], federationMembers: readonly string[]): IssuerCase[] {
  const behaviours = new Map(cases.map((issuerCase) => [issuerCase, behavioursOf(issuerCase, federationMembers)]))
  const missing = new Set([...behaviours.values()].flat())
  const kept = new Set<IssuerCase>()
  while (missing.size > 0) {
    let best: IssuerCase | undefined
    let most = 0
    for (const [issuerCase, own] of behaviours) {
      const added = own.filter((behaviour) => missing.has(behaviour)).length
      if (added > most) {
        best = issuerCase
        most = added
      }
    }
    if (!best) break
    kept.add(best)
    for (const behaviour of behaviours.get(best) ?? []) missing.delete(behaviour)
  }
  return cases.filter((issuerCase) => kept.has(issuerCase))
}

/** The names of the combinations each pass leaves out under `mode`: none under `full`. */
export function omittedCases(
  mode: MatrixMode,
  cases: IssuerCase[],
  federationMembers: readonly string[],
): Record<Pass, string[]> {
  const omitted = (pass: Pass) => {
    if (mode === 'full') return []
    const all = casesOfPass(pass, cases)
    const kept = new Set(reducedCases(all, federationMembers))
    return all.filter((issuerCase) => !kept.has(issuerCase)).map(caseName)
  }
  return { 'default proof': omitted('default proof'), 'attestation proof': omitted('attestation proof') }
}

/** What the run prints of the matrix: how many combinations each pass keeps, and the ones it omits. */
export function matrixReport(mode: MatrixMode, cases: IssuerCase[], omitted: Record<Pass, string[]>): string {
  return PASSES.flatMap((pass) => {
    const total = casesOfPass(pass, cases).length
    const left = omitted[pass]
    return [
      `e2e matrix (${mode}), ${pass}: ${total - left.length} of ${total} combinations kept, ${left.length} omitted`,
      ...left.map((name) => `  omitted: ${name}`),
    ]
  }).join('\n')
}
