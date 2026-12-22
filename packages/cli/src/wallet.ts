import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import {
  type FederationTrustAnchor,
  type FindingSeverity,
  openWallet,
  type RequestUriPostOptions,
  type StrictMode,
  trustAnchorProblem,
  type Wallet,
  walletProviderUrlProblem,
} from '@medusa-wallet/core'
import { nodePlatform } from '@medusa-wallet/node'
import { type Config, ConfigError, DEFAULT_CONFIG, parseConfig } from './config.js'
import { defaultWalletDir, type Io } from './io.js'

export interface WalletFlags {
  walletDir?: string
  insecureHttp?: boolean
  /** `--trust-anchor <entity-id>=<jwks-file>`, repeatable: the anchors, replacing the default ones. */
  trustAnchor?: string[]
  /** False with `--no-federation`: no issuer federation trust check. */
  federation?: boolean
  /** `--config-file <file>`: the user config, over the defaults. */
  configFile?: string
  /** True with `--strict`, false with `--no-strict`; the config's `strict.enabled` otherwise. */
  strict?: boolean
  /** `--wallet-provider <url>`, or false with `--no-wallet-provider`; the config's `keyAttestation` otherwise. */
  walletProvider?: string | false
}

/** What a command needs of the config besides the wallet: which findings to show the user. */
export interface WalletRun {
  /** The config's `findings.level`: the least severe finding shown on stderr. */
  level: FindingSeverity
  /** The config's `presentation.requestUriPost`: what `request_uri_method=post` sends. */
  requestUriPost: RequestUriPostOptions
  /** The config's `presentation.scopes`: the DCQL query each OpenID4VP `scope` value maps to. */
  scopes: Record<string, Record<string, unknown>>
}

/**
 * Strict mode: `--strict` or `--no-strict` turn it on or off over the config's `strict.enabled`; the areas it applies
 * to are always the config's `strict.areas`.
 */
export const strictModeFrom = (flags: WalletFlags, config: Config): StrictMode => ({
  enabled: flags.strict ?? config.strict.enabled,
  areas: config.strict.areas,
})

/**
 * The wallet provider that attests the holder keys, by URL, or undefined for medusa's own attester. Flags come first:
 * `--wallet-provider` names it, in the config or not, and `--no-wallet-provider` chooses medusa's own.
 */
export function walletProviderFrom(
  flags: WalletFlags,
  { allowInsecureHttp = false, config = DEFAULT_CONFIG }: { allowInsecureHttp?: boolean; config?: Config } = {},
): string | undefined {
  if (flags.walletProvider === undefined) return config.keyAttestation.walletProvider ?? undefined
  if (flags.walletProvider === false) return undefined
  const problem = walletProviderUrlProblem(flags.walletProvider, { allowInsecureHttp })
  if (problem) throw new UsageError(`--wallet-provider: ${problem}`)
  return flags.walletProvider
}

export class UsageError extends Error {
  override name = 'UsageError'
}

/** The wallet directory selected by flags and environment. */
export const walletDir = (io: Io, flags: WalletFlags): string => flags.walletDir ?? defaultWalletDir(io.env)

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

/**
 * The federation trust anchors given with `--trust-anchor <entity-id>=<jwks-file>`. The anchor's public JWKS is read
 * from the file, never fetched: a fetched key would trust whoever answers. Throws UsageError on a bad value or file.
 */
export async function trustAnchorsFrom(
  values: readonly string[],
  { allowInsecureHttp = false } = {},
): Promise<FederationTrustAnchor[]> {
  return Promise.all(
    values.map(async (value) => {
      const separator = value.indexOf('=')
      if (separator <= 0 || separator === value.length - 1) {
        throw new UsageError(`--trust-anchor ${value}: give <entity-id>=<jwks-file>`)
      }
      const entityId = value.slice(0, separator)
      const file = value.slice(separator + 1)
      let jwks: unknown
      try {
        jwks = JSON.parse(await readFile(file, 'utf8'))
      } catch (cause) {
        throw new UsageError(`--trust-anchor ${entityId}: cannot read a JWKS from ${file}: ${errorMessage(cause)}`)
      }
      const anchor = { entityId, jwks }
      const problem = trustAnchorProblem(anchor, { allowInsecureHttp })
      if (problem) throw new UsageError(`--trust-anchor: ${problem}`)
      return anchor as FederationTrustAnchor
    }),
  )
}

/**
 * The anchors the wallet resolves issuer trust chains to. Flags come first: `--no-federation` skips the check (no
 * anchors), and `--trust-anchor` gives the anchors, replacing the configured ones as a whole. Without them, the
 * config's federation section decides: its anchors when enabled, none otherwise.
 */
export async function federationAnchorsFrom(
  flags: WalletFlags,
  { allowInsecureHttp = false, config = DEFAULT_CONFIG }: { allowInsecureHttp?: boolean; config?: Config } = {},
): Promise<readonly FederationTrustAnchor[]> {
  const given = flags.trustAnchor ?? []
  if (flags.federation === false) {
    if (given.length > 0) throw new UsageError('--no-federation skips the trust check; drop --trust-anchor')
    return []
  }
  if (given.length > 0) return trustAnchorsFrom(given, { allowInsecureHttp })
  return config.federation.enabled ? config.federation.trustAnchors : []
}

/** Where a user config file may be, the first set winning. Only one file is ever read. */
export type ConfigSource =
  | { file: string; optional: false }
  /** `<wallet-dir>/config.json`, read only when it exists. */
  | { file: string; optional: true }

/**
 * The one user config file to read: `--config-file`, else `MEDUSA_WALLET_CONFIG`, else `<wallet-dir>/config.json` when
 * it exists. Files are never merged with each other, only with the defaults.
 */
export const configSource = (io: Io, flags: WalletFlags): ConfigSource => {
  const named = flags.configFile ?? (io.env.MEDUSA_WALLET_CONFIG || undefined)
  return named !== undefined
    ? { file: named, optional: false }
    : { file: join(walletDir(io, flags), 'config.json'), optional: true }
}

/** The config the CLI runs with, and the user config file it came from, if any. */
export interface LoadedConfig {
  config: Config
  file?: string
}

const isMissing = (error: unknown) => (error as NodeJS.ErrnoException | undefined)?.code === 'ENOENT'

/**
 * The config the CLI runs with: the user config file (`configSource`), each section it gives replacing the default's
 * as a whole, or the defaults (`@medusa-wallet/config`) without one. A file that cannot be read or is not a config is
 * a UsageError, `<wallet-dir>/config.json` included once it exists.
 */
export async function loadConfig(
  io: Io,
  flags: WalletFlags,
  { allowInsecureHttp = false } = {},
): Promise<LoadedConfig> {
  const { file, optional } = configSource(io, flags)
  let text: string
  try {
    text = await readFile(file, 'utf8')
  } catch (cause) {
    if (optional && isMissing(cause)) return { config: DEFAULT_CONFIG }
    throw new UsageError(`config ${file}: cannot read a JSON config: ${errorMessage(cause)}`)
  }
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (cause) {
    throw new UsageError(`config ${file}: cannot read a JSON config: ${errorMessage(cause)}`)
  }
  try {
    return { config: parseConfig(value, DEFAULT_CONFIG, { allowInsecureHttp }), file }
  } catch (error) {
    if (error instanceof ConfigError) throw new UsageError(`config ${file}: ${error.message}`)
    throw error
  }
}

/** The stderr line naming the user config file the CLI read; none when only the defaults apply. */
export const configNote = (file: string): string => `config: ${file}\n`

/** Opens the wallet selected by flags and environment, runs `use`, and always closes it. */
export async function withWallet<T>(
  io: Io,
  flags: WalletFlags,
  use: (wallet: Wallet, run: WalletRun) => Promise<T>,
): Promise<T> {
  const allowInsecureHttp = flags.insecureHttp ?? false
  const { config, file } = await loadConfig(io, flags, { allowInsecureHttp })
  if (file !== undefined) io.stderr(configNote(file))
  const federationTrustAnchors = await federationAnchorsFrom(flags, { allowInsecureHttp, config })
  const walletProviderUrl = walletProviderFrom(flags, { allowInsecureHttp, config })
  const wallet = await openWallet({
    platform: nodePlatform({ path: join(walletDir(io, flags), 'wallet.db') }),
    allowInsecureHttp,
    federationTrustAnchors,
    ...(config.issuer.trustAnchors.length > 0 && { trust: { certificates: config.issuer.trustAnchors } }),
    verifierTrustAnchors: config.verifier.trustAnchors,
    verifierTrustedClientIds: config.verifier.trustedClientIds,
    verifierAttesters: config.verifier.attesters,
    ...(walletProviderUrl !== undefined && { walletProviderUrl }),
    strict: strictModeFrom(flags, config),
  })
  try {
    const { requestUriPost, scopes } = config.presentation
    return await use(wallet, { level: config.findings.level, requestUriPost, scopes })
  } finally {
    await wallet.close()
  }
}
