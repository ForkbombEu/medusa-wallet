import { chmod, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { AuthorizationSession } from '@medusa-wallet/core'
import { UsageError } from './wallet.js'

/**
 * The one authorization `receive --start` began and `receive --complete` finishes, kept next to the wallet
 * store. It holds what an AuthorizationSession holds: the short-lived PKCE verifier and public data; the
 * DPoP private key stays in the wallet's KMS.
 */
export const pendingAuthorizationPath = (walletDir: string) => join(walletDir, 'pending-authorization.json')

/** Saves `session` (mode 0600), replacing any pending one; returns the issuer of the replaced one. */
export async function savePendingAuthorization(
  walletDir: string,
  session: AuthorizationSession,
): Promise<string | undefined> {
  const replaced = await loadPendingAuthorization(walletDir).then(
    (pending) => pending.credentialIssuer,
    () => undefined,
  )
  const path = pendingAuthorizationPath(walletDir)
  await writeFile(path, `${JSON.stringify(session, null, 2)}\n`, { mode: 0o600 })
  // `mode` applies only when the file is created.
  await chmod(path, 0o600)
  return replaced
}

export async function loadPendingAuthorization(walletDir: string): Promise<AuthorizationSession> {
  let text: string
  try {
    text = await readFile(pendingAuthorizationPath(walletDir), 'utf8')
  } catch {
    throw new UsageError('No pending authorization: start one with `receive --start <offer>`')
  }
  let session: unknown
  try {
    session = JSON.parse(text)
  } catch {
    session = undefined
  }
  if (!isAuthorizationSession(session)) {
    throw new UsageError(
      `${pendingAuthorizationPath(walletDir)} is not a pending authorization: start again with --start`,
    )
  }
  return session
}

// Enough of the shape for core to work with; a hand-edited file fails here instead of deep in the flow.
function isAuthorizationSession(value: unknown): value is AuthorizationSession {
  if (typeof value !== 'object' || value === null) return false
  const session = value as Record<string, unknown>
  const resolvedOffer = session.resolvedOffer as Record<string, unknown> | null | undefined
  return (
    ['credentialIssuer', 'clientId', 'redirectUri'].every((key) => typeof session[key] === 'string') &&
    ['credentialOfferPayload', 'metadata', 'offeredCredentialConfigurations'].every(
      (key) => typeof resolvedOffer?.[key] === 'object' && resolvedOffer[key] !== null,
    )
  )
}

export async function deletePendingAuthorization(walletDir: string): Promise<void> {
  await rm(pendingAuthorizationPath(walletDir), { force: true })
}
