import { Kms } from '@credo-ts/core'
import type { OpenId4VciDpopRequestOptions, OpenId4VciSendNotificationOptions } from '@credo-ts/openid4vc'
import type { MedusaAgent } from '../agent.js'
import { IssuanceError } from '../errors.js'
import { type ExchangeRecorder, newExchange, settle } from '../exchanges/recorder.js'
import type { ExchangeStore } from '../exchanges/store.js'

/** The events of the notification endpoint (OpenID4VCI 1.0 Section 11.1). */
export type NotificationEvent = OpenId4VciSendNotificationOptions['notificationEvent']

type IssuerMetadata = OpenId4VciSendNotificationOptions['metadata']

/** A notification sent to an issuer after the flow that issued the credential, and the exchange that logged it. */
export interface IssuerNotification {
  credentialId: string
  event: NotificationEvent
  /** The `notification` exchange holding the request and the issuer's answer. */
  exchangeId: string
  /** Why the issuer did not take it; absent when it answered with success. */
  error?: { name: string; message: string }
}

/** The credential record metadata key under which the wallet keeps a `NotificationContext`. */
export const NOTIFICATION_METADATA_KEY = 'medusa:notification'

/**
 * What a later notification about one credential needs, kept with the credential record when it is stored: the
 * exchange log holding the same values is deleted with the credential. Plain JSON. The access token is in clear,
 * like in the log, and expires: a later notification works only while the issuer still accepts it.
 */
export type NotificationContext = {
  credentialIssuer: string
  notificationEndpoint: string
  notificationId: string
  accessToken: string
  /** DPoP (RFC 9449) public key and algorithm the token is bound to; the private key stays in the wallet's KMS. */
  dpop?: { alg: string; jwk: Record<string, unknown> }
}

/** The context to keep, or undefined when the issuer has no notification endpoint or gave no `notification_id`. */
export function toNotificationContext(
  metadata: IssuerMetadata,
  notificationId: string | undefined,
  token: { accessToken: string; dpop?: OpenId4VciDpopRequestOptions | undefined },
): NotificationContext | undefined {
  const notificationEndpoint = metadata.credentialIssuer.notification_endpoint
  if (notificationEndpoint === undefined || notificationId === undefined) return undefined
  return {
    credentialIssuer: metadata.credentialIssuer.credential_issuer,
    notificationEndpoint,
    notificationId,
    accessToken: token.accessToken,
    ...(token.dpop && { dpop: { alg: token.dpop.alg, jwk: { ...token.dpop.jwk.toJson({ includeKid: true }) } } }),
  }
}

const isString = (value: unknown): value is string => typeof value === 'string'

/** The context a stored record keeps, or undefined when it keeps none (imported, or no notification offered). */
export function readNotificationContext(record: {
  metadata: { get(key: string): unknown }
}): NotificationContext | undefined {
  const value = record.metadata.get(NOTIFICATION_METADATA_KEY) as Partial<NotificationContext> | null
  if (
    !value ||
    !isString(value.credentialIssuer) ||
    !isString(value.notificationEndpoint) ||
    !isString(value.notificationId) ||
    !isString(value.accessToken)
  ) {
    return undefined
  }
  return value as NotificationContext
}

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

// Credo's notification error carries the endpoint's HTTP response; its message does not name the status.
function httpStatus(error: unknown): number | undefined {
  const response = (error as { response?: { response?: unknown } } | null)?.response?.response
  return response instanceof Response ? response.status : undefined
}

/** Sends one notification; throws IssuanceError naming the event and the endpoint's HTTP status, when it answered. */
export async function sendNotification(agent: MedusaAgent, options: OpenId4VciSendNotificationOptions): Promise<void> {
  try {
    await agent.openid4vc.holder.sendNotification(options)
  } catch (cause) {
    const status = httpStatus(cause)
    throw new IssuanceError(
      `Notification (${options.notificationEvent}) failed: ${errorMessage(cause)}${status === undefined ? '' : ` (HTTP ${status})`}`,
      undefined,
      { cause },
    )
  }
}

/** Tells the issuer a stored credential was deleted. Never throws: the outcome is in the result and in the log. */
export type NotifyDeleted = (credentialId: string, context: NotificationContext) => Promise<IssuerNotification>

/**
 * Each `credential_deleted` notification is its own `notification` exchange, naming the deleted credential, so its
 * log outlives the issuance log that the deletion takes with the credential.
 */
export function createDeletionNotifier(
  agent: MedusaAgent,
  { recorder, store }: { recorder: ExchangeRecorder; store: ExchangeStore },
): NotifyDeleted {
  return async (credentialId, context) => {
    const event = 'credential_deleted'
    const exchange = newExchange('notification', {
      counterparty: context.credentialIssuer,
      credentialIds: [credentialId],
    })
    try {
      await recorder.record(exchange, () =>
        recorder.step('notification', () =>
          sendNotification(agent, {
            // Credo reads only the issuer identifier and its notification endpoint from the metadata.
            metadata: {
              credentialIssuer: {
                credential_issuer: context.credentialIssuer,
                notification_endpoint: context.notificationEndpoint,
              },
            } as IssuerMetadata,
            notificationId: context.notificationId,
            notificationEvent: event,
            accessToken: context.accessToken,
            ...(context.dpop && {
              dpop: {
                alg: context.dpop.alg as Kms.KnownJwaSignatureAlgorithm,
                jwk: Kms.PublicJwk.fromUnknown(context.dpop.jwk),
              },
            }),
          }),
        ),
      )
      settle(exchange)
    } catch (error) {
      settle(exchange, error)
      exchange.findings.push({
        code: 'issuance.notification_failed',
        severity: 'warning',
        message: `the issuer was not notified (${event}): ${errorMessage(error)}`,
        spec: 'OpenID4VCI 1.0 §11',
        step: 'notification',
        area: 'issuance',
      })
    }
    try {
      await store.save(exchange)
    } catch {
      // The credential is deleted whatever happens to the log of telling its issuer.
    }
    return {
      credentialId,
      event,
      exchangeId: exchange.id,
      ...(exchange.error && { error: { name: exchange.error.name, message: exchange.error.message } }),
    }
  }
}
