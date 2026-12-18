import type { Credential, DeleteOptions, Exchange, ExchangeStatus, IssuerNotification } from '@medusa-wallet/core'
import { links } from './route.js'
import type { WalletLike } from './wallet.js'

/** `received`: a credential stored before the wallet kept exchange logs, so no exchange references it. */
export type RowStatus = ExchangeStatus | 'received'

export const STATUS_LABELS: Record<RowStatus, string> = {
  succeeded: 'Succeeded',
  failed: 'Failed',
  pending: 'Pending',
  received: 'Received',
}

/** What a row of the issuances table names: a stored credential, or what the offer promised. */
export interface RowItem {
  label: string
  format: string | undefined
  href: string
  /**
   * A held credential that did not verify (`failed`: on receipt or import, or bound to a key the wallet does not hold),
   * or that was stored before medusa recorded verification (`unchecked`). Absent when it verified.
   */
  verification?: 'failed' | 'unchecked'
}

/** The verification state a row shows for `credential`: nothing when it verified. */
const notVerified = ({ verification }: Credential): Pick<RowItem, 'verification'> =>
  verification === 'verified' ? {} : { verification }

export interface IssuanceRow {
  key: string
  /** Absent for a credential stored before the wallet kept exchange logs. */
  exchange: Exchange | undefined
  status: RowStatus
  items: RowItem[]
  issuer: string | undefined
  date: Date
  /** The held credentials the row deletes with it. */
  credentialIds: string[]
}

export interface OfferedConfiguration {
  id: string
  format: string | undefined
  /** `vct` or `doctype` from the issuer metadata, when the log holds it. */
  type: string | undefined
}

export function parseJson(text: string | undefined): unknown {
  if (text === undefined) return undefined
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function offerObject(exchange: Exchange): Record<string, unknown> | undefined {
  if (!exchange.offer) return undefined
  let params: URLSearchParams
  try {
    params = new URL(exchange.offer.trim()).searchParams
  } catch {
    return undefined
  }
  const byValue = params.get('credential_offer')
  if (byValue !== null) {
    const parsed = parseJson(byValue)
    return isRecord(parsed) ? parsed : undefined
  }
  const uri = params.get('credential_offer_uri')
  if (uri === null) return undefined
  const fetched = exchange.steps
    .flatMap((step) => step.messages)
    .find((message) => message.request.url === uri && message.response && message.response.status < 300)
  const parsed = fetched?.response?.encoding ? undefined : parseJson(fetched?.response?.body)
  return isRecord(parsed) ? parsed : undefined
}

function issuerMetadata(exchange: Exchange): Record<string, unknown> | undefined {
  for (const step of exchange.steps) {
    for (const message of step.messages) {
      if (!message.request.url.includes('/.well-known/openid-credential-issuer')) continue
      const parsed = message.response?.encoding ? undefined : parseJson(message.response?.body)
      if (isRecord(parsed) && isRecord(parsed.credential_configurations_supported)) return parsed
    }
  }
  return undefined
}

/** The credential configurations the offer named, with format and type when the logged issuer metadata has them. */
export function offeredConfigurations(exchange: Exchange): OfferedConfiguration[] {
  const ids = offerObject(exchange)?.credential_configuration_ids
  if (!Array.isArray(ids)) return []
  const supported = issuerMetadata(exchange)?.credential_configurations_supported
  return ids
    .filter((id): id is string => typeof id === 'string')
    .map((id) => {
      const configuration = isRecord(supported) ? supported[id] : undefined
      const field = (name: string) =>
        isRecord(configuration) && typeof configuration[name] === 'string' ? (configuration[name] as string) : undefined
      return { id, format: field('format'), type: field('vct') ?? field('doctype') }
    })
}

/**
 * One row per issuance exchange, plus one per held credential no exchange references, newest first. A succeeded row
 * links to its credentials; a failed or pending one to the issuance, since that is where its error is.
 */
export function issuanceRows(exchanges: Exchange[], credentials: Credential[]): IssuanceRow[] {
  const byId = new Map(credentials.map((credential) => [credential.id, credential]))
  const referenced = new Set<string>()
  const rows: IssuanceRow[] = exchanges
    .filter((exchange) => exchange.kind === 'issuance')
    .map((exchange) => {
      const held = exchange.credentialIds.flatMap((id) => {
        referenced.add(id)
        const credential = byId.get(id)
        return credential ? [credential] : []
      })
      const detail = links.issuance(exchange.id)
      let items: RowItem[] = held.map((credential) => ({
        label: credential.type,
        format: credential.format,
        href: exchange.status === 'succeeded' ? links.credential(credential.id) : detail,
        ...notVerified(credential),
      }))
      if (items.length === 0)
        items = offeredConfigurations(exchange).map((configuration) => ({
          label: configuration.type ?? configuration.id,
          format: configuration.format,
          href: detail,
        }))
      if (items.length === 0) items = [{ label: 'Unknown credential', format: undefined, href: detail }]
      return {
        key: exchange.id,
        exchange,
        status: exchange.status,
        items,
        issuer: exchange.counterparty ?? held[0]?.issuer,
        date: new Date(exchange.startedAt),
        credentialIds: held.map((credential) => credential.id),
      }
    })
  for (const credential of credentials) {
    if (referenced.has(credential.id)) continue
    rows.push({
      key: `credential:${credential.id}`,
      exchange: undefined,
      status: 'received',
      items: [
        {
          label: credential.type,
          format: credential.format,
          href: links.credential(credential.id),
          ...notVerified(credential),
        },
      ],
      issuer: credential.issuer,
      date: credential.storedAt,
      credentialIds: [credential.id],
    })
  }
  return rows.sort((a, b) => b.date.getTime() - a.date.getTime())
}

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`

/**
 * Whether a delete tells the issuer: only when the user turns on Tell the issuer, and only while the access token of
 * the issuance is still valid (core's `notifyIssuer`).
 */
export function issuerNotice(notifyIssuer: boolean, { all = false } = {}): string {
  if (!notifyIssuer) return all ? 'Issuers are not told.' : 'The issuer is not told.'
  return all
    ? 'Each issuer that asked to be notified is told (credential_deleted), while the access token of its issuance is still valid.'
    : 'The issuer is told (credential_deleted) if it asked to be notified, while the access token of the issuance is still valid.'
}

/** What deleting the row forgets, in the words of its confirmation. */
export function deletionNotice(row: IssuanceRow, notifyIssuer = false): string {
  if (!row.exchange) return `The wallet forgets this credential for good. ${issuerNotice(notifyIssuer)}`
  if (row.credentialIds.length === 0) return 'The wallet forgets the log of this issuance for good.'
  return `The wallet forgets the log of this issuance and the ${plural(row.credentialIds.length, 'credential', 'credentials')} it stored, for good. ${issuerNotice(notifyIssuer)}`
}

/** What Delete all forgets: every issuance log and every held credential. */
export function deleteAllNotice(rows: IssuanceRow[], notifyIssuer = false): string {
  const logs = rows.filter((row) => row.exchange).length
  const credentials = rows.reduce((total, row) => total + row.credentialIds.length, 0)
  return `The wallet forgets ${plural(logs, 'issuance log', 'issuance logs')} and ${plural(credentials, 'credential', 'credentials')} for good. ${issuerNotice(notifyIssuer, { all: true })}`
}

/**
 * Deletes the row's held credentials, which core deletes with the logs that stored them, then its exchange. Returns
 * what core told the issuers (`credential_deleted`, with `notifyIssuer` only).
 */
export async function deleteIssuanceRow(
  wallet: WalletLike,
  row: IssuanceRow,
  options: DeleteOptions = {},
): Promise<IssuerNotification[]> {
  const notifications: IssuerNotification[] = []
  for (const id of row.credentialIds) {
    const notification = await wallet.credentials.delete(id, options)
    if (notification) notifications.push(notification)
  }
  if (row.exchange) await wallet.exchanges.delete(row.exchange.id)
  return notifications
}

/** A notification the issuer did not get: why, and the log of its request and answer. */
export interface NotificationWarning {
  message: string
  log: string
}

/** The notifications that failed; a failed notification never fails the deletion that sent it. */
export function notificationWarnings(notifications: IssuerNotification[]): NotificationWarning[] {
  return notifications.flatMap(({ error, exchangeId }) =>
    error ? [{ message: error.message, log: links.log('notification', exchangeId) }] : [],
  )
}

/** The issuance exchanges that stored this credential, newest first. */
export async function exchangesOf(wallet: WalletLike, credentialId: string): Promise<Exchange[]> {
  const exchanges = await wallet.exchanges.list({ kind: 'issuance' })
  return exchanges.filter((exchange) => exchange.credentialIds.includes(credentialId))
}
