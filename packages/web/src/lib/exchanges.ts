import type { Credential, Exchange, ExchangeStatus } from '@medusa-wallet/core'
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
}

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
      items: [{ label: credential.type, format: credential.format, href: links.credential(credential.id) }],
      issuer: credential.issuer,
      date: credential.storedAt,
      credentialIds: [credential.id],
    })
  }
  return rows.sort((a, b) => b.date.getTime() - a.date.getTime())
}

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`

/** What deleting the row forgets, in the words of its confirmation. */
export function deletionNotice(row: IssuanceRow): string {
  if (!row.exchange) return 'The wallet forgets this credential for good. The issuer is not told.'
  if (row.credentialIds.length === 0) return 'The wallet forgets the log of this issuance for good.'
  return `The wallet forgets the log of this issuance and the ${plural(row.credentialIds.length, 'credential', 'credentials')} it stored, for good. The issuer is not told.`
}

/** What Delete all forgets: every issuance log and every held credential. */
export function deleteAllNotice(rows: IssuanceRow[]): string {
  const logs = rows.filter((row) => row.exchange).length
  const credentials = rows.reduce((total, row) => total + row.credentialIds.length, 0)
  return `The wallet forgets ${plural(logs, 'issuance log', 'issuance logs')} and ${plural(credentials, 'credential', 'credentials')} for good. Issuers are not told.`
}

/** Deletes the row's held credentials, then its exchange. */
export async function deleteIssuanceRow(wallet: WalletLike, row: IssuanceRow): Promise<void> {
  for (const id of row.credentialIds) await wallet.credentials.delete(id)
  if (row.exchange) await wallet.exchanges.delete(row.exchange.id)
}

/** Deletes every issuance exchange and every held credential. */
export async function deleteAllIssuances(wallet: WalletLike): Promise<void> {
  for (const credential of await wallet.credentials.list()) await wallet.credentials.delete(credential.id)
  await wallet.exchanges.deleteAll({ kind: 'issuance' })
}

/** The issuance exchanges that stored this credential, newest first. */
export async function exchangesOf(wallet: WalletLike, credentialId: string): Promise<Exchange[]> {
  const exchanges = await wallet.exchanges.list({ kind: 'issuance' })
  return exchanges.filter((exchange) => exchange.credentialIds.includes(credentialId))
}

/** Deletes a credential and the logs of the issuances that stored it. */
export async function deleteCredential(wallet: WalletLike, id: string): Promise<void> {
  const exchanges = await exchangesOf(wallet, id)
  await wallet.credentials.delete(id)
  for (const exchange of exchanges) await wallet.exchanges.delete(exchange.id)
}
