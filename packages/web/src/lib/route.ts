import type { ExchangeKind } from '@medusa-wallet/core'

export type HomeTab = 'issuances' | 'verifications'

export type Route =
  | { name: 'home'; tab: HomeTab }
  | { name: 'receive' }
  | { name: 'verify' }
  | { name: 'credential'; id: string }
  | { name: 'issuance'; id: string }
  | { name: 'log'; kind: ExchangeKind; id: string }
  | { name: 'settings' }

/**
 * Hash routes keep the app deployable on any static host. Home is `#/` with its tabs at `#/issuances` and
 * `#/verifications`; `#/receive` and `#/verify` start an exchange; `#/credentials/<id>`, `#/issuances/<id>` and `#/<kind>s/<id>/log` drill down (a notification exchange has
 * only its log, and so has a status check, at `#/statuses/<id>/log`); `#/credentials`
 * is the old address of the list, now the issuances tab.
 */
export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean)
  const id = parts[1] === undefined ? undefined : decodeURIComponent(parts[1])
  switch (parts[0]) {
    case 'receive':
      return { name: 'receive' }
    case 'verify':
      return { name: 'verify' }
    case 'settings':
      return { name: 'settings' }
    case 'credentials':
      return id ? { name: 'credential', id } : { name: 'home', tab: 'issuances' }
    case 'issuances':
      if (id && parts[2] === 'log') return { name: 'log', kind: 'issuance', id }
      return id ? { name: 'issuance', id } : { name: 'home', tab: 'issuances' }
    case 'notifications':
      if (id && parts[2] === 'log') return { name: 'log', kind: 'notification', id }
      return { name: 'home', tab: 'issuances' }
    case 'statuses':
      if (id && parts[2] === 'log') return { name: 'log', kind: 'status', id }
      return { name: 'home', tab: 'issuances' }
    case 'verifications':
      if (id && parts[2] === 'log') return { name: 'log', kind: 'verification', id }
      return { name: 'home', tab: 'verifications' }
    default:
      return { name: 'home', tab: 'issuances' }
  }
}

const KIND_PATHS: Record<ExchangeKind, string> = {
  issuance: 'issuances',
  notification: 'notifications',
  status: 'statuses',
  verification: 'verifications',
}

export const links = {
  home: '#/',
  issuances: '#/issuances',
  verifications: '#/verifications',
  receive: '#/receive',
  verify: '#/verify',
  credential: (id: string) => `#/credentials/${encodeURIComponent(id)}`,
  issuance: (id: string) => `#/issuances/${encodeURIComponent(id)}`,
  log: (kind: ExchangeKind, id: string) => `#/${KIND_PATHS[kind]}/${encodeURIComponent(id)}/log`,
  settings: '#/settings',
}
