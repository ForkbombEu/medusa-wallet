export type Route =
  | { name: 'receive' }
  | { name: 'credentials' }
  | { name: 'credential'; id: string }
  | { name: 'settings' }

/** Hash routes keep the app deployable on any static host: `#/receive`, `#/credentials`, `#/credentials/<id>`, `#/settings`. */
export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean)
  if (parts[0] === 'credentials') {
    const id = parts[1]
    return id ? { name: 'credential', id: decodeURIComponent(id) } : { name: 'credentials' }
  }
  if (parts[0] === 'settings') return { name: 'settings' }
  return { name: 'receive' }
}

export const links = {
  receive: '#/receive',
  credentials: '#/credentials',
  credential: (id: string) => `#/credentials/${encodeURIComponent(id)}`,
  settings: '#/settings',
}
