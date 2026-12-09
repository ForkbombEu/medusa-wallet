import { fetchTrustAnchor, jwkThumbprint } from '@medusa-wallet/core'
import type { Command } from 'commander'
import type { Io } from '../io.js'
import { toJson } from '../output.js'
import type { WalletFlags } from '../wallet.js'

/**
 * `trust-anchor fetch <entity-id>`: the JWKS an anchor's Entity Configuration lists, on stdout, ready to save and pin
 * with `--trust-anchor <entity-id>=<file>`; on stderr each key's RFC 7638 thumbprint, to check with the federation's
 * operator first, since whoever answered the request could be anyone.
 */
export function registerTrustAnchor(program: Command, io: Io): void {
  const trustAnchor = program.command('trust-anchor').description('work with OpenID Federation trust anchors')

  trustAnchor
    .command('fetch')
    .description("print the public JWKS of an anchor's Entity Configuration, to check and pin with --trust-anchor")
    .argument('<entity-id>', "the anchor's entity identifier, e.g. https://federation.credimi.io")
    .action(async (entityId: string) => {
      const { insecureHttp = false } = program.opts<WalletFlags>()
      const { anchor, issuedAt, expiresAt } = await fetchTrustAnchor(entityId, {
        fetch: (input, init) => globalThis.fetch(input, init),
        allowInsecureHttp: insecureHttp,
      })
      for (const key of anchor.jwks.keys) {
        io.stderr(`key ${key.kid}: SHA-256 thumbprint ${await jwkThumbprint(key)}\n`)
      }
      io.stderr(
        `Entity Configuration issued ${issuedAt}, expires ${expiresAt}. Check the thumbprints with the federation's operator, then pin the keys: --trust-anchor ${entityId}=<this-file>\n`,
      )
      io.stdout(toJson(anchor.jwks))
    })
}
