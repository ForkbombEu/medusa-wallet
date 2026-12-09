<script lang="ts">
import type { IssuerTrust } from '@medusa-wallet/core'
import { trustView } from '../lib/trust.js'
import Alert from './Alert.svelte'

interface Props {
  /** What the issuer's OpenID Federation trust chain said of it, from the issuance exchange. */
  trust: IssuerTrust
  /** The exchange log holding the chain's requests, when the alert is not on it already. */
  log?: string | undefined
}

let { trust, log }: Props = $props()

const view = $derived(trustView(trust))
</script>

<Alert variant={view.variant} title={view.title}>
  {#if trust.status === 'trusted'}
    <ol class="trust-chain">
      {#each trust.chain as statement, index (index)}
        <li class="data cell-wrap">
          {statement.iss === statement.sub ? statement.sub : `${statement.iss} about ${statement.sub}`}
        </li>
      {/each}
    </ol>
  {/if}
  <span class="error-message">{view.detail}</span>
  {#if log}<a href={log}>See the exchange log ↗</a>{/if}
</Alert>
