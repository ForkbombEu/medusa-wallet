<script lang="ts">
import { type FederationJwk, jwkThumbprint } from '@medusa-wallet/core'

/**
 * A trust anchor's or a verifier attester's keys, each by its `kid` and its RFC 7638 SHA-256 thumbprint, the value to
 * compare out of band.
 */
let { keys }: { keys: readonly FederationJwk[] } = $props()
</script>

<ul class="anchor-keys">
  {#each keys as key, index (index)}
    <li>
      <span class="data cell-wrap">{key.kid === undefined ? 'Key without kid' : `Key ${key.kid}`}</span>
      <span class="muted data cell-wrap">
        {#await jwkThumbprint(key)}
          SHA-256 thumbprint…
        {:then thumbprint}
          SHA-256 thumbprint {thumbprint}
        {:catch}
          No thumbprint for a {key.kty} key
        {/await}
      </span>
    </li>
  {/each}
</ul>
