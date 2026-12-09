<script lang="ts">
import type { NotificationWarning } from '../lib/exchanges.js'
import Alert from './Alert.svelte'

interface Props {
  /** The notifications the issuer did not get, each with the log of its request and answer. */
  warnings: NotificationWarning[]
  ondismiss?: (() => void) | undefined
}

let { warnings, ondismiss }: Props = $props()
</script>

{#if warnings.length > 0}
  <Alert variant="warning" title="The issuer was not notified" {ondismiss}>
    {#each warnings as warning (warning.log)}
      <span class="error-message">{warning.message}</span>
      <a href={warning.log}>See the exchange log ↗</a>
    {/each}
  </Alert>
{/if}
