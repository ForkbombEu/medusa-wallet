<script lang="ts">
import { describeError } from '../lib/errors.js'
import Alert from './Alert.svelte'
import JsonView from './JsonView.svelte'

let { error, ondismiss }: { error: unknown; ondismiss?: (() => void) | undefined } = $props()

const view = $derived(describeError(error))
</script>

<Alert variant="destructive" title={view.name} {ondismiss}>
  <span class="error-message">{view.message}</span>
  {#if view.response !== undefined}
    <p class="subsection-heading">Issuer response</p>
    <JsonView text={view.response} label="Issuer response" />
  {/if}
</Alert>
