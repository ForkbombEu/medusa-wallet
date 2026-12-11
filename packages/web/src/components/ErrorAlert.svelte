<script lang="ts">
import { describeError, type ErrorView } from '../lib/errors.js'
import Alert from './Alert.svelte'
import JsonView from './JsonView.svelte'

interface Props {
  error: unknown
  /** Shown instead of describing `error`, e.g. an error a stored exchange kept. */
  view?: ErrorView | undefined
  ondismiss?: (() => void) | undefined
}

let { error, view: given, ondismiss }: Props = $props()

const view = $derived(given ?? describeError(error))
</script>

<Alert variant="destructive" title={view.name} {ondismiss}>
  <span class="error-message">{view.message}</span>
  {#if view.errorCode}
    <p>Error code <span class="data">{view.errorCode}</span></p>
  {/if}
  {#if view.sentErrorResponse}
    <p class="error-message">{view.sentErrorResponse}</p>
  {/if}
  {#if view.response !== undefined}
    <p class="subsection-heading">{view.responseLabel}</p>
    <JsonView text={view.response} label={view.responseLabel} />
  {/if}
</Alert>
