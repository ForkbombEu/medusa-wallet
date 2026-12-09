<script lang="ts">
import type { ExchangeRequest, ExchangeResponse } from '@medusa-wallet/core'
import { describeBody } from '../lib/log.js'
import JsonView from './JsonView.svelte'

/** `label` names the body for assistive technology, e.g. "Request body". */
let {
  part,
  label,
}: { part: Pick<ExchangeRequest | ExchangeResponse, 'body' | 'encoding' | 'headers'>; label: string } = $props()

const view = $derived(describeBody(part))
</script>

{#snippet raw(text: string, name: string)}
  <div class="code-frame" role="group" aria-label={name}>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <pre class="shiki catppuccin-frappe code-display-scroller" tabindex="0"><code>{text}</code></pre>
  </div>
{/snippet}

{#if view.kind === 'none'}
  <p class="muted">No body</p>
{:else if view.kind === 'json'}
  <JsonView text={view.text} {label} />
{:else if view.kind === 'form'}
  <table class="log-table">
    <caption class="sr-only">{label}, form fields</caption>
    <tbody>
      {#each view.entries as [name, value], index (index)}
        <tr><th scope="row" class="data">{name}</th><td class="data">{value}</td></tr>
      {/each}
    </tbody>
  </table>
  <p class="log-note">As sent, form-encoded</p>
  {@render raw(view.raw, `${label}, as sent`)}
{:else if view.kind === 'jwt'}
  <p class="log-note">{view.label}, as sent</p>
  {@render raw(view.text, label)}
{:else if view.kind === 'base64'}
  <p class="log-note">Base64{view.contentType ? ` of ${view.contentType}` : ''}</p>
  {@render raw(view.text, label)}
{:else}
  {@render raw(view.text, label)}
{/if}
