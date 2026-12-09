<script lang="ts">
import type { ExchangeMessage } from '@medusa-wallet/core'
import { formatClock, formatDuration, plaintextOf, statusOf } from '../lib/log.js'
import Alert from './Alert.svelte'
import LogBody from './LogBody.svelte'

let { message }: { message: ExchangeMessage } = $props()

// The bodies render once opened: a log holds dozens of them, each a highlighted block.
let open = $state(false)

const status = $derived(statusOf(message))
const duration = $derived(formatDuration(message.request.at, message.response?.at ?? message.error?.at))
const sentPlaintext = $derived(plaintextOf(message.request))
const receivedPlaintext = $derived(message.response && plaintextOf(message.response))
</script>

{#snippet headers(values: Record<string, string>, label: string)}
  {#if Object.keys(values).length === 0}
    <p class="muted">No headers</p>
  {:else}
    <table class="log-table">
      <caption class="sr-only">{label}</caption>
      <tbody>
        {#each Object.entries(values) as [name, value] (name)}
          <tr><th scope="row" class="data">{name}</th><td class="data">{value}</td></tr>
        {/each}
      </tbody>
    </table>
  {/if}
{/snippet}

<details class="disclosure log-message" ontoggle={(event) => (open = event.currentTarget.open)}>
  <summary>
    <span class="log-summary">
      <span class="log-method">{message.request.method}</span>
      <span class="log-url data">{message.request.url}</span>
      <span class="log-status log-status-{status.tone} data">{status.label}</span>
      {#if duration}<span class="log-duration">{duration}</span>{/if}
    </span>
  </summary>
  {#if open}
    <div class="disclosure-body log-detail">
      <div class="log-part">
        <h3 class="log-heading">Request <span class="log-at data">sent at {formatClock(message.request.at)}</span></h3>
        <p class="log-label">Headers</p>
        {@render headers(message.request.headers, 'Request headers')}
        <p class="log-label">Body</p>
        <LogBody part={message.request} label="Request body" />
        {#if sentPlaintext}
          <p class="log-label">Body before encryption</p>
          <LogBody part={sentPlaintext} label="Request body before encryption" />
        {/if}
      </div>
      <div class="log-part">
        {#if message.response}
          <h3 class="log-heading">
            Response <span class="log-status log-status-{status.tone} data">{status.label}</span>
            <span class="log-at data">at {formatClock(message.response.at)}</span>
          </h3>
          <p class="log-label">Headers</p>
          {@render headers(message.response.headers, 'Response headers')}
          <p class="log-label">Body</p>
          <LogBody part={message.response} label="Response body" />
          {#if receivedPlaintext}
            <p class="log-label">Body, decrypted</p>
            <LogBody part={receivedPlaintext} label="Response body, decrypted" />
          {/if}
        {:else}
          <h3 class="log-heading">Response</h3>
          <Alert variant="destructive" title="No answer">
            <span class="error-message">{message.error?.message ?? 'The request got no answer.'}</span>
          </Alert>
        {/if}
      </div>
    </div>
  {/if}
</details>
