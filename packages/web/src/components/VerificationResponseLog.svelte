<script lang="ts">
import type { DecodedPresentation, ResponseEncryptionLog, VerificationLog } from '@medusa-wallet/core'
import {
  encryptionFacts,
  errorResponseFacts,
  presentationSummary,
  presentedRows,
  prettyJson,
  verifierAnswerFacts,
} from '../lib/log.js'
import JsonView from './JsonView.svelte'
import LogFacts from './LogFacts.svelte'
import LogPanel from './LogPanel.svelte'

/** What the wallet answered the verifier with, and what it said back (`Exchange.verification`). */
let { log }: { log: VerificationLog } = $props()

const rows = $derived(presentedRows(log))
const vpToken = $derived(Object.entries(log.presentation?.vpToken ?? {}))
const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`
</script>

{#snippet encryption(value: ResponseEncryptionLog, label: string)}
  <LogPanel title={label} summary={[value.alg, value.enc].filter(Boolean).join(' · ')}>
    <div class="log-part">
      <LogFacts facts={encryptionFacts(value)} label={label} />
      <p class="log-label">JWE header</p>
      <JsonView text={prettyJson(value.header)} label={`${label}, JWE header`} />
      {#if value.verifierJwk}
        <p class="log-label">Verifier key</p>
        <JsonView text={prettyJson(value.verifierJwk)} label={`${label}, verifier key`} />
      {/if}
    </div>
  </LogPanel>
{/snippet}

{#snippet decoded(presentation: DecodedPresentation, name: string)}
  {#if presentation.format === 'dc+sd-jwt'}
    <div class="log-part">
      <h3 class="log-heading">Issuer-signed JWT</h3>
      <p class="log-label">Header</p>
      <JsonView text={prettyJson(presentation.issuerSigned.header)} label={`${name}, issuer-signed header`} />
      <p class="log-label">Payload</p>
      <JsonView text={prettyJson(presentation.issuerSigned.payload)} label={`${name}, issuer-signed payload`} />
    </div>
    <div class="log-part">
      <h3 class="log-heading">Disclosures</h3>
      {#if presentation.disclosures.length === 0}
        <p class="muted">No disclosure</p>
      {:else}
        <table class="log-table">
          <caption class="sr-only">{name}, disclosures</caption>
          <thead><tr><th scope="col">Claim</th><th scope="col">Value</th><th scope="col">Digest</th></tr></thead>
          <tbody>
            {#each presentation.disclosures as disclosure, index (index)}
              <tr>
                <th scope="row" class="data">{disclosure.name ?? '(array element)'}</th>
                <td class="data">{JSON.stringify(disclosure.value)}</td>
                <td class="data">{disclosure.digest ?? ''}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
    {#if presentation.keyBinding}
      <div class="log-part">
        <h3 class="log-heading">Key binding JWT</h3>
        <p class="log-label">Header</p>
        <JsonView text={prettyJson(presentation.keyBinding.header)} label={`${name}, key binding header`} />
        <p class="log-label">Payload</p>
        <JsonView text={prettyJson(presentation.keyBinding.payload)} label={`${name}, key binding payload`} />
      </div>
    {/if}
  {:else if presentation.format === 'mso_mdoc'}
    <div class="log-part">
      <LogFacts
        facts={[
          { label: 'DeviceResponse version', value: presentation.version },
          { label: 'Status', value: String(presentation.status) },
        ]}
        label={`${name}, DeviceResponse`}
      />
    </div>
    {#each presentation.documents as document, index (index)}
      <div class="log-part">
        <h3 class="log-heading">
          <span class="data">{document.docType}</span>
          {#if document.deviceAuth}<span class="log-at data">{document.deviceAuth}</span>{/if}
        </h3>
        <p class="log-label">Issuer-signed elements</p>
        <JsonView text={prettyJson(document.issuerSigned)} label={`${name}, ${document.docType}, issuer-signed`} />
        <p class="log-label">Device-signed elements</p>
        <JsonView text={prettyJson(document.deviceSigned)} label={`${name}, ${document.docType}, device-signed`} />
      </div>
    {/each}
  {/if}
  <div class="log-part">
    <p class="log-note">As sent</p>
    <JsonView text={prettyJson(presentation.encoded)} label={`${name}, as sent`} />
  </div>
{/snippet}

<div class="log-messages" role="group" aria-label="Decoded answer">
  {#if log.presentation}
    <LogPanel title="Presented" summary={plural(rows.length, 'credential', 'credentials')}>
      <div class="log-part">
        <table class="log-table">
          <caption class="sr-only">Presented</caption>
          <thead><tr><th scope="col">Query</th><th scope="col">Credential</th><th scope="col">Disclosed claims</th></tr></thead>
          <tbody>
            {#each rows as row (row.queryId)}
              <tr>
                <th scope="row" class="data">{row.queryId}</th>
                <td class="data">{row.credentialId}</td>
                <td class="data">{row.disclosed.length > 0 ? row.disclosed.join(', ') : 'Only what cannot be hidden'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </LogPanel>

    {#each vpToken as [queryId, presentations] (queryId)}
      {#each presentations as presentation, index (index)}
        {@const name = `vp_token · ${queryId}${presentations.length > 1 ? ` · ${index + 1}` : ''}`}
        <LogPanel title={name} summary={presentationSummary(presentation)}>
          {#if presentation.format === 'unknown'}
            <div class="log-part"><p class="error-message">{presentation.error}</p></div>
          {/if}
          {@render decoded(presentation, name)}
        </LogPanel>
      {/each}
    {/each}

    {#if log.presentation.transactionData}
      <LogPanel title="transaction_data hashes" summary={plural(log.presentation.transactionData.length, 'entry', 'entries')}>
        <div class="log-part">
          <table class="log-table">
            <caption class="sr-only">transaction_data hashes</caption>
            <thead>
              <tr><th scope="col">Entry</th><th scope="col">Type</th><th scope="col">Query</th><th scope="col">Algorithm</th><th scope="col">Hash</th></tr>
            </thead>
            <tbody>
              {#each log.presentation.transactionData as entry (entry.index)}
                <tr>
                  <th scope="row" class="data">{entry.index}</th>
                  <td class="data">{entry.type}</td>
                  <td class="data">{entry.queryId}</td>
                  <td class="data">{entry.hashAlgorithm}</td>
                  <td class="data">{entry.hash}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </LogPanel>
    {/if}

    {#if log.presentation.encryption}
      {@render encryption(log.presentation.encryption, 'Response encryption')}
    {/if}

    {#if log.presentation.payload}
      <LogPanel title="Authorization Response" summary="As sent, before any encryption">
        <div class="log-part">
          <JsonView text={prettyJson(log.presentation.payload)} label="Authorization Response" />
        </div>
      </LogPanel>
    {/if}
  {/if}

  {#if log.errorResponse}
    <LogPanel title="Error Response" summary={log.errorResponse.error}>
      <div class="log-part">
        <LogFacts facts={errorResponseFacts(log.errorResponse)} label="Error Response" />
        {#if log.errorResponse.payload}
          <p class="log-label">As sent, before any encryption</p>
          <JsonView text={prettyJson(log.errorResponse.payload)} label="Error Response, as sent" />
        {/if}
      </div>
    </LogPanel>
    {#if log.errorResponse.encryption}
      {@render encryption(log.errorResponse.encryption, 'Error Response encryption')}
    {/if}
  {/if}

  {#if log.verifierResponse}
    <LogPanel title="Verifier answer" summary={`HTTP ${log.verifierResponse.status}`}>
      <div class="log-part">
        <LogFacts facts={verifierAnswerFacts(log)} label="Verifier answer" />
        {#if log.verifierResponse.body !== null}
          <p class="log-label">Body</p>
          <JsonView text={prettyJson(log.verifierResponse.body)} label="Verifier answer body" />
        {/if}
      </div>
    </LogPanel>
  {/if}
</div>
