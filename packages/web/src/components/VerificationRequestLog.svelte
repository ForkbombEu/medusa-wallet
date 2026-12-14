<script lang="ts">
import type { VerificationRequestLog } from '@medusa-wallet/core'
import { certificateFacts, prettyJson, requestFacts, signerChain } from '../lib/log.js'
import JsonView from './JsonView.svelte'
import LogFacts from './LogFacts.svelte'
import LogPanel from './LogPanel.svelte'
import RequestUriPost from './RequestUriPost.svelte'

/** The authorization request as the verification log decoded it (`Exchange.verification.request`). */
let { request }: { request: VerificationRequestLog } = $props()

const chain = $derived(signerChain(request))
const payload = $derived(request.payload ?? {})
const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`
</script>

<div class="log-messages" role="group" aria-label="Decoded request">
  <LogPanel title="Request" summary={request.resolved ? 'Verified' : 'Not verified'}>
    <div class="log-part">
      <LogFacts facts={requestFacts(request)} label="Request" />
      <p class="log-label">URI parameters</p>
      <JsonView text={prettyJson(request.parameters)} label="URI parameters" />
    </div>
  </LogPanel>

  {#if request.requestUriPost}
    <LogPanel title="Request URI POST" summary={`wallet_nonce: ${request.requestUriPost.walletNonce.check.replace('_', ' ')}`}>
      <div class="log-part">
        <RequestUriPost post={request.requestUriPost} />
      </div>
    </LogPanel>
  {/if}

  {#if request.requestObject}
    <LogPanel title="Request Object" summary={String(request.requestObject.header.typ ?? 'JWT')}>
      <div class="log-part">
        <p class="log-label">Header</p>
        <JsonView text={prettyJson(request.requestObject.header)} label="Request Object header" />
        <p class="log-label">Claims</p>
        <JsonView text={prettyJson(payload)} label="Request Object claims" />
        <p class="log-note">JWT, as received</p>
        <div class="code-frame" role="group" aria-label="Request Object, as received">
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <pre class="shiki catppuccin-frappe code-display-scroller" tabindex="0"><code>{request.requestObject.jwt}</code></pre>
        </div>
      </div>
    </LogPanel>
  {:else if request.payload}
    <LogPanel title="Request parameters" summary="Plain request, unsigned">
      <div class="log-part">
        <JsonView text={prettyJson(payload)} label="Request parameters" />
      </div>
    </LogPanel>
  {/if}

  {#if chain.length > 0}
    <LogPanel
      title="Signer certificates"
      summary={`${plural(chain.length, 'certificate', 'certificates')}${request.resolved ? '' : ', not verified'}`}
    >
      {#each chain as certificate, index (index)}
        <div class="log-part">
          <h3 class="log-heading">{index === 0 ? 'Leaf certificate' : `Certificate ${index + 1}`}</h3>
          <LogFacts facts={certificateFacts(certificate)} label={`Certificate ${index + 1}`} />
        </div>
      {/each}
    </LogPanel>
  {/if}

  {#if payload.client_metadata !== undefined}
    <LogPanel title="client_metadata">
      <div class="log-part">
        <JsonView text={prettyJson(payload.client_metadata)} label="client_metadata" />
      </div>
    </LogPanel>
  {/if}

  {#if payload.dcql_query !== undefined}
    <LogPanel title="DCQL query">
      <div class="log-part">
        <JsonView text={prettyJson(payload.dcql_query)} label="DCQL query" />
      </div>
    </LogPanel>
  {/if}

  {#if request.matching}
    <LogPanel title="Matching" summary={plural(request.matching.length, 'query', 'queries')}>
      <div class="log-part">
        <table class="log-table">
          <caption class="sr-only">Matching</caption>
          <thead><tr><th scope="col">Query</th><th scope="col">Candidates</th><th scope="col">Not candidates</th></tr></thead>
          <tbody>
            {#each request.matching as query (query.queryId)}
              <tr>
                <th scope="row" class="data">{query.queryId}</th>
                <td class="data">{query.candidates.length > 0 ? query.candidates.join(', ') : 'None'}</td>
                <td>
                  {#if query.rejected.length === 0}
                    None
                  {:else}
                    <ul class="plain-list">
                      {#each query.rejected as rejected (rejected.credentialId)}
                        <li><span class="data">{rejected.credentialId}</span>: {rejected.reasons.join('; ')}</li>
                      {/each}
                    </ul>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </LogPanel>
  {/if}

  {#if request.resolved?.transactionData}
    <LogPanel title="transaction_data" summary={plural(request.resolved.transactionData.length, 'entry', 'entries')}>
      <div class="log-part">
        <JsonView text={prettyJson(request.resolved.transactionData)} label="transaction_data, decoded" />
      </div>
    </LogPanel>
  {/if}
</div>
