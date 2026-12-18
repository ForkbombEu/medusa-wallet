<script lang="ts">
import {
  type DcApiInspection,
  type FindingSeverity,
  isWebOrigin,
  PresentationRequestError,
  StrictModeError,
} from '@medusa-wallet/core'
import { toJson } from '../lib/errors.js'
import { presentationFailure } from '../lib/presentation.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import Findings from './Findings.svelte'
import JsonView from './JsonView.svelte'
import Spinner from './Spinner.svelte'
import VerifierTrust from './VerifierTrust.svelte'

/*
 * OpenID4VP over the Digital Credentials API, inspected (core `wallet.dcApi`): a web page cannot register as a DC API
 * wallet, so the user pastes the request a verifier page passes to navigator.credentials.get and that page's origin,
 * and sees the response a wallet would return, built and never sent.
 */

interface Props {
  getWallet: GetWallet
  /** The least severe finding shown (Settings). */
  findingsLevel?: FindingSeverity
}

let { getWallet, findingsLevel = 'warning' }: Props = $props()

let requestText = $state('')
let origin = $state('')
let busy = $state(false)
let inspection = $state.raw<DcApiInspection | undefined>()
let error = $state.raw<unknown>()

const originValid = $derived(isWebOrigin(origin.trim()))
const failedLog = $derived.by(() => {
  const exchangeId = error instanceof StrictModeError ? error.exchangeId : presentationFailure(error)?.exchangeId
  return exchangeId ? links.log('verification', exchangeId) : undefined
})

/** What the request was found with before inspecting it failed: every finding the error carries. */
const failedFindings = $derived(error instanceof PresentationRequestError ? error.findings : undefined)

function reset() {
  inspection = undefined
  error = undefined
}

async function inspect(event: SubmitEvent) {
  event.preventDefault()
  reset()
  busy = true
  try {
    inspection = await (await getWallet()).dcApi.inspect(requestText.trim(), { origin: origin.trim() })
  } catch (cause) {
    error = cause
  } finally {
    busy = false
  }
}
</script>

<details class="disclosure">
  <summary>Advanced: Digital Credentials API (inspect only)</summary>
  <div class="disclosure-body stack">
  <form class="stack" onsubmit={inspect} aria-label="Inspect a Digital Credentials API request">
    <p class="muted">
      A web page cannot answer the Digital Credentials API. Paste the request a verifier page passes to
      navigator.credentials.get (the whole options, the requests list, one protocol and data, or data alone) and the
      page's origin: the wallet checks and matches it and builds the dc_api or dc_api.jwt response it would return,
      bound to that origin, without sending anything.
    </p>
    <label class="form-field">
      <span class="subsection-heading">DC API request (JSON)</span>
      <textarea
        name="dcApiRequest"
        rows="6"
        spellcheck="false"
        autocomplete="off"
        placeholder={'{ "protocol": "openid4vp-v1-unsigned", "data": { … } }'}
        bind:value={requestText}
        oninput={reset}
      ></textarea>
    </label>
    <label class="form-field">
      <span class="subsection-heading">Origin</span>
      <input
        name="origin"
        type="url"
        spellcheck="false"
        autocomplete="off"
        placeholder="https://verifier.example"
        aria-describedby="dc-api-origin-help"
        bind:value={origin}
        oninput={reset}
      />
    </label>
    <p class="muted" id="dc-api-origin-help">
      The verifier page's origin as the browser reports it: scheme, host and port, no path.
    </p>
    <div class="action-row">
      <button
        class="btn btn-lg btn-outline"
        type="submit"
        disabled={busy || requestText.trim() === '' || !originValid}
      >
        {#if busy}<Spinner />Inspecting…{:else}Inspect{/if}
      </button>
    </div>
  </form>

  {#if error}
    <ErrorAlert {error} ondismiss={() => (error = undefined)} />
    {#if failedLog}<a class="see-all" href={failedLog}>See the exchange log ↗</a>{/if}
    {#if failedFindings}
      <Findings findings={failedFindings} level={findingsLevel} title="What the request was found with" />
    {/if}
  {/if}

  {#if inspection}
    {@const request = inspection.request}
    <Alert variant="info" title="Response built, not sent">
      <p>
        <span class="data">{request.protocol}</span>, <span class="data">{request.responseMode}</span>, for
        <span class="data cell-wrap">{request.origin}</span>: each presentation is bound to
        <span class="data cell-wrap">{inspection.audience}</span>. Verifier
        <span class="data cell-wrap">{request.verifier.clientId}</span>.
      </p>
      <p class="result-links">
        <a href={links.log('verification', inspection.exchangeId)}>See the exchange log ↗</a>
      </p>
    </Alert>
    <VerifierTrust trust={request.verifier.trust} />
    <Findings findings={inspection.findings} level={findingsLevel} title="What inspecting found" />
    <p class="subsection-heading">Response the page would get</p>
    <JsonView text={toJson(inspection.response)} label="DC API response" />
    {#if request.responseMode === 'dc_api.jwt'}
      <p class="subsection-heading">Payload, as encrypted</p>
      <JsonView text={toJson(inspection.payload)} label="DC API response payload" />
    {/if}
  {/if}
  </div>
</details>
