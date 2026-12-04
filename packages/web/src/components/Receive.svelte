<script lang="ts">
import { type Credential, type ResolvedOffer, TxCodeRequiredError, type TxCodeSpec } from '@medusa-wallet/core'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import PageHero from './PageHero.svelte'

let { getWallet, proxyUrl }: { getWallet: GetWallet; proxyUrl: string } = $props()

let offerText = $state('')
/** The resolved offer, kept while a transaction code is asked for. */
let offer = $state.raw<ResolvedOffer | undefined>()
let busy = $state(false)
let error = $state.raw<unknown>()
let received = $state.raw<Credential[]>([])
let unsupported = $state(false)
let txSpec = $state.raw<TxCodeSpec | undefined>()
let txCode = $state('')
/** The log of the exchange that just failed. */
let failedLog = $state<string | undefined>()

function reset() {
  offer = undefined
  error = undefined
  received = []
  unsupported = false
  txSpec = undefined
  txCode = ''
  failedLog = undefined
}

// core runs exchanges one at a time and stores each before the flow returns, so the newest one is the one that failed.
async function fail(cause: unknown) {
  error = cause
  failedLog = undefined
  try {
    const [newest] = await (await getWallet()).exchanges.list({ kind: 'issuance' })
    if (newest && error === cause) failedLog = links.log(newest.kind, newest.id)
  } catch {
    // No link, then: the error itself is what matters.
  }
}

async function run(resolved: ResolvedOffer, withTxCode?: string) {
  try {
    received = await (await getWallet()).issuance.receivePreAuthorized(resolved, {
      ...(withTxCode !== undefined && { txCode: withTxCode }),
    })
    txSpec = undefined
    txCode = ''
  } catch (cause) {
    if (cause instanceof TxCodeRequiredError) txSpec = cause.txCode
    else await fail(cause)
  }
}

/** Resolves the offer and receives it at once; an offer that wants a transaction code asks for it first. */
async function receive(event: SubmitEvent) {
  event.preventDefault()
  reset()
  busy = true
  try {
    const resolved = await (await getWallet()).issuance.resolveOffer(offerText)
    offer = resolved
    const grant = resolved.grants.preAuthorizedCode
    if (!grant) unsupported = true
    else if (grant.txCode) txSpec = grant.txCode
    else await run(resolved)
  } catch (cause) {
    await fail(cause)
  } finally {
    busy = false
  }
}

async function submitTxCode(event: SubmitEvent) {
  event.preventDefault()
  if (!offer) return
  error = undefined
  failedLog = undefined
  busy = true
  try {
    await run(offer, txCode)
  } finally {
    busy = false
  }
}

const txHint = $derived.by(() => {
  if (!txSpec) return ''
  const unit = txSpec.inputMode === 'numeric' ? 'digits' : 'characters'
  return txSpec.length === undefined ? '' : `${txSpec.length} ${unit}`
})
</script>

<PageHero
  title="Receive a credential"
  description="Paste a credential offer and receive it with the pre-authorized code flow. Every request and answer goes to the exchange log."
/>

<section class="page-section" aria-labelledby="offer-title">
  <div class="container stack">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h2 class="section-intro-title" id="offer-title">Credential offer</h2>
      </div>
      <div class="section-intro-description">
        <p>
          Accepts openid-credential-offer://, eu-eaa-offer://, haip-vci:// and https deeplinks, by value or by
          reference.
        </p>
      </div>
    </header>

    {#if proxyUrl.trim() === ''}
      <Alert variant="info" title="Requests go direct">
        No CORS proxy is set, so the issuer must allow requests from this page. Set one in
        <a href={links.settings}>Settings</a> if the offer fails to resolve.
      </Alert>
    {/if}

    <form class="stack" onsubmit={receive}>
      <label class="form-field">
        <span class="subsection-heading">Offer deeplink</span>
        <textarea
          name="offer"
          rows="4"
          spellcheck="false"
          autocomplete="off"
          placeholder="Paste a credential offer:"
          bind:value={offerText}
          oninput={reset}
        ></textarea>
      </label>
      <div class="action-row">
        <button class="btn btn-lg btn-primary" type="submit" disabled={busy || offerText.trim() === ''}>
          {busy && !txSpec ? 'Receiving…' : 'Receive'}
        </button>
      </div>
    </form>

    {#if unsupported}
      <Alert variant="warning" title="Nothing to receive here">
        This wallet receives credentials with the pre-authorized code flow only, and the offer has no such grant.
      </Alert>
    {/if}

    {#if txSpec}
      <form class="stack tx-prompt" onsubmit={submitTxCode}>
        <Alert variant="info" title="Transaction code required">
          {txSpec.description ?? 'The issuer asked for a transaction code, usually delivered out of band.'}
        </Alert>
        <label class="form-field form-field-md">
          <span class="subsection-heading">Transaction code</span>
          <input
            name="tx_code"
            type="text"
            inputmode={txSpec.inputMode === 'numeric' ? 'numeric' : 'text'}
            pattern={txSpec.inputMode === 'numeric' ? '[0-9]*' : undefined}
            maxlength={txSpec.length}
            autocomplete="one-time-code"
            required
            aria-describedby={txHint ? 'tx-hint' : undefined}
            bind:value={txCode}
          />
        </label>
        {#if txHint}<p class="muted" id="tx-hint">{txHint}</p>{/if}
        <div class="action-row">
          <button class="btn btn-lg btn-primary" type="submit" disabled={busy || txCode === ''}>
            {busy ? 'Receiving…' : 'Receive with code'}
          </button>
        </div>
      </form>
    {/if}

    {#if error}
      <ErrorAlert {error} ondismiss={() => (error = undefined)} />
      {#if failedLog}<a class="see-all" href={failedLog}>See the exchange log ↗</a>{/if}
    {/if}

    {#if received.length > 0}
      <Alert variant="success" title="{received.length === 1 ? '1 credential' : `${received.length} credentials`} received">
        <ul class="received">
          {#each received as credential (credential.id)}
            <li><a class="data" href={links.credential(credential.id)}>{credential.type}</a></li>
          {/each}
        </ul>
        <a href={links.issuances}>See all issuances ↗</a>
      </Alert>
    {/if}
  </div>
</section>
