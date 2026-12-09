<script lang="ts">
import type { Credential, Exchange, IssuerNotification } from '@medusa-wallet/core'
import { exchangesOf, issuerNotice } from '../lib/exchanges.js'
import { claimRows, formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import Encoded from './Encoded.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import NotifyIssuerSwitch from './NotifyIssuerSwitch.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'

interface Props {
  id: string
  getWallet: GetWallet
  /** Called once the credential is deleted, with what core told its issuer. */
  ondeleted: (notifications: IssuerNotification[]) => void
}

let { id, getWallet, ondeleted }: Props = $props()

let credential = $state.raw<Credential | undefined>()
/** The issuances that stored it, newest first: none for a credential stored before the wallet kept logs. */
let exchanges = $state.raw<Exchange[]>([])
let error = $state.raw<unknown>()
let confirming = $state(false)
let deleting = $state(false)
/** Tell the issuer, in the confirmation; off whenever it opens. */
let notifyIssuer = $state(false)

function askToDelete() {
  notifyIssuer = false
  confirming = true
}

$effect(() => {
  let current = true
  credential = undefined
  exchanges = []
  error = undefined
  getWallet()
    .then((wallet) => Promise.all([wallet.credentials.get(id), exchangesOf(wallet, id)]))
    .then(([found, logged]) => {
      if (!current) return
      credential = found
      exchanges = logged
    })
    .catch((cause: unknown) => {
      if (current) error = cause
    })
  return () => {
    current = false
  }
})

const rows = $derived(credential ? claimRows(credential) : [])

async function remove() {
  deleting = true
  try {
    // core also deletes the logs of the issuances that stored it.
    const notification = await (await getWallet()).credentials.delete(id, { notifyIssuer })
    ondeleted(notification ? [notification] : [])
  } catch (cause) {
    error = cause
    confirming = false
  } finally {
    deleting = false
  }
}
</script>

{#snippet logAction()}
  {#if exchanges[0]}
    <a class="btn btn-lg btn-on-primary" href={links.log(exchanges[0].kind, exchanges[0].id)}>See the exchange log</a>
  {/if}
{/snippet}

<PageHero
  title={credential?.type ?? 'Credential'}
  description="One credential: its claims, and the credential as issued."
  actions={exchanges.length > 0 ? logAction : undefined}
/>

<section class="page-section" aria-labelledby="detail-title">
  <div class="container stack">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h2 class="section-intro-title" id="detail-title">Details</h2>
      </div>
    </header>

    {#if error}
      <ErrorAlert {error} ondismiss={() => (error = undefined)} />
    {/if}

    {#if credential}
      <dl class="kv">
        <div><dt>Format</dt><dd>{formatLabel(credential.format)}</dd></div>
        <div><dt>Issuer</dt><dd class="data cell-wrap">{credential.issuer ?? '—'}</dd></div>
        <div><dt>Issued</dt><dd class="data">{formatDateTime(credential.issuedAt)}</dd></div>
        <div><dt>Valid from</dt><dd class="data">{formatDateTime(credential.validFrom)}</dd></div>
        <div><dt>Expires</dt><dd class="data">{formatDateTime(credential.expiresAt)}</dd></div>
        <div><dt>Stored</dt><dd class="data">{formatDateTime(credential.storedAt)}</dd></div>
        <div><dt>Identifier</dt><dd class="data cell-wrap">{credential.id}</dd></div>
      </dl>

      <Encoded {credential} {rows} />

      <div class="stack">
        {#if confirming}
          <Alert variant="warning" title="Delete this credential?">
            {#if exchanges.length > 0}
              The wallet forgets it and the log of the issuance that stored it, for good. {issuerNotice(notifyIssuer)}
            {:else}
              The wallet forgets it for good. {issuerNotice(notifyIssuer)}
            {/if}
          </Alert>
          <NotifyIssuerSwitch bind:checked={notifyIssuer} disabled={deleting} />
          <div class="action-row">
            <button class="btn btn-md btn-destructive" type="button" disabled={deleting} onclick={remove}>
              {#if deleting}<Spinner />Deleting…{:else}Delete credential{/if}
            </button>
            <button class="btn btn-md btn-outline" type="button" disabled={deleting} onclick={() => (confirming = false)}>
              Cancel
            </button>
          </div>
        {:else}
          <div class="action-row">
            <button class="btn btn-md btn-outline" type="button" onclick={askToDelete}>Delete</button>
          </div>
        {/if}
      </div>
    {:else if !error}
      <p class="muted" role="status"><Spinner />Loading credential…</p>
    {/if}
  </div>
</section>
