<script lang="ts">
import type { Credential } from '@medusa-wallet/core'
import { claimRows, formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import Encoded from './Encoded.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import PageHero from './PageHero.svelte'

let { id, getWallet, ondeleted }: { id: string; getWallet: GetWallet; ondeleted: () => void } = $props()

let credential = $state.raw<Credential | undefined>()
let error = $state.raw<unknown>()
let confirming = $state(false)
let deleting = $state(false)

$effect(() => {
  let current = true
  credential = undefined
  error = undefined
  getWallet()
    .then((wallet) => wallet.credentials.get(id))
    .then((found) => {
      if (current) credential = found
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
    await (await getWallet()).credentials.delete(id)
    ondeleted()
  } catch (cause) {
    error = cause
    confirming = false
  } finally {
    deleting = false
  }
}
</script>

<PageHero title={credential?.type ?? 'Credential'} description="One credential: its claims, and the credential as issued.">
  {#snippet actions()}
    <a class="btn btn-lg btn-outline-on-primary" href={links.credentials}>Back to credentials</a>
  {/snippet}
</PageHero>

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
            The wallet forgets it for good. The issuer is not told.
          </Alert>
          <div class="action-row">
            <button class="btn btn-md btn-destructive" type="button" disabled={deleting} onclick={remove}>
              {deleting ? 'Deleting…' : 'Delete credential'}
            </button>
            <button class="btn btn-md btn-outline" type="button" disabled={deleting} onclick={() => (confirming = false)}>
              Cancel
            </button>
          </div>
        {:else}
          <div class="action-row">
            <button class="btn btn-md btn-outline" type="button" onclick={() => (confirming = true)}>Delete</button>
          </div>
        {/if}
      </div>
    {:else if !error}
      <p class="muted" role="status">Loading credential…</p>
    {/if}
  </div>
</section>
