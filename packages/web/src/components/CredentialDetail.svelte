<script lang="ts">
import type { Credential } from '@medusa-wallet/core'
import { toJson } from '../lib/errors.js'
import { flattenClaims, formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ClaimValue from './ClaimValue.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import JsonView from './JsonView.svelte'
import PageHero from './PageHero.svelte'

let { id, getWallet, ondeleted }: { id: string; getWallet: GetWallet; ondeleted: () => void } = $props()

let credential = $state.raw<Credential | undefined>()
let error = $state.raw<unknown>()
let confirming = $state(false)
let deleting = $state(false)
let tab = $state<'claims' | 'json'>('claims')
// Raw JSON (and the highlighter behind it) is built the first time the tab opens.
let jsonOpened = $state(false)
$effect(() => {
  if (tab === 'json') jsonOpened = true
})

const tabs = [
  { name: 'claims', label: 'Claims' },
  { name: 'json', label: 'Raw JSON' },
] as const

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

const rows = $derived(credential ? flattenClaims(credential.claims) : [])
const json = $derived(credential ? toJson(credential) : '')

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

function moveTab(event: KeyboardEvent) {
  if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return
  event.preventDefault()
  tab = tab === 'claims' ? 'json' : 'claims'
  document.getElementById(`tab-${tab}`)?.focus()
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

      <div>
        <div class="tabs" role="tablist" aria-label="Credential views" tabindex="-1" onkeydown={moveTab}>
          {#each tabs as item (item.name)}
            <button
              class="tab-btn"
              type="button"
              role="tab"
              id="tab-{item.name}"
              aria-selected={tab === item.name}
              aria-controls="panel-{item.name}"
              tabindex={tab === item.name ? 0 : -1}
              onclick={() => (tab = item.name)}>{item.label}</button
            >
          {/each}
        </div>
        <div role="tabpanel" id="panel-claims" aria-labelledby="tab-claims" hidden={tab !== 'claims'}>
          {#if rows.length === 0}
            <p class="muted">The credential carries no claims.</p>
          {:else}
            <div class="test-table-wrap">
              <table class="test-table">
                <caption class="sr-only">Claims</caption>
                <thead><tr><th scope="col">Claim</th><th scope="col">Value</th></tr></thead>
                <tbody>
                  {#each rows as row (row.path)}
                    <tr><td class="data">{row.path}</td><td class="cell-wrap"><ClaimValue {row} /></td></tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </div>
        <div role="tabpanel" id="panel-json" aria-labelledby="tab-json" hidden={tab !== 'json'}>
          {#if jsonOpened}<JsonView text={json} label="Credential as JSON" />{/if}
        </div>
      </div>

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
