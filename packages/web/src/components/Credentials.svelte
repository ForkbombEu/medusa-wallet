<script lang="ts">
import type { Credential } from '@medusa-wallet/core'
import { formatDate, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import ErrorAlert from './ErrorAlert.svelte'
import PageHero from './PageHero.svelte'

let { getWallet }: { getWallet: GetWallet } = $props()

let credentials = $state.raw<Credential[] | undefined>()
let error = $state.raw<unknown>()

$effect(() => {
  let current = true
  getWallet()
    .then((wallet) => wallet.credentials.list())
    .then((list) => {
      if (current) credentials = list
    })
    .catch((cause: unknown) => {
      if (current) error = cause
    })
  return () => {
    current = false
  }
})
</script>

<PageHero title="Credentials" description="The credentials this browser holds, as the issuers signed them.">
  {#snippet actions()}
    <a class="btn btn-lg btn-on-primary" href={links.receive}>Receive a credential</a>
  {/snippet}
</PageHero>

<section class="page-section" aria-labelledby="list-title">
  <div class="container stack">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h2 class="section-intro-title" id="list-title">Held credentials</h2>
        {#if credentials}<span class="count-chip" aria-label="{credentials.length} credentials">{credentials.length}</span>{/if}
      </div>
    </header>

    {#if error}
      <ErrorAlert {error} />
    {:else if credentials === undefined}
      <p class="muted" role="status">Loading credentials…</p>
    {:else if credentials.length === 0}
      <!-- DESIGN.md section 9: both empty-state illustrations are unusable (hitl-0004), so copy carries the state. -->
      <div class="empty-state">
        <h3 class="subsection-heading">No credentials yet</h3>
        <p class="muted">Receive one from an issuer and it shows up here.</p>
        <a class="btn btn-lg btn-primary" href={links.receive}>Receive a credential</a>
      </div>
    {:else}
      <div class="test-table-wrap">
        <table class="test-table">
          <caption class="sr-only">Held credentials</caption>
          <thead>
            <tr>
              <th scope="col">Type</th><th scope="col">Format</th><th scope="col">Issuer</th>
              <th scope="col">Issued</th><th scope="col">Expires</th>
            </tr>
          </thead>
          <tbody>
            {#each credentials as credential (credential.id)}
              <tr>
                <td class="test-name data"><a href={links.credential(credential.id)}>{credential.type}</a></td>
                <td>{formatLabel(credential.format)}</td>
                <td class="data cell-wrap">{credential.issuer ?? '—'}</td>
                <td class="data">{formatDate(credential.issuedAt ?? credential.storedAt)}</td>
                <td class="data">{formatDate(credential.expiresAt)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</section>
