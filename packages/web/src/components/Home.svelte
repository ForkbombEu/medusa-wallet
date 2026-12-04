<script lang="ts">
import type { Credential, Exchange } from '@medusa-wallet/core'
import { issuanceRows } from '../lib/exchanges.js'
import { type HomeTab, links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import ErrorAlert from './ErrorAlert.svelte'
import Issuances from './Issuances.svelte'
import PageHero from './PageHero.svelte'

let { tab, getWallet }: { tab: HomeTab; getWallet: GetWallet } = $props()

let exchanges = $state.raw<Exchange[] | undefined>()
let credentials = $state.raw<Credential[] | undefined>()
let error = $state.raw<unknown>()
let version = $state(0)

$effect(() => {
  let current = true
  void version
  getWallet()
    .then((wallet) => Promise.all([wallet.exchanges.list(), wallet.credentials.list()]))
    .then(([loggedExchanges, heldCredentials]) => {
      if (!current) return
      exchanges = loggedExchanges
      credentials = heldCredentials
    })
    .catch((cause: unknown) => {
      if (current) error = cause
    })
  return () => {
    current = false
  }
})

const rows = $derived(exchanges && credentials ? issuanceRows(exchanges, credentials) : undefined)
const verifications = $derived(exchanges?.filter((exchange) => exchange.kind === 'verification'))

const tabs = [
  { id: 'issuances', label: 'Issuances', href: links.issuances },
  { id: 'verifications', label: 'Verifications', href: links.verifications },
] as const
const buttons: HTMLButtonElement[] = []

function count(id: HomeTab): number | undefined {
  return id === 'issuances' ? rows?.length : verifications?.length
}

// WAI-ARIA tabs: arrows move between the tabs and select them; each tab is a route, so it can be linked.
function onkeydown(event: KeyboardEvent) {
  const index = tabs.findIndex((item) => item.id === tab)
  const moves: Record<string, number> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }
  const target = moves[event.key]
  if (target === undefined) return
  event.preventDefault()
  const next = (target + tabs.length) % tabs.length
  location.hash = tabs[next]?.href ?? links.issuances
  buttons[next]?.focus()
}
</script>

<PageHero
  title="Get a credential or verify it"
  description="Receive credentials from any OpenID4VCI issuer, take each one apart, and keep every request and answer of the exchange, failures included."
>
  {#snippet actions()}
    <a class="btn btn-lg btn-on-primary" href={links.receive}>Receive a credential</a>
    <button class="btn btn-lg btn-outline-on-primary" type="button" disabled aria-describedby="verify-soon">Verify</button>
  {/snippet}
  {#snippet meta()}
    <span id="verify-soon">Verifying with OpenID4VP is coming soon.</span>
  {/snippet}
  {#snippet flow()}
    <li class="hero-flow-issuer">
      <span class="hero-flow-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <line x1="3" x2="21" y1="22" y2="22" /><line x1="6" x2="6" y1="18" y2="11" /><line x1="10" x2="10" y1="18" y2="11" />
          <line x1="14" x2="14" y1="18" y2="11" /><line x1="18" x2="18" y1="18" y2="11" /><polygon points="12 2 20 7 4 7" />
        </svg>
      </span>
      <div>
        <p class="hero-flow-title">Credential offer</p>
        <p class="hero-flow-detail">OID4VCI · pre-authorized code · tx_code</p>
      </div>
    </li>
    <li class="hero-flow-credential">
      <span class="hero-flow-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1-4.78-4.77 4 4 0 0 1 0-6.76Z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      </span>
      <div>
        <p class="hero-flow-title">Credential, taken apart</p>
        <p class="hero-flow-detail">SD-JWT VC · mDoc · digests checked</p>
      </div>
    </li>
    <li class="hero-flow-wallet">
      <span class="hero-flow-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" /><path d="M14 2v4a2 2 0 0 0 2 2h4" />
          <path d="M10 9H8" /><path d="M16 13H8" /><path d="M16 17H8" />
        </svg>
      </span>
      <div>
        <p class="hero-flow-title">Exchange log</p>
        <p class="hero-flow-detail">Every request and answer · in steps</p>
      </div>
    </li>
  {/snippet}
  {#snippet facts()}
    <div><dt>Receives</dt><dd>OpenID4VCI 1.0</dd></div>
    <div><dt>Formats</dt><dd>SD-JWT VC · mDoc</dd></div>
    <div><dt>Keeps</dt><dd>This browser, in clear: test data only</dd></div>
    <div><dt>Issuer calls</dt><dd>Through a CORS proxy, set in <a href={links.settings}>Settings</a></dd></div>
  {/snippet}
</PageHero>

<section class="page-section" aria-labelledby="exchanges-title">
  <div class="container stack">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h2 class="section-intro-title" id="exchanges-title">Exchanges</h2>
      </div>
      <div class="section-intro-description">
        <p>
          Every exchange with an issuer or a verifier, failed ones included. Open a log to see what was sent and what
          came back.
        </p>
      </div>
    </header>

    <div class="tabs" role="tablist" aria-label="Exchanges">
      {#each tabs as item, index (item.id)}
        <button
          bind:this={buttons[index]}
          class="tab-btn"
          type="button"
          role="tab"
          id="tab-{item.id}"
          aria-selected={tab === item.id}
          aria-controls="panel-{item.id}"
          tabindex={tab === item.id ? 0 : -1}
          onclick={() => (location.hash = item.href)}
          {onkeydown}
        >
          {item.label}{#if count(item.id) !== undefined}<span class="count-chip">{count(item.id)}</span>{/if}
        </button>
      {/each}
    </div>

    {#if error}
      <ErrorAlert {error} />
    {/if}

    <div role="tabpanel" id="panel-issuances" aria-labelledby="tab-issuances" hidden={tab !== 'issuances'}>
      {#if rows}
        <Issuances {rows} {getWallet} onchange={() => version++} />
      {:else if !error}
        <p class="muted" role="status">Loading issuances…</p>
      {/if}
    </div>

    <div role="tabpanel" id="panel-verifications" aria-labelledby="tab-verifications" hidden={tab !== 'verifications'}>
      <!-- DESIGN.md section 9: both empty-state illustrations are unusable (hitl-0004), so copy carries the state. -->
      <div class="empty-state">
        <h3 class="subsection-heading">No verifications yet</h3>
        <p class="muted">
          Presenting credentials to a verifier with OpenID4VP is coming. Its log will show here, request by request.
        </p>
        <a class="btn btn-lg btn-primary" href={links.receive}>Receive a credential</a>
      </div>
    </div>
  </div>
</section>
