<script lang="ts">
import type { Snippet } from 'svelte'
import markUrl from '../../../../brand/logos/credimi_logo.svg?url'
import wordmarkWhiteUrl from '../../../../brand/logos/credimi_logo-transp_white.svg?url'
import { links, type Route } from '../lib/route.js'

let { route, children }: { route: Route; children: Snippet } = $props()

// Home holds the issuances and verifications tabs, so the pages they lead to keep it current.
const current = $derived(
  route.name === 'receive' || route.name === 'verify' || route.name === 'settings' ? route.name : 'home',
)
const nav = [
  { name: 'home', label: 'Home', href: links.home },
  { name: 'receive', label: 'Issuance', href: links.receive },
  { name: 'verify', label: 'Verification', href: links.verify },
  { name: 'settings', label: 'Settings', href: links.settings },
] as const
</script>

<a class="skip-link" href="#main">Skip to content</a>

<div class="extras-strip">
  <p>
    <img src={markUrl} alt="" width="16" height="16" />
    This app is part of <strong>Credimi Extras</strong>. Automate all your EUDI testing with
    <a href="https://credimi.io" target="_blank" rel="noopener">Credimi</a>
  </p>
</div>

<header class="topbar">
  <div class="topbar-inner">
    <a class="topbar-brand" href={links.home}>
      <img class="topbar-logo" src={markUrl} alt="Credimi" />
      <span class="topbar-project-title">Medusa wallet</span>
    </a>
    <nav aria-label="Main">
      <ul class="topbar-nav">
        {#each nav as item (item.name)}
          <li><a href={item.href} aria-current={current === item.name ? 'page' : undefined}>{item.label}</a></li>
        {/each}
      </ul>
    </nav>
  </div>
</header>

<main id="main" tabindex="-1">
  {@render children()}
</main>

<footer class="footer">
  <div class="footer-inner">
    <div class="footer-content">
      <div class="footer-brand">
        <p>
          Medusa wallet is a test wallet for EUDI credential issuers. It keeps its data and every exchange it logs in
          this browser, in clear: use test data only.
        </p>
      </div>
    </div>
  </div>
  <div class="footer-sub-bar">
    <p>Proudly developed by <a href="https://forkbomb.solutions/" target="_blank" rel="noopener">ForkBomb BV</a></p>
  </div>
  <div class="footer-sub-bar extras-strip-footer">
    <p>
      This app is part of <strong>Credimi Extras</strong>. Automate all your EUDI testing with
      <a href="https://credimi.io" target="_blank" rel="noopener"><img src={wordmarkWhiteUrl} alt="Credimi" height="16" /></a>
    </p>
  </div>
</footer>
