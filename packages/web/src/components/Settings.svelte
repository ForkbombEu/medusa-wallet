<script lang="ts">
import { DEFAULT_PROXY_URL, proxyUrlProblem, type Settings } from '../lib/settings.js'
import Alert from './Alert.svelte'
import PageHero from './PageHero.svelte'

let { settings, onsave }: { settings: Settings; onsave: (next: Settings) => boolean } = $props()

// The form starts from the saved settings and edits its own copy until saved.
// svelte-ignore state_referenced_locally
let proxyUrl = $state(settings.proxyUrl)
// svelte-ignore state_referenced_locally
let allowInsecureHttp = $state(settings.allowInsecureHttp)
let status = $state<'saved' | 'unsaved' | undefined>()

const problem = $derived(proxyUrlProblem(proxyUrl))

function save(event: SubmitEvent) {
  event.preventDefault()
  if (problem) return
  status = onsave({ proxyUrl: proxyUrl.trim(), allowInsecureHttp }) ? 'saved' : 'unsaved'
}

function restoreDefaults() {
  proxyUrl = DEFAULT_PROXY_URL
  allowInsecureHttp = false
  status = undefined
}
</script>

<PageHero title="Settings" description="How this browser reaches issuers. Settings stay in this browser." />

<section class="page-section" aria-labelledby="network-title">
  <div class="container stack">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h2 class="section-intro-title" id="network-title">Network</h2>
      </div>
      <div class="section-intro-description">
        <p>Browsers block most cross-origin requests to issuers, so requests go through a CORS proxy.</p>
      </div>
    </header>

    <Alert variant="warning" title="The proxy sees everything">
      Every request, including access tokens and the credentials you receive, passes through the proxy. Use test data
      only, and a proxy you trust. Credentials are stored in this browser in clear.
    </Alert>

    <form class="stack" onsubmit={save}>
      <label class="form-field form-field-grow">
        <span class="subsection-heading">CORS proxy URL</span>
        <input
          name="proxyUrl"
          type="url"
          autocomplete="off"
          spellcheck="false"
          placeholder={DEFAULT_PROXY_URL}
          aria-invalid={problem ? 'true' : undefined}
          aria-describedby="proxy-help"
          bind:value={proxyUrl}
          oninput={() => (status = undefined)}
        />
      </label>
      <p class="muted" id="proxy-help">
        {problem ?? 'Requests are sent as <proxy>?url=<target>. Leave empty to send them directly.'}
      </p>

      <div class="featured-option">
        <label class="switch">
          <input type="checkbox" role="switch" name="allowInsecureHttp" bind:checked={allowInsecureHttp} onchange={() => (status = undefined)} />
          <span class="switch-track" aria-hidden="true"></span>
          <span class="featured-option-label">Allow insecure http</span>
        </label>
        <p class="featured-option-hint">Accepts plain-http issuer URLs, for a capture-wallet running on your machine.</p>
      </div>

      <div class="action-row">
        <button class="btn btn-lg btn-primary" type="submit" disabled={problem !== undefined}>Save</button>
        <button class="btn btn-lg btn-outline" type="button" onclick={restoreDefaults}>Restore defaults</button>
      </div>

      {#if status === 'saved'}
        <Alert variant="success" title="Settings saved">New requests use them straight away.</Alert>
      {:else if status === 'unsaved'}
        <Alert variant="warning" title="Settings not stored">
          This browser refused to store them, so they apply until you reload the page.
        </Alert>
      {/if}
    </form>
  </div>
</section>
