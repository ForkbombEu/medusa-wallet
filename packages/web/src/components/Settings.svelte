<script lang="ts">
import { type FederationTrustAnchor, type FetchedTrustAnchor, trustAnchorProblem } from '@medusa-wallet/core'
import { formatDateTime } from '../lib/format.js'
import {
  DEFAULT_PROXY_URL,
  DEFAULT_SETTINGS,
  isDefaultFederation,
  parseTrustAnchor,
  proxyUrlProblem,
  type Settings,
  trustAnchorInputProblem,
} from '../lib/settings.js'
import type { FetchAnchor } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'
import TrustAnchorKeys from './TrustAnchorKeys.svelte'

interface Props {
  settings: Settings
  onsave: (next: Settings) => boolean
  /** Fetches an anchor's keys through the wallet's fetch, for the user to check before adding them. */
  fetchAnchor: FetchAnchor
}

let { settings, onsave, fetchAnchor }: Props = $props()

// The form starts from the saved settings and edits its own copy until saved.
// svelte-ignore state_referenced_locally
let proxyUrl = $state(settings.proxyUrl)
// svelte-ignore state_referenced_locally
let allowInsecureHttp = $state(settings.allowInsecureHttp)
// svelte-ignore state_referenced_locally
let federation = $state(settings.federation)
// svelte-ignore state_referenced_locally
let trustAnchors = $state.raw<readonly FederationTrustAnchor[]>(settings.trustAnchors)
// svelte-ignore state_referenced_locally
let enforceStatus = $state(settings.enforceStatus)
let status = $state<'saved' | 'unsaved' | undefined>()

// The add form: an entity identifier and its JWKS, pasted or fetched.
let anchorId = $state('')
let anchorJwks = $state('')
let fetching = $state(false)
/** What Fetch keys found, while the form still holds it unedited. */
let fetched = $state.raw<FetchedTrustAnchor | undefined>()
let fetchError = $state<string | undefined>()

const problem = $derived(proxyUrlProblem(proxyUrl))
const anchorsProblem = $derived(
  trustAnchors.map((anchor) => trustAnchorProblem(anchor, { allowInsecureHttp })).find((reason) => reason),
)
const inputStarted = $derived(anchorId.trim() !== '' || anchorJwks.trim() !== '')
const inputProblem = $derived(
  inputStarted
    ? trustAnchorInputProblem(anchorId, anchorJwks, { allowInsecureHttp, anchors: trustAnchors })
    : undefined,
)
const candidate = $derived(
  inputStarted && !inputProblem
    ? parseTrustAnchor(anchorId, anchorJwks, { allowInsecureHttp, anchors: trustAnchors })
    : undefined,
)

// core's reasons start lowercase, or with a URL, which keeps its case.
const sentence = (text: string) =>
  `${/^https?:/.test(text) ? text : `${text.charAt(0).toUpperCase()}${text.slice(1)}`}.`

function edited() {
  status = undefined
}

function save(event: SubmitEvent) {
  event.preventDefault()
  if (problem || anchorsProblem) return
  status = onsave({ proxyUrl: proxyUrl.trim(), allowInsecureHttp, federation, trustAnchors, enforceStatus })
    ? 'saved'
    : 'unsaved'
}

function restoreFederation() {
  federation = DEFAULT_SETTINGS.federation
  trustAnchors = DEFAULT_SETTINGS.trustAnchors
  edited()
}

function restoreDefaults() {
  proxyUrl = DEFAULT_PROXY_URL
  allowInsecureHttp = DEFAULT_SETTINGS.allowInsecureHttp
  enforceStatus = DEFAULT_SETTINGS.enforceStatus
  restoreFederation()
}

function remove(entityId: string) {
  trustAnchors = trustAnchors.filter((anchor) => anchor.entityId !== entityId)
  edited()
}

function clearAddForm() {
  anchorId = ''
  anchorJwks = ''
  fetched = undefined
  fetchError = undefined
}

function add() {
  if (!candidate) return
  trustAnchors = [...trustAnchors, candidate]
  clearAddForm()
  edited()
}

async function fetchKeys() {
  fetching = true
  fetched = undefined
  fetchError = undefined
  try {
    const result = await fetchAnchor(anchorId, { proxyUrl, allowInsecureHttp })
    anchorJwks = JSON.stringify(result.anchor.jwks, null, 2)
    fetched = result
  } catch (error) {
    fetchError = sentence(error instanceof Error ? error.message : String(error))
  } finally {
    fetching = false
  }
}

// Enter in the add form fetches the keys rather than saving the settings.
function onAnchorIdKey(event: KeyboardEvent) {
  if (event.key !== 'Enter') return
  event.preventDefault()
  if (!fetching && anchorId.trim() !== '') void fetchKeys()
}
</script>

<PageHero
  title="Settings"
  description="How this browser reaches issuers, which federation it trusts, and what it does with a credential's status. Settings stay in this browser."
/>

<form onsubmit={save}>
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
          oninput={edited}
        />
      </label>
      <p class="muted" id="proxy-help">
        {problem ?? 'Requests are sent as <proxy>?url=<target>. Leave empty to send them directly.'}
      </p>

      <div class="featured-option">
        <label class="switch">
          <input type="checkbox" role="switch" name="allowInsecureHttp" bind:checked={allowInsecureHttp} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span class="featured-option-label">Allow insecure http</span>
        </label>
        <p class="featured-option-hint">Accepts plain-http issuer URLs, for a capture-wallet running on your machine.</p>
      </div>
    </div>
  </section>

  <section class="page-section page-section-white" aria-labelledby="federation-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="federation-title">Federation</h2>
          <span class="count-chip" aria-label="{trustAnchors.length} trust {trustAnchors.length === 1 ? 'anchor' : 'anchors'}">{trustAnchors.length}</span>
        </div>
        <div class="section-intro-description">
          <p>
            On every issuance the wallet resolves the issuer's OpenID Federation trust chain to one of these trust
            anchors and reports what it finds. It never refuses an issuer for it.
          </p>
        </div>
      </header>

      <div class="featured-option">
        <label class="switch">
          <input type="checkbox" role="switch" name="federation" bind:checked={federation} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span class="featured-option-label">Check issuer trust</span>
        </label>
        <p class="featured-option-hint">
          {federation
            ? "Each issuance resolves the issuer's trust chain to the anchors below, report only."
            : 'Off: the wallet sends no federation request and reports no issuer trust.'}
        </p>
      </div>

      <h3 class="subsection-heading">Trust anchors</h3>
      {#if trustAnchors.length === 0}
        <Alert variant="info" title="No trust anchors">
          The wallet checks no issuer until you add an anchor or restore the default federation.
        </Alert>
      {:else}
        <div class="test-table-wrap">
          <table class="test-table">
            <caption class="sr-only">Trust anchors</caption>
            <thead>
              <tr>
                <th scope="col">Entity identifier</th><th scope="col">Pinned keys</th>
                <th scope="col"><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {#each trustAnchors as anchor (anchor.entityId)}
                <tr>
                  <td class="data cell-wrap">{anchor.entityId}</td>
                  <td class="cell-wrap"><TrustAnchorKeys keys={anchor.jwks.keys} /></td>
                  <td class="cell-fit">
                    <button class="btn btn-sm btn-outline" type="button" aria-label="Remove {anchor.entityId}" onclick={() => remove(anchor.entityId)}>
                      Remove
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      {#if anchorsProblem}
        <Alert variant="warning" title="A trust anchor is not usable">{sentence(anchorsProblem)} Remove it, or allow insecure http, to save.</Alert>
      {/if}
      {#if !federation || !isDefaultFederation(trustAnchors)}
        <div class="action-row">
          <button class="btn btn-lg btn-outline" type="button" onclick={restoreFederation}>Restore default</button>
        </div>
      {/if}

      <h3 class="subsection-heading">Add a trust anchor</h3>
      <div class="form-row">
        <label class="form-field form-field-grow">
          <span class="subsection-heading">Entity identifier</span>
          <input
            name="anchorId"
            type="url"
            autocomplete="off"
            spellcheck="false"
            placeholder="https://federation.example"
            bind:value={anchorId}
            oninput={() => (fetched = undefined)}
            onkeydown={onAnchorIdKey}
          />
        </label>
        <button class="btn btn-lg btn-outline" type="button" disabled={fetching || anchorId.trim() === ''} onclick={fetchKeys}>
          {#if fetching}<Spinner />Fetching…{:else}Fetch keys{/if}
        </button>
      </div>
      <label class="form-field">
        <span class="subsection-heading">JWKS</span>
        <textarea
          name="anchorJwks"
          rows="6"
          spellcheck="false"
          autocomplete="off"
          placeholder={'{ "keys": [ … ] }'}
          aria-invalid={inputProblem ? 'true' : undefined}
          aria-describedby="anchor-help"
          bind:value={anchorJwks}
          oninput={() => (fetched = undefined)}
        ></textarea>
      </label>
      <p class="muted" id="anchor-help">
        {inputProblem ??
          "The anchor's public keys: paste them from the federation's operator, or fetch them from the anchor's Entity Configuration and check them."}
      </p>

      {#if fetchError}
        <Alert variant="destructive" title="The keys could not be fetched" ondismiss={() => (fetchError = undefined)}>
          {fetchError}
        </Alert>
      {/if}
      {#if fetched && candidate}
        <Alert variant="info" title="Check these keys before you add them">
          The anchor's Entity Configuration lists them and is signed by one of them; it was issued
          {formatDateTime(new Date(fetched.issuedAt))} and expires {formatDateTime(new Date(fetched.expiresAt))}. Anyone
          could have answered the request: compare each SHA-256 thumbprint with the one the federation's operator
          publishes.
        </Alert>
      {/if}
      {#if candidate}
        <div class="stack-tight">
          <p class="subsection-heading">Keys to pin</p>
          <TrustAnchorKeys keys={candidate.jwks.keys} />
        </div>
      {/if}
      <div class="action-row">
        <button class="btn btn-lg btn-outline" type="button" disabled={!candidate} onclick={add}>Add</button>
        {#if inputStarted}
          <button class="btn btn-lg btn-ghost" type="button" onclick={clearAddForm}>Clear</button>
        {/if}
      </div>
    </div>
  </section>

  <section class="page-section" aria-labelledby="credential-status-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="credential-status-title">Credential status</h2>
        </div>
        <div class="section-intro-description">
          <p>
            On every issuance the wallet checks the Token Status List of each credential that points at one, before
            storing it, and again whenever you check a credential's status.
          </p>
        </div>
      </header>

      <div class="featured-option">
        <label class="switch">
          <input type="checkbox" role="switch" name="enforceStatus" bind:checked={enforceStatus} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span class="featured-option-label">Enforce credential status</span>
        </label>
        <p class="featured-option-hint">
          {enforceStatus
            ? 'On: a credential whose status is not Valid, or whose status list breaks a MUST of the draft or cannot be read, is refused and nothing is stored; a check fails the same way. Other problems stay warnings.'
            : 'Off: every status problem is a warning, and the credential is stored all the same.'}
        </p>
      </div>
    </div>
  </section>

  <section class="page-section" aria-label="Save the settings">
    <div class="container stack">
      <div class="action-row">
        <button class="btn btn-lg btn-primary" type="submit" disabled={problem !== undefined || anchorsProblem !== undefined}>Save</button>
        <button class="btn btn-lg btn-outline" type="button" onclick={restoreDefaults}>Restore defaults</button>
      </div>

      {#if status === 'saved'}
        <Alert variant="success" title="Settings saved">New requests use them straight away.</Alert>
      {:else if status === 'unsaved'}
        <Alert variant="warning" title="Settings not stored">
          This browser refused to store them, so they apply until you reload the page.
        </Alert>
      {/if}
    </div>
  </section>
</form>
