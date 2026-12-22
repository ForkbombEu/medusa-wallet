<script lang="ts">
import {
  type FederationTrustAnchor,
  type FetchedTrustAnchor,
  FINDING_SEVERITIES,
  type FindingSeverity,
  STRICT_AREAS,
  type StrictArea,
  trustAnchorProblem,
  type VerifierAttester,
  walletProviderUrlProblem,
} from '@medusa-wallet/core'
import type { DeploymentAttester, ReadDeploymentAttester } from '../lib/deployment-attester.js'
import { AREA_LABELS, SEVERITY_LABELS } from '../lib/findings.js'
import { formatDateTime } from '../lib/format.js'
import {
  DEFAULT_PROXY_URL,
  DEFAULT_SETTINGS,
  isDefaultFederation,
  parseScopes,
  parseTrustAnchor,
  proxyUrlProblem,
  type Settings,
  scopesProblem,
  scopesText,
  trustAnchorInputProblem,
} from '../lib/settings.js'
import type { FetchAnchor } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import CertificateTrustAnchors from './CertificateTrustAnchors.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'
import TrustAnchorKeys from './TrustAnchorKeys.svelte'
import VerifierAttesters from './VerifierAttesters.svelte'
import VerifierTrustedClientIds from './VerifierTrustedClientIds.svelte'
import WalletProviders from './WalletProviders.svelte'

interface Props {
  settings: Settings
  onsave: (next: Settings) => boolean
  /** Fetches an anchor's keys through the wallet's fetch, for the user to check before adding them. */
  fetchAnchor: FetchAnchor
  /** Reads the key attester this deployment serves. */
  readAttester: ReadDeploymentAttester
}

let { settings, onsave, fetchAnchor, readAttester }: Props = $props()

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
let issuerTrustAnchors = $state.raw<readonly string[]>(settings.issuerTrustAnchors)
// svelte-ignore state_referenced_locally
let verifierTrustAnchors = $state.raw<readonly string[]>(settings.verifierTrustAnchors)
// svelte-ignore state_referenced_locally
let verifierTrustedClientIds = $state.raw<readonly string[]>(settings.verifierTrustedClientIds)
// svelte-ignore state_referenced_locally
let verifierAttesters = $state.raw<readonly VerifierAttester[]>(settings.verifierAttesters)
// svelte-ignore state_referenced_locally
let walletProviders = $state.raw<readonly string[]>(settings.walletProviders)
// svelte-ignore state_referenced_locally
let walletProvider = $state<string | null>(settings.walletProvider)
// svelte-ignore state_referenced_locally
let findingsLevel = $state<FindingSeverity>(settings.findingsLevel)
// svelte-ignore state_referenced_locally
let strict = $state(settings.strict)
// svelte-ignore state_referenced_locally
let strictAreas = $state<StrictArea[]>([...settings.strictAreas])
// svelte-ignore state_referenced_locally
let requestUriPost = $state({ ...settings.requestUriPost })
// svelte-ignore state_referenced_locally
let scopes = $state(scopesText(settings.scopes))
let deploymentAttester = $state.raw<DeploymentAttester | undefined>()
$effect(() => {
  void readAttester().then((attester) => {
    deploymentAttester = attester
  })
})
let status = $state<'saved' | 'unsaved' | undefined>()

// The add form: an entity identifier and its JWKS, pasted or fetched.
let anchorId = $state('')
let anchorJwks = $state('')
let fetching = $state(false)
/** What Fetch keys found, while the form still holds it unedited. */
let fetched = $state.raw<FetchedTrustAnchor | undefined>()
let fetchError = $state<string | undefined>()

const problem = $derived(proxyUrlProblem(proxyUrl))
const scopesError = $derived(scopesProblem(scopes))
const anchorsProblem = $derived(
  trustAnchors.map((anchor) => trustAnchorProblem(anchor, { allowInsecureHttp })).find((reason) => reason),
)
const providersProblem = $derived(
  walletProviders.map((url) => walletProviderUrlProblem(url, { allowInsecureHttp })).find((reason) => reason),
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
  if (problem || anchorsProblem || providersProblem || scopesError) return
  status = onsave({
    proxyUrl: proxyUrl.trim(),
    allowInsecureHttp,
    federation,
    trustAnchors,
    issuerTrustAnchors,
    verifierTrustAnchors,
    verifierTrustedClientIds,
    verifierAttesters,
    walletProviders,
    walletProvider,
    findingsLevel,
    strict,
    strictAreas: STRICT_AREAS.filter((area) => strictAreas.includes(area)),
    requestUriPost: { ...requestUriPost },
    scopes: parseScopes(scopes),
  })
    ? 'saved'
    : 'unsaved'
}

const LEVEL_HINTS: Record<FindingSeverity, string> = {
  info: 'Every finding, notable facts included (a trusted issuer, a status list signed by another key).',
  warning: 'Warnings and errors: what breaks a SHOULD or looks suspicious, and what breaks a MUST.',
  error: 'Errors only: what breaks a MUST of the specification.',
}

function restoreFederation() {
  federation = DEFAULT_SETTINGS.federation
  trustAnchors = DEFAULT_SETTINGS.trustAnchors
  edited()
}

function restoreDefaults() {
  proxyUrl = DEFAULT_PROXY_URL
  allowInsecureHttp = DEFAULT_SETTINGS.allowInsecureHttp
  findingsLevel = DEFAULT_SETTINGS.findingsLevel
  strict = DEFAULT_SETTINGS.strict
  strictAreas = [...DEFAULT_SETTINGS.strictAreas]
  requestUriPost = { ...DEFAULT_SETTINGS.requestUriPost }
  scopes = scopesText(DEFAULT_SETTINGS.scopes)
  issuerTrustAnchors = DEFAULT_SETTINGS.issuerTrustAnchors
  verifierTrustAnchors = DEFAULT_SETTINGS.verifierTrustAnchors
  verifierTrustedClientIds = DEFAULT_SETTINGS.verifierTrustedClientIds
  verifierAttesters = DEFAULT_SETTINGS.verifierAttesters
  walletProviders = DEFAULT_SETTINGS.walletProviders
  walletProvider = DEFAULT_SETTINGS.walletProvider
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

  <section class="page-section" aria-labelledby="findings-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="findings-title">Findings</h2>
        </div>
        <div class="section-intro-description">
          <p>
            What the wallet notices about issuers, verifiers and status lists, each with its code and the specification
            it cites. Every finding is kept in the exchange log; here you choose which ones the pages show, and whether
            an error stops the flow.
          </p>
        </div>
      </header>

      <div class="featured-option">
        <label class="switch">
          <input type="checkbox" role="switch" name="strict" bind:checked={strict} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span class="featured-option-label">Strict mode</span>
        </label>
        <p class="featured-option-hint">
          {strict
            ? 'On: an error finding in one of the areas below refuses the flow, as the protocol has it fail: nothing is stored, the issuer hears credential_failure, a verifier gets no answer. Warnings never refuse.'
            : 'Off: every finding is reported, and no flow stops for one.'}
        </p>
      </div>

      <div class="form-field" role="group" aria-labelledby="strict-areas-label">
        <span class="subsection-heading" id="strict-areas-label">Strict mode applies to</span>
        {#each STRICT_AREAS as area (area)}
          <label class="switch">
            <input type="checkbox" role="switch" name="strictArea" value={area} bind:group={strictAreas} onchange={edited} />
            <span class="switch-track" aria-hidden="true"></span>
            <span>{AREA_LABELS[area]}</span>
          </label>
        {/each}
      </div>

      <div class="form-field">
        <span class="subsection-heading" id="findings-level-label">Findings shown</span>
        <div class="segmented" role="radiogroup" aria-labelledby="findings-level-label" aria-describedby="findings-level-help">
          {#each FINDING_SEVERITIES as level (level)}
            <label>
              <input type="radio" name="findingsLevel" value={level} bind:group={findingsLevel} onchange={edited} />
              <span>{SEVERITY_LABELS[level]}</span>
            </label>
          {/each}
        </div>
      </div>
      <p class="muted" id="findings-level-help">{LEVEL_HINTS[findingsLevel]}</p>
    </div>
  </section>

  <section class="page-section page-section-white" aria-labelledby="request-uri-post-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="request-uri-post-title">Request URI POST</h2>
        </div>
        <div class="section-intro-description">
          <p>
            What the wallet sends a verifier that asks for its request with <span class="data">request_uri_method=post</span>
            (OpenID4VP 1.0 §5.10.1). Keep everything on; turn a part off only to test how a verifier copes without it.
          </p>
        </div>
      </header>

      <div class="form-field" role="group" aria-labelledby="request-uri-post-label">
        <span class="subsection-heading" id="request-uri-post-label">Send</span>
        <label class="switch">
          <input type="checkbox" role="switch" name="walletMetadata" bind:checked={requestUriPost.walletMetadata} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span>wallet_metadata: the formats and algorithms the wallet supports</span>
        </label>
        <label class="switch">
          <input type="checkbox" role="switch" name="encryption" bind:checked={requestUriPost.encryption} disabled={!requestUriPost.walletMetadata} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span>An encryption key in wallet_metadata, for an encrypted Request Object</span>
        </label>
        <label class="switch">
          <input type="checkbox" role="switch" name="walletNonce" bind:checked={requestUriPost.walletNonce} onchange={edited} />
          <span class="switch-track" aria-hidden="true"></span>
          <span>wallet_nonce, checked when the Request Object comes back</span>
        </label>
      </div>
    </div>
  </section>

  <section class="page-section" aria-labelledby="issuer-trust-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="issuer-trust-title">Issuer trust</h2>
          <span class="count-chip" aria-label="{issuerTrustAnchors.length} issuer trust {issuerTrustAnchors.length === 1 ? 'anchor' : 'anchors'}">{issuerTrustAnchors.length}</span>
        </div>
        <div class="section-intro-description">
          <p>
            The wallet verifies every credential it receives against the certificate chain the credential carries, so
            it receives from any issuer. With anchors here, it also reports whether that chain reaches one of them,
            apart from verifiers: a chain that reaches none is a warning, and the credential is stored all the same,
            strict mode included.
          </p>
        </div>
      </header>
      <CertificateTrustAnchors party="issuer" bind:anchors={issuerTrustAnchors} onchange={edited} />
    </div>
  </section>

  <section class="page-section page-section-white" aria-labelledby="verifier-trust-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="verifier-trust-title">Verifier trust</h2>
          <span class="count-chip" aria-label="{verifierTrustAnchors.length} verifier trust {verifierTrustAnchors.length === 1 ? 'anchor' : 'anchors'}, {verifierTrustedClientIds.length} trusted client {verifierTrustedClientIds.length === 1 ? 'id' : 'ids'}, {verifierAttesters.length} verifier {verifierAttesters.length === 1 ? 'attester' : 'attesters'}">{verifierTrustAnchors.length + verifierTrustedClientIds.length + verifierAttesters.length}</span>
        </div>
        <div class="section-intro-description">
          <p>
            On every presentation request the wallet checks the certificate chain the request, or its verifier
            attestation, is signed with against these anchors, apart from issuers, and reports what it finds; without
            anchors an x509 request's chain cannot be validated, and with anchors it must reach one of them: an error
            otherwise (OpenID4VP 1.0 §5.9.3). A verifier attestation from one of the verifier attesters is checked with that attester's keys instead. A verifier in an OpenID Federation is
            checked against the federation's anchors above. A verifier whose request authenticates one of the trusted
            client identifiers is trusted by it (OpenID4VP 1.0 §5.9.3); an x509_san_dns or verifier_attestation one
            counts only when an anchor, or an attester's keys, vouch for its certificate or attestation. It refuses a
            verifier only in strict mode for trust.
          </p>
        </div>
      </header>
      <CertificateTrustAnchors party="verifier" bind:anchors={verifierTrustAnchors} onchange={edited} />
      <VerifierTrustedClientIds bind:clientIds={verifierTrustedClientIds} onchange={edited} />
      <VerifierAttesters bind:attesters={verifierAttesters} onchange={edited} />
    </div>
  </section>

  <section class="page-section" aria-labelledby="key-attestation-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="key-attestation-title">Key attestation</h2>
          <span class="count-chip" aria-label="{walletProviders.length} wallet {walletProviders.length === 1 ? 'provider' : 'providers'}">{walletProviders.length}</span>
        </div>
        <div class="section-intro-description">
          <p>
            Some issuers require proof that a wallet provider vouches for the key a credential is bound to (OpenID4VCI
            1.0 Appendix D). Choose who signs it, to see how an issuer reacts. The key is created in this browser and
            its private part never leaves it, whoever attests it; a provider receives the public key.
          </p>
        </div>
      </header>
      <WalletProviders bind:providers={walletProviders} bind:provider={walletProvider} {deploymentAttester} {allowInsecureHttp} onchange={edited} />
      {#if providersProblem}
        <Alert variant="warning" title="A wallet provider is not usable">{sentence(providersProblem)} Remove it, or allow insecure http, to save.</Alert>
      {/if}
    </div>
  </section>

  <section class="page-section page-section-white" aria-labelledby="presentation-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="presentation-title">Presentation</h2>
        </div>
        <div class="section-intro-description">
          <p>
            A verifier may ask by scope instead of sending a DCQL query (OpenID4VP 1.0 §5.5). Map each scope to the
            DCQL query the wallet answers it with; a request whose scope is not here fails as invalid_scope.
          </p>
        </div>
      </header>

      <label class="form-field">
        <span class="subsection-heading">Scopes</span>
        <textarea
          name="scopes"
          rows="6"
          spellcheck="false"
          autocomplete="off"
          placeholder={'{ "pid": { "credentials": [ … ] } }'}
          aria-describedby="scopes-help"
          aria-invalid={scopesError !== undefined}
          bind:value={scopes}
          oninput={edited}
        ></textarea>
      </label>
      {#if scopesError}
        <p class="error-message" role="alert">{scopesError}</p>
      {:else}
        <p class="muted" id="scopes-help">JSON, each whole scope value to one DCQL query. Empty: no scope is known.</p>
      {/if}
    </div>
  </section>

  <section class="page-section" aria-label="Save the settings">
    <div class="container stack">
      <div class="action-row">
        <button class="btn btn-lg btn-primary" type="submit" disabled={problem !== undefined || anchorsProblem !== undefined || providersProblem !== undefined || scopesError !== undefined}>Save</button>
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
