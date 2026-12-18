<script lang="ts">
import {
  type Credential,
  type Finding,
  type FindingSeverity,
  IssuanceError,
  type IssuerTrust as IssuerTrustResult,
  OfferResolutionError,
  type ProofType,
  type ResolvedOffer,
  TxCodeRequiredError,
  type TxCodeSpec,
} from '@medusa-wallet/core'
import {
  callbackUri,
  chooseFlow,
  clearPendingAuthorization,
  loadPendingAuthorization,
  savePendingAuthorization,
} from '../lib/authorization.js'
import { formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import Findings from './Findings.svelte'
import IssuerTrust from './IssuerTrust.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'

interface Props {
  getWallet: GetWallet
  proxyUrl: string
  /** The URL the authorization server sent the browser back to, when the callback page opened the app. */
  redirectUrl?: string | undefined
  /** Called once `redirectUrl` is taken, so it is not completed twice. */
  onredirecthandled?: () => void
  /** Leaves the app for the issuer's login; replaced in tests. */
  navigate?: (url: string) => void
  /** Keeps the pending login between the two steps; sessionStorage unless replaced. */
  storage?: Storage | undefined
  /** The least severe finding shown (Settings). */
  findingsLevel?: FindingSeverity
}

let {
  getWallet,
  proxyUrl,
  redirectUrl,
  onredirecthandled,
  navigate = (url) => location.assign(url),
  storage,
  findingsLevel = 'warning',
}: Props = $props()

let offerText = $state('')
/** The resolved offer, kept while the credentials to request or a transaction code are asked for. */
let offer = $state.raw<ResolvedOffer | undefined>()
/** The offer lists several credential configurations: Advanced asks which to request, and Receive requests them. */
let choosing = $state(false)
let chosen = $state<string[]>([])
/** The configurations to request when only some were chosen, as the CLI's `--config`; all of them otherwise. */
let requested = $state.raw<string[] | undefined>()
/** Advanced is open: the user opened it, or the page did to show the credentials to request. */
let advanced = $state(false)
let busy = $state(false)
let error = $state.raw<unknown>()
let received = $state.raw<Credential[]>([])
/** The authorization code flow left for the issuer's login. */
let leaving = $state(false)
/** The callback page is completing the login. */
let completing = $state(false)
/** The callback page opened with no login waiting in this tab. */
let noLogin = $state(false)
let txSpec = $state.raw<TxCodeSpec | undefined>()
let txCode = $state('')
/** Encrypt the credential request and ask for an encrypted response. */
let encrypt = $state(false)
/** Send authorization_details and request each credential_identifier the token response grants. */
let authorizationDetails = $state(false)
/** The log of the exchange that just failed. */
let failedLog = $state<string | undefined>()
/** The proof type to send; empty leaves it to core: jwt, or attestation when a configuration offers only that. */
let proofType = $state<ProofType | ''>('')
const PROOF_CHOICES: { value: ProofType | ''; label: string }[] = [
  { value: '', label: 'Default' },
  { value: 'jwt', label: 'JWT' },
  { value: 'attestation', label: 'Attestation' },
]
const proofOptions = $derived(proofType === '' ? {} : { proofType })
/** What the issuer's federation trust chain said of it, with the log of the issuance that stored the credentials. */
let issuerTrust = $state.raw<{ trust: IssuerTrustResult; log: string } | undefined>()
/**
 * What core found during the issuance that stored the credentials (trust, status on receipt, a failed notification),
 * none of which failed it, with its log.
 */
let found = $state.raw<{ findings: Finding[]; log: string } | undefined>()
/**
 * What the issuer was found with before anything was received: the issuer assessment of the resolved offer, shown
 * while the offer waits for a choice or a code; after a failure, every finding the error carries (the assessment's,
 * trust, what the flow found). A success shows them with the rest of the issuance's (`found`).
 */
const assessed = $derived.by((): Finding[] | undefined => {
  if (error instanceof OfferResolutionError || error instanceof IssuanceError) return error.findings
  return offer && received.length === 0 ? offer.findings : undefined
})

function reset() {
  offer = undefined
  choosing = false
  chosen = []
  requested = undefined
  error = undefined
  received = []
  leaving = false
  noLogin = false
  txSpec = undefined
  txCode = ''
  failedLog = undefined
  issuerTrust = undefined
  found = undefined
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

// What core left on the issuance exchange besides the credentials: the issuer's federation trust, and the findings
// (trust, status on receipt, a failed notification), none of which failed the issuance.
async function checkNotification(credentials: Credential[]) {
  const [first] = credentials
  if (!first) return
  try {
    const exchanges = await (await getWallet()).exchanges.list({ kind: 'issuance' })
    const stored = exchanges.find((candidate) => candidate.credentialIds.includes(first.id))
    if (!stored || received !== credentials) return
    if (stored.issuerTrust) issuerTrust = { trust: stored.issuerTrust, log: links.log(stored.kind, stored.id) }
    found = { findings: stored.findings, log: links.log(stored.kind, stored.id) }
  } catch {
    // No warning, then: the credentials are stored either way.
  }
}

async function run(resolved: ResolvedOffer, withTxCode?: string) {
  try {
    received = await (await getWallet()).issuance.receivePreAuthorized(resolved, {
      ...(withTxCode !== undefined && { txCode: withTxCode }),
      ...proofOptions,
      ...(encrypt && { encrypt: true }),
      ...(authorizationDetails && { authorizationDetails: true }),
      ...(requested && { credentialConfigurationIds: requested }),
    })
    txSpec = undefined
    txCode = ''
    await checkNotification(received)
  } catch (cause) {
    if (cause instanceof TxCodeRequiredError) txSpec = cause.txCode
    else await fail(cause)
  }
}

/** Starts the authorization code flow and leaves for the issuer's login; the callback page completes it. */
async function logIn(resolved: ResolvedOffer) {
  const { authorizationUrl, session } = await (await getWallet()).issuance.startAuthorization(resolved, {
    redirectUri: callbackUri(location.origin, import.meta.env.BASE_URL),
    ...proofOptions,
    ...(encrypt && { encrypt: true }),
    ...(authorizationDetails && { authorizationDetails: true }),
    ...(requested && { credentialConfigurationIds: requested }),
  })
  savePendingAuthorization(session, storage)
  leaving = true
  navigate(authorizationUrl)
}

/**
 * Receives the resolved offer: one that wants a transaction code asks for it first, and one with only the
 * authorization code grant goes to the issuer's login.
 */
async function proceed(resolved: ResolvedOffer) {
  const txCode = resolved.grants.preAuthorizedCode?.txCode
  if (chooseFlow(resolved) === 'authorization_code') await logIn(resolved)
  else if (txCode) txSpec = txCode
  else await run(resolved)
}

/** Resolves the offer and receives it at once, unless it lists several credentials to choose from first. */
async function receive(event: SubmitEvent) {
  event.preventDefault()
  if (choosing) return requestChosen()
  reset()
  busy = true
  try {
    const resolved = await (await getWallet()).issuance.resolveOffer(offerText)
    offer = resolved
    if (resolved.credentialConfigurations.length > 1) {
      chosen = resolved.credentialConfigurations.map(({ id }) => id)
      choosing = true
      advanced = true
    } else {
      await proceed(resolved)
    }
  } catch (cause) {
    await fail(cause)
  } finally {
    busy = false
  }
}

/** A configuration's format, and its type when the issuer names one. */
function describe(configuration: ResolvedOffer['credentialConfigurations'][number]): string {
  const format = formatLabel(configuration.format)
  return configuration.type ? `${format} · ${configuration.type}` : format
}

/** Receives the resolved offer, asking only for the chosen configurations when they are a strict subset. */
async function requestChosen() {
  if (!offer || chosen.length === 0) return
  const resolved = offer
  const offered = resolved.credentialConfigurations.map(({ id }) => id)
  requested = chosen.length < offered.length ? offered.filter((id) => chosen.includes(id)) : undefined
  choosing = false
  error = undefined
  failedLog = undefined
  busy = true
  try {
    await proceed(resolved)
  } catch (cause) {
    await fail(cause)
  } finally {
    busy = false
  }
}

// Once the wallet tries to complete, the code is spent: the session goes, whatever the outcome.
async function completeLogin(url: string) {
  const session = loadPendingAuthorization(storage)
  if (!session) {
    noLogin = true
    return
  }
  clearPendingAuthorization(storage)
  completing = true
  try {
    received = await (await getWallet()).issuance.completeAuthorization(session, url)
    await checkNotification(received)
  } catch (cause) {
    await fail(cause)
  } finally {
    completing = false
  }
}

$effect(() => {
  if (redirectUrl === undefined) return
  const url = redirectUrl
  onredirecthandled?.()
  void completeLogin(url)
})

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
  description="Paste a credential offer and receive it with the pre-authorized or the authorization code flow. Every request and answer goes to the exchange log."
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
        <p>An offer with only the authorization code grant takes you to the issuer's login, then back here.</p>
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
      <details class="disclosure" bind:open={advanced}>
        <summary>Advanced</summary>
        <div class="disclosure-body stack">
          {#if choosing && offer}
            <div class="form-field" role="group" aria-labelledby="configurations-label" aria-describedby="configurations-status">
              <span class="subsection-heading" id="configurations-label">Credentials to request</span>
              {#each offer.credentialConfigurations as configuration (configuration.id)}
                <label class="switch">
                  <input type="checkbox" role="switch" name="configuration" value={configuration.id} bind:group={chosen} />
                  <span class="switch-track" aria-hidden="true"></span>
                  <span><span class="data">{configuration.id}</span> · {describe(configuration)}</span>
                </label>
              {/each}
            </div>
          {/if}
          <div class="form-field">
            <span class="subsection-heading" id="proof-type-label">Proof type</span>
            <div class="segmented" role="radiogroup" aria-labelledby="proof-type-label" aria-describedby="proof-type-help">
              {#each PROOF_CHOICES as choice (choice.value)}
                <label>
                  <input type="radio" name="proofType" value={choice.value} bind:group={proofType} />
                  <span>{choice.label}</span>
                </label>
              {/each}
            </div>
          </div>
          <p class="muted" id="proof-type-help">
            Default sends a JWT proof, or an attestation proof when the issuer offers only that. Attestation sends a key
            attestation carrying the issuer's nonce, with no proof signed by the holder key.
          </p>
          <label class="switch">
            <input
              type="checkbox"
              role="switch"
              name="encrypt"
              aria-describedby="encrypt-help"
              bind:checked={encrypt}
              disabled={busy || leaving || completing}
            />
            <span class="switch-track" aria-hidden="true"></span>
            <span>Encrypt the credential request and response</span>
          </label>
          <p class="muted" id="encrypt-help">
            Sends the credential request as a JWE and asks the issuer for an encrypted response, or fails when the issuer
            does not support both. An issuer that requires encryption gets it either way.
          </p>
          <label class="switch">
            <input
              type="checkbox"
              role="switch"
              name="authorizationDetails"
              aria-describedby="authorization-details-help"
              bind:checked={authorizationDetails}
              disabled={busy || leaving || completing}
            />
            <span class="switch-track" aria-hidden="true"></span>
            <span>Request by credential identifier (authorization_details)</span>
          </label>
          <p class="muted" id="authorization-details-help">
            Names the credentials to request in authorization_details, at the issuer's login or with the token request,
            then requests each credential identifier the issuer grants, or fails when it grants none. Identifiers an
            issuer grants unasked are used either way.
          </p>
        </div>
      </details>
      <div class="action-row">
        <button
          class="btn btn-lg btn-primary"
          type="submit"
          disabled={busy || leaving || completing || offerText.trim() === '' || (choosing && chosen.length === 0)}
        >
          {#if (busy && !txSpec) || leaving}<Spinner />Receiving…{:else}Receive{/if}
        </button>
      </div>
    </form>

    {#if choosing && offer}
      <p class="muted" role="status" id="configurations-status">
        {chosen.length === 0
          ? 'Switch on at least one credential to receive.'
          : `The offer lists ${offer.credentialConfigurations.length} credentials: Receive requests the ones switched on.`}
      </p>
    {/if}
    {#if leaving}<p class="muted" role="status"><Spinner />Opening the issuer's login…</p>{/if}
    {#if completing}<p class="muted" role="status"><Spinner />Completing the login with the issuer…</p>{/if}

    {#if noLogin}
      <Alert variant="warning" title="No login waiting">
        The issuer sent the browser back here, but this tab has no authorization code flow waiting for it, so nothing was received. Paste the offer again.
      </Alert>
    {/if}

    {#if assessed}
      <!-- A failure links to its log below the error already. -->
      <Findings findings={assessed} level={findingsLevel} title="What the issuer was found with" />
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
            {#if busy}<Spinner />Receiving…{:else}Receive with code{/if}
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
            <li>
              <a class="data" href={links.credential(credential.id)}>{credential.type}</a>
              {#if credential.verification === 'failed'}<span class="status-chip status-unverified">Unverified</span>{/if}
            </li>
          {/each}
        </ul>
        <a href={links.issuances}>See all issuances ↗</a>
      </Alert>
      {#if issuerTrust}<IssuerTrust trust={issuerTrust.trust} log={issuerTrust.log} />{/if}
      {#if found}
        <Findings findings={found.findings} level={findingsLevel} title="What the issuance was found with" log={found.log} />
      {/if}
    {/if}
  </div>
</section>
