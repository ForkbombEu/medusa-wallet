<script lang="ts">
import {
  type Credential,
  type DeclineResult,
  type FindingSeverity,
  NoMatchingCredentialError,
  PRESENTATION_ERROR_CODES,
  type PresentationErrorCode,
  type PresentationQuery,
  PresentationRequestError,
  type PresentationResult,
  type ProfileReport,
  type RequestUriPostOptions,
  type ResolvedPresentationRequest,
  StrictModeError,
  type VerifierResponse,
} from '@medusa-wallet/core'
import { toJson } from '../lib/errors.js'
import { type ClaimRow, flattenClaims, formatDate } from '../lib/format.js'
import {
  attesterKeyLabel,
  buildChoice,
  candidateLabel,
  claimAt,
  type DisclosureOption,
  deliveryLabel,
  describeQuery,
  disclosureOptions,
  minimumFor,
  pathLabel,
  picksFor,
  presentationFailure,
  type QueryPick,
} from '../lib/presentation.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ClaimValue from './ClaimValue.svelte'
import DcApiInspect from './DcApiInspect.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import Findings from './Findings.svelte'
import HaipReport from './HaipReport.svelte'
import JsonView from './JsonView.svelte'
import PageHero from './PageHero.svelte'
import RequestUriPost from './RequestUriPost.svelte'
import Spinner from './Spinner.svelte'
import VerifierTrust from './VerifierTrust.svelte'

interface Props {
  getWallet: GetWallet
  proxyUrl: string
  /** The least severe finding shown (Settings). */
  findingsLevel?: FindingSeverity
  /** What `request_uri_method=post` sends the verifier (Settings); core's default, everything, when absent. */
  requestUriPost?: RequestUriPostOptions
  /** The DCQL query each OpenID4VP scope maps to (Settings); none by default. */
  scopes?: Readonly<Record<string, Record<string, unknown>>>
}

let { getWallet, proxyUrl, findingsLevel = 'warning', requestUriPost, scopes = {} }: Props = $props()

let requestText = $state('')
/** Send the verifier an Error Response when resolving or presenting fails (OpenID4VP 1.0 §15.1: ask first). */
let notifyVerifier = $state(false)
let busy = $state<'resolving' | 'sharing' | 'declining' | undefined>()
let request = $state.raw<ResolvedPresentationRequest | undefined>()
/** The wallet's credentials, by id, to name the candidates and list the claims they can disclose. */
let held = $state.raw<ReadonlyMap<string, Credential>>(new Map())
/** For each query the request needs, the candidate picked and the claims added to its minimum disclosure. */
let picks = $state<Record<string, QueryPick>>({})
/** By credential set position: the option picked, or null to leave an optional set out; absent, the default. */
let setOptions = $state<Record<number, number | null>>({})
/** The needed queries no credential satisfies: Share then fails, telling the verifier only when switched on. */
let unanswerable = $state.raw<string[]>([])
let declineCode = $state<PresentationErrorCode>('access_denied')
let declineDescription = $state('')
let error = $state.raw<unknown>()
let presented = $state.raw<PresentationResult | undefined>()
let declined = $state.raw<DeclineResult | undefined>()

const answered = $derived(presented !== undefined || declined !== undefined)
const failedLog = $derived.by(() => {
  const exchangeId = presentationFailure(error)?.exchangeId
  return exchangeId ? links.log('verification', exchangeId) : undefined
})
/**
 * What the request was found with before its resolution failed: every finding the error carries (the verifier's trust,
 * the Request Object, the DCQL query). A resolved request shows its own (`request.findings`).
 */
const failedFindings = $derived(error instanceof PresentationRequestError ? error.findings : undefined)
/** What a request that failed to resolve makes of HAIP 1.0, as far as it could be read. */
const failedHaip = $derived(
  error instanceof PresentationRequestError || error instanceof StrictModeError ? error.profiles?.haip : undefined,
)
/** The exchange of the answer, or of a failure that logged one: its HAIP 1.0 report, once read from the log. */
const answeredExchange = $derived(
  presented?.exchangeId ?? declined?.exchangeId ?? presentationFailure(error)?.exchangeId,
)
let haip = $state.raw<ProfileReport | undefined>()

$effect(() => {
  const exchangeId = answeredExchange
  let current = true
  haip = undefined
  if (!exchangeId) return
  getWallet()
    .then((wallet) => wallet.exchanges.get(exchangeId))
    .then((exchange) => {
      if (current) haip = exchange?.profiles?.haip
    })
    .catch(() => {
      // The report is extra: a log that cannot be read leaves the answer as it is.
    })
  return () => {
    current = false
  }
})

function reset() {
  request = undefined
  held = new Map()
  picks = {}
  setOptions = {}
  unanswerable = []
  declineCode = 'access_denied'
  declineDescription = ''
  error = undefined
  presented = undefined
  declined = undefined
}

/** Resolves the request and starts from the default choice: the first candidate of each needed query, minimum claims. */
async function resolve(event: SubmitEvent) {
  event.preventDefault()
  reset()
  busy = 'resolving'
  try {
    const wallet = await getWallet()
    const resolved = await wallet.presentation.resolveRequest(requestText.trim(), {
      ...(notifyVerifier && { notifyVerifier: true }),
      ...(requestUriPost && { requestUriPost }),
      ...(Object.keys(scopes).length > 0 && { scopes: { ...scopes } }),
    })
    try {
      held = new Map((await wallet.credentials.list()).map((credential) => [credential.id, credential]))
    } catch {
      // The picker names candidates by id, then, and lists only the claims the request asks for.
    }
    choose(resolved, {})
    request = resolved
  } catch (cause) {
    error = cause
  } finally {
    busy = undefined
  }
}

/** Presents the picks; with a needed query unanswerable, presents nothing and lets core refuse (and tell, if asked). */
async function share() {
  if (!request) return
  error = undefined
  busy = 'sharing'
  try {
    const choice = unanswerable.length === 0 ? buildChoice(request, picks, held) : undefined
    presented = await (await getWallet()).presentation.present(request, {
      ...(choice && { choice }),
      ...(notifyVerifier && { notifyVerifier: true }),
      ...(requestUriPost && { requestUriPost }),
    })
  } catch (cause) {
    error = cause
  } finally {
    busy = undefined
  }
}

async function decline() {
  if (!request) return
  error = undefined
  busy = 'declining'
  try {
    const description = declineDescription.trim()
    declined = await (await getWallet()).presentation.decline(request, {
      error: declineCode,
      ...(description !== '' && { errorDescription: description }),
    })
  } catch (cause) {
    error = cause
  } finally {
    busy = undefined
  }
}

/**
 * Picks the queries the options of `credential_sets` answer, keeping what was picked for a query that stays; with an
 * option nothing can answer, the queries without a credential, for Share to fail on.
 */
function choose(resolved: ResolvedPresentationRequest, options: Record<number, number | null>) {
  setOptions = options
  try {
    picks = picksFor(resolved, options, $state.snapshot(picks))
    unanswerable = []
  } catch (cause) {
    if (!(cause instanceof NoMatchingCredentialError)) throw cause
    picks = {}
    unanswerable = cause.queryIds
  }
}

function pickOption(set: number, option: number | null) {
  if (request) choose(request, { ...setOptions, [set]: option })
}

function pick(queryId: string, credentialId: string) {
  const claimSet = picks[queryId]?.claimSet
  picks[queryId] = { credentialId, extra: [], ...(claimSet !== undefined && { claimSet }) }
}

/** Adds a candidate to, or removes it from, those presented after the first for a query with multiple: true. */
function pickMore(queryId: string, credentialId: string, on: boolean) {
  const current = picks[queryId]
  if (!current) return
  const more = (current.more ?? []).filter((id) => id !== credentialId)
  current.more = on ? [...more, credentialId] : more
}

function pickClaimSet(queryId: string, claimSet: number) {
  const current = picks[queryId]
  if (current) picks[queryId] = { ...current, claimSet, extra: [] }
}

/** The claim sets of a query the picked candidate satisfies, in the verifier's order. */
function claimSetsOf(queryId: string, credentialId: string) {
  return request?.matches[queryId]?.find((match) => match.credentialId === credentialId)?.claimSets ?? []
}

function toggle(queryId: string, key: string, on: boolean) {
  const current = picks[queryId]
  if (!current) return
  current.extra = on ? [...current.extra, key] : current.extra.filter((item) => item !== key)
}

function optionsFor(queryId: string, credentialId: string): DisclosureOption[] {
  const candidate = request?.matches[queryId]?.find((match) => match.credentialId === credentialId)
  return candidate ? disclosureOptions(minimumFor(candidate, picks[queryId]?.claimSet), held.get(credentialId)) : []
}

/** The value rows of a claim in the held credential; none when the wallet does not list it. */
function valueRows(credentialId: string, option: DisclosureOption): ClaimRow[] {
  const credential = held.get(credentialId)
  if (!credential) return []
  const value = claimAt(credential.claims, option.path)
  return value === undefined ? [] : flattenClaims(value, option.label)
}

/** A requested claim, with the values the verifier accepts. */
function requestedLabel(query: PresentationQuery, claim: NonNullable<PresentationQuery['claims']>[number]): string {
  const label = pathLabel(claim.path, query.format)
  return claim.values ? `${label} = ${claim.values.map(String).join(' or ')}` : label
}

const hasBody = (response: VerifierResponse) =>
  response.body !== null &&
  response.body !== '' &&
  !(typeof response.body === 'object' && Object.keys(response.body).length === 0)

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`
</script>

{#snippet answer(response: VerifierResponse, redirectUri: string | undefined, exchangeId: string)}
  {#if hasBody(response)}
    <p class="subsection-heading">Verifier response</p>
    <JsonView text={toJson(response.body)} label="Verifier response" />
  {/if}
  {#if redirectUri}
    <p>Redirect URI, not followed: <span class="data cell-wrap">{redirectUri}</span></p>
  {/if}
  <p class="result-links">
    <a href={links.log('verification', exchangeId)}>See the exchange log ↗</a>
    <a href={links.verifications}>See all verifications ↗</a>
  </p>
{/snippet}

<PageHero
  title="Verify a credential"
  description="Paste a verifier's OpenID4VP request, see who asks for what, then share the credentials and claims you choose or decline. Every request and answer goes to the exchange log."
/>

<section class="page-section" aria-labelledby="request-title">
  <div class="container stack">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h2 class="section-intro-title" id="request-title">Presentation request</h2>
      </div>
      <div class="section-intro-description">
        <p>Accepts openid4vp://, haip-vp:// and https requests with a DCQL query, plain, by value or by reference.</p>
        <p>Resolving fetches and checks the request; the verifier gets no answer until you share or decline.</p>
      </div>
    </header>

    {#if proxyUrl.trim() === ''}
      <Alert variant="info" title="Requests go direct">
        No CORS proxy is set, so the verifier must allow requests from this page. Set one in
        <a href={links.settings}>Settings</a> if the request fails to resolve.
      </Alert>
    {/if}

    <form class="stack" onsubmit={resolve}>
      <label class="form-field">
        <span class="subsection-heading">Request deeplink</span>
        <textarea
          name="request"
          rows="4"
          spellcheck="false"
          autocomplete="off"
          placeholder="Paste a presentation request:"
          bind:value={requestText}
          oninput={reset}
        ></textarea>
      </label>
      <div class="stack-tight">
        <label class="switch">
          <input
            type="checkbox"
            role="switch"
            name="notifyVerifier"
            aria-describedby="notify-verifier-help"
            bind:checked={notifyVerifier}
            disabled={busy !== undefined}
          />
          <span class="switch-track" aria-hidden="true"></span>
          <span>Tell the verifier when something fails</span>
        </label>
        <p class="muted" id="notify-verifier-help">
          Off, a request that fails to resolve, or a presentation the wallet cannot make, leaves the verifier waiting.
          On, the wallet sends it an OpenID4VP error response with the failure's code, such as access_denied when no
          credential matches. Decline always tells the verifier.
        </p>
      </div>
      <div class="action-row">
        <button
          class="btn btn-lg {request ? 'btn-outline' : 'btn-primary'}"
          type="submit"
          disabled={busy !== undefined || requestText.trim() === ''}
        >
          {#if busy === 'resolving'}<Spinner />Resolving…{:else}Resolve{/if}
        </button>
      </div>
    </form>

    {#if error && !request}
      <ErrorAlert {error} ondismiss={() => (error = undefined)} />
      {#if failedLog}<a class="see-all" href={failedLog}>See the exchange log ↗</a>{/if}
      {#if failedFindings}
        <!-- The failure links to its log above already. -->
        <Findings findings={failedFindings} level={findingsLevel} title="What the request was found with" />
      {/if}
      {#if failedHaip}<HaipReport report={failedHaip} />{/if}
    {/if}

    <DcApiInspect {getWallet} {findingsLevel} />
  </div>
</section>

{#if request}
  {@const verifier = request.verifier}
  <section class="page-section page-section-white" aria-labelledby="verifier-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="verifier-title">Verifier</h2>
        </div>
        <div class="section-intro-description">
          <p>Who asks, as the request identifies it, and where the answer goes.</p>
        </div>
      </header>

      <VerifierTrust trust={verifier.trust} />

      <Findings findings={request.findings} level={findingsLevel} title="What the request was found with" />

      <dl class="kv">
        <div><dt>Client id</dt><dd class="data cell-wrap">{verifier.clientId}</dd></div>
        <div><dt>Client id prefix</dt><dd class="data">{verifier.clientIdPrefix}</dd></div>
        <div>
          <dt>Signer</dt>
          <dd class="data">{verifier.signer ? `${verifier.signer.method} · ${verifier.signer.alg}` : 'Unsigned'}</dd>
        </div>
        <div><dt>Delivery</dt><dd>{deliveryLabel(request.requestDelivery)}</dd></div>
        <div><dt>Response mode</dt><dd class="data">{request.responseMode}</dd></div>
        <div><dt>Response URI</dt><dd class="data cell-wrap">{request.responseUri}</dd></div>
        {#if verifier.signer?.thumbprint}
          <div><dt>Key thumbprint</dt><dd class="data cell-wrap">{verifier.signer.thumbprint}</dd></div>
        {/if}
        {#if verifier.signer?.didUrl}
          <div><dt>DID URL</dt><dd class="data cell-wrap">{verifier.signer.didUrl}</dd></div>
        {/if}
        {#if verifier.signer?.attestation}
          <div><dt>Attested by</dt><dd class="data cell-wrap">{verifier.signer.attestation.iss ?? 'No iss'}</dd></div>
          {#if verifier.signer.attestation.attesterKey}
            <div><dt>Attester key</dt><dd class="data cell-wrap">{attesterKeyLabel(verifier.signer.attestation.attesterKey)}</dd></div>
          {/if}
          {#if verifier.signer.attestation.expiresAt}
            <div><dt>Attestation expires</dt><dd class="data">{formatDate(new Date(verifier.signer.attestation.expiresAt))}</dd></div>
          {/if}
        {/if}
        {#if verifier.signer?.entityId}
          <div><dt>Federation entity</dt><dd class="data cell-wrap">{verifier.signer.entityId}</dd></div>
          <div><dt>Key id</dt><dd class="data cell-wrap">{verifier.signer.kid}</dd></div>
        {/if}
      </dl>

      {#if request.requestDelivery.type === 'by_reference' && request.requestDelivery.post}
        <div class="stack-tight">
          <h3 class="subsection-heading">Request URI POST</h3>
          <p class="muted">What the wallet sent the request_uri, and what came of the wallet_nonce (OpenID4VP 1.0 §5.10.1).</p>
          <RequestUriPost post={request.requestDelivery.post} />
        </div>
      {/if}

      {#if verifier.signer?.chain && verifier.signer.chain.length > 0}
        <div class="stack-tight">
          <h3 class="subsection-heading">Certificate chain</h3>
          <ol class="trust-chain" aria-label="Certificate chain, leaf first">
            {#each verifier.signer.chain as certificate, index (index)}
              <li class="cell-wrap">
                <span class="data">{certificate.subject}</span>, issued by
                <span class="data">{certificate.issuer}</span>, valid
                <span class="data">{formatDate(new Date(certificate.notBefore))}</span> to
                <span class="data">{formatDate(new Date(certificate.notAfter))}</span>{#if certificate.sanDnsNames.length > 0},
                  DNS <span class="data">{certificate.sanDnsNames.join(', ')}</span>{/if}
              </li>
            {/each}
          </ol>
        </div>
      {/if}

      <!-- Once answered, the exchange's report, the answer's rules included, shows under the result instead. -->
      {#if request.profiles?.haip && !haip}<HaipReport report={request.profiles.haip} />{/if}
    </div>
  </section>

  <section class="page-section" aria-labelledby="queries-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="queries-title">Requested credentials</h2>
          <span class="count-chip" aria-label={plural(request.queries.length, 'query', 'queries')}>{request.queries.length}</span>
        </div>
        <div class="section-intro-description">
          <p>
            Each credential query of the request, with the credentials in this wallet that satisfy it. The requested
            claims are always disclosed; switch on any other claim to disclose it too.
          </p>
        </div>
      </header>

      {#if unanswerable.length > 0}
        <Alert variant="warning" title="No credential for {unanswerable.join(', ')}">
          No credential in this wallet satisfies what the request needs, so Share presents nothing and fails{notifyVerifier
            ? ', telling the verifier.'
            : '. Switch on Tell the verifier when something fails to send it the error.'}
        </Alert>
      {/if}

      {#if request.credentialSets && request.credentialSets.length > 0}
        <div class="stack">
          {#each request.credentialSets as set, index (index)}
            {@const chosen = set.options.findIndex((option) => option.every((id) => picks[id] !== undefined))}
            <label class="form-field">
              <span class="subsection-heading">Credential set {index + 1}{set.required ? '' : ', optional'}</span>
              <select
                name="credential-set-{index}"
                value={setOptions[index] === null || chosen === -1 ? 'none' : String(setOptions[index] ?? chosen)}
                disabled={busy !== undefined || answered}
                onchange={(event) =>
                  pickOption(index, event.currentTarget.value === 'none' ? null : Number(event.currentTarget.value))}
              >
                {#each set.options as option, position (position)}
                  {@const satisfiable = set.satisfiable?.[position] ?? true}
                  <option value={String(position)} disabled={!satisfiable}>
                    {option.join(' + ')}{satisfiable ? '' : ' (no credential in this wallet)'}
                  </option>
                {/each}
                {#if !set.required || chosen === -1}
                  <option value="none" disabled={set.required}>{set.required ? 'No option can be answered' : 'Leave out'}</option>
                {/if}
              </select>
            </label>
          {/each}
        </div>
      {/if}

      {#each request.queries as query (query.id)}
        {@const selection = picks[query.id]}
        {@const candidates = request.matches[query.id] ?? []}
        {@const unmatched = request.unmatched.find((item) => item.queryId === query.id)}
        <div class="stack" role="group" aria-labelledby="query-{query.id}">
          <div class="stack-tight">
            <h3 class="subsection-heading data" id="query-{query.id}">{query.id}</h3>
            <p class="muted">
              <span class="data">{describeQuery(query)}</span>{query.required ? '' : ' · optional'}{query.multiple
                ? ' · several allowed'
                : ''}
            </p>
            {#if query.claims && query.claims.length > 0}
              <p>
                Asks for{#each query.claims as claim, index (index)}{index > 0 ? ', ' : ' '}<span class="data">{requestedLabel(query, claim)}</span>{/each}{#if query.claimSets}
                  <span class="muted">, in {plural(query.claimSets.length, 'claim set', 'claim sets')}</span>{/if}
              </p>
            {:else}
              <p>Asks for the whole credential: the query names no claim.</p>
            {/if}
          </div>

          {#if selection}
            {#if query.multiple && candidates.length > 1}
              <div class="form-field" role="group" aria-labelledby="more-{query.id}">
                <span class="subsection-heading" id="more-{query.id}">Also present for {query.id}</span>
                {#each candidates.filter((candidate) => candidate.credentialId !== selection.credentialId) as candidate (candidate.credentialId)}
                  <label class="switch">
                    <input
                      type="checkbox"
                      role="switch"
                      checked={selection.more?.includes(candidate.credentialId) ?? false}
                      disabled={busy !== undefined || answered}
                      onchange={(event) => pickMore(query.id, candidate.credentialId, event.currentTarget.checked)}
                    />
                    <span class="switch-track" aria-hidden="true"></span>
                    <span>{candidateLabel(held.get(candidate.credentialId), candidate.credentialId)}</span>
                  </label>
                {/each}
              </div>
            {/if}
            {#if claimSetsOf(query.id, selection.credentialId).length > 1}
              {@const offered = claimSetsOf(query.id, selection.credentialId)}
              <label class="form-field">
                <span class="subsection-heading">Claim set for {query.id}</span>
                <select
                  name="claim-set-{query.id}"
                  value={String(selection.claimSet ?? offered[0]?.index)}
                  disabled={busy !== undefined || answered}
                  onchange={(event) => pickClaimSet(query.id, Number(event.currentTarget.value))}
                >
                  {#each offered as claimSet (claimSet.index)}
                    <option value={String(claimSet.index)}>Claim set {claimSet.index + 1}: {claimSet.claimIds.join(', ')}</option>
                  {/each}
                </select>
              </label>
            {/if}
            {#if candidates.length > 1}
              <label class="form-field">
                <span class="subsection-heading">Credential for {query.id}</span>
                <select
                  name="credential-{query.id}"
                  value={selection.credentialId}
                  disabled={busy !== undefined || answered}
                  onchange={(event) => pick(query.id, event.currentTarget.value)}
                >
                  {#each candidates as candidate (candidate.credentialId)}
                    <option value={candidate.credentialId}>
                      {candidateLabel(held.get(candidate.credentialId), candidate.credentialId)}
                    </option>
                  {/each}
                </select>
              </label>
            {:else}
              <p>
                Presents
                {#if held.get(selection.credentialId)}
                  <a class="data" href={links.credential(selection.credentialId)}
                    >{candidateLabel(held.get(selection.credentialId), selection.credentialId)}</a
                  >
                {:else}
                  <span class="data">{selection.credentialId}</span>
                {/if}
              </p>
            {/if}

            <div class="test-table-wrap">
              <table class="test-table">
                <caption class="sr-only">Claims to disclose for {query.id}</caption>
                <thead>
                  <tr><th scope="col">Claim</th><th scope="col">Value</th><th scope="col">Disclose</th></tr>
                </thead>
                <tbody>
                  {#each optionsFor(query.id, selection.credentialId) as option (option.key)}
                    {@const rows = valueRows(selection.credentialId, option)}
                    <tr>
                      <td class="data cell-wrap">{option.label}</td>
                      <td class="cell-wrap">
                        {#if rows.length === 1 && rows[0]}
                          <ClaimValue row={rows[0]} />
                        {:else if rows.length > 1}
                          <ul class="plain-list">
                            {#each rows as row (row.path)}
                              <li><span class="data muted">{row.path}</span> <ClaimValue {row} /></li>
                            {/each}
                          </ul>
                        {:else}
                          <span class="muted">—</span>
                        {/if}
                      </td>
                      <td class="cell-fit">
                        {#if option.required}
                          Requested
                        {:else}
                          <label class="switch">
                            <input
                              type="checkbox"
                              role="switch"
                              aria-label="Disclose {option.label} for {query.id}"
                              checked={selection.extra.includes(option.key)}
                              disabled={busy !== undefined || answered}
                              onchange={(event) => toggle(query.id, option.key, event.currentTarget.checked)}
                            />
                            <span class="switch-track" aria-hidden="true"></span>
                          </label>
                        {/if}
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {:else if candidates.length > 0}
            <p class="muted">
              Not presented: the options picked do not need it, though
              {plural(candidates.length, 'credential satisfies', 'credentials satisfy')} it.
            </p>
          {:else}
            <div class="stack-tight">
              <p>No credential in this wallet satisfies this query.</p>
              {#if unmatched && unmatched.reasons.length > 0}
                <ul class="plain-list" aria-label="Why {query.id} matches nothing">
                  {#each unmatched.reasons as reason, index (index)}
                    <li class="muted error-message">{reason}</li>
                  {/each}
                </ul>
              {/if}
            </div>
          {/if}
        </div>
      {/each}

      {#if request.transactionData && request.transactionData.length > 0}
        <div class="stack-tight">
          <h3 class="subsection-heading">Transaction data</h3>
          <ul class="plain-list">
            {#each request.transactionData as entry, index (index)}
              <li>
                <span class="data">{entry.type}</span>, for
                <span class="data">{entry.queryIds.join(', ')}</span>{entry.matchedQueryIds.length === 0
                  ? ': no credential in this wallet can carry it'
                  : ''}
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      <details class="disclosure">
        <summary>Decline options</summary>
        <div class="disclosure-body stack">
          <label class="form-field form-field-md">
            <span class="subsection-heading">Error code</span>
            <select name="declineCode" bind:value={declineCode} disabled={busy !== undefined || answered}>
              {#each PRESENTATION_ERROR_CODES as code (code)}
                <option value={code}>{code}</option>
              {/each}
            </select>
          </label>
          <label class="form-field">
            <span class="subsection-heading">Error description</span>
            <input
              name="declineDescription"
              type="text"
              autocomplete="off"
              placeholder="Optional, sent as error_description:"
              bind:value={declineDescription}
              disabled={busy !== undefined || answered}
            />
          </label>
          <p class="muted">Decline sends the verifier an OpenID4VP error response with this code, access_denied by default.</p>
        </div>
      </details>

      <div class="action-row">
        <button class="btn btn-lg btn-primary" type="button" disabled={busy !== undefined || answered} onclick={share}>
          {#if busy === 'sharing'}<Spinner />Sharing…{:else}Share{/if}
        </button>
        <button class="btn btn-lg btn-outline" type="button" disabled={busy !== undefined || answered} onclick={decline}>
          {#if busy === 'declining'}<Spinner />Declining…{:else}Decline{/if}
        </button>
      </div>

      {#if error}
        <ErrorAlert {error} ondismiss={() => (error = undefined)} />
        {#if failedLog}<a class="see-all" href={failedLog}>See the exchange log ↗</a>{/if}
      {/if}

      {#if presented}
        <Alert variant="success" title="Presented to the verifier">
          <p>
            The verifier accepted {plural(presented.presentedCredentialIds.length, 'credential', 'credentials')}, answering
            <span class="data">{presented.verifierResponse.status}</span>.
          </p>
          {@render answer(presented.verifierResponse, presented.redirectUri, presented.exchangeId)}
        </Alert>
        <Findings
          findings={presented.findings.slice(request?.findings.length ?? 0)}
          level={findingsLevel}
          title="What presenting found"
          log={links.log('verification', presented.exchangeId)}
        />
      {/if}

      {#if declined}
        <Alert variant="info" title="Request declined">
          <p>
            The wallet sent <span class="data">{declined.error}</span>; the verifier answered
            <span class="data">{declined.verifierResponse.status}</span>.
          </p>
          {@render answer(declined.verifierResponse, declined.redirectUri, declined.exchangeId)}
        </Alert>
      {/if}

      {#if haip}
        <HaipReport report={haip} />
      {/if}
    </div>
  </section>
{/if}
