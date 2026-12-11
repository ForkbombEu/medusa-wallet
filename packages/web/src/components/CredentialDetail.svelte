<script lang="ts">
import {
  type Credential,
  type CredentialStatus,
  type Exchange,
  type IssuerNotification,
  StatusCheckError,
  StrictModeError,
} from '@medusa-wallet/core'
import { exchangesOf, issuerNotice } from '../lib/exchanges.js'
import { claimRows, formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import { formatStatusValue, STATUS_NAME_LABELS, signerName } from '../lib/status.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import Encoded from './Encoded.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import NotifyIssuerSwitch from './NotifyIssuerSwitch.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'

interface Props {
  id: string
  getWallet: GetWallet
  /** Called once the credential is deleted, with what core told its issuer. */
  ondeleted: (notifications: IssuerNotification[]) => void
}

let { id, getWallet, ondeleted }: Props = $props()

let credential = $state.raw<Credential | undefined>()
/** The issuances that stored it, newest first: none for a credential stored before the wallet kept logs. */
let exchanges = $state.raw<Exchange[]>([])
let error = $state.raw<unknown>()
let confirming = $state(false)
let deleting = $state(false)
/** Tell the issuer, in the confirmation; off whenever it opens. */
let notifyIssuer = $state(false)
/** The last status check of this visit: nothing is kept, each check asks the status list afresh. */
let checked = $state.raw<CredentialStatus | undefined>()
let checking = $state(false)
let statusError = $state.raw<unknown>()
/** Also fetch the issuer's Status List Aggregation with the next check; off unless the user turns it on. */
let withAggregation = $state(false)
/** Whether the last check asked for the aggregation, so a missing one can be told apart from one not asked for. */
let askedAggregation = $state(false)
/** The log of the last check, failed ones included when a request went out. */
const statusLog = $derived.by(() => {
  const exchangeId =
    checked?.exchangeId ??
    (statusError instanceof StatusCheckError || statusError instanceof StrictModeError
      ? statusError.exchangeId
      : undefined)
  return exchangeId === undefined ? undefined : links.log('status', exchangeId)
})

/** What the last check found wrong with the list itself, beside a status that is not Valid. */
const listProblems = $derived(
  (checked?.findings ?? [])
    .filter(
      (finding) =>
        finding.severity !== 'info' && finding.code.startsWith('status.') && finding.code !== 'status.not_valid',
    )
    .filter((finding) => finding.code !== 'status.aggregation_unavailable')
    .map((finding) => finding.message),
)
/** What the check on receipt found, but facts. */
const receiptProblems = $derived(
  (credential?.statusOnReceipt?.findings ?? [])
    .filter((finding) => finding.severity !== 'info')
    .map((finding) => finding.message),
)

async function checkStatus() {
  checking = true
  statusError = undefined
  try {
    const aggregation = withAggregation
    checked = await (await getWallet()).credentials.checkStatus(id, { aggregation })
    askedAggregation = aggregation
  } catch (cause) {
    checked = undefined
    statusError = cause
  } finally {
    checking = false
  }
}

function askToDelete() {
  notifyIssuer = false
  confirming = true
}

$effect(() => {
  let current = true
  credential = undefined
  exchanges = []
  error = undefined
  checked = undefined
  statusError = undefined
  askedAggregation = false
  getWallet()
    .then((wallet) => Promise.all([wallet.credentials.get(id), exchangesOf(wallet, id)]))
    .then(([found, logged]) => {
      if (!current) return
      credential = found
      exchanges = logged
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
    // core also deletes the logs of the issuances that stored it.
    const notification = await (await getWallet()).credentials.delete(id, { notifyIssuer })
    ondeleted(notification ? [notification] : [])
  } catch (cause) {
    error = cause
    confirming = false
  } finally {
    deleting = false
  }
}
</script>

{#snippet logAction()}
  {#if exchanges[0]}
    <a class="btn btn-lg btn-on-primary" href={links.log(exchanges[0].kind, exchanges[0].id)}>See the exchange log</a>
  {/if}
{/snippet}

<PageHero
  title={credential?.type ?? 'Credential'}
  description="One credential: its claims, and the credential as issued."
  actions={exchanges.length > 0 ? logAction : undefined}
/>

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
            {#if exchanges.length > 0}
              The wallet forgets it and the log of the issuance that stored it, for good. {issuerNotice(notifyIssuer)}
            {:else}
              The wallet forgets it for good. {issuerNotice(notifyIssuer)}
            {/if}
          </Alert>
          <NotifyIssuerSwitch bind:checked={notifyIssuer} disabled={deleting} />
          <div class="action-row">
            <button class="btn btn-md btn-destructive" type="button" disabled={deleting} onclick={remove}>
              {#if deleting}<Spinner />Deleting…{:else}Delete credential{/if}
            </button>
            <button class="btn btn-md btn-outline" type="button" disabled={deleting} onclick={() => (confirming = false)}>
              Cancel
            </button>
          </div>
        {:else}
          <div class="action-row">
            <button class="btn btn-md btn-outline" type="button" onclick={askToDelete}>Delete</button>
          </div>
        {/if}
      </div>
    {:else if !error}
      <p class="muted" role="status"><Spinner />Loading credential…</p>
    {/if}
  </div>
</section>

{#if credential}
  <section class="page-section" aria-labelledby="status-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="status-title">Status</h2>
        </div>
        <div class="section-intro-description">
          <p>
            What the credential's Token Status List says right now, fetched afresh on each check. The wallet warns when
            it is not Valid; with credential status enforced (Settings), such a status, or a status list that breaks a
            MUST of the draft, fails the check. The credential stays here whatever its status.
          </p>
        </div>
      </header>

      {#if statusError}
        <ErrorAlert error={statusError} ondismiss={() => (statusError = undefined)} />
      {/if}
      {#if checked && checked.status !== 'VALID'}
        <Alert variant="warning" title="The credential is not Valid">
          Its status list says {STATUS_NAME_LABELS[checked.status]} ({formatStatusValue(checked.value)}). It stays in
          the wallet.
        </Alert>
      {/if}
      {#if checked && listProblems.length > 0}
        <Alert variant="warning" title="The status list does not follow the draft">
          {#each listProblems as warning (warning)}
            <span class="error-message">{warning}</span>
          {/each}
          The status above was read from it all the same.
        </Alert>
      {/if}
      {#if checked?.aggregation?.error}
        <Alert variant="warning" title="The status list aggregation could not be fetched">
          {checked.aggregation.error.message}. The status above it stands; the exchange log holds the answer.
        </Alert>
      {/if}
      {#if checked && !checked.signerLinkedToIssuer}
        <Alert variant="warning" title="The status list is not signed by the issuer's key">
          {signerName(checked)} signed it, not the key that signed this credential.
        </Alert>
      {/if}

      {#if receiptProblems.length > 0}
        <Alert variant="warning" title="The status check on receipt warned">
          {#each receiptProblems as warning (warning)}
            <span class="error-message">{warning}</span>
          {/each}
          The credential was stored all the same.
        </Alert>
      {/if}

      {#if credential.statusList}
        <dl class="kv">
          {#if credential.statusOnReceipt}
            <div>
              <dt>On receipt</dt>
              <dd>
                {credential.statusOnReceipt.status ? STATUS_NAME_LABELS[credential.statusOnReceipt.status] : 'Unknown'},
                <span class="data">{formatDateTime(credential.statusOnReceipt.checkedAt)}</span>{credential
                  .statusOnReceipt.strict
                  ? ', strict'
                  : ''}
              </dd>
            </div>
          {/if}
          {#if checked}
            <div>
              <dt>Status</dt>
              <dd>{STATUS_NAME_LABELS[checked.status]} <span class="data">{formatStatusValue(checked.value)}</span></dd>
            </div>
          {/if}
          <div><dt>Status list</dt><dd class="data cell-wrap">{credential.statusList.uri}</dd></div>
          <div><dt>Index</dt><dd class="data">{credential.statusList.idx}</dd></div>
          {#if checked}
            <div><dt>Signed by</dt><dd class="data cell-wrap">{signerName(checked)}</dd></div>
            <div><dt>Issuer's key</dt><dd>{checked.signerLinkedToIssuer ? 'Yes' : 'No'}</dd></div>
            <div><dt>Checked</dt><dd class="data">{formatDateTime(checked.checkedAt)}</dd></div>
            {#if checked.aggregation ?? checked.list.aggregationUri}
              <div>
                <dt>Aggregation</dt>
                <dd class="data cell-wrap">{checked.aggregation?.uri ?? checked.list.aggregationUri}</dd>
              </div>
            {/if}
            {#if checked.aggregation?.statusLists}
              <div>
                <dt>Status lists</dt>
                <dd>
                  <ul class="status-lists">
                    {#each checked.aggregation.statusLists as listUri (listUri)}
                      <li class="data cell-wrap">{listUri}</li>
                    {/each}
                  </ul>
                </dd>
              </div>
            {/if}
          {/if}
        </dl>
        {#if checked && askedAggregation && !checked.aggregation}
          <p class="muted">
            No status list aggregation is advertised: the status list has no aggregation_uri and the issuer metadata no
            status_list_aggregation_endpoint.
          </p>
        {/if}
        <!-- DESIGN.md, Switch: an on/off checkbox painted as a track. -->
        <label class="switch">
          <input type="checkbox" role="switch" name="aggregation" bind:checked={withAggregation} disabled={checking} />
          <span class="switch-track" aria-hidden="true"></span>
          Also list the issuer's status lists (aggregation)
        </label>
        <div class="action-row">
          <button class="btn btn-md btn-outline" type="button" disabled={checking} onclick={checkStatus}>
            {#if checking}<Spinner />Checking…{:else}Check status{/if}
          </button>
          {#if statusLog && !checking}<a class="see-all" href={statusLog}>See the exchange log ↗</a>{/if}
        </div>
      {:else}
        <p class="muted">The credential points at no status list: it has no status to check.</p>
      {/if}
    </div>
  </section>
{/if}
