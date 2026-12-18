<script lang="ts">
import {
  type Credential,
  type CredentialStatus,
  type Exchange,
  type FindingSeverity,
  type IssuerNotification,
  StrictModeError,
} from '@medusa-wallet/core'
import { toJson } from '../lib/errors.js'
import { exchangesOf, issuerNotice } from '../lib/exchanges.js'
import { claimRows, formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import { formatStatusValue, STATUS_NAME_LABELS, signerName } from '../lib/status.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import Encoded from './Encoded.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import Findings from './Findings.svelte'
import JsonView from './JsonView.svelte'
import NotifyIssuerSwitch from './NotifyIssuerSwitch.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'

interface Props {
  id: string
  getWallet: GetWallet
  /** Called once the credential is deleted, with what core told its issuer. */
  ondeleted: (notifications: IssuerNotification[]) => void
  /** The least severe finding shown (Settings). */
  findingsLevel?: FindingSeverity
}

let { id, getWallet, ondeleted, findingsLevel = 'warning' }: Props = $props()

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
/** When its verification ran: as an issuance received it, or as it was imported. */
const checkedOn = $derived(credential?.verificationReport?.checkedOn === 'import' ? 'on import' : 'on receipt')
/** What a list whose signature or chain does not verify says at the index, in words: it establishes nothing. */
const unverifiedName = $derived(
  checked && !checked.established && checked.unverified ? STATUS_NAME_LABELS[checked.unverified.status] : undefined,
)
/**
 * The alert for a status not established: info when its reason is an info finding (a credential that carries no
 * reference, which the status mechanism allows), else a warning. Only strict mode fails a check.
 */
const reasonVariant = $derived.by(() => {
  if (!checked || checked.established) return 'warning'
  const { code } = checked.reason
  return checked.findings.find((found) => found.code === code)?.severity === 'info' ? 'info' : 'warning'
})
/** The log of the last check, one that established no status or that strict mode refused included. */
const statusLog = $derived.by(() => {
  const exchangeId =
    checked?.exchangeId ?? (statusError instanceof StrictModeError ? statusError.exchangeId : undefined)
  return exchangeId === undefined ? undefined : links.log('status', exchangeId)
})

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
        <div>
          <dt>Verified</dt>
          <dd>
            {#if credential.verification === 'verified'}Yes, {checkedOn}
            {:else if credential.verification === 'failed'}<span class="status-chip status-unverified">Unverified</span> {checkedOn}
            {:else}<span class="status-chip status-unchecked">Not checked</span> stored before medusa recorded verification{/if}
          </dd>
        </div>
      </dl>

      {#if credential.verificationReport}
        {#if !credential.verificationReport.keyHeld}
          <Alert variant="warning" title="Bound to a key the wallet does not hold">
            Nothing can sign for it, so it is never offered to a verifier that asks for holder binding.
          </Alert>
        {/if}
        <Findings
          findings={credential.verificationReport.findings}
          level={findingsLevel}
          title="What verifying it {checkedOn} found"
        />
      {/if}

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
            What the credential's Token Status List says right now, fetched afresh on each check, and what the check
            found: a status that is not Valid, a rule the list breaks, a list signed by another key. In strict mode for
            credential status (Settings), an error among them fails the check. The credential stays here whatever its
            status.
          </p>
        </div>
      </header>

      {#if statusError}
        <ErrorAlert error={statusError} ondismiss={() => (statusError = undefined)} />
      {/if}
      {#if checked && !checked.established}
        <!-- A report, not a failure: only strict mode fails a check. -->
        <Alert variant={reasonVariant} title="No status established">
          <span class="error-message">{checked.reason.message}</span> <span class="data">[{checked.reason.code}]</span>
          {#if checked.reason.response !== undefined}
            <p class="subsection-heading">Status list response</p>
            <JsonView text={toJson(checked.reason.response)} label="Status list response" />
          {/if}
        </Alert>
      {/if}
      {#if checked}
        <Findings findings={checked.findings} level={findingsLevel} title="What the check found" />
      {/if}
      {#if credential.statusOnReceipt}
        <Findings
          findings={credential.statusOnReceipt.findings}
          level={findingsLevel}
          title="What the check on receipt found"
        />
      {/if}

      {#if credential.statusList || credential.statusOnReceipt || checked}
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
          {#if checked?.established}
            <div>
              <dt>Status</dt>
              <dd>{STATUS_NAME_LABELS[checked.status]} <span class="data">{formatStatusValue(checked.value)}</span></dd>
            </div>
          {:else if checked}
            <div>
              <dt>Status</dt>
              <dd>
                Not established{#if checked.unverified}; the list, unverified, says {unverifiedName}
                  <span class="data">{formatStatusValue(checked.unverified.value)}</span>{/if}
              </dd>
            </div>
          {/if}
          {#if credential.statusList}
            <div><dt>Status list</dt><dd class="data cell-wrap">{credential.statusList.uri}</dd></div>
            <div><dt>Index</dt><dd class="data">{credential.statusList.idx}</dd></div>
          {/if}
          {#if checked}
            {#if checked.signer}
              <div>
                <dt>{checked.established ? 'Signed by' : 'Signed by, as the list says'}</dt>
                <dd class="data cell-wrap">{signerName(checked.signer)}</dd>
              </div>
            {/if}
            {#if checked.established}
              <div><dt>Issuer's key</dt><dd>{checked.signerLinkedToIssuer ? 'Yes' : 'No'}</dd></div>
            {/if}
            <div><dt>Checked</dt><dd class="data">{formatDateTime(checked.checkedAt)}</dd></div>
            {#if checked.aggregation ?? checked.list?.aggregationUri}
              <div>
                <dt>Aggregation</dt>
                <dd class="data cell-wrap">{checked.aggregation?.uri ?? checked.list?.aggregationUri}</dd>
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
      {/if}
      {#if !credential.statusList && !checked}
        <!-- A reference that is missing or malformed: the check still runs, and says which. -->
        <p class="muted">
          The credential points at no status list the wallet can follow. Check status says why, and, with the
          aggregation, lists the status lists its issuer advertises.
        </p>
      {/if}
      {#if checked && askedAggregation && !checked.aggregation}
        <p class="muted">
          No status list aggregation is advertised: no status list gave an aggregation_uri and the issuer metadata has
          no status_list_aggregation_endpoint.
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
    </div>
  </section>
{/if}
