<script lang="ts">
import { type Credential, describeIssuerTrust, type Exchange, type IssuerNotification } from '@medusa-wallet/core'
import { describeExchangeError } from '../lib/errors.js'
import { deleteIssuanceRow, deletionNotice, issuanceRows, STATUS_LABELS } from '../lib/exchanges.js'
import { formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import NotifyIssuerSwitch from './NotifyIssuerSwitch.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'

interface Props {
  id: string
  getWallet: GetWallet
  /** Called once the issuance is deleted, with what core told the issuer about its credentials. */
  ondeleted: (notifications: IssuerNotification[]) => void
}

let { id, getWallet, ondeleted }: Props = $props()

/** `null` once the wallet says there is no such exchange. */
let exchange = $state.raw<Exchange | null | undefined>()
let credentials = $state.raw<Credential[]>([])
let error = $state.raw<unknown>()
let confirming = $state(false)
let deleting = $state(false)
/** Tell the issuer, in the confirmation; off whenever it opens. */
let notifyIssuer = $state(false)

function askToDelete() {
  notifyIssuer = false
  confirming = true
}

$effect(() => {
  let current = true
  exchange = undefined
  error = undefined
  getWallet()
    .then((wallet) => Promise.all([wallet.exchanges.get(id), wallet.credentials.list()]))
    .then(([found, held]) => {
      if (!current) return
      exchange = found ?? null
      credentials = held
    })
    .catch((cause: unknown) => {
      if (current) error = cause
    })
  return () => {
    current = false
  }
})

const row = $derived(exchange ? issuanceRows([exchange], credentials)[0] : undefined)
const stored = $derived(credentials.filter((credential) => row?.credentialIds.includes(credential.id)))

const TITLES = { failed: 'Failed issuance', pending: 'Pending issuance', succeeded: 'Issuance' } as const
const DESCRIPTIONS = {
  failed: 'What the wallet tried to receive, and where it stopped.',
  pending: 'An authorization code flow, waiting for its second step.',
  succeeded: 'What the wallet received in this exchange.',
} as const

const at = (iso: string | undefined) => formatDateTime(iso === undefined ? undefined : new Date(iso))

async function remove() {
  if (!row) return
  deleting = true
  try {
    ondeleted(await deleteIssuanceRow(await getWallet(), row, { notifyIssuer }))
  } catch (cause) {
    error = cause
    confirming = false
  } finally {
    deleting = false
  }
}
</script>

{#snippet logAction()}
  {#if exchange}
    <a class="btn btn-lg btn-on-primary" href={links.log(exchange.kind, exchange.id)}>See the exchange log</a>
  {/if}
{/snippet}

<PageHero
  title={exchange ? TITLES[exchange.status] : 'Issuance'}
  description={exchange ? DESCRIPTIONS[exchange.status] : 'One attempt to receive a credential.'}
  actions={exchange ? logAction : undefined}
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

    {#if exchange === null}
      <Alert variant="warning" title="No such issuance">
        The wallet holds no issuance with this identifier: it may have been deleted.
        <a href={links.issuances}>See all issuances ↗</a>
      </Alert>
    {:else if exchange && row}
      {#if exchange.error}
        <ErrorAlert error={undefined} view={describeExchangeError(exchange.error)} />
      {/if}

      <dl class="kv">
        <div><dt>Status</dt><dd><span class="status-chip status-{row.status}">{STATUS_LABELS[row.status]}</span></dd></div>
        <div><dt>Credential issuer</dt><dd class="data cell-wrap">{exchange.counterparty ?? '—'}</dd></div>
        <div>
          <dt>Issuer trust</dt>
          <dd class="cell-wrap">{exchange.issuerTrust ? describeIssuerTrust(exchange.issuerTrust) : 'Not checked'}</dd>
        </div>
        <div>
          <dt>Credential</dt>
          <dd class="data cell-wrap">
            {#each row.items as item, index (index)}
              <span class="row-item">{item.label}{item.format ? ` · ${formatLabel(item.format)}` : ''}</span>
            {/each}
          </dd>
        </div>
        <div><dt>Started</dt><dd class="data">{at(exchange.startedAt)}</dd></div>
        <div><dt>Finished</dt><dd class="data">{at(exchange.finishedAt)}</dd></div>
        <div>
          <dt>Stored</dt>
          <dd>
            {#each stored as credential (credential.id)}
              <a class="row-item data" href={links.credential(credential.id)}>{credential.type}</a>
            {:else}
              No credential
            {/each}
          </dd>
        </div>
        <div><dt>Identifier</dt><dd class="data cell-wrap">{exchange.id}</dd></div>
      </dl>

      {#if exchange.offer}
        <div class="stack-tight">
          <h3 class="subsection-heading">Offer</h3>
          <p class="data offer-uri">{exchange.offer}</p>
        </div>
      {/if}

      <div class="stack">
        {#if confirming}
          <Alert variant="warning" title="Delete this issuance?">{deletionNotice(row, notifyIssuer)}</Alert>
          {#if row.credentialIds.length > 0}
            <NotifyIssuerSwitch bind:checked={notifyIssuer} disabled={deleting} />
          {/if}
          <div class="action-row">
            <button class="btn btn-md btn-destructive" type="button" disabled={deleting} onclick={remove}>
              {#if deleting}<Spinner />Deleting…{:else}Delete issuance{/if}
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
      <p class="muted" role="status"><Spinner />Loading issuance…</p>
    {/if}
  </div>
</section>
