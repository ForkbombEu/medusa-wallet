<script lang="ts">
import type { IssuerNotification } from '@medusa-wallet/core'
import {
  deleteAllNotice,
  deleteIssuanceRow,
  deletionNotice,
  type IssuanceRow,
  notificationWarnings,
  STATUS_LABELS,
} from '../lib/exchanges.js'
import { formatDateTime, formatLabel } from '../lib/format.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import NotificationWarning from './NotificationWarning.svelte'
import NotifyIssuerSwitch from './NotifyIssuerSwitch.svelte'
import Spinner from './Spinner.svelte'

interface Props {
  rows: IssuanceRow[]
  getWallet: GetWallet
  /** Called after a delete, so the owner reloads the rows. */
  onchange: () => void
  /** What a delete made elsewhere (a credential or issuance page) told the issuers, until a delete here. */
  notifications?: IssuerNotification[] | undefined
}

let { rows, getWallet, onchange, notifications = [] }: Props = $props()

/** What the last delete here told the issuers (`credential_deleted`). */
let notified = $state.raw<IssuerNotification[] | undefined>()
const warnings = $derived(notificationWarnings(notified ?? notifications))

/** The row whose delete waits for confirmation, or `all` for Delete all. */
let confirming = $state<string | undefined>()
/** Tell the issuer, in the open confirmation; off whenever a confirmation opens. */
let notifyIssuer = $state(false)
let deleting = $state(false)
let error = $state.raw<unknown>()

function formats(row: IssuanceRow): string {
  const labels = new Set(row.items.flatMap((item) => (item.format ? [formatLabel(item.format)] : [])))
  return labels.size === 0 ? '—' : [...labels].join(', ')
}

// Names a row for assistive technology, so every Log and Delete button in the table says which row it acts on.
const rowName = (row: IssuanceRow) => `${row.items[0]?.label ?? 'issuance'}, ${formatDateTime(row.date)}`

function askToDelete(key: string) {
  notifyIssuer = false
  confirming = key
}

async function run(task: (wallet: Awaited<ReturnType<GetWallet>>) => Promise<IssuerNotification[]>) {
  deleting = true
  error = undefined
  notified = []
  try {
    notified = await task(await getWallet())
  } catch (cause) {
    error = cause
  } finally {
    deleting = false
    confirming = undefined
    onchange()
  }
}
</script>

<div class="stack">
  {#if error}
    <ErrorAlert {error} ondismiss={() => (error = undefined)} />
  {/if}
  <NotificationWarning {warnings} ondismiss={() => (notified = [])} />

  {#if rows.length === 0}
    <!-- DESIGN.md section 9: both empty-state illustrations are unusable (hitl-0004), so copy carries the state. -->
    <div class="empty-state">
      <h3 class="subsection-heading">No issuances yet</h3>
      <p class="muted">Receive a credential and the exchange shows up here, with its log.</p>
      <a class="btn btn-lg btn-primary" href={links.receive}>Receive a credential</a>
    </div>
  {:else}
    {#if confirming === 'all'}
      <div class="stack">
        <Alert variant="warning" title="Delete every issuance and credential?">
          {deleteAllNotice(rows, notifyIssuer)}
        </Alert>
        {#if rows.some((row) => row.credentialIds.length > 0)}
          <NotifyIssuerSwitch bind:checked={notifyIssuer} disabled={deleting} />
        {/if}
        <div class="action-row">
          <button class="btn btn-md btn-destructive" type="button" disabled={deleting} onclick={() => run((wallet) => wallet.credentials.deleteAll({ notifyIssuer }))}>
            {#if deleting}<Spinner />Deleting…{:else}Delete everything{/if}
          </button>
          <button class="btn btn-md btn-outline" type="button" disabled={deleting} onclick={() => (confirming = undefined)}>
            Cancel
          </button>
        </div>
      </div>
    {:else}
      <div class="table-toolbar">
        <button class="btn btn-md btn-outline" type="button" disabled={deleting} onclick={() => askToDelete('all')}>Delete all</button>
      </div>
    {/if}

    <div class="test-table-wrap">
      <table class="test-table issuances-table">
        <caption class="sr-only">Issuances</caption>
        <thead>
          <tr>
            <th scope="col">Type</th><th scope="col">Format</th><th scope="col">Issuer</th>
            <th scope="col">Date</th><th scope="col">Status</th><th scope="col"><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {#each rows as row (row.key)}
            <tr>
              <td class="test-name data cell-wrap">
                {#each row.items as item, index (index)}
                  <span class="row-item">
                    <a href={item.href}>{item.label}</a>
                    {#if item.verification === 'failed'}<span class="status-chip status-unverified">Unverified</span>{:else if item.verification === 'unchecked'}<span class="status-chip status-unchecked">Not checked</span>{/if}
                  </span>
                {/each}
              </td>
              <td class="cell-fit">{formats(row)}</td>
              <td class="data cell-wrap">{row.issuer ?? '—'}</td>
              <td class="data cell-fit">{formatDateTime(row.date)}</td>
              <td class="cell-fit"><span class="status-chip status-{row.status}">{STATUS_LABELS[row.status]}</span></td>
              <td class="cell-fit">
                <div class="row-actions">
                  {#if row.exchange}
                    <a class="btn btn-sm btn-outline" href={links.log(row.exchange.kind, row.exchange.id)} aria-label="Log of {rowName(row)}">
                      Log
                    </a>
                  {:else}
                    <span class="muted no-log">No log</span>
                  {/if}
                  <button
                    class="btn btn-sm btn-outline"
                    type="button"
                    disabled={deleting}
                    aria-expanded={confirming === row.key}
                    aria-label="Delete {rowName(row)}"
                    onclick={() => askToDelete(row.key)}
                  >
                    Delete
                  </button>
                </div>
              </td>
            </tr>
            {#if confirming === row.key}
              <tr class="confirm-row">
                <td colspan="6">
                  <div class="stack">
                    <Alert variant="warning" title={row.exchange ? 'Delete this issuance?' : 'Delete this credential?'}>
                      {deletionNotice(row, notifyIssuer)}
                    </Alert>
                    {#if row.credentialIds.length > 0}
                      <NotifyIssuerSwitch bind:checked={notifyIssuer} disabled={deleting} />
                    {/if}
                    <div class="action-row">
                      <button class="btn btn-md btn-destructive" type="button" disabled={deleting} onclick={() => run((wallet) => deleteIssuanceRow(wallet, row, { notifyIssuer }))}>
                        {#if deleting}<Spinner />Deleting…{:else}{row.exchange ? 'Delete issuance' : 'Delete credential'}{/if}
                      </button>
                      <button class="btn btn-md btn-outline" type="button" disabled={deleting} onclick={() => (confirming = undefined)}>
                        Cancel
                      </button>
                    </div>
                  </div>
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
