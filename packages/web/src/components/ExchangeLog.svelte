<script lang="ts">
import type { Exchange, Finding, FindingSeverity } from '@medusa-wallet/core'
import { describeExchangeError } from '../lib/errors.js'
import { STATUS_LABELS } from '../lib/exchanges.js'
import { formatDateTime } from '../lib/format.js'
import { formatClock, formatDuration, keyAttestationFacts, STEP_TITLES } from '../lib/log.js'
import { links } from '../lib/route.js'
import type { GetWallet } from '../lib/wallet.js'
import Alert from './Alert.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import Findings from './Findings.svelte'
import HaipReport from './HaipReport.svelte'
import IssuerTrust from './IssuerTrust.svelte'
import LogFacts from './LogFacts.svelte'
import LogMessage from './LogMessage.svelte'
import PageHero from './PageHero.svelte'
import Spinner from './Spinner.svelte'
import VerificationRequestLog from './VerificationRequestLog.svelte'
import VerificationResponseLog from './VerificationResponseLog.svelte'
import VerifierTrust from './VerifierTrust.svelte'

let {
  id,
  getWallet,
  findingsLevel = 'warning',
}: { id: string; getWallet: GetWallet; findingsLevel?: FindingSeverity } = $props()

/** `null` once the wallet says there is no such exchange. */
let exchange = $state.raw<Exchange | null | undefined>()
let error = $state.raw<unknown>()

$effect(() => {
  let current = true
  exchange = undefined
  error = undefined
  getWallet()
    .then((wallet) => wallet.exchanges.get(id))
    .then((found) => {
      if (current) exchange = found ?? null
    })
    .catch((cause: unknown) => {
      if (current) error = cause
    })
  return () => {
    current = false
  }
})

// The exchange's error shows in the step that threw it, the last one with an error; else above the first step.
const errorStep = $derived(exchange ? exchange.steps.findLastIndex((step) => step.error !== undefined) : -1)
const duration = $derived(exchange ? formatDuration(exchange.startedAt, exchange.finishedAt) : undefined)
const description = $derived(
  exchange?.counterparty
    ? `Everything the wallet sent to ${exchange.counterparty} and everything it answered, step by step.`
    : 'Everything the wallet sent and everything it got back, step by step.',
)

/**
 * The findings shown with the step at `index`: those found in it, at the first step of that name; the first step also
 * takes those of no step, or of a step the exchange does not have.
 */
function findingsOf(current: Exchange, index: number): Finding[] {
  const step = current.steps[index]
  if (!step) return []
  const first = current.steps.findIndex((candidate) => candidate.name === step.name) === index
  const stepless = (finding: Finding) =>
    finding.step === undefined || !current.steps.some((candidate) => candidate.name === finding.step)
  return current.findings.filter(
    (finding) => (first && finding.step === step.name) || (index === 0 && stepless(finding)),
  )
}

/**
 * The step the HAIP 1.0 report shows with: the first presentation step, its answer's; without one (the request failed to
 * resolve, or strict mode refused it), the first request step.
 */
function haipStep(current: Exchange): number {
  const first = (name: string) => current.steps.findIndex((step) => step.name === name)
  return first('presentation') === -1 ? first('request') : first('presentation')
}

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`

function download() {
  if (!exchange) return
  const blob = new Blob([`${JSON.stringify(exchange, null, 2)}\n`], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `medusa-exchange-${exchange.id}.json`
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}
</script>

{#snippet heroActions()}
  {#if exchange}
    <button class="btn btn-lg btn-on-primary" type="button" onclick={download}>Download JSON</button>
    <!-- An issuance stores one credential for now: it is what the exchange produced, so it is where it leads. -->
    {#if exchange.kind === 'issuance' && exchange.credentialIds[0]}
      <a class="btn btn-lg btn-outline-on-primary" href={links.credential(exchange.credentialIds[0])}>See the credential</a>
    {:else if exchange.kind === 'issuance'}
      <a class="btn btn-lg btn-outline-on-primary" href={links.issuance(exchange.id)}>See the issuance</a>
    {:else if (exchange.kind === 'status' || exchange.kind === 'verification') && exchange.credentialIds[0]}
      <a class="btn btn-lg btn-outline-on-primary" href={links.credential(exchange.credentialIds[0])}>See the credential</a>
    {/if}
  {/if}
{/snippet}

{#snippet heroMeta()}
  {#if exchange}
    {STATUS_LABELS[exchange.status]} · Started <span class="data">{formatDateTime(new Date(exchange.startedAt))}</span>
    {#if duration}· took {duration}{/if}
  {/if}
{/snippet}

{#snippet exchangeError()}
  {#if exchange?.error}
    <ErrorAlert error={undefined} view={describeExchangeError(exchange.error)} />
  {/if}
{/snippet}

<PageHero
  title="Exchange log"
  {description}
  actions={exchange ? heroActions : undefined}
  meta={exchange ? heroMeta : undefined}
/>

{#if error || exchange === null || exchange === undefined || exchange.steps.length === 0}
  <section class="page-section" aria-labelledby="log-title">
    <div class="container stack">
      <header class="section-intro">
        <div class="section-intro-heading">
          <h2 class="section-intro-title" id="log-title">Steps</h2>
        </div>
      </header>
      {#if error}
        <ErrorAlert {error} />
      {:else if exchange === null}
        <Alert variant="warning" title="No such exchange">
          The wallet holds no exchange with this identifier: it may have been deleted.
          <a href={links.issuances}>See all issuances ↗</a>
        </Alert>
      {:else if exchange === undefined}
        <p class="muted" role="status"><Spinner />Loading the log…</p>
      {:else}
        {@render exchangeError()}
        <p class="muted">The wallet sent nothing in this exchange.</p>
      {/if}
    </div>
  </section>
{:else}
  {#each exchange.steps as step, index (index)}
    <section class="page-section log-step" class:page-section-white={index % 2 === 1} aria-labelledby="step-{index}">
      <div class="container stack">
        <header class="section-intro">
          <div class="section-intro-heading">
            <h2 class="section-intro-title" id="step-{index}">{STEP_TITLES[step.name]}</h2>
            <span class="count-chip" aria-label={plural(step.messages.length, 'message', 'messages')}>{step.messages.length}</span>
          </div>
          <div class="section-intro-description">
            <p>
              Started at <span class="data">{formatClock(step.startedAt)}</span>{#if formatDuration(step.startedAt, step.finishedAt)},
                took {formatDuration(step.startedAt, step.finishedAt)}{/if}.
            </p>
          </div>
        </header>

        {#if index === errorStep || (errorStep === -1 && index === 0)}
          {@render exchangeError()}
        {/if}
        {#if step.error && !(index === errorStep && exchange.error)}
          <Alert variant="destructive" title={step.error.name}>
            <span class="error-message">{step.error.message}</span>
          </Alert>
        {/if}

        {#if step.name === 'federation' && exchange.issuerTrust}
          <IssuerTrust trust={exchange.issuerTrust} />
        {/if}
        {#if step.name === 'request' && exchange.verifierTrust}
          <VerifierTrust trust={exchange.verifierTrust} />
        {/if}
        <Findings findings={findingsOf(exchange, index)} level={findingsLevel} />
        {#if exchange.profiles?.haip && index === haipStep(exchange)}
          <HaipReport report={exchange.profiles.haip} />
        {/if}

        {#if step.name === 'issuance' && exchange.keyAttestations}
          {#each exchange.keyAttestations as attestation, position (position)}
            <p class="log-label">Key attestation</p>
            <LogFacts facts={keyAttestationFacts(attestation)} label="Key attestation" />
          {/each}
          <p class="log-label">HTTP messages</p>
        {/if}

        {#if exchange.verification && (step.name === 'request' || step.name === 'presentation')}
          <p class="log-label">Decoded</p>
          {#if step.name === 'request'}
            <VerificationRequestLog request={exchange.verification.request} />
          {:else}
            <VerificationResponseLog log={exchange.verification} />
          {/if}
          <p class="log-label">HTTP messages</p>
        {/if}

        {#if step.messages.length === 0}
          <p class="muted">No request in this step: the wallet worked on its own.</p>
        {:else}
          <div class="log-messages">
            {#each step.messages as message, position (position)}
              <LogMessage {message} />
            {/each}
          </div>
        {/if}
      </div>
    </section>
  {/each}
{/if}
