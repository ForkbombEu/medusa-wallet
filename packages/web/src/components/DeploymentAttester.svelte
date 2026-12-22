<script lang="ts">
import type { DeploymentAttester } from '../lib/deployment-attester.js'
import { formatDate } from '../lib/format.js'
import Alert from './Alert.svelte'

interface Props {
  /** What this deployment serves; undefined until it is read. */
  attester: DeploymentAttester | undefined
  /** Whether it is the one chosen to sign. */
  chosen: boolean
}

let { attester, chosen }: Props = $props()

// One line: an alert keeps the line breaks of its text.
const PUBLIC_KEY =
  'Every browser that opens this site signs with the same key, and anyone can download it: its signature proves nothing about who signed. Register its certificate with test issuers only, never with a production one.'

let copied = $state<'copied' | 'failed' | undefined>()
let timer: ReturnType<typeof setTimeout> | undefined
$effect(() => () => clearTimeout(timer))

async function copy(pem: string) {
  try {
    await navigator.clipboard.writeText(pem)
    copied = 'copied'
  } catch {
    copied = 'failed'
  }
  clearTimeout(timer)
  timer = setTimeout(() => {
    copied = undefined
  }, 2000)
}

function download(pem: string) {
  const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'medusa-attester.pem'
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}
</script>

<h3 class="subsection-heading">This deployment's attester</h3>
{#if attester === undefined}
  <p class="muted" role="status">Checking whether this deployment serves an attester.</p>
{:else if attester.state === 'available'}
  {@const { certificate, pem, fingerprint } = attester}
  <Alert variant="warning" title="Its private key is public">
    {PUBLIC_KEY}
  </Alert>
  <div class="test-table-wrap">
    <table class="test-table">
      <caption class="sr-only">This deployment's attester certificate</caption>
      <thead>
        <tr><th scope="col">Subject</th><th scope="col">Valid until</th><th scope="col">SHA-256 fingerprint</th></tr>
      </thead>
      <tbody>
        <tr>
          <td class="data cell-wrap">{certificate.summary?.subject ?? 'Unreadable certificate'}</td>
          <td class="data">{certificate.summary ? formatDate(new Date(certificate.summary.notAfter)) : '—'}</td>
          <td class="data cell-wrap">{fingerprint}</td>
        </tr>
      </tbody>
    </table>
  </div>
  <div class="action-row">
    <button class="btn btn-lg btn-outline" type="button" onclick={() => copy(pem)}>Copy certificate</button>
    <button class="btn btn-lg btn-outline" type="button" onclick={() => download(pem)}>Download certificate</button>
    <span class="muted" role="status">{copied === 'copied' ? 'Copied' : copied === 'failed' ? 'Copy failed' : ''}</span>
  </div>
{:else}
  {@const reason =
    attester.state === 'absent'
      ? 'This deployment serves no key attester of its own.'
      : `This deployment's key attester cannot be used: ${attester.problem}.`}
  {#if chosen}
    <Alert variant="warning" title="The chosen attester is not available">
      {reason} An issuance that needs a key attestation fails until it is, or until you choose another attester.
    </Alert>
  {:else}
    <p class="muted">{reason}</p>
  {/if}
{/if}
