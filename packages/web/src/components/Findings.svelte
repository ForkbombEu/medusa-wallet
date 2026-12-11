<script lang="ts">
import type { Finding, FindingSeverity } from '@medusa-wallet/core'
import { AREA_LABELS, findingsView, SEVERITY_LABELS } from '../lib/findings.js'
import Alert from './Alert.svelte'

interface Props {
  /** What core found, as the exchange log keeps it. */
  findings: readonly Finding[]
  /** The least severe finding shown (Settings); the others stay in the exchange log. */
  level: FindingSeverity
  /** The alert's title; by default the number of findings shown. */
  title?: string | undefined
  /** The exchange log holding them, when the alert is not on it already. */
  log?: string | undefined
}

let { findings, level, title, log }: Props = $props()

const view = $derived(findingsView(findings, level))
</script>

{#if view.shown.length > 0}
  <Alert variant={view.variant} title={title ?? view.title}>
    <ul class="plain-list">
      {#each view.shown as finding, index (index)}
        <li>
          <span class="error-message">{SEVERITY_LABELS[finding.severity]} · {AREA_LABELS[finding.area]}: {finding.message}</span>
          <span class="data">{finding.code}</span>{#if finding.spec}{` · ${finding.spec}`}{/if}
        </li>
      {/each}
    </ul>
    {#if view.hidden > 0}
      <span>{view.hidden === 1 ? '1 more finding is' : `${view.hidden} more findings are`} below the level shown (Settings).</span>
    {/if}
    {#if log}<a href={log}>See the exchange log ↗</a>{/if}
  </Alert>
{/if}
