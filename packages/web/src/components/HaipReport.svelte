<script lang="ts">
import type { ProfileReport } from '@medusa-wallet/core'
import { profileSummary, ruleLabel } from '../lib/profiles.js'

interface Props {
  /** A HAIP 1.0 report of core's: of a request (`ResolvedPresentationRequest.profiles`, a failure's) or its exchange. */
  report: ProfileReport
}

let { report }: Props = $props()

const summary = $derived(profileSummary(report))
</script>

<div class="stack profile-report">
  <p class="subsection-heading">HAIP 1.0 profile:</p>
  <p>
    <span class="status-chip {summary.met ? 'status-met' : 'status-not-met'}">{summary.label}</span>
    {summary.count}. A report only: the wallet refuses for it only in strict mode, a request sent as haip-vp://.
  </p>
  <div class="test-table-wrap">
    <table class="test-table profile-table">
      <thead>
        <tr><th>Rule</th><th>Result</th><th>What happened</th><th>Spec</th></tr>
      </thead>
      <tbody>
        {#each report.items as item (item.rule)}
          <tr>
            <td><span class="test-name">{ruleLabel(item.rule)}</span>
              <span class="test-id row-item">{item.rule}</span></td>
            <td class="cell-fit"><span class="status-chip {item.met ? 'status-met' : 'status-not-met'}">{item.met ? 'Met' : 'Not met'}</span></td>
            <td class="cell-wrap">{item.detail}</td>
            <td class="profile-spec"><span class="data">{item.spec}</span></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>
