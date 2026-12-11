<script lang="ts">
import type { LogFact } from '../lib/log.js'

/** `label` names the table for assistive technology. */
let { facts, label }: { facts: LogFact[]; label: string } = $props()
</script>

<table class="log-table">
  <caption class="sr-only">{label}</caption>
  <tbody>
    {#each facts as fact (fact.label)}
      <tr><th scope="row">{fact.label}</th><td class="data">{fact.value}</td></tr>
    {/each}
  </tbody>
</table>
