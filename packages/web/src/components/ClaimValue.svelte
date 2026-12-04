<script lang="ts">
import type { ClaimRow } from '../lib/format.js'

let { row }: { row: ClaimRow } = $props()

const LIMIT = 200
let expanded = $state(false)
const long = $derived(row.value.length > LIMIT)
</script>

{#if row.image}
  <img class="claim-image" src={row.image} alt={row.path} />
{:else if long && !expanded}
  <span>{row.value.slice(0, LIMIT)}…</span>
  <button
    class="btn btn-sm btn-ghost"
    type="button"
    aria-expanded="false"
    aria-label="Show all of {row.path}"
    onclick={() => (expanded = true)}>Show all ({row.value.length} characters)</button
  >
{:else}
  <span>{row.value}</span>
  {#if long}
    <button
      class="btn btn-sm btn-ghost"
      type="button"
      aria-expanded="true"
      aria-label="Show less of {row.path}"
      onclick={() => (expanded = false)}>Show less</button
    >
  {/if}
{/if}
