<script lang="ts">
import type { ClaimRow } from '../lib/format.js'
import ClaimValue from './ClaimValue.svelte'

let { rows }: { rows: ClaimRow[] } = $props()

interface Line {
  row: ClaimRow
  /** The part of the path under its group, when the row sits in one. */
  name: string
  /** Set on the first row of a group: the group's name, shown as a heading row. */
  heading?: string
  indented: boolean
}

const split = (path: string) => /^([^.[]+)(?:\.|(?=\[))(.+)$/.exec(path)

// A group is two or more consecutive rows under the same first path segment: `address.country`, `address.region`.
const lines = $derived.by(() => {
  const result: Line[] = []
  rows.forEach((row, index) => {
    const own = split(row.path)
    const previous = rows[index - 1] && split((rows[index - 1] as ClaimRow).path)
    const next = rows[index + 1] && split((rows[index + 1] as ClaimRow).path)
    const grouped = own && ((previous && previous[1] === own[1]) || (next && next[1] === own[1]))
    if (!own || !grouped) {
      result.push({ row, name: row.path, indented: false })
    } else {
      const first = !(previous && previous[1] === own[1])
      result.push({ row, name: own[2] as string, ...(first && { heading: own[1] as string }), indented: true })
    }
  })
  return result
})
</script>

<div class="test-table-wrap claims-wrap">
  <table class="test-table claims-table">
    <caption class="sr-only">Claims</caption>
    <thead><tr><th scope="col">Claim</th><th scope="col">Value</th></tr></thead>
    <tbody>
      {#each lines as line (line.row.path)}
        {#if line.heading}
          <tr class="claims-group"><th scope="rowgroup" colspan="2">{line.heading}</th></tr>
        {/if}
        <tr>
          <td class="data claim-name" class:claim-indent={line.indented}>
            <span class="claim-key" title={line.row.path}>{line.name}</span>
          </td>
          <td class="cell-wrap"><ClaimValue row={line.row} /></td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
