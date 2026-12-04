<script lang="ts">
import type { SegmentKind } from '../lib/anatomy.js'
import type { ClaimRow } from '../lib/format.js'
import ClaimValue from './ClaimValue.svelte'

interface Props {
  rows: ClaimRow[]
  /** The group (disclosure or payload) a claim belongs to; without it the rows are plain. */
  groupOf?: ((row: ClaimRow) => string) | undefined
  kindOf?: ((group: string) => SegmentKind) | undefined
  active?: string | undefined
  selected?: string | undefined
  onselect?: ((group: string) => void) | undefined
  onhover?: ((group: string | undefined) => void) | undefined
}

let { rows, groupOf, kindOf, active, selected, onselect, onhover }: Props = $props()

interface Line {
  row: ClaimRow
  /** The part of the path under its group, when the row sits in one. */
  name: string
  /** Set on the first row of a group: the group's name, shown as a heading row. */
  heading?: string
  indented: boolean
}

const split = (path: string) => /^([^.[]+)(?:\.|(?=\[))(.+)$/.exec(path)

// A group is two or more consecutive rows under the same first path segment (`address.country`, `address.region`),
// or, for mdoc, the rows of one namespace.
const lines = $derived.by(() => {
  const result: Line[] = []
  rows.forEach((row, index) => {
    const before = rows[index - 1]
    if (row.namespace !== undefined) {
      const first = before?.namespace !== row.namespace
      result.push({ row, name: row.path, ...(first && { heading: row.namespace }), indented: true })
      return
    }
    const own = split(row.path)
    const previous = before && split(before.path)
    const nextRow = rows[index + 1]
    const next = nextRow && split(nextRow.path)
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

function rowClick(event: MouseEvent, group: string | undefined) {
  if (group && !(event.target as Element).closest('.btn')) onselect?.(group)
}
</script>

<div class="test-table-wrap claims-wrap">
  <table class="test-table claims-table">
    <caption class="sr-only">Claims</caption>
    <thead><tr><th scope="col">Claim</th><th scope="col">Value</th></tr></thead>
    <tbody>
      {#each lines as line (`${line.row.namespace ?? ''}|${line.row.path}`)}
        {@const group = groupOf?.(line.row)}
        {#if line.heading}
          <tr class="claims-group"><th scope="rowgroup" colspan="2">{line.heading}</th></tr>
        {/if}
        <!-- Keyboard users use the claim name button in the row; the row click is the same action for the mouse. -->
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
        <tr
          data-claim-group={group}
          class:linked={group !== undefined}
          class:active={group !== undefined && active === group}
          class:selected={group !== undefined && selected === group}
          class="kind-{group && kindOf ? kindOf(group) : 'separator'}"
          onclick={(event) => rowClick(event, group)}
          onmouseenter={() => group && onhover?.(group)}
          onmouseleave={() => group && onhover?.(undefined)}
        >
          <td class="data claim-name" class:claim-indent={line.indented}>
            {#if group}
              <button
                type="button"
                class="claim-key"
                title={line.row.path}
                aria-pressed={selected === group}
                onfocus={() => onhover?.(group)}
                onblur={() => onhover?.(undefined)}
                onclick={(event) => {
                  event.stopPropagation()
                  onselect?.(group)
                }}>{line.name}</button
              >
            {:else}
              <span class="claim-key" title={line.row.path}>{line.name}</span>
            {/if}
          </td>
          <td class="cell-wrap"><ClaimValue row={line.row} /></td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
