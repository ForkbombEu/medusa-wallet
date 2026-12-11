<script lang="ts">
import type { Snippet } from 'svelte'

interface Props {
  /** What the panel holds, e.g. "Request Object". */
  title: string
  /** One line on what is inside, shown closed. */
  summary?: string | undefined
  children: Snippet
}

let { title, summary, children }: Props = $props()

// The content renders once opened, as a log message's does: it can hold several highlighted blocks.
let open = $state(false)
</script>

<details class="disclosure log-message" ontoggle={(event) => (open = event.currentTarget.open)}>
  <summary>
    <span class="log-summary">
      <span class="log-facet">{title}</span>
      {#if summary}<span class="log-url data">{summary}</span>{/if}
    </span>
  </summary>
  {#if open}
    <div class="disclosure-body log-detail">
      {@render children()}
    </div>
  {/if}
</details>
