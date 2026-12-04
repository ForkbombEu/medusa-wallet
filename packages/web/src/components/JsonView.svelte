<script lang="ts">
import { highlightJson } from '../lib/highlight.js'

let { text, label }: { text: string; label: string } = $props()

let html = $state<string | undefined>()

// Plain text shows at once; Shiki loads on demand and replaces it. If it fails, the plain text stays.
$effect(() => {
  let current = true
  html = undefined
  highlightJson(text)
    .then((result) => {
      if (current) html = result
    })
    .catch(() => {})
  return () => {
    current = false
  }
})
</script>

<!-- DESIGN.md section 6: JSON is a focusable Shiki Catppuccin Frappe block; it scrolls inside, capped at 350px. -->
<div class="code-frame" role="group" aria-label={label}>
  {#if html}
    <!-- Shiki's own output: the JSON text is escaped by the highlighter. -->
    {@html html}
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <pre class="shiki catppuccin-frappe code-display-scroller" tabindex="0"><code>{text}</code></pre>
  {/if}
</div>
