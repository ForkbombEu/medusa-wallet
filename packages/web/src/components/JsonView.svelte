<script lang="ts">
let { text, label }: { text: string; label: string } = $props()
</script>

<!-- DESIGN.md section 6: JSON is a focusable Catppuccin Frappe surface; Shiki's syntax spans are not bundled (see docs/web.md). -->
<div class="code-frame">
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <pre
    class="shiki catppuccin-frappe code-display-scroller"
    tabindex="0"
    aria-label={label}><code>{text}</code></pre>
</div>
