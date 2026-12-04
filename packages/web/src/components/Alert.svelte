<script lang="ts">
import type { Snippet } from 'svelte'

interface Props {
  variant: 'success' | 'warning' | 'destructive' | 'info'
  title: string
  children?: Snippet
  ondismiss?: (() => void) | undefined
}

let { variant, title, children, ondismiss }: Props = $props()
</script>

<div class="alert alert-{variant}" role={variant === 'destructive' ? 'alert' : 'status'}>
  <svg class="alert-icon" viewBox="0 0 24 24" aria-hidden="true">
    {#if variant === 'success'}
      <path d="M18 6 7 17l-5-5" /><path d="m22 10-7.5 7.5L13 16" />
    {:else if variant === 'info'}
      <circle cx="12" cy="12" r="10" /><path d="M12 16v-4" /><path d="M12 8h.01" />
    {:else}
      <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3" /><path d="M12 9v4" /><path d="M12 17h.01" />
    {/if}
  </svg>
  <div>
    <p class="alert-title">{title}</p>
    {#if children}<div class="alert-body">{@render children()}</div>{/if}
  </div>
  {#if ondismiss}
    <button class="btn btn-sm btn-ghost" type="button" onclick={ondismiss}>Dismiss</button>
  {/if}
</div>
