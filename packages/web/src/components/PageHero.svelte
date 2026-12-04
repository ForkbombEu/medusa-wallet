<script lang="ts">
import type { Snippet } from 'svelte'

interface Props {
  title: string
  description: string
  actions?: Snippet | undefined
  /** The meta line under the actions (DESIGN.md section 8, hero band). */
  meta?: Snippet | undefined
  /** Flow cards beside the intro: the `<li>`s of an ordered list. */
  flow?: Snippet | undefined
  /** The fact strip under both columns: the `<div><dt/><dd/></div>`s of a list. */
  facts?: Snippet | undefined
}

let { title, description, actions, meta, flow, facts }: Props = $props()
</script>

{#snippet intro()}
  <header class="section-intro">
    <div class="section-intro-heading">
      <h1 class="section-intro-title" id="page-title">{title}</h1>
    </div>
    <div class="section-intro-description"><p>{description}</p></div>
  </header>
  {#if actions}<div class="action-row">{@render actions()}</div>{/if}
  {#if meta}<p class="hero-meta">{@render meta()}</p>{/if}
{/snippet}

<section class="hero-band" aria-labelledby="page-title">
  <div class="container">
    {#if flow}
      <div class="hero-grid">
        <div>{@render intro()}</div>
        <ol class="hero-flow" aria-label="How it works">{@render flow()}</ol>
      </div>
    {:else}
      {@render intro()}
    {/if}
    {#if facts}<dl class="hero-facts">{@render facts()}</dl>{/if}
  </div>
</section>
