<script lang="ts">
import type { Snippet } from 'svelte'

interface Props {
  title: string
  description: string
  actions?: Snippet
}

let { title, description, actions }: Props = $props()
</script>

<section class="hero-band" aria-labelledby="page-title">
  <div class="container">
    <header class="section-intro">
      <div class="section-intro-heading">
        <h1 class="section-intro-title" id="page-title">{title}</h1>
      </div>
      <div class="section-intro-description"><p>{description}</p></div>
    </header>
    {#if actions}<div class="action-row">{@render actions()}</div>{/if}
  </div>
</section>
