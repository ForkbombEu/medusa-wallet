<script lang="ts">
import type { Credential } from '@medusa-wallet/core'
import { type Anatomy, describeEncoded, type Section, type SegmentKind } from '../lib/anatomy.js'
import ErrorAlert from './ErrorAlert.svelte'
import JsonView from './JsonView.svelte'

let { credential }: { credential: Pick<Credential, 'format' | 'raw'> } = $props()

let anatomy = $state.raw<Anatomy | undefined>()
let error = $state.raw<unknown>()
let selected = $state<string | undefined>()
let hovered = $state<string | undefined>()
let root = $state<HTMLElement | undefined>()

const active = $derived(hovered ?? selected)

$effect(() => {
  let current = true
  anatomy = undefined
  error = undefined
  selected = undefined
  describeEncoded(credential)
    .then((result) => {
      if (current) anatomy = result
    })
    .catch((cause: unknown) => {
      if (current) error = cause
    })
  return () => {
    current = false
  }
})

const LEGEND: Record<Exclude<SegmentKind, 'separator'>, string> = {
  header: 'Header',
  payload: 'Payload',
  signature: 'Signature',
  disclosure: 'Disclosures',
  kb: 'Key binding JWT',
}
const legend = $derived(
  (Object.keys(LEGEND) as Array<keyof typeof LEGEND>).filter((kind) =>
    anatomy?.segments.some((segment) => segment.kind === kind),
  ),
)

const scrollTo = (element: Element | null | undefined) => element?.scrollIntoView?.({ block: 'nearest' })

function selectFromSegment(group: string) {
  selected = selected === group ? undefined : group
  if (selected) scrollTo(root?.querySelector(`[data-section-group="${group}"]`))
}

function selectFromSection(group: string) {
  selected = selected === group ? undefined : group
  if (selected) scrollTo(root?.querySelector(`[data-segment-group="${group}"]`))
}

const matchText = {
  matched: 'Digest matches the signed part',
  unmatched: 'Digest not found in the signed part',
  unchecked: 'Digest not checked',
}
</script>

{#snippet card(section: Section, index = 0)}
  <article
    class="enc-section kind-{section.kind}"
    class:alt={index % 2 === 1}
    class:active={section.group !== undefined && active === section.group}
    class:selected={section.group !== undefined && selected === section.group}
    id="section-{section.key}"
    data-section-group={section.group}
  >
    <h4 class="enc-title">
      {#if section.group}
        {@const group = section.group}
        <button
          type="button"
          aria-pressed={selected === group}
          aria-label="Highlight {section.title} in the encoded credential"
          onclick={() => selectFromSection(group)}
          onmouseenter={() => (hovered = group)}
          onmouseleave={() => (hovered = undefined)}
          onfocus={() => (hovered = group)}
          onblur={() => (hovered = undefined)}>{section.title}</button
        >
      {:else}
        {section.title}
      {/if}
    </h4>
    {#if section.match}
      <p class="enc-match enc-match-{section.match}">{matchText[section.match]}</p>
    {/if}
    {#if section.facts}
      <dl class="enc-facts">
        {#each section.facts as [label, value] (label)}
          <div><dt>{label}</dt><dd>{value}</dd></div>
        {/each}
      </dl>
    {/if}
    {#if section.certificates}
      {#each section.certificates as certificate, number (number)}
        <dl class="enc-facts">
          <div><dt>Certificate {number + 1} subject</dt><dd>{certificate.subject}</dd></div>
          <div><dt>Issuer</dt><dd>{certificate.issuer}</dd></div>
          <div><dt>Valid</dt><dd>{certificate.notBefore} to {certificate.notAfter}</dd></div>
        </dl>
      {/each}
    {/if}
    {#if section.json !== undefined}
      <JsonView text={JSON.stringify(section.json, null, 2)} label="{section.title} as JSON" />
    {/if}
    {#if section.note}<p class="muted">{section.note}</p>{/if}
  </article>
{/snippet}

{#if error}
  <ErrorAlert {error} />
{:else if !anatomy}
  <p class="muted" role="status">Decoding the credential…</p>
{:else}
  <div class="encoded" bind:this={root}>
    <ul class="enc-legend" aria-label="Colour legend">
      {#each legend as kind (kind)}
        <li class="kind-{kind}"><span class="enc-swatch" aria-hidden="true"></span>{LEGEND[kind]}</li>
      {/each}
      <li class="kind-separator"><span class="enc-swatch" aria-hidden="true"></span>{anatomy.format === 'sd-jwt' ? 'Separators' : 'CBOR framing'}</li>
    </ul>
    <p class="muted">Select a coloured part of the encoded credential, or a section, to see the other.</p>

    <div class="enc-grid">
      <section class="enc-column enc-encoded" aria-labelledby="enc-encoded-title">
        <h3 class="subsection-heading" id="enc-encoded-title">{anatomy.encodedTitle}</h3>
        <div class="enc-binary" tabindex="-1">
          {#each anatomy.segments as segment, index (index)}
            {#if segment.group}
              {@const group = segment.group}
              <button
                type="button"
                class="enc-seg kind-{segment.kind}"
                class:alt={segment.kind === 'disclosure' && Number(group.replace('disclosure-', '')) % 2 === 1}
                class:active={active === group}
                class:selected={selected === group}
                data-segment-group={group}
                aria-label={segment.label}
                aria-pressed={selected === group}
                onclick={() => selectFromSegment(group)}
                onmouseenter={() => (hovered = group)}
                onmouseleave={() => (hovered = undefined)}
                onfocus={() => (hovered = group)}
                onblur={() => (hovered = undefined)}>{segment.text}</button
              >
            {:else}
              <span class="enc-seg kind-separator">{segment.text}</span>
            {/if}
          {/each}
        </div>
      </section>

      <section class="enc-column" aria-labelledby="enc-issuer-title">
        <h3 class="subsection-heading" id="enc-issuer-title">{anatomy.format === 'sd-jwt' ? 'Header, payload and signature' : 'Issuer-signed data'}</h3>
        <div class="enc-pane">{#each anatomy.issuer as section (section.key)}{@render card(section)}{/each}</div>
      </section>

      <section class="enc-column" aria-labelledby="enc-kb-title">
        <h3 class="subsection-heading" id="enc-kb-title">Key binding</h3>
        <div class="enc-pane">{#each anatomy.keyBinding as section (section.key)}{@render card(section)}{/each}</div>
      </section>

      <section class="enc-column" aria-labelledby="enc-disclosures-title">
        <h3 class="subsection-heading" id="enc-disclosures-title">
          {anatomy.format === 'sd-jwt' ? 'Disclosures' : 'Issuer signed items'}
          <span class="count-chip" aria-label="{anatomy.disclosures.length} items">{anatomy.disclosures.length}</span>
        </h3>
        <div class="enc-pane">{#each anatomy.disclosures as section, index (section.key)}{@render card(section, index)}{:else}
          <p class="muted">The credential discloses nothing selectively.</p>
        {/each}</div>
      </section>
    </div>
  </div>
{/if}
