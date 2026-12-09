<script lang="ts">
import type { Credential } from '@medusa-wallet/core'
import { type Anatomy, claimGroup, condense, describeEncoded, type Section, type SegmentKind } from '../lib/anatomy.js'
import type { ClaimRow } from '../lib/format.js'
import { outlinePath } from '../lib/outline.js'
import ClaimsTable from './ClaimsTable.svelte'
import ErrorAlert from './ErrorAlert.svelte'
import JsonView from './JsonView.svelte'
import Spinner from './Spinner.svelte'

let { credential, rows }: { credential: Pick<Credential, 'format' | 'raw'>; rows: ClaimRow[] } = $props()

let anatomy = $state.raw<Anatomy | undefined>()
let error = $state.raw<unknown>()
let selected = $state<string | undefined>()
let hovered = $state<string | undefined>()
let copied = $state<'copied' | 'failed' | undefined>()
let root = $state<HTMLElement | undefined>()
let binary = $state<HTMLElement | undefined>()
let outline = $state<string | undefined>()
/** Disclosure cards the user opened, by section key: every card starts collapsed. */
let expanded = $state<Record<string, boolean>>({})

const active = $derived(hovered ?? selected)
const isMdoc = $derived(credential.format === 'mso_mdoc')

$effect(() => {
  let current = true
  anatomy = undefined
  error = undefined
  selected = undefined
  expanded = {}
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

const groupOf = (row: ClaimRow) => (anatomy ? claimGroup(anatomy, row) : '')
const kindOf = (group: string): SegmentKind =>
  anatomy?.segments.find((segment) => segment.group === group)?.kind ?? 'separator'

const scrollTo = (element: Element | null | undefined) => element?.scrollIntoView?.({ block: 'nearest' })

/** Selects a group, or clears it on a second click, and scrolls its other representations into view. */
function select(group: string, scrollTargets: Array<'segment' | 'section' | 'claim'>) {
  selected = selected === group ? undefined : group
  if (!selected) return
  const attribute = { segment: 'data-segment-group', section: 'data-section-group', claim: 'data-claim-group' }
  for (const target of scrollTargets) scrollTo(root?.querySelector(`[${attribute[target]}="${group}"]`))
}

function activate(event: KeyboardEvent, group: string) {
  if (event.key !== 'Enter' && event.key !== ' ') return
  event.preventDefault()
  select(group, ['section', 'claim'])
}

/** Traces one outline around the selected segment, however many lines it wraps over. */
function trace() {
  const segment = selected ? binary?.querySelector(`[data-segment-group="${selected}"]`) : undefined
  if (!binary || !segment) {
    outline = undefined
    return
  }
  // The outline's SVG covers the encoded box exactly, border included.
  const { left: x, top: y } = binary.getBoundingClientRect()
  const lines = [...segment.getClientRects()].map((rect) => ({
    left: rect.left - x,
    top: rect.top - y,
    right: rect.right - x,
    bottom: rect.bottom - y,
  }))
  outline = outlinePath(lines, 2)
}

$effect(() => {
  void selected
  void anatomy
  trace()
  if (!binary || typeof ResizeObserver === 'undefined') return
  const observer = new ResizeObserver(trace)
  observer.observe(binary)
  return () => observer.disconnect()
})

let timer: ReturnType<typeof setTimeout> | undefined
async function copy() {
  try {
    await navigator.clipboard.writeText(credential.raw)
    copied = 'copied'
  } catch {
    copied = 'failed'
  }
  clearTimeout(timer)
  timer = setTimeout(() => {
    copied = undefined
  }, 2000)
}
$effect(() => () => clearTimeout(timer))

const matchText = {
  matched: 'Digest matches the signed part',
  unmatched: 'Digest not found in the signed part',
  unchecked: 'Digest not checked',
}
</script>

{#snippet highlight(group: string, label: string)}
  <button
    type="button"
    aria-pressed={selected === group}
    aria-label="Highlight {label} in the encoded credential"
    onclick={() => select(group, ['segment', 'claim'])}
    onmouseenter={() => (hovered = group)}
    onmouseleave={() => (hovered = undefined)}
    onfocus={() => (hovered = group)}
    onblur={() => (hovered = undefined)}>{label}</button
  >
{/snippet}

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
        {@render highlight(section.group, section.title)}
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

<!-- A disclosure collapsed to three lines: its number and claim, its alert when it has one, its value on one line. -->
{#snippet disclosure(section: Section, index: number)}
  {@const open = expanded[section.key] === true}
  {@const label = `#${index + 1} : ${section.name ?? section.title}`}
  {@const details = `section-${section.key}-details`}
  <article
    class="enc-section enc-disclosure kind-{section.kind}"
    class:alt={index % 2 === 1}
    class:active={section.group !== undefined && active === section.group}
    class:selected={section.group !== undefined && selected === section.group}
    id="section-{section.key}"
    data-section-group={section.group}
  >
    <div class="enc-disclosure-head">
      <h4 class="enc-title">
        {#if section.group}{@render highlight(section.group, label)}{:else}{label}{/if}
      </h4>
      <button
        class="btn btn-sm btn-ghost enc-toggle"
        type="button"
        aria-expanded={open}
        aria-controls={details}
        aria-label="Details of {label}"
        onclick={() => (expanded[section.key] = !open)}
      ></button>
    </div>
    {#if section.match && section.match !== 'matched'}
      <p class="enc-match enc-match-{section.match}">{matchText[section.match]}</p>
    {/if}
    <p class="enc-value">{condense(section.json)}</p>
    <div class="enc-details" id={details} hidden={!open}>
      {#if open}
        {#if section.match === 'matched'}
          <p class="enc-match enc-match-matched">{matchText.matched}</p>
        {/if}
        {#if section.facts}
          <dl class="enc-facts">
            {#each section.facts as [name, value] (name)}
              <div><dt>{name}</dt><dd>{value}</dd></div>
            {/each}
          </dl>
        {/if}
        {#if section.json !== undefined}
          <JsonView text={JSON.stringify(section.json, null, 2)} label="{section.title} as JSON" />
        {/if}
        {#if section.note}<p class="muted">{section.note}</p>{/if}
      {/if}
    </div>
  </article>
{/snippet}

<div class="encoded" bind:this={root}>
  {#if anatomy}
    <ul class="enc-legend" aria-label="Colour legend">
      {#each legend as kind (kind)}
        <li class="kind-{kind}"><span class="enc-swatch" aria-hidden="true"></span>{LEGEND[kind]}</li>
      {/each}
      <li class="kind-separator">
        <span class="enc-swatch" aria-hidden="true"></span>{anatomy.format === 'sd-jwt' ? 'Separators' : 'CBOR framing'}
      </li>
    </ul>
    <p class="muted">Select a claim, a coloured part of the encoded credential, or a section: the others light up.</p>
  {/if}

  <div class="enc-grid">
    <section class="enc-column" aria-labelledby="enc-claims-title">
      <h3 class="subsection-heading" id="enc-claims-title">Claims</h3>
      {#if rows.length === 0}
        <p class="muted">The credential carries no claims.</p>
      {:else}
        <ClaimsTable
          {rows}
          groupOf={anatomy ? groupOf : undefined}
          kindOf={anatomy ? kindOf : undefined}
          {active}
          {selected}
          onselect={(group) => select(group, ['segment', 'section'])}
          onhover={(group) => (hovered = group)}
        />
      {/if}
    </section>

    {#if error}
      <div class="enc-wide"><ErrorAlert {error} /></div>
    {:else if !anatomy}
      <p class="muted enc-wide" role="status"><Spinner />Decoding the credential…</p>
    {:else}
      <section class="enc-column enc-encoded" aria-labelledby="enc-encoded-title">
        <div class="enc-heading">
          <h3 class="subsection-heading" id="enc-encoded-title">{anatomy.encodedTitle}</h3>
          <button
            class="btn btn-sm btn-copy"
            type="button"
            aria-label={isMdoc ? 'Copy the encoded mdoc as base64url' : 'Copy the encoded SD-JWT'}
            onclick={copy}
          >
            <svg class="btn-copy-icon" viewBox="0 0 24 24" aria-hidden="true">
              <rect width="14" height="14" x="8" y="8" rx="2" ry="2" /><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" />
            </svg>
            <span>Copy</span>
          </button>
          <span class="enc-copied" role="status">{copied === 'copied' ? 'Copied' : copied === 'failed' ? 'Copy failed' : ''}</span>
        </div>
        <div class="enc-binary-frame">
          {#if outline && selected}
            <svg class="enc-outline kind-{kindOf(selected)}" aria-hidden="true"><path d={outline} /></svg>
          {/if}
          <div class="enc-binary enc-binary-{anatomy.format}" bind:this={binary}>
            {#each anatomy.segments as segment, index (index)}
              {#if segment.group}
                {@const group = segment.group}
                <span
                  role="button"
                  tabindex="0"
                  class="enc-seg kind-{segment.kind}"
                  class:alt={segment.kind === 'disclosure' && Number(group.replace('disclosure-', '')) % 2 === 1}
                  class:active={active === group}
                  class:selected={selected === group}
                  data-segment-group={group}
                  aria-label={segment.label}
                  aria-pressed={selected === group}
                  onclick={() => select(group, ['section', 'claim'])}
                  onkeydown={(event) => activate(event, group)}
                  onmouseenter={() => (hovered = group)}
                  onmouseleave={() => (hovered = undefined)}
                  onfocus={() => (hovered = group)}
                  onblur={() => (hovered = undefined)}>{segment.text}</span
                >
              {:else}
                <span class="enc-seg kind-separator">{segment.text}</span>
              {/if}
            {/each}
          </div>
        </div>
      </section>

      <section class="enc-column" aria-labelledby="enc-issuer-title">
        <h3 class="subsection-heading" id="enc-issuer-title">
          {anatomy.format === 'sd-jwt' ? 'Issuer-signed JWT and key binding' : 'Issuer-signed data and key binding'}
        </h3>
        <div class="enc-pane">
          {#each anatomy.issuer as section (section.key)}{@render card(section)}{/each}
          <h4 class="enc-subhead">Key binding</h4>
          {#each anatomy.keyBinding as section (section.key)}{@render card(section)}{/each}
        </div>
      </section>

      <section class="enc-column" aria-labelledby="enc-disclosures-title">
        <h3 class="subsection-heading" id="enc-disclosures-title">
          {anatomy.format === 'sd-jwt' ? 'Disclosures' : 'Issuer signed items'}
          <span class="count-chip" aria-label="{anatomy.disclosures.length} items">{anatomy.disclosures.length}</span>
        </h3>
        <div class="enc-pane">
          {#each anatomy.disclosures as section, index (section.key)}{@render disclosure(section, index)}{:else}
            <p class="muted">The credential discloses nothing selectively.</p>
          {/each}
        </div>
      </section>
    {/if}
  </div>
</div>
