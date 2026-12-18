<script lang="ts">
import { formatDate } from '../lib/format.js'
import {
  type AnchorParty,
  certificateAnchorInputProblem,
  certificateAnchorView,
  parseCertificateAnchor,
} from '../lib/settings.js'
import Alert from './Alert.svelte'

interface Props {
  /** Whose trust anchors these are: the issuers' or the verifiers'. */
  party: AnchorParty
  /** The certificates, PEM or base64 DER; edited in place. */
  anchors: readonly string[]
  /** Called whenever the list changes, so the form knows it is unsaved. */
  onchange: () => void
}

let { party, anchors = $bindable(), onchange }: Props = $props()

const TEXT: Record<AnchorParty, { title: string; add: string; empty: string; hint: string }> = {
  issuer: {
    title: 'Issuer trust anchors',
    add: 'Add an issuer trust anchor',
    empty:
      "The wallet verifies every credential against the certificate chain it carries, and reports no credential's chain against anchors until you add one.",
    hint: "A root or intermediate CA certificate, PEM or base64 DER, from the issuer's operator.",
  },
  verifier: {
    title: 'Verifier trust anchors',
    add: 'Add a verifier trust anchor',
    empty:
      "The wallet cannot validate a verifier's certificate chain until you add one: every x509 request carries an error finding, and strict mode for trust refuses it (OpenID4VP 1.0 §5.9.3).",
    hint: "A root or intermediate CA certificate, PEM or base64 DER, from the verifier's operator.",
  },
}
const text = $derived(TEXT[party])

let pasted = $state('')
const views = $derived(anchors.map(certificateAnchorView))
const inputProblem = $derived(pasted.trim() === '' ? undefined : certificateAnchorInputProblem(party, pasted, anchors))
const candidate = $derived(
  pasted.trim() !== '' && !inputProblem ? parseCertificateAnchor(party, pasted, anchors) : undefined,
)
const candidateView = $derived(candidate ? certificateAnchorView(candidate) : undefined)

function add() {
  if (!candidate) return
  anchors = [...anchors, candidate]
  pasted = ''
  onchange()
}

function remove(index: number) {
  anchors = anchors.filter((_, position) => position !== index)
  onchange()
}
</script>

<h3 class="subsection-heading">{text.title}</h3>
{#if views.length === 0}
  <Alert variant="info" title="No {party} trust anchors">
    {text.empty}
  </Alert>
{:else}
  <div class="test-table-wrap">
    <table class="test-table">
      <caption class="sr-only">{text.title}</caption>
      <thead>
        <tr>
          <th scope="col">Subject</th><th scope="col">Valid until</th>
          <th scope="col"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each views as view, index (view.anchor)}
          {@const subject = view.summary?.subject ?? 'Unreadable certificate'}
          <tr>
            <td class="data cell-wrap">{subject}</td>
            <td class="data">{view.summary ? formatDate(new Date(view.summary.notAfter)) : '—'}</td>
            <td class="cell-fit">
              <button class="btn btn-sm btn-outline" type="button" aria-label="Remove {subject}" onclick={() => remove(index)}>
                Remove
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<h3 class="subsection-heading">{text.add}</h3>
<label class="form-field">
  <span class="subsection-heading">Certificate</span>
  <textarea
    name="{party}Anchor"
    rows="6"
    spellcheck="false"
    autocomplete="off"
    placeholder="-----BEGIN CERTIFICATE-----"
    aria-invalid={inputProblem ? 'true' : undefined}
    aria-describedby="{party}-anchor-help"
    bind:value={pasted}
  ></textarea>
</label>
<p class="muted" id="{party}-anchor-help">
  {inputProblem ??
    (candidateView?.summary
      ? `${candidateView.summary.subject}, valid until ${formatDate(new Date(candidateView.summary.notAfter))}.`
      : text.hint)}
</p>
<div class="action-row">
  <button class="btn btn-lg btn-outline" type="button" disabled={!candidate} onclick={add}>Add certificate</button>
  {#if pasted.trim() !== ''}
    <button class="btn btn-lg btn-ghost" type="button" onclick={() => (pasted = '')}>Clear</button>
  {/if}
</div>
