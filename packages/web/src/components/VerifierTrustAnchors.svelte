<script lang="ts">
import { formatDate } from '../lib/format.js'
import { parseVerifierTrustAnchor, verifierAnchorView, verifierTrustAnchorInputProblem } from '../lib/settings.js'
import Alert from './Alert.svelte'

interface Props {
  /** The certificates verifiers are trusted through, PEM or base64 DER; edited in place. */
  anchors: readonly string[]
  /** Called whenever the list changes, so the form knows it is unsaved. */
  onchange: () => void
}

let { anchors = $bindable(), onchange }: Props = $props()

let pasted = $state('')
const views = $derived(anchors.map(verifierAnchorView))
const inputProblem = $derived(pasted.trim() === '' ? undefined : verifierTrustAnchorInputProblem(pasted, anchors))
const candidate = $derived(
  pasted.trim() !== '' && !inputProblem ? parseVerifierTrustAnchor(pasted, anchors) : undefined,
)
const candidateView = $derived(candidate ? verifierAnchorView(candidate) : undefined)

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

<h3 class="subsection-heading">Verifier trust anchors</h3>
{#if views.length === 0}
  <Alert variant="info" title="No verifier trust anchors">
    The wallet cannot validate a verifier's certificate chain until you add one: every x509 request carries an error
    finding, and strict mode for trust refuses it (OpenID4VP 1.0 §5.9.3).
  </Alert>
{:else}
  <div class="test-table-wrap">
    <table class="test-table">
      <caption class="sr-only">Verifier trust anchors</caption>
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

<h3 class="subsection-heading">Add a verifier trust anchor</h3>
<label class="form-field">
  <span class="subsection-heading">Certificate</span>
  <textarea
    name="verifierAnchor"
    rows="6"
    spellcheck="false"
    autocomplete="off"
    placeholder="-----BEGIN CERTIFICATE-----"
    aria-invalid={inputProblem ? 'true' : undefined}
    aria-describedby="verifier-anchor-help"
    bind:value={pasted}
  ></textarea>
</label>
<p class="muted" id="verifier-anchor-help">
  {inputProblem ??
    (candidateView?.summary
      ? `${candidateView.summary.subject}, valid until ${formatDate(new Date(candidateView.summary.notAfter))}.`
      : "A root or intermediate CA certificate, PEM or base64 DER, from the verifier's operator.")}
</p>
<div class="action-row">
  <button class="btn btn-lg btn-outline" type="button" disabled={!candidate} onclick={add}>Add certificate</button>
  {#if pasted.trim() !== ''}
    <button class="btn btn-lg btn-ghost" type="button" onclick={() => (pasted = '')}>Clear</button>
  {/if}
</div>
