<script lang="ts">
import { parseVerifierTrustedClientId, verifierTrustedClientIdInputProblem } from '../lib/settings.js'
import Alert from './Alert.svelte'

interface Props {
  /** The client ids, prefix included, of verifiers trusted by name; edited in place. */
  clientIds: readonly string[]
  /** Called whenever the list changes, so the form knows it is unsaved. */
  onchange: () => void
}

let { clientIds = $bindable(), onchange }: Props = $props()

let typed = $state('')
const inputProblem = $derived(typed.trim() === '' ? undefined : verifierTrustedClientIdInputProblem(typed, clientIds))
const candidate = $derived(
  typed.trim() !== '' && !inputProblem ? parseVerifierTrustedClientId(typed, clientIds) : undefined,
)

function add() {
  if (!candidate) return
  clientIds = [...clientIds, candidate]
  typed = ''
  onchange()
}

function remove(index: number) {
  clientIds = clientIds.filter((_, position) => position !== index)
  onchange()
}

// Enter in the add form adds the client id rather than saving the settings.
function onKey(event: KeyboardEvent) {
  if (event.key !== 'Enter') return
  event.preventDefault()
  add()
}
</script>

<h3 class="subsection-heading">Trusted client identifiers</h3>
{#if clientIds.length === 0}
  <Alert variant="info" title="No trusted client identifiers">
    Verifiers are trusted only through the anchors. A request that authenticates a client id you add here is trusted
    by it.
  </Alert>
{:else}
  <div class="test-table-wrap">
    <table class="test-table">
      <caption class="sr-only">Trusted client identifiers</caption>
      <thead>
        <tr>
          <th scope="col">Client identifier</th>
          <th scope="col"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each clientIds as clientId, index (clientId)}
          <tr>
            <td class="data cell-wrap">{clientId}</td>
            <td class="cell-fit">
              <button class="btn btn-sm btn-outline" type="button" aria-label="Remove {clientId}" onclick={() => remove(index)}>
                Remove
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<h3 class="subsection-heading">Add a trusted client identifier</h3>
<div class="form-row">
  <label class="form-field form-field-grow">
    <span class="subsection-heading">Client identifier</span>
    <input
      name="verifierClientId"
      type="text"
      autocomplete="off"
      spellcheck="false"
      placeholder="x509_hash:…"
      aria-invalid={inputProblem ? 'true' : undefined}
      aria-describedby="verifier-client-id-help"
      bind:value={typed}
      onkeydown={onKey}
    />
  </label>
  <button class="btn btn-lg btn-outline" type="button" disabled={!candidate} onclick={add}>Add client id</button>
</div>
<p class="muted" id="verifier-client-id-help">
  {inputProblem ??
    'The full client id, prefix included: x509_hash, x509_san_dns, decentralized_identifier, verifier_attestation or openid_federation. An x509_san_dns or verifier_attestation one counts only when a verifier trust anchor vouches for its certificate or attester, or the keys of a verifier attester verify its attestation. To trust one verifier, prefer its x509_hash to pinning its certificate.'}
</p>
