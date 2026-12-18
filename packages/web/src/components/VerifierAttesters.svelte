<script lang="ts">
import type { VerifierAttester } from '@medusa-wallet/core'
import { parseVerifierAttester, verifierAttesterInputProblem } from '../lib/settings.js'
import Alert from './Alert.svelte'
import TrustAnchorKeys from './TrustAnchorKeys.svelte'

interface Props {
  /** The Verifier Attestation issuers trusted by their keys; edited in place. */
  attesters: readonly VerifierAttester[]
  /** Called whenever the list changes, so the form knows it is unsaved. */
  onchange: () => void
}

let { attesters = $bindable(), onchange }: Props = $props()

let issuer = $state('')
let jwks = $state('')
const started = $derived(issuer.trim() !== '' || jwks.trim() !== '')
const inputProblem = $derived(started ? verifierAttesterInputProblem(issuer, jwks, attesters) : undefined)
const candidate = $derived(started && !inputProblem ? parseVerifierAttester(issuer, jwks, attesters) : undefined)

function add() {
  if (!candidate) return
  attesters = [...attesters, candidate]
  issuer = ''
  jwks = ''
  onchange()
}

function remove(iss: string) {
  attesters = attesters.filter((attester) => attester.issuer !== iss)
  onchange()
}
</script>

<h3 class="subsection-heading">Verifier attesters</h3>
{#if attesters.length === 0}
  <Alert variant="info" title="No verifier attesters">
    A Verifier Attestation is trusted only through the anchors, when it carries a certificate chain. One that names its
    key by kid alone is checked with the keys its attester publishes at its iss followed by /jwks.json, which never
    makes the attester trusted. Add an attester's keys to trust the attestations it issues.
  </Alert>
{:else}
  <div class="test-table-wrap">
    <table class="test-table">
      <caption class="sr-only">Verifier attesters</caption>
      <thead>
        <tr>
          <th scope="col">Issuer</th><th scope="col">Keys</th>
          <th scope="col"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each attesters as attester (attester.issuer)}
          <tr>
            <td class="data cell-wrap">{attester.issuer}</td>
            <td class="cell-wrap"><TrustAnchorKeys keys={attester.jwks.keys} /></td>
            <td class="cell-fit">
              <button class="btn btn-sm btn-outline" type="button" aria-label="Remove {attester.issuer}" onclick={() => remove(attester.issuer)}>
                Remove
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<h3 class="subsection-heading">Add a verifier attester</h3>
<label class="form-field">
  <span class="subsection-heading">Issuer</span>
  <input
    name="attesterIssuer"
    type="text"
    autocomplete="off"
    spellcheck="false"
    placeholder="https://attester.example"
    bind:value={issuer}
  />
</label>
<label class="form-field">
  <span class="subsection-heading">Attester JWKS</span>
  <textarea
    name="attesterJwks"
    rows="6"
    spellcheck="false"
    autocomplete="off"
    placeholder={'{ "keys": [ … ] }'}
    aria-invalid={inputProblem ? 'true' : undefined}
    aria-describedby="attester-help"
    bind:value={jwks}
  ></textarea>
</label>
<p class="muted" id="attester-help">
  {inputProblem ??
    "The iss of its attestations and its public keys, from the attester's operator (capture-wallet publishes them at <iss>/jwks.json). OpenID4VP 1.0 §12 leaves how the key is obtained out of scope: the wallet fetches an unconfigured attester's keys from <iss>/jwks.json to check its signature, but trusts only the keys added here."}
</p>
<div class="action-row">
  <button class="btn btn-lg btn-outline" type="button" disabled={!candidate} onclick={add}>Add attester</button>
</div>
