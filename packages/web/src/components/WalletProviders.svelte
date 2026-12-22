<script lang="ts">
import { OWN_ATTESTER, parseWalletProvider, walletProviderInputProblem } from '../lib/settings.js'
import Alert from './Alert.svelte'

interface Props {
  /** The wallet providers to choose from, by URL; edited in place. */
  providers: readonly string[]
  /** The one that attests the holder keys, or null for medusa's own attester; edited in place. */
  provider: string | null
  /** Whether a plain-http provider is accepted, as the Network section says. */
  allowInsecureHttp: boolean
  /** Called whenever the list or the choice changes, so the form knows it is unsaved. */
  onchange: () => void
}

let { providers = $bindable(), provider = $bindable(), allowInsecureHttp, onchange }: Props = $props()

let typed = $state('')
const options = $derived({ allowInsecureHttp, providers })
const inputProblem = $derived(typed.trim() === '' ? undefined : walletProviderInputProblem(typed, options))
const candidate = $derived(typed.trim() !== '' && !inputProblem ? parseWalletProvider(typed, options) : undefined)

function add() {
  if (!candidate) return
  providers = [...providers, candidate]
  typed = ''
  onchange()
}

// Removing the provider in use leaves medusa's own attester in use, as the choice above then says.
function remove(url: string) {
  if (provider === url) provider = null
  providers = providers.filter((other) => other !== url)
  onchange()
}

// Enter in the add form adds the provider rather than saving the settings.
function onKey(event: KeyboardEvent) {
  if (event.key !== 'Enter') return
  event.preventDefault()
  add()
}
</script>

<label class="form-field">
  <span class="subsection-heading">Key attestations signed by</span>
  <select name="walletProvider" aria-describedby="wallet-provider-help" bind:value={provider} {onchange}>
    <option value={null}>{OWN_ATTESTER}</option>
    {#each providers as url (url)}
      <option value={url}>{url}</option>
    {/each}
  </select>
</label>
<p class="muted" id="wallet-provider-help">
  {provider === null
    ? 'A self-signed test certificate signs: no request leaves for a provider, and an issuer that checks who attests may refuse it.'
    : 'Each new holder public key is sent to this provider. If it fails, so does the issuance: the wallet never signs in its place.'}
</p>

<h3 class="subsection-heading">Wallet providers</h3>
{#if providers.length === 0}
  <Alert variant="info" title="No wallet providers">
    Medusa's own attester signs every key attestation until you add a provider and choose it.
  </Alert>
{:else}
  <div class="test-table-wrap">
    <table class="test-table">
      <caption class="sr-only">Wallet providers</caption>
      <thead>
        <tr>
          <th scope="col">Key attestation URL</th>
          <th scope="col"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each providers as url (url)}
          <tr>
            <td class="data cell-wrap">{url}</td>
            <td class="cell-fit">
              <button class="btn btn-sm btn-outline" type="button" aria-label="Remove {url}" onclick={() => remove(url)}>
                Remove
              </button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<h3 class="subsection-heading">Add a wallet provider</h3>
<div class="form-row">
  <label class="form-field form-field-grow">
    <span class="subsection-heading">Key attestation URL</span>
    <input
      name="walletProviderUrl"
      type="url"
      autocomplete="off"
      spellcheck="false"
      placeholder="https://wallet-provider.example/key-attestation/jwk-set"
      aria-invalid={inputProblem ? 'true' : undefined}
      aria-describedby="wallet-provider-url-help"
      bind:value={typed}
      onkeydown={onKey}
    />
  </label>
  <button class="btn btn-lg btn-outline" type="button" disabled={!candidate} onclick={add}>Add provider</button>
</div>
<p class="muted" id="wallet-provider-url-help">
  {inputProblem ??
    'An endpoint with the interface of the EUDI wallet provider: it takes a JWK Set and answers with a key attestation. Adding one does not choose it.'}
</p>
