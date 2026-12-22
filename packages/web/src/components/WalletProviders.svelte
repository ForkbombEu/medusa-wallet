<script lang="ts">
import type { DeploymentAttester as Attester } from '../lib/deployment-attester.js'
import {
  DEPLOYMENT,
  DEPLOYMENT_ATTESTER,
  OWN_ATTESTER,
  parseWalletProvider,
  walletProviderInputProblem,
} from '../lib/settings.js'
import Alert from './Alert.svelte'
import DeploymentAttester from './DeploymentAttester.svelte'

interface Props {
  /** The wallet providers to choose from, by URL; edited in place. */
  providers: readonly string[]
  /** The one that attests the holder keys, DEPLOYMENT, or null for medusa's own attester; edited in place. */
  provider: string | null
  /** The attester this deployment serves, offered only when there is one; undefined until it is read. */
  deploymentAttester: Attester | undefined
  /** Whether a plain-http provider is accepted, as the Network section says. */
  allowInsecureHttp: boolean
  /** Called whenever the list or the choice changes, so the form knows it is unsaved. */
  onchange: () => void
}

let {
  providers = $bindable(),
  provider = $bindable(),
  deploymentAttester,
  allowInsecureHttp,
  onchange,
}: Props = $props()

const HELP = {
  own: 'A self-signed test certificate signs: no request leaves for a provider, and an issuer that checks who attests may refuse it.',
  deployment:
    'This browser signs with the key this site gives everyone. If it is missing or not valid, the issuance fails: the wallet never signs with another one in its place.',
  provider:
    'Each new holder public key is sent to this provider. If it fails, so does the issuance: the wallet never signs in its place.',
}
const help = $derived(provider === null ? HELP.own : provider === DEPLOYMENT ? HELP.deployment : HELP.provider)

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
    <!-- A choice that is no longer served stays visible: hiding it would show another attester as the one in use. -->
    {#if deploymentAttester?.state === 'available' || provider === DEPLOYMENT}
      <option value={DEPLOYMENT}>{DEPLOYMENT_ATTESTER}</option>
    {/if}
    {#each providers as url (url)}
      <option value={url}>{url}</option>
    {/each}
  </select>
</label>
<p class="muted" id="wallet-provider-help">
  {help}
</p>

<DeploymentAttester attester={deploymentAttester} chosen={provider === DEPLOYMENT} />

<h3 class="subsection-heading">Wallet providers</h3>
{#if providers.length === 0}
  <Alert variant="info" title="No wallet providers">
    One of the attesters above signs every key attestation until you add a provider and choose it.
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
