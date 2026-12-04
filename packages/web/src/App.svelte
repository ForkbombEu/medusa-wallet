<script lang="ts">
import Chrome from './components/Chrome.svelte'
import CredentialDetail from './components/CredentialDetail.svelte'
import Credentials from './components/Credentials.svelte'
import Receive from './components/Receive.svelte'
import SettingsScreen from './components/Settings.svelte'
import { links, parseRoute } from './lib/route.js'
import { loadSettings, type Settings, saveSettings } from './lib/settings.js'
import { createWalletSource, type WalletSource } from './lib/wallet.js'

interface Props {
  /** Replaced in tests; the app opens the browser wallet. */
  source?: (getSettings: () => Settings) => WalletSource
  storage?: Storage
}

let { source = createWalletSource, storage }: Props = $props()

// `source` and `storage` are injection points read once, at startup.
// svelte-ignore state_referenced_locally
let settings = $state(loadSettings(storage))
let route = $state(parseRoute(location.hash))
// svelte-ignore state_referenced_locally
const wallet = source(() => settings)

function onsave(next: Settings): boolean {
  settings = next
  // The wallet reopens with the new settings on its next use.
  void wallet.close()
  return saveSettings(next, storage)
}

$effect(() => {
  const onhashchange = () => {
    route = parseRoute(location.hash)
    window.scrollTo(0, 0)
  }
  addEventListener('hashchange', onhashchange)
  return () => removeEventListener('hashchange', onhashchange)
})
</script>

<Chrome {route}>
  {#if route.name === 'receive'}
    <Receive getWallet={wallet.get} proxyUrl={settings.proxyUrl} />
  {:else if route.name === 'credentials'}
    <Credentials getWallet={wallet.get} />
  {:else if route.name === 'credential'}
    <CredentialDetail id={route.id} getWallet={wallet.get} ondeleted={() => (location.hash = links.credentials)} />
  {:else}
    <SettingsScreen {settings} {onsave} />
  {/if}
</Chrome>
