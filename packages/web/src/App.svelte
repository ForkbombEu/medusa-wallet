<script lang="ts">
import Chrome from './components/Chrome.svelte'
import CredentialDetail from './components/CredentialDetail.svelte'
import ExchangeLog from './components/ExchangeLog.svelte'
import Home from './components/Home.svelte'
import IssuanceDetail from './components/IssuanceDetail.svelte'
import Receive from './components/Receive.svelte'
import SettingsScreen from './components/Settings.svelte'
import Verify from './components/Verify.svelte'
import { authorizationResponse } from './lib/authorization.js'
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
// The authorization server sends the browser back to the callback page: Receive completes the login from there, at
// #/receive, and the code leaves the address bar.
const callback = authorizationResponse(location.href, import.meta.env.BASE_URL)
if (callback !== undefined) history.replaceState(null, '', `${import.meta.env.BASE_URL}${links.receive}`)
let redirectUrl = $state(callback)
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
    const next = parseRoute(location.hash)
    // Switching tabs on Home keeps the page where it is.
    if (next.name !== 'home' || route.name !== 'home') window.scrollTo(0, 0)
    route = next
  }
  addEventListener('hashchange', onhashchange)
  return () => removeEventListener('hashchange', onhashchange)
})
</script>

<Chrome {route}>
  {#if route.name === 'home'}
    <Home tab={route.tab} getWallet={wallet.get} />
  {:else if route.name === 'receive'}
    <Receive
      getWallet={wallet.get}
      proxyUrl={settings.proxyUrl}
      {redirectUrl}
      onredirecthandled={() => (redirectUrl = undefined)}
    />
  {:else if route.name === 'verify'}
    <Verify />
  {:else if route.name === 'credential'}
    <CredentialDetail id={route.id} getWallet={wallet.get} ondeleted={() => (location.hash = links.issuances)} />
  {:else if route.name === 'issuance'}
    <IssuanceDetail id={route.id} getWallet={wallet.get} ondeleted={() => (location.hash = links.issuances)} />
  {:else if route.name === 'log'}
    <ExchangeLog id={route.id} getWallet={wallet.get} />
  {:else}
    <SettingsScreen {settings} {onsave} />
  {/if}
</Chrome>
