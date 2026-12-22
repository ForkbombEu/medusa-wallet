<script lang="ts">
import type { IssuerNotification } from '@medusa-wallet/core'
import Chrome from './components/Chrome.svelte'
import CredentialDetail from './components/CredentialDetail.svelte'
import ExchangeLog from './components/ExchangeLog.svelte'
import Home from './components/Home.svelte'
import IssuanceDetail from './components/IssuanceDetail.svelte'
import Receive from './components/Receive.svelte'
import SettingsScreen from './components/Settings.svelte'
import Verify from './components/Verify.svelte'
import { authorizationResponse } from './lib/authorization.js'
import { type ReadDeploymentAttester, readDeploymentAttester } from './lib/deployment-attester.js'
import { links, parseRoute } from './lib/route.js'
import { loadSettings, type Settings, saveSettings } from './lib/settings.js'
import {
  createWalletSource,
  type FetchAnchor,
  fetchAnchor as fetchAnchorKeys,
  type WalletSource,
} from './lib/wallet.js'

interface Props {
  /** Replaced in tests; the app opens the browser wallet. */
  source?: (getSettings: () => Settings) => WalletSource
  storage?: Storage
  /** Replaced in tests; Settings fetches a federation anchor's keys through the browser platform. */
  fetchAnchor?: FetchAnchor
  /** Replaced in tests; Settings reads the key attester served beside the app. */
  readAttester?: ReadDeploymentAttester
}

let {
  source = createWalletSource,
  storage,
  fetchAnchor = fetchAnchorKeys,
  readAttester = readDeploymentAttester,
}: Props = $props()

// `source` and `storage` are injection points read once, at startup.
// svelte-ignore state_referenced_locally
let settings = $state(loadSettings(storage))
// The authorization server sends the browser back to the callback page: Receive completes the login from there, at
// #/receive, and the code leaves the address bar.
const callback = authorizationResponse(location.href, import.meta.env.BASE_URL)
if (callback !== undefined) history.replaceState(null, '', `${import.meta.env.BASE_URL}${links.receive}`)
let redirectUrl = $state(callback)
let route = $state(parseRoute(location.hash))
/** What a delete on a credential or issuance page told the issuers, shown on Home until the user leaves it. */
let notified = $state.raw<IssuerNotification[]>([])
// svelte-ignore state_referenced_locally
const wallet = source(() => settings)

function onsave(next: Settings): boolean {
  settings = next
  // The wallet reopens with the new settings on its next use.
  void wallet.close()
  return saveSettings(next, storage)
}

// Back to the issuances, carrying what the delete told the issuers.
function deleted(notifications: IssuerNotification[]) {
  notified = notifications
  location.hash = links.issuances
}

$effect(() => {
  const onhashchange = () => {
    const next = parseRoute(location.hash)
    // Switching tabs on Home keeps the page where it is.
    if (next.name !== 'home' || route.name !== 'home') window.scrollTo(0, 0)
    if (next.name !== 'home') notified = []
    route = next
  }
  addEventListener('hashchange', onhashchange)
  return () => removeEventListener('hashchange', onhashchange)
})
</script>

<Chrome {route}>
  {#if route.name === 'home'}
    <Home tab={route.tab} getWallet={wallet.get} notifications={notified} />
  {:else if route.name === 'receive'}
    <Receive
      getWallet={wallet.get}
      proxyUrl={settings.proxyUrl}
      findingsLevel={settings.findingsLevel}
      {redirectUrl}
      onredirecthandled={() => (redirectUrl = undefined)}
    />
  {:else if route.name === 'verify'}
    <Verify
      getWallet={wallet.get}
      proxyUrl={settings.proxyUrl}
      findingsLevel={settings.findingsLevel}
      requestUriPost={settings.requestUriPost}
      scopes={settings.scopes}
    />
  {:else if route.name === 'credential'}
    <CredentialDetail
      id={route.id}
      getWallet={wallet.get}
      ondeleted={deleted}
      findingsLevel={settings.findingsLevel}
    />
  {:else if route.name === 'issuance'}
    <IssuanceDetail id={route.id} getWallet={wallet.get} ondeleted={deleted} />
  {:else if route.name === 'log'}
    <ExchangeLog id={route.id} getWallet={wallet.get} findingsLevel={settings.findingsLevel} />
  {:else}
    <SettingsScreen {settings} {onsave} {fetchAnchor} {readAttester} />
  {/if}
</Chrome>
