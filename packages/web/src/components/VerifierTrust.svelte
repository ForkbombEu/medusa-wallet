<script lang="ts">
import type { VerifierTrust } from '@medusa-wallet/core'
import { verifierTrustView } from '../lib/trust.js'
import Alert from './Alert.svelte'

interface Props {
  /** Whether the wallet's trust policy trusts the request's signer, from the resolved request or the exchange. */
  trust: VerifierTrust
}

let { trust }: Props = $props()

const view = $derived(verifierTrustView(trust))
</script>

<Alert variant={view.variant} title={view.title}>
  <span class="error-message">{view.detail}</span>
</Alert>
