<script lang="ts">
import type { RequestUriPostLog } from '@medusa-wallet/core'
import { prettyJson, requestUriPostFacts } from '../lib/log.js'
import JsonView from './JsonView.svelte'
import LogFacts from './LogFacts.svelte'

/** What medusa POSTed for `request_uri_method=post` and what came of it (OpenID4VP 1.0 §5.10.1). */
let { post }: { post: RequestUriPostLog } = $props()
</script>

<LogFacts facts={requestUriPostFacts(post)} label="Request URI POST" />
{#if post.sent.walletMetadata}
  <p class="log-label">wallet_metadata, as sent</p>
  <JsonView text={prettyJson(post.sent.walletMetadata)} label="wallet_metadata, as sent" />
{/if}
