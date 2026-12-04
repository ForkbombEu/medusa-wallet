<script lang="ts">
import { links } from '../lib/route.js'
import PageHero from './PageHero.svelte'
</script>

<PageHero
  title="Verify a credential"
  description="Present a credential this browser holds to a verifier over OpenID4VP, and keep every request and answer of the exchange."
/>

<section class="page-section" aria-labelledby="verify-title">
  <div class="container stack">
    <!-- DESIGN.md section 9: both empty-state illustrations are unusable (hitl-0004), so copy carries the state. -->
    <div class="empty-state">
      <h2 class="subsection-heading" id="verify-title">Verification is coming soon</h2>
      <p class="muted">
        Presenting credentials with OpenID4VP and DCQL is next. Its exchanges will show in the Verifications tab of Home.
      </p>
      <a class="btn btn-lg btn-primary" href={links.receive}>Receive a credential</a>
    </div>
  </div>
</section>
