<script lang="ts">
interface Props {
  /** Whether the delete also sends `credential_deleted` to the issuer; off unless the user turns it on. */
  checked?: boolean
  disabled?: boolean
}

let { checked = $bindable(false), disabled = false }: Props = $props()
</script>

<!-- DESIGN.md, Switch: an on/off checkbox painted as a track. -->
<label class="switch">
  <input type="checkbox" role="switch" name="notifyIssuer" bind:checked {disabled} />
  <span class="switch-track" aria-hidden="true"></span>
  Tell the issuer (credential_deleted)
</label>
