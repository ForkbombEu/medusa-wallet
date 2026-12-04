# Web wallet

`@medusa-wallet/web` (`packages/web`) is a client-only web frontend for medusa: Svelte 5, Vite and TypeScript, built into a static site. There is no backend. The wallet runs in the page through `@medusa-wallet/core` and `@medusa-wallet/browser`, and keeps its data in the browser's IndexedDB.

## Run and build

```sh
task web            # dev server on http://localhost:5173
task build          # tsc --build, then vite build into packages/web/dist
pnpm --filter @medusa-wallet/web preview   # serve the build on http://localhost:4173
```

`packages/web/dist` is plain static files: serve it from any host. Routes are hash routes, so no server rewrite is needed: `#/` (Home, its Issuances tab), `#/issuances` and `#/verifications` (the two tabs), `#/receive`, `#/credentials/<id>`, `#/issuances/<id>`, `#/issuances/<id>/log` (and `#/verifications/<id>/log` for OpenID4VP later), `#/settings`. The old `#/credentials` lands on the Issuances tab. To serve it from a sub-path, build with `vite build --base /path/`.

## Screens

| Screen       | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Home         | A hero with what the wallet does, **Receive a credential** and a disabled **Verify** (OpenID4VP is coming). Below it two tabs, each a route: **Issuances** and **Verifications**, with counts. Issuances is a table, newest first, of every issuance exchange plus every held credential no exchange stored (received before the wallet kept logs): type (the stored credential's, else the configuration the offer named, with `vct`/`doctype` from the logged issuer metadata when present), format, issuer, start date, a status chip (Succeeded, Failed, Pending, Received), and **Log** and **Delete** per row. A succeeded row links to its credential, a failed or pending one to the issuance. **Delete** confirms in a row under the item and deletes the exchange with the credentials it stored; **Delete all**, top right, confirms above the table and deletes every issuance exchange and every credential. Verifications shows an empty state. |
| Receive      | Paste an offer deeplink (`openid-credential-offer://`, `eu-eaa-offer://`, `haip-vci://` or https). **Inspect** resolves it and shows the issuer, the offered configurations and the grants. **Receive** runs the pre-authorized code flow. When the issuer requires a transaction code the page asks for it, honouring its length and input mode. On success the alert links to the credential and to the Issuances tab; on failure a link opens the log of the exchange that failed (core runs exchanges one at a time and stores each before the flow returns, so it is the newest issuance exchange).                                                                                                                                                                                                                                                                                                                                                      |
| Credential   | One view: claims as a compact table (nested keys grouped, images shown as images, long values folded behind Show all), the credential taken apart beside them (see Credential view below), **See the exchange log** when an issuance stored it, and **Delete** with an inline confirmation, which also deletes the exchanges that stored the credential.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Issuance     | A failed or pending issuance: the error (name, message, and the issuer's answer or other detail as JSON), status, issuer, what was offered, start and end, the credentials it stored, the offer URI; **See the exchange log**, and **Delete** with an inline confirmation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Exchange log | See Exchange log below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Settings     | CORS proxy URL and the insecure-http switch.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

Errors show the error name and message, with line breaks kept. An `IssuanceError` also shows what the issuer sent back, as JSON. Authorization-code offers can be inspected but not received, and there is no QR scanning.

## Exchange log

`#/issuances/<id>/log` shows one stored exchange (`wallet.exchanges`, see `docs/architecture.md`). The hero says whom the wallet talked to, the status, start and duration, and offers **Download JSON** (the exchange as stored, `medusa-exchange-<id>.json`) and **See the issuance**. Then one section per step, in order (Offer and metadata, Authorization, Issuance, Storage, Other), with when it started and how long it took; the exchange's error shows in the step that threw it, with its detail as JSON.

Each message is a native `<details>`: its summary is the method, the URL, the status (2xx green, 3xx indigo, 4xx orange, 5xx and no answer red, always as text too) and the time to the response headers. Opened, it shows the request and the response, each with its headers as a table and its body: JSON pretty-printed in the brand's code block, `application/x-www-form-urlencoded` decoded into a table with the form as sent under it, JWT and SD-JWT strings as sent, base64 bodies labelled with their content type, other text as is, and "No body" when there is none. A request that got no answer shows its error instead. Long values wrap; code blocks scroll past 350px. Bodies render only once a message is opened.

The log keeps tokens, codes and credentials in clear, like the rest of the store.

## Credential view

The credential page shows one view, after sdjwt.co's decoder, with everything decoded in the page. Four columns on desktop, stacked in this order on narrow screens (Delete stays below):

1. **Claims**: the compact claims table (nested keys grouped, images shown as images up to 96px, long values folded behind Show all; mdoc claims grouped by namespace);
2. **Encoded**: the credential, colour-coded and scrolling inside, flowing inline and wrapping at the column edge. For SD-JWT the compact string, with `.` and `~` as bold muted separators; for mdoc a hex dump of the IssuerSigned CBOR. A **Copy** button next to the heading copies the string (for mdoc the base64url) and says "Copied" briefly;
3. **Issuer-signed JWT and key binding** (mdoc: issuer-signed data and key binding): header, payload (with `_sd` and `_sd_alg`), signature and the key it verifies with (the `x5c` leaf's subject, issuer and validity, or a JWK); under them the key binding material: the payload's `cnf` key and, when the compact form ends with one, the key binding JWT, otherwise a note that it is created only when presenting. For mdoc: the COSE headers, the mobile security object, the signature with its certificate and the `deviceKeyInfo` key as JWK fields;
4. **Disclosures** (mdoc: issuer signed items): each with `Salt:`, `Claim:` and `Digest:` on one line apiece (mdoc: `Namespace:`, `Digest ID:`, `Random:`, `Digest:`), the value block, and whether the digest, computed with `_sd_alg` through WebCrypto, matches one in the signed part (mdoc: `valueDigests`).

A claim is linked to its disclosure (the deepest part of its path that has one; mdoc: its namespace and element), or to the payload when it is always visible.

Colours come from brand tokens: header indigo (`--brand-primary`), payload `--wallet`, signature `--credential`, disclosures `--success-border` (alternate ones dotted-underlined), key binding JWT `--warning-fg`, separators and CBOR framing `--fg-muted`; a legend names them. Every coloured part is an inline `role="button"` (a real `<button>` cannot flow inline across line breaks), operable with Enter and Space. Hover and focus preview the linked claim, section and part; a click selects them (heavier weight, outline and underline, so colour is not the only cue) and scrolls the others into view. Clicking a claim row, a section title or an encoded part does the same, and clicking again clears it. The brand has no dark theme, so there is no dark palette.

Decoding lives in pure modules under `src/lib`: `cbor.ts` (a CBOR walker that keeps byte offsets, including indefinite lengths and tag 24, no dependency), `x509.ts` (just enough DER to name a certificate), `sdjwt.ts` and `mdoc.ts`. They read nothing from Credo. Nothing is verified: signatures are not checked, only digests are matched.

## Settings and the proxy

Browsers block most cross-origin requests to issuers, so by default every cross-origin http(s) request goes through a CORS proxy, `https://it.proxy.credimi.io/`, as `<proxy>?url=<target>`. Settings are stored in `localStorage` under `medusa-web:settings`.

- **CORS proxy URL**: empty sends requests directly, which works only when the issuer allows this page's origin.
- **Allow insecure http**: core's `allowInsecureHttp`, for a capture-wallet on `http://localhost`.

**The proxy sees every request, including access tokens and the credentials you receive.** Use test data only, and a proxy you trust. Credentials and keys live in this browser's IndexedDB, in clear (see `docs/architecture.md`).

The proxy must let the `DPoP` header through its CORS preflight, or the token request fails in the browser with a "Request header field dpop is not allowed" error, and must expose `DPoP-Nonce` and `WWW-Authenticate`. The default, `https://it.proxy.credimi.io/`, runs [ghisa](https://github.com/ForkbombEu/ghisa) with the OpenID4VC headers (ForkbombEu/ghisa#4).

## Branding

The app loads `brand/style.css` first and `packages/web/src/app.css` after it, straight from `brand/` (no runtime copy: Vite fingerprints the fonts and logos next to the stylesheet). The favicon is emitted at `/favicon.svg` from `brand/logos/credimi_logo.svg`. The Credimi Extras banner and the small layout rules live in `app.css`. Both illustrations `DESIGN.md` names for empty states are unusable (`directives/HITL.md`, hitl-0004), so the empty states (no issuances, no verifications) are copy and a call to action. The Home hero uses the landing-page hero band (flow cards and a fact strip). Exchange statuses reuse the brand's status chip shape in the semantic colours of a pass (`--success`), an error (`--destructive`) and a flaky run (`--warning`); a credential stored before the log is neutral. JSON inside the Encoded view is shown in the brand's `shiki catppuccin-frappe code-display-scroller` block (scrolling inside, capped at 350px), highlighted by Shiki's fine-grained core API with only the `json` grammar, the `catppuccin-frappe` theme and the JavaScript regex engine (no WASM). Those load lazily, the first time a JSON block (Encoded view, issuer response) is shown: about 67 kB gzip in four extra chunks, against +0.7 kB gzip in the main bundle. Until they arrive, the same block shows the plain text.

The page prints a styled signature in the browser console on startup (`directives/BARIO.md`, Web Identity).

## Layout of the package

- `src/lib`: settings, the lazily opened wallet (`createWalletSource`), error and claim formatting, routing. Framework-free and unit-tested.
- `src/lib/exchanges.ts` (issuance rows, deletes) and `src/lib/log.ts` (body, status and timing formatting) read the exchange log; `src/lib/route.ts` the hash routes.
- `src/components`: one Svelte component per screen, plus the page chrome. Screens receive the wallet as a `GetWallet` function, so tests replace it with a stub and run no Credo.
- `vite.config.ts`: `events` and `buffer` alias to the npm packages, `global` is `globalThis`, and workspace packages resolve to their sources through the `medusa-source` condition.

## Checks

- `task lint` runs Biome, `tsc` for the other packages, `svelte-check` for this one (`pnpm check:web`), and stylelint's undefined-custom-property rule over `brand/style.css` and `app.css` (`pnpm lint:css`).
- `pnpm test` runs the web unit tests in jsdom with Testing Library.
- Biome formats the script blocks and lints the `.svelte` files, but its Svelte support is partial: it does not understand runes, so `noUnusedVariables`, `noUnusedImports`, `useConst` and `useImportType` are off for `*.svelte`, and `svelte-check` is the authority on them.
- `svelte-check` 4.7.9 cannot load TypeScript 7, so `packages/web` pins `typescript@6.0.3` for it alone; the rest of the repo uses 7.

## End-to-end smoke test

`packages/web/test/web.e2e.test.ts` builds and previews the app, creates a pre-authorized capture-wallet session from Node, then drives Chromium: it checks the branded shell and Home, pastes the deeplink, resolves it and asserts the issuer, configuration and grants, then receives the credential through the default proxy, checks that it appears in the Issuances tab as Succeeded, opens its log (steps Offer and metadata, Authorization, Issuance, Storage; the token request form-decoded, its answer holding an access token) and opens the credential, whose disclosure digests must all match.

```sh
CAPTURE_WALLET_URL=https://capture-wallet.credimi.io \
WEB_E2E_CHROME=~/.cache/ms-playwright/chromium-1234/chrome-linux64/chrome \
  pnpm exec vitest run --project e2e packages/web
```

It is skipped when `CAPTURE_WALLET_URL` is unset or no Chromium is found (`WEB_E2E_CHROME`, else the revision `playwright-core` expects).
