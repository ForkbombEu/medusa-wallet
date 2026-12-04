# Web wallet

`@medusa-wallet/web` (`packages/web`) is a client-only web frontend for medusa: Svelte 5, Vite and TypeScript, built into a static site. There is no backend. The wallet runs in the page through `@medusa-wallet/core` and `@medusa-wallet/browser`, and keeps its data in the browser's IndexedDB.

## Run and build

```sh
task web            # dev server on http://localhost:5173
task build          # tsc --build, then vite build into packages/web/dist
pnpm --filter @medusa-wallet/web preview   # serve the build on http://localhost:4173
```

`packages/web/dist` is plain static files: serve it from any host. Routes are hash routes (`#/receive`, `#/credentials`, `#/credentials/<id>`, `#/settings`), so no server rewrite is needed. To serve it from a sub-path, build with `vite build --base /path/`.

## Screens

| Screen      | What it does                                                                                                                                                                                                                                                                                                                                      |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Receive     | Paste an offer deeplink (`openid-credential-offer://`, `eu-eaa-offer://`, `haip-vci://` or https). **Inspect** resolves it and shows the issuer, the offered configurations and the grants. **Receive** runs the pre-authorized code flow. When the issuer requires a transaction code the page asks for it, honouring its length and input mode. |
| Credentials | Lists held credentials: type, format, issuer, issued and expiry dates.                                                                                                                                                                                                                                                                            |
| Credential  | Claims as a compact table (nested keys grouped, images shown as images, long values folded behind Show all), the **Encoded** anatomy view (below), and **Delete** with an inline confirmation.                                                                                                                                                    |
| Settings    | CORS proxy URL and the insecure-http switch.                                                                                                                                                                                                                                                                                                      |

Errors show the error name and message, with line breaks kept. An `IssuanceError` also shows what the issuer sent back, as JSON. Authorization-code offers can be inspected but not received, and there is no QR scanning.

## Encoded view

The **Encoded** tab takes the credential apart, after sdjwt.co's decoder, with everything decoded in the page. Four columns on desktop (stacked on narrow screens):

1. the encoded credential, colour-coded and scrolling inside: for SD-JWT the compact string, for mdoc a hex dump of the IssuerSigned CBOR;
2. the issuer-signed part: header, payload (with `_sd` and `_sd_alg`), signature and the key it verifies with (the `x5c` leaf's subject, issuer and validity, or a JWK). For mdoc: the COSE headers, the mobile security object and the signature with its certificate;
3. key binding: the payload's `cnf` key and, when the compact form ends with one, the key binding JWT; otherwise a note that it is created only when presenting. For mdoc: the `deviceKeyInfo` key as JWK fields;
4. disclosures: each one's salt, claim, value and digest, computed with `_sd_alg` through WebCrypto and marked as matched to a digest in the signed part. For mdoc: each IssuerSignedItem with its digest checked against `valueDigests`.

Colours come from brand tokens: header indigo (`--brand-primary`), payload `--wallet`, signature `--credential`, disclosures `--success-border` (alternate ones dotted-underlined), key binding JWT `--warning-fg`, separators and CBOR framing `--fg-muted`; a legend names them. Every coloured part is a button: hover and focus preview its section, a click selects it (heavier weight, outline and underline, so colour is not the only cue) and scrolls the matching section into view; clicking a section selects its part in the encoded column. The brand has no dark theme, so there is no dark palette.

Decoding lives in pure modules under `src/lib`: `cbor.ts` (a CBOR walker that keeps byte offsets, including indefinite lengths and tag 24, no dependency), `x509.ts` (just enough DER to name a certificate), `sdjwt.ts` and `mdoc.ts`. They read nothing from Credo. Nothing is verified: signatures are not checked, only digests are matched.

## Settings and the proxy

Browsers block most cross-origin requests to issuers, so by default every cross-origin http(s) request goes through a CORS proxy, `https://it.proxy.credimi.io/`, as `<proxy>?url=<target>`. Settings are stored in `localStorage` under `medusa-web:settings`.

- **CORS proxy URL**: empty sends requests directly, which works only when the issuer allows this page's origin.
- **Allow insecure http**: core's `allowInsecureHttp`, for a capture-wallet on `http://localhost`.

**The proxy sees every request, including access tokens and the credentials you receive.** Use test data only, and a proxy you trust. Credentials and keys live in this browser's IndexedDB, in clear (see `docs/architecture.md`).

The proxy must let the `DPoP` header through its CORS preflight, or the token request fails in the browser with a "Request header field dpop is not allowed" error, and must expose `DPoP-Nonce` and `WWW-Authenticate`. The default, `https://it.proxy.credimi.io/`, runs [ghisa](https://github.com/ForkbombEu/ghisa) with the OpenID4VC headers (ForkbombEu/ghisa#4).

## Branding

The app loads `brand/style.css` first and `packages/web/src/app.css` after it, straight from `brand/` (no runtime copy: Vite fingerprints the fonts and logos next to the stylesheet). The favicon is emitted at `/favicon.svg` from `brand/logos/credimi_logo.svg`. The Credimi Extras banner and the small layout rules live in `app.css`. Both illustrations `DESIGN.md` names for empty states are unusable (`directives/HITL.md`, hitl-0004), so the empty state is copy and a call to action. JSON inside the Encoded view is shown in the brand's `shiki catppuccin-frappe code-display-scroller` block (scrolling inside, capped at 350px), highlighted by Shiki's fine-grained core API with only the `json` grammar, the `catppuccin-frappe` theme and the JavaScript regex engine (no WASM). Those load lazily, the first time a JSON block (Encoded view, issuer response) is shown: about 67 kB gzip in four extra chunks, against +0.7 kB gzip in the main bundle. Until they arrive, the same block shows the plain text.

The page prints a styled signature in the browser console on startup (`directives/BARIO.md`, Web Identity).

## Layout of the package

- `src/lib`: settings, the lazily opened wallet (`createWalletSource`), error and claim formatting, routing. Framework-free and unit-tested.
- `src/components`: one Svelte component per screen, plus the page chrome. Screens receive the wallet as a `GetWallet` function, so tests replace it with a stub and run no Credo.
- `vite.config.ts`: `events` and `buffer` alias to the npm packages, `global` is `globalThis`, and workspace packages resolve to their sources through the `medusa-source` condition.

## Checks

- `task lint` runs Biome, `tsc` for the other packages, `svelte-check` for this one (`pnpm check:web`), and stylelint's undefined-custom-property rule over `brand/style.css` and `app.css` (`pnpm lint:css`).
- `pnpm test` runs the web unit tests in jsdom with Testing Library.
- Biome formats the script blocks and lints the `.svelte` files, but its Svelte support is partial: it does not understand runes, so `noUnusedVariables`, `noUnusedImports`, `useConst` and `useImportType` are off for `*.svelte`, and `svelte-check` is the authority on them.
- `svelte-check` 4.7.9 cannot load TypeScript 7, so `packages/web` pins `typescript@6.0.3` for it alone; the rest of the repo uses 7.

## End-to-end smoke test

`packages/web/test/web.e2e.test.ts` builds and previews the app, creates a pre-authorized capture-wallet session from Node, then drives Chromium: it checks the branded shell, pastes the deeplink, resolves it and asserts the issuer, configuration and grants, then receives the credential through the default proxy and checks that it appears in the list.

```sh
CAPTURE_WALLET_URL=https://capture-wallet.credimi.io \
WEB_E2E_CHROME=~/.cache/ms-playwright/chromium-1234/chrome-linux64/chrome \
  pnpm exec vitest run --project e2e packages/web
```

It is skipped when `CAPTURE_WALLET_URL` is unset or no Chromium is found (`WEB_E2E_CHROME`, else the revision `playwright-core` expects).
