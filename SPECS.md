# Project Specifications

## Selected backend and rationale

Node.js with TypeScript. The wallet is built on Credo-TS (`@credo-ts/*`), the TypeScript library our counterparty capture-wallet also uses, and the consuming tools are TypeScript. Go was not selected: Credo-TS has no Go equivalent for OpenID4VCI/OpenID4VP holder flows.

## Language and runtime versions

- TypeScript 7 (`typescript@7.0.2`), strict, ESM (`module`/`moduleResolution: nodenext`).
- Node.js `latest` via `mise.toml` (the template requires `node = "latest"`); `engines.node >= 22.13`, the first release whose built-in `node:sqlite` needs no flag.
- pnpm 11 (`packageManager` in `package.json`, `pnpm = "11"` in `mise.toml`), Task (`task = "latest"`), the GitHub CLI (`gh = "latest"`, used by the release workflow).

## Module or package identity

pnpm workspace `medusa-wallet`:

- `@medusa-wallet/core` (`packages/core`): wallet domain logic, platform-neutral.
- `@medusa-wallet/node` (`packages/node`): Node.js platform (`node:sqlite` storage, `node:crypto` keys).
- `@medusa-wallet/browser` (`packages/browser`): browser platform (IndexedDB storage, WebCrypto keys).
- `@medusa-wallet/cli` (`packages/cli`): command-line frontend, binary `medusa-wallet`.
- `@medusa-wallet/web` (`packages/web`, private): client-only web frontend, a static Svelte 5 + Vite build over core and the browser platform.
- `@medusa-wallet/config` (`packages/config`, private): data only, no code: `defaults.json`, the defaults the CLI and the web app start from (the Credimi test federation and CORS proxy, the EUDI wallet provider), in the format of a CLI config file.

## Frameworks and dependencies

- Credo-TS `@credo-ts/{core,node,openid4vc}` pinned to exact stable `0.7.5`. `packages/core` also depends on `@openid4vc/openid4vp` `0.6.0`, exactly the version Credo 0.7.5 resolves, to send OpenID4VP Authorization Error Responses Credo has no API for (`docs/architecture.md`, Dependency policy); it moves with Credo, never on its own. Likewise `@owf/mdoc` `0.8.2` and `@sd-jwt/core` `0.21.1`, the versions Credo 0.7.5 resolves (both from the OpenWallet Foundation Labs `identity-common-ts` repository, Apache-2.0), to report every check a received credential fails, one by one, where Credo stops at the first (`issuance/receipt.ts`, STANDARDS.md, Received credentials). `packages/node` depends on `@credo-ts/core` and `@credo-ts/node` only: storage is Node.js's built-in `node:sqlite` and keys are `@credo-ts/node`'s `NodeKeyManagementService` (`node:crypto`), so the Node.js platform loads no native addon. `@credo-ts/askar` `0.7.5` and `@openwallet-foundation/askar-nodejs@0.6.1` remain only as devDependencies of `packages/core`, for its test issuer and verifier. `packages/browser` depends on `@credo-ts/core` and `events` only; its tests use `fake-indexeddb`.
- Upgrade Credo only when an e2e test shows the pinned version lacks a protocol feature; record the gap in `docs/architecture.md`. Interop is defined by the specs in `STANDARDS.md`, not by matching the counterparty's library version.
- Web: Svelte 5 (`svelte@5.60.2`), Vite 8, `@sveltejs/vite-plugin-svelte`; `shiki@4.6.0` through its fine-grained core API (JSON grammar, Catppuccin Frappe theme, JavaScript regex engine), loaded lazily; `events` and `buffer` npm packages stand in for Node's. Tests: `@testing-library/svelte` + jsdom; one Playwright smoke test (`playwright-core`). Lint: `svelte-check` (with a pinned `typescript@6.0.3`, because svelte-check cannot load TypeScript 7) and stylelint's undefined-custom-property rule.
- CLI: `commander`. Tests: `vitest`. Lint/format: Biome. Dev runner: `tsx`. Release build: `esbuild@0.28.2` (exact, devDependency of `packages/cli`) bundles it for a Node.js single executable application built with Node.js's own `node --build-sea` (Node.js 25.5 or later), so no `postject`.

## Application architecture

```
packages/cli ──depends on──▶ packages/core ──wraps──▶ Credo-TS
      ├──────depends on──▶ packages/node (WalletPlatform: node:sqlite + node:crypto)
      └──────reads──────▶ packages/config (defaults.json)
packages/web ──depends on──▶ packages/core
      ├──────depends on──▶ packages/browser (WalletPlatform: IndexedDB + WebCrypto)
      └──────imports────▶ packages/config (defaults.json)
```

- core owns wallet state (keys, credentials), protocol flows and domain types (`Credential`, `Wallet`, ...). It takes configuration as arguments, returns data, and throws typed errors from `packages/core/src/errors.ts`. Credo types never cross its public API (`packages/core/src/index.ts`), except inside the `WalletPlatform` contract (`packages/core/src/platform.ts`) that platform packages build and frontends pass through to `openWallet`.
- core is platform-neutral: storage, keys and runtime dependencies (fetch, events, file system) come from the `WalletPlatform`. A platform package builds it from Credo pieces and does not depend on core; TypeScript checks it against the contract where a frontend passes it to `openWallet`.
- cli parses argv and environment, calls core, and renders results.
- config holds the frontends' defaults as data; core never reads it, so core names no federation and no proxy.
- web renders core's results in the page. It reaches the wallet through a small `GetWallet` function so screens are tested without Credo.

Details: `docs/architecture.md`.

## CLI, web, and API interfaces

CLI (`medusa-wallet`) and a client-only web UI. No API. The CLI's output contract: JSON results on stdout, diagnostics on stderr, non-zero exit code on failure; it prints an ASCII-art header on `--help`. Reference: `docs/cli.md`.

The web UI is subject to `DESIGN.md` and CREATE_PROJECT steps 5-8: it loads `brand/style.css` (with `brand/fonts` beside it) first and `packages/web/src/app.css` after it, straight from `brand/` with no runtime copy; it serves `credimi_logo.svg` as `/favicon.svg`; it carries the Credimi Extras banner (top strip and footer strip) in `app.css`; and it prints a styled console signature on startup (`directives/BARIO.md`). Reference: `docs/web.md`.

| Interface | Entry point                  | Run                                                |
| --------- | ---------------------------- | -------------------------------------------------- |
| CLI       | `medusa-wallet`              | `task run -- <args>`                               |
| Web       | `packages/web` (static site) | `task web`; `task build` emits `packages/web/dist` |

## Configuration

- Wallet storage is persistent and comes from the platform. On Node.js (`packages/node`) it is one SQLite file through `node:sqlite` holding records and private keys **in clear**, like the browser's IndexedDB: this is a test wallet, so there is no encryption at rest, and the wallet directory is created private to the user (`0700`). A wallet file Askar made (medusa's earlier Node.js store, told apart by Askar's `items` and `profiles` tables) is refused with a message to use a new wallet directory; it is not migrated. Some Node.js versions print an `ExperimentalWarning` when `node:sqlite` loads; the platform silences that warning only, since stderr is part of the CLI's output contract. There is no in-memory/ephemeral mode.
- Web settings (`packages/web`): the CORS proxy URL (default `https://it.proxy.credimi.io/`, empty means direct), allow-insecure-http, the issuer trust switch and the federation trust anchors (each with its JWKS), the issuer trust anchors (certificates, report only), the verifier trust anchors (certificates), trusted client ids and Verifier Attestation issuers with their keys, the wallet providers and the one that attests keys (the EUDI one by default, or medusa's own attester), and the findings settings (the level shown, strict mode and its areas), what `request_uri_method=post` sends (`wallet_metadata`, encryption key, `wallet_nonce`), the DCQL query of each OpenID4VP scope (empty by default), first-run values and **Restore defaults** from `packages/config/defaults.json`, persisted in `localStorage` (`medusa-web:settings`). The proxy sees tokens and credentials: test data only.
- Web authorization code flow: `redirect_uri` is the app's `callback` page (`<origin><base>callback`, served by a copy of `index.html` in the build), and the pending session, PKCE code verifier included, lives in the tab's `sessionStorage` (`medusa-web:pending-authorization`) until the callback page completes it. See `docs/web.md`.
- Browser (`packages/browser`): records live in an IndexedDB database (`name` option, default `medusa`) **in clear**, and keys are WebCrypto P-256 keys kept as non-extractable handles, persisted in the same database as structured-clone `CryptoKey`s: an ECDSA handle for ES256 and an ECDH handle for ECDH-ES (the ephemeral key of an OpenID4VP `direct_post.jwt` response, AES-GCM). WebCrypto binds a key to one algorithm and Credo does not say what a new key is for, so each key is generated extractable, read once into both handles, and only those are kept. That is a deliberate trade-off of a test wallet, not a hardened key store: it is what lets the browser answer `direct_post.jwt`, whose response is encrypted with ECDH-ES on a key Credo creates without saying it is for key agreement, with the same KMS that signs ES256. The private key exists as readable bytes only in the page, for the moment between generating it and importing it twice, and is never stored or logged. This is a test wallet, so there is no wallet key. The optional `proxyUrl` sends every cross-origin http(s) request through a CORS proxy as `<proxyUrl>?url=<encoded target>`, with its method, headers, body and cache mode; it is all-or-nothing, with no fallback from a direct request to the proxy. Without it requests go direct.
- The wallet store also keeps the RFC 7638 thumbprints of the last 500 response encryption keys OpenID4VP verifiers sent, with the `nonce`s of the last 10 requests that carried each (generic records `medusa: verifier-key`), only to report a key reused across requests (`vp.client_metadata.key_reused`).
- The wallet store also holds the exchange log (`wallet.exchanges`): every request medusa sent and every answer it got during each flow, failed ones included, with tokens and credentials in clear inside the store. See `docs/architecture.md` (Exchange log).
- Verifier transport (core `presentation/transport.ts`): the platform says whether the wallet can set `User-Agent` (`WalletPlatform.userAgent`: `settable` for `packages/node`, which sends an empty one to `request_uri` and `response_uri`; `runtime`, the default, for `packages/browser`). The browser platform's CORS proxy fetch forwards the credentials mode and referrer policy with the rest. See `STANDARDS.md` (OpenID4VP privacy of the transport).
- There is no wallet key: `MEDUSA_WALLET_KEY` is not read. The CLI reads its own and core's version from their `package.json` through JSON imports (`with { type: 'json' }`), and the defaults from `@medusa-wallet/config/defaults.json` the same way, so a bundler can inline them.
- CLI config file: one JSON file in the format of `packages/config/defaults.json` (`federation`, `issuer`, `verifier`, `keyAttestation`, `web`, `findings`, `strict`, `presentation`; one shared format for both apps), the first of `--config-file`, `MEDUSA_WALLET_CONFIG` and `<wallet-dir>/config.json` (when it exists); each section it gives replaces the default's, flags win over it, and stderr names it (`config: <file>`). See `docs/cli.md`, Config file.
- `MEDUSA_WALLET_DIR` or `--wallet-dir` (default `~/.medusa-wallet`) selects the storage directory; the store is `<dir>/wallet.db`.
- `--insecure-http` allows plain-http issuer URLs (core option `allowInsecureHttp`), for a local capture-wallet.
- Issuer trust (core option `trust`) defaults to `presented-chain`: received credentials are verified, but the trust anchor is the root of the chain they carry. A list of certificates (`{ certificates }`) names issuer trust anchors, reported against and never enforced: a chain that reaches none is a warning. The CLI reads them from config `issuer.trustAnchors` (none by default). See `docs/architecture.md`.
- Verifier trust (core option `verifierTrustAnchors`, report only): PEM or base64 DER certificates a verifier's Request Object `x5c` chain, or its Verifier Attestation's, must reach; none by default, which reports every `x509_*` request's chain as not validated, an error (OpenID4VP 1.0 §5.9.3 has the wallet validate it); with anchors, a request's chain that reaches none of them is an error too. Beside them, the Verifier Attestation issuers trusted by their keys (core option `verifierAttesters`, OpenID4VP 1.0 §12): each an `issuer`, the attestation's `iss`, and a JWKS of its public keys, none by default; an attestation from one of them is verified with those keys (the one a bare header `kid` names, else each), whatever its header carries (an `x5c` or `jwk` there checked as well and reported), and its issuer trusted when one verifies; without keys configured for its `iss` and a key in its header, medusa fetches `<iss>/jwks.json` through the wallet's fetch (logged, `allowInsecureHttp` for plain http), whose keys can verify the signature but never make the attester trusted. Beside them, the verifier trusted client ids (core option `verifierTrustedClientIds`, OpenID4VP 1.0 §5.9.3): full client ids, prefix included, none by default; a request that authenticates one of them is trusted by it (an `x509_san_dns` or `verifier_attestation` one only when a verifier trust anchor, or a configured attester's key, vouches for its certificate or attester). Checked apart from `trust`, which applies to received credentials only. `openid_federation` verifiers resolve to `federationTrustAnchors`, the federation's metadata policy applied to their metadata. See `STANDARDS.md` (Verifier trust rules).
- Issuer federation trust (core option `federationTrustAnchors`, report only) resolves each issuer's OpenID Federation trust chain to one of the anchors the caller gives, each with its JWKS, the federation's metadata policy applied to the issuer's metadata; with none, core skips the check. The CLI and the web app default to `https://federation.credimi.io`, its JWKS pinned in `packages/config/defaults.json`. See `docs/architecture.md` (Issuer trust).
- Key attestations (core option `walletProviderUrl`): the key attestation endpoint of the wallet provider that attests the holder keys when an issuer requires it, https unless `allowInsecureHttp`; none by default, and medusa's own self-signed attester signs. The holder's public key is sent to the provider. A provider that fails, fails the issuance: there is no fallback. The CLI defaults to the EUDI reference wallet provider (config `keyAttestation`: the providers and the one in use, `null` for medusa's own attester; `--wallet-provider <url>` / `--no-wallet-provider` win over it), and so does the web app, whose Settings (Key attestation) add, remove and choose providers. See `STANDARDS.md` and `docs/architecture.md` (Proof types).
- Findings and strict mode (core): every finding (code, severity, message, spec, step, area) is kept in the exchange log, `Exchange.findings`. Core option `strict` (`{ enabled, areas }`, areas `status`, `trust`, `issuance`, `presentation`; default off) refuses a flow for an `error` finding of an enabled area with `StrictModeError`. The issuer assessment (`issuance.resolveOffer`) reports what the offer and the issuer's metadata break as findings of area `issuance` (`vci.*`, `haip.vci.*`), refused in strict mode before any PAR or token request (`docs/architecture.md`, Issuer assessment); it verifies signed Credential Issuer Metadata itself (`issuance/signed-metadata.ts`, through Credo's JWS service, no new dependency). Credential status uses it as area `status`: every received credential that points at a Token Status List is checked before it is stored; without strict mode every problem is a finding; with it, the wallet refuses as the draft has a relying party refuse. The CLI turns strict mode on or off with `--strict` / `--no-strict` over config `strict.enabled`, its areas from config `strict.areas`, and prints findings from config `findings.level` up (default `warning`); the web app sets both in Settings (Findings). See `STANDARDS.md` (Findings and strict mode, Token Status List rules).
- OpenID4VP scopes (core `ResolveRequestOptions.scopes`): the DCQL query each `scope` value maps to, for a request by scope (OpenID4VP 1.0 §5.5); config `presentation.scopes` in the CLI, empty by default, so such a request is `invalid_scope`.
- `CAPTURE_WALLET_URL`: counterparty base URL for e2e tests. e2e suites are skipped when it is unset.

## Build, format, lint, and test commands

| Task                 | Runs                                                                                                                |
| -------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `task install`       | `pnpm install`                                                                                                      |
| `task format`        | `biome check --write .`                                                                                             |
| `task lint`          | Biome check, `tsc -p tsconfig.check.json`, `svelte-check` (web), stylelint custom-property lint, `task lint:design` |
| `task test`          | vitest `unit` and `web` projects                                                                                    |
| `task test:e2e`      | vitest `e2e` project against `CAPTURE_WALLET_URL`                                                                   |
| `task build`         | `tsc --build` (emits `packages/*/dist`), then `vite build` for the web app                                          |
| `task web`           | the web app's Vite dev server                                                                                       |
| `task run -- <args>` | the CLI from source                                                                                                 |
| `task sea`           | the CLI as one executable for this OS and architecture, `packages/cli/dist/sea/medusa-wallet-<os>-<arch>`           |
| `task release`       | `VERSION=x.y.z`: tags `vx.y.z` on an up-to-date, clean `main` and pushes the tag; CI builds and publishes           |

## Production and Docker execution

The CLI ships as a single executable, no image: `medusa-wallet-linux-x64` and `medusa-wallet-linux-arm64`, each a Node.js binary (the exact version the release workflow pins, 26.15.0) with the bundled CLI inside, published in the GitHub Release of each `vX.Y.Z` tag. `packages/cli/scripts/sea.ts` bundles `src/bin.ts` with esbuild into one CommonJS file (top-level await wrapped, `keepNames` for Credo's tsyringe/reflect-metadata, workspace packages from source through `medusa-source`, versions and defaults inlined from JSON imports, the optional native accelerators `bufferutil`, `utf-8-validate` and `cbor-extract` left out since their users fall back to JavaScript) and runs `node --build-sea`. A small prelude gives the bundle `import.meta.url` and drops the two deprecation warnings Node.js hides for code inside node_modules (`punycode` DEP0040, `new Buffer()` DEP0005), which bundled code would otherwise print. The executable needs no file beside it. How to cut a release: `docs/release.md`. The web app has one image: the root `Dockerfile` builds `packages/web` on `node:24.18.0-slim` with pnpm 11.1.2 (`pnpm install --frozen-lockfile` for the web app and the workspace packages it uses, then `vite build`) and serves `dist` from `nginxinc/nginx-unprivileged:1.30.6-alpine-slim` (both pinned by digest) as uid 101 on port 8080, with `packages/web/nginx.conf`: `callback` served from `callback/index.html` without a redirect, other unknown paths 404, fingerprinted `assets/` cached as immutable, pages `no-cache`, and `/healthz` for the `HEALTHCHECK`. The build argument `BASE_PATH` (default `/`) is Vite's `--base`. `.dockerignore` keeps dependencies, builds, `.git`, handoffs and secrets out of the context. Deploying it on Coolify: `docs/deploy-coolify.md`.

## Important directories

- `packages/core/src`, `packages/core/test` (`test/support/` holds test-only issuers and helpers).
- `packages/node/src`.
- `packages/browser/src`, `packages/browser/test`.
- `packages/cli/src`, `packages/cli/test`.
- `packages/config/defaults.json`: the frontends' defaults.
- `packages/web/src` (`lib/`, `components/`, `app.css`), `packages/web/test`.
- `docs/`: architecture, CLI reference, web wallet, deploying the web wallet on Coolify, testing against capture-wallet, cutting a release.
- `packages/cli/scripts/`: the single-executable build (`sea.ts`).
- `handoffs/`: local rolling handoffs (gitignored).

## Generated files

`packages/*/dist` (including the web build), `*.tsbuildinfo`, `coverage/`, and local `*.db` wallet files are all gitignored. `pnpm-lock.yaml` is generated and committed.

## Repository-specific constraints

- **Boundary:** core never imports `commander`, the cli package, the config package, Node.js built-ins (`node:*`), `@credo-ts/node`, `@credo-ts/askar` or `@openwallet-foundation/*`, and never uses the `process` or `console` globals. cli and web never import `@credo-ts/*`, `@openid4vc/*` or `@openwallet-foundation/*`. packages/node never imports `@credo-ts/askar` or `@openwallet-foundation/*`: it loads no native addon. Biome `noRestrictedImports` / `noRestrictedGlobals` overrides in `biome.json` enforce this. When the CLI needs a Credo capability, add it to core's public API.
- **Source resolution:** workspace packages resolve each other's TypeScript sources through the `medusa-source` export condition (`tsconfig.check.json`, `vitest.config.ts`, the `medusa` script), so development needs no build step. `tsc --build` uses `dist`.
- **Native builds:** pnpm 11 blocks dependency build scripts. Native packages are listed in `allowBuilds` in `pnpm-workspace.yaml` (Askar and koffi, for core's test issuer only, and esbuild); `cbor-extract` is denied because cbor-x falls back to JavaScript. Nothing the CLI or the web app runs needs a native addon.
- **Template-owned files** (`AGENTS.md`, `CONTRIBUTING.md`, `DESIGN.md`, `brand/`, `directives/`, `HITL/`, `docs/CREATE_PROJECT.md`) are kept byte-identical to credimi-extras-template and excluded from Biome.
- **Tests:** unit tests in `packages/*/test/*.test.ts`. Flows against a real counterparty go in `*.e2e.test.ts` and assert both what medusa stored and what capture-wallet recorded. The per-issuer suite (`packages/core/test/issuers-*.e2e.test.ts`, split into files that run in parallel, at most four at a time, sharing `test/support/issuer-suite.ts`) lists capture-wallet's credential issuers and, for each issuer × credential configuration × flow, creates a session and runs it through medusa. Combinations medusa cannot run yet are skipped with a metadata-derived reason. capture-wallet session options (offer delivery and scheme, digest algorithm, PID fixtures) run on one representative configuration per format, as do capture-wallet's misbehaving-issuer scenarios, which must fail with a typed error and store nothing (see `docs/testing-against-capture-wallet.md`).
- **Delivery:** small PRs, one branch each; ask the maintainer before pushing or opening each PR.
- **Release:** `.github/workflows/release.yml` runs on a pushed `v*.*.*` tag: a matrix job on `ubuntu-latest` (x64) and `ubuntu-24.04-arm` (arm64), with Node.js pinned exactly (`MISE_NODE_VERSION`, over `mise.toml`'s `latest`), stamps every package's version from the tag (`pnpm -r --include-workspace-root exec npm pkg set version=…`; nothing is committed), runs `task sea`, smoke-tests the executable (`--version` prints the version; with `--wallet-dir` in a temporary directory `credentials list` prints `[]` on create and on reopen, stderr empty) and uploads it; a release job (`contents: write`) then writes `SHA256SUMS` and runs `gh release create <tag> --verify-tag --generate-notes`. On a pull request touching the release files (the workflow, `packages/cli/scripts/`, `packages/cli/package.json`, `pnpm-lock.yaml`, `mise.toml`, `Taskfile.yml`) it is a dry run with version `0.0.0-dev`: build and smoke test, no release. `task release VERSION=x.y.z` cuts one (`docs/release.md`). The Coolify web deploy is separate and still follows `main`.
- **CI:** `.github/workflows/ci.yml` runs `task lint`, `task build`, `task test` and `task test:e2e` (against the hosted capture-wallet) on every pull request and on every push to `main`. `task build` is a job of its own because `task lint` type-checks one program over `tsconfig.check.json` (DOM lib for every package), not each package's build `tsconfig.json`. CI uses the same mise + Task harness as local validation. Third-party actions are pinned by commit SHA.
