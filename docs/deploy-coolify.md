# Deploying the web wallet on Coolify

The web wallet (`packages/web`, see [web.md](web.md)) is a static site: no backend, no database. The root `Dockerfile` builds it and serves it with nginx. The one thing the server keeps is the deployment's [key attester](#the-deployments-key-attester), a test key whose private part is public on purpose. These are manual steps for a [Coolify](https://coolify.io) v4 instance; nothing in the repository talks to Coolify.

## The image

| Stage   | Image                                            | Does                                                                                                                          |
| ------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| build   | `node:24.18.0-slim` (pinned by digest)           | installs pnpm 11.1.2 (`packageManager`), `pnpm install --frozen-lockfile` for the web app and core/browser only, `vite build` |
| runtime | `nginxinc/nginx-unprivileged:1.30.6-alpine-slim` | serves `packages/web/dist` with `packages/web/nginx.conf`, as uid 101 on port 8080                                            |

The runtime image also takes the `openssl` command from `alpine/openssl:3.5.9` (pinned by digest), to make the key attester at the first start.

nginx-unprivileged is the official nginx image rebuilt to run as a non-root user on port 8080, maintained by the nginx team; the alpine-slim variant is about 39 MB with the app and has busybox `wget`, which the health check uses.

What the server answers:

| Path                      | Answer                                                                                                  |
| ------------------------- | ------------------------------------------------------------------------------------------------------- |
| `/`, `/index.html`        | the app, `Cache-Control: no-cache` (revalidated on every load, so a deploy shows at once)               |
| `/callback`, `/callback/` | the same page from `callback/index.html`, query kept, no redirect: the OAuth `redirect_uri` (see below) |
| `/assets/*`               | Vite's fingerprinted files, `Cache-Control: public, max-age=31536000, immutable`                        |
| `/favicon.svg`            | the Credimi mark, `no-cache`                                                                            |
| `/key-attester.json`      | the deployment's key attester, private key included, `no-cache`; `404` when it has none                 |
| `/healthz`                | `200 ok`, not logged                                                                                    |
| anything else             | `404`: the app's routes are hash routes (`/#/receive`), so no other path exists                         |

Text, scripts, styles and SVG are gzipped.

### Build argument

`BASE_PATH` (default `/`) is the only build-time setting, because it is the only one the app reads at build time (`import.meta.env.BASE_URL`, Vite's `--base`). It must start and end with `/`; the build fails otherwise. With `BASE_PATH=/wallet/` the app answers at `/wallet/` and its `redirect_uri` is `<origin>/wallet/callback`. Serving the app at the root of its own domain, the default, is the simple case: in a sub-path build the page still links `/favicon.svg` at the domain root, so the favicon is missing.

The CORS proxy URL and the insecure-http switch are not build settings: each browser keeps them in `localStorage` (Settings page), defaulting to `https://it.proxy.credimi.io/`.

## Run it locally

```sh
docker build -t medusa-web .
docker run --rm -p 8080:8080 -v medusa-attester:/var/lib/medusa medusa-web   # without -v: no key attester
# open http://localhost:8080
curl -I http://localhost:8080/callback   # 200, the same page
docker build --build-arg BASE_PATH=/wallet/ -t medusa-web:wallet .   # served at /wallet/
```

`docker ps` shows the container `healthy` once `/healthz` answers.

## Deploy on Coolify

Before you start: a server connected to Coolify with its proxy (Traefik) running, and a DNS `A`/`AAAA` record for the chosen domain, for example `wallet.example.com`, pointing at that server.

1. **New resource.** Open the project and environment, then **+ New**. Pick the source:
   - **Public Repository** for a public GitHub repository: paste its HTTPS URL and select **Check Repository**;
   - **Private Repository (with GitHub App)** when the repository is private and a GitHub App is set up in Coolify (Sources): pick the repository from the list;
   - **Private Repository (with Deploy Key)** for a private repository without a GitHub App: add the key Coolify shows as a read-only deploy key in GitHub.
2. **Branch:** `main` (or the branch to deploy).
3. **Build pack: Dockerfile.** Later it shows as **Build strategy** under **General**.
4. **Base Directory:** `/`. **Dockerfile Location:** `/Dockerfile`. The build needs the whole workspace (`brand/`, `packages/core`, `packages/browser`, `packages/config`), so the context is the repository root.
5. **Ports Exposes:** `8080`. Leave **Ports Mappings** empty: Coolify's proxy reaches the container on its network.
6. **Domains:** `https://wallet.example.com`. With `https://` Coolify's proxy obtains a Let's Encrypt certificate for it; the DNS record must resolve first.
7. **Environment variables:** none. To serve from a sub-path, set `BASE_PATH` as a build-time variable (see Build argument); otherwise leave it.
8. **Health check.** The image has its own `HEALTHCHECK` (`wget` on `/healthz`), which Coolify uses while its **Healthcheck** page is disabled. To configure it in Coolify instead, enable it with type HTTP, method `GET`, scheme `http`, host `localhost`, port `8080`, path `/healthz`, expected code `200`. Either way, a rolling update waits for the new container to be healthy before the old one stops.
9. **Persistent storage**, for the deployment's key attester (next section; without it the site works, but has none):
   1. Open **Configuration**, **Persistent Storage**, then **Add**, **Volume Mount**.
   2. **Name:** keep the suggested one, or `medusa-attester`. Coolify puts the resource's UUID before it.
   3. **Destination Path:** `/var/lib/medusa`, exactly.
   4. Select **Add**. The volume is mounted from the next deployment on: an application already running needs a **Redeploy**.

   Choose a Volume Mount, not a Directory Mount: a new Docker volume belongs to the image's user (uid 101), while a server directory must be made writable first (`chown 101:101 <directory>`).
10. **Deploy.** The deployment log shows the two Docker stages; then open the domain. The page title is "Medusa wallet" and `https://wallet.example.com/callback` answers 200.
11. **Redeploy on push.** Under **Advanced**, **Auto deploy**: choose deploy on push (webhooks).
    - With the GitHub App nothing else is needed.
    - With a public repository or a deploy key, open the application's **Webhooks**, copy the GitHub URL under **Manual Git webhooks**, set a long random **Webhook secret** and save; in GitHub (repository **Settings**, **Webhooks**, **Add webhook**) paste that URL as payload URL, content type `application/json`, the same secret, the push event only.

    Push to the branch and check **Deployments** for a webhook deployment. **Redeploy** in Coolify rebuilds by hand.

## The deployment's key attester

Some issuers require a key attestation: a signed statement about the key a credential is bound to (`STANDARDS.md`). The wallet's own attester is a key made in each browser, so an issuer would have to register one certificate per browser. This one is a single EC P-256 key and self-signed certificate for the whole deployment, `CN=Medusa PUBLIC TEST Key Attester`, valid ten years: an issuer registers its certificate once.

**Its private key is public.** `https://wallet.example.com/key-attester.json` serves it to anyone, because each browser signs with it itself and there is no signing server. Anyone can download it and sign as this attester, so its signature proves nothing about who signed. **No production issuer may register its certificate**: use it only with test issuers. The file holds nothing else; the holder keys never leave each browser.

How it is made (`packages/web/key-attester.sh`, run before nginx starts):

- At the first start with a volume on `/var/lib/medusa`, it writes `key-attester.json` there in one step. An interrupted start leaves no partial key, at most an empty or unfinished `.key-attester.*` file, which is never served.
- Later starts and deployments use that file and never change it. A file it cannot read is left as it is.
- With no volume, or one uid 101 cannot write, the site starts without the attester.

Each start logs one `key-attester:` line that says which of these happened, with the certificate's SHA-256 fingerprint. See it in the application's **Logs**.

### Get the certificate to register

In the app, **Settings**, **Key attestation**: **Copy certificate** or **Download certificate**. Choose **This deployment's attester** there, in each browser, to sign with it; the default stays the EUDI wallet provider. From a shell, give the issuer the certificate only, never the file:

```sh
curl -s https://wallet.example.com/key-attester.json | jq -r .certificate | base64 -d \
  | openssl x509 -inform DER -out medusa-attester.crt
```

### Check that it survives a redeploy

```sh
curl -s https://wallet.example.com/key-attester.json | jq -r .certificate | base64 -d \
  | openssl x509 -inform DER -noout -fingerprint -sha256
```

Run it, select **Redeploy**, run it again: the fingerprint must be the same, and the log line must say `using`, not `created`. If it says `no volume is mounted`, check the **Destination Path** above.

### Rotate it

1. Open the application's **Terminal**, choose the running container, and run `rm /var/lib/medusa/key-attester.json`.
2. Select **Restart**. The log says `created`, with a new fingerprint.
3. **Register the new certificate with every issuer that had the old one**, and have them remove the old: until then they see an unknown attester. Browsers use the new key from their next issuance.

The key is also lost, and a new one made at the next start, when the volume is deleted, renamed or cleaned up: keep **Delete Unused Volumes** off in the server's Docker cleanup. Deleting the application deletes its volumes by default. Preview deployments get a volume, and so an attester, of their own while **Add suffix for PR deployments** is on.

## The domain decides the redirect URI

The authorization code flow sends the browser to the issuer's login with `redirect_uri` set to `<origin><BASE_PATH>callback`, computed in the page from where it is served (`callbackUri` in `packages/web/src/lib/authorization.ts`), and `client_id` `medusa-wallet`. On `https://wallet.example.com` it is:

```text
https://wallet.example.com/callback
```

An authorization server that checks redirect URIs must have that exact URI registered for client `medusa-wallet`; capture-wallet accepts any. Changing the domain or `BASE_PATH` changes the URI. The login must finish in the same tab, since the pending session lives in its `sessionStorage` (see [web.md](web.md), Authorization code flow).

## The CORS proxy

The wallet calls issuers from the browser, through the CORS proxy set in Settings (default `https://it.proxy.credimi.io/`, [ghisa](https://github.com/ForkbombEu/ghisa)). Deploying the app does not deploy a proxy: the wallet works only while that proxy is up and answers CORS for the wallet's origin, letting the `DPoP` header through and exposing `DPoP-Nonce` and `WWW-Authenticate` (see [web.md](web.md), Settings and the proxy). The proxy sees every request, access tokens and credentials included: test data only.

## What lives where

Each browser keeps its own wallet (IndexedDB, in clear) and settings (`localStorage`) for the deployed origin. The server stores only the deployment's key attester, on its volume, so redeploying loses nothing, but a new domain starts every user with an empty wallet.
