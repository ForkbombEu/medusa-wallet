# The web wallet (packages/web) as a static site served by nginx. See docs/deploy-coolify.md.
#
#   docker build -t medusa-web .
#   docker run --rm -p 8080:8080 medusa-web

# --- build: Node.js and pnpm, as the developer harness runs them -------------------------------------------------
FROM node:24.18.0-slim@sha256:6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d AS build

# The path the app is served from, absolute and ending in "/" (vite --base; docs/web.md). It sets the OAuth
# redirect_uri, <origin><BASE_PATH>callback.
ARG BASE_PATH=/

# pnpm as pinned by package.json's packageManager.
RUN npm install --global pnpm@11.1.2

WORKDIR /repo

# Manifests first, so dependencies are reinstalled only when they change.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/core/package.json packages/core/
COPY packages/browser/package.json packages/browser/
COPY packages/config/package.json packages/config/
COPY packages/web/package.json packages/web/
# Only the web app and the workspace packages it depends on: no Askar or other native Node.js modules.
RUN pnpm install --frozen-lockfile --filter "@medusa-wallet/web..."

COPY tsconfig.base.json ./
COPY brand brand
COPY packages/core packages/core
COPY packages/browser packages/browser
COPY packages/config packages/config
COPY packages/web packages/web

# Vite reads the defaults from packages/config/defaults.json, and resolves core and browser from their TypeScript sources (medusa-source condition): no tsc --build needed.
RUN case "$BASE_PATH" in /*/ | /) ;; *) echo "BASE_PATH must start and end with /: $BASE_PATH" >&2; exit 1 ;; esac \
  && pnpm --filter @medusa-wallet/web exec vite build --base "$BASE_PATH" \
  && test -f packages/web/dist/callback/index.html

# --- runtime: nginx as an unprivileged user on port 8080 ------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:1.30.6-alpine-slim@sha256:5d8bb9437d74a600ec5dbf90c035451c724dc33eac8d3a71078f6f8612c345f6

ARG BASE_PATH=/

COPY packages/web/nginx.conf /etc/nginx/conf.d/default.conf
# A root of its own, without the image's welcome page.
COPY --from=build /repo/packages/web/dist /usr/share/nginx/medusa${BASE_PATH}

USER 101
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --quiet --spider http://127.0.0.1:8080/healthz || exit 1
