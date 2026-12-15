# Releasing the CLI

A release publishes the CLI as single executables on GitHub: `medusa-wallet-linux-x64` and `medusa-wallet-linux-arm64`, with `SHA256SUMS`. Each is a Node.js binary with the bundled CLI inside (a Node.js single executable application): nothing to install beside it, no `node_modules`, no native addon. The web wallet is not part of a release.

## Cutting a release

From a clean checkout of `main`, up to date with `origin/main`:

```sh
task release VERSION=1.2.3
```

The task refuses unless the current branch is `main`, the working tree is clean, `HEAD` is `origin/main`, `VERSION` is `x.y.z` and the tag `v1.2.3` does not exist locally or on `origin`. It then creates the annotated tag `v1.2.3` and pushes it. Nothing is committed: the version in the `package.json` files stays `0.0.0` in git.

Pushing the tag starts `.github/workflows/release.yml`:

1. **build**, once on `ubuntu-latest` (x64) and once on `ubuntu-24.04-arm` (arm64), with Node.js 26.15.0 (`MISE_NODE_VERSION`, exact): `task install`; every package's version set to the tag's (`pnpm -r --include-workspace-root exec npm pkg set version=1.2.3`); `task sea`; a smoke test from a temporary directory (`--version` prints `1.2.3 (core 1.2.3)`; `--wallet-dir <tmp>/wallet credentials list` prints `[]` when it creates the wallet and again when it reopens it; stderr stays empty); the executable uploaded as a workflow artifact.
2. **release**, after both builds: `SHA256SUMS` over the two executables, then `gh release create v1.2.3 --verify-tag --generate-notes` with the three files. Release notes are GitHub's, generated from the merged pull requests.

If a build fails, no release is created. Fix the cause on `main`, delete the tag (`git push origin :refs/tags/v1.2.3` and `git tag -d v1.2.3`) and cut it again, or cut the next version.

## Dry run

A pull request that touches the release files (the workflow, `packages/cli/scripts/`, `packages/cli/package.json`, `pnpm-lock.yaml`, `mise.toml`, `Taskfile.yml`) runs the build job on both architectures with version `0.0.0-dev`, smoke test included, and publishes nothing.

## Building one locally

With Node.js 25.5 or later (it has `node --build-sea`):

```sh
task sea    # packages/cli/dist/sea/medusa-wallet-<os>-<arch>, for the OS and architecture of the Node.js running it
```

`pnpm --filter @medusa-wallet/cli sea --bundle` stops after the bundle, `packages/cli/dist/sea/medusa-wallet.cjs`, which any Node.js from 22.13 runs.

## Installing

Download from the release page, then:

```sh
chmod +x medusa-wallet-linux-x64
sha256sum --check --ignore-missing SHA256SUMS
./medusa-wallet-linux-x64 --help
```

## The web wallet

Releases do not touch the web deploy: Coolify still builds and deploys `main` on every push (`docs/deploy-coolify.md`).
