# CLI reference

Binary: `medusa-wallet`. In this repo, run it from source with `task run -- <args>` (or `pnpm medusa <args>`).

## Output contract

- Results go to **stdout** as JSON (`credentials show --raw` prints the raw credential). mdoc byte values are rendered as base64url.
- Errors go to **stderr** as `error: <ErrorName>: <message>`. Issuer error bodies follow as JSON under `response`.
- Exit codes: `0` success, `1` the operation failed (issuer rejected, credential not found, ...), `2` usage error (bad arguments, missing `MEDUSA_WALLET_KEY`).

## Configuration

| Setting            | Source                                      | Default            |
| ------------------ | ------------------------------------------- | ------------------ |
| Wallet key         | `MEDUSA_WALLET_KEY` (environment only)      | required           |
| Wallet directory   | `--wallet-dir <dir>` or `MEDUSA_WALLET_DIR` | `~/.medusa-wallet` |
| Plain-http issuers | `--insecure-http`                           | off                |

The wallet is a persistent SQLite file, `<wallet-dir>/wallet.db`, created on first use. Issuer X.509 chains are trusted as presented (see `docs/architecture.md`, Trust).

## Commands

| Command                         | Description                                                                                |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `offer inspect <offer>`         | Resolve an offer and its issuer metadata without requesting anything                       |
| `receive <offer> [options]`     | Run the offer's issuance flow and store every credential returned (see below)              |
| `credentials list`              | List stored credentials (id, format, type, issuer, dates)                                  |
| `credentials show <id> [--raw]` | Show a credential with decoded claims, or print it as issued                               |
| `credentials import [file]`     | Store a compact SD-JWT VC or base64url mdoc from a file or stdin, **without verification** |
| `credentials delete <id>`       | Delete a stored credential                                                                 |

Offers are accepted by value or by reference, with the schemes `openid-credential-offer://`, `eu-eaa-offer://` and `haip-vci://`.

## Receiving

`receive` picks the flow from the offer's grants: the pre-authorized code flow when the offer has that grant, otherwise the authorization code flow (PAR, PKCE `S256`, DPoP). Any authorization option below selects the authorization code flow even when the offer has both grants.

| Option                 | Flow               | Effect                                                                                    |
| ---------------------- | ------------------ | ----------------------------------------------------------------------------------------- |
| `--tx-code <code>`     | pre-authorized     | transaction code, when the offer requires one                                             |
| `--config <id...>`     | both               | request only these credential configuration ids                                           |
| `--manual-login`       | authorization code | print the login URL to stderr, then read the URL the browser was redirected to from stdin |
| `--redirect-uri <uri>` | authorization code | OAuth `redirect_uri`, default `https://medusa-wallet.invalid/callback`                    |
| `--client-id <id>`     | authorization code | OAuth `client_id`, default `medusa-wallet`                                                |

Without `--manual-login`, medusa follows the authorization server's redirects itself and reads the code from the redirect to `redirect_uri`, which it never requests. That works when the server approves without a login, as capture-wallet's does; otherwise `receive` fails with `IssuanceError` and the server's answer, and `--manual-login` is the way through. With the default `redirect_uri` the browser ends on an error page, because `.invalid` never resolves: copy the address from the address bar and paste it.

```sh
task run -- receive "$OFFER" --manual-login
# stderr: Log in at:
#         https://issuer.example/authorize?client_id=medusa-wallet&request_uri=…
#         then paste the URL you were redirected to (https://medusa-wallet.invalid/callback...):
# stdin:  https://medusa-wallet.invalid/callback?iss=…&code=…
```
