# Configuration and command reference

[Back to the README](../README.md) · [Install and configure Secret](install.md) · [Security](security.md)

## Vaults and aliases

An alias names a vault `item` and optionally a `field` (default: `password`). `env` overrides the environment variable name, which otherwise matches the alias. `secret init DATABASE_URL` scaffolds a project config; edit the item name to match your vault.

Secret merges aliases from `~/.config/secret/config.json`, `.secret.json`, and `.secret.local.json`, in that order. Later entries replace earlier entries with the same alias. The project and local files are discovered by walking up from the current directory; `--config FILE` replaces the project file for CLI commands. A non-default environment can override aliases under `environments.<name>.secrets`. Run and env use aliases selected by the project and local configs, not every global alias.

For CLI commands that support per-alias backend selection, a single config can mix vaults:

```json
{
  "secrets": {
    "STRIPE_KEY": { "item": "op://Personal/Stripe/api_key", "backend": "1password" },
    "DATABASE_URL": { "item": "my-app/database", "field": "password", "backend": "bitwarden" },
    "LOCAL_TOKEN": { "item": "local-token", "backend": "keychain" }
  }
}
```

The 1Password backend reads `op://vault/item/field` references with `op read`. It reads plain item titles with `op item get`; `SECRET_ONEPASSWORD_VAULT` selects the vault for those titles.

### Adopt an existing item

`secret unaliased` lists vault items under `global/` that no alias declares. `secret get` can also try a vault lookup by name if no config declares the alias. To declare an alias without re-entering the value:

```sh
secret unaliased --json
secret adopt my-existing-token --global --expect nonempty
```

Pass `--item` to name a different item and `--field` to pick a field. In the global scope, SecretBar shows undeclared items under “In the vault, not declared” and offers Copy and Declare actions.

## Validation and expiry

`secret doctor` reports alias health using the configured backend for each alias. `secret check` runs it in non-interactive CI mode. `secret lint` checks the config and rule syntax offline. SecretBar uses health results to flag value-rule mismatches.

For required aliases, CLI `secret env` and `secret run` reject a value that violates its `expect` rule or has a past `expiresAt` date. `--allow-expired` bypasses the expiry check, not the value rule. This guarantee does not apply to `--optional` aliases or MCP `secret_run`.

```json
{
  "secrets": {
    "API_URL": { "item": "my-app/http", "field": "url", "expect": "url" },
    "API_TOKEN": { "item": "my-app/http", "field": "password", "expect": "nonempty", "expiresAt": "2027-01-31" }
  }
}
```

Rules include `string`, `nonempty`, `url`, `email`, `port`, `number`, `integer`, `boolean`, `json`, `base64`, `uuid`, `enum:dev,staging,prod`, and string constraints such as `string(startsWith=sk-)`. Use `secret edit <alias> --expect <rule>` or `secret edit <alias> --backend <name>` to update an alias declaration.

## Generate a value

`secret generate` prints a value by default without writing it to a vault. Supported kinds: `password`, `passphrase`, `token`, `hex`, `base64`, and `uuid`.

```sh
secret generate --kind password --length 40
secret generate --kind passphrase --words 5
```

## Credential integrations

Map Git HTTPS hosts to vault aliases in a config file. For example, with `GH_TOKEN` already declared:

```json
{
  "integrations": {
    "git": {
      "github.com": "GH_TOKEN",
      "gitlab.com/work": { "alias": "GITLAB_TOKEN", "username": "oauth2" }
    }
  }
}
```

```sh
git config --global credential.https://github.com.helper '!secret git-credential'
```

Git receives the raw credential through its helper protocol. `store` and `erase` do not modify the vault. To match by URL path, turn on Git's `credential.useHttpPath` for the relevant scope.

The CLI also implements `docker-credential` with mappings under `integrations.docker`. Its `get` action expects a JSON object with `ServerURL`, not the plain server address sent by [Docker's standard helper protocol](https://github.com/docker/docker-credential-helpers#development). It is not a drop-in `credsStore` helper.

## MCP tools

`secret mcp` serves MCP over stdin/stdout. Put `secret` on the client's PATH or use its absolute path in the [MCP configuration](../README.md#give-ai-agents-tools-not-credentials). Start the server in the project directory for automatic config detection, or pass `configPath` to individual tools that support it. `secret_check` and `secret_run` also accept `cwd`.

| Tool | Result |
| --- | --- |
| `secret_list` | Configured aliases and metadata, not resolved values. |
| `secret_check` | Availability and expiry metadata for one alias. Uses the active backend. |
| `secret_status` | Active backend, authentication and unlock state, daemon status, and audit path. |
| `secret_scan` | File, line, and alias for matches to resolvable configured values. |
| `secret_run` | Runs a command with project aliases from the active backend. Returns exit status and scrubbed stdout/stderr. |

Prefer an argument array such as `["pnpm", "test"]` for `secret_run`; a command string is passed to `/bin/sh -lc`. The default timeout is 60 seconds and the maximum is 300. Captured output is capped at 512 KiB per stream. Unlike CLI `run`, this tool does not enforce per-alias backend overrides, `expect`, or `expiresAt`.

## Leak scanning

```sh
secret scan .
secret scan src --alias STRIPE_KEY --json
```

Scan searches for exact matches to current, resolvable configured values of at least six characters. It skips common dependency and build directories during traversal, and skips binary files and files over 4 MiB. It reports locations and aliases rather than values; a hit exits with status 1. A clean result does not cover old, transformed, or unresolved values.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SECRET_CONFIG_DIR` | Override `~/.config/secret`. |
| `SECRET_BACKEND` | Override the default backend for one invocation: `bitwarden`, `1password`, or `keychain`. |
| `SECRET_ONEPASSWORD_VAULT` | Select the vault for plain 1Password item titles. |
| `SECRET_DAEMON=0` | Skip the Bitwarden `bw serve` daemon. |
| `SECRET_NO_BIOMETRICS=1` | Disable biometric session bootstrapping in the CLI. |

See the [security environment variables](security.md#audit-log), the [man page](../secret/secret.1), and `secret help` for more.
