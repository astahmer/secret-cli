# Secret

**Secrets for humans and AI agents.**

Keep credentials in Bitwarden, 1Password, or the macOS Keychain. Use one CLI to reference them by alias and inject them into applications when they run. AI agents can list aliases, check availability, and run commands through MCP without receiving raw values as tool results by default.

![SecretBar, the menu bar app](docs/assets/secretbar.png)

## Why Secret?

Your app may need a database URL or an API token. Your project config and agent usually don't need the value itself. Give the credential a name, point that name at a vault item, and let Secret resolve it when the app starts. Use the same aliases in your terminal, in scripts, and in agent workflows.

## Install

On macOS 14 or later, install the CLI with Homebrew:

```sh
brew install astahmer/tap/secret
```

[GitHub Releases](https://github.com/astahmer/secret-cli/releases) has a universal CLI archive for Apple Silicon and Intel Macs. The [install guide](docs/install.md) also covers the standalone installer, Nix, SecretBar, and backend setup.

## Run applications with secrets

Add a `.secret.json` at your project root. For example, with Bitwarden as the selected backend:

```json
{
  "secrets": {
    "DATABASE_URL": {
      "item": "my-app/database",
      "field": "password"
    }
  }
}
```

Replace `my-app/database` with the name of your vault item. Once the vault is unlocked, run:

```sh
secret run -- pnpm dev
```

Secret sets `DATABASE_URL` in the child process's environment. The config holds a reference, not the value, and this command doesn't write a `.env` file.

### CLI usage

With Bitwarden selected and unlocked, run from your project root. For a new vault item, `secret add` (an alias for `secret set`) prompts for the value without echoing it and adds the alias to `.secret.json`:

```sh
secret add DATABASE_URL --name my-app/database
```

If the item already exists and the alias isn't configured yet, register it without entering or overwriting its value:

```sh
secret adopt DATABASE_URL --item my-app/database
```

## Give AI agents tools, not credentials

Add the stdio server to an MCP client that uses `mcpServers` configuration:

```json
{
  "mcpServers": {
    "secret": {
      "command": "secret",
      "args": ["mcp"]
    }
  }
}
```

Use `secret_list` to discover configured aliases, `secret_check` to see if one resolves, and `secret_run` to run a command with the project's credentials injected. Secret replaces exact matches of injected values in captured stdout and stderr with `[scrubbed]` and records runs that reach execution in a local audit log by default. See the [MCP reference](docs/reference.md#mcp-tools) for working-directory and backend details.

## Features

- **Vault aliases:** Use Bitwarden, 1Password, or the macOS Keychain; CLI runs can mix backends per alias.
- **Checks before injection:** Declare a value rule or expiry date for required aliases in CLI `run` and `env`.
- **Leak scanning:** Search files for exact matches to current, resolvable values and report file, line, and alias.
- **Git credentials:** Map HTTPS hosts to vault-backed aliases.
- **SecretBar:** Search aliases, copy values, and review vault health from a macOS menu bar app.

## Security model

Secret doesn't replace your vault or its access controls. A process that receives a secret can read it and pass it on. Output scrubbing reduces accidental disclosure; it is not a sandbox and does not stop a process from writing a secret to disk, sending it over the network, or exposing it in a different form. Enable command execution only for agents and projects you trust. See [Security](docs/security.md) for what gets logged and where raw values can surface.

## Documentation

- [Installation and backend setup](docs/install.md)
- [Configuration and command reference](docs/reference.md)
- [Security and audit log](docs/security.md)
- [Man page](secret/secret.1) (`man secret` after installing the page)

## Built with

Swift for the CLI, SwiftUI for SecretBar, and the Model Context Protocol (MCP) for agent integration.
