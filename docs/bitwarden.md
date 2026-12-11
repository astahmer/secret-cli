# Set up a project for Bitwarden

The CLI links here when `env`, `run`, or `prune` cannot find a project config with aliases. Bitwarden is the default backend; the same project config format also works with 1Password and macOS Keychain.

1. [Configure and unlock your backend](install.md#backends).
2. In your project, run `secret init DATABASE_URL` and edit `.secret.json` to point to your vault item and field. See [Vaults and aliases](reference.md#vaults-and-aliases).
3. Run your app with `secret run -- pnpm dev`, replacing `pnpm dev` with your app's command. To use a nonstandard config path, pass `--config FILE` before the `--` separator.

[Back to the README](../README.md)
