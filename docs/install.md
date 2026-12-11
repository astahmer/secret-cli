# Install and configure Secret

[Back to the README](../README.md)

## macOS packages

The CLI packages target macOS 14 or later. Install with `brew install astahmer/tap/secret`, or download the universal CLI archive and `SHA256SUMS` from [GitHub Releases](https://github.com/astahmer/secret-cli/releases). The archive supports Apple Silicon and Intel Macs.

The [standalone installer](../install.sh) downloads that archive and checks its SHA-256 checksum when the release supplies a matching checksum entry:

```sh
curl -fsSL https://raw.githubusercontent.com/astahmer/secret-cli/main/install.sh | sh
```

It installs the binary in `/usr/local/bin` if writable, otherwise in `~/.local/bin`. Set `SECRET_VERSION` to pin a release or `SECRET_INSTALL_DIR` to change the destination. The archive and Homebrew formula include the man page; the installer copies it if the corresponding manual directory is writable.

## Nix

On Apple Silicon, the [flake](../flake.nix) exposes the CLI (with its man page) and SecretBar. On Intel Macs, use Homebrew or the release archive: the locked Nixpkgs revision no longer supports `x86_64-darwin`.

```sh
nix run github:astahmer/secret-cli -- status
nix profile add github:astahmer/secret-cli#secret
nix profile add github:astahmer/secret-cli#secretbar
```

Run `secretbar` to open `SecretBar.app`. The app uses the `secret` executable, so install the CLI too.

## Backends

Choose `bitwarden` (default), `1password`, or `keychain` under `backend` in `~/.config/secret/config.json`. `SECRET_BACKEND` overrides this default for an invocation. [Alias-level overrides](reference.md#vaults-and-aliases) are separate.

| Backend | Setup |
| --- | --- |
| Bitwarden | Install the official `bw` CLI, sign in, and unlock with `secret unlock`. |
| 1Password | Install `op`. Authenticate using the 1Password CLI, desktop integration, or a service account configured through `OP_SERVICE_ACCOUNT_TOKEN`. |
| macOS Keychain | Select `keychain` on macOS; no separate vault CLI is needed. |

Use `secret status` to check the selected backend before running a project.

## Build and package

The packages declare Swift tools version 5.9. On macOS, use a Swift toolchain that can build against the macOS 14 SDK or later, with Xcode for the SwiftUI app.

```sh
(cd secret && swift build -c release)
(cd secretbar && swift build -c release)
```

From the repository root, `scripts/package.sh --universal --formula` builds the CLI release archive, checksums, and Homebrew formula. The [release workflow](../.github/workflows/release.yml) publishes tagged builds and updates the tap when `HOMEBREW_TAP_DEPLOY_KEY` is configured.

The [end-to-end suite](../tests/e2e.py) runs against an isolated config with fake vault CLIs: `python3 tests/e2e.py` after building the CLI. The [MCP benchmark](../tests/bench-mcp.mjs) compares per-call subprocesses with a long-lived MCP server: `BENCH_WORKERS=1,4,8 node tests/bench-mcp.mjs`.
