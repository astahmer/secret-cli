# Security

[Back to the README](../README.md) · [Configuration and command reference](reference.md)

## Where raw values go

- Keep values in your vault. Share project configs only after checking that they contain references and metadata, not values. Keep `.secret.local.json`, session tokens, and authentication state out of version control.
- `secret run` and MCP `secret_run` pass resolved values to a child process as environment variables. The process can read them and pass them to its own children. Enable execution only for trusted agents, projects, and commands.
- `secret get`, `secret env`, clipboard actions, and credential helpers can all hand off raw values. In particular, rendering an `.env` file writes values to disk. Set `SECRET_DENY_PLAINTEXT_GET=1` to block `get` unless `--copy` is present. This is a guard for one CLI command, not access control for an untrusted shell.
- Run-output scrubbing looks for exact matches to injected values on captured stdout and stderr. It does not cover encoded or partial values, files, network traffic, or other ways to disclose a secret. The [leak scanner](reference.md#leak-scanning) is also limited to exact matches of values it can resolve.

## Audit log

Secret records metadata for many CLI operations and for MCP runs that reach execution and scans that resolve values. It does not record every invocation or MCP request. The JSON Lines log defaults to `~/.local/state/secret/audit.log` with mode `0600`; it rotates at 5 MiB and retains up to three older files.

```sh
secret audit --json
```

Records can include command, target, environment, caller, reason, working directory, pid, outcome, and error text. Resolved values are not intended as audit fields, but caller-provided metadata and diagnostic text are not a safe place for credentials. Do not put secret values in command arguments, aliases, `--caller`, or `--reason`.

| Setting | Effect |
| --- | --- |
| `--caller` / `SECRET_CALLER` | Override the CLI caller label (default `cli`; MCP records `mcp`). |
| `--reason` / `SECRET_REASON` | Attach a reason to a CLI operation. |
| `SECRET_AUDIT_FILE` / `SECRET_AUDIT_DIR` | Change the log file or its default directory. |
| `SECRET_NO_AUDIT=1` | Disable audit writes. |
