---
name: mcp-contract
description: Pin an MCP server's tool definitions and limit which tools it shows a model, with mcp-contract. Use when adding an MCP server to .mcp.json, Cursor, VS Code or Claude Desktop, when a server exposes tools the session should not have, or when `mcp-contract check` or `doctor` reports drift.
---

# Wrapping a stdio MCP server

`mcp-contract wrap <name>.jsonc` runs the server and hides every tool not in the
config's `allow` list. It also hides a tool whose description or schema changed
since it was recorded, until a person approves the change.

## Set up

- Servers already in a client config: `npx mcp-contract init` reads every client
  config it finds and writes `mcp-contract/<server>.jsonc` for each stdio server,
  then `init --apply` switches each client config over to
  `npx -y mcp-contract@<version> wrap <config>`, pinned to the version that ran. Remote (`url`) servers are listed, not
  wrapped: record each with `record <name>.jsonc --url <url>` (below).
- One server: `npx mcp-contract record <name>.jsonc --client-out .mcp.json -- <command> [args...]`.

Only tools the server marks read-only start switched on. Do not uncomment a
destructive or `unknown` tool on the user's behalf: switching a tool on is the
user's decision. Say which tools are off and what each does, and let them choose.
The `<name>.schema.json` beside the config is the record `wrap` enforces;
commit both.

## When the server changes

- `npx mcp-contract check <name>.jsonc` lists what changed, worst first:
  `dangerous` (more can reach the server or model: a new argument, reworded
  text, a withdrawn read-only claim), `breaking`, `additive`. Read the
  `was:`/`now:` lines to the user for anything dangerous.
- `npx mcp-contract approve <name>.jsonc` records the change and keeps the
  user's choices. New and changed tools stay off. Approve only after the user has
  seen the diff: approving is accepting it.
- Read the `⚠` lines first: they say what a change adds (a URL, a file path, a
  credential, wording that tells the model what to do) or that a new tool's
  name looks like another's. Quote them to the user.
- In CI, `--fail-on dangerous` fails only on dangerous changes. The action at
  `packages/mcp-contract` in the mcp-authz repo runs `check --github`: a job
  summary, a pull request comment, and on a schedule an issue.
- `record` pins an `npx` package to an exact release. Before raising it, run
  `npx mcp-contract history <package>` and show the user what changed between
  releases; then edit the version in the config and `approve`.
- `npx mcp-contract diff <old> <new>` compares two records offline.
- A remote server: `npx mcp-contract record <name>.jsonc --url <url> --header 'Authorization: Bearer ${TOKEN}' --env TOKEN`.
  Never write a token into a header value: use `${NAME}` and put the value
  in the client config's `env`. The client then runs `wrap` as a stdio entry.
- `server.env` in a config lists the only variables the server gets. Suggest
  it with the names the server needs, so it never sees the rest of the shell.
- `--sandbox` on `check`, `approve` or `history` starts the server in a
  locked-down Docker container. Suggest it for a server the user has not run
  before; the action takes `sandbox: true`.

## Diagnose

`npx mcp-contract doctor` checks Node, the client config, each wrapped server's
record and (unless `--offline`) the live server. A server that runs bare is a
warning: fix it with `init`.

For a project config (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`),
`doctor` and `init` also warn about launch commands a clone or pull request
could have added: `bash -c`, `node -e`, `node --import`/`--require`, an
unpinned `npx`/`npm exec`/`uvx` package, code-loading `env` such as
`NODE_OPTIONS=--require`. They check wrapped entries, and a wrap config inside
the project, the same way, and do not start such a server. Show the command to
the user; pass `--trust-launch` only after the user has read it and agrees.
Wrapping does not make the command safe.

To send what `wrap` hides to OpenTelemetry, set `OTEL_EXPORTER_OTLP_ENDPOINT`
in the entry's `env` and run it as
`npx -y -p mcp-contract@<version> -p autotel@<version> mcp-contract wrap <name>.jsonc`,
with both versions pinned.

If a server exits before listing tools, mcp-contract says why from what it
wrote: usually a missing credential. Export it in the shell, or put it in the
client config's `env`, which `init` passes on.
