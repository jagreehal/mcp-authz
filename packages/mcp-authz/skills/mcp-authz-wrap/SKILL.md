---
name: mcp-authz-wrap
description: Limit which tools a stdio MCP server shows a model, with mcp-authz wrap. Use when adding an MCP server to .mcp.json, Cursor, VS Code or Claude Desktop, when a server exposes tools the session should not have, or when `mcp-authz tools --check` or `doctor` reports drift.
---

# Wrapping a stdio MCP server

`mcp-authz wrap <name>.jsonc` runs the server and hides every tool not in the
config's `allow` list. It also hides a tool whose description or schema changed
since it was recorded, until a person approves the change.

## Set up

- Servers already in a client config: `npx mcp-authz init` writes
  `mcp-authz/<server>.jsonc` for each stdio server, then `init --apply`
  switches the client config over. Remote (`url`) servers are listed, not
  wrapped: they need `createMcpProxy` (see the mcp-authz-proxy skill) or
  `-- npx -y mcp-remote <url>`.
- One server: `npx mcp-authz tools --out <name>.jsonc --client-out .mcp.json -- <command> [args...]`.

Only tools the server marks read-only start switched on. Do not uncomment a
destructive or `unknown` tool on the user's behalf: switching a tool on is the
user's decision. Say which tools are off and what each does, and let them choose.
The `<name>.schema.json` beside the config is the record `wrap` enforces;
commit both.

## When the server changes

- `npx mcp-authz tools --check <name>.jsonc` lists what changed, worst first:
  `dangerous` (more can reach the server or model: a new argument, reworded
  text, a withdrawn read-only claim), `breaking`, `additive`. Read the
  `was:`/`now:` lines to the user for anything dangerous.
- `npx mcp-authz tools --refresh <name>.jsonc` records the change and keeps the
  user's choices. New and changed tools stay off. Refresh only after the user has
  seen the diff: refreshing is approving.
- In CI, `--fail-on dangerous` fails only on dangerous changes.

## Diagnose

`npx mcp-authz doctor` checks Node, the client config, each wrapped server's
record and (unless `--offline`) the live server. A server that runs bare is a
warning: fix it with `init`.

If a server exits before listing tools, it usually wants credentials: export
them in the shell, or put them in the client config's `env`, which `init`
passes on.
