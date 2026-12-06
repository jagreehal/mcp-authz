---
'mcp-authz': minor
---

Add `mcp-authz init` and `mcp-authz doctor`. `init` saves a wrap config for each stdio server in your client config (`.mcp.json`, Cursor, VS Code or Claude Desktop), and `--apply` points the client at `wrap`. `doctor` lists servers that run bare or whose record has drifted. `record --check` and `tools --check` mark each difference `dangerous`, `breaking` or `additive`, and `--fail-on` picks the level that fails CI. `record` notes each tool's read-only or destructive claim. The package ships two agent skills, which `init --skills` links into `.claude/skills`.

`gate()` takes its permissions in the options object: `gate(server, principal, { permissions })`. `scopesForCapability` takes the capability as `{ method, name }`.
