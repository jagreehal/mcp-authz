---
'mcp-contract': minor
'mcp-authz': minor
---

New package `mcp-contract` pins an MCP server's tool definitions and holds the server to them. Its CLI runs `list`, `record`, `check`, `approve`, `wrap`, `init` and `doctor`. It exports the drift grading, launch checks and `mcp_contract.security.v1` events, and `mcp-contract/otel` exports `createOtelSecuritySink`.

`mcp-authz` keeps authorisation: its CLI runs `check`, `explain` and `record`. `createMcpProxy` and `record --check` read definitions and drift from `mcp-contract`, and `createOtelAuthzSinks` still returns `onSecurityEvent`.
