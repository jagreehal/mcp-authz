# mcp-contract

## 0.1.0

### Minor Changes

- d23cdbb: `check` takes several configs and writes text, JSON, SARIF or Markdown with `--format` and `--report <file>`. `--github` writes the job summary, keeps one comment on a pull request, and on a schedule opens one issue while a server differs and closes it when the server matches again. `MCP_CONTRACT_WEBHOOK_URL` tells Slack, Teams, Google Chat or Discord. The action at `packages/mcp-contract` runs all of it.

  Each finding says what a changed definition adds: a URL, a file path, a credential-shaped string, wording that tells the model what to do. New tool names that look like another's are flagged too. `check --as <clients>` lists the tools again under other client names.

  `record` pins an `npx` package to its exact release and tarball hash, `wrap` runs only that release, and `check` confirms the registry still serves it. `history <package>` compares a package's recent releases, `diff <old> <new>` compares two records, and `doctor` warns about tool names two servers share and says why a server stopped before listing its tools.

- 9392796: New package `mcp-contract` pins an MCP server's tool definitions and holds the server to them. Its CLI runs `list`, `record`, `check`, `approve`, `wrap`, `init` and `doctor`. It exports the drift grading, launch checks and `mcp_contract.security.v1` events, and `mcp-contract/otel` exports `createOtelSecuritySink`.

  `mcp-authz` keeps authorisation: its CLI runs `check`, `explain` and `record`. `createMcpProxy` and `record --check` read definitions and drift from `mcp-contract`, and `createOtelAuthzSinks` still returns `onSecurityEvent`.
