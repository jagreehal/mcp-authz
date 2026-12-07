---
'mcp-contract': minor
---

`check` takes several configs and writes text, JSON, SARIF or Markdown with `--format` and `--report <file>`. `--github` writes the job summary, keeps one comment on a pull request, and on a schedule opens one issue while a server differs and closes it when the server matches again. `MCP_CONTRACT_WEBHOOK_URL` tells Slack, Teams, Google Chat or Discord. The action at `packages/mcp-contract` runs all of it.

Each finding says what a changed definition adds: a URL, a file path, a credential-shaped string, wording that tells the model what to do. New tool names that look like another's are flagged too. `check --as <clients>` lists the tools again under other client names.

`record` pins an `npx` package to its exact release and tarball hash, `wrap` runs only that release, and `check` confirms the registry still serves it. `history <package>` compares a package's recent releases, `diff <old> <new>` compares two records, and `doctor` warns about tool names two servers share and says why a server stopped before listing its tools.
