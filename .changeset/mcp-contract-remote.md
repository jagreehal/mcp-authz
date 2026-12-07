---
'mcp-contract': minor
---

`record --url <url>` records a remote MCP server, and `check`, `approve`, `diff` and `wrap` treat it like any other. `wrap` bridges stdio to HTTP. `--header` takes a token as `${NAME}` and reads it from the environment.

`server.env`, or `record --env`, names the variables a server gets. mcp-contract's own settings and the runner's tokens stay with mcp-contract. With `server.env`, npm credentials reach a server only when named, and in GitHub Actions so does the job's GitHub token.

`check`, `approve` and `history` take `--sandbox` to start each server in a locked-down Docker container that sees only its own working directory. The action adds `sandbox`, and `refresh-pr` to open a pull request with the record change, new and changed tools left switched off.
