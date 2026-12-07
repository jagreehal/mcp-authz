# mcp-contract

mcp-contract pins an MCP server's tool definitions and holds the server to them.
It records what each tool says and accepts, checks the server against that
record in CI, and runs a stdio server behind `wrap`, which shows the model only
the tools you chose and hides any tool whose definition changed since you
approved it. It needs no policy and no sign-in.

Full walkthrough: [Pin a server's tools](https://jagreehal.github.io/mcp-authz/wrap/).

## Usage

Run it with `npx`. Node 24 or later.

```bash
npx -y mcp-contract record cases.jsonc -- npx -y @acme/cases-mcp
```

Uncomment the tools you want in `cases.jsonc`, then point your client at the
entry `record` printed (or pass `--client-out .mcp.json` to have it written):

```json
{
  "mcpServers": {
    "cases": {
      "command": "npx",
      "args": ["-y", "mcp-contract@0.1.0", "wrap", "/Users/you/mcp/cases.jsonc"],
      "env": { "CASES_API_KEY": "your-api-key" }
    }
  }
}
```

## Commands

| Command                                     | Does                                                                        |
| ------------------------------------------- | --------------------------------------------------------------------------- |
| `list -- <command>`                         | Prints a stdio server's tools, their hints and token cost                   |
| `record <name.jsonc> -- <command>`          | Saves the tools as a config and records each definition                     |
| `check <name.jsonc> [--fail-on <level>]`    | Compares the server with the record; exits 1 on a difference                |
| `approve <name.jsonc>`                      | Records the server as it is now, keeping your choices                       |
| `wrap <name.jsonc>`                         | Runs the server, showing only allowed tools that match the record           |
| `wrap [--allow a,b \| --deny a,b] -- <cmd>` | Quick trial with no record                                                  |
| `init [--apply] [--skills]`                 | Records every stdio server in your client configs, and can switch them over |
| `doctor [--offline]`                        | Checks wrapped servers, servers run bare, and risky launch commands         |

`--fail-on dangerous` (or `breaking`) exits 1 only at that level or worse.
`init` and `doctor` do not start a project server with a risky launch command
until you pass `--trust-launch`. See the
[CLI reference](https://jagreehal.github.io/mcp-authz/contract/cli/).

## The record files

`record` writes two files. Commit both.

- `<name>.jsonc`: the server command and the `allow` list, one tool per line.
- `<name>.schema.json`: each tool's definition and the server's instructions,
  under `x-mcp-contract-tools`. `wrap` and `check` refuse to start without it.

Keep credentials in your client config's `env`, not in either file.

## CI

```yaml
on:
  schedule:
    - cron: '17 * * * *'
  workflow_dispatch:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5 # pin to a commit SHA
        with:
          persist-credentials: false
      - uses: actions/setup-node@v5 # pin to a commit SHA
        with:
          node-version: 24
      - run: npx -y mcp-contract@0.1.0 check mcp-contract/cases.jsonc --fail-on dangerous
        env:
          CASES_API_KEY: ${{ secrets.CASES_LIST_KEY }}
```

`check` starts the server the config names, so give it a credential scoped to
listing. See [Check servers in CI](https://jagreehal.github.io/mcp-authz/contract/ci/).

## Library

```ts
import { canonical, changedFields, classify, definitionOf, screenResult } from 'mcp-contract';
import type { McpContractSecurityEvent, SecurityEventSink } from 'mcp-contract';
import { createOtelSecuritySink } from 'mcp-contract/otel';
```

From `mcp-contract`:

- Definitions: `definitionOf`, `canonical`, `changedFields`, `suspicious`,
  `listCatalogue`, `missingDefinitions`, `INSTRUCTIONS`.
- Drift: `changes`, `classify`, `report`, `worst`, `failOnFrom`, and the
  `Finding`, `Reason` and `Severity` types.
- Screening: `checkArguments`, `screenResult`, `withNotice`.
- Strict JSON: `parseChecked`, `hasDuplicateKey`.
- Security events: `definitionChanged`, `instructionsChanged`,
  `outputScreened`, `definitionHash`, `securityReporter`, and the
  `McpContractSecurityEvent` and `SecurityEventSink` types. Each event has type
  `mcp_contract.security.v1`.

From `mcp-contract/otel`: `createOtelSecuritySink()` records security events
on the active span with autotel-audit's `security.*` names and counts them on
`autotel.security.events`. It needs `@opentelemetry/api` and an SDK you start.

For per-person access to a server, use
[mcp-authz](https://www.npmjs.com/package/mcp-authz).

## License

MIT
