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
| `record <name.jsonc> --url <url>`           | The same for a remote server; a token in `--header` is read from the env    |
| `check <name.jsonc>... [--fail-on <level>]` | Compares each server with its record; exits 1 on a difference               |
| `approve <name.jsonc>`                      | Records the server as it is now, keeping your choices                       |
| `diff <old> <new>`                          | Compares two records offline                                                |
| `history <package> [--last <n>]`            | Compares the tools of a package's last releases, before you upgrade         |
| `wrap <name.jsonc>`                         | Runs the server, showing only allowed tools that match the record           |
| `wrap [--allow a,b \| --deny a,b] -- <cmd>` | Quick trial with no record                                                  |
| `init [--apply] [--skills]`                 | Records every stdio server in your client configs, and can switch them over |
| `doctor [--offline]`                        | Checks wrapped servers, servers run bare, and risky launch commands         |

`--fail-on dangerous` (or `breaking`) exits 1 only at that level or worse.
`check`, `diff` and `history` print text, JSON, SARIF or Markdown
(`--format`, `--report <file>`). A changed definition is flagged for what it
adds: a URL, a file path, a credential, wording that tells the model what to
do. `record` pins an `npx` package to the exact release and its tarball hash.
`check --sandbox` runs each server in a throwaway Docker container, and a
server never sees mcp-contract's own settings; `server.env` in its config
narrows what it sees further.
`init` and `doctor` do not start a project server with a risky launch command
until you pass `--trust-launch`. See the
[CLI reference](https://jagreehal.github.io/mcp-authz/contract/cli/).

## The record files

`record` writes two files. Commit both.

- `<name>.jsonc`: the server command and the `allow` list, one tool per line.
- `<name>.schema.json`: each tool's definition and the server's instructions,
  under `x-mcp-contract-tools`. `wrap` and `check` refuse to start without it.

A server that declares the skills extension (`io.modelcontextprotocol/skills`)
has each skill recorded too, under `skill:<name>`: its `skills/list` entry
with the URI, frontmatter and the digest of every file. A changed file is
drift, graded dangerous. `wrap` hides a skill that differs from the record
or was never recorded, refuses `skills/get` and `resources/read` for it, and
checks each recorded skill file it forwards against the recorded digest.

Keep credentials in your client config's `env`, not in either file.

## CI

```yaml
on:
  schedule:
    - cron: '17 * * * *'
  pull_request:
    paths: ['mcp-contract/**']
permissions:
  contents: read
  issues: write
  pull-requests: write
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5 # pin to a commit SHA
        with:
          persist-credentials: false
      - uses: jagreehal/mcp-authz/packages/mcp-contract@<commit SHA> # mcp-contract@0.1.0
        with:
          fail-on: dangerous
          webhook-url: ${{ secrets.MCP_CONTRACT_WEBHOOK_URL }}
        env:
          CASES_API_KEY: ${{ secrets.CASES_LIST_KEY }}
```

The action writes the job summary, keeps one comment on a pull request, and on
a schedule opens one issue while a server differs and closes it when the
server matches again. With `refresh-pr: true` it also opens a pull request
with the record change, new and changed tools left switched off. The webhook (Slack, Teams, Google Chat or Discord) hears
when that issue opens, changes or closes. `check` starts the server the config
names, so give it a credential scoped to listing. See
[Check servers in CI](https://jagreehal.github.io/mcp-authz/contract/ci/).

## Library

```ts
import { canonical, changedFields, classify, definitionOf, screenResult } from 'mcp-contract';
import type { McpContractSecurityEvent, SecurityEventSink } from 'mcp-contract';
import { createOtelSecuritySink } from 'mcp-contract/otel';
```

From `mcp-contract`:

- Definitions: `definitionOf`, `canonical`, `changedFields`, `suspicious`,
  `listCatalogue`, `missingDefinitions`, `INSTRUCTIONS`, and `skillLabel`,
  the `skill:<name>` label a `skills/list` entry is recorded under.
- Drift: `changes`, `classify`, `report`, `worst`, `failOnFrom`, and the
  `Finding`, `Change`, `Reason` and `Severity` types.
- Signals: `addedSignals` (what a changed definition adds) and `lookalikes`.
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
