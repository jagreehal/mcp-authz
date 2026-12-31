# mcp-contract

## 0.4.1

### Patch Changes

- 87ccf46: Update to MCP SDK 2.6. `mcp-authz` also moves to awaitly 7.9.

## 0.4.0

### Minor Changes

- 773abfd: Each package now ships its full set of agent skills, led by a typed `policy.ts`. A test checks that every import a skill shows is a real export.

  `parsePolicy(input, permissions?)` reads a policy from JSON, an environment variable or any value TypeScript cannot see into, runs the checks `definePolicy` runs, and types the result by the permission names you pass.

  `compile` and `compileOrThrow` take a contract as the `.schema.json` mcp-contract wrote, imported as it is, and check each definition in it. `mcp-authz serve` finds `mcp-authz.policy.ts`, and `mcp-authz diff --base <ref>` reads a `policy.ts` from git.

  `mcp-contract record` creates the folder it writes to, and `definitionsFrom` reads a contract given as its `.schema.json` or as its definitions by label.

  The proxy and portal support skills, tasks, and calls that ask for input or a file. A policy prices a skill by name under `servers.<name>.skills`, and the price covers every file in its folder. `mcp-contract record` records each skill with the digest of every file, and the proxy and `wrap` hold skills to that record. A task answers only to the person who started it. When a tool call asks for input or a file, the client holds the upstream's `requestState` sealed to the caller and the call, and approval is asked once across the rounds. Set `requestStateKey` and share a `tasks` store when more than one instance serves a proxy.

## 0.3.0

### Minor Changes

- 0249447: A policy is one document: roles, rules, servers and boundaries, checked with `definePolicy` and compiled against recorded contracts with `compile` or `compileOrThrow`. A price can ask a person every time or under conditions on the call's arguments (`approval: { when: [...] }`). Boundaries cap what an agent or client can do for a person. `composePolicies` merges policy modules.

  The CLI checks, explains, tests and compares policies. `diff --no-new-access` fails a pull request that gives anyone new access, and `--no-trust-boundary-changes` does the same for deployment changes. `serve` runs a deployment from `mcp-authz.config.json`: one server, or a portal over several, with optional code mode, token exchange per caller and DPoP. Login providers live in `mcp-authz/login`.

  mcp-contract exports `recordFrom`, `recordAt` and `parseVerbatim`, so a worker without a filesystem can read a recorded contract.

## 0.2.0

### Minor Changes

- 50948ea: `record --url <url>` records a remote MCP server, and `check`, `approve`, `diff` and `wrap` treat it like any other. `wrap` bridges stdio to HTTP. `--header` takes a token as `${NAME}` and reads it from the environment.

  `server.env`, or `record --env`, names the variables a server gets. mcp-contract's own settings and the runner's tokens stay with mcp-contract. With `server.env`, npm credentials reach a server only when named, and in GitHub Actions so does the job's GitHub token.

  `check`, `approve` and `history` take `--sandbox` to start each server in a locked-down Docker container that sees only its own working directory. The action adds `sandbox`, and `refresh-pr` to open a pull request with the record change, new and changed tools left switched off.

## 0.1.0

### Minor Changes

- d23cdbb: `check` takes several configs and writes text, JSON, SARIF or Markdown with `--format` and `--report <file>`. `--github` writes the job summary, keeps one comment on a pull request, and on a schedule opens one issue while a server differs and closes it when the server matches again. `MCP_CONTRACT_WEBHOOK_URL` tells Slack, Teams, Google Chat or Discord. The action at `packages/mcp-contract` runs all of it.

  Each finding says what a changed definition adds: a URL, a file path, a credential-shaped string, wording that tells the model what to do. New tool names that look like another's are flagged too. `check --as <clients>` lists the tools again under other client names.

  `record` pins an `npx` package to its exact release and tarball hash, `wrap` runs only that release, and `check` confirms the registry still serves it. `history <package>` compares a package's recent releases, `diff <old> <new>` compares two records, and `doctor` warns about tool names two servers share and says why a server stopped before listing its tools.

- 9392796: New package `mcp-contract` pins an MCP server's tool definitions and holds the server to them. Its CLI runs `list`, `record`, `check`, `approve`, `wrap`, `init` and `doctor`. It exports the drift grading, launch checks and `mcp_contract.security.v1` events, and `mcp-contract/otel` exports `createOtelSecuritySink`.

  `mcp-authz` keeps authorisation: its CLI runs `check`, `explain` and `record`. `createMcpProxy` and `record --check` read definitions and drift from `mcp-contract`, and `createOtelAuthzSinks` still returns `onSecurityEvent`.
