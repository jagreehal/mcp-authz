# mcp-authz and mcp-contract

**MCP security, from CI to runtime.**

Control what your agents can reach, who can reach it, and whether the tools they depend on have changed.

Two packages for securing Model Context Protocol (MCP) servers. Use either one on its own. You run no gateway, external policy engine or hosted security service.

[Documentation](https://jagreehal.github.io/mcp-authz/) · [mcp-authz](packages/mcp-authz) · [mcp-contract](packages/mcp-contract)

## Two packages, two trust boundaries

| Package                               | Question it answers                             |
| ------------------------------------- | ----------------------------------------------- |
| [mcp-contract](packages/mcp-contract) | Can I trust the tool definitions my agent sees? |
| [mcp-authz](packages/mcp-authz)       | May this caller use this capability?            |

Combine them for contract enforcement, identity, permissions, human approval and audit.

## mcp-contract: pin, monitor and enforce

An MCP server can change its tool descriptions, schemas and instructions while your code stays the same. A change can be harmless, breaking or hostile.

`mcp-contract` records the tool definitions you approve and reports what changed. Its runtime wrapper shows your agent only the tools that still match what you approved.

- **Contract pinning:** records tool descriptions, schemas, annotations and server instructions.
- **Rug-pull detection:** flags suspicious changes, including instructions aimed at the model.
- **Risk classification:** sorts each change into additive, breaking or dangerous.
- **Continuous monitoring:** a GitHub Action for scheduled checks, with issues, PR comments, webhooks and pull requests that record the change.
- **Runtime enforcement:** exposes only approved tools whose definitions match the record.
- **Remote servers:** checks and wraps a server you reach by URL, with tokens read from the environment.
- **Sandboxed checks:** starts the server under check in a locked-down container and passes it only the environment variables you name.
- **Supply-chain checks:** pins npm releases and their tarball integrity hashes.
- **Release history:** compares tool contracts across package releases before you upgrade.
- **Reports:** text, JSON, Markdown, SARIF and OpenTelemetry.
- **Client discovery:** finds and checks the MCP servers your development tools already run.

### Quick start

Record a server's contract:

```bash
npx -y mcp-contract record cases.jsonc -- npx -y @acme/cases-mcp
```

Check it for changes:

```bash
npx -y mcp-contract check cases.jsonc
```

Enforce the approved contract at runtime:

```bash
npx -y mcp-contract wrap cases.jsonc
```

Check the MCP servers you already have configured:

```bash
npx -y mcp-contract doctor
```

You need no identity provider, access policy or LLM.

[Get started](https://jagreehal.github.io/mcp-authz/wrap/) · [CLI reference](https://jagreehal.github.io/mcp-authz/contract/cli/) · [GitHub Action](https://jagreehal.github.io/mcp-authz/contract/ci/)

## mcp-authz: identity, permissions and policy

Give different people access to different MCP capabilities with a library inside your server.

Bring your existing OAuth authorization server. Define a policy, declare the permission each capability needs, and `mcp-authz` enforces it where your server handles the request.

- **OAuth resource server:** token verification, audience validation and scope step-up.
- **Per-user permissions:** roles, permissions and claim-based rules.
- **Capability filtering:** each caller sees only the tools, prompts and resources their policy allows.
- **Type-safe permissions:** TypeScript rejects a misspelled permission name at compile time.
- **Human approval:** asks a person before a sensitive call runs, decided on its arguments.
- **Rules on arguments:** a call for EU data needs a permission the same tool's other calls do not.
- **Servers you did not write:** `gate()` applies a permission map to another package's tools.
- **Remote proxy:** enforces policies and recorded contracts in front of an upstream MCP server.
- **OpenAPI:** applies the same policy to an HTTP API, keyed on `operationId`.
- **Audit and observability:** records access decisions, approvals and security events, with OpenTelemetry sinks.

### Install

TypeScript:

```bash
npm install mcp-authz @modelcontextprotocol/server
```

Python:

```bash
pip install mcp-authz
```

Both run the same [conformance fixtures](conformance/README.md), so a policy decision means the same thing in either language.

[Quick start](https://jagreehal.github.io/mcp-authz/quick-start/) · [TypeScript API](packages/mcp-authz) · [Python API](packages/mcp-authz-python)

## Which package do I need?

| I want to...                                     | Use                              |
| ------------------------------------------------ | -------------------------------- |
| Detect changes to third-party MCP tools          | `mcp-contract check`             |
| Catch rug pulls in CI                            | the `mcp-contract` GitHub Action |
| Restrict the tools my coding agent sees          | `mcp-contract wrap`              |
| Review MCP changes before upgrading a dependency | `mcp-contract history`           |
| Audit my existing MCP configuration              | `mcp-contract doctor`            |
| Add per-user permissions to my own server        | `mcp-authz`: `authz()`           |
| Apply permissions to tools I did not write       | `mcp-authz`: `gate()`            |
| Protect an upstream remote MCP server            | `mcp-authz`: `createMcpProxy()`  |
| Ask a person before a sensitive action runs      | `mcp-authz`: `approval`          |
| Need a further permission for some arguments     | `mcp-authz`: `requires`          |
| Replace a hosted MCP gateway                     | `mcp-authz serve`                |
| Apply the same permissions to MCP and HTTP APIs  | `mcp-authz/openapi`              |

## From discovery to enforcement

Discover → Record → Monitor → Review → Approve → Enforce → Audit

`mcp-contract` establishes the approved contract and checks it. `mcp-authz` adds identity and access policy where people need different permissions.

Both packages decide with deterministic checks. No LLM judges whether an action is safe.

## What each check covers

Contract verification compares the definitions a server exposes with the ones you approved. Run an unfamiliar server in the sandbox, since an unchanged definition says nothing about the code behind it.

Authorization decides which capabilities a caller may use. Pair it with operating system isolation and the access controls of the systems your tools call.

## Examples

| Example                              | What it shows                                                     |
| ------------------------------------ | ----------------------------------------------------------------- |
| [Node.js](apps/node-example)         | Per-user permissions on an MCP server                             |
| [Python](apps/python-example)        | Permissions with the official Python SDK                          |
| [Help Scout](apps/helpscout-example) | Permission-gated access to a downstream service                   |
| [Proxy](apps/proxy-example)          | A proxy in front of an upstream server                            |
| [Login](apps/login-example)          | A proxy behind Google, Microsoft, Okta, Clerk or GitHub login     |
| [Test server](apps/test-server)      | A server that misbehaves on demand, for trying wrap and the proxy |

## Skills for coding agents

Each package ships its skills in `node_modules/<package>/skills`, so a coding agent reads the ones that match the installed version: [mcp-authz](packages/mcp-authz/skills) covers permissions, gating, the proxy, permission maps, OpenAPI, audit and OpenTelemetry, and [mcp-contract](packages/mcp-contract/skills) covers contract pinning. `npx mcp-contract init --skills` links mcp-contract's into `.claude/skills`.

## License

MIT
