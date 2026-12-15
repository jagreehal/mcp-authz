---
name: mcp-authz-proxy
description: Gate a remote MCP server per user with mcp-authz (createMcpProxy, compile, definePolicy). Use when putting OAuth sign-in and per-role tool access in front of an MCP server reached by URL, pricing its capabilities in a policy document against an mcp-contract record, or reading `mcp-contract check` drift in CI.
---

# Gating a remote MCP server

`createMcpProxy` from `mcp-authz/proxy` verifies the caller's token, maps them
to roles with a policy, shows each person only the capabilities their roles can
reach, and forwards to the upstream on a service credential.

## Record and price

1. `npx -y mcp-contract record contracts/cases.jsonc --url <url> --header 'Authorization: Bearer ${TOKEN}'`
   writes `contracts/cases.jsonc` and `contracts/cases.schema.json`. Its
   `"x-mcp-contract-tools"` map holds every tool, prompt and resource as
   served, keyed `get_case`, `prompt:<name>`, `resource:<name>`.
2. Write `policy.json` (`"version": 1`): `roles`, `rules` (each with an `id`
   and a `match` on `issuer`, `sub`, `client`, `email`, `domain` or `claim`,
   and a `role` or `"deny": true`), optional `boundaries` (`{ id, match, allow }`:
   a ceiling that never grants), and `servers.cases` pricing each capability
   by name under `tools`, `prompts` and `resources`. An entry is a permission,
   `false` (disabled), `{ "permission": "...", "approval": "always" }`, or
   `{ "permission": "...", "approval": { "when": [{ "argument": "amount", "above": 20 }] } }`
   (`above`, `below`, `equals` or `in`; approval when any holds). A tool's
   `readOnlyHint` or `destructiveHint` is the server's own claim, not a fact;
   the specification says not to decide tool use from it. Propose prices, and
   let the user decide anything destructive or unclear.
3. `npx mcp-authz check policy.json` compiles the policy against
   `contracts/<server>.schema.json`. It prints who reaches what and exits 1 on
   an error, such as a priced capability the record lacks. A recorded one the
   policy does not name is a warning: unassigned, so nobody reaches it.
4. `npx mcp-authz explain policy.json --identity alice.json` answers why a
   person gets what they get; `--role reader` shows what a role reaches and the
   rules that give it.

Then `compileOrThrow({ policy: definePolicy(document), contracts: { cases: recordFrom(schema) } })`
(`recordFrom` from `mcp-contract` reads the parsed `.schema.json`, no
filesystem needed) and pass the result to `createMcpProxy` as `compiled`, with
`server: 'cases'`. A capability priced with approval needs `onApproval`, or the
proxy refuses to boot. `approvalTimeoutMs` defaults to 45000.

## More than one proxy

- `createPortal({ servers, compiled, authenticate })` from `mcp-authz` fronts one
  `createMcpProxy` per server, with `authenticate: authenticatorFor(shared)` from
  `mcp-authz/proxy`. Tools are `<server>__<name>`. A server that fails, sends a
  non-string `nextCursor` or lists more than 50 pages is left out whole.
- `withCodeMode(portal, authenticate, { timeoutMs, maxCalls })` adds an
  `execute` tool; each call in the script is priced and audited as the caller.
  Servers are in scope by name, or an alias (`case-tracker` is `case_tracker`).
- `upstream.bearer: tokenExchange({ issuer, clientId, clientSecret, resource })`
  forwards a per-person token (RFC 8693; `identityAssertion` for ID-JAG). The
  issuer must be https.
- `defineConfig` and `env('NAME')` from `mcp-authz/config` describe a
  deployment; `npx mcp-authz serve` runs it, `fromConfig({ config, compiled, env })`
  makes it a fetch handler, and `validateDeployment` checks it first.
- `npx mcp-authz diff policy.json --base origin/main --no-new-access` fails a
  pull request that gives anyone new access. `--no-trust-boundary-changes` needs
  `--config` and `--base-config`.

## Drift

`npx -y mcp-contract check contracts/cases.jsonc` compares the live server
with the record, worst first:

- `dangerous`: more can reach the server or model (a wider input schema,
  reworded description or instructions, a withdrawn `readOnlyHint`).
- `breaking`: a capability went away, an input rejects calls it took, or an
  output changed shape.
- `additive`: a new capability, unreachable until priced.

`--fail-on dangerous` (or `breaking`) sets what fails CI. Whatever passes, the
proxy hides a changed capability until it is re-recorded, so run
`mcp-contract approve contracts/cases.jsonc` only after the user has read the
diff, then redeploy.

Pass `onSecurityEvent` (or `createOtelAuthzSinks().onSecurityEvent`) to
`createMcpProxy` to record each hidden definition, with its recorded and live
hashes, and each withheld or flagged answer. The event types
(`McpContractSecurityEvent`) come from `mcp-contract`, and
`createOtelSecuritySink` from `mcp-contract/otel`.

For a stdio server, use `mcp-contract wrap` from the mcp-contract package.
